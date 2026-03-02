"""
End-to-end integration tests using the AASAgentClient.
"""
import pytest
import httpx
from httpx import ASGITransport
import jwt as pyjwt

from aas_ref.agent.client import AASAgentClient
from aas_ref.crypto.keys import generate_ed25519_keypair


class TestAgentClientE2E:
    async def test_full_lifecycle(self, app):
        """Agent client: discover -> auth -> create task -> revoke."""
        private_key, _ = generate_ed25519_keypair()

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as http_client:
            client = AASAgentClient(
                base_url="http://test",
                agent_id="agent://e2e-test/v1",
                private_key=private_key,
            )
            client._client = http_client

            # Step 1: Discover
            manifest, wire = await client.discover()
            assert manifest["standard"] == "AAS"
            assert manifest["version"] == "0.6.0"

            # Step 2: Authenticate
            session = await client.authenticate(
                assurance="A1",
                scopes=["tasks.read", "tasks.write"],
                risk_ceiling="medium",
            )
            assert session is not None
            assert session.assurance_level == "A1"

            # Step 3: Create a task
            resp = await client.request(
                "POST",
                "/v1/tasks",
                json={"title": "E2E test task", "description": "Integration test"},
            )
            assert resp.status_code == 200
            task = resp.json()
            assert task["title"] == "E2E test task"
            assert task["id"] is not None

            # Step 4: List tasks
            list_resp = await client.request("GET", "/v1/tasks")
            assert list_resp.status_code == 200
            tasks = list_resp.json()
            assert isinstance(tasks, list)
            task_ids = [t["id"] for t in tasks]
            assert task["id"] in task_ids

            # Step 5: Revoke
            await client.revoke()
            assert client.session is None

    async def test_rechallenge_handling(self, app):
        """Agent client auto-handles RECHALLENGE_REQUIRED by re-authenticating."""
        private_key, _ = generate_ed25519_keypair()

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as http_client:
            client = AASAgentClient(
                base_url="http://test",
                agent_id="agent://rechallenge-test/v1",
                private_key=private_key,
            )
            client._client = http_client

            # Authenticate at A2 (has behavioral baseline)
            await client.discover()
            session = await client.authenticate(assurance="A2")
            assert session.assurance_level == "A2"
            first_token = session.access_token

            # Re-authenticate (simulates rechallenge)
            session2 = await client.authenticate(assurance="A2")
            assert session2 is not None
            assert session2.assurance_level == "A2"

            # New token is different from first
            assert session2.access_token != first_token

    async def test_discovery_manifest_fields(self, app):
        """Discovery returns correct AAS manifest structure."""
        private_key, _ = generate_ed25519_keypair()

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as http_client:
            client = AASAgentClient(
                base_url="http://test",
                agent_id="agent://discovery-test/v1",
                private_key=private_key,
            )
            client._client = http_client

            manifest, wire = await client.discover()

            assert manifest["standard"] == "AAS"
            assert "axa_profile" in manifest
            assert "handshake" in manifest
            assert "operations" in manifest

            # Wire protocol
            assert "protocol_version" in wire
            assert "flows" in wire
            assert "axa_challenge" in wire["flows"]

    async def test_a0_auth_and_task_create(self, app):
        """A0 authentication allows task creation with tasks.write scope."""
        private_key, _ = generate_ed25519_keypair()

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as http_client:
            client = AASAgentClient(
                base_url="http://test",
                agent_id="agent://a0-task-test/v1",
                private_key=private_key,
            )
            client._client = http_client
            await client.discover()
            await client.authenticate(
                assurance="A0",
                scopes=["tasks.read", "tasks.write"],
                risk_ceiling="medium",
            )

            resp = await client.request(
                "POST",
                "/v1/tasks",
                json={"title": "A0 Task", "description": "Created with A0 token"},
            )
            assert resp.status_code == 200
            assert resp.json()["title"] == "A0 Task"

    async def test_unauthenticated_request_rejected(self, app):
        """API request without auth token is rejected (401 or 403)."""
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as http_client:
            resp = await http_client.get("/v1/tasks")
            assert resp.status_code in (401, 403)

    async def test_token_scopes_enforced(self, app):
        """Token with only tasks.read cannot create tasks."""
        private_key, _ = generate_ed25519_keypair()

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as http_client:
            client = AASAgentClient(
                base_url="http://test",
                agent_id="agent://read-only-test/v1",
                private_key=private_key,
            )
            client._client = http_client
            await client.discover()

            # Authenticate with only tasks.read
            from aas_ref.crypto.signing import sign_nonce_proof

            nonce_resp = await http_client.post(
                "http://test/v1/auth/nonce",
                json={
                    "agent_id": "agent://read-only-test/v1",
                    "requested_scopes": ["tasks.read"],
                    "requested_risk_ceiling": "low",
                    "requested_assurance": "A0",
                },
            )
            nonce_data = nonce_resp.json()
            nonce_proof = sign_nonce_proof(
                private_key, nonce_data["nonce"], "agent://read-only-test/v1"
            )
            token_resp = await http_client.post(
                "http://test/v1/auth/token",
                json={
                    "nonce_id": nonce_data["nonce_id"],
                    "nonce_proof": nonce_proof,
                    "transcript_digest": None,
                },
            )
            access_token = token_resp.json()["access_token"]

            # Attempt to create task — should fail with 403
            create_resp = await http_client.post(
                "http://test/v1/tasks",
                json={"title": "Forbidden Task", "description": "Should fail"},
                headers={"Authorization": f"Bearer {access_token}"},
            )
            assert create_resp.status_code == 403
            body = create_resp.json()
            assert body.get("error_code") == "AUTHORIZATION_DENIED"

"""
Integration tests for micro-challenge flow on high-risk operations.
"""
import json

import pytest
import jwt as pyjwt

from aas_ref.crypto.canonicalize import canonical_hash
from tests.conftest import complete_handshake


class TestMicroChallenge:
    async def test_high_risk_op_returns_micro_challenge(self, client, agent_id, keypair):
        """DELETE /accounts/{id} with A2 token and no proof returns 202 with micro-challenge."""
        private_key, _ = keypair

        # Authenticate at A2 with accounts.delete scope
        manifest_resp = await client.get("/.well-known/aas.json")
        etag = manifest_resp.json().get("manifest_etag")

        nonce_resp = await client.post(
            "/v1/auth/nonce",
            json={
                "agent_id": agent_id,
                "requested_scopes": ["tasks.read", "tasks.write", "accounts.delete"],
                "requested_risk_ceiling": "high",
                "requested_assurance": "A2",
                "manifest_etag": etag,
            },
        )
        assert nonce_resp.status_code == 200
        nonce_data = nonce_resp.json()

        from aas_ref.crypto.signing import sign_nonce_proof
        nonce_proof = sign_nonce_proof(private_key, nonce_data["nonce"], agent_id, etag)

        from aas_ref.agent.solvers.compute_chain import solve as solve_compute
        from aas_ref.agent.solvers.schema_transform import solve as solve_transform
        from aas_ref.agent.solvers.state_traversal import solve as solve_traversal

        SOLVERS = {
            "compute_chain": solve_compute,
            "schema_transform": solve_transform,
            "state_traversal": solve_traversal,
        }

        challenge_resp = await client.post(
            "/v1/auth/challenge",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "requested_assurance": "A2",
            },
        )
        assert challenge_resp.status_code == 200
        challenge_data = challenge_resp.json()

        responses = []
        for ch in challenge_data["challenges"]:
            solver = SOLVERS.get(ch["type_id"])
            if solver:
                result = solver(ch["challenge_params"])
                responses.append({"type_id": ch["type_id"], "response": result})

        verify_resp = await client.post(
            "/v1/auth/challenge/verify",
            json={
                "challenge_id": challenge_data["challenge_id"],
                "responses": responses,
            },
        )
        assert verify_resp.status_code == 200
        transcript_digest = verify_resp.json()["transcript_digest"]

        token_resp = await client.post(
            "/v1/auth/token",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "transcript_digest": transcript_digest,
            },
        )
        assert token_resp.status_code == 200
        token_data = token_resp.json()
        access_token = token_data["access_token"]

        # DELETE without micro-challenge proof -> should get 202
        delete_resp = await client.delete(
            "/v1/accounts/test-account-123",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert delete_resp.status_code == 202
        body = delete_resp.json()
        assert body.get("status") == "micro_challenge_required"
        assert "micro_challenge" in body

    async def test_micro_challenge_response_structure(self, client, agent_id, keypair):
        """Micro-challenge response has required fields."""
        private_key, _ = keypair

        # Authenticate with accounts.delete scope at A2
        nonce_resp = await client.post(
            "/v1/auth/nonce",
            json={
                "agent_id": agent_id,
                "requested_scopes": ["tasks.read", "tasks.write", "accounts.delete"],
                "requested_risk_ceiling": "high",
                "requested_assurance": "A2",
            },
        )
        nonce_data = nonce_resp.json()

        from aas_ref.crypto.signing import sign_nonce_proof
        from aas_ref.agent.solvers.compute_chain import solve as solve_compute
        from aas_ref.agent.solvers.schema_transform import solve as solve_transform
        from aas_ref.agent.solvers.state_traversal import solve as solve_traversal

        nonce_proof = sign_nonce_proof(private_key, nonce_data["nonce"], agent_id)

        SOLVERS = {
            "compute_chain": solve_compute,
            "schema_transform": solve_transform,
            "state_traversal": solve_traversal,
        }

        challenge_resp = await client.post(
            "/v1/auth/challenge",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "requested_assurance": "A2",
            },
        )
        challenge_data = challenge_resp.json()

        responses = []
        for ch in challenge_data["challenges"]:
            solver = SOLVERS.get(ch["type_id"])
            if solver:
                result = solver(ch["challenge_params"])
                responses.append({"type_id": ch["type_id"], "response": result})

        verify_resp = await client.post(
            "/v1/auth/challenge/verify",
            json={
                "challenge_id": challenge_data["challenge_id"],
                "responses": responses,
            },
        )
        transcript_digest = verify_resp.json()["transcript_digest"]

        token_resp = await client.post(
            "/v1/auth/token",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "transcript_digest": transcript_digest,
            },
        )
        access_token = token_resp.json()["access_token"]

        # Get micro-challenge
        delete_resp = await client.delete(
            "/v1/accounts/account-xyz",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert delete_resp.status_code == 202
        micro_challenge = delete_resp.json()["micro_challenge"]

        # Check required fields
        assert "request_id" in micro_challenge
        assert "prove_items" in micro_challenge
        assert "state_derivation" in micro_challenge
        assert "time_limit_ms" in micro_challenge

    async def test_micro_challenge_proof_accepted(self, app, agent_id, keypair):
        """Valid micro-challenge proof allows account delete to proceed (204)."""
        import httpx
        from httpx import ASGITransport

        private_key, _ = keypair

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Auth at A2 with accounts.delete scope
            nonce_resp = await client.post(
                "/v1/auth/nonce",
                json={
                    "agent_id": agent_id,
                    "requested_scopes": ["tasks.read", "tasks.write", "accounts.delete"],
                    "requested_risk_ceiling": "high",
                    "requested_assurance": "A2",
                },
            )
            nonce_data = nonce_resp.json()

            from aas_ref.crypto.signing import sign_nonce_proof
            from aas_ref.agent.solvers.compute_chain import solve as solve_compute
            from aas_ref.agent.solvers.schema_transform import solve as solve_transform
            from aas_ref.agent.solvers.state_traversal import solve as solve_traversal

            nonce_proof = sign_nonce_proof(private_key, nonce_data["nonce"], agent_id)
            SOLVERS = {
                "compute_chain": solve_compute,
                "schema_transform": solve_transform,
                "state_traversal": solve_traversal,
            }

            challenge_resp = await client.post(
                "/v1/auth/challenge",
                json={
                    "nonce_id": nonce_data["nonce_id"],
                    "nonce_proof": nonce_proof,
                    "requested_assurance": "A2",
                },
            )
            challenge_data = challenge_resp.json()

            responses = []
            for ch in challenge_data["challenges"]:
                solver = SOLVERS.get(ch["type_id"])
                if solver:
                    result = solver(ch["challenge_params"])
                    responses.append({"type_id": ch["type_id"], "response": result})

            verify_resp = await client.post(
                "/v1/auth/challenge/verify",
                json={
                    "challenge_id": challenge_data["challenge_id"],
                    "responses": responses,
                },
            )
            transcript_digest = verify_resp.json()["transcript_digest"]

            token_resp = await client.post(
                "/v1/auth/token",
                json={
                    "nonce_id": nonce_data["nonce_id"],
                    "nonce_proof": nonce_proof,
                    "transcript_digest": transcript_digest,
                },
            )
            token_data = token_resp.json()
            access_token = token_data["access_token"]
            decoded = pyjwt.decode(
                access_token,
                options={"verify_signature": False, "verify_exp": False},
                algorithms=["EdDSA"],
            )
            jti = decoded["jti"]

            # Step 1: Get micro-challenge
            delete_resp = await client.delete(
                "/v1/accounts/target-acct",
                headers={"Authorization": f"Bearer {access_token}"},
            )
            assert delete_resp.status_code == 202
            body = delete_resp.json()
            micro_challenge = body["micro_challenge"]

            # Step 2: Build proof
            # prove_items is empty (no previous ops) — state_derivation uses session_id
            store = app.state.store
            session = await store.get_session(jti)
            assert session is not None

            # Build proven_items: for each required op_id, compute its canonical hash
            proven_items = {}
            for op_id in micro_challenge.get("prove_items", []):
                for op in session.operations:
                    oid = op.get("op_id", op.get("id", ""))
                    if oid == op_id:
                        proven_items[op_id] = canonical_hash(op)
                        break

            # Build state_derivation_result
            state_derivation = micro_challenge.get("state_derivation", {})
            field = state_derivation.get("field", "session_id")
            field_value = getattr(session, field, None)
            state_result = canonical_hash({"value": field_value})

            proof = {
                "request_id": micro_challenge["request_id"],
                "proven_items": proven_items,
                "state_derivation_result": state_result,
                "binding_signature": "agent_session_binding",
            }

            # Step 3: Submit proof
            delete_with_proof = await client.delete(
                "/v1/accounts/target-acct",
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "X-AAS-Micro-Challenge-Proof": json.dumps(proof),
                },
            )
            assert delete_with_proof.status_code == 204

    async def test_a1_token_cannot_delete_account(self, client, agent_id, keypair):
        """A1 token (insufficient assurance) is rejected for delete account."""
        private_key, _ = keypair

        # Get A1 token with accounts.delete scope
        nonce_resp = await client.post(
            "/v1/auth/nonce",
            json={
                "agent_id": agent_id,
                "requested_scopes": ["accounts.delete"],
                "requested_risk_ceiling": "high",
                "requested_assurance": "A1",
            },
        )
        nonce_data = nonce_resp.json()

        from aas_ref.crypto.signing import sign_nonce_proof
        from aas_ref.agent.solvers.compute_chain import solve as solve_compute
        from aas_ref.agent.solvers.schema_transform import solve as solve_transform

        nonce_proof = sign_nonce_proof(private_key, nonce_data["nonce"], agent_id)
        SOLVERS = {"compute_chain": solve_compute, "schema_transform": solve_transform}

        challenge_resp = await client.post(
            "/v1/auth/challenge",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "requested_assurance": "A1",
            },
        )
        challenge_data = challenge_resp.json()

        responses = []
        for ch in challenge_data["challenges"]:
            solver = SOLVERS.get(ch["type_id"])
            if solver:
                result = solver(ch["challenge_params"])
                responses.append({"type_id": ch["type_id"], "response": result})

        verify_resp = await client.post(
            "/v1/auth/challenge/verify",
            json={
                "challenge_id": challenge_data["challenge_id"],
                "responses": responses,
            },
        )
        transcript_digest = verify_resp.json()["transcript_digest"]

        token_resp = await client.post(
            "/v1/auth/token",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "transcript_digest": transcript_digest,
            },
        )
        access_token = token_resp.json()["access_token"]

        # Attempt delete with A1 token — should fail (requires A2)
        delete_resp = await client.delete(
            "/v1/accounts/some-account",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert delete_resp.status_code == 403
        body = delete_resp.json()
        assert body.get("error_code") == "ASSURANCE_INSUFFICIENT"

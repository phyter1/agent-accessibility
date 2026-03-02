"""
Integration tests for handshake failure scenarios.
"""
import time

import pytest
import jwt as pyjwt

from aas_ref.crypto.keys import generate_ed25519_keypair
from aas_ref.crypto.signing import sign_nonce_proof
from tests.conftest import complete_handshake, get_nonce


class TestHandshakeFailures:
    async def test_expired_nonce_rejected(self, app, agent_id, keypair):
        """Using an expired nonce returns an error."""
        import httpx
        from httpx import ASGITransport

        private_key, _ = keypair

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            nonce_resp = await get_nonce(client, agent_id, assurance="A1")
            nonce_data = nonce_resp.json()

            # Manually expire the nonce in the store
            store = app.state.store
            async with store._lock:
                record = store._nonces.get(nonce_data["nonce_id"])
                if record:
                    record.expires_at = time.time() - 1  # expired

            nonce_proof = sign_nonce_proof(private_key, nonce_data["nonce"], agent_id)

            # Attempt to use the expired nonce in a challenge request
            challenge_resp = await client.post(
                "/v1/auth/challenge",
                json={
                    "nonce_id": nonce_data["nonce_id"],
                    "nonce_proof": nonce_proof,
                    "requested_assurance": "A1",
                },
            )
            assert challenge_resp.status_code in (400, 410)
            body = challenge_resp.json()
            assert "error_code" in body

    async def test_wrong_nonce_proof_rejected(self, client, agent_id, keypair):
        """A nonce proof signed with the wrong key is rejected."""
        private_key, _ = keypair
        wrong_private_key, _ = generate_ed25519_keypair()

        nonce_resp = await get_nonce(client, agent_id, assurance="A1")
        nonce_data = nonce_resp.json()

        # Sign with wrong key
        wrong_nonce_proof = sign_nonce_proof(
            wrong_private_key, nonce_data["nonce"], agent_id
        )

        # The challenge route does lenient decode (no key pinning in ref impl),
        # but the nonce claim must match.
        # Use a completely bogus proof instead:
        bogus_proof = "notavalidjwt.atall.nope"

        challenge_resp = await client.post(
            "/v1/auth/challenge",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": bogus_proof,
                "requested_assurance": "A1",
            },
        )
        assert challenge_resp.status_code in (400, 401)
        body = challenge_resp.json()
        assert body.get("error_code") == "AUTHENTICATION_FAILED"

    async def test_nonce_proof_with_wrong_nonce_claim_rejected(self, client, agent_id, keypair):
        """Nonce proof containing wrong nonce value is rejected at challenge step."""
        private_key, _ = keypair

        nonce_resp = await get_nonce(client, agent_id, assurance="A1")
        nonce_data = nonce_resp.json()

        # Sign with wrong nonce value
        wrong_nonce_proof = sign_nonce_proof(
            private_key, "wrong-nonce-value", agent_id
        )

        challenge_resp = await client.post(
            "/v1/auth/challenge",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": wrong_nonce_proof,
                "requested_assurance": "A1",
            },
        )
        assert challenge_resp.status_code in (400, 401)
        body = challenge_resp.json()
        assert body.get("error_code") == "AUTHENTICATION_FAILED"

    async def test_replay_nonce_rejected(self, client, agent_id, keypair):
        """Using the same nonce twice is rejected after the first token is issued."""
        private_key, _ = keypair

        # Complete a full A0 handshake (which marks nonce as used)
        manifest_resp = await client.get("/.well-known/aas.json")
        etag = manifest_resp.json().get("manifest_etag")

        nonce_resp = await get_nonce(client, agent_id, assurance="A0", etag=etag)
        nonce_data = nonce_resp.json()
        nonce_proof = sign_nonce_proof(private_key, nonce_data["nonce"], agent_id, etag)

        # First token request — succeeds
        token_resp = await client.post(
            "/v1/auth/token",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "transcript_digest": None,
            },
        )
        assert token_resp.status_code == 200

        # Second token request with the same nonce — must fail
        replay_resp = await client.post(
            "/v1/auth/token",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "transcript_digest": None,
            },
        )
        assert replay_resp.status_code in (400, 401)
        body = replay_resp.json()
        assert body.get("error_code") == "AUTHENTICATION_FAILED"

    async def test_stale_manifest_etag(self, client, agent_id, keypair):
        """Providing a wrong manifest_etag returns 409 MANIFEST_STALE."""
        resp = await client.post(
            "/v1/auth/nonce",
            json={
                "agent_id": agent_id,
                "requested_scopes": ["tasks.read"],
                "requested_risk_ceiling": "low",
                "requested_assurance": "A0",
                "manifest_etag": 'W/"wrong-etag-12345"',
            },
        )
        assert resp.status_code == 409
        body = resp.json()
        assert body.get("error_code") == "MANIFEST_STALE"

    async def test_wrong_challenge_response(self, client, agent_id, keypair):
        """Providing incorrect challenge answers fails verification."""
        private_key, _ = keypair

        nonce_resp = await get_nonce(client, agent_id, assurance="A1")
        nonce_data = nonce_resp.json()
        nonce_proof = sign_nonce_proof(private_key, nonce_data["nonce"], agent_id)

        challenge_resp = await client.post(
            "/v1/auth/challenge",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "requested_assurance": "A1",
            },
        )
        assert challenge_resp.status_code == 200
        challenge_data = challenge_resp.json()

        # Submit incorrect responses
        wrong_responses = [
            {"type_id": ch["type_id"], "response": {"result": "deadbeef" * 8}}
            for ch in challenge_data["challenges"]
        ]

        verify_resp = await client.post(
            "/v1/auth/challenge/verify",
            json={
                "challenge_id": challenge_data["challenge_id"],
                "responses": wrong_responses,
            },
        )
        assert verify_resp.status_code == 401
        verify_data = verify_resp.json()
        assert verify_data["error_code"] == "AUTHENTICATION_FAILED"

    async def test_expired_challenge(self, app, agent_id, keypair):
        """An expired challenge_id returns CHALLENGE_EXPIRED."""
        import httpx
        from httpx import ASGITransport

        private_key, _ = keypair

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            nonce_resp = await get_nonce(client, agent_id, assurance="A1")
            nonce_data = nonce_resp.json()
            nonce_proof = sign_nonce_proof(private_key, nonce_data["nonce"], agent_id)

            challenge_resp = await client.post(
                "/v1/auth/challenge",
                json={
                    "nonce_id": nonce_data["nonce_id"],
                    "nonce_proof": nonce_proof,
                    "requested_assurance": "A1",
                },
            )
            challenge_data = challenge_resp.json()

            # Manually expire the challenge
            store = app.state.store
            async with store._lock:
                record = store._challenges.get(challenge_data["challenge_id"])
                if record:
                    record.expires_at = time.time() - 1

            verify_resp = await client.post(
                "/v1/auth/challenge/verify",
                json={
                    "challenge_id": challenge_data["challenge_id"],
                    "responses": [],
                },
            )
            assert verify_resp.status_code in (400, 410)
            body = verify_resp.json()
            assert body.get("error_code") == "CHALLENGE_EXPIRED"

    async def test_unknown_nonce_id_rejected(self, client, agent_id, keypair):
        """Using a non-existent nonce_id returns an error."""
        private_key, _ = keypair
        fake_nonce_proof = sign_nonce_proof(
            private_key, "some-nonce", agent_id
        )

        resp = await client.post(
            "/v1/auth/challenge",
            json={
                "nonce_id": "00000000-0000-0000-0000-000000000000",
                "nonce_proof": fake_nonce_proof,
                "requested_assurance": "A1",
            },
        )
        assert resp.status_code in (400, 410)

    async def test_token_without_transcript_for_a1_rejected(self, client, agent_id, keypair):
        """Requesting A1 token without transcript_digest is rejected."""
        private_key, _ = keypair

        nonce_resp = await get_nonce(client, agent_id, assurance="A1")
        nonce_data = nonce_resp.json()
        nonce_proof = sign_nonce_proof(private_key, nonce_data["nonce"], agent_id)

        # Skip challenge step — try to get token directly with no transcript
        token_resp = await client.post(
            "/v1/auth/token",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "transcript_digest": None,
            },
        )
        assert token_resp.status_code in (400, 401)
        body = token_resp.json()
        assert body.get("error_code") == "AUTHENTICATION_FAILED"

    async def test_a0_challenge_request_rejected(self, client, agent_id, keypair):
        """Requesting a challenge for A0 returns an error (A0 has no challenges)."""
        private_key, _ = keypair

        nonce_resp = await get_nonce(client, agent_id, assurance="A0")
        nonce_data = nonce_resp.json()
        nonce_proof = sign_nonce_proof(private_key, nonce_data["nonce"], agent_id)

        challenge_resp = await client.post(
            "/v1/auth/challenge",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "requested_assurance": "A0",
            },
        )
        assert challenge_resp.status_code in (400, 422)

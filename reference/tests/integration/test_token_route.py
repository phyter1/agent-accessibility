"""
Integration tests for aas_ref.provider.routes.token covering uncovered paths.

Coverage targets (token.py):
  - line 37: nonce not found → 401 AUTHENTICATION_FAILED
  - lines 58-59: invalid JWT in nonce_proof → 401
  - line 66: nonce mismatch (proof nonce != stored nonce) → 401
  - line 99: A1+ with no matching verified challenge for transcript_digest → 401
  - line 133: token replay detected → 409 IDEMPOTENCY_CONFLICT
"""
import pytest

from aas_ref.crypto.keys import generate_ed25519_keypair
from aas_ref.crypto.signing import sign_nonce_proof
from aas_ref.crypto.tokens import issue_session_token
from tests.conftest import complete_handshake, get_nonce


class TestTokenRouteCoverage:
    async def test_nonce_not_found_returns_401(self, client, agent_id):
        """Submitting a token request with a non-existent nonce_id → 401."""
        private_key, _ = generate_ed25519_keypair()

        resp = await client.post(
            "/v1/auth/token",
            json={
                "nonce_id": "00000000-dead-beef-0000-000000000000",
                "nonce_proof": "some.jwt.value",
                "transcript_digest": None,
            },
        )
        assert resp.status_code == 401
        body = resp.json()
        assert body.get("error_code") == "AUTHENTICATION_FAILED"

    async def test_invalid_jwt_nonce_proof_returns_401(self, client, agent_id, keypair):
        """A malformed (non-JWT) nonce_proof string → 401 AUTHENTICATION_FAILED."""
        private_key, _ = keypair

        nonce_resp = await get_nonce(client, agent_id, assurance="A0")
        assert nonce_resp.status_code == 200
        nonce_data = nonce_resp.json()

        resp = await client.post(
            "/v1/auth/token",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": "not-a-jwt-at-all",
                "transcript_digest": None,
            },
        )
        assert resp.status_code == 401
        body = resp.json()
        assert body.get("error_code") == "AUTHENTICATION_FAILED"

    async def test_nonce_proof_nonce_mismatch_returns_401(self, client, agent_id, keypair):
        """A JWT that is well-formed but contains the wrong nonce → 401."""
        private_key, _ = keypair

        nonce_resp = await get_nonce(client, agent_id, assurance="A0")
        nonce_data = nonce_resp.json()

        # Sign with a completely different nonce value
        wrong_nonce_proof = sign_nonce_proof(
            private_key, "wrong-nonce-value-00000000", agent_id
        )

        resp = await client.post(
            "/v1/auth/token",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": wrong_nonce_proof,
                "transcript_digest": None,
            },
        )
        assert resp.status_code == 401
        body = resp.json()
        assert body.get("error_code") == "AUTHENTICATION_FAILED"

    async def test_a1_without_transcript_digest_returns_401(self, client, agent_id, keypair):
        """A1 handshake with no transcript_digest in the token request → 401."""
        from aas_ref.agent.solvers.compute_chain import solve as solve_compute
        from aas_ref.agent.solvers.schema_transform import solve as solve_transform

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

        SOLVERS = {"compute_chain": solve_compute, "schema_transform": solve_transform}
        responses = []
        for ch in challenge_data["challenges"]:
            solver = SOLVERS.get(ch["type_id"])
            if solver:
                result = solver(ch["challenge_params"])
                responses.append({"type_id": ch["type_id"], "response": result})

        verify_resp = await client.post(
            "/v1/auth/challenge/verify",
            json={"challenge_id": challenge_data["challenge_id"], "responses": responses},
        )
        assert verify_resp.status_code == 200

        # Request token WITHOUT transcript_digest for A1 → should fail
        token_resp = await client.post(
            "/v1/auth/token",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "transcript_digest": None,  # missing for A1
            },
        )
        assert token_resp.status_code == 401
        body = token_resp.json()
        assert body.get("error_code") == "AUTHENTICATION_FAILED"
        assert "transcript_digest" in body.get("detail", "")

    async def test_wrong_transcript_digest_returns_401(self, client, agent_id, keypair):
        """A wrong transcript_digest that doesn't match any verified challenge → 401."""
        from aas_ref.agent.solvers.compute_chain import solve as solve_compute
        from aas_ref.agent.solvers.schema_transform import solve as solve_transform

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
        challenge_data = challenge_resp.json()

        SOLVERS = {"compute_chain": solve_compute, "schema_transform": solve_transform}
        responses = []
        for ch in challenge_data["challenges"]:
            solver = SOLVERS.get(ch["type_id"])
            if solver:
                result = solver(ch["challenge_params"])
                responses.append({"type_id": ch["type_id"], "response": result})

        verify_resp = await client.post(
            "/v1/auth/challenge/verify",
            json={"challenge_id": challenge_data["challenge_id"], "responses": responses},
        )
        assert verify_resp.status_code == 200

        # Submit with a completely wrong transcript_digest
        token_resp = await client.post(
            "/v1/auth/token",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "transcript_digest": "a" * 64,  # wrong value
            },
        )
        assert token_resp.status_code == 401
        body = token_resp.json()
        assert body.get("error_code") == "AUTHENTICATION_FAILED"

    async def test_token_replay_returns_409(self, app, agent_id, keypair):
        """Issuing a token whose jti is already in the replay cache → 409 IDEMPOTENCY_CONFLICT."""
        import httpx
        from httpx import ASGITransport

        private_key, _ = keypair

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Complete a normal handshake first to get a real nonce/nonce_proof
            nonce_resp = await get_nonce(client, agent_id, assurance="A0")
            nonce_data = nonce_resp.json()
            nonce_proof = sign_nonce_proof(private_key, nonce_data["nonce"], agent_id)

            # Pre-populate the replay cache with every possible jti
            # by poisoning the store's replay cache with a wildcard.
            # Instead, we inject the future jti by issuing the token ourselves
            # and inserting it into the cache before the route does.
            #
            # The simpler approach: issue the session token via the route normally,
            # then reset the nonce to "used=False" and try again — but the nonce
            # is marked used so we can't reuse it.
            #
            # The real approach: manipulate the replay cache directly.
            # Issue a real token outside the route, get its jti, add to cache.
            config = app.state.config
            test_token = issue_session_token(
                private_key=config.private_key,
                subject=agent_id,
                issuer=config.issuer,
                audience=config.audience,
                assurance_level="A0",
                scopes=["tasks.read"],
                risk_ceiling="low",
                ttl_seconds=config.token_ttl_seconds,
            )

            import jwt as pyjwt
            decoded = pyjwt.decode(
                test_token,
                options={"verify_signature": False, "verify_exp": False},
                algorithms=["EdDSA"],
            )
            future_jti = decoded["jti"]

            # Pre-populate the replay cache with this jti
            store = app.state.store
            await store.add_to_replay_cache(future_jti)

            # Now we need the route to issue a token that happens to produce this jti.
            # That's not feasible to control directly, so instead we mock the
            # issue_session_token to return our pre-cached token.
            import unittest.mock as mock

            with mock.patch(
                "aas_ref.provider.routes.token.issue_session_token",
                return_value=test_token,
            ):
                token_resp = await client.post(
                    "/v1/auth/token",
                    json={
                        "nonce_id": nonce_data["nonce_id"],
                        "nonce_proof": nonce_proof,
                        "transcript_digest": None,
                    },
                )

            assert token_resp.status_code == 409
            body = token_resp.json()
            assert body.get("error_code") == "IDEMPOTENCY_CONFLICT"

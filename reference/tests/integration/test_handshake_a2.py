"""
Integration tests for A2 handshake (compute_chain + schema_transform + state_traversal).
"""
import pytest
import jwt as pyjwt

from aas_ref.crypto.signing import sign_nonce_proof
from tests.conftest import complete_handshake, get_nonce


class TestA2Handshake:
    async def test_full_a2_handshake(self, client, agent_id, keypair):
        """A2 includes state_traversal challenge and full flow completes."""
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A2")
        assert "access_token" in token_data
        assert token_data["assurance_level"] == "A2"

    async def test_a2_challenge_has_three_types(self, client, agent_id, keypair):
        """Challenge set includes compute_chain + schema_transform + state_traversal."""
        private_key, _ = keypair

        nonce_resp = await get_nonce(client, agent_id, assurance="A2")
        nonce_data = nonce_resp.json()
        nonce_proof = sign_nonce_proof(private_key, nonce_data["nonce"], agent_id)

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
        type_ids = {ch["type_id"] for ch in challenge_data["challenges"]}
        assert "compute_chain" in type_ids
        assert "schema_transform" in type_ids
        assert "state_traversal" in type_ids
        assert len(type_ids) == 3

    async def test_a2_challenge_includes_state_traversal(self, client, agent_id, keypair):
        """Challenge set specifically includes state_traversal (A2-specific)."""
        private_key, _ = keypair

        nonce_resp = await get_nonce(client, agent_id, assurance="A2")
        nonce_data = nonce_resp.json()
        nonce_proof = sign_nonce_proof(private_key, nonce_data["nonce"], agent_id)

        challenge_resp = await client.post(
            "/v1/auth/challenge",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "requested_assurance": "A2",
            },
        )
        challenge_data = challenge_resp.json()
        type_ids = [ch["type_id"] for ch in challenge_data["challenges"]]
        assert "state_traversal" in type_ids

    async def test_a2_token_has_correct_assurance(self, client, agent_id, keypair):
        """Token response has assurance_level = A2."""
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A2")
        assert token_data["assurance_level"] == "A2"

    async def test_a2_token_claims_assurance(self, client, agent_id, keypair):
        """Decoded JWT claims have aas:assurance_level = A2."""
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A2")
        decoded = pyjwt.decode(
            token_data["access_token"],
            options={"verify_signature": False, "verify_exp": False},
            algorithms=["EdDSA"],
        )
        assert decoded["aas:assurance_level"] == "A2"

    async def test_a2_token_has_behavioral_baseline(self, app, agent_id, keypair):
        """A2 token causes a behavioral baseline to be created (session has baseline_id)."""
        import httpx
        from httpx import ASGITransport
        from aas_ref.crypto.signing import sign_nonce_proof
        from aas_ref.agent.solvers.compute_chain import solve as solve_compute
        from aas_ref.agent.solvers.schema_transform import solve as solve_transform
        from aas_ref.agent.solvers.state_traversal import solve as solve_traversal

        SOLVERS = {
            "compute_chain": solve_compute,
            "schema_transform": solve_transform,
            "state_traversal": solve_traversal,
        }

        private_key, _ = keypair

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            token_data = await complete_handshake(client, agent_id, private_key, assurance="A2")

        access_token = token_data["access_token"]
        decoded = pyjwt.decode(
            access_token,
            options={"verify_signature": False, "verify_exp": False},
            algorithms=["EdDSA"],
        )
        jti = decoded["jti"]

        # Verify a baseline was created in the scorer
        scorer = app.state.scorer
        baseline = scorer._baselines.get(jti)
        assert baseline is not None
        assert baseline.baseline_id is not None
        assert len(baseline.baseline_id) > 0

    async def test_a2_token_can_authenticate_api(self, client, agent_id, keypair):
        """A2 token can authenticate an API request."""
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A2")

        resp = await client.get(
            "/v1/tasks",
            headers={"Authorization": f"Bearer {token_data['access_token']}"},
        )
        assert resp.status_code == 200

    async def test_a2_verify_returns_transcript_digest(self, client, agent_id, keypair):
        """Challenge verify for A2 returns a 64-char hex transcript_digest."""
        private_key, _ = keypair

        nonce_resp = await get_nonce(client, agent_id, assurance="A2")
        nonce_data = nonce_resp.json()
        nonce_proof = sign_nonce_proof(private_key, nonce_data["nonce"], agent_id)

        challenge_resp = await client.post(
            "/v1/auth/challenge",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "requested_assurance": "A2",
            },
        )
        challenge_data = challenge_resp.json()

        from aas_ref.agent.solvers.compute_chain import solve as solve_compute
        from aas_ref.agent.solvers.schema_transform import solve as solve_transform
        from aas_ref.agent.solvers.state_traversal import solve as solve_traversal

        SOLVERS = {
            "compute_chain": solve_compute,
            "schema_transform": solve_transform,
            "state_traversal": solve_traversal,
        }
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
        assert isinstance(transcript_digest, str)
        assert len(transcript_digest) == 64
        int(transcript_digest, 16)  # must be valid hex

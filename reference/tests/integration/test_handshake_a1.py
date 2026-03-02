"""
Integration tests for A1 handshake (compute_chain + schema_transform challenges).
"""
import pytest
import jwt as pyjwt

from aas_ref.crypto.signing import sign_nonce_proof
from tests.conftest import complete_handshake, get_nonce


class TestA1Handshake:
    async def test_full_a1_handshake(self, client, agent_id, keypair):
        """Complete A1 handshake: nonce -> challenge -> verify -> token."""
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A1")
        assert "access_token" in token_data
        assert token_data["assurance_level"] == "A1"

    async def test_a1_challenge_request_succeeds(self, client, agent_id, keypair):
        """POST /v1/auth/challenge returns 200 for A1."""
        private_key, _ = keypair

        manifest_resp = await client.get("/.well-known/aas.json")
        etag = manifest_resp.json().get("manifest_etag")

        nonce_resp = await get_nonce(client, agent_id, assurance="A1", etag=etag)
        nonce_data = nonce_resp.json()
        nonce_proof = sign_nonce_proof(private_key, nonce_data["nonce"], agent_id, etag)

        challenge_resp = await client.post(
            "/v1/auth/challenge",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "requested_assurance": "A1",
            },
        )
        assert challenge_resp.status_code == 200

    async def test_a1_challenge_includes_compute_chain(self, client, agent_id, keypair):
        """Challenge set includes a compute_chain challenge."""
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
        type_ids = [ch["type_id"] for ch in challenge_data["challenges"]]
        assert "compute_chain" in type_ids

    async def test_a1_challenge_includes_schema_transform(self, client, agent_id, keypair):
        """Challenge set includes a schema_transform challenge."""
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
        type_ids = [ch["type_id"] for ch in challenge_data["challenges"]]
        assert "schema_transform" in type_ids

    async def test_a1_challenge_has_exactly_two_types(self, client, agent_id, keypair):
        """A1 challenge set has exactly 2 challenges (compute_chain + schema_transform)."""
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
        assert len(challenge_data["challenges"]) == 2

    async def test_a1_challenge_response_has_required_fields(self, client, agent_id, keypair):
        """Challenge response includes challenge_id, challenges, expires_at, binding_hash."""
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
        data = challenge_resp.json()
        assert "challenge_id" in data
        assert "challenges" in data
        assert "expires_at" in data
        assert "binding_hash" in data

    async def test_a1_token_has_correct_assurance(self, client, agent_id, keypair):
        """Token response has assurance_level = A1."""
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A1")
        assert token_data["assurance_level"] == "A1"

    async def test_a1_token_claims_assurance(self, client, agent_id, keypair):
        """Decoded JWT claims include aas:assurance_level = A1."""
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A1")
        decoded = pyjwt.decode(
            token_data["access_token"],
            options={"verify_signature": False, "verify_exp": False},
            algorithms=["EdDSA"],
        )
        assert decoded["aas:assurance_level"] == "A1"

    async def test_a1_transcript_digest_is_hex64(self, client, agent_id, keypair):
        """Transcript digest from verify step is a 64-char hex string."""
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

        from aas_ref.agent.solvers.compute_chain import solve as solve_compute
        from aas_ref.agent.solvers.schema_transform import solve as solve_transform

        SOLVERS = {"compute_chain": solve_compute, "schema_transform": solve_transform}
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
        verify_data = verify_resp.json()
        transcript_digest = verify_data["transcript_digest"]

        assert isinstance(transcript_digest, str)
        assert len(transcript_digest) == 64
        # Must be valid hex
        int(transcript_digest, 16)

    async def test_a1_verify_response_has_verified_true(self, client, agent_id, keypair):
        """Correct challenge responses yield verified=true."""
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

        from aas_ref.agent.solvers.compute_chain import solve as solve_compute
        from aas_ref.agent.solvers.schema_transform import solve as solve_transform

        SOLVERS = {"compute_chain": solve_compute, "schema_transform": solve_transform}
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
        assert verify_resp.json()["verified"] is True

    async def test_a1_token_can_authenticate_api(self, client, agent_id, keypair):
        """A1 token can authenticate an API request."""
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A1")

        resp = await client.get(
            "/v1/tasks",
            headers={"Authorization": f"Bearer {token_data['access_token']}"},
        )
        assert resp.status_code == 200

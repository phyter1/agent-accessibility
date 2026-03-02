"""
Integration tests for A0 handshake (no challenge required).
"""
import pytest
import jwt as pyjwt

from tests.conftest import complete_handshake, get_nonce


class TestA0Handshake:
    async def test_nonce_request_succeeds(self, client, agent_id):
        """POST /v1/auth/nonce returns 200 with valid nonce."""
        resp = await get_nonce(client, agent_id, assurance="A0")
        assert resp.status_code == 200

    async def test_nonce_response_has_required_fields(self, client, agent_id):
        """Response includes nonce_id, nonce, expires_at, required_proof_format."""
        resp = await get_nonce(client, agent_id, assurance="A0")
        data = resp.json()
        assert "nonce_id" in data
        assert "nonce" in data
        assert "expires_at" in data
        assert "required_proof_format" in data

    async def test_nonce_id_is_uuid_format(self, client, agent_id):
        """nonce_id is a non-empty string."""
        resp = await get_nonce(client, agent_id, assurance="A0")
        data = resp.json()
        nonce_id = data["nonce_id"]
        assert isinstance(nonce_id, str)
        assert len(nonce_id) > 0

    async def test_nonce_value_is_unique_per_request(self, client, agent_id):
        """Each nonce request produces a distinct nonce value."""
        resp1 = await get_nonce(client, agent_id, assurance="A0")
        resp2 = await get_nonce(client, agent_id, assurance="A0")
        assert resp1.json()["nonce"] != resp2.json()["nonce"]
        assert resp1.json()["nonce_id"] != resp2.json()["nonce_id"]

    async def test_a0_token_without_challenge(self, client, agent_id, keypair):
        """A0 skips challenge entirely and goes straight from nonce to token."""
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A0")
        assert "access_token" in token_data
        assert token_data["access_token"] is not None

    async def test_a0_token_has_correct_assurance(self, client, agent_id, keypair):
        """Token claims include aas:assurance_level = A0."""
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A0")
        assert token_data["assurance_level"] == "A0"

    async def test_a0_token_is_valid_jwt(self, client, agent_id, keypair):
        """The access_token can be decoded as a valid JWT."""
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A0")
        access_token = token_data["access_token"]

        decoded = pyjwt.decode(
            access_token,
            options={"verify_signature": False, "verify_exp": False},
            algorithms=["EdDSA"],
        )
        assert "sub" in decoded
        assert "jti" in decoded
        assert "exp" in decoded
        assert "aas:assurance_level" in decoded

    async def test_a0_token_subject_matches_agent_id(self, client, agent_id, keypair):
        """Token subject matches the requesting agent_id."""
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A0")
        decoded = pyjwt.decode(
            token_data["access_token"],
            options={"verify_signature": False, "verify_exp": False},
            algorithms=["EdDSA"],
        )
        assert decoded["sub"] == agent_id

    async def test_a0_token_scopes_in_response(self, client, agent_id, keypair):
        """Token response includes the granted scopes."""
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A0")
        assert "scopes" in token_data
        assert isinstance(token_data["scopes"], list)

    async def test_a0_token_expires_in_is_positive(self, client, agent_id, keypair):
        """expires_in is a positive integer."""
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A0")
        assert token_data["expires_in"] > 0

    async def test_a0_token_type_is_bearer(self, client, agent_id, keypair):
        """token_type is Bearer."""
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A0")
        assert token_data["token_type"] == "Bearer"

    async def test_a0_token_authenticates_api_request(self, client, agent_id, keypair):
        """A0 token can be used to authenticate an API request."""
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A0")

        resp = await client.get(
            "/v1/tasks",
            headers={"Authorization": f"Bearer {token_data['access_token']}"},
        )
        assert resp.status_code == 200

"""
Integration tests for token revocation.
"""
import pytest
import jwt as pyjwt

from tests.conftest import complete_handshake


class TestRevocation:
    async def _get_token_and_jti(self, client, agent_id, keypair):
        """Helper: complete A0 handshake and return (access_token, jti)."""
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A0")
        access_token = token_data["access_token"]
        decoded = pyjwt.decode(
            access_token,
            options={"verify_signature": False, "verify_exp": False},
            algorithms=["EdDSA"],
        )
        return access_token, decoded["jti"]

    async def test_revoke_valid_token(self, client, agent_id, keypair):
        """Revoking a valid token returns 204."""
        access_token, jti = await self._get_token_and_jti(client, agent_id, keypair)

        resp = await client.post(
            "/v1/auth/revoke",
            json={"jti": jti},
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert resp.status_code == 204

    async def test_revoked_token_rejected(self, client, agent_id, keypair):
        """Using a revoked token returns AUTHENTICATION_FAILED."""
        private_key, _ = keypair
        access_token, jti = await self._get_token_and_jti(client, agent_id, keypair)

        # Revoke it
        revoke_resp = await client.post(
            "/v1/auth/revoke",
            json={"jti": jti},
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert revoke_resp.status_code == 204

        # Try to use revoked token
        tasks_resp = await client.get(
            "/v1/tasks",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert tasks_resp.status_code == 401
        body = tasks_resp.json()
        assert body.get("error_code") == "AUTHENTICATION_FAILED"

    async def test_revoke_already_revoked(self, client, agent_id, keypair):
        """Re-revoking an already-revoked token returns 409."""
        private_key, _ = keypair

        # Issue a new token and revoke it
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A0")
        access_token = token_data["access_token"]
        decoded = pyjwt.decode(
            access_token,
            options={"verify_signature": False, "verify_exp": False},
            algorithms=["EdDSA"],
        )
        jti = decoded["jti"]

        # First revoke
        first_resp = await client.post(
            "/v1/auth/revoke",
            json={"jti": jti},
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert first_resp.status_code == 204

        # Second revoke — needs a valid token to pass Bearer auth, but the session is revoked.
        # Use a different session's token for the Authorization header.
        second_token_data = await complete_handshake(
            client, "agent://other-agent/v1", private_key, assurance="A0"
        )
        second_access_token = second_token_data["access_token"]

        second_resp = await client.post(
            "/v1/auth/revoke",
            json={"jti": jti},
            headers={"Authorization": f"Bearer {second_access_token}"},
        )
        assert second_resp.status_code == 409
        body = second_resp.json()
        assert body.get("error_code") == "CONFLICT"

    async def test_revoke_unknown_jti(self, client, agent_id, keypair):
        """Revoking an unknown jti returns 404."""
        # Need a valid token to pass auth
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A0")
        access_token = token_data["access_token"]

        resp = await client.post(
            "/v1/auth/revoke",
            json={"jti": "00000000-0000-0000-0000-000000000000"},
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert resp.status_code == 404
        body = resp.json()
        assert body.get("error_code") == "RESOURCE_NOT_FOUND"

    async def test_revoke_missing_jti_returns_error(self, client, agent_id, keypair):
        """Revoke request without jti field returns an error."""
        private_key, _ = keypair
        token_data = await complete_handshake(client, agent_id, private_key, assurance="A0")
        access_token = token_data["access_token"]

        resp = await client.post(
            "/v1/auth/revoke",
            json={},
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert resp.status_code in (400, 422)

    async def test_multiple_tokens_independent_revocation(self, client, agent_id, keypair):
        """Revoking one token does not affect other valid tokens."""
        private_key, _ = keypair

        # Issue two separate tokens
        token_data_1 = await complete_handshake(client, agent_id, private_key, assurance="A0")
        token_data_2 = await complete_handshake(
            client, "agent://other-agent/v1", private_key, assurance="A0"
        )

        access_token_1 = token_data_1["access_token"]
        access_token_2 = token_data_2["access_token"]

        decoded_1 = pyjwt.decode(
            access_token_1,
            options={"verify_signature": False, "verify_exp": False},
            algorithms=["EdDSA"],
        )
        jti_1 = decoded_1["jti"]

        # Revoke only token 1
        revoke_resp = await client.post(
            "/v1/auth/revoke",
            json={"jti": jti_1},
            headers={"Authorization": f"Bearer {access_token_1}"},
        )
        assert revoke_resp.status_code == 204

        # Token 2 should still work
        tasks_resp = await client.get(
            "/v1/tasks",
            headers={"Authorization": f"Bearer {access_token_2}"},
        )
        assert tasks_resp.status_code == 200

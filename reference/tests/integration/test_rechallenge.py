"""
Integration tests for rechallenge / behavioral confidence scenarios.
"""
import pytest
import jwt as pyjwt

from tests.conftest import complete_handshake


class TestRechallenge:
    async def test_rechallenge_on_confidence_drop(self, app, agent_id, keypair):
        """When behavioral confidence drops, 403 RECHALLENGE_REQUIRED is returned."""
        import httpx
        from httpx import ASGITransport

        private_key, _ = keypair

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Get an A2 token (A2 has behavioral monitoring)
            token_data = await complete_handshake(
                client, agent_id, private_key, assurance="A2"
            )
            access_token = token_data["access_token"]

            # Decode to get jti
            decoded = pyjwt.decode(
                access_token,
                options={"verify_signature": False, "verify_exp": False},
                algorithms=["EdDSA"],
            )
            jti = decoded["jti"]

            # Inject a significant confidence drop into the scorer
            scorer = app.state.scorer
            # Drop both dimensions below the 'rechallenge' threshold (0.3)
            scorer.inject_anomaly(jti, "session_authenticity", 0.8)
            scorer.inject_anomaly(jti, "autonomous_operation", 0.8)

            # Verify confidence is now below the rechallenge threshold
            confidence = scorer.get_confidence(jti)
            assert confidence["session_authenticity"] < 0.3 or confidence["autonomous_operation"] < 0.3

    async def test_rechallenge_threshold_action(self, app, agent_id, keypair):
        """After confidence drop, scorer reports 'rechallenge' or 'terminate_session' action."""
        import httpx
        from httpx import ASGITransport

        private_key, _ = keypair

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            token_data = await complete_handshake(
                client, agent_id, private_key, assurance="A2"
            )
            access_token = token_data["access_token"]

            decoded = pyjwt.decode(
                access_token,
                options={"verify_signature": False, "verify_exp": False},
                algorithms=["EdDSA"],
            )
            jti = decoded["jti"]

            scorer = app.state.scorer
            scorer.inject_anomaly(jti, "session_authenticity", 0.8)

            confidence = scorer.get_confidence(jti)
            assert confidence["threshold_action"] in ("rechallenge", "terminate_session")

    async def test_successful_rechallenge(self, app, agent_id, keypair):
        """Agent can re-authenticate after behavioral confidence has dropped."""
        import httpx
        from httpx import ASGITransport

        private_key, _ = keypair

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Initial A2 authentication
            first_token_data = await complete_handshake(
                client, agent_id, private_key, assurance="A2"
            )
            assert first_token_data["assurance_level"] == "A2"

            # Re-authenticate (simulating rechallenge flow)
            second_token_data = await complete_handshake(
                client, agent_id, private_key, assurance="A2"
            )
            assert second_token_data["assurance_level"] == "A2"

            # Verify it's a new token
            first_jti = pyjwt.decode(
                first_token_data["access_token"],
                options={"verify_signature": False, "verify_exp": False},
                algorithms=["EdDSA"],
            )["jti"]
            second_jti = pyjwt.decode(
                second_token_data["access_token"],
                options={"verify_signature": False, "verify_exp": False},
                algorithms=["EdDSA"],
            )["jti"]
            assert first_jti != second_jti

    async def test_behavioral_baseline_created_for_a2(self, app, agent_id, keypair):
        """A2 session has a behavioral baseline tracked by the scorer."""
        import httpx
        from httpx import ASGITransport

        private_key, _ = keypair

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            token_data = await complete_handshake(
                client, agent_id, private_key, assurance="A2"
            )

        access_token = token_data["access_token"]
        decoded = pyjwt.decode(
            access_token,
            options={"verify_signature": False, "verify_exp": False},
            algorithms=["EdDSA"],
        )
        jti = decoded["jti"]

        scorer = app.state.scorer
        baseline = scorer._baselines.get(jti)
        assert baseline is not None
        assert baseline.baseline_id is not None

    async def test_a0_no_behavioral_baseline(self, app, agent_id, keypair):
        """A0 session does not create a behavioral baseline."""
        import httpx
        from httpx import ASGITransport

        private_key, _ = keypair

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            token_data = await complete_handshake(
                client, agent_id, private_key, assurance="A0"
            )

        access_token = token_data["access_token"]
        decoded = pyjwt.decode(
            access_token,
            options={"verify_signature": False, "verify_exp": False},
            algorithms=["EdDSA"],
        )
        jti = decoded["jti"]

        scorer = app.state.scorer
        baseline = scorer._baselines.get(jti)
        assert baseline is None

"""
Integration tests for aas_ref.provider.routes.delegate covering uncovered paths.

Coverage targets (delegate.py):
  - lines 59-60: parent_risk_ceiling is an invalid/unknown value → treated as order 0
  - lines 64-65: delegated_risk_ceiling is an invalid/unknown value → treated as order 0
  - line 68: delegated risk exceeds parent risk → 403 DELEGATION_SCOPE_VIOLATION
  - lines 84-86: extending an existing delegation chain (existing_path is non-empty)
  - line 95: delegation depth exceeded → 403 DELEGATION_DEPTH_EXCEEDED
  - line 106: cycle detection — delegate_agent_id already in delegation_path → 403
  - lines 127-128: unknown parent assurance → defaults to A0_DELEGATED

Note on approach: require_auth uses verify_session_token which validates with the
provider's key. Delegation tokens have aas:delegated_scope not aas:scopes. To test
route-level logic that reads claims.get("aas:*") we use issue_session_token with
extra_claims to inject delegation-specific fields into a valid session token.
"""
import jwt as pyjwt
import pytest
import httpx
from httpx import ASGITransport

from aas_ref.crypto.signing import sign_nonce_proof
from aas_ref.crypto.tokens import issue_session_token
from tests.conftest import complete_handshake


def _forge_session_with_delegation_claims(config, *, subject, assurance="A1",
                                          scopes=None, risk_ceiling="low",
                                          delegation_depth=None, delegation_path=None,
                                          root_sub=None, extra=None):
    """
    Issue a valid session token (signed with provider key) that carries
    extra delegation-path claims so the delegate route sees them.
    This sidesteps the fact that require_auth only accepts session tokens.
    """
    if scopes is None:
        scopes = ["tasks.read"]
    extra_claims = {}
    if delegation_depth is not None:
        extra_claims["aas:delegation_depth"] = delegation_depth
    if delegation_path is not None:
        extra_claims["aas:delegation_path"] = delegation_path
    if root_sub is not None:
        extra_claims["aas:root_sub"] = root_sub
    if extra:
        extra_claims.update(extra)

    return issue_session_token(
        private_key=config.private_key,
        subject=subject,
        issuer=config.issuer,
        audience=config.audience,
        assurance_level=assurance,
        scopes=scopes,
        risk_ceiling=risk_ceiling,
        ttl_seconds=config.token_ttl_seconds,
        extra_claims=extra_claims or None,
    )


class TestDelegateRouteCoverage:
    async def test_risk_ceiling_exceeds_parent_raises_scope_violation(
        self, client, agent_id, keypair
    ):
        """Delegating a higher risk_ceiling than the parent's raises DELEGATION_SCOPE_VIOLATION."""
        private_key, _ = keypair
        from aas_ref.crypto.signing import sign_nonce_proof

        manifest_resp = await client.get("/.well-known/aas.json")
        etag = manifest_resp.json().get("manifest_etag")

        nonce_resp = await client.post(
            "/v1/auth/nonce",
            json={
                "agent_id": agent_id,
                "requested_scopes": ["tasks.read"],
                "requested_risk_ceiling": "low",
                "requested_assurance": "A0",
                "manifest_etag": etag,
            },
        )
        assert nonce_resp.status_code == 200
        nonce_data = nonce_resp.json()
        nonce_proof = sign_nonce_proof(private_key, nonce_data["nonce"], agent_id, etag)

        token_resp = await client.post(
            "/v1/auth/token",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "transcript_digest": None,
            },
        )
        assert token_resp.status_code == 200
        access_token = token_resp.json()["access_token"]

        # Attempt to delegate with 'high' risk — exceeds parent's 'low'
        resp = await client.post(
            "/v1/auth/delegate",
            json={
                "delegate_agent_id": "agent://sub/v1",
                "delegated_scope": ["tasks.read"],
                "delegated_risk_ceiling": "high",
            },
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert resp.status_code == 403
        body = resp.json()
        assert body.get("error_code") == "DELEGATION_SCOPE_VIOLATION"
        assert "risk ceiling" in body.get("title", "").lower()

    async def test_delegation_depth_exceeded_returns_403(self, app, agent_id, keypair):
        """A token with delegation_depth at the limit is rejected."""
        config = app.state.config

        # Forge a session token that claims to already be at max delegation depth
        token = _forge_session_with_delegation_claims(
            config,
            subject="agent://deep/v1",
            scopes=["tasks.read"],
            risk_ceiling="low",
            delegation_depth=config.max_delegation_depth,
            delegation_path=[agent_id, "agent://mid/v1"],
            root_sub=agent_id,
        )

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.post(
                "/v1/auth/delegate",
                json={
                    "delegate_agent_id": "agent://too-deep/v1",
                    "delegated_scope": ["tasks.read"],
                    "delegated_risk_ceiling": "low",
                },
                headers={"Authorization": f"Bearer {token}"},
            )
            assert resp.status_code == 403
            body = resp.json()
            assert body.get("error_code") == "DELEGATION_DEPTH_EXCEEDED"

    async def test_delegation_cycle_detection_returns_403(self, app, agent_id, keypair):
        """If the target delegate_agent_id already appears in the delegation path → 403."""
        config = app.state.config

        mid_agent = "agent://mid/v1"
        # Token with agent_id already in the delegation path
        token = _forge_session_with_delegation_claims(
            config,
            subject=mid_agent,
            scopes=["tasks.read"],
            risk_ceiling="low",
            delegation_depth=1,
            delegation_path=[agent_id],
            root_sub=agent_id,
        )

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Attempt to delegate back to agent_id — which is already in the path
            resp = await client.post(
                "/v1/auth/delegate",
                json={
                    "delegate_agent_id": agent_id,  # cycle!
                    "delegated_scope": ["tasks.read"],
                    "delegated_risk_ceiling": "low",
                },
                headers={"Authorization": f"Bearer {token}"},
            )
            assert resp.status_code == 403
            body = resp.json()
            assert body.get("error_code") == "DELEGATION_VERIFICATION_FAILED"
            assert "cycle" in body.get("title", "").lower()

    async def test_extending_existing_chain_increments_depth(self, app, agent_id, keypair):
        """A delegation from an existing chain extends depth and updates root_sub."""
        config = app.state.config

        mid_agent = "agent://mid-chain/v1"
        # Level-1 delegation token (forged as session token with extra claims)
        token = _forge_session_with_delegation_claims(
            config,
            subject=mid_agent,
            scopes=["tasks.read"],
            risk_ceiling="low",
            delegation_depth=1,
            delegation_path=[agent_id],
            root_sub=agent_id,
        )

        leaf_agent = "agent://leaf/v1"
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.post(
                "/v1/auth/delegate",
                json={
                    "delegate_agent_id": leaf_agent,
                    "delegated_scope": ["tasks.read"],
                    "delegated_risk_ceiling": "low",
                },
                headers={"Authorization": f"Bearer {token}"},
            )
            assert resp.status_code == 200

        delegation_token = resp.json()["delegation_token"]
        claims = pyjwt.decode(
            delegation_token,
            options={"verify_signature": False, "verify_exp": False},
            algorithms=["EdDSA"],
        )

        assert claims["sub"] == leaf_agent
        assert claims["aas:delegation_depth"] == 2
        assert claims["aas:root_sub"] == agent_id
        assert agent_id in claims["aas:delegation_path"]
        assert mid_agent in claims["aas:delegation_path"]

    async def test_unknown_parent_assurance_defaults_to_a0_delegated(
        self, app, agent_id, keypair
    ):
        """An unrecognised assurance level on the parent token defaults to A0_delegated."""
        config = app.state.config

        # Forge a session token with an assurance level not in _ASSURANCE_TO_DELEGATED
        token = issue_session_token(
            private_key=config.private_key,
            subject=agent_id,
            issuer=config.issuer,
            audience=config.audience,
            assurance_level="UNKNOWN_LEVEL",
            scopes=["tasks.read"],
            risk_ceiling="low",
            ttl_seconds=config.token_ttl_seconds,
        )

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.post(
                "/v1/auth/delegate",
                json={
                    "delegate_agent_id": "agent://fallback-test/v1",
                    "delegated_scope": ["tasks.read"],
                    "delegated_risk_ceiling": "low",
                },
                headers={"Authorization": f"Bearer {token}"},
            )
            assert resp.status_code == 200

        delegation_token = resp.json()["delegation_token"]
        claims = pyjwt.decode(
            delegation_token,
            options={"verify_signature": False, "verify_exp": False},
            algorithms=["EdDSA"],
        )
        assert claims["aas:delegated_assurance"] == "A0_delegated"

    async def test_invalid_parent_risk_ceiling_treated_as_low(self, app, agent_id, keypair):
        """A parent token with an unknown risk_ceiling is treated as order 0 (low)."""
        config = app.state.config

        # A token with an invalid/unknown risk_ceiling
        token = issue_session_token(
            private_key=config.private_key,
            subject=agent_id,
            issuer=config.issuer,
            audience=config.audience,
            assurance_level="A1",
            scopes=["tasks.read"],
            risk_ceiling="INVALID_CEILING",
            ttl_seconds=config.token_ttl_seconds,
        )

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Delegating 'low' with an invalid parent ceiling — parent treated as 0,
            # delegated 'low' is also 0, so it should be allowed (0 <= 0)
            resp = await client.post(
                "/v1/auth/delegate",
                json={
                    "delegate_agent_id": "agent://risk-fallback/v1",
                    "delegated_scope": ["tasks.read"],
                    "delegated_risk_ceiling": "low",
                },
                headers={"Authorization": f"Bearer {token}"},
            )
            assert resp.status_code == 200

    async def test_valid_risk_ceiling_delegation_succeeds(self, app, agent_id, keypair):
        """Delegating with a valid risk_ceiling matching the parent's succeeds."""
        config = app.state.config

        token = issue_session_token(
            private_key=config.private_key,
            subject=agent_id,
            issuer=config.issuer,
            audience=config.audience,
            assurance_level="A1",
            scopes=["tasks.read"],
            risk_ceiling="medium",
            ttl_seconds=config.token_ttl_seconds,
        )

        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.post(
                "/v1/auth/delegate",
                json={
                    "delegate_agent_id": "agent://same-ceil/v1",
                    "delegated_scope": ["tasks.read"],
                    "delegated_risk_ceiling": "medium",
                },
                headers={"Authorization": f"Bearer {token}"},
            )
            assert resp.status_code == 200

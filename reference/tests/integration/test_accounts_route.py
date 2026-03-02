"""
Integration tests for aas_ref.provider.routes.accounts covering uncovered paths.

Coverage targets (accounts.py):
  - line 45: missing accounts.delete scope → 403 AUTHORIZATION_DENIED
  - lines 62-74: session is None → fallback dummy session used for challenge generation
  - lines 91-92: invalid JSON in proof header → 400
  - line 100: no active micro-challenge stored for jti → 412
  - line 107: session not found when verifying proof → 401
  - line 115: proof fails verification → 403
"""
import json
import time

import httpx
import jwt as pyjwt
import pytest
from httpx import ASGITransport

from aas_ref.crypto.canonicalize import canonical_hash
from aas_ref.crypto.keys import generate_ed25519_keypair
from aas_ref.crypto.signing import sign_nonce_proof
from aas_ref.provider.session.store import SessionStore
from tests.conftest import complete_handshake


async def _get_a2_token_with_scopes(client, agent_id, keypair, scopes: list[str]):
    """Helper: complete A2 handshake with the specified scopes."""
    private_key, _ = keypair

    manifest_resp = await client.get("/.well-known/aas.json")
    etag = manifest_resp.json().get("manifest_etag")

    nonce_resp = await client.post(
        "/v1/auth/nonce",
        json={
            "agent_id": agent_id,
            "requested_scopes": scopes,
            "requested_risk_ceiling": "high",
            "requested_assurance": "A2",
            "manifest_etag": etag,
        },
    )
    assert nonce_resp.status_code == 200
    nonce_data = nonce_resp.json()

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
        json={"challenge_id": challenge_data["challenge_id"], "responses": responses},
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
    return token_resp.json()["access_token"]


class TestAccountsRouteCoverage:
    async def test_missing_accounts_delete_scope_returns_403(self, client, agent_id, keypair):
        """A2 token without accounts.delete scope is rejected with AUTHORIZATION_DENIED."""
        access_token = await _get_a2_token_with_scopes(
            client, agent_id, keypair,
            scopes=["tasks.read", "tasks.write"],  # no accounts.delete
        )

        resp = await client.delete(
            "/v1/accounts/acct-no-scope",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert resp.status_code == 403
        body = resp.json()
        assert body.get("error_code") == "AUTHORIZATION_DENIED"

    async def test_no_active_micro_challenge_for_jti_returns_412(
        self, app, agent_id, keypair
    ):
        """Submitting a proof when no challenge has been issued for this jti → 412."""
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            access_token = await _get_a2_token_with_scopes(
                client, agent_id, keypair,
                scopes=["tasks.read", "tasks.write", "accounts.delete"],
            )

            # Submit proof directly without first getting a challenge
            proof = {
                "request_id": "some-req",
                "proven_items": {},
                "state_derivation_result": None,
                "binding_signature": "agent_session_binding",
            }
            resp = await client.delete(
                "/v1/accounts/acct-no-challenge",
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "X-AAS-Micro-Challenge-Proof": json.dumps(proof),
                },
            )
            assert resp.status_code == 412
            body = resp.json()
            assert body.get("error_code") == "PRECONDITION_FAILED"

    async def test_invalid_json_proof_header_returns_400(self, client, agent_id, keypair):
        """Non-JSON value in X-AAS-Micro-Challenge-Proof → 400 INVALID_INPUT."""
        access_token = await _get_a2_token_with_scopes(
            client, agent_id, keypair,
            scopes=["tasks.read", "tasks.write", "accounts.delete"],
        )

        resp = await client.delete(
            "/v1/accounts/acct-bad-proof",
            headers={
                "Authorization": f"Bearer {access_token}",
                "X-AAS-Micro-Challenge-Proof": "this is not json {{{{",
            },
        )
        assert resp.status_code == 400
        body = resp.json()
        assert body.get("error_code") == "INVALID_INPUT"

    async def test_wrong_proof_fails_verification(self, app, agent_id, keypair):
        """A proof with wrong hashes is rejected with INVALID_APPROVAL."""
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            access_token = await _get_a2_token_with_scopes(
                client, agent_id, keypair,
                scopes=["tasks.read", "tasks.write", "accounts.delete"],
            )

            # First, get the micro-challenge
            delete_resp = await client.delete(
                "/v1/accounts/acct-wrong-proof",
                headers={"Authorization": f"Bearer {access_token}"},
            )
            assert delete_resp.status_code == 202
            micro_challenge = delete_resp.json()["micro_challenge"]

            # Submit proof with wrong hashes
            proof = {
                "request_id": micro_challenge["request_id"],
                "proven_items": {},
                "state_derivation_result": "definitely-wrong-hash",
                "binding_signature": "agent_session_binding",
            }
            resp = await client.delete(
                "/v1/accounts/acct-wrong-proof",
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "X-AAS-Micro-Challenge-Proof": json.dumps(proof),
                },
            )
            assert resp.status_code == 403
            body = resp.json()
            assert body.get("error_code") == "INVALID_APPROVAL"

    async def test_no_session_record_generates_fallback_challenge(self, app, agent_id, keypair):
        """When the session record doesn't exist in the store, a fallback challenge is issued."""
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            access_token = await _get_a2_token_with_scopes(
                client, agent_id, keypair,
                scopes=["tasks.read", "tasks.write", "accounts.delete"],
            )

            decoded = pyjwt.decode(
                access_token,
                options={"verify_signature": False, "verify_exp": False},
                algorithms=["EdDSA"],
            )
            jti = decoded["jti"]

            # Remove the session from the store to trigger the fallback path
            store: SessionStore = app.state.store
            async with store._lock:
                store._sessions.pop(jti, None)

            # Request without proof — should still return 202 (fallback dummy session)
            resp = await client.delete(
                "/v1/accounts/acct-no-session",
                headers={"Authorization": f"Bearer {access_token}"},
            )
            assert resp.status_code == 202
            body = resp.json()
            assert body["status"] == "micro_challenge_required"
            assert "micro_challenge" in body

    async def test_session_not_found_when_verifying_proof_returns_401(
        self, app, agent_id, keypair
    ):
        """If the session disappears between challenge issuance and proof submission → 401."""
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            access_token = await _get_a2_token_with_scopes(
                client, agent_id, keypair,
                scopes=["tasks.read", "tasks.write", "accounts.delete"],
            )

            decoded = pyjwt.decode(
                access_token,
                options={"verify_signature": False, "verify_exp": False},
                algorithms=["EdDSA"],
            )
            jti = decoded["jti"]

            # Step 1: Get the challenge (session exists)
            delete_resp = await client.delete(
                "/v1/accounts/acct-vanish",
                headers={"Authorization": f"Bearer {access_token}"},
            )
            assert delete_resp.status_code == 202
            micro_challenge = delete_resp.json()["micro_challenge"]

            # Step 2: Remove the session from the store
            store: SessionStore = app.state.store
            async with store._lock:
                store._sessions.pop(jti, None)

            # Step 3: Submit proof — session is now gone
            proof = {
                "request_id": micro_challenge["request_id"],
                "proven_items": {},
                "state_derivation_result": None,
                "binding_signature": "agent_session_binding",
            }
            resp = await client.delete(
                "/v1/accounts/acct-vanish",
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "X-AAS-Micro-Challenge-Proof": json.dumps(proof),
                },
            )
            assert resp.status_code == 401
            body = resp.json()
            assert body.get("error_code") == "AUTHENTICATION_FAILED"

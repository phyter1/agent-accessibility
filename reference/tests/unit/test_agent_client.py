"""
Unit tests for aas_ref.agent.client.AASAgentClient.

Coverage targets:
  - lines 31-32: __aenter__ creates httpx.AsyncClient
  - lines 35-36: __aexit__ closes the client
  - line 67: request() raises RuntimeError when not authenticated
  - line 72: request() merges extra headers
  - lines 78-87: RECHALLENGE_REQUIRED 403 triggers re-auth and retry
  - lines 91-98: 202 micro-challenge triggers proof and retry
  - lines 109-119: delegate() sends POST and returns JSON
  - line 124: revoke() skips if session is None
"""
import json
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from aas_ref.agent.client import AASAgentClient
from aas_ref.agent.session import AgentSession


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_client(**kwargs) -> AASAgentClient:
    defaults = dict(
        base_url="http://test",
        agent_id="agent://unit-test/v1",
        private_key=None,
    )
    defaults.update(kwargs)
    return AASAgentClient(**defaults)


def _fake_session(
    token: str = "tok",
    assurance: str = "A1",
    scopes: list | None = None,
) -> AgentSession:
    return AgentSession({
        "access_token": token,
        "assurance_level": assurance,
        "scopes": scopes or ["tasks.read"],
        "expires_in": 900,
    })


def _httpx_response(status: int, body: dict | None = None) -> MagicMock:
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = status
    resp.json.return_value = body or {}
    return resp


# ---------------------------------------------------------------------------
# Context manager
# ---------------------------------------------------------------------------

class TestContextManager:
    async def test_aenter_assigns_async_client(self):
        client = _make_client()
        async with client as c:
            assert c is client
            assert isinstance(client._client, httpx.AsyncClient)

    async def test_aexit_closes_client(self):
        client = _make_client()
        mock_inner = AsyncMock(spec=httpx.AsyncClient)
        async with client:
            # Replace the real client with a mock after __aenter__ created it
            client._client = mock_inner

        mock_inner.aclose.assert_awaited_once()

    async def test_aexit_with_none_client_does_not_raise(self):
        client = _make_client()
        # Force _client to None — __aexit__ must guard
        client._client = None
        await client.__aexit__(None, None, None)  # must not raise


# ---------------------------------------------------------------------------
# request() — unauthenticated guard
# ---------------------------------------------------------------------------

class TestRequestGuard:
    async def test_raises_when_session_is_none(self):
        client = _make_client()
        client._client = AsyncMock(spec=httpx.AsyncClient)
        client.session = None

        with pytest.raises(RuntimeError, match="Not authenticated"):
            await client.request("GET", "/v1/tasks")


# ---------------------------------------------------------------------------
# request() — header merging
# ---------------------------------------------------------------------------

class TestRequestHeaderMerging:
    async def test_extra_headers_are_merged_into_request(self):
        client = _make_client()
        client.session = _fake_session(token="mytoken")

        ok_resp = _httpx_response(200, {"result": "ok"})
        mock_http = AsyncMock(spec=httpx.AsyncClient)
        mock_http.request.return_value = ok_resp
        client._client = mock_http

        await client.request("GET", "/v1/tasks", headers={"X-Custom": "value"})

        _, call_kwargs = mock_http.request.call_args
        sent_headers = call_kwargs["headers"]
        assert "X-Custom" in sent_headers
        assert sent_headers["X-Custom"] == "value"
        assert "Authorization" in sent_headers

    async def test_auth_header_present_without_extra_headers(self):
        client = _make_client()
        client.session = _fake_session(token="baretoken")

        ok_resp = _httpx_response(200, {})
        mock_http = AsyncMock(spec=httpx.AsyncClient)
        mock_http.request.return_value = ok_resp
        client._client = mock_http

        await client.request("GET", "/v1/tasks")

        _, call_kwargs = mock_http.request.call_args
        assert call_kwargs["headers"]["Authorization"] == "Bearer baretoken"


# ---------------------------------------------------------------------------
# request() — RECHALLENGE_REQUIRED handling
# ---------------------------------------------------------------------------

class TestRechallengeHandling:
    async def test_rechallenge_triggers_reauthentication(self):
        client = _make_client()
        initial_session = _fake_session(token="old-tok", assurance="A1", scopes=["tasks.read"])
        client.session = initial_session

        rechallenge_resp = _httpx_response(
            403, {"error_code": "RECHALLENGE_REQUIRED", "title": "re-auth needed"}
        )
        ok_resp = _httpx_response(200, {"data": "success"})

        mock_http = AsyncMock(spec=httpx.AsyncClient)
        mock_http.request.side_effect = [rechallenge_resp, ok_resp]
        client._client = mock_http

        new_session = _fake_session(token="new-tok")
        client.authenticate = AsyncMock(return_value=new_session)

        result = await client.request("GET", "/v1/tasks")

        client.authenticate.assert_awaited_once_with("A1", ["tasks.read"])
        assert mock_http.request.call_count == 2
        assert result.status_code == 200

    async def test_non_rechallenge_403_not_retried(self):
        client = _make_client()
        client.session = _fake_session()

        forbidden_resp = _httpx_response(
            403, {"error_code": "AUTHORIZATION_DENIED"}
        )
        mock_http = AsyncMock(spec=httpx.AsyncClient)
        mock_http.request.return_value = forbidden_resp
        client._client = mock_http

        client.authenticate = AsyncMock()

        result = await client.request("GET", "/v1/tasks")

        client.authenticate.assert_not_awaited()
        assert result.status_code == 403

    async def test_rechallenge_uses_current_session_assurance_and_scopes(self):
        client = _make_client()
        client.session = _fake_session(
            assurance="A2", scopes=["tasks.read", "tasks.write"]
        )

        rechallenge_resp = _httpx_response(
            403, {"error_code": "RECHALLENGE_REQUIRED"}
        )
        ok_resp = _httpx_response(200, {})

        mock_http = AsyncMock(spec=httpx.AsyncClient)
        mock_http.request.side_effect = [rechallenge_resp, ok_resp]
        client._client = mock_http

        new_session = _fake_session(assurance="A2", scopes=["tasks.read", "tasks.write"])
        client.authenticate = AsyncMock(return_value=new_session)

        await client.request("GET", "/v1/resource")

        client.authenticate.assert_awaited_once_with("A2", ["tasks.read", "tasks.write"])


# ---------------------------------------------------------------------------
# request() — micro-challenge 202 handling
# ---------------------------------------------------------------------------

class TestMicroChallengeHandling:
    async def test_202_with_prove_items_triggers_proof(self):
        client = _make_client()
        session = _fake_session(token="tok")
        client.session = session

        micro_body = {
            "request_id": "req-1",
            "prove_items": [],
            "state_derivation": None,
        }
        challenge_resp = _httpx_response(202, micro_body)
        ok_resp = _httpx_response(204, {})

        mock_http = AsyncMock(spec=httpx.AsyncClient)
        mock_http.request.side_effect = [challenge_resp, ok_resp]
        client._client = mock_http

        result = await client.request("DELETE", "/v1/accounts/x")

        assert mock_http.request.call_count == 2
        # Second call must include the proof header
        second_call_kwargs = mock_http.request.call_args_list[1][1]
        assert "X-AAS-Micro-Challenge-Proof" in second_call_kwargs["headers"]

    async def test_proof_header_contains_valid_json(self):
        client = _make_client()
        client.session = _fake_session(token="tok")

        micro_body = {
            "request_id": "req-42",
            "prove_items": [],
        }
        challenge_resp = _httpx_response(202, micro_body)
        ok_resp = _httpx_response(204, {})

        mock_http = AsyncMock(spec=httpx.AsyncClient)
        mock_http.request.side_effect = [challenge_resp, ok_resp]
        client._client = mock_http

        await client.request("DELETE", "/v1/accounts/y")

        second_kwargs = mock_http.request.call_args_list[1][1]
        proof_header = second_kwargs["headers"]["X-AAS-Micro-Challenge-Proof"]
        parsed = json.loads(proof_header)
        assert "request_id" in parsed

    async def test_202_without_prove_items_key_not_treated_as_micro_challenge(self):
        """202 with no 'prove_items' key should not trigger the micro-challenge retry."""
        client = _make_client()
        client.session = _fake_session()

        # 202 body has no prove_items (not a micro-challenge)
        async_resp = _httpx_response(202, {"status": "processing"})
        mock_http = AsyncMock(spec=httpx.AsyncClient)
        mock_http.request.return_value = async_resp
        client._client = mock_http

        result = await client.request("POST", "/v1/tasks")

        # Only one call — no retry
        assert mock_http.request.call_count == 1
        assert result.status_code == 202


# ---------------------------------------------------------------------------
# delegate()
# ---------------------------------------------------------------------------

class TestDelegate:
    async def test_delegate_sends_post_with_correct_payload(self):
        client = _make_client()
        client.session = _fake_session()

        ok_resp = _httpx_response(200, {"delegation_token": "del.tok", "expires_in": 900})
        ok_resp.raise_for_status = MagicMock()

        mock_http = AsyncMock(spec=httpx.AsyncClient)
        mock_http.request.return_value = ok_resp
        client._client = mock_http

        result = await client.delegate(
            delegate_agent_id="agent://sub/v1",
            scope=["tasks.read"],
            risk_ceiling="low",
        )

        assert result["delegation_token"] == "del.tok"
        assert result["expires_in"] == 900

        # Verify the POST was sent to the delegation endpoint
        call_args = mock_http.request.call_args
        assert call_args[0][0] == "POST"
        assert call_args[0][1].endswith("/v1/auth/delegate")

    async def test_delegate_json_body_contains_required_fields(self):
        client = _make_client()
        client.session = _fake_session()

        ok_resp = _httpx_response(200, {"delegation_token": "t", "expires_in": 1})
        ok_resp.raise_for_status = MagicMock()

        mock_http = AsyncMock(spec=httpx.AsyncClient)
        mock_http.request.return_value = ok_resp
        client._client = mock_http

        await client.delegate("agent://worker/v1", ["tasks.read"], "medium")

        call_kwargs = mock_http.request.call_args[1]
        body = call_kwargs["json"]
        assert body["delegate_agent_id"] == "agent://worker/v1"
        assert body["delegated_scope"] == ["tasks.read"]
        assert body["delegated_risk_ceiling"] == "medium"

    async def test_delegate_raises_on_error_status(self):
        client = _make_client()
        client.session = _fake_session()

        err_resp = MagicMock(spec=httpx.Response)
        err_resp.status_code = 403
        err_resp.json.return_value = {"error_code": "DELEGATION_SCOPE_VIOLATION"}
        err_resp.raise_for_status.side_effect = httpx.HTTPStatusError(
            "403", request=MagicMock(), response=err_resp
        )

        mock_http = AsyncMock(spec=httpx.AsyncClient)
        mock_http.request.return_value = err_resp
        client._client = mock_http

        with pytest.raises(httpx.HTTPStatusError):
            await client.delegate("agent://sub/v1", ["accounts.delete"], "high")


# ---------------------------------------------------------------------------
# revoke()
# ---------------------------------------------------------------------------

class TestRevoke:
    async def test_revoke_is_noop_when_session_is_none(self):
        client = _make_client()
        client.session = None

        mock_http = AsyncMock(spec=httpx.AsyncClient)
        client._client = mock_http

        await client.revoke()  # must not raise or call anything

        mock_http.post.assert_not_called()

    async def test_revoke_with_session_posts_to_revoke_endpoint(self):
        """revoke() decodes the token to get jti and POSTs to /v1/auth/revoke."""
        import jwt

        from aas_ref.crypto.keys import generate_ed25519_keypair
        from aas_ref.crypto.tokens import issue_session_token

        private_key, _ = generate_ed25519_keypair()
        token_str = issue_session_token(
            private_key=private_key,
            subject="agent://revoke-test/v1",
            issuer="aas-ref",
            audience="http://test",
            assurance_level="A1",
            scopes=["tasks.read"],
            risk_ceiling="low",
            ttl_seconds=900,
        )

        client = _make_client()
        client.session = AgentSession({
            "access_token": token_str,
            "assurance_level": "A1",
            "scopes": ["tasks.read"],
            "expires_in": 900,
        })

        ok_resp = MagicMock(spec=httpx.Response)
        ok_resp.status_code = 204

        mock_http = AsyncMock(spec=httpx.AsyncClient)
        mock_http.post.return_value = ok_resp
        client._client = mock_http

        await client.revoke()

        assert client.session is None
        mock_http.post.assert_awaited_once()
        call_args = mock_http.post.call_args
        assert "/v1/auth/revoke" in call_args[0][0]
        body = call_args[1]["json"]
        assert "jti" in body

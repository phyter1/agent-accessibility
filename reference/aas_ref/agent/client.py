import json

import httpx
import jwt

from .discovery import DiscoveryClient
from .handshake import HandshakeOrchestrator
from .session import AgentSession


class AASAgentClient:
    """
    High-level agent client that orchestrates discovery, auth, and operations.
    Handles RECHALLENGE_REQUIRED and micro-challenges automatically.
    """

    def __init__(
        self,
        base_url: str,
        agent_id: str = "agent://ref-client/v1",
        private_key=None,
    ):
        self.base_url = base_url.rstrip("/")
        self.agent_id = agent_id
        self.discovery = DiscoveryClient(base_url)
        self.handshake = HandshakeOrchestrator(agent_id, private_key)
        self.session: AgentSession | None = None
        self._client: httpx.AsyncClient | None = None

    async def __aenter__(self) -> "AASAgentClient":
        self._client = httpx.AsyncClient()
        return self

    async def __aexit__(self, *args) -> None:
        if self._client:
            await self._client.aclose()

    async def discover(self) -> tuple[dict, dict]:
        """Fetch and cache manifest + wire protocol."""
        return await self.discovery.discover(self._client)

    async def authenticate(
        self,
        assurance: str = "A1",
        scopes: list[str] | None = None,
        risk_ceiling: str = "medium",
    ) -> AgentSession:
        """Complete AXA handshake and establish session."""
        token_resp = await self.handshake.authenticate(
            self._client,
            self.base_url,
            assurance,
            scopes,
            risk_ceiling,
            self.discovery.etag,
        )
        self.session = AgentSession(token_resp)
        return self.session

    async def request(self, method: str, path: str, **kwargs) -> httpx.Response:
        """
        Make authenticated request. Handles:
        - 403 RECHALLENGE_REQUIRED: re-authenticates and retries
        - 202 with micro-challenge: proves session context and retries
        """
        if self.session is None:
            raise RuntimeError("Not authenticated. Call authenticate() first.")

        url = f"{self.base_url}{path}"
        headers = self.session.get_auth_header()
        if "headers" in kwargs:
            headers.update(kwargs.pop("headers"))

        resp = await self._client.request(method, url, headers=headers, **kwargs)

        # Handle RECHALLENGE_REQUIRED
        if resp.status_code == 403:
            body = resp.json()
            if body.get("error_code") == "RECHALLENGE_REQUIRED":
                await self.authenticate(
                    self.session.assurance_level,
                    self.session.scopes,
                )
                headers = self.session.get_auth_header()
                resp = await self._client.request(
                    method, url, headers=headers, **kwargs
                )

        # Handle micro-challenge (202)
        if resp.status_code == 202:
            body = resp.json()
            if "prove_items" in body:
                proof = self.session.prove_micro_challenge(body)
                headers = self.session.get_auth_header()
                headers["X-AAS-Micro-Challenge-Proof"] = json.dumps(proof)
                resp = await self._client.request(
                    method, url, headers=headers, **kwargs
                )

        return resp

    async def delegate(
        self,
        delegate_agent_id: str,
        scope: list[str],
        risk_ceiling: str = "low",
    ) -> dict:
        """Issue a delegation token."""
        resp = await self.request(
            "POST",
            "/v1/auth/delegate",
            json={
                "delegate_agent_id": delegate_agent_id,
                "delegated_scope": scope,
                "delegated_risk_ceiling": risk_ceiling,
            },
        )
        resp.raise_for_status()
        return resp.json()

    async def revoke(self) -> None:
        """Revoke current session."""
        if self.session is None:
            return
        claims = jwt.decode(
            self.session.access_token,
            options={"verify_signature": False},
            algorithms=["EdDSA"],
        )
        await self._client.post(
            f"{self.base_url}/v1/auth/revoke",
            json={"jti": claims["jti"]},
            headers=self.session.get_auth_header(),
        )
        self.session = None

import httpx

from aas_ref.crypto.keys import generate_ed25519_keypair
from aas_ref.crypto.signing import sign_nonce_proof


class HandshakeOrchestrator:
    """Orchestrates the 4-step AXA handshake."""

    def __init__(self, agent_id: str, private_key=None, public_key=None):
        if private_key is None:
            private_key, public_key = generate_ed25519_keypair()
        self.agent_id = agent_id
        self.private_key = private_key
        self.public_key = public_key

    async def authenticate(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        assurance: str = "A1",
        scopes: list[str] | None = None,
        risk_ceiling: str = "medium",
        manifest_etag: str | None = None,
    ) -> dict:
        """
        Complete full AXA handshake. Returns token response.

        Steps:
        1. POST /v1/auth/nonce -> get nonce
        2. POST /v1/auth/challenge -> get challenge set (for A1+)
        3. POST /v1/auth/challenge/verify -> verify solutions (for A1+)
        4. POST /v1/auth/token -> get session token
        """
        # Step 1: Request nonce
        nonce_resp = await client.post(
            f"{base_url}/v1/auth/nonce",
            json={
                "agent_id": self.agent_id,
                "requested_scopes": scopes or ["tasks.read", "tasks.write"],
                "requested_risk_ceiling": risk_ceiling,
                "requested_assurance": assurance,
                "manifest_etag": manifest_etag,
            },
        )
        nonce_resp.raise_for_status()
        nonce_data = nonce_resp.json()

        # Create nonce proof
        nonce_proof = sign_nonce_proof(
            self.private_key, nonce_data["nonce"], self.agent_id, manifest_etag
        )

        transcript_digest = None

        if assurance in ("A1", "A2", "A3"):
            # Step 2: Request challenges
            challenge_resp = await client.post(
                f"{base_url}/v1/auth/challenge",
                json={
                    "nonce_id": nonce_data["nonce_id"],
                    "nonce_proof": nonce_proof,
                    "requested_assurance": assurance,
                },
            )
            challenge_resp.raise_for_status()
            challenge_data = challenge_resp.json()

            # Solve challenges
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

            # Step 3: Verify challenge responses
            verify_resp = await client.post(
                f"{base_url}/v1/auth/challenge/verify",
                json={
                    "challenge_id": challenge_data["challenge_id"],
                    "responses": responses,
                },
            )
            verify_resp.raise_for_status()
            verify_data = verify_resp.json()
            transcript_digest = verify_data.get("transcript_digest")

        # Step 4: Request token
        token_resp = await client.post(
            f"{base_url}/v1/auth/token",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "transcript_digest": transcript_digest,
            },
        )
        token_resp.raise_for_status()
        return token_resp.json()

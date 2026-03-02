from aas_ref.crypto.canonicalize import canonical_hash


class AgentSession:
    """Client-side session state tracking for micro-challenge proofs."""

    def __init__(self, token_response: dict):
        self.access_token = token_response["access_token"]
        self.assurance_level = token_response["assurance_level"]
        self.scopes = token_response["scopes"]
        self.expires_in = token_response["expires_in"]
        self.operations: list[dict] = []

    def record_operation(self, op_id: str, details: dict) -> None:
        """Record an operation for micro-challenge proof."""
        self.operations.append({"op_id": op_id, "details": details})

    def get_auth_header(self) -> dict:
        """Return Authorization header."""
        return {"Authorization": f"Bearer {self.access_token}"}

    def prove_micro_challenge(self, challenge: dict) -> dict:
        """
        Generate proof for a micro-challenge.
        Proves session state by returning operation details.
        """
        proven_items = {}
        for op_id in challenge.get("prove_items", []):
            for op in self.operations:
                if op["op_id"] == op_id:
                    proven_items[op_id] = op["details"]
                    break

        # Compute state derivation if required
        state_result = None
        derivation = challenge.get("state_derivation")
        if derivation:
            state_result = canonical_hash(
                {"operations": [o["op_id"] for o in self.operations]}
            )

        return {
            "request_id": challenge["request_id"],
            "proven_items": proven_items,
            "state_derivation_result": state_result,
            "binding_signature": "agent_session_binding",
        }

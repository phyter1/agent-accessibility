import secrets

from aas_ref.crypto.canonicalize import canonical_hash


class MicroChallengeManager:
    """
    Generates and verifies micro-challenges at high-risk decision points.

    Micro-challenges require the agent to prove it holds genuine session state:
    - prove_items: randomly selected operation IDs from session history
    - state_derivation: a computation over session state
    """

    def generate(self, session: "SessionRecord", min_items: int = 2) -> dict:  # noqa: F821
        """
        Generate a micro-challenge for the given session.

        Returns: {
            "request_id": str,
            "prove_items": [op_id, ...],
            "state_derivation": {"field": str, "operation": "sha256"},
            "session_binding": "sign_with_session_key",
            "time_limit_ms": 2000
        }
        """
        operations = session.operations
        if not operations:
            prove_items = []
        else:
            sample_size = min(len(operations), max(min_items, 2))
            sampled = secrets.SystemRandom().sample(operations, sample_size)
            prove_items = [op.get("op_id", op.get("id", "")) for op in sampled]

        return {
            "request_id": secrets.token_hex(16),
            "prove_items": prove_items,
            "state_derivation": {
                "field": "session_id",
                "operation": "sha256",
            },
            "session_binding": "sign_with_session_key",
            "time_limit_ms": 2000,
        }

    def verify(self, session: "SessionRecord", challenge: dict, proof: dict) -> bool:  # noqa: F821
        """
        Verify a micro-challenge proof.

        proof should contain:
        - proven_items: {op_id: proof_value, ...} - must match actual operation details
        - state_derivation_result: hex hash matching the derivation
        """
        # Build lookup of operations by op_id
        op_lookup: dict[str, dict] = {}
        for op in session.operations:
            op_id = op.get("op_id", op.get("id", ""))
            if op_id:
                op_lookup[op_id] = op

        proven_items: dict = proof.get("proven_items", {})
        prove_items: list = challenge.get("prove_items", [])

        # Verify each required prove_item has a matching proof value
        for op_id in prove_items:
            if op_id not in proven_items:
                return False
            actual_op = op_lookup.get(op_id)
            if actual_op is None:
                return False
            # The proof value must be the canonical hash of the operation
            expected_hash = canonical_hash(actual_op)
            if proven_items[op_id] != expected_hash:
                return False

        # Verify state derivation — always required
        state_derivation = challenge.get("state_derivation")
        state_result = proof.get("state_derivation_result")
        if not state_derivation:
            # Challenge didn't include state_derivation — should not happen
            return False
        if not state_result:
            # Proof didn't include the required derivation result
            return False
        field = state_derivation.get("field", "session_id")
        field_value = getattr(session, field, None)
        if field_value is None:
            return False
        expected_derivation = canonical_hash({"value": field_value})
        if state_result != expected_derivation:
            return False

        return True

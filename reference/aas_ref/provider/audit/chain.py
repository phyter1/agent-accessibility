import uuid
from datetime import datetime, timezone

from aas_ref.crypto.hashing import compute_event_hash


class AuditChain:
    """
    Append-only hash-linked audit event chain.

    event_hash = SHA-256(JCS(event_data) + prev_event_hash)
    Genesis event uses "genesis" as prev_hash.
    """

    def __init__(self):
        self._events: list[dict] = []
        self._prev_hash: str = "genesis"

    def append(
        self,
        actor_type: str,
        actor_id: str,
        event_type: str,
        outcome: str,
        correlation_id: str | None = None,
        operation_id: str | None = None,
        risk_tier: str | None = None,
        decision: str | None = None,
        approver_id: str | None = None,
        details: dict | None = None,
        axa_context: dict | None = None,
    ) -> dict:
        """
        Append an event to the chain.
        Returns the complete event dict with computed hashes.
        """
        event_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()
        corr_id = correlation_id or str(uuid.uuid4())

        # Build the core event data (without hashes) for hash computation
        event_data: dict = {
            "event_id": event_id,
            "timestamp": timestamp,
            "correlation_id": corr_id,
            "actor_type": actor_type,
            "actor_id": actor_id,
            "event_type": event_type,
            "outcome": outcome,
        }

        if operation_id is not None:
            event_data["operation_id"] = operation_id
        if risk_tier is not None:
            event_data["risk_tier"] = risk_tier
        if decision is not None:
            event_data["decision"] = decision
        if approver_id is not None:
            event_data["approver_id"] = approver_id
        if details is not None:
            event_data["details"] = details
        if axa_context is not None:
            event_data["axa_context"] = axa_context

        prev_hash = self._prev_hash
        event_hash = compute_event_hash(event_data, prev_hash)

        full_event = {
            **event_data,
            "prev_event_hash": prev_hash,
            "event_hash": event_hash,
        }

        self._events.append(full_event)
        self._prev_hash = event_hash

        return full_event

    def get_events(self) -> list[dict]:
        """Get all events in the chain."""
        return list(self._events)

    def verify_chain(self) -> bool:
        """Verify the entire chain's hash integrity."""
        prev_hash = "genesis"
        for event in self._events:
            if event.get("prev_event_hash") != prev_hash:
                return False

            # Recompute hash over core event data (without hash fields)
            event_data = {
                k: v
                for k, v in event.items()
                if k not in ("event_hash", "prev_event_hash")
            }
            expected_hash = compute_event_hash(event_data, prev_hash)
            if event.get("event_hash") != expected_hash:
                return False

            prev_hash = event["event_hash"]

        return True

    @property
    def latest_hash(self) -> str:
        """Get the hash of the latest event."""
        return self._prev_hash

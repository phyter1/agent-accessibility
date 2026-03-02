import pytest

from aas_ref.provider.audit.chain import AuditChain


def _make_event(chain: AuditChain, **kwargs) -> dict:
    defaults = {
        "actor_type": "agent",
        "actor_id": "agent-001",
        "event_type": "operation_proposed",
        "outcome": "success",
    }
    defaults.update(kwargs)
    return chain.append(**defaults)


class TestAuditChain:
    def test_genesis_event_has_prev_hash_genesis(self):
        chain = AuditChain()
        event = _make_event(chain)
        assert event["prev_event_hash"] == "genesis"

    def test_second_event_prev_hash_equals_first_event_hash(self):
        chain = AuditChain()
        first = _make_event(chain)
        second = _make_event(chain)
        assert second["prev_event_hash"] == first["event_hash"]

    def test_chain_events_are_linked(self):
        chain = AuditChain()
        events = [_make_event(chain) for _ in range(5)]
        for i in range(1, len(events)):
            assert events[i]["prev_event_hash"] == events[i - 1]["event_hash"]

    def test_verify_chain_passes_on_valid_chain(self):
        chain = AuditChain()
        for _ in range(3):
            _make_event(chain)
        assert chain.verify_chain() is True

    def test_verify_chain_passes_on_empty_chain(self):
        chain = AuditChain()
        assert chain.verify_chain() is True

    def test_verify_chain_passes_on_single_event(self):
        chain = AuditChain()
        _make_event(chain)
        assert chain.verify_chain() is True

    def test_verify_chain_detects_tampered_event_hash(self):
        chain = AuditChain()
        _make_event(chain)
        _make_event(chain)
        # Tamper with the first event's hash
        chain._events[0]["event_hash"] = "a" * 64
        assert chain.verify_chain() is False

    def test_verify_chain_detects_tampered_event_data(self):
        chain = AuditChain()
        _make_event(chain)
        _make_event(chain)
        # Modify a field in the first event without updating its hash
        chain._events[0]["actor_id"] = "tampered-actor"
        assert chain.verify_chain() is False

    def test_verify_chain_detects_tampered_prev_hash(self):
        chain = AuditChain()
        _make_event(chain)
        _make_event(chain)
        chain._events[1]["prev_event_hash"] = "b" * 64
        assert chain.verify_chain() is False

    def test_event_ids_are_unique(self):
        chain = AuditChain()
        events = [_make_event(chain) for _ in range(10)]
        ids = [e["event_id"] for e in events]
        assert len(ids) == len(set(ids))

    def test_event_hashes_are_64_char_hex(self):
        chain = AuditChain()
        event = _make_event(chain)
        assert len(event["event_hash"]) == 64
        assert all(c in "0123456789abcdef" for c in event["event_hash"])

    def test_timestamps_are_present(self):
        chain = AuditChain()
        event = _make_event(chain)
        assert "timestamp" in event
        assert event["timestamp"]  # non-empty

    def test_latest_hash_tracks_most_recent_event(self):
        chain = AuditChain()
        assert chain.latest_hash == "genesis"
        first = _make_event(chain)
        assert chain.latest_hash == first["event_hash"]
        second = _make_event(chain)
        assert chain.latest_hash == second["event_hash"]

    def test_get_events_returns_all_appended_events(self):
        chain = AuditChain()
        count = 4
        for _ in range(count):
            _make_event(chain)
        events = chain.get_events()
        assert len(events) == count

    def test_get_events_returns_copy(self):
        chain = AuditChain()
        _make_event(chain)
        events = chain.get_events()
        events.clear()
        assert len(chain.get_events()) == 1

    def test_optional_fields_included_when_provided(self):
        chain = AuditChain()
        event = chain.append(
            actor_type="service",
            actor_id="svc-001",
            event_type="operation_approved",
            outcome="success",
            operation_id="op_deploy",
            risk_tier="high",
            decision="approved",
            approver_id="human-approver",
            details={"note": "manual approval"},
        )
        assert event["operation_id"] == "op_deploy"
        assert event["risk_tier"] == "high"
        assert event["decision"] == "approved"
        assert event["approver_id"] == "human-approver"
        assert event["details"] == {"note": "manual approval"}

    def test_optional_fields_absent_when_not_provided(self):
        chain = AuditChain()
        event = _make_event(chain)
        assert "operation_id" not in event
        assert "risk_tier" not in event
        assert "decision" not in event
        assert "approver_id" not in event
        assert "details" not in event
        assert "axa_context" not in event

    def test_correlation_id_auto_generated_when_not_provided(self):
        chain = AuditChain()
        event = _make_event(chain)
        assert "correlation_id" in event
        assert len(event["correlation_id"]) > 0

    def test_correlation_id_respected_when_provided(self):
        chain = AuditChain()
        event = chain.append(
            actor_type="agent",
            actor_id="agent-001",
            event_type="operation_proposed",
            outcome="success",
            correlation_id="corr-12345",
        )
        assert event["correlation_id"] == "corr-12345"

    def test_long_chain_verifies_correctly(self):
        chain = AuditChain()
        for i in range(50):
            _make_event(chain, operation_id=f"op_{i:03d}")
        assert chain.verify_chain() is True
        assert len(chain.get_events()) == 50

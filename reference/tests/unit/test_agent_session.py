"""
Unit tests for aas_ref.agent.session.AgentSession.

Coverage targets:
  - line 16: record_operation appends to operations list
  - lines 27-42: prove_micro_challenge — proven_items, state_derivation branch,
    state_derivation absent branch
  - line 18-20: get_auth_header
"""
import pytest

from aas_ref.crypto.canonicalize import canonical_hash
from aas_ref.agent.session import AgentSession


def _make_session(**overrides) -> AgentSession:
    defaults = {
        "access_token": "test.access.token",
        "assurance_level": "A1",
        "scopes": ["tasks.read", "tasks.write"],
        "expires_in": 900,
    }
    defaults.update(overrides)
    return AgentSession(defaults)


class TestAgentSessionInit:
    def test_attributes_set_from_token_response(self):
        session = _make_session()
        assert session.access_token == "test.access.token"
        assert session.assurance_level == "A1"
        assert session.scopes == ["tasks.read", "tasks.write"]
        assert session.expires_in == 900

    def test_operations_starts_empty(self):
        session = _make_session()
        assert session.operations == []


class TestGetAuthHeader:
    def test_returns_bearer_authorization(self):
        session = _make_session(access_token="abc123")
        header = session.get_auth_header()
        assert header == {"Authorization": "Bearer abc123"}

    def test_bearer_prefix_is_present(self):
        session = _make_session(access_token="tok")
        header = session.get_auth_header()
        assert header["Authorization"].startswith("Bearer ")

    def test_token_value_matches_access_token(self):
        session = _make_session(access_token="my-specific-token")
        header = session.get_auth_header()
        assert "my-specific-token" in header["Authorization"]


class TestRecordOperation:
    def test_record_operation_appends_entry(self):
        session = _make_session()
        session.record_operation("op-1", {"key": "val"})
        assert len(session.operations) == 1
        assert session.operations[0] == {"op_id": "op-1", "details": {"key": "val"}}

    def test_record_multiple_operations_preserves_order(self):
        session = _make_session()
        session.record_operation("op-a", {"x": 1})
        session.record_operation("op-b", {"y": 2})
        assert session.operations[0]["op_id"] == "op-a"
        assert session.operations[1]["op_id"] == "op-b"

    def test_record_operation_stores_details_correctly(self):
        session = _make_session()
        details = {"account_id": "acct-99", "action": "delete"}
        session.record_operation("op-xyz", details)
        assert session.operations[0]["details"] == details


class TestProveMicroChallenge:
    def test_returns_request_id_from_challenge(self):
        session = _make_session()
        challenge = {"request_id": "req-abc", "prove_items": []}
        proof = session.prove_micro_challenge(challenge)
        assert proof["request_id"] == "req-abc"

    def test_binding_signature_is_always_present(self):
        session = _make_session()
        challenge = {"request_id": "r", "prove_items": []}
        proof = session.prove_micro_challenge(challenge)
        assert proof["binding_signature"] == "agent_session_binding"

    def test_no_prove_items_yields_empty_proven_items(self):
        session = _make_session()
        challenge = {"request_id": "r", "prove_items": []}
        proof = session.prove_micro_challenge(challenge)
        assert proof["proven_items"] == {}

    def test_state_derivation_absent_yields_none_result(self):
        session = _make_session()
        challenge = {"request_id": "r", "prove_items": []}
        proof = session.prove_micro_challenge(challenge)
        assert proof["state_derivation_result"] is None

    def test_prove_items_matched_from_operations(self):
        session = _make_session()
        session.record_operation("op-1", {"detail": "value"})

        challenge = {"request_id": "r", "prove_items": ["op-1"]}
        proof = session.prove_micro_challenge(challenge)

        assert "op-1" in proof["proven_items"]
        assert proof["proven_items"]["op-1"] == {"detail": "value"}

    def test_unknown_prove_item_not_included(self):
        session = _make_session()
        session.record_operation("op-existing", {"x": 1})

        challenge = {"request_id": "r", "prove_items": ["op-nonexistent"]}
        proof = session.prove_micro_challenge(challenge)

        # op-nonexistent not in our operations — proven_items stays empty
        assert "op-nonexistent" not in proof["proven_items"]

    def test_prove_items_only_matches_correct_op_id(self):
        session = _make_session()
        session.record_operation("op-1", {"detail": "one"})
        session.record_operation("op-2", {"detail": "two"})

        challenge = {"request_id": "r", "prove_items": ["op-2"]}
        proof = session.prove_micro_challenge(challenge)

        assert proof["proven_items"] == {"op-2": {"detail": "two"}}
        assert "op-1" not in proof["proven_items"]

    def test_state_derivation_present_computes_hash(self):
        session = _make_session()
        session.record_operation("op-1", {"detail": "x"})

        challenge = {
            "request_id": "r",
            "prove_items": ["op-1"],
            "state_derivation": {"field": "session_id", "operation": "sha256"},
        }
        proof = session.prove_micro_challenge(challenge)

        # state_derivation is truthy — should compute the canonical hash
        assert proof["state_derivation_result"] is not None
        expected = canonical_hash(
            {"operations": [o["op_id"] for o in session.operations]}
        )
        assert proof["state_derivation_result"] == expected

    def test_state_derivation_hash_reflects_all_operations(self):
        session = _make_session()
        session.record_operation("op-a", {})
        session.record_operation("op-b", {})

        challenge = {
            "request_id": "r",
            "prove_items": [],
            "state_derivation": {"field": "session_id", "operation": "sha256"},
        }
        proof = session.prove_micro_challenge(challenge)

        expected = canonical_hash({"operations": ["op-a", "op-b"]})
        assert proof["state_derivation_result"] == expected

    def test_state_derivation_with_empty_operations_list(self):
        session = _make_session()
        # No operations recorded
        challenge = {
            "request_id": "r",
            "prove_items": [],
            "state_derivation": {"field": "session_id", "operation": "sha256"},
        }
        proof = session.prove_micro_challenge(challenge)

        expected = canonical_hash({"operations": []})
        assert proof["state_derivation_result"] == expected

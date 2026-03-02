"""
Unit tests for aas_ref.provider.session.micro_challenge.MicroChallengeManager.

Coverage targets:
  - lines 31-33: generate() with operations present — sample and build prove_items
  - lines 57-59: verify() op_id lookup with op.get("id") fallback
  - lines 66-74: verify() proven_items validation loop (missing item, missing op, wrong hash)
  - line 83: verify() state_derivation field_value is None → return False
  - line 86: verify() state_derivation result mismatch → return False
"""
import pytest
from unittest.mock import patch, MagicMock

from aas_ref.crypto.canonicalize import canonical_hash
from aas_ref.provider.session.micro_challenge import MicroChallengeManager
from aas_ref.provider.session.store import SessionRecord
import time


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------

def _make_session(operations: list[dict] | None = None, session_id: str = "sess-1") -> SessionRecord:
    return SessionRecord(
        session_id=session_id,
        agent_id="agent://test/v1",
        assurance_level="A2",
        scopes=["tasks.read"],
        risk_ceiling="high",
        created_at=time.time(),
        expires_at=time.time() + 900,
        nonce_id="nonce-1",
        operations=operations or [],
    )


# ---------------------------------------------------------------------------
# generate()
# ---------------------------------------------------------------------------

class TestMicroChallengeManagerGenerate:
    def setup_method(self):
        self.mgr = MicroChallengeManager()

    def test_generate_with_no_operations_returns_empty_prove_items(self):
        session = _make_session(operations=[])
        challenge = self.mgr.generate(session)
        assert challenge["prove_items"] == []

    def test_generate_returns_required_keys(self):
        session = _make_session()
        challenge = self.mgr.generate(session)
        assert "request_id" in challenge
        assert "prove_items" in challenge
        assert "state_derivation" in challenge
        assert "session_binding" in challenge
        assert "time_limit_ms" in challenge

    def test_generate_request_id_is_32_hex_chars(self):
        session = _make_session()
        challenge = self.mgr.generate(session)
        rid = challenge["request_id"]
        assert len(rid) == 32
        int(rid, 16)  # must be valid hex

    def test_generate_with_operations_samples_prove_items(self):
        ops = [
            {"op_id": "op-1", "detail": "a"},
            {"op_id": "op-2", "detail": "b"},
            {"op_id": "op-3", "detail": "c"},
        ]
        session = _make_session(operations=ops)
        challenge = self.mgr.generate(session)
        # Should have sampled at least 2 items from the 3 ops
        assert len(challenge["prove_items"]) >= 2
        all_ids = {"op-1", "op-2", "op-3"}
        for pid in challenge["prove_items"]:
            assert pid in all_ids

    def test_generate_with_single_operation_still_produces_prove_items(self):
        ops = [{"op_id": "only-op", "detail": "x"}]
        session = _make_session(operations=ops)
        challenge = self.mgr.generate(session)
        # min(1, max(2, 2)) = 1 item sampled — but secrets.sample clamps to len
        assert "only-op" in challenge["prove_items"]

    def test_generate_uses_op_id_key(self):
        ops = [{"op_id": "explicit-id", "x": 1}, {"op_id": "explicit-id-2", "y": 2}]
        session = _make_session(operations=ops)
        challenge = self.mgr.generate(session)
        for pid in challenge["prove_items"]:
            assert pid in {"explicit-id", "explicit-id-2"}

    def test_generate_uses_id_key_as_fallback(self):
        # Operations using "id" instead of "op_id"
        ops = [{"id": "fallback-id-1", "x": 1}, {"id": "fallback-id-2", "y": 2}]
        session = _make_session(operations=ops)
        challenge = self.mgr.generate(session)
        for pid in challenge["prove_items"]:
            assert pid in {"fallback-id-1", "fallback-id-2"}

    def test_generate_state_derivation_has_field_and_operation(self):
        session = _make_session()
        challenge = self.mgr.generate(session)
        sd = challenge["state_derivation"]
        assert "field" in sd
        assert "operation" in sd
        assert sd["operation"] == "sha256"

    def test_generate_time_limit_ms_is_2000(self):
        session = _make_session()
        challenge = self.mgr.generate(session)
        assert challenge["time_limit_ms"] == 2000


# ---------------------------------------------------------------------------
# verify() — op_id vs id fallback in lookup
# ---------------------------------------------------------------------------

class TestMicroChallengeManagerVerifyOpLookup:
    def setup_method(self):
        self.mgr = MicroChallengeManager()

    def test_verify_op_id_key_used_for_lookup(self):
        op = {"op_id": "explicit-op", "detail": "val"}
        session = _make_session(operations=[op], session_id="sid-op")
        expected_hash = canonical_hash({"value": "sid-op"})
        challenge = {
            "prove_items": ["explicit-op"],
            "state_derivation": {"field": "session_id", "operation": "sha256"},
        }
        proof = {
            "proven_items": {"explicit-op": canonical_hash(op)},
            "state_derivation_result": expected_hash,
        }
        assert self.mgr.verify(session, challenge, proof) is True

    def test_verify_id_key_used_as_fallback_for_lookup(self):
        # Operation uses "id" not "op_id"
        op = {"id": "fallback-op", "detail": "something"}
        session = _make_session(operations=[op], session_id="sid-fb")
        expected_hash = canonical_hash({"value": "sid-fb"})
        challenge = {
            "prove_items": ["fallback-op"],
            "state_derivation": {"field": "session_id", "operation": "sha256"},
        }
        proof = {
            "proven_items": {"fallback-op": canonical_hash(op)},
            "state_derivation_result": expected_hash,
        }
        assert self.mgr.verify(session, challenge, proof) is True

    def test_verify_op_without_op_id_or_id_is_not_indexed(self):
        # Operation has neither "op_id" nor "id" — empty string key, won't match
        op = {"detail": "no-id"}
        session = _make_session(operations=[op])
        challenge = {"prove_items": ["some-id"], "state_derivation": None}
        proof = {
            "proven_items": {"some-id": canonical_hash(op)},
            "state_derivation_result": None,
        }
        # "some-id" not in op_lookup — verify should return False
        assert self.mgr.verify(session, challenge, proof) is False


# ---------------------------------------------------------------------------
# verify() — prove_items validation loop
# ---------------------------------------------------------------------------

class TestMicroChallengeManagerVerifyProveItems:
    def setup_method(self):
        self.mgr = MicroChallengeManager()

    def test_verify_returns_false_when_prove_item_missing_from_proof(self):
        op = {"op_id": "op-1", "detail": "x"}
        session = _make_session(operations=[op])
        challenge = {"prove_items": ["op-1"], "state_derivation": None}
        proof = {
            # op-1 not in proven_items
            "proven_items": {},
            "state_derivation_result": None,
        }
        assert self.mgr.verify(session, challenge, proof) is False

    def test_verify_returns_false_when_prove_item_not_in_session(self):
        # prove_items asks for op that's not in session.operations
        session = _make_session(operations=[{"op_id": "other-op", "x": 1}])
        challenge = {"prove_items": ["missing-op"], "state_derivation": None}
        proof = {
            "proven_items": {"missing-op": "some-hash"},
            "state_derivation_result": None,
        }
        assert self.mgr.verify(session, challenge, proof) is False

    def test_verify_returns_false_when_hash_is_wrong(self):
        op = {"op_id": "op-hash-test", "detail": "real"}
        session = _make_session(operations=[op])
        challenge = {"prove_items": ["op-hash-test"], "state_derivation": None}
        proof = {
            "proven_items": {"op-hash-test": "wrong-hash-value"},
            "state_derivation_result": None,
        }
        assert self.mgr.verify(session, challenge, proof) is False

    def test_verify_returns_true_with_correct_hash(self):
        op = {"op_id": "op-correct", "detail": "data"}
        session = _make_session(operations=[op], session_id="sid-c")
        expected_hash = canonical_hash({"value": "sid-c"})
        challenge = {
            "prove_items": ["op-correct"],
            "state_derivation": {"field": "session_id", "operation": "sha256"},
        }
        proof = {
            "proven_items": {"op-correct": canonical_hash(op)},
            "state_derivation_result": expected_hash,
        }
        assert self.mgr.verify(session, challenge, proof) is True

    def test_verify_empty_prove_items_still_requires_state_derivation(self):
        session = _make_session(operations=[], session_id="sid-e")
        expected_hash = canonical_hash({"value": "sid-e"})
        challenge = {
            "prove_items": [],
            "state_derivation": {"field": "session_id", "operation": "sha256"},
        }
        proof = {"proven_items": {}, "state_derivation_result": expected_hash}
        assert self.mgr.verify(session, challenge, proof) is True


# ---------------------------------------------------------------------------
# verify() — state_derivation branch
# ---------------------------------------------------------------------------

class TestMicroChallengeManagerVerifyStateDerivation:
    def setup_method(self):
        self.mgr = MicroChallengeManager()

    def test_verify_state_derivation_field_not_found_returns_false(self):
        session = _make_session(session_id="sid-1")
        challenge = {
            "prove_items": [],
            "state_derivation": {"field": "nonexistent_field", "operation": "sha256"},
        }
        # field_value will be None via getattr → return False
        proof = {
            "proven_items": {},
            "state_derivation_result": "anything",
        }
        assert self.mgr.verify(session, challenge, proof) is False

    def test_verify_state_derivation_result_mismatch_returns_false(self):
        session = _make_session(session_id="sid-correct")
        challenge = {
            "prove_items": [],
            "state_derivation": {"field": "session_id", "operation": "sha256"},
        }
        proof = {
            "proven_items": {},
            "state_derivation_result": "wrong-hash",
        }
        assert self.mgr.verify(session, challenge, proof) is False

    def test_verify_state_derivation_correct_result_returns_true(self):
        session = _make_session(session_id="my-session-id")
        expected_hash = canonical_hash({"value": "my-session-id"})
        challenge = {
            "prove_items": [],
            "state_derivation": {"field": "session_id", "operation": "sha256"},
        }
        proof = {
            "proven_items": {},
            "state_derivation_result": expected_hash,
        }
        assert self.mgr.verify(session, challenge, proof) is True

    def test_verify_rejects_when_no_state_derivation_in_challenge(self):
        session = _make_session()
        challenge = {"prove_items": [], "state_derivation": None}
        proof = {"proven_items": {}, "state_derivation_result": None}
        # state_derivation is None → always rejected (challenge is malformed)
        assert self.mgr.verify(session, challenge, proof) is False

    def test_verify_rejects_when_no_state_derivation_result_in_proof(self):
        session = _make_session(session_id="s")
        challenge = {
            "prove_items": [],
            "state_derivation": {"field": "session_id", "operation": "sha256"},
        }
        # state_result is None → rejected (proof missing required derivation)
        proof = {"proven_items": {}, "state_derivation_result": None}
        assert self.mgr.verify(session, challenge, proof) is False

    def test_verify_uses_default_session_id_field_when_field_key_absent(self):
        session = _make_session(session_id="default-field-session")
        # state_derivation without "field" key — defaults to "session_id"
        expected_hash = canonical_hash({"value": "default-field-session"})
        challenge = {
            "prove_items": [],
            "state_derivation": {"operation": "sha256"},  # no "field"
        }
        proof = {
            "proven_items": {},
            "state_derivation_result": expected_hash,
        }
        assert self.mgr.verify(session, challenge, proof) is True

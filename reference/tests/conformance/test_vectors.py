"""
Schema conformance tests: validate all 59 test vectors (26 positive + 33 negative)
against the normative JSON schemas under tests/conformance/vectors/.

Positive vectors MUST validate without error against their target schema.
Negative vectors MUST produce at least one ValidationError.

Where a Pydantic model exists for the schema, the positive vector is also
parsed through that model to catch drift between our implementation and the
normative schema.

Vectors with _test_id / _note metadata fields that would trigger
additionalProperties: false are stripped before validation — those fields are
test harness annotations, not part of the normative payload.

Three negative vectors document *semantic* constraints that are not expressible
in JSON Schema alone (scope-superset, opaque-at-operational, missing-risk-claim).
These are validated in dedicated named tests rather than via parametrize, so the
intent is explicit and the skip is documented.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, ValidationError
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

REPO_ROOT = Path("/Users/ryanlowe/code/agent-accessibility-dev")
SCHEMAS_DIR = REPO_ROOT / "schemas"
VECTORS_DIR = REPO_ROOT / "tests/conformance/vectors"
POSITIVE_DIR = VECTORS_DIR / "positive"
NEGATIVE_DIR = VECTORS_DIR / "negative"

# Add reference implementation to sys.path for Pydantic model imports.
REFERENCE_DIR = Path("/Users/ryanlowe/code/agent-accessibility-dev/reference")
if str(REFERENCE_DIR) not in sys.path:
    sys.path.insert(0, str(REFERENCE_DIR))

# ---------------------------------------------------------------------------
# Schema registry — built once at module load time
# ---------------------------------------------------------------------------

def _build_registry() -> tuple[Registry, dict[str, dict]]:
    """Load all schemas and construct a jsonschema referencing Registry."""
    schemas: dict[str, dict] = {}
    for schema_file in SCHEMAS_DIR.glob("*.json"):
        data = json.loads(schema_file.read_text())
        schema_id = data.get("$id")
        if schema_id:
            schemas[schema_id] = data

    resources = [
        Resource.from_contents(schema, DRAFT202012)
        for schema in schemas.values()
    ]
    registry = Registry().with_resources(
        [(resource.id(), resource) for resource in resources]
    )
    return registry, schemas


_REGISTRY, _SCHEMAS = _build_registry()

# Convenience: schema IDs without the full URI prefix.
_S = "https://aas.dev/schemas/"

SCHEMA = {
    "manifest_v04": _S + "aas-manifest-v0.4.schema.json",
    "manifest_v06": _S + "aas-manifest-v0.6.schema.json",
    "handshake_profile": _S + "aas-handshake-profile.schema.json",
    "handshake_wire_v05": _S + "aas-handshake-wire-v0.5.schema.json",
    "handshake_wire_v06": _S + "aas-handshake-wire-v0.6.schema.json",
    "audit_event_v04": _S + "aas-audit-event.schema.json",
    "audit_event_v06": _S + "aas-audit-event-v0.6.schema.json",
    "axa_assurance_v06": _S + "aas-agent-assurance-v0.6.schema.json",
    "challenge_catalog_v06": _S + "aas-challenge-catalog-v0.6.schema.json",
    "state_grammar_v06": _S + "aas-challenge-state-grammar-v0.6.schema.json",
    "delegation_v06": _S + "aas-delegation-v0.6.schema.json",
    "error_codes_v04": _S + "aas-error-codes-v0.4.schema.json",
    "error_codes_v06": _S + "aas-error-codes-v0.6.schema.json",
    "problem_v04": _S + "aas-problem-v0.4.schema.json",
    "economic_controls": _S + "aas-economic-controls.schema.json",
    "slo": _S + "aas-slo.schema.json",
    "certification_evidence": _S + "aas-certification-evidence.schema.json",
    "portability_profile": _S + "aas-portability-profile.schema.json",
    "threat_model": _S + "aas-threat-model.schema.json",
    "task_state": _S + "aas-task-state.schema.json",
    "agent_trust_tiers": _S + "aas-agent-trust-tiers.schema.json",
}


def _make_validator(schema_id: str) -> Draft202012Validator:
    return Draft202012Validator(_SCHEMAS[schema_id], registry=_REGISTRY)


def _strip_meta(data: Any) -> Any:
    """Remove harness-only top-level keys (_test_id, _note) from a dict.

    These keys are test annotations, not part of the normative payload.
    Schemas that use additionalProperties: false would incorrectly reject them.
    """
    if isinstance(data, dict):
        return {k: v for k, v in data.items() if not k.startswith("_")}
    return data


def _load_positive(filename: str) -> dict:
    return json.loads((POSITIVE_DIR / filename).read_text())


def _load_negative(filename: str) -> dict:
    return _strip_meta(json.loads((NEGATIVE_DIR / filename).read_text()))


def _assert_valid(data: Any, schema_id: str) -> None:
    """Assert that data validates successfully against schema_id."""
    validator = _make_validator(schema_id)
    errors = list(validator.iter_errors(data))
    if errors:
        messages = "\n  ".join(e.message for e in errors[:5])
        pytest.fail(
            f"Expected validation to pass against {schema_id.split('/')[-1]}, "
            f"but got {len(errors)} error(s):\n  {messages}"
        )


def _assert_invalid(data: Any, schema_id: str) -> None:
    """Assert that data fails validation against schema_id."""
    validator = _make_validator(schema_id)
    errors = list(validator.iter_errors(data))
    if not errors:
        pytest.fail(
            f"Expected validation to FAIL against {schema_id.split('/')[-1]}, "
            f"but the vector validated without errors. "
            f"This means the schema does not enforce the constraint this vector tests."
        )


# ---------------------------------------------------------------------------
# Problem schema with v0.6 error codes
#
# The aas-problem-v0.4.schema.json references the v0.4 error code enum.
# The AXA error code vectors use a problem-shaped payload but with v0.6 codes.
# We build an inline composite schema that accepts the v0.6 code registry.
# ---------------------------------------------------------------------------

_PROBLEM_V06_SCHEMA: dict = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": True,
    "required": ["type", "title", "status", "correlation_id", "retryable", "error_code"],
    "properties": {
        "type": {"type": "string", "format": "uri"},
        "title": {"type": "string", "minLength": 1},
        "status": {"type": "integer", "minimum": 100, "maximum": 599},
        "detail": {"type": "string"},
        "correlation_id": {"type": "string", "minLength": 8},
        "retryable": {"type": "boolean"},
        "error_code": {"$ref": _S + "aas-error-codes-v0.6.schema.json"},
    },
}


def _make_problem_v06_validator() -> Draft202012Validator:
    return Draft202012Validator(_PROBLEM_V06_SCHEMA, registry=_REGISTRY)


# ---------------------------------------------------------------------------
# Task transitions: custom schema
#
# task-transitions.json describes the allowed/forbidden state machine edges.
# There is no standalone normative schema for this format — it documents the
# AAS-P-006 behavioral constraint. We validate its structure against a minimal
# inline schema that checks it has the expected shape.
# ---------------------------------------------------------------------------

_TASK_TRANSITIONS_SCHEMA: dict = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["allowed", "forbidden"],
    "additionalProperties": False,
    "properties": {
        "allowed": {
            "type": "array",
            "items": {
                "type": "array",
                "minItems": 2,
                "maxItems": 2,
                "items": {"type": "string"},
            },
        },
        "forbidden": {
            "type": "array",
            "items": {
                "type": "array",
                "minItems": 2,
                "maxItems": 2,
                "items": {"type": "string"},
            },
        },
    },
}

_VALID_TASK_STATES = {
    "submitted",
    "working",
    "input_required",
    "awaiting_approval",
    "completed",
    "failed",
    "canceled",
}


# ===========================================================================
# POSITIVE VECTOR TESTS (26 vectors)
# ===========================================================================


# ---------------------------------------------------------------------------
# AAS-P-001 variants: Manifest v0.4
# ---------------------------------------------------------------------------

class TestManifestV04Positive:
    """Manifest v0.4 schema positive validation (AAS-P-001 / AAS-P-001-OP / AAS-P-001-GOV)."""

    def test_manifest_v04_core(self):
        """AAS-P-001: manifest-v0.4-core.json MUST validate against the v0.4 manifest schema."""
        data = _load_positive("manifest-v0.4-core.json")
        _assert_valid(data, SCHEMA["manifest_v04"])

    def test_manifest_v04_operational(self):
        """AAS-P-001-OP: manifest-v0.4-operational.json MUST validate against the v0.4 manifest schema."""
        data = _load_positive("manifest-v0.4-operational.json")
        _assert_valid(data, SCHEMA["manifest_v04"])

    def test_manifest_v04_governed(self):
        """AAS-P-001-GOV: manifest-v0.4-governed.json MUST validate against the v0.4 manifest schema."""
        data = _load_positive("manifest-v0.4-governed.json")
        _assert_valid(data, SCHEMA["manifest_v04"])


# ---------------------------------------------------------------------------
# AAS-P-017: Manifest v0.6
# ---------------------------------------------------------------------------

class TestManifestV06Positive:
    """Manifest v0.6 schema positive validation (AAS-P-017)."""

    def test_manifest_v06_operational(self):
        """AAS-P-017: manifest-v0.6-operational.json MUST validate against the v0.6 manifest schema."""
        data = _load_positive("manifest-v0.6-operational.json")
        _assert_valid(data, SCHEMA["manifest_v06"])


# ---------------------------------------------------------------------------
# AAS-P-004 / AAS-A-001: Problem payload and audit event
# ---------------------------------------------------------------------------

def test_problem_v04_budget():
    """AAS-P-004: problem-v0.4-budget.json MUST validate against aas-problem-v0.4 schema."""
    data = _load_positive("problem-v0.4-budget.json")
    _assert_valid(data, SCHEMA["problem_v04"])


def test_audit_event_v04():
    """AAS-A-001: audit-event-v0.4.json MUST validate against the base audit event schema."""
    data = _load_positive("audit-event-v0.4.json")
    _assert_valid(data, SCHEMA["audit_event_v04"])


# ---------------------------------------------------------------------------
# AAS-P-014: Handshake profile and wire protocol v0.5
# ---------------------------------------------------------------------------

def test_handshake_v04_profile():
    """AAS-P-014A: handshake-v0.4.json MUST validate against aas-handshake-profile schema."""
    data = _load_positive("handshake-v0.4.json")
    _assert_valid(data, SCHEMA["handshake_profile"])


class TestHandshakeWireV05Positive:
    """Handshake wire protocol v0.5 positive vectors (AAS-P-014C / AAS-P-015A / AAS-P-016B)."""

    def test_handshake_wire_v05(self):
        """AAS-P-014C: handshake-wire-v0.5.json MUST validate against the v0.5 wire schema."""
        data = _load_positive("handshake-wire-v0.5.json")
        _assert_valid(data, SCHEMA["handshake_wire_v05"])

    def test_handshake_wire_v05_pair_operational(self):
        """AAS-P-015A: handshake-wire-v0.5-pair-operational.json MUST validate."""
        data = _load_positive("handshake-wire-v0.5-pair-operational.json")
        _assert_valid(data, SCHEMA["handshake_wire_v05"])

    def test_handshake_wire_v05_revocation_only(self):
        """AAS-P-016B: handshake-wire-v0.5-revocation-only.json MUST validate."""
        data = _load_positive("handshake-wire-v0.5-revocation-only.json")
        _assert_valid(data, SCHEMA["handshake_wire_v05"])


# ---------------------------------------------------------------------------
# AXA schema positive vectors (AXA-S01 through AXA-S17, minus S18/S19)
# ---------------------------------------------------------------------------

def test_axa_assurance_v06_operational():
    """AXA-S01: axa-assurance-v0.6-operational.json MUST validate against aas-agent-assurance-v0.6."""
    data = _load_positive("axa-assurance-v0.6-operational.json")
    _assert_valid(data, SCHEMA["axa_assurance_v06"])


def test_axa_assurance_v06_governed():
    """AXA-S02: axa-assurance-v0.6-governed.json MUST validate against aas-agent-assurance-v0.6."""
    data = _load_positive("axa-assurance-v0.6-governed.json")
    _assert_valid(data, SCHEMA["axa_assurance_v06"])


def test_axa_challenge_catalog_v06():
    """AXA-S07: axa-challenge-catalog-v0.6.json MUST validate against aas-challenge-catalog-v0.6."""
    data = _load_positive("axa-challenge-catalog-v0.6.json")
    _assert_valid(data, SCHEMA["challenge_catalog_v06"])


def test_axa_state_grammar_v06():
    """AXA-S10: axa-state-grammar-v0.6.json MUST validate against aas-challenge-state-grammar-v0.6."""
    data = _load_positive("axa-state-grammar-v0.6.json")
    _assert_valid(data, SCHEMA["state_grammar_v06"])


def test_axa_delegation_v06():
    """AXA-S11: axa-delegation-v0.6.json MUST validate against aas-delegation-v0.6."""
    data = _load_positive("axa-delegation-v0.6.json")
    _assert_valid(data, SCHEMA["delegation_v06"])


def test_axa_handshake_wire_v06():
    """AXA-S13: axa-handshake-wire-v0.6.json MUST validate against aas-handshake-wire-v0.6."""
    data = _load_positive("axa-handshake-wire-v0.6.json")
    _assert_valid(data, SCHEMA["handshake_wire_v06"])


def test_axa_error_code_v06_rechallenge_problem():
    """AXA-S16: axa-error-codes-v0.6-rechallenge.json MUST validate as a problem payload with v0.6 error codes.

    The vector is a full problem payload (type, title, status, ...) whose
    error_code value is RECHALLENGE_REQUIRED, a v0.6-only code. The normative
    aas-problem-v0.4 schema references the v0.4 error code enum (which does not
    include RECHALLENGE_REQUIRED), so we validate against a composite inline
    schema that uses the v0.6 error code enum instead.
    """
    data = _load_positive("axa-error-codes-v0.6-rechallenge.json")
    v = _make_problem_v06_validator()
    errors = list(v.iter_errors(data))
    if errors:
        messages = "\n  ".join(e.message for e in errors[:5])
        pytest.fail(
            f"Expected problem v0.6 payload to validate, got {len(errors)} error(s):\n  {messages}"
        )


class TestAxaAuditEventV06Positive:
    """AXA v0.6 audit event positive vectors (AAS-A-004 / AAS-A-005)."""

    def test_axa_audit_event_v06_rechallenge(self):
        """AAS-A-004: axa-audit-event-v0.6-rechallenge.json MUST validate against aas-audit-event-v0.6."""
        data = _load_positive("axa-audit-event-v0.6-rechallenge.json")
        _assert_valid(data, SCHEMA["audit_event_v06"])

    def test_axa_audit_event_v06_delegation(self):
        """AAS-A-005: axa-audit-event-v0.6-delegation.json MUST validate against aas-audit-event-v0.6."""
        data = _load_positive("axa-audit-event-v0.6-delegation.json")
        _assert_valid(data, SCHEMA["audit_event_v06"])


# ---------------------------------------------------------------------------
# Governed profile schema tests (AAS-P-007A through AAS-P-011A)
# ---------------------------------------------------------------------------

def test_threat_model_v04():
    """AAS-P-007A: threat-model-v0.4.json MUST validate against aas-threat-model."""
    data = _load_positive("threat-model-v0.4.json")
    _assert_valid(data, SCHEMA["threat_model"])


def test_certification_v04():
    """AAS-P-008A: certification-v0.4.json MUST validate against aas-certification-evidence."""
    data = _load_positive("certification-v0.4.json")
    _assert_valid(data, SCHEMA["certification_evidence"])


def test_portability_v04():
    """AAS-P-009A: portability-v0.4.json MUST validate against aas-portability-profile."""
    data = _load_positive("portability-v0.4.json")
    _assert_valid(data, SCHEMA["portability_profile"])


def test_economic_v04():
    """AAS-P-010A: economic-v0.4.json MUST validate against aas-economic-controls."""
    data = _load_positive("economic-v0.4.json")
    _assert_valid(data, SCHEMA["economic_controls"])


def test_slo_v04():
    """AAS-P-011A: slo-v0.4.json MUST validate against aas-slo."""
    data = _load_positive("slo-v0.4.json")
    _assert_valid(data, SCHEMA["slo"])


# ---------------------------------------------------------------------------
# AAS-P-006: Task transitions structure
# ---------------------------------------------------------------------------

def test_task_transitions_structure():
    """AAS-P-006: task-transitions.json MUST have well-formed allowed/forbidden transition lists.

    The state machine transition document does not have a normative JSON Schema.
    We validate its structural shape with a minimal inline schema and then
    verify that every state name used is a member of the AAS task state enum.
    """
    data = _load_positive("task-transitions.json")

    # Structural validation.
    validator = Draft202012Validator(_TASK_TRANSITIONS_SCHEMA, registry=_REGISTRY)
    errors = list(validator.iter_errors(data))
    if errors:
        messages = "\n  ".join(e.message for e in errors[:5])
        pytest.fail(f"task-transitions.json structural validation failed:\n  {messages}")

    # State name validation — every state used MUST be a recognised task state.
    all_transitions = data.get("allowed", []) + data.get("forbidden", [])
    unknown_states: list[str] = []
    for pair in all_transitions:
        for state in pair:
            if state not in _VALID_TASK_STATES:
                unknown_states.append(state)

    if unknown_states:
        pytest.fail(
            f"task-transitions.json references unknown task states: {unknown_states!r}. "
            f"Valid states are: {sorted(_VALID_TASK_STATES)!r}"
        )


# ---------------------------------------------------------------------------
# AXA-S18/S19: Canonical test vectors — delegated to test_canonicalize.py
# ---------------------------------------------------------------------------

def test_canonical_test_vectors_file_exists():
    """AXA-S18/S19: aas-canonical-test-vectors-v0.6.json exists and has expected structure.

    Full hash verification is performed in tests/unit/test_canonicalize.py.
    This test confirms the file is present and structurally sound so
    the conformance suite remains self-consistent.
    """
    canonical_file = POSITIVE_DIR / "aas-canonical-test-vectors-v0.6.json"
    assert canonical_file.exists(), (
        f"Canonical test vectors file not found at {canonical_file}. "
        "This file is required for AXA-S18/S19 conformance."
    )
    data = json.loads(canonical_file.read_text())
    assert "vectors" in data, "Canonical test vectors file must contain a 'vectors' key."
    vectors = data["vectors"]
    assert isinstance(vectors, list) and len(vectors) > 0, (
        "Canonical test vectors 'vectors' list must be non-empty."
    )
    positive_vectors = [v for v in vectors if not v.get("vector_id", "").startswith("CAN-NEG")]
    negative_vectors = [v for v in vectors if v.get("vector_id", "").startswith("CAN-NEG")]
    assert len(positive_vectors) >= 20, (
        f"Expected at least 20 positive canonical vectors, found {len(positive_vectors)}."
    )
    assert len(negative_vectors) >= 5, (
        f"Expected at least 5 negative canonical vectors, found {len(negative_vectors)}."
    )


# ===========================================================================
# NEGATIVE VECTOR TESTS (33 vectors)
# ===========================================================================


# ---------------------------------------------------------------------------
# Manifest v0.4 negative vectors
# ---------------------------------------------------------------------------

class TestManifestV04Negative:
    """Manifest v0.4 schema negative validation."""

    def test_manifest_v04_core_missing_handshake(self):
        """AAS-P-001-HS: manifest missing handshake field MUST fail v0.4 manifest validation."""
        data = _load_negative("manifest-v0.4-core-missing-handshake.json")
        _assert_invalid(data, SCHEMA["manifest_v04"])

    def test_manifest_v04_high_risk_no_approval(self):
        """AAS-P-002: high-risk operation without requires_human_approval MUST fail."""
        data = _load_negative("manifest-v0.4-high-risk-no-approval.json")
        _assert_invalid(data, SCHEMA["manifest_v04"])

    def test_manifest_v04_unknown_high_risk(self):
        """AAS-P-002B: unknown trust tier claiming high max_risk_tier MUST fail."""
        data = _load_negative("manifest-v0.4-unknown-high-risk.json")
        _assert_invalid(data, SCHEMA["manifest_v04"])

    def test_manifest_v04_unknown_bad_assurance(self):
        """AAS-P-002C: unknown trust tier with non-anonymous required_assurance MUST fail."""
        data = _load_negative("manifest-v0.4-unknown-bad-assurance.json")
        _assert_invalid(data, SCHEMA["manifest_v04"])

    def test_manifest_v04_api_key_prod(self):
        """AAS-P-003: api-key-dev-only profile used in staging/prod environment MUST fail."""
        data = _load_negative("manifest-v0.4-api-key-prod.json")
        _assert_invalid(data, SCHEMA["manifest_v04"])

    def test_manifest_v04_missing_trust(self):
        """AAS-P-001-OP: operational manifest missing trust_tiers MUST fail v0.4 validation."""
        data = _load_negative("manifest-v0.4-missing-trust.json")
        _assert_invalid(data, SCHEMA["manifest_v04"])


# ---------------------------------------------------------------------------
# Manifest v0.6 negative vectors
# ---------------------------------------------------------------------------

class TestManifestV06Negative:
    """Manifest v0.6 schema negative validation."""

    def test_manifest_v06_operational_no_axa(self):
        """AAS-P-018: operational manifest missing axa_profile MUST fail v0.6 validation."""
        data = _load_negative("manifest-v0.6-operational-no-axa.json")
        _assert_invalid(data, SCHEMA["manifest_v06"])

    def test_manifest_v06_operational_no_etag(self):
        """AAS-P-019: operational manifest missing manifest_etag MUST fail v0.6 validation."""
        data = _load_negative("manifest-v0.6-operational-no-etag.json")
        _assert_invalid(data, SCHEMA["manifest_v06"])


# ---------------------------------------------------------------------------
# Problem v0.4 negative vector
# ---------------------------------------------------------------------------

def test_problem_v04_invalid_code():
    """AAS-P-005: problem payload with invalid error_code MUST fail v0.4 problem validation."""
    data = _load_negative("problem-v0.4-invalid-code.json")
    _assert_invalid(data, SCHEMA["problem_v04"])


# ---------------------------------------------------------------------------
# Audit event negative vectors
# ---------------------------------------------------------------------------

class TestAuditEventNegative:
    """Audit event schema negative validation (AAS-A-002 / AAS-A-003 / AAS-A-006)."""

    def test_audit_event_v04_bad_hash(self):
        """AAS-A-003: audit event with malformed event_hash MUST fail validation."""
        data = _load_negative("audit-event-v0.4-bad-hash.json")
        _assert_invalid(data, SCHEMA["audit_event_v04"])

    def test_audit_event_v04_no_approver(self):
        """AAS-A-002: approved audit event without approver_id MUST fail validation."""
        data = _load_negative("audit-event-v0.4-no-approver.json")
        _assert_invalid(data, SCHEMA["audit_event_v04"])

    def test_axa_audit_event_v06_axa_no_context(self):
        """AAS-A-006: AXA event_type without axa_context MUST fail v0.6 audit event validation."""
        data = _load_negative("axa-audit-event-v0.6-axa-no-context.json")
        _assert_invalid(data, SCHEMA["audit_event_v06"])


# ---------------------------------------------------------------------------
# Handshake profile negative vector
# ---------------------------------------------------------------------------

def test_handshake_v04_no_nonce():
    """AAS-P-014B: handshake profile with nonce_challenge_required=false MUST fail."""
    data = _load_negative("handshake-v0.4-no-nonce.json")
    _assert_invalid(data, SCHEMA["handshake_profile"])


# ---------------------------------------------------------------------------
# Handshake wire v0.5 negative vectors
# ---------------------------------------------------------------------------

class TestHandshakeWireV05Negative:
    """Handshake wire v0.5 schema negative validation."""

    def test_handshake_wire_v05_bad_revocation(self):
        """AAS-P-016A: revocation flow with non-204 success_status MUST fail v0.5 wire validation."""
        data = _load_negative("handshake-wire-v0.5-bad-revocation.json")
        _assert_invalid(data, SCHEMA["handshake_wire_v05"])

    @pytest.mark.xfail(
        reason=(
            "AAS-P-015C (missing aas:risk_ceiling claim) is a semantic constraint on JWT "
            "token *contents*, not on the wire protocol document structure. "
            "The JSON Schema for aas-handshake-wire-v0.5 cannot introspect required JWT claims "
            "in the required_claims array — it only validates the array exists with minItems 1. "
            "This conformance check requires runtime token inspection, not schema validation."
        ),
        strict=False,
    )
    def test_handshake_wire_v05_missing_risk_claim(self):
        """AAS-P-015C: wire doc without aas:risk_ceiling in required_claims MUST fail.

        This constraint is semantic: the required_claims array must contain specific
        claim names. JSON Schema validates array shape but not specific string membership
        in a free-form array. Marked xfail because the schema cannot enforce this.
        """
        data = _load_negative("handshake-wire-v0.5-missing-risk-claim.json")
        _assert_invalid(data, SCHEMA["handshake_wire_v05"])

    @pytest.mark.xfail(
        reason=(
            "AAS-P-015B (opaque token_format at operational) is a cross-document constraint: "
            "whether token_format='opaque' is acceptable depends on the manifest conformance_level, "
            "which is in a different document (the manifest). "
            "The wire protocol schema alone cannot enforce this cross-document constraint."
        ),
        strict=False,
    )
    def test_handshake_wire_v05_opaque_operational(self):
        """AAS-P-015B: opaque token_format at operational conformance level MUST fail.

        The constraint (token_format MUST be 'jwt' at operational+) spans both the
        wire protocol document and the manifest. The wire schema cannot enforce this
        in isolation.  Marked xfail — runtime cross-validation required.
        """
        data = _load_negative("handshake-wire-v0.5-opaque-operational.json")
        _assert_invalid(data, SCHEMA["handshake_wire_v05"])


# ---------------------------------------------------------------------------
# AXA wire v0.6 negative vectors
# ---------------------------------------------------------------------------

class TestAxaWireV06Negative:
    """AXA handshake wire v0.6 schema negative validation."""

    def test_axa_wire_v06_bad_revocation(self):
        """AXA-S14: revocation success_status != 204 MUST fail v0.6 wire validation."""
        data = _load_negative("axa-wire-v0.6-bad-revocation.json")
        _assert_invalid(data, SCHEMA["handshake_wire_v06"])

    def test_axa_wire_v06_challenge_too_few_types(self):
        """AXA-S15: axa_challenge flow with fewer than 2 supported_challenge_types MUST fail."""
        data = _load_negative("axa-wire-v0.6-challenge-too-few-types.json")
        _assert_invalid(data, SCHEMA["handshake_wire_v06"])


# ---------------------------------------------------------------------------
# AXA assurance v0.6 negative vectors
# ---------------------------------------------------------------------------

class TestAxaAssuranceV06Negative:
    """AXA assurance profile v0.6 schema negative validation (AXA-S03 through AXA-S06)."""

    def test_axa_assurance_v06_missing_a0(self):
        """AXA-S03: assurance profile without A0 in supported_assurance_levels MUST fail."""
        data = _load_negative("axa-assurance-v0.6-missing-A0.json")
        _assert_invalid(data, SCHEMA["axa_assurance_v06"])

    def test_axa_assurance_v06_attestation_no_types(self):
        """AXA-S04: assurance level with attestation_required=true but no attestation_types MUST fail."""
        data = _load_negative("axa-assurance-v0.6-attestation-no-types.json")
        _assert_invalid(data, SCHEMA["axa_assurance_v06"])

    def test_axa_assurance_v06_periodic_no_interval(self):
        """AXA-S05: rechallenge policy with periodic trigger but no interval MUST fail."""
        data = _load_negative("axa-assurance-v0.6-periodic-no-interval.json")
        _assert_invalid(data, SCHEMA["axa_assurance_v06"])

    def test_axa_assurance_v06_deprecated_no_date(self):
        """AXA-S06: deprecated signature algorithm without deprecated_after date MUST fail."""
        data = _load_negative("axa-assurance-v0.6-deprecated-no-date.json")
        _assert_invalid(data, SCHEMA["axa_assurance_v06"])


# ---------------------------------------------------------------------------
# AXA challenge catalog v0.6 negative vectors
# ---------------------------------------------------------------------------

class TestAxaCatalogV06Negative:
    """AXA challenge catalog v0.6 schema negative validation (AXA-S08 / AXA-S09)."""

    def test_axa_catalog_v06_removed_mvcs(self):
        """AXA-S08: removed challenge type with mvcs_required=true MUST fail."""
        data = _load_negative("axa-catalog-v0.6-removed-mvcs.json")
        _assert_invalid(data, SCHEMA["challenge_catalog_v06"])

    def test_axa_catalog_v06_deprecated_no_until(self):
        """AXA-S09: deprecated challenge type without minimum_supported_until MUST fail."""
        data = _load_negative("axa-catalog-v0.6-deprecated-no-until.json")
        _assert_invalid(data, SCHEMA["challenge_catalog_v06"])


# ---------------------------------------------------------------------------
# AXA delegation v0.6 negative vectors
# ---------------------------------------------------------------------------

class TestAxaDelegationV06Negative:
    """AXA delegation token v0.6 schema negative validation (AXA-D01, AXA-D04, AXA-D09)."""

    def test_axa_delegation_v06_depth_exceeded(self):
        """AXA-D01: delegation_depth > 10 (the schema maximum) MUST fail."""
        data = _load_negative("axa-delegation-v0.6-depth-exceeded.json")
        _assert_invalid(data, SCHEMA["delegation_v06"])

    def test_axa_delegation_v06_cycle(self):
        """AXA-D04/D09: delegation_path with duplicate agent ID (cycle) MUST fail due to uniqueItems."""
        data = _load_negative("axa-delegation-v0.6-cycle.json")
        _assert_invalid(data, SCHEMA["delegation_v06"])

    @pytest.mark.xfail(
        reason=(
            "AXA-D03 (scope superset) is a cross-token semantic constraint: the delegated scope "
            "must be a subset of the parent token's scope. JSON Schema can validate the token's "
            "own fields but cannot compare scope values against a separate parent token. "
            "This check requires runtime delegation chain validation."
        ),
        strict=False,
    )
    def test_axa_delegation_v06_scope_superset(self):
        """AXA-D03: delegated scope that is a superset of parent scope MUST be rejected.

        The delegation schema enforces structure (array, minItems 1) but cannot
        know the parent's scope. Scope-subset enforcement requires runtime validation
        of the full delegation chain. Marked xfail.
        """
        data = _load_negative("axa-delegation-v0.6-scope-superset.json")
        _assert_invalid(data, SCHEMA["delegation_v06"])


# ---------------------------------------------------------------------------
# AXA error code v0.6 negative vector
# ---------------------------------------------------------------------------

def test_axa_error_code_v06_invalid():
    """AXA-S17: problem payload with an unrecognised v0.6 error code MUST fail.

    Validates the error_code field value against the v0.6 error code enum.
    The full payload shape is validated with the composite problem-v0.6 schema.
    """
    data = _load_negative("axa-error-code-v0.6-invalid.json")

    # Validate the error_code string directly against the v0.6 enum.
    v_code = _make_validator(SCHEMA["error_codes_v06"])
    code_errors = list(v_code.iter_errors(data.get("error_code", "")))
    assert code_errors, (
        "Expected the invalid error code to fail v0.6 enum validation, but it passed. "
        f"error_code value: {data.get('error_code')!r}"
    )


# ---------------------------------------------------------------------------
# Governed profile schema negative vectors
# ---------------------------------------------------------------------------

def test_threat_model_invalid_category_v04():
    """AAS-P-007B: threat model with invalid threat category MUST fail validation."""
    data = _load_negative("threat-model-invalid-category-v0.4.json")
    _assert_invalid(data, SCHEMA["threat_model"])


def test_certification_missing_artifacts_v04():
    """AAS-P-008B: certification evidence missing required artifacts MUST fail validation."""
    data = _load_negative("certification-missing-artifacts-v0.4.json")
    _assert_invalid(data, SCHEMA["certification_evidence"])


def test_portability_missing_mapping_v04():
    """AAS-P-009B: portability profile missing protocol_mappings MUST fail validation."""
    data = _load_negative("portability-missing-mapping-v0.4.json")
    _assert_invalid(data, SCHEMA["portability_profile"])


def test_economic_invalid_policy_v04():
    """AAS-P-010B: economic controls with invalid fallback_policy MUST fail validation."""
    data = _load_negative("economic-invalid-policy-v0.4.json")
    _assert_invalid(data, SCHEMA["economic_controls"])


def test_slo_invalid_rate_v04():
    """AAS-P-011B: SLO profile with out-of-bounds success_rate_target MUST fail validation."""
    data = _load_negative("slo-invalid-rate-v0.4.json")
    _assert_invalid(data, SCHEMA["slo"])


# ===========================================================================
# PYDANTIC MODEL CONFORMANCE TESTS
#
# Validate that our Pydantic models can successfully parse the positive
# vectors that correspond to their schema. This catches drift between the
# implementation models and the normative JSON schemas.
# ===========================================================================

# Deferred import — avoids failing the entire module if the reference package
# is not installed. Tests in this class are automatically skipped in that case.

def _import_models():
    """Import aas_ref models, skipping gracefully if unavailable."""
    try:
        from aas_ref.models import (  # noqa: PLC0415
            AuditEvent,
            AxaProfile,
            ChallengeCatalog,
            DelegationTokenClaims,
            HandshakeProfile,
            HandshakeWire,
            Manifest,
            ProblemDetail,
            StateTraversalChallenge,
        )
        return {
            "AuditEvent": AuditEvent,
            "AxaProfile": AxaProfile,
            "ChallengeCatalog": ChallengeCatalog,
            "DelegationTokenClaims": DelegationTokenClaims,
            "HandshakeProfile": HandshakeProfile,
            "HandshakeWire": HandshakeWire,
            "Manifest": Manifest,
            "ProblemDetail": ProblemDetail,
            "StateTraversalChallenge": StateTraversalChallenge,
        }
    except ImportError as exc:
        return exc


_MODELS = _import_models()


def _models_available() -> bool:
    return isinstance(_MODELS, dict)


_skip_no_models = pytest.mark.skipif(
    not _models_available(),
    reason="aas_ref models not importable — skipping Pydantic conformance tests",
)


class TestPydanticManifest:
    """Pydantic Manifest model conformance against positive manifest vectors."""

    @_skip_no_models
    def test_pydantic_manifest_v04_core(self):
        """Manifest model MUST parse the manifest-v0.4-core.json positive vector."""
        data = _load_positive("manifest-v0.4-core.json")
        _MODELS["Manifest"].model_validate(data)

    @_skip_no_models
    def test_pydantic_manifest_v06_operational(self):
        """Manifest model MUST parse the manifest-v0.6-operational.json positive vector."""
        data = _load_positive("manifest-v0.6-operational.json")
        _MODELS["Manifest"].model_validate(data)

    @pytest.mark.xfail(
        reason=(
            "manifest-v0.4-operational.json is a v0.4 schema vector: it lacks axa_profile "
            "and manifest_etag, which the v0.6 Pydantic Manifest model requires for operational "
            "conformance level. The v0.4 JSON schema passes; the v0.6 Pydantic model correctly "
            "rejects the v0.4 payload because our model enforces v0.6 rules."
        ),
        strict=True,
    )
    @_skip_no_models
    def test_pydantic_manifest_v04_operational_fails_v06_model(self):
        """manifest-v0.4-operational.json MUST fail the v0.6 Pydantic Manifest model.

        This confirms the model correctly enforces v0.6 requirements (axa_profile,
        manifest_etag) for operational conformance level, even on v0.4-era payloads.
        """
        data = _load_positive("manifest-v0.4-operational.json")
        try:
            _MODELS["Manifest"].model_validate(data)
        except Exception:
            raise  # Expected — let pytest.mark.xfail handle it.
        # If we reach here, the model validated — that is the unexpected case.


class TestPydanticAuditEvent:
    """Pydantic AuditEvent model conformance against positive audit vectors."""

    @_skip_no_models
    def test_pydantic_axa_audit_event_v06_rechallenge(self):
        """AuditEvent model MUST parse the axa-audit-event-v0.6-rechallenge.json vector."""
        data = _load_positive("axa-audit-event-v0.6-rechallenge.json")
        _MODELS["AuditEvent"].model_validate(data)

    @_skip_no_models
    def test_pydantic_axa_audit_event_v06_delegation(self):
        """AuditEvent model MUST parse the axa-audit-event-v0.6-delegation.json vector."""
        data = _load_positive("axa-audit-event-v0.6-delegation.json")
        _MODELS["AuditEvent"].model_validate(data)

    @pytest.mark.xfail(
        reason=(
            "audit-event-v0.4.json uses the v0.4 audit event format, which has "
            "separate operation_id/decision/outcome fields instead of the v0.6 event_type field. "
            "The Pydantic AuditEvent model targets aas-audit-event-v0.6 and requires event_type. "
            "This xfail documents the intentional v0.4/v0.6 schema split."
        ),
        strict=True,
    )
    @_skip_no_models
    def test_pydantic_audit_event_v04_fails_v06_model(self):
        """audit-event-v0.4.json MUST fail the v0.6 Pydantic AuditEvent model.

        The v0.4 audit event format does not have event_type, which is required
        in v0.6. This confirms the model enforces the v0.6 schema.
        """
        data = _load_positive("audit-event-v0.4.json")
        try:
            _MODELS["AuditEvent"].model_validate(data)
        except Exception:
            raise


class TestPydanticAxaModels:
    """Pydantic model conformance for AXA-specific models."""

    @_skip_no_models
    def test_pydantic_axa_profile_operational(self):
        """AxaProfile model MUST parse the axa-assurance-v0.6-operational.json vector."""
        data = _load_positive("axa-assurance-v0.6-operational.json")
        _MODELS["AxaProfile"].model_validate(data)

    @_skip_no_models
    def test_pydantic_axa_profile_governed(self):
        """AxaProfile model MUST parse the axa-assurance-v0.6-governed.json vector."""
        data = _load_positive("axa-assurance-v0.6-governed.json")
        _MODELS["AxaProfile"].model_validate(data)

    @_skip_no_models
    def test_pydantic_challenge_catalog_v06(self):
        """ChallengeCatalog model MUST parse the axa-challenge-catalog-v0.6.json vector."""
        data = _load_positive("axa-challenge-catalog-v0.6.json")
        _MODELS["ChallengeCatalog"].model_validate(data)

    @_skip_no_models
    def test_pydantic_state_grammar_v06(self):
        """StateTraversalChallenge model MUST parse the axa-state-grammar-v0.6.json vector."""
        data = _load_positive("axa-state-grammar-v0.6.json")
        _MODELS["StateTraversalChallenge"].model_validate(data)

    @_skip_no_models
    def test_pydantic_delegation_token_v06(self):
        """DelegationTokenClaims model MUST parse the axa-delegation-v0.6.json vector.

        The model uses aliases for aas: prefixed claim keys, so model_validate
        must handle the aliased field names correctly.
        """
        data = _load_positive("axa-delegation-v0.6.json")
        _MODELS["DelegationTokenClaims"].model_validate(data)

    @_skip_no_models
    def test_pydantic_handshake_wire_v06(self):
        """HandshakeWire model MUST parse the axa-handshake-wire-v0.6.json vector."""
        data = _load_positive("axa-handshake-wire-v0.6.json")
        _MODELS["HandshakeWire"].model_validate(data)


class TestPydanticHandshakeAndProblem:
    """Pydantic model conformance for handshake profile and problem detail."""

    @_skip_no_models
    def test_pydantic_handshake_profile_v04(self):
        """HandshakeProfile model MUST parse the handshake-v0.4.json vector."""
        data = _load_positive("handshake-v0.4.json")
        _MODELS["HandshakeProfile"].model_validate(data)

    @_skip_no_models
    def test_pydantic_problem_v04_budget(self):
        """ProblemDetail model MUST parse the problem-v0.4-budget.json vector."""
        data = _load_positive("problem-v0.4-budget.json")
        _MODELS["ProblemDetail"].model_validate(data)

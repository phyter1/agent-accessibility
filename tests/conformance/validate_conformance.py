#!/usr/bin/env python3
"""Run AAS conformance checks across v0.4/v0.5 baseline and v0.6 AXA vectors."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Callable

try:
    import jsonschema
    from referencing import Registry, Resource
except ImportError as exc:  # pragma: no cover
    print("ERROR: jsonschema and referencing packages are required (pip install -r tests/conformance/requirements.txt)")
    raise SystemExit(2) from exc


ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas"
VECTORS = ROOT / "tests" / "conformance" / "vectors"
TEMPLATES = ROOT / "templates"

LEVEL_RANK = {
    "core": 1,
    "operational": 2,
    "governed": 3,
}


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def build_registry() -> Registry:
    registry = Registry()
    for schema_path in SCHEMAS.glob("*.json"):
        schema = load_json(schema_path)
        resource = Resource.from_contents(schema)
        registry = registry.with_resource(schema_path.resolve().as_uri(), resource)
        schema_id = schema.get("$id")
        if isinstance(schema_id, str) and schema_id:
            registry = registry.with_resource(schema_id, resource)
    return registry


def load_validator(schema_path: Path, registry: Registry) -> jsonschema.Draft202012Validator:
    schema = load_json(schema_path)
    return jsonschema.Draft202012Validator(schema, registry=registry)


def expect_valid(validator: jsonschema.Draft202012Validator, payload_path: Path, test_id: str) -> None:
    payload = load_json(payload_path)
    errors = sorted(validator.iter_errors(payload), key=lambda e: e.path)
    if errors:
        first = errors[0]
        location = "/".join(str(p) for p in first.path)
        raise AssertionError(f"{test_id} failed: expected valid but got error at '{location}': {first.message}")


def expect_invalid(validator: jsonschema.Draft202012Validator, payload_path: Path, test_id: str) -> None:
    payload = load_json(payload_path)
    errors = list(validator.iter_errors(payload))
    if not errors:
        raise AssertionError(f"{test_id} failed: expected invalid but payload passed validation")


def expect_error_code_valid(
    validator: jsonschema.Draft202012Validator, payload_path: Path, test_id: str
) -> None:
    payload = load_json(payload_path)
    error_code = payload.get("error_code")
    errors = list(validator.iter_errors(error_code))
    if errors:
        first = errors[0]
        raise AssertionError(f"{test_id} failed: expected valid error_code but got: {first.message}")


def expect_error_code_invalid(
    validator: jsonschema.Draft202012Validator, payload_path: Path, test_id: str
) -> None:
    payload = load_json(payload_path)
    error_code = payload.get("error_code")
    errors = list(validator.iter_errors(error_code))
    if not errors:
        raise AssertionError(f"{test_id} failed: expected invalid error_code but payload passed validation")


def canonicalize_for_vectors(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def check_canonical_positive_vectors(vector_path: Path, test_id: str) -> None:
    vectors = load_json(vector_path).get("vectors", [])
    checked = 0
    for vector in vectors:
        vector_id = vector.get("vector_id", "")
        if str(vector_id).startswith("CAN-NEG-"):
            continue

        canonical = canonicalize_for_vectors(vector["input"])
        if canonical != vector["canonical_form"]:
            raise AssertionError(
                f"{test_id} failed: {vector_id} canonical mismatch: expected {vector['canonical_form']}, got {canonical}"
            )

        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if digest != vector["expected_hash"]:
            raise AssertionError(
                f"{test_id} failed: {vector_id} hash mismatch: expected {vector['expected_hash']}, got {digest}"
            )
        checked += 1

    if checked == 0:
        raise AssertionError(f"{test_id} failed: no positive canonical vectors found")


def load_json_rejecting_duplicate_keys(raw_json: str) -> object:
    def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate key: {key}")
            obj[key] = value
        return obj

    return json.loads(raw_json, object_pairs_hook=_reject_duplicates)


def check_canonical_negative_vectors(vector_path: Path, test_id: str) -> None:
    vectors = load_json(vector_path).get("vectors", [])
    checked = 0
    for vector in vectors:
        vector_id = str(vector.get("vector_id", ""))
        if not vector_id.startswith("CAN-NEG-"):
            continue

        if vector_id in {"CAN-NEG-001", "CAN-NEG-002"}:
            incorrect_hash = hashlib.sha256(vector["incorrect_form"].encode("utf-8")).hexdigest()
            if incorrect_hash == vector["correct_hash"]:
                raise AssertionError(f"{test_id} failed: {vector_id} incorrect form unexpectedly matched hash")

            canonical = canonicalize_for_vectors(vector["input"])
            if canonical != vector["correct_canonical_form"]:
                raise AssertionError(
                    f"{test_id} failed: {vector_id} canonical mismatch: expected {vector['correct_canonical_form']}, got {canonical}"
                )

        elif vector_id == "CAN-NEG-003":
            canonical = canonicalize_for_vectors(vector["input"])
            if canonical != vector["correct_canonical_form"]:
                raise AssertionError(
                    f"{test_id} failed: {vector_id} canonical mismatch: expected {vector['correct_canonical_form']}, got {canonical}"
                )

            incorrect_hash = hashlib.sha256(vector["incorrect_form"].encode("utf-8")).hexdigest()
            correct_hash = hashlib.sha256(vector["correct_canonical_form"].encode("utf-8")).hexdigest()
            if incorrect_hash == correct_hash:
                raise AssertionError(f"{test_id} failed: {vector_id} incorrect form unexpectedly matched hash")

        elif vector_id == "CAN-NEG-004":
            canonical_with_null = canonicalize_for_vectors(vector["input_with_null"])
            canonical_with_absent = canonicalize_for_vectors(vector["input_with_absent"])

            if canonical_with_null != vector["canonical_with_null"]:
                raise AssertionError(
                    f"{test_id} failed: {vector_id} canonical_with_null mismatch: expected {vector['canonical_with_null']}, got {canonical_with_null}"
                )
            if canonical_with_absent != vector["canonical_with_absent"]:
                raise AssertionError(
                    f"{test_id} failed: {vector_id} canonical_with_absent mismatch: expected {vector['canonical_with_absent']}, got {canonical_with_absent}"
                )
            if canonical_with_null == canonical_with_absent:
                raise AssertionError(f"{test_id} failed: {vector_id} null and absent canonical forms must differ")

            hash_with_null = hashlib.sha256(canonical_with_null.encode("utf-8")).hexdigest()
            hash_with_absent = hashlib.sha256(canonical_with_absent.encode("utf-8")).hexdigest()
            if hash_with_null == hash_with_absent:
                raise AssertionError(f"{test_id} failed: {vector_id} null and absent hashes must differ")

        elif vector_id == "CAN-NEG-005":
            try:
                load_json_rejecting_duplicate_keys(vector["invalid_input"])
            except ValueError:
                pass
            else:
                raise AssertionError(f"{test_id} failed: {vector_id} duplicate keys were not rejected")
        else:
            raise AssertionError(f"{test_id} failed: unsupported negative canonical vector id: {vector_id}")

        checked += 1

    if checked == 0:
        raise AssertionError(f"{test_id} failed: no negative canonical vectors found")


def validate_delegation_scope_superset(
    parent_payload_path: Path, delegated_payload_path: Path, test_id: str
) -> None:
    parent_payload = load_json(parent_payload_path)
    delegated_payload = load_json(delegated_payload_path)

    parent_scope = set(parent_payload.get("aas:delegated_scope", []))
    delegated_scope = set(delegated_payload.get("aas:delegated_scope", []))

    if not parent_scope:
        raise AssertionError(f"{test_id} failed: parent vector must include aas:delegated_scope")
    if not delegated_scope:
        raise AssertionError(f"{test_id} failed: delegated vector must include aas:delegated_scope")
    if delegated_scope.issubset(parent_scope):
        raise AssertionError(
            f"{test_id} failed: expected delegated scope superset violation but scope was subset: {delegated_scope}"
        )


def validate_task_transitions(vector_path: Path, test_id: str) -> None:
    vectors = load_json(vector_path)
    allowed_edges = {
        ("submitted", "working"),
        ("submitted", "canceled"),
        ("submitted", "failed"),
        ("working", "input_required"),
        ("working", "awaiting_approval"),
        ("working", "completed"),
        ("working", "failed"),
        ("working", "canceled"),
        ("input_required", "working"),
        ("input_required", "canceled"),
        ("input_required", "failed"),
        ("awaiting_approval", "working"),
        ("awaiting_approval", "canceled"),
        ("awaiting_approval", "failed"),
    }

    for edge in vectors["allowed"]:
        pair = tuple(edge)
        if pair not in allowed_edges:
            raise AssertionError(f"{test_id} failed: expected allowed edge missing from spec: {pair}")

    for edge in vectors["forbidden"]:
        pair = tuple(edge)
        if pair in allowed_edges:
            raise AssertionError(f"{test_id} failed: expected forbidden edge is allowed by spec: {pair}")


def validate_manifest_wire_pair(
    manifest_validator: jsonschema.Draft202012Validator,
    wire_validator: jsonschema.Draft202012Validator,
    manifest_path: Path,
    wire_path: Path,
    test_id: str,
    expect_pass: bool,
) -> None:
    """Cross-validate a manifest and handshake wire document pair.

    Validates each document against its schema independently, then applies
    cross-document rules that enforce consistency between the manifest's
    declared conformance level and the wire protocol's token/flow configuration.
    """
    manifest = load_json(manifest_path)
    wire = load_json(wire_path)

    # Validate each document against its own schema first
    manifest_errors = list(manifest_validator.iter_errors(manifest))
    wire_errors = list(wire_validator.iter_errors(wire))

    if manifest_errors:
        if expect_pass:
            first = manifest_errors[0]
            raise AssertionError(f"{test_id} failed: manifest schema error: {first.message}")
        return

    if wire_errors:
        if expect_pass:
            first = wire_errors[0]
            raise AssertionError(f"{test_id} failed: wire schema error: {first.message}")
        return

    # Cross-document rules
    cross_violations: list[str] = []
    conformance_level = manifest.get("conformance_level", "core")
    handshake = manifest.get("handshake", {})
    flows = wire.get("flows", {})

    # Rule 1: operational+ requires JWT for delegation tokens
    delegation = flows.get("delegation_token")
    if conformance_level in {"operational", "governed"} and delegation:
        if delegation.get("token_format") != "jwt":
            cross_violations.append(
                f"operational+ requires token_format 'jwt', got '{delegation.get('token_format')}'"
            )

    # Rule 2: nonce_challenge_required implies agent_assertion flow exists
    if handshake.get("nonce_challenge_required") and "agent_assertion" not in flows:
        cross_violations.append(
            "manifest requires nonce challenge but wire document has no agent_assertion flow"
        )

    # Rule 3: risk_ceiling_binding_required implies aas:risk_ceiling in JWT claims
    if handshake.get("risk_ceiling_binding_required") and delegation:
        if delegation.get("token_format") == "jwt":
            claims = delegation.get("required_claims", [])
            if "aas:risk_ceiling" not in claims:
                cross_violations.append(
                    "risk_ceiling_binding_required but 'aas:risk_ceiling' not in required_claims"
                )

    if expect_pass and cross_violations:
        raise AssertionError(f"{test_id} failed: cross-validation errors: {'; '.join(cross_violations)}")
    if not expect_pass and not cross_violations:
        raise AssertionError(f"{test_id} failed: expected cross-validation failure but pair passed all rules")


def check_template_patterns(test_id: str) -> None:
    file_checks = [
        (
            TEMPLATES / "backend-fastapi" / "app" / "main.py",
            [
                "/.well-known/aas.json",
                "/.well-known/aas-handshake.json",
                "X-Approval-Token",
                "application/problem+json",
                "handshake",
                "protocol_version",
                "revocation",
                "trust_tiers",
                "certification",
            ],
        ),
        (
            TEMPLATES / "backend-node-express" / "src" / "server.js",
            [
                "/.well-known/aas.json",
                "/.well-known/aas-handshake.json",
                "X-Approval-Token",
                "application/problem+json",
                "handshake",
                "protocol_version",
                "revocation",
                "trust_tiers",
                "certification",
            ],
        ),
        (
            TEMPLATES / "backend-go-fiber" / "main.go",
            [
                "/.well-known/aas.json",
                "/.well-known/aas-handshake.json",
                "X-Approval-Token",
                "application/problem+json",
                "handshake",
                "protocol_version",
                "revocation",
                "trust_tiers",
                "certification",
            ],
        ),
        (
            TEMPLATES / "web-nextjs-react" / "app" / ".well-known" / "aas.json" / "route.ts",
            [
                "standard",
                "AAS",
                "operations",
                "handshake",
                "/.well-known/aas-handshake.json",
                "trust_tiers",
                "economic_controls",
                "portability_profile",
                "compliance_profile",
                "certification",
            ],
        ),
        (
            TEMPLATES / "web-nextjs-react" / "app" / ".well-known" / "aas-handshake.json" / "route.ts",
            [
                "protocol_version",
                "agent_assertion",
                "delegation_token",
                "step_up_approval",
                "revocation",
            ],
        ),
        (
            TEMPLATES / "web-nextjs-react" / "app" / "api" / "v1" / "accounts" / "[accountId]" / "route.ts",
            ["x-approval-token", "application/problem+json"],
        ),
    ]

    for file_path, _ in file_checks:
        if not file_path.exists():
            raise AssertionError(f"{test_id} failed: required template file missing: {file_path}")

    for file_path, required_markers in file_checks:
        text = file_path.read_text(encoding="utf-8")
        for marker in required_markers:
            if marker not in text:
                raise AssertionError(f"{test_id} failed: '{marker}' not found in {file_path}")


def check_client_patterns(test_id: str) -> None:
    mobile_file = TEMPLATES / "mobile-react-native" / "App.tsx"
    if not mobile_file.exists():
        raise AssertionError(f"{test_id} failed: required client template missing: {mobile_file}")

    text = mobile_file.read_text(encoding="utf-8")
    required_markers = [
        "/.well-known/aas.json",
        "AASHandshakeWire",
        "handshake.discovery_url",
        "fetchHandshakeWire",
        "callback_mechanism",
        "request_body_field",
        "conformance_level",
        "handshake",
        "economic_controls",
        "ProblemDetails",
        "error_code",
        "retryable",
        "x-approval-token",
        "high-risk blocked",
    ]
    for marker in required_markers:
        if marker not in text:
            raise AssertionError(f"{test_id} failed: '{marker}' not found in {mobile_file}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run AAS conformance checks")
    parser.add_argument(
        "--level",
        choices=["core", "operational", "governed"],
        default="core",
        help="Conformance level to validate (default: core)",
    )
    return parser.parse_args()


def should_run(selected_level: str, min_level: str) -> bool:
    return LEVEL_RANK[selected_level] >= LEVEL_RANK[min_level]


def main() -> int:
    args = parse_args()
    registry = build_registry()
    manifest_v04 = load_validator(SCHEMAS / "aas-manifest-v0.4.schema.json", registry)
    manifest_v06 = load_validator(SCHEMAS / "aas-manifest-v0.6.schema.json", registry)
    problem_v04 = load_validator(SCHEMAS / "aas-problem-v0.4.schema.json", registry)
    handshake_v04 = load_validator(SCHEMAS / "aas-handshake-profile.schema.json", registry)
    threat_model = load_validator(SCHEMAS / "aas-threat-model.schema.json", registry)
    certification = load_validator(SCHEMAS / "aas-certification-evidence.schema.json", registry)
    portability = load_validator(SCHEMAS / "aas-portability-profile.schema.json", registry)
    economic = load_validator(SCHEMAS / "aas-economic-controls.schema.json", registry)
    slo = load_validator(SCHEMAS / "aas-slo.schema.json", registry)
    audit_event = load_validator(SCHEMAS / "aas-audit-event.schema.json", registry)
    audit_event_v06 = load_validator(SCHEMAS / "aas-audit-event-v0.6.schema.json", registry)
    handshake_wire = load_validator(SCHEMAS / "aas-handshake-wire-v0.5.schema.json", registry)
    handshake_wire_v06 = load_validator(SCHEMAS / "aas-handshake-wire-v0.6.schema.json", registry)
    axa_assurance = load_validator(SCHEMAS / "aas-agent-assurance-v0.6.schema.json", registry)
    axa_catalog = load_validator(SCHEMAS / "aas-challenge-catalog-v0.6.schema.json", registry)
    axa_state_grammar = load_validator(SCHEMAS / "aas-challenge-state-grammar-v0.6.schema.json", registry)
    axa_delegation = load_validator(SCHEMAS / "aas-delegation-v0.6.schema.json", registry)
    error_code_v06 = load_validator(SCHEMAS / "aas-error-codes-v0.6.schema.json", registry)

    checks: list[tuple[str, str, Callable[[], None]]] = [
        ("AAS-P-001", "core", lambda: expect_valid(manifest_v04, VECTORS / "positive" / "manifest-v0.4-core.json", "AAS-P-001")),
        ("AAS-P-001-OP", "operational", lambda: expect_valid(manifest_v04, VECTORS / "positive" / "manifest-v0.4-operational.json", "AAS-P-001-OP")),
        ("AAS-P-001-GOV", "governed", lambda: expect_valid(manifest_v04, VECTORS / "positive" / "manifest-v0.4-governed.json", "AAS-P-001-GOV")),
        ("AAS-P-001-HS", "core", lambda: expect_invalid(manifest_v04, VECTORS / "negative" / "manifest-v0.4-core-missing-handshake.json", "AAS-P-001-HS")),
        ("AAS-P-001-TT", "governed", lambda: expect_invalid(manifest_v04, VECTORS / "negative" / "manifest-v0.4-missing-trust.json", "AAS-P-001-TT")),
        ("AAS-P-002", "operational", lambda: expect_invalid(manifest_v04, VECTORS / "negative" / "manifest-v0.4-high-risk-no-approval.json", "AAS-P-002")),
        ("AAS-P-002B", "operational", lambda: expect_invalid(manifest_v04, VECTORS / "negative" / "manifest-v0.4-unknown-high-risk.json", "AAS-P-002B")),
        ("AAS-P-002C", "operational", lambda: expect_invalid(manifest_v04, VECTORS / "negative" / "manifest-v0.4-unknown-bad-assurance.json", "AAS-P-002C")),
        ("AAS-P-003", "governed", lambda: expect_invalid(manifest_v04, VECTORS / "negative" / "manifest-v0.4-api-key-prod.json", "AAS-P-003")),
        ("AAS-P-004", "core", lambda: expect_valid(problem_v04, VECTORS / "positive" / "problem-v0.4-budget.json", "AAS-P-004")),
        ("AAS-P-005", "core", lambda: expect_invalid(problem_v04, VECTORS / "negative" / "problem-v0.4-invalid-code.json", "AAS-P-005")),
        ("AAS-P-006", "operational", lambda: validate_task_transitions(VECTORS / "positive" / "task-transitions.json", "AAS-P-006")),
        ("AAS-P-007A", "governed", lambda: expect_valid(threat_model, VECTORS / "positive" / "threat-model-v0.4.json", "AAS-P-007A")),
        ("AAS-P-007B", "governed", lambda: expect_invalid(threat_model, VECTORS / "negative" / "threat-model-invalid-category-v0.4.json", "AAS-P-007B")),
        ("AAS-P-008A", "governed", lambda: expect_valid(certification, VECTORS / "positive" / "certification-v0.4.json", "AAS-P-008A")),
        ("AAS-P-008B", "governed", lambda: expect_invalid(certification, VECTORS / "negative" / "certification-missing-artifacts-v0.4.json", "AAS-P-008B")),
        ("AAS-P-009A", "governed", lambda: expect_valid(portability, VECTORS / "positive" / "portability-v0.4.json", "AAS-P-009A")),
        ("AAS-P-009B", "governed", lambda: expect_invalid(portability, VECTORS / "negative" / "portability-missing-mapping-v0.4.json", "AAS-P-009B")),
        ("AAS-P-010A", "operational", lambda: expect_valid(economic, VECTORS / "positive" / "economic-v0.4.json", "AAS-P-010A")),
        ("AAS-P-010B", "operational", lambda: expect_invalid(economic, VECTORS / "negative" / "economic-invalid-policy-v0.4.json", "AAS-P-010B")),
        ("AAS-P-011A", "operational", lambda: expect_valid(slo, VECTORS / "positive" / "slo-v0.4.json", "AAS-P-011A")),
        ("AAS-P-011B", "operational", lambda: expect_invalid(slo, VECTORS / "negative" / "slo-invalid-rate-v0.4.json", "AAS-P-011B")),
        ("AAS-P-012", "governed", lambda: check_template_patterns("AAS-P-012")),
        ("AAS-P-013", "governed", lambda: check_template_patterns("AAS-P-013")),
        ("AAS-P-014A", "core", lambda: expect_valid(handshake_v04, VECTORS / "positive" / "handshake-v0.4.json", "AAS-P-014A")),
        ("AAS-P-014B", "core", lambda: expect_invalid(handshake_v04, VECTORS / "negative" / "handshake-v0.4-no-nonce.json", "AAS-P-014B")),
        ("AAS-P-014C", "operational", lambda: expect_valid(handshake_wire, VECTORS / "positive" / "handshake-wire-v0.5.json", "AAS-P-014C")),
        ("AAS-P-015A", "operational", lambda: validate_manifest_wire_pair(manifest_v04, handshake_wire, VECTORS / "positive" / "manifest-v0.4-operational.json", VECTORS / "positive" / "handshake-wire-v0.5-pair-operational.json", "AAS-P-015A", expect_pass=True)),
        ("AAS-P-015B", "operational", lambda: validate_manifest_wire_pair(manifest_v04, handshake_wire, VECTORS / "positive" / "manifest-v0.4-operational.json", VECTORS / "negative" / "handshake-wire-v0.5-opaque-operational.json", "AAS-P-015B", expect_pass=False)),
        ("AAS-P-015C", "governed", lambda: validate_manifest_wire_pair(manifest_v04, handshake_wire, VECTORS / "positive" / "manifest-v0.4-governed.json", VECTORS / "negative" / "handshake-wire-v0.5-missing-risk-claim.json", "AAS-P-015C", expect_pass=False)),
        ("AAS-P-016B", "governed", lambda: expect_valid(handshake_wire, VECTORS / "positive" / "handshake-wire-v0.5-revocation-only.json", "AAS-P-016B")),
        ("AAS-P-016A", "governed", lambda: expect_invalid(handshake_wire, VECTORS / "negative" / "handshake-wire-v0.5-bad-revocation.json", "AAS-P-016A")),
        ("AAS-P-017", "operational", lambda: expect_valid(manifest_v06, VECTORS / "positive" / "manifest-v0.6-operational.json", "AAS-P-017")),
        ("AAS-P-018", "operational", lambda: expect_invalid(manifest_v06, VECTORS / "negative" / "manifest-v0.6-operational-no-axa.json", "AAS-P-018")),
        ("AAS-P-019", "operational", lambda: expect_invalid(manifest_v06, VECTORS / "negative" / "manifest-v0.6-operational-no-etag.json", "AAS-P-019")),
        ("AAS-A-001", "governed", lambda: expect_valid(audit_event, VECTORS / "positive" / "audit-event-v0.4.json", "AAS-A-001")),
        ("AAS-A-002", "governed", lambda: expect_invalid(audit_event, VECTORS / "negative" / "audit-event-v0.4-no-approver.json", "AAS-A-002")),
        ("AAS-A-003", "governed", lambda: expect_invalid(audit_event, VECTORS / "negative" / "audit-event-v0.4-bad-hash.json", "AAS-A-003")),
        ("AAS-A-004", "governed", lambda: expect_valid(audit_event_v06, VECTORS / "positive" / "axa-audit-event-v0.6-rechallenge.json", "AAS-A-004")),
        ("AAS-A-005", "governed", lambda: expect_valid(audit_event_v06, VECTORS / "positive" / "axa-audit-event-v0.6-delegation.json", "AAS-A-005")),
        ("AAS-A-006", "governed", lambda: expect_invalid(audit_event_v06, VECTORS / "negative" / "axa-audit-event-v0.6-axa-no-context.json", "AAS-A-006")),
        ("AXA-S01", "operational", lambda: expect_valid(axa_assurance, VECTORS / "positive" / "axa-assurance-v0.6-operational.json", "AXA-S01")),
        ("AXA-S02", "operational", lambda: expect_valid(axa_assurance, VECTORS / "positive" / "axa-assurance-v0.6-governed.json", "AXA-S02")),
        ("AXA-S03", "operational", lambda: expect_invalid(axa_assurance, VECTORS / "negative" / "axa-assurance-v0.6-missing-A0.json", "AXA-S03")),
        ("AXA-S04", "operational", lambda: expect_invalid(axa_assurance, VECTORS / "negative" / "axa-assurance-v0.6-attestation-no-types.json", "AXA-S04")),
        ("AXA-S05", "operational", lambda: expect_invalid(axa_assurance, VECTORS / "negative" / "axa-assurance-v0.6-periodic-no-interval.json", "AXA-S05")),
        ("AXA-S06", "operational", lambda: expect_invalid(axa_assurance, VECTORS / "negative" / "axa-assurance-v0.6-deprecated-no-date.json", "AXA-S06")),
        ("AXA-S07", "operational", lambda: expect_valid(axa_catalog, VECTORS / "positive" / "axa-challenge-catalog-v0.6.json", "AXA-S07")),
        ("AXA-S08", "operational", lambda: expect_invalid(axa_catalog, VECTORS / "negative" / "axa-catalog-v0.6-removed-mvcs.json", "AXA-S08")),
        ("AXA-S09", "operational", lambda: expect_invalid(axa_catalog, VECTORS / "negative" / "axa-catalog-v0.6-deprecated-no-until.json", "AXA-S09")),
        ("AXA-S10", "operational", lambda: expect_valid(axa_state_grammar, VECTORS / "positive" / "axa-state-grammar-v0.6.json", "AXA-S10")),
        ("AXA-S11", "operational", lambda: expect_valid(axa_delegation, VECTORS / "positive" / "axa-delegation-v0.6.json", "AXA-S11")),
        ("AXA-S12", "operational", lambda: expect_invalid(axa_delegation, VECTORS / "negative" / "axa-delegation-v0.6-cycle.json", "AXA-S12")),
        ("AXA-D01", "operational", lambda: expect_invalid(axa_delegation, VECTORS / "negative" / "axa-delegation-v0.6-depth-exceeded.json", "AXA-D01")),
        ("AXA-D03", "operational", lambda: validate_delegation_scope_superset(VECTORS / "positive" / "axa-delegation-v0.6.json", VECTORS / "negative" / "axa-delegation-v0.6-scope-superset.json", "AXA-D03")),
        ("AXA-S13", "operational", lambda: expect_valid(handshake_wire_v06, VECTORS / "positive" / "axa-handshake-wire-v0.6.json", "AXA-S13")),
        ("AXA-S14", "operational", lambda: expect_invalid(handshake_wire_v06, VECTORS / "negative" / "axa-wire-v0.6-bad-revocation.json", "AXA-S14")),
        ("AXA-S15", "operational", lambda: expect_invalid(handshake_wire_v06, VECTORS / "negative" / "axa-wire-v0.6-challenge-too-few-types.json", "AXA-S15")),
        ("AXA-S16", "operational", lambda: expect_error_code_valid(error_code_v06, VECTORS / "positive" / "axa-error-codes-v0.6-rechallenge.json", "AXA-S16")),
        ("AXA-S17", "operational", lambda: expect_error_code_invalid(error_code_v06, VECTORS / "negative" / "axa-error-code-v0.6-invalid.json", "AXA-S17")),
        ("AXA-S18", "operational", lambda: check_canonical_positive_vectors(VECTORS / "positive" / "aas-canonical-test-vectors-v0.6.json", "AXA-S18")),
        ("AXA-S19", "operational", lambda: check_canonical_negative_vectors(VECTORS / "positive" / "aas-canonical-test-vectors-v0.6.json", "AXA-S19")),
        ("AAS-C-001", "core", lambda: check_client_patterns("AAS-C-001")),
        ("AAS-C-002", "operational", lambda: check_client_patterns("AAS-C-002")),
        ("AAS-C-003", "operational", lambda: check_client_patterns("AAS-C-003")),
        ("AAS-C-004", "governed", lambda: check_client_patterns("AAS-C-004")),
        ("AAS-C-005", "core", lambda: check_client_patterns("AAS-C-005")),
    ]

    selected_checks = [check for check in checks if should_run(args.level, check[1])]
    for test_id, _, fn in selected_checks:
        fn()
        print(f"PASS {test_id}")

    print(f"All AAS conformance checks passed for level: {args.level} (baseline v0.4/v0.5 + AXA v0.6)")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as exc:
        print(f"FAIL {exc}")
        raise SystemExit(1)

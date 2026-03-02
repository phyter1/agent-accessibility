# Agentic Accessibility Standard (AAS) v0.4

Status: Legacy draft (superseded by v0.5 on March 1, 2026)  
Date: March 1, 2026

## 1. Purpose
AAS defines interoperability and governance requirements for software-agent-accessible systems.

A system is "agentically accessible" when agents can discover capabilities, execute safely, recover deterministically, and operate under explicit trust, compliance, economic, and authorization boundaries without out-of-band interpretation.

## 2. Scope
AAS applies to machine-facing HTTP/JSON APIs and equivalent tool interfaces.

AAS does not define human-facing UX requirements.

## 3. Normative Language
The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, and MAY are interpreted as in RFC 2119 and RFC 8174.

## 4. Conformance and Adoption Path
Conformance classes:
1. Provider
2. Client

Conformance levels:
1. `core`
2. `operational`
3. `governed`

Rule of interpretation by level:
- If a requirement is marked `Core`, it is REQUIRED for all levels.
- If a requirement is marked `Operational+`, it is REQUIRED for `operational` and `governed`, and SHOULD for `core`.
- If a requirement is marked `Governed`, it is REQUIRED for `governed`, and SHOULD for lower levels.

A conformant implementation MUST pass required tests for its selected level in `tests/conformance-matrix.md`.

## 5. Provider Requirements

### 5.1 Manifest and Discovery
- `Core`: Provider MUST publish `/.well-known/aas.json`.
- `Core`: Manifest MUST validate against `schemas/aas-manifest-v0.4.schema.json`.
- `Core`: Manifest MUST include a handshake profile (`schemas/aas-handshake-profile.schema.json`).
- `Operational+`: Manifest MUST include trust tiers, economic controls, and SLOs.
- `Governed`: Manifest MUST include portability profile, change policy, compliance profile, threat model reference, and certification metadata.

### 5.2 Contract Stability
- `Core`: Operation IDs MUST be stable and unique.
- `Core`: Operation schemas MUST be versioned and immutable.
- `Core`: Breaking changes MUST increment major version.
- `Operational+`: Deprecated operations MUST include `sunset_at`.
- `Governed`: Deprecated operations SHOULD include replacement operation IDs and migration notes.

### 5.3 Deterministic Execution
- `Core`: Mutating operations MUST declare `idempotent`.
- `Core`: Idempotent operations MUST honor `Idempotency-Key`.
- `Operational+`: Providers MUST define explicit task state transitions and enforce allowed edges.

### 5.4 Error Semantics
- `Core`: Errors MUST use `application/problem+json` and validate against `schemas/aas-problem-v0.4.schema.json`.
- `Core`: `error_code` MUST come from `schemas/aas-error-codes-v0.4.schema.json`.
- `Core`: Retry behavior MUST be machine-readable (`retryable`, optional `retry_after_seconds`).

### 5.5 Trust and Safety Boundaries
- `Operational+`: Providers MUST classify agent callers by trust tier.
- `Operational+`: Trust tiers MUST constrain max risk tier and request rates.
- `Operational+`: High-risk operations MUST require explicit human approval.

### 5.6 Adversarial Resilience
- `Governed`: Providers MUST maintain a machine-readable threat model (`schemas/aas-threat-model.schema.json`).
- `Governed`: Providers MUST document mitigations for injection, replay, privilege escalation, schema poisoning, and data exfiltration.
- `Governed`: Providers MUST emit immutable audit events for sensitive actions.

### 5.7 Economic Accessibility
- `Operational+`: Providers MUST publish request/response token budgets and latency budgets.
- `Operational+`: Providers MUST define overload/degradation policy (`reject`, `summarize`, `batch`, or `cached`).
- `Operational+`: Clients MUST be able to discover these limits before invocation.

### 5.8 Portability
- `Governed`: Providers MUST publish a portability profile describing supported protocol mappings and fallback behavior.
- `Governed`: Providers MUST expose a minimum interoperable subset for baseline clients.

### 5.9 Observability and SLOs
- `Operational+`: Providers MUST publish SLO targets for success rate, latency, approval wait, and policy false-positive rate.
- `Governed`: Providers SHOULD report burn-rate against SLOs in ops telemetry.

### 5.10 Change Management
- `Governed`: Providers MUST define compatibility and deprecation windows.
- `Governed`: Providers MUST provide migration paths for breaking changes.

### 5.11 Compliance and Data Governance
- `Governed`: Providers MUST publish data residency and retention constraints.
- `Governed`: Providers MUST declare PII handling posture.

### 5.12 Certification Evidence
- `Governed`: Providers MUST publish certification metadata and evidence artifact digests.
- `Governed`: Certification MUST be one of: `self_attested`, `peer_reviewed`, `third_party_audited`.

### 5.13 Handshake and Delegated Authorization
- `Core`: Providers MUST support handshake discovery via `handshake.discovery_url`.
- `Core`: Providers MUST require nonce challenge-response proof for session establishment.
- `Operational+`: Providers MUST bind issued access tokens to declared scope, risk ceiling, and TTL.
- `Operational+`: Providers MUST support explicit step-up flow for high-risk operations.
- `Governed`: Providers MUST support immediate revocation and publish revocation endpoint semantics.
- `Governed`: Providers MUST emit signed or hash-linked handshake/audit receipts for sensitive actions.

## 6. Client Requirements
- `Core`: Clients MUST fetch and parse manifest before execution.
- `Core`: Clients MUST execute handshake flow before invoking protected operations.
- `Core`: Clients MUST avoid schema-unsafe free-text parsing for control flow.
- `Operational+`: Clients MUST enforce trust-tier/risk-tier compatibility when routing actions.
- `Operational+`: Clients MUST respect economic budgets and retry policies.
- `Governed`: Clients MUST treat approval-required failures as hard stops with no automatic bypass behavior.
- `Governed`: Clients MUST support revocation handling and terminate invalidated sessions.

## 7. Minimum Viable Conformance (Under 1 Week)
Goal: reach `core` conformance quickly, then iterate.

Day 1:
1. Publish `/.well-known/aas.json`.
2. Add operation IDs, risk tiers, idempotency flags, and handshake metadata.

Day 2:
1. Adopt `application/problem+json` responses.
2. Add valid `error_code` values and retry fields.

Day 3:
1. Implement nonce challenge-response handshake for one client flow.
2. Enforce high-risk approval gate behavior on at least one operation.

Day 4:
1. Add conformance vectors for one valid/invalid problem and one valid handshake profile.
2. Run `python tests/conformance/validate_conformance.py --level core`.

Day 5:
1. Fix failing checks.
2. Freeze a `core` baseline manifest and operation contracts.

Optional Days 6-7:
1. Add trust tiers + budgets.
2. Move to `operational` checks.

## 8. Required Artifacts
- `schemas/aas-manifest-v0.4.schema.json`
- `schemas/aas-problem-v0.4.schema.json`
- `schemas/aas-error-codes-v0.4.schema.json`
- `schemas/aas-handshake-profile.schema.json`
- `schemas/aas-agent-trust-tiers.schema.json`
- `schemas/aas-economic-controls.schema.json`
- `schemas/aas-portability-profile.schema.json`
- `schemas/aas-slo.schema.json`
- `schemas/aas-threat-model.schema.json`
- `schemas/aas-certification-evidence.schema.json`
- `tests/conformance/validate_conformance.py`
- `tests/conformance-matrix.md`

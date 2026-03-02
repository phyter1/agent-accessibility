# Agentic Accessibility Standard (AAS) v0.5

Status: Draft (community proposal)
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
- `Operational+`: High-risk operations (`risk_tier: "high"`) MUST require explicit human approval (`requires_human_approval: true`).

#### 5.5.1 Medium-Risk Tier Semantics

Operations with `risk_tier: "medium"` do not mandate human approval at the standard level. Providers MAY require approval for medium-risk operations as a matter of local policy. This is intentional: `medium` is the provider-discretion zone where organizational risk appetite determines whether human-in-the-loop is warranted, while `high` is the universal approval gate enforced by the schema.

### 5.6 Adversarial Resilience

- `Governed`: Providers MUST maintain a machine-readable threat model (`schemas/aas-threat-model.schema.json`).
- `Governed`: Providers MUST document mitigations for injection, replay, privilege escalation, schema poisoning, and data exfiltration.
- `Governed`: Providers MUST emit immutable audit events for sensitive actions.

#### 5.6.1 Audit Event Structure

- `Governed`: Audit events MUST validate against `schemas/aas-audit-event.schema.json`.
- `Governed`: Audit events MUST use hash-linked chains (`event_hash` + `prev_event_hash`) for tamper evidence.
- `Governed`: Events with `decision: "approved"` MUST include `approver_id` for attribution.
- `Governed`: The first event in a chain MUST use `prev_event_hash: "genesis"` as the chain anchor.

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

#### 5.13.1 Handshake Wire Protocol (New in v0.5)

The document served at `handshake.discovery_url` MUST conform to `schemas/aas-handshake-wire-v0.5.schema.json`. This document is versioned independently of the manifest via its `protocol_version` field.

The wire protocol defines three flows:

**Agent Assertion Flow:**

- `Core`: When `nonce_challenge_required` is `true` in the manifest handshake profile, the wire document MUST include an `agent_assertion` flow.
- `Core`: The nonce algorithm MUST be one of `ed25519` or `es256`. Symmetric algorithms (e.g., HMAC) are not permitted for inter-provider handshake to avoid shared-secret distribution.
- `Core`: The proof format MUST be `jws-compact` or `raw-signature`.

**Delegation Token Flow:**

- `Core`: The wire document MAY include a `delegation_token` flow.
- `Operational+`: When a `delegation_token` flow is present, `token_format` MUST be `"jwt"`. Opaque tokens are permitted only at `core` conformance.
- `Operational+`: When `token_format` is `"jwt"`, the wire document MUST include `jwks_uri` for token verification.
- `Operational+`: When `risk_ceiling_binding_required` is `true` in the manifest, `required_claims` MUST include `"aas:risk_ceiling"`.

**AAS JWT Minimum Claim Set:**

When `token_format` is `"jwt"`, issued tokens MUST include the following claims:

| Claim | Type | Description |
|-------|------|-------------|
| `iss` | string | Token issuer (provider identifier) |
| `sub` | string | Agent identity (entity the token was issued to) |
| `aud` | string | Intended audience (provider's `service.base_url`) |
| `exp` | integer | Expiration (UNIX timestamp, aligned with `token_ttl_seconds`) |
| `iat` | integer | Issued-at (UNIX timestamp) |
| `jti` | string | Unique token ID (for revocation reference) |
| `aas:scope` | string[] | Bound scopes (subset of `auth.scopes_supported`) |
| `aas:risk_ceiling` | string | Max risk tier this token permits |
| `aas:trust_tier` | string | Trust tier of the bearer |
| `aas:delegation_depth` | integer | Current chain depth (0 = original issuance) |

Claims prefixed with `aas:` are private claims per RFC 7519 Section 4.3 to avoid collision with registered claims.

**Step-Up Approval Flow:**

- `Operational+`: Providers MUST support `polling` as the baseline callback mechanism. Agents poll a status endpoint to learn the approval decision.
- `Governed`: Providers SHOULD additionally support `webhook` callbacks for reduced latency. When `callback_mechanism` is `"webhook"`, the wire document MUST declare `webhook_events`.
- `Operational+`: Approval requests MUST have a bounded TTL (`approval_ttl_seconds`, 60–86400 seconds).

#### 5.13.2 Revocation Protocol (New in v0.5)

- `Governed`: The `revocation_endpoint` declared in the handshake profile MUST accept token revocation requests.
- `Governed`: Revocation request: `POST` to the revocation endpoint with JSON body `{ "jti": "<token-id>" }`.
- `Governed`: Revocation responses:
  - `204 No Content`: Token successfully revoked.
  - `404 Not Found`: Token ID not recognized.
  - `409 Conflict`: Token already revoked.
- `Governed`: Revoked tokens MUST be rejected immediately on subsequent use. Providers MUST NOT honor revoked tokens for any operation regardless of remaining TTL.

### 5.14 Cross-Document Conformance (New in v0.5)

The conformance runner validates consistency between the manifest and the handshake wire document using local fixture pairs. The following cross-document rules are enforced:

1. If `manifest.conformance_level` is `operational` or `governed`, then `wire.flows.delegation_token.token_format` MUST be `"jwt"`.
2. If `manifest.handshake.nonce_challenge_required` is `true`, then `wire.flows.agent_assertion` MUST exist.
3. If `manifest.handshake.risk_ceiling_binding_required` is `true` and `token_format` is `"jwt"`, then `wire.flows.delegation_token.required_claims` MUST include `"aas:risk_ceiling"`.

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
- `schemas/aas-handshake-wire-v0.5.schema.json` *(new in v0.5)*
- `schemas/aas-agent-trust-tiers.schema.json`
- `schemas/aas-economic-controls.schema.json`
- `schemas/aas-portability-profile.schema.json`
- `schemas/aas-slo.schema.json`
- `schemas/aas-audit-event.schema.json`
- `schemas/aas-threat-model.schema.json`
- `schemas/aas-certification-evidence.schema.json`
- `tests/conformance/validate_conformance.py`
- `tests/conformance-matrix.md`

## 9. Change Log

### v0.5 (March 1, 2026)

- Added handshake wire protocol schema (`aas-handshake-wire-v0.5.schema.json`) defining nonce challenge-response, delegation token, and step-up approval flows.
- Mandated JWT token format at `operational+` conformance with defined AAS claim set.
- Added cross-document conformance validation (manifest + wire protocol pair checks).
- Documented medium-risk tier semantics (Section 5.5.1): provider-discretion zone, not a universal approval gate.
- Added audit event structure requirements (Section 5.6.1): hash chain, approver attribution, genesis anchor.
- Added revocation protocol (Section 5.13.2): `POST /revoke` with `jti`, responses `204`/`404`/`409`.
- Added trust tier negative conformance checks (AAS-P-002B, AAS-P-002C).
- Added audit event conformance checks (AAS-A-001 through AAS-A-003).
- Added wire protocol conformance checks (AAS-P-014C, AAS-P-015A through AAS-P-015C).
- Conformance suite: 39 checks (up from 28 in v0.4).

### v0.4

- Initial public draft with three-level conformance ladder (`core`, `operational`, `governed`).
- Handshake profile with nonce, scope binding, and risk ceiling enforcement.
- Retained as legacy reference during v0.5 transition.

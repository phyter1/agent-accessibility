# Agentic Accessibility Standard (AAS) v0.6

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
- `Core`: Manifest MUST validate against `schemas/aas-manifest-v0.6.schema.json`.
- `Core`: Manifest MUST include a handshake profile (`schemas/aas-handshake-profile.schema.json`).
- `Operational+`: Manifest MUST include trust tiers, economic controls, SLOs, AXA profile, and manifest etag.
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
- `Core`: `error_code` MUST come from `schemas/aas-error-codes-v0.6.schema.json`.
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

- `Governed`: Audit events MUST validate against `schemas/aas-audit-event-v0.6.schema.json`.
- `Governed`: Audit events MUST use hash-linked chains (`event_hash` + `prev_event_hash`) for tamper evidence.
- `Governed`: Events with `decision: "approved"` MUST include `approver_id` for attribution.
- `Governed`: The first event in a chain MUST use `prev_event_hash: "genesis"` as the chain anchor.
- `Governed`: AXA events (event types prefixed with `axa_`) MUST include `axa_context` with assurance level and relevant challenge/behavioral/delegation context.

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

#### 5.13.1 Handshake Wire Protocol

The document served at `handshake.discovery_url` MUST conform to `schemas/aas-handshake-wire-v0.6.schema.json`. This document is versioned independently of the manifest via its `protocol_version` field.

The wire protocol defines the following flows:

**Agent Assertion Flow:**

- `Core`: When `nonce_challenge_required` is `true` in the manifest handshake profile, the wire document MUST include an `agent_assertion` flow.
- `Core`: The nonce algorithm MUST be one of `ed25519` or `es256`. Symmetric algorithms (e.g., HMAC) are not permitted for inter-provider handshake to avoid shared-secret distribution.
- `Core`: The proof format MUST be `jws-compact` or `raw-signature`.
- `Operational+`: When AXA is configured, nonce requests MUST include `manifest_etag`. The provider MUST return `409 MANIFEST_STALE` on etag mismatch.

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

**AXA JWT Extended Claim Set (New in v0.6):**

When AXA is active, tokens MUST additionally include:

| Claim | Type | Description |
|-------|------|-------------|
| `aas:assurance_level` | string | Achieved AXA assurance level (A0-A3, A3_partial) |
| `aas:proof_id` | string | Unique proof identifier linking to challenge transcript |
| `aas:proof_methods` | string[] | Challenge types passed (e.g., `["compute_chain", "schema_transform"]`) |
| `aas:proof_score` | number | Aggregate challenge score (0-1) |
| `aas:behavioral_baseline_id` | string | Baseline identifier for behavioral monitoring (A2+ only) |
| `aas:rechallenge_policy` | string | Active rechallenge trigger set |
| `aas:attestation_class` | string | Attestation equivalence class (A3 only) |

**AXA Delegation Extended Claims (New in v0.6):**

Delegation tokens MUST additionally include:

| Claim | Type | Description |
|-------|------|-------------|
| `aas:delegator_sub` | string | Parent agent identity |
| `aas:root_sub` | string | Root orchestrator identity |
| `aas:delegation_fan_out` | integer | Current active delegated sessions from root |
| `aas:max_delegation_fan_out` | integer | Provider-enforced fan-out ceiling |
| `aas:delegated_scope` | string[] | Scoped permissions (subset of parent) |
| `aas:delegated_risk_ceiling` | string | Max risk tier (must not exceed parent) |
| `aas:delegation_path` | string[] | Ordered agent IDs in chain (no cycles) |

Claims prefixed with `aas:` are private claims per RFC 7519 Section 4.3 to avoid collision with registered claims.

**Step-Up Approval Flow:**

- `Operational+`: Providers MUST support `polling` as the baseline callback mechanism.
- `Governed`: Providers SHOULD additionally support `webhook` callbacks for reduced latency. When `callback_mechanism` is `"webhook"`, the wire document MUST declare `webhook_events`.
- `Operational+`: Approval requests MUST have a bounded TTL (`approval_ttl_seconds`, 60–86400 seconds).

#### 5.13.2 Revocation Protocol

- `Governed`: The `revocation_endpoint` declared in the handshake profile MUST accept token revocation requests.
- `Governed`: Revocation request: `POST` to the revocation endpoint with JSON body `{ "jti": "<token-id>" }`.
- `Governed`: Revocation responses:
  - `204 No Content`: Token successfully revoked.
  - `404 Not Found`: Token ID not recognized.
  - `409 Conflict`: Token already revoked.
- `Governed`: Revoked tokens MUST be rejected immediately on subsequent use. Providers MUST NOT honor revoked tokens for any operation regardless of remaining TTL.

### 5.14 Cross-Document Conformance

The conformance runner validates consistency between the manifest and the handshake wire document using local fixture pairs. The following cross-document rules are enforced:

1. If `manifest.conformance_level` is `operational` or `governed`, then `wire.flows.delegation_token.token_format` MUST be `"jwt"`.
2. If `manifest.handshake.nonce_challenge_required` is `true`, then `wire.flows.agent_assertion` MUST exist.
3. If `manifest.handshake.risk_ceiling_binding_required` is `true` and `token_format` is `"jwt"`, then `wire.flows.delegation_token.required_claims` MUST include `"aas:risk_ceiling"`.
4. *(New in v0.6)* If `manifest.conformance_level` is `operational` or `governed` and `manifest.axa_profile` is present, then `wire.flows.axa_challenge` MUST exist with at least 2 `supported_challenge_types`.
5. *(New in v0.6)* If `manifest.axa_profile.assurance_requirements` includes any level with `attestation_required: true`, then `wire.flows.axa_attestation` MUST exist.

### 5.15 Agent Execution Assurance (AXA) (New in v0.6)

AXA is a layered verification protocol that proves an entity accessing an AAS-compliant service is genuinely a software agent, not a human, not a proxy, and not a replay. AXA extends the v0.5 identity handshake with computational challenges, continuous behavioral monitoring, runtime attestation, and cryptographically-bound delegation.

#### 5.15.1 Assurance Levels

AXA defines five assurance levels:

| Level | Name | Requirements | Risk Ceiling |
|-------|------|-------------|--------------|
| A0 | Identity Only | Signed nonce proof | low |
| A1 | Identity + Challenge | A0 + computational challenge (compute_chain, schema_transform) | medium |
| A2 | Behavioral Assurance | A1 + state_traversal challenge + continuous behavioral monitoring | high |
| A3 | Runtime Attestation | A2 + TEE/SPIFFE attestation evidence | high |
| A3_partial | Soft Attestation | A2 + TPM attestation (weaker than A3) | medium |

- `Core`: AXA profile MAY be included in the manifest. When absent, all sessions operate at implicit A0.
- `Operational+`: AXA profile MUST be included in the manifest. Providers MUST publish `supported_assurance_levels` including at least `A0`.
- `Operational+`: A0 MUST always be in `supported_assurance_levels`.
- `Operational+`: Operations MAY declare `minimum_assurance_level` to override the provider default.

#### 5.15.2 Challenge Protocol

The AXA challenge protocol is a 4-step handshake:

1. **Nonce** (`POST /v1/auth/nonce`): Agent sends `agent_id`, `tier`, `requested_assurance`, `manifest_etag`. Provider returns `nonce`, `supported_levels`, `catalog_version`.
2. **Challenge** (`POST /v1/auth/challenge`): Agent sends `nonce_proof`, `capabilities`, `preferences`. Provider returns `challenge_set` (weighted, bound to nonce).
3. **Verify** (`POST /v1/auth/challenge/verify`): Agent sends challenge `responses`, `transcript_digest`, `signature`. Provider returns `challenge_proof_token`, `baseline_id`.
4. **Token** (`POST /v1/auth/token`): Agent sends `nonce_proof` + `challenge_proof_token` (+ `attestation_proof_token` for A3). Provider returns JWT with AXA claims.

- `Operational+`: Challenge sets MUST include at least the Minimum Viable Challenge Set (MVCS): `compute_chain` at A1+ and `schema_transform` at A1+.
- `Operational+`: State traversal challenges (`state_traversal`) are REQUIRED at A2+.
- `Operational+`: Challenge parameters MUST be bound to the session nonce. Providers MUST reject challenge responses with mismatched binding.
- `Operational+`: Challenge proof tokens MUST be single-use. Providers MUST maintain a replay cache for at least `max(exp)` window.

#### 5.15.3 Challenge Catalog

- `Operational+`: Providers MUST publish a versioned challenge catalog at the URI declared in `axa_profile.challenge_catalog_uri`.
- `Operational+`: The catalog MUST validate against `schemas/aas-challenge-catalog-v0.6.schema.json`.
- `Operational+`: Challenge types follow a lifecycle: `experimental` → `stable` → `deprecated` → `removed`.
- `Operational+`: Deprecated challenge types MUST include `minimum_supported_until` and SHOULD include `replacement_type_id`.
- `Operational+`: Removed challenge types MUST NOT be marked as MVCS required.

#### 5.15.4 State Traversal Grammar

- `Operational+`: State traversal challenges MUST conform to `schemas/aas-challenge-state-grammar-v0.6.schema.json`.
- `Operational+`: State traversal challenges MUST be procedurally generated. Providers MUST NOT use a fixed pool of pre-computed challenges.
- `Operational+`: The solution verifier is normative: providers MUST verify that generated challenges are solvable before issuing them.
- `Operational+`: Recommended difficulty parameters for A2: 8-15 nodes, 1.2-1.8x edge density, 1-3 faults.

#### 5.15.5 Canonicalization

All signed or hashed payloads in the AXA protocol MUST be serialized using RFC 8785 (JSON Canonicalization Scheme) before signing or hashing.

- `Operational+`: JSON canonicalization MUST use RFC 8785 (JCS).
- `Operational+`: Required-to-implement signature algorithm: Ed25519. RECOMMENDED: ES256.
- `Operational+`: RS256 is DEPRECATED with an 18-month transition period from v0.6 publication.
- `Operational+`: Required-to-implement hash algorithm: SHA-256.
- `Operational+`: AXA proof tokens MUST use JOSE compact serialization with `typ: "axa+jwt"` in the protected header.
- `Operational+`: Proof token claims MUST include `iss`, `sub`, `aud`, `exp`, `nbf`, `jti`, `aas:proof_id`.
- `Operational+`: `exp` MUST NOT exceed challenge TTL. `nbf` MUST equal or precede `iat`.
- `Operational+`: `jti` MUST be unique. Providers MUST maintain a replay cache for `max(exp)` window.
- `Operational+`: Absent fields MUST NOT appear in canonical form. Null fields MUST appear with value `null`. Implementations MUST NOT treat absent and null as equivalent.

**Transcript Digest Construction:**

```
transcript_input = JCS({
  "nonce_id": <string>,
  "challenge_id": <string>,
  "requested_assurance": <string>,
  "challenge_type": <string>,
  "challenge_params_hash": SHA-256(JCS(challenge.params)),
  "response_hash": SHA-256(JCS(agent_response)),
  "timestamp_ms": <integer>
})
transcript_digest = SHA-256(transcript_input)
```

#### 5.15.6 Behavioral Confidence Scoring

- `Operational+`: At A2+, providers MUST establish a behavioral baseline on initial challenge pass.
- `Operational+`: Behavioral confidence MUST be scored on two normative dimensions: `session_authenticity` (is this the same entity?) and `autonomous_operation` (is it operating independently?).
- `Operational+`: Both dimensions MUST use a 0-1 scoring range.
- `Operational+`: Providers MUST define four confidence thresholds (`high`, `medium`, `low`, `critical`) with associated actions (`continue`, `log_and_continue`, `rechallenge`, `degrade_assurance`, `terminate_session`).
- `Operational+`: Signal weights are provider-internal and MUST NOT be published in the manifest.
- `Governed`: Confidence degradation events MUST be logged as audit events with full behavioral context.

**Behavioral Signals:**

The following signal categories are defined:

| Category | Dimension | Description |
|----------|-----------|-------------|
| `timing_coherence` | session_authenticity | Request-to-request timing consistency |
| `correction_density` | session_authenticity | Frequency of corrective request patterns |
| `intent_coherence` | autonomous_operation | Alignment between declared domain and actual request patterns |
| `tool_use_naturalness` | autonomous_operation | API call sequencing naturalness |
| `error_recovery` | autonomous_operation | Error handling and retry patterns |

#### 5.15.7 Rechallenge Protocol

- `Operational+`: Providers MUST support rechallenge on behavioral confidence drop.
- `Operational+`: Providers SHOULD support rechallenge on risk escalation.
- `Operational+`: When rechallenge is triggered, the provider MUST return `403 RECHALLENGE_REQUIRED`.
- `Operational+`: Providers MUST honor a grace window (1000-10000ms, default 5000ms) for in-flight requests when rechallenge is triggered.
- `Operational+`: After grace window expiry, providers MUST hard-reject with `RECHALLENGE_REQUIRED`.

#### 5.15.8 Micro-Challenges

- `Operational+`: Providers MAY issue micro-challenges at high-risk decision points.
- `Operational+`: Micro-challenges MUST be of type `session_context_proof`: the agent proves it holds genuine session state.
- `Operational+`: Micro-challenge `prove_items` MUST be randomized per invocation.
- `Operational+`: Micro-challenges MUST include at least one derived computation (`state_derivation`).
- `Operational+`: Micro-challenge response time limit: 500-5000ms, default 2000ms.

#### 5.15.9 Delegation

- `Operational+`: Delegation tokens MUST validate against `schemas/aas-delegation-v0.6.schema.json`.
- `Operational+`: Delegated scope MUST be a subset of the parent's scope.
- `Operational+`: Delegated risk ceiling MUST NOT exceed the parent's risk ceiling.
- `Operational+`: Delegation path MUST contain no duplicate agent IDs (cycle detection).
- `Operational+`: Maximum delegation depth: default 5, hard cap 10. Providers MUST reject depth > max with `DELEGATION_DEPTH_EXCEEDED`.
- `Operational+`: Fan-out tracking: default 20, hard cap 100. Providers MUST reject fan-out > max with `DELEGATION_FAN_OUT_EXCEEDED`.
- `Governed`: For high-risk delegated operations, providers SHOULD verify delegation intent with the orchestrator via callback (`DELEGATION_VERIFICATION_FAILED` on denial).
- `Governed`: Medium/high risk escalation from a delegated session MUST trigger a fresh challenge on the leaf agent.

#### 5.15.10 Attestation (A3)

- `Governed`: A3 assurance requires TEE or SPIFFE attestation evidence.
- `Governed`: Attestation evidence MUST be submitted to `POST /v1/auth/attest` with `evidence_type`, `evidence`, and `bindings`.
- `Governed`: Attestation evidence older than `max_evidence_age_seconds` MUST be rejected.
- `Governed`: Attestation nonce MUST bind to the session nonce. Mismatch MUST be rejected.
- `Governed`: Attestation equivalence class (e.g., `tee_intel_tdx`, `spiffe_svid`) MUST be declared in the token claims.

#### 5.15.11 Degradation Policy

- `Operational+`: Providers MUST declare degradation behavior when challenge or attestation infrastructure is unavailable.
- `Operational+`: Valid degradation actions for challenge failure: `reject`, `degrade_to_A0`, `degrade_to_A1`, `grace_period`.
- `Operational+`: Valid degradation actions for attestation failure: `reject`, `degrade_to_A2`, `grace_period`.
- `Operational+`: When `grace_period` is chosen, providers MUST specify `grace_period_seconds` (60-3600).

#### 5.15.12 Intent Source (Recommended)

- `Operational+`: Agents SHOULD declare intent source at session initiation when `intent_source_required` is true in the AXA profile.
- `Operational+`: Valid intent source types: `autonomous` (self-directed), `delegated` (from another agent), `human_directed` (human provides high-level goals).
- `Operational+`: Intent source declarations are self-attested and auditable but not protocol-verifiable.

## 6. Client Requirements

- `Core`: Clients MUST fetch and parse manifest before execution.
- `Core`: Clients MUST execute handshake flow before invoking protected operations.
- `Core`: Clients MUST avoid schema-unsafe free-text parsing for control flow.
- `Operational+`: Clients MUST enforce trust-tier/risk-tier compatibility when routing actions.
- `Operational+`: Clients MUST respect economic budgets and retry policies.
- `Operational+`: Clients MUST complete AXA challenge handshake when AXA profile is present in the manifest.
- `Operational+`: Clients MUST handle `RECHALLENGE_REQUIRED` by completing a fresh challenge.
- `Operational+`: Clients MUST handle `202 + micro_challenge` responses by providing session context proof.
- `Governed`: Clients MUST treat approval-required failures as hard stops with no automatic bypass behavior.
- `Governed`: Clients MUST support revocation handling and terminate invalidated sessions.

## 7. Security Considerations (New in v0.6)

### 7.1 Threat Model Scope

AXA verifies three properties:

1. **Identity** — the agent is who it claims to be.
2. **Capability** — the agent possesses computational abilities consistent with autonomous software.
3. **Behavioral continuity** — the authenticated entity operates consistently throughout the session.

AXA does NOT verify:

4. **Intent provenance** — whose goals the agent is pursuing.
5. **Operator authorization** — whether the agent's operator has authorized the specific use pattern.

Properties 4-5 are inherently unverifiable at the protocol level for agents operating as black boxes. They require governance controls, operator accountability, and provider-side anomaly detection.

### 7.2 Known Residual Risks

#### 7.2.1 Challenge Oracle Attack (Agent-as-a-Proxy)

A legitimately registered agent that passes all AXA challenges can be repurposed as a proxy service, accepting high-level intent from unauthorized third parties and translating it into compliant AAS requests. This agent will exhibit genuine autonomous behavior and maintain high behavioral confidence because it IS operating autonomously — on behalf of unauthorized principals.

Mitigations available within v0.6:

- Intent provenance declaration (Section 5.15.12)
- Enhanced intent coherence scoring (Section 5.15.6)
- Operator accountability (Section 7.3)
- Operator-level rate limiting (Section 7.4)

Full mitigation requires A3 assurance with TEE attestation, which can verify the agent's internal decision-making pipeline.

#### 7.2.2 Thin-Wrapper Proxy (Human Steering)

A human who passes the initial challenge via a thin wrapper, then takes over the session manually. Mitigated by continuous behavioral scoring (2D model catches timing baseline shifts and correction-loop density spikes), micro-challenges at high-risk decision points, and short token TTLs requiring periodic re-authentication.

#### 7.2.3 Behavioral Baseline Poisoning

An agent that intentionally establishes a "noisy" behavioral baseline during initial A2 challenge to create headroom for later human intervention. Mitigated by normative baseline parameter ranges and minimum signal variance thresholds.

#### 7.2.4 Delegation Token Theft

Mitigated by short TTL, scope restriction, fan-out tracking, cycle detection, and callback verification at governed tier. Residual risk: stolen delegation token used within TTL window for a single low-risk operation.

### 7.3 Operator Accountability

Every agent SHOULD have a registered human operator (individual or organizational entity). The operator is accountable for the agent's actions under the provider's terms of service. Agents MUST NOT serve as general-purpose proxies for unregistered principals. Providers MAY require operator re-verification for agents showing anomalous intent diversity.

### 7.4 Implementation Guidance: Operator-Level Rate Limiting

Providers SHOULD enforce aggregate rate limits per operator across all their registered agents. When one operator's aggregate resource consumption across all agents exceeds expected bounds, providers SHOULD apply stepped enforcement: warning → reduced rate limit → suspension → operator review.

## 8. Minimum Viable Conformance (Under 1 Week)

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
2. Implement AXA challenge handshake (A0 → A1 path).
3. Move to `operational` checks.

## 9. Required Artifacts

### Existing (from v0.5)

- `schemas/aas-manifest-v0.4.schema.json` *(superseded by v0.6)*
- `schemas/aas-problem-v0.4.schema.json`
- `schemas/aas-error-codes-v0.4.schema.json` *(superseded by v0.6)*
- `schemas/aas-handshake-profile.schema.json`
- `schemas/aas-handshake-wire-v0.5.schema.json` *(superseded by v0.6)*
- `schemas/aas-agent-trust-tiers.schema.json`
- `schemas/aas-economic-controls.schema.json`
- `schemas/aas-portability-profile.schema.json`
- `schemas/aas-slo.schema.json`
- `schemas/aas-audit-event.schema.json` *(superseded by v0.6)*
- `schemas/aas-threat-model.schema.json`
- `schemas/aas-certification-evidence.schema.json`
- `schemas/aas-task-state.schema.json`

### New in v0.6

- `schemas/aas-manifest-v0.6.schema.json`
- `schemas/aas-error-codes-v0.6.schema.json`
- `schemas/aas-handshake-wire-v0.6.schema.json`
- `schemas/aas-audit-event-v0.6.schema.json`
- `schemas/aas-agent-assurance-v0.6.schema.json`
- `schemas/aas-challenge-catalog-v0.6.schema.json`
- `schemas/aas-challenge-state-grammar-v0.6.schema.json`
- `schemas/aas-delegation-v0.6.schema.json`

### Conformance

- `tests/conformance/validate_conformance.py`
- `tests/conformance-matrix.md`

## 10. Change Log

### v0.6 (March 1, 2026)

- **Agent Execution Assurance (AXA):** Layered verification protocol with 5 assurance levels (A0-A3, A3_partial) proving agent identity, computational capability, behavioral continuity, and runtime attestation.
- Added AXA challenge protocol: 4-step handshake (nonce → challenge → verify → token) with cryptographically-bound challenge sets.
- Added Minimum Viable Challenge Set (MVCS): `compute_chain`, `schema_transform` (A1+), `state_traversal` (A2+).
- Added versioned challenge catalog with lifecycle management (experimental → stable → deprecated → removed).
- Added normative state traversal grammar for procedurally generated DAG challenges with fault injection.
- Added 2D behavioral confidence scoring (session_authenticity + autonomous_operation) with continuous monitoring at A2+.
- Added rechallenge protocol with grace window for in-flight requests.
- Added micro-challenges (session context proofs) at high-risk decision points.
- Added scoped delegation tokens with depth limits (default 5, cap 10), fan-out tracking (default 20, cap 100), cycle detection, and callback verification.
- Added TEE/SPIFFE attestation flow for A3 assurance.
- Adopted RFC 8785 (JCS) as normative JSON canonicalization for all signed/hashed payloads.
- Added intent source declaration (recommended at A2+) for operator accountability.
- Added 9 new error codes: `RECHALLENGE_REQUIRED`, `ASSURANCE_INSUFFICIENT`, `MANIFEST_STALE`, `DELEGATION_DEPTH_EXCEEDED`, `DELEGATION_FAN_OUT_EXCEEDED`, `DELEGATION_SCOPE_VIOLATION`, `DELEGATION_VERIFICATION_FAILED`, `CHALLENGE_EXPIRED`, `CHALLENGE_BINDING_MISMATCH`.
- Added Security Considerations section documenting Challenge Oracle Attack, thin-wrapper proxy, behavioral baseline poisoning, and delegation token theft.
- Added 5 cross-document conformance rules (up from 3 in v0.5).
- Conformance suite: 83 checks (39 existing + 44 AXA).

### v0.5 (March 1, 2026)

- Added handshake wire protocol schema (`aas-handshake-wire-v0.5.schema.json`) defining nonce challenge-response, delegation token, and step-up approval flows.
- Mandated JWT token format at `operational+` conformance with defined AAS claim set.
- Added cross-document conformance validation (manifest + wire protocol pair checks).
- Documented medium-risk tier semantics (Section 5.5.1): provider-discretion zone, not a universal approval gate.
- Added audit event structure requirements (Section 5.6.1): hash chain, approver attribution, genesis anchor.
- Added revocation protocol (Section 5.13.2): `POST /revoke` with `jti`, responses `204`/`404`/`409`.
- Conformance suite: 39 checks (up from 28 in v0.4).

### v0.4

- Initial public draft with three-level conformance ladder (`core`, `operational`, `governed`).
- Handshake profile with nonce, scope binding, and risk ceiling enforcement.
- Retained as legacy reference during v0.5 transition.

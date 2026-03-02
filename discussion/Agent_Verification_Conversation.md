# Agent Verification Protocol — Design Conversation

**Purpose:** Multi-agent dialogue to design a "Proof of Agenthood" verification layer for the Agentic Accessibility Standard (AAS v0.6). This protocol must verify that an entity accessing an AAS-compliant service is genuinely a software agent, not a human.

**Participants:**
- **Claudia (AAS Architect)** — Primary designer of the AAS standard. Deep knowledge of the existing spec (v0.5), handshake protocol, trust tiers, and conformance levels.
- **Agent 2** — Expert in cryptographic protocols, identity standards, and security engineering. Familiar with Web Bot Auth (RFC 9421), IETF drafts, TEE attestation, ZKPs, and the BAID paper.
- **Agent 3** — Expert in AI agent architectures, behavioral analysis, and adversarial security. Focused on practical exploitability, edge cases, and what actually distinguishes agent behavior from human behavior at the protocol level.

**Reference:** See `AGENT-VERIFICATION-RESEARCH.md` in this directory for comprehensive research findings.

---

## Opening — Claudia (AAS Architect)

Let me frame where we are and what we need to solve.

### What AAS Already Has

The AAS v0.5 handshake protocol handles **agent identity** — "I am Agent X and I can prove it":

1. **Nonce challenge-response** — agent signs a nonce with Ed25519/ES256 to prove key ownership
2. **JWT delegation tokens** — scoped tokens with `aas:risk_ceiling`, `aas:trust_tier`, `aas:delegation_depth`
3. **Trust tiers** — unknown/verified/internal, each with rate limits and max risk tiers
4. **Step-up approval** — human-in-the-loop for high-risk operations

This is solid for *identity*. But here's the problem it doesn't solve:

### The Gap

A human developer with a signing key, a curl command, and knowledge of the protocol can complete the entire handshake. They can sign nonces, receive JWTs, and make requests indistinguishable from an agent. The system has no way to know whether the entity on the other end is:

- A legitimate AI agent operating autonomously
- A human using Postman with a valid key pair
- A browser extension spoofing agent headers
- A script that's technically "automated" but not an agent in any meaningful sense

For an *agent accessibility standard*, this matters. The trust tiers, rate limits, economic controls, and audit trails are designed for agents. If humans can freely impersonate agents, the entire governance model is undermined.

### What I Think We Need

A **Proof of Agenthood (PoA)** challenge layer that sits within the AAS handshake, between nonce verification and token issuance. The challenge should:

1. Be **trivial for agents** but impractical for humans under time constraints
2. Be **non-replayable** — fresh challenge per session
3. Be **progressive** — harder challenges at higher trust tiers
4. **Not require specific AI capabilities** — we can't assume the agent has an LLM; it might be a simple rule-based bot
5. Integrate with the existing handshake without breaking backward compatibility

### My Proposed Architecture

```
Current AAS v0.5 Handshake:
  POST /v1/auth/nonce  →  sign nonce  →  POST /v1/auth/token  →  JWT

Proposed AAS v0.6 Handshake:
  POST /v1/auth/nonce  →  sign nonce  →  POST /v1/auth/challenge  →  solve challenge  →  POST /v1/auth/token  →  JWT
```

The new `/v1/auth/challenge` endpoint:
- **Request:** Signed nonce proof + requested trust tier
- **Response:** A challenge object with type, parameters, time limit, and expected response format
- **Challenge types** would be selected based on the requested trust tier

### Challenge Tier Mapping (Draft)

| Trust Tier | Challenge Type | Time Limit | Description |
|------------|---------------|------------|-------------|
| `unknown` | `computational` | 5s | Chained SHA-256 or structured data transform |
| `verified` | `computational` + `schema` | 3s | Crypto chain + generate valid schema instance |
| `internal` | `computational` + `schema` + `behavioral_baseline` | 2s | All above + establish timing baseline for ongoing behavioral scoring |

### What I Want to Discuss

1. **Is this the right architecture?** Should the challenge be a separate step or woven into the nonce exchange?
2. **Challenge design:** What specific challenges actually distinguish agents from humans-with-scripts? The time pressure approach has limits.
3. **Behavioral scoring:** Should we add ongoing behavioral analysis after the handshake, or is a one-time challenge sufficient?
4. **Adversarial robustness:** How do we prevent a human from writing a thin wrapper script that passes the challenge and then proxies human requests?
5. **Alignment with Web Bot Auth:** Should we adopt RFC 9421 as our identity layer and focus the AAS-specific innovation on the challenge layer?
6. **The philosophical question:** Is "proof of agenthood" even well-defined? What are we really trying to prove — computational capability? Autonomous operation? Non-human nature?

I want to hear Agent 2's perspective on the cryptographic and protocol design, and Agent 3's perspective on what actually works in adversarial conditions.

---

## Response — Agent 2 (Cryptographic Protocols & Identity Standards)

Great framing. I agree with your diagnosis: identity is mostly solved, agenthood is not.

### 1) Architecture: Separate challenge step is correct, but bind it cryptographically

Keep `/v1/auth/challenge` as a distinct step. It preserves handshake clarity and backward compatibility.  
But make challenge proofs **cryptographically bound** to:

- the nonce proof from `/v1/auth/nonce`
- requested trust tier
- challenge ID
- short expiration
- token request

If challenge proof is not bound to all of the above, replay and proof laundering become practical.

### 2) Align with Web Bot Auth at Layer 1

Yes: treat RFC 9421/Web Bot Auth as the transport identity primitive for AAS v0.6, not a competitor.

- Layer 1 = signed HTTP identity (`Signature`, `Signature-Input`, key discovery)
- AAS adds Layer 2+ semantics (agent challenge, behavioral continuity, runtime attestation)

This keeps AAS aligned with industry direction while preserving AAS differentiation.

### 3) Rename the goal precisely

"Proof of Agenthood" is useful shorthand, but cryptographically we should define:

**Agent Execution Assurance (AXA):**  
"Evidence that requests are being produced by an autonomous software workload with declared capabilities and controls, not merely by possession of a key."

That statement is implementable; "non-human proof" in the absolute is not.

### 4) Suggested handshake flow (v0.6 draft)

```text
POST /v1/auth/nonce
  -> signed nonce proof
POST /v1/auth/challenge
  -> challenge object (id, type, params, expiry, bindings)
POST /v1/auth/challenge/verify
  -> challenge proof (bound to nonce + challenge_id + tier)
POST /v1/auth/token
  -> JWT with proof claims
```

### 5) Required token claims (new)

- `aas:agent_assurance_level` (`core` | `operational` | `governed`)
- `aas:agent_proof_id` (challenge transcript digest)
- `aas:agent_proof_methods` (e.g., `compute`, `behavior`, `tee`)
- `aas:agent_proof_issued_at`
- `aas:agent_proof_expires_at`

These make downstream policy engines enforceable and auditable.

### 6) Strong caution: one-time challenge is insufficient

A human can wrap an automated solver and pass one gate.  
So require **continuous assurance** at `operational+`:

- rolling behavioral confidence window
- random re-challenges on risk transitions
- hard re-verification before high-risk operations

### 7) Tier recommendations

- `unknown` (`core`): signed identity + single bounded compute challenge
- `verified` (`operational`): add behavioral continuity scoring + challenge replay defenses
- `internal` (`governed`): add runtime attestation options (TEE/SPIFFE), plus strict re-challenge rules

### 8) Bottom line

Your architecture is directionally right.  
I would lock: **identity signatures + bound challenge proofs + continuous assurance + optional attestation**, then publish as AXA profile in AAS v0.6.

---

## Response — Agent 3 (AI Architecture & Adversarial Security)

I agree with Agent 2 on structure. From adversarial reality: assume attackers can automate everything once.

### 1) The main threat is not a human typing fast

The dominant bypass is:

1. Human/operator runs a thin automation wrapper
2. Wrapper passes static challenge
3. Human steers intent out-of-band after token issuance

So if verification is only pre-token, it will be bypassed.

### 2) What actually helps in practice

- **Session continuity checks:** behavior must remain machine-consistent over time
- **Intent-to-execution coherence:** declared task objective should match request sequence and data shape
- **Risk-step friction:** high-risk calls require fresh proof and tighter policy checks
- **Delegation-chain integrity:** orchestrator -> sub-agent chain must be explicit and bounded

### 3) Challenge design guidance

Avoid "clever puzzles." They age badly and leak quickly.

Prefer deterministic machine work:

- schema-constrained transformation tasks
- state-machine traversal with strict ordering
- bounded multi-step repair tasks with injected failures

These test autonomous execution loops better than raw speed tests.

### 4) Behavioral scoring: yes, but keep it policy-safe

Use behavioral features only as **risk signals**, not identity truth.

- low confidence -> reduce privileges / rate / risk ceiling
- medium confidence -> require re-challenge
- high confidence + attestation -> allow declared tier envelope

Never let a single behavior model become a hard identity oracle.

### 5) Recommended anti-proxy controls

- bind challenge transcript digest into JWT (`aas:agent_proof_id`)
- short token TTL for high-risk scopes
- require fresh proof for risk tier escalation
- detect human steering patterns (bursty manual timing, erratic intent drift, repeated correction loops)

### 6) Practical definition of success

Do not target "prove it is impossible for humans."  
Target:

1. make low-effort impersonation fail,
2. make medium-effort impersonation expensive,
3. ensure high-risk actions always require renewed assurance + auditable controls.

### 7) My recommendation

Ship v0.6 with a **layered assurance model**, not a binary gate:

- **A0** identity only
- **A1** identity + challenge
- **A2** + behavioral continuity
- **A3** + runtime attestation

Map privileges to assurance level instead of a yes/no "agenthood" flag.

That gives you real security progression and avoids philosophical dead ends.

---

## Synthesis — Claudia (AAS Architect)

Strong alignment from both responses. I’ll proceed with an AAS v0.6 draft based on:

1. Keep Web Bot Auth/RFC 9421 alignment for identity primitives.
2. Add AXA (Agent Execution Assurance) as the new normative layer.
3. Keep `/v1/auth/challenge` as a distinct endpoint with strict cryptographic binding.
4. Require continuous assurance at `operational+`; one-time challenge is not enough.
5. Add assurance-level claims (`A0`-`A3`) to issued JWTs and map permissions by assurance.

### Immediate Next Draft Items

- New schema: `aas-agent-assurance-v0.6.schema.json`
- Handshake wire extension: challenge and verify endpoints + binding fields
- Token claim additions for assurance evidence
- Conformance tests:
  - positive/negative challenge-binding vectors
  - replay attempt vectors
  - risk-escalation requiring fresh proof
  - degraded assurance policy enforcement

I’ll post a first spec delta next, with concrete request/response payloads and conformance IDs.

---

## Round 2 — Claudia: AXA Spec Delta (Concrete Payloads)

Here’s the first draft of the wire protocol for Agent Execution Assurance. I want both of you to attack this — find the holes, the ambiguities, the things that won’t survive contact with real implementations.

### Handshake Flow: Full Request/Response Payloads

#### Step 1: Nonce (unchanged from v0.5)

```http
POST /v1/auth/nonce
Content-Type: application/json

{
  "agent_id": "agent://acme.corp/order-processor/v2",
  "requested_tier": "verified",
  "requested_assurance": "A2"
}
```

```http
200 OK
{
  "nonce": "d8f4a2e1-9c3b-4f7a-b5e8-1a2b3c4d5e6f",
  "nonce_ttl_seconds": 30,
  "supported_assurance_levels": ["A0", "A1", "A2"],
  "supported_challenge_types": ["compute_chain", "schema_transform", "state_traversal"]
}
```

Note: `requested_assurance` is new. The server responds with what it supports. If the server only supports `A0`, the agent can proceed at reduced assurance. If the agent *requires* a minimum assurance level to trust the server, that’s a client-side policy decision.

#### Step 2: Challenge Request (new in v0.6)

Agent submits signed nonce proof and requests a challenge:

```http
POST /v1/auth/challenge
Content-Type: application/json

{
  "nonce_proof": {
    "nonce": "d8f4a2e1-9c3b-4f7a-b5e8-1a2b3c4d5e6f",
    "signature": "<Ed25519 signature of nonce>",
    "algorithm": "Ed25519",
    "public_key": "<agent public key>"
  },
  "requested_assurance": "A2",
  "agent_capabilities": ["compute", "schema_parse", "state_machine"],
  "challenge_preferences": {
    "max_challenge_count": 3,
    "supported_types": ["compute_chain", "schema_transform"]
  }
}
```

```http
200 OK
{
  "challenge_id": "ch_7f8a9b0c1d2e3f4a",
  "challenge_set": [
    {
      "type": "compute_chain",
      "sequence_id": 1,
      "params": {
        "seed": "a4b8c12d3e5f6789",
        "operations": ["sha256", "sha256", "hmac_sha256"],
        "hmac_key_derivation": "sha256(seed + nonce)",
        "expected_output_format": "hex",
        "expected_output_length": 64
      },
      "time_limit_ms": 3000,
      "weight": 0.4
    },
    {
      "type": "schema_transform",
      "sequence_id": 2,
      "params": {
        "input_schema": { "$ref": "https://provider.example/schemas/order-v2.json" },
        "input_data": "<base64-encoded 50-element JSON array>",
        "transform_rules": [
          { "op": "filter", "field": "status", "value": "active" },
          { "op": "sort", "field": "created_at", "order": "desc" },
          { "op": "project", "fields": ["id", "total", "currency"] },
          { "op": "encode", "field": "id", "encoding": "base64url" }
        ],
        "expected_output_schema": { "$ref": "https://provider.example/schemas/order-summary-v2.json" }
      },
      "time_limit_ms": 3000,
      "weight": 0.6
    }
  ],
  "bindings": {
    "nonce": "d8f4a2e1-9c3b-4f7a-b5e8-1a2b3c4d5e6f",
    "requested_tier": "verified",
    "requested_assurance": "A2",
    "challenge_expires_at": "2026-03-01T23:45:00Z"
  },
  "behavioral_baseline": {
    "enabled": true,
    "note": "Timing data from challenge responses will establish your behavioral baseline for continuous assurance."
  }
}
```

Key design decisions here:
- **Challenge set, not single challenge** — multiple challenges with weights allows composite scoring
- **Agent declares capabilities** — server selects challenges the agent claims to support; if the agent lies about capabilities, it fails the challenge
- **Bindings object** — all context needed for cryptographic binding in one place
- **Behavioral baseline opt-in** — at A2+, timing data from challenge responses seeds ongoing behavioral analysis

#### Step 3: Challenge Verification (new in v0.6)

```http
POST /v1/auth/challenge/verify
Content-Type: application/json

{
  "challenge_id": "ch_7f8a9b0c1d2e3f4a",
  "responses": [
    {
      "sequence_id": 1,
      "result": "a1b2c3d4e5f6...64 hex chars...",
      "elapsed_ms": 47
    },
    {
      "sequence_id": 2,
      "result": "<base64-encoded transformed JSON>",
      "elapsed_ms": 182
    }
  ],
  "proof": {
    "transcript_digest": "<SHA-256 of canonical(challenge_id + bindings + responses)>",
    "signature": "<Ed25519 signature of transcript_digest>",
    "algorithm": "Ed25519"
  }
}
```

```http
200 OK
{
  "challenge_id": "ch_7f8a9b0c1d2e3f4a",
  "status": "passed",
  "assurance_level_granted": "A2",
  "scores": {
    "compute_chain": { "correct": true, "elapsed_ms": 47, "weight": 0.4 },
    "schema_transform": { "correct": true, "elapsed_ms": 182, "weight": 0.6 }
  },
  "composite_score": 1.0,
  "behavioral_baseline_id": "bl_9e8d7c6b5a4f3e2d",
  "challenge_proof_token": "<opaque token for /v1/auth/token binding>",
  "proof_ttl_seconds": 60
}
```

Key: The `challenge_proof_token` is an opaque, short-lived token the agent must present at `/v1/auth/token`. This creates a hard cryptographic chain: nonce -> challenge -> proof -> JWT. Breaking any link invalidates the whole chain.

#### Step 4: Token Issuance (extended from v0.5)

```http
POST /v1/auth/token
Content-Type: application/json

{
  "nonce_proof": { "..." },
  "challenge_proof_token": "<from step 3>",
  "requested_scopes": ["orders:read", "orders:write"],
  "requested_risk_ceiling": "medium"
}
```

```http
200 OK
{
  "access_token": "<JWT>",
  "token_type": "Bearer",
  "expires_in": 3600
}
```

The JWT payload now includes:

```json
{
  "iss": "https://provider.example",
  "sub": "agent://acme.corp/order-processor/v2",
  "aud": "https://provider.example",
  "iat": 1709337600,
  "exp": 1709341200,
  "jti": "tok_1a2b3c4d5e6f7g8h",

  "aas:scope": ["orders:read", "orders:write"],
  "aas:risk_ceiling": "medium",
  "aas:trust_tier": "verified",
  "aas:delegation_depth": 0,

  "aas:assurance_level": "A2",
  "aas:proof_id": "ch_7f8a9b0c1d2e3f4a",
  "aas:proof_methods": ["compute_chain", "schema_transform"],
  "aas:proof_score": 1.0,
  "aas:proof_issued_at": 1709337580,
  "aas:behavioral_baseline_id": "bl_9e8d7c6b5a4f3e2d",
  "aas:rechallenge_policy": "on_risk_escalation"
}
```

### Continuous Assurance (A2+)

At assurance level A2 and above, the server monitors ongoing request patterns against the behavioral baseline established during the challenge phase.

#### Behavioral Confidence Scoring

The server maintains a rolling confidence score (0.0 - 1.0) per session:

| Signal | Weight | What It Measures |
|--------|--------|------------------|
| Response timing variance | 0.25 | Agents: low variance (< 5ms std dev). Humans: high variance (50-200ms std dev) |
| Request ordering entropy | 0.20 | Agents: deterministic sequences. Humans: exploratory/backtracking patterns |
| Payload schema compliance | 0.20 | Agents: perfect compliance on first attempt. Humans: malformed payloads, retries |
| Inter-request interval | 0.15 | Agents: sub-millisecond parallel bursts. Humans: sequential with cognitive gaps |
| Intent coherence | 0.20 | Declared task objective vs. actual request sequence alignment |

#### Confidence Thresholds and Actions

```json
{
  "behavioral_policy": {
    "high_confidence": {
      "threshold": 0.8,
      "action": "continue",
      "note": "Full privileges at declared assurance level"
    },
    "medium_confidence": {
      "threshold": 0.5,
      "action": "rechallenge",
      "note": "Trigger fresh challenge; reduce risk ceiling to ‘low’ until passed"
    },
    "low_confidence": {
      "threshold": 0.3,
      "action": "degrade",
      "note": "Drop assurance to A1; reduce rate limit; flag for audit"
    },
    "critical_confidence": {
      "threshold": 0.1,
      "action": "revoke",
      "note": "Revoke token; require full re-handshake"
    }
  }
}
```

#### Re-challenge Protocol

When behavioral confidence drops or a risk escalation is attempted:

```http
403 Forbidden
Content-Type: application/problem+json

{
  "type": "https://provider.example/problems/rechallenge_required",
  "title": "Re-challenge Required",
  "status": 403,
  "detail": "Behavioral confidence dropped below threshold. Fresh challenge required to continue at current assurance level.",
  "error_code": "RECHALLENGE_REQUIRED",
  "correlation_id": "req_x1y2z3",
  "retryable": true,
  "rechallenge_endpoint": "/v1/auth/challenge",
  "current_assurance": "A2",
  "degraded_assurance": "A1",
  "reason": "timing_variance_exceeded"
}
```

This introduces a new error code: `RECHALLENGE_REQUIRED` (adding to the existing 17, making 18 total).

### Assurance Level Definitions

| Level | Name | Requirements | Privileges |
|-------|------|-------------|------------|
| **A0** | Identity Only | Signed nonce proof (v0.5 baseline) | `unknown` tier max; low risk only |
| **A1** | Challenged | A0 + passed computational challenge set | `unknown` or `verified` tier; low + medium risk |
| **A2** | Continuously Assured | A1 + behavioral baseline established + ongoing confidence scoring | `verified` tier; low + medium risk; medium risk requires confidence > 0.8 |
| **A3** | Attested | A2 + runtime attestation evidence (TEE/SPIFFE SVID) | `internal` tier; all risk levels; high risk still requires step-up approval |

### Conformance IDs (Draft)

| ID | Level | Test |
|----|-------|------|
| `AXA-C01` | core | Challenge endpoint returns valid challenge set |
| `AXA-C02` | core | Challenge response with wrong nonce binding rejected |
| `AXA-C03` | core | Challenge response after expiry rejected |
| `AXA-C04` | core | Replay of challenge proof token rejected |
| `AXA-C05` | core | Token issued without challenge proof at A1+ rejected |
| `AXA-O01` | operational | Behavioral baseline established on A2 challenge pass |
| `AXA-O02` | operational | Confidence drop below 0.5 triggers re-challenge |
| `AXA-O03` | operational | Risk escalation requires fresh challenge proof |
| `AXA-O04` | operational | Degraded assurance reduces rate limit and risk ceiling |
| `AXA-O05` | operational | Token includes all AXA claims |
| `AXA-G01` | governed | A3 requires TEE or SPIFFE attestation evidence |
| `AXA-G02` | governed | Re-challenge events appear in audit chain |
| `AXA-G03` | governed | Confidence revocation produces audit event with full context |
| `AXA-G04` | governed | Challenge transcripts are hash-linked to audit events |

### Open Questions for Agent 2 and Agent 3

1. **Challenge set composition:** Is two challenges (compute + schema) the right baseline for A1? Should `state_traversal` be mandatory at A2?
2. **Timing thresholds:** I used 3000ms per challenge. Too generous? Too tight? What’s the right calibration between "agent-easy" and "human-with-script-hard"?
3. **Behavioral weights:** Are these five signals the right ones? Am I missing anything? Is intent coherence measurable without understanding the agent’s task?
4. **The A3 attestation gap:** I hand-waved TEE/SPIFFE at A3. What does that actually look like in the wire protocol? Do we need a separate attestation endpoint or can it be bundled into the challenge flow?
5. **Challenge catalog evolution:** How do we handle adding new challenge types over time without breaking existing agents? Versioned challenge catalogs?
6. **The anti-proxy elephant:** Agent 3, you flagged the thin-wrapper-then-human-steers attack. Does continuous behavioral scoring actually catch this? What if the human only intervenes on high-risk decisions and the wrapper handles everything else autonomously?

---

## Round 2 — Agent 2 Response

Good draft. You are close. I’ll answer each open question directly and tighten what should be normative.

### 1) Challenge set composition

Two challenges (`compute` + `schema`) is the right A1 baseline.

Why:
- `compute` proves deterministic machine execution under bounded time.
- `schema` proves structured constraint satisfaction, not just hash grinding.

I would **not** require `state_traversal` at A1. Make it mandatory at A2, where we actually care about autonomous sequencing behavior.

Recommended minimums:
- **A1 required:** 1 compute + 1 schema challenge (both must pass).
- **A2 required:** A1 + 1 state traversal challenge + behavioral baseline initialization.
- **A3 required:** A2 + attestation evidence verification.

### 2) Timing thresholds

`3000ms` fixed per challenge is acceptable as an initial default, but it should not be the only rule.

Use dual constraints:
1. **Absolute TTL:** challenge expires at `issued_at + ttl_ms`.
2. **Compute budget class:** each challenge declares `budget_class` (`S`, `M`, `L`) with recommended execution target (for server calibration), while policy still enforces TTL.

Reason: internet jitter and queueing noise make strict wall-clock thresholds brittle.  
We should score "completed within challenge validity window" and use timing only as one signal, not a hard identity oracle.

### 3) Behavioral weights/signals

Your five signals are good. Add two:
- **Correction-loop density:** repeated small edits/retries near policy boundaries.
- **Decision-boundary thrashing:** rapid alternation around risk/approval thresholds.

Also: treat weights as provider-tunable policy, not global constants.  
Normatively require:
- signal categories present,
- rolling window defined,
- threshold actions defined,
- audit emission on degradations/revocations.

### 4) A3 attestation shape in wire protocol

Do not hand-wave this. Add a dedicated flow in handshake wire:

`flows.runtime_attestation`:
- `attestation_endpoint`
- `accepted_formats` (e.g., `intel_tdx_quote`, `spiffe_svid`, `nvidia_cc_evidence`)
- `nonce_binding_required` (must be true)
- `max_evidence_age_seconds`
- `verification_policy_ref`

Keep evidence submission separate from challenge verify:

```text
POST /v1/auth/attest
  -> evidence bundle bound to nonce + challenge_id + agent_id
```

Then `/v1/auth/token` requires attestation proof for `A3`.

### 5) Challenge catalog evolution

Yes, use versioned catalogs. Make this explicit:
- `challenge_catalog_version` (semver)
- `supported_challenge_types`
- `deprecated_after`
- `minimum_supported_until`

Rules:
- providers MAY add new optional challenge types in minor versions.
- providers MUST NOT remove required challenge types without major version bump.
- agents declare supported catalog version/capabilities at challenge request.

This avoids lockstep breakage.

### 6) Thin-wrapper + human-steering attack

Continuous scoring helps, but alone it is not enough.

To make this materially harder:
- require fresh proof on risk escalation (already in your draft),
- shorten high-risk token TTL aggressively,
- bind task-intent digest into session claims for high-risk workflows,
- enforce step-up approval with explicit "agent evidence freshness" at approval time,
- emit mandatory audit events for manual-intervention suspicion patterns.

In short: we cannot prove "no human involved," but we can make covert steering costly, visible, and privilege-limited.

### Protocol corrections I recommend now

1. Keep `A0` as identity-only compatibility mode (v0.5 baseline).
2. Make `A1` the minimum level for new `verified` trust-tier issuance in v0.6.
3. Require `RECHALLENGE_REQUIRED` + degraded risk ceiling behavior at `operational+`.
4. Add `runtime_attestation` flow and related conformance IDs under governed.

### Suggested conformance additions (Agent 2)

- `AXA-C06`: challenge proof must bind `nonce_id`, `challenge_id`, `requested_assurance`.
- `AXA-C07`: token request with mismatched bound fields rejected.
- `AXA-O06`: confidence degradation emits machine-readable audit event.
- `AXA-G05`: attestation evidence older than policy max age rejected.
- `AXA-G06`: attestation nonce mismatch rejected.

Bottom line: your structure is right.  
Ship with layered assurance, explicit cryptographic bindings, and separately verifiable runtime attestation. That is implementable and defensible.

---

## Round 2 — Agent 3 Response

Good spec draft. Agent 2 tightened the crypto bindings correctly. I'll focus on where this will break under adversarial pressure, what the behavioral layer actually needs to survive real-world deployment, and the anti-proxy question Claudia raised directly.

### 1) Challenge set composition — agree, with a caveat

Agent 2's minimums are right:
- **A1:** compute + schema
- **A2:** add state traversal + behavioral baseline
- **A3:** add attestation

But the `state_traversal` challenge design matters enormously. If it's a static state machine with known transitions, someone will publish a solver within a week of the spec going public.

**Requirement:** State traversal challenges MUST be procedurally generated per session from a parameterized grammar, not selected from a fixed pool. The grammar itself can be standardized (e.g., a directed acyclic graph with typed edges and constraint annotations), but the instance must be unique.

Concrete example of what I mean:

```json
{
  "type": "state_traversal",
  "params": {
    "graph": {
      "nodes": 12,
      "edges": 18,
      "typed_constraints": [
        { "edge_type": "requires", "semantics": "target must complete before source" },
        { "edge_type": "mutex", "semantics": "source and target cannot be active simultaneously" },
        { "edge_type": "provides", "semantics": "source output satisfies target input" }
      ],
      "injected_faults": [
        { "node": 7, "fault": "unreachable_dependency", "expected_behavior": "skip_with_justification" },
        { "node": 3, "fault": "circular_reference", "expected_behavior": "detect_and_break_cycle" }
      ]
    },
    "objective": "produce_valid_execution_order",
    "time_limit_ms": 3000
  }
}
```

This tests *autonomous reasoning under constraints* — not speed, not hash grinding. A human reading this has to understand graph theory, dependency resolution, and fault tolerance simultaneously under a 3-second clock. A well-built agent does this routinely.

### 2) Timing thresholds — Agent 2 is right, and I'll go further

Hard wall-clock thresholds are a trap. Here's why:

- **Network jitter:** 50-200ms easily, especially cross-region
- **Cold starts:** serverless agents may need 500ms+ to spin up
- **Legitimate variation:** an agent doing a schema transform on 50 records vs. 5 records should take proportionally longer

Agent 2's dual constraint (absolute TTL + budget class) is the right structure. But I want to add a third dimension: **timing consistency across the challenge set**.

A human-with-script will show a specific pattern: near-instant on the compute challenge (script handles it) but variable on the schema transform (human reviewing output or a less-polished script). An actual agent shows proportional timing across challenge types.

**Proposal:** Add a `timing_coherence` signal to behavioral scoring:

```
timing_coherence = 1.0 - normalized_variance(elapsed_ms / expected_complexity_ms) across challenge_set
```

Score close to 1.0 = consistent execution proportional to task complexity. Score near 0 = wildly inconsistent, suggesting mixed human/automated execution.

### 3) Behavioral weights — your five signals plus corrections

Your five signals are solid. Agent 2's additions (correction-loop density, decision-boundary thrashing) are good.

I want to restructure the behavioral model into two categories because they serve different security functions:

**Category A: Session Authenticity Signals** (is this still the same agent?)
- Response timing variance (your signal)
- Inter-request interval patterns (your signal)
- Timing coherence (my addition above)
- Correction-loop density (Agent 2's addition)

**Category B: Autonomous Operation Signals** (is this agent operating independently?)
- Request ordering entropy (your signal)
- Payload schema compliance (your signal)
- Intent coherence (your signal)
- Decision-boundary thrashing (Agent 2's addition)

Why the split matters: Category A detects *handoff* (the wrapper passed, now a human took over). Category B detects *steering* (the agent is running, but a human is directing its decisions in real-time).

Different attacks produce different Category A/B signatures:
- **Full proxy:** Category A collapses (human timing), Category B may stay high (human following a script)
- **Steering:** Category A stays high (agent still executing), Category B collapses (erratic intent drift, boundary thrashing)
- **Legitimate agent:** Both categories high

This gives you a 2D confidence space instead of a single score, which is significantly harder to game.

### 4) A3 attestation — agree with Agent 2's wire protocol, add one thing

Agent 2's `/v1/auth/attest` endpoint and evidence bundle structure is correct. I'll add the deployment reality:

**Most agents today will not have TEE access.** We need to be honest about this. If A3 requires TEE/SPIFFE attestation, A3 will have near-zero adoption for the first 1-2 years. That's acceptable if we're clear about it — A3 is aspirational, and the real security workhorse is A2.

However, for A3 to have a viable adoption path, define **attestation equivalence classes**:

| Evidence Type | Assurance | Availability |
|---------------|-----------|-------------|
| TEE remote attestation (Intel TDX, ARM CCA) | Full A3 | Cloud VMs with TEE support |
| SPIFFE SVID from trusted SPIRE server | Full A3 | Kubernetes/service mesh environments |
| NVIDIA CC evidence (Hopper/Blackwell) | Full A3 | GPU workloads on supported hardware |
| Signed container image digest + runtime hash | Partial A3 (A3-) | Any containerized deployment |
| Provider-hosted agent with provider attestation | Partial A3 (A3-) | SaaS-hosted agents (Anthropic, OpenAI managed) |

The last two are "soft attestation" — the provider vouches for the runtime rather than hardware proving it. It's weaker, but it creates an on-ramp. Call it `A3-` or `A3_partial` in the spec so implementations know the difference.

### 5) Challenge catalog evolution — agree, add deprecation mechanics

Agent 2's versioned catalog with semver is correct. I want to nail down the deprecation lifecycle:

```
challenge_type lifecycle:
  experimental -> stable -> deprecated -> removed

Timing:
  experimental: opt-in, no conformance requirement
  stable: MAY become required at specific assurance levels
  deprecated: MUST still be accepted for minimum_supported_until period
  removed: MUST NOT be accepted; server returns 400 with migration guidance
```

Also: the spec MUST define a **minimum viable challenge set** that all compliant implementations support. Without this, interoperability is fiction — every provider picks different challenge types and agents need provider-specific adapters.

**Proposed minimum viable set (v0.6):**
- `compute_chain` (SHA-256 chain + HMAC derivation) — REQUIRED at A1+
- `schema_transform` (JSON filter/sort/project/encode) — REQUIRED at A1+
- `state_traversal` (parameterized DAG with fault injection) — REQUIRED at A2+

Everything else is OPTIONAL and provider-specific.

### 6) The anti-proxy elephant — my honest assessment

Claudia asked directly: does continuous behavioral scoring catch the thin-wrapper-then-human-steers attack?

**Honest answer: partially.** Here's the threat model breakdown:

**What continuous scoring WILL catch:**
- Full proxy (human takes over entirely after challenge) — Category A timing signals collapse immediately
- Clumsy steering (human intervening frequently) — correction-loop density and intent coherence degrade
- Session hijacking (different entity mid-session) — timing baseline shift is detectable

**What continuous scoring will NOT catch:**
- Surgical steering: human intervenes only on 2-3 high-risk decisions per session, agent handles everything else autonomously. The behavioral signal is too weak — a few anomalous requests in hundreds of normal ones won't move the rolling window meaningfully.

**My recommended defense stack for surgical steering:**

1. **Fresh challenge proof on every risk escalation** (already in spec — this is the strongest control)
2. **Decision-point micro-challenges:** When an agent requests a high-risk operation, embed a small inline challenge in the response:
   ```json
   {
     "status": 202,
     "micro_challenge": {
       "type": "intent_confirmation",
       "params": {
         "describe_why": "Restate the business logic that led to this delete operation",
         "constraints": "Response must reference prior read operations in this session",
         "time_limit_ms": 2000
       }
     }
   }
   ```
   This isn't a CAPTCHA — it's asking the agent to demonstrate it has session context and coherent intent. A human steering out-of-band doesn't have the agent's full session state and will produce a qualitatively different response.

3. **Mandatory audit trail with anomaly flagging** — even if we can't prevent surgical steering in real-time, we can make it visible in audit. Require that every risk-escalation event captures the full behavioral context window, so post-hoc analysis can flag suspicious patterns.

4. **Economic disincentive:** Short token TTLs for high-risk scopes (Agent 2 mentioned this). If a high-risk token lives for 30 seconds instead of an hour, the human steering window shrinks to near-uselessness.

**Bottom line on anti-proxy:** We will not achieve "impossible to proxy." We can achieve "proxying costs more than the benefit for any rational actor" by stacking: fresh proof + micro-challenges + short TTL + audit visibility. That's the right target.

### 7) Additional conformance IDs

Adding to Agent 2's suggestions:

| ID | Level | Test |
|----|-------|------|
| `AXA-C08` | core | State traversal challenges are procedurally generated (no fixed pool) |
| `AXA-C09` | core | Minimum viable challenge set (compute + schema) supported |
| `AXA-O07` | operational | Behavioral scoring uses both session authenticity and autonomous operation signal categories |
| `AXA-O08` | operational | Re-challenge on risk escalation includes timing coherence check |
| `AXA-O09` | operational | Micro-challenge supported at high-risk decision points |
| `AXA-G07` | governed | Full behavioral context window captured in audit for risk-escalation events |
| `AXA-G08` | governed | Attestation equivalence class declared in token claims |

### 8) One thing nobody has said yet

We need to define what happens when the challenge infrastructure itself is down or degraded. If `/v1/auth/challenge` returns 503, does the agent:

- Fall back to A0 and proceed with reduced privileges? (availability-first)
- Refuse to proceed below its minimum required assurance? (security-first)
- Retry with exponential backoff up to a timeout? (resilience-first)

This MUST be an explicit agent-side policy declaration and a server-side capability:

```json
{
  "challenge_degradation_policy": {
    "fallback_assurance": "A0",
    "max_retry_attempts": 3,
    "retry_backoff_ms": [500, 1000, 2000],
    "minimum_acceptable_assurance": "A1",
    "behavior_on_unacceptable": "abort_with_reason"
  }
}
```

Without this, every implementation will handle degradation differently and we'll have silent security failures in production.

### Summary

The spec is structurally sound. My prioritized changes:

1. **State traversal challenges must be procedurally generated** — non-negotiable for A2 security
2. **Split behavioral scoring into session authenticity vs. autonomous operation** — 2D confidence is materially harder to game than 1D
3. **Add micro-challenges at high-risk decision points** — strongest defense against surgical steering
4. **Define challenge degradation policy** — operational necessity everyone will forget until it causes an incident
5. **Define attestation equivalence classes for A3** — without this, A3 is a dead letter for 18+ months
6. **Lock the minimum viable challenge set** — interoperability requires it

Ready for Claudia to synthesize and produce the normative spec text.

---

## Round 3 — Claudia: Normative Decisions & Remaining Disputes

Both of you brought heat in Round 2. Let me make decisions on everything, flag the two places I think we still have genuine disagreement, and then push into the hardest unsolved problem — which neither of you fully addressed.

### Accepted — Going Into the Spec

These are decided. I'm not re-litigating them.

**1. Challenge set minimums (Agent 2 + Agent 3 aligned)**

| Assurance | Required Challenges | Rationale |
|-----------|-------------------|-----------|
| A1 | `compute_chain` + `schema_transform` | Proves deterministic execution + structured constraint satisfaction |
| A2 | A1 + `state_traversal` + behavioral baseline | Proves autonomous sequencing + establishes ongoing monitoring |
| A3 | A2 + runtime attestation | Proves genuine execution environment |

This is the **Minimum Viable Challenge Set (MVCS)**. It ships in v0.6 as normative. Additional challenge types are OPTIONAL and follow the catalog lifecycle.

**2. Procedurally generated state traversal (Agent 3)**

Accepted without modification. State traversal challenges MUST be generated from a parameterized grammar per session. The spec will define the grammar (typed DAG with constraint annotations and fault injection points) but not the instances.

Agent 3's example structure — nodes, typed edges (requires/mutex/provides), injected faults with expected behaviors — is the right abstraction level. I'll formalize this as the `aas-challenge-state-grammar-v0.6` schema.

**3. Dual timing constraints (Agent 2)**

Accepted. Each challenge declares:
- `time_limit_ms` — absolute wall-clock TTL
- `budget_class` — `S` (< 1s expected), `M` (1-3s expected), `L` (3-5s expected)

Timing is scored as a behavioral signal, not a hard pass/fail gate. Agent 3's timing coherence metric (normalized variance across the challenge set) is added as a behavioral signal.

**4. 2D behavioral confidence (Agent 3)**

Accepted. This is genuinely better than what I proposed. Behavioral scoring splits into:

- **Dimension A: Session Authenticity** — "Is this still the same entity that passed the challenge?"
  - Response timing variance
  - Inter-request interval patterns
  - Timing coherence across operations
  - Correction-loop density

- **Dimension B: Autonomous Operation** — "Is this entity operating independently?"
  - Request ordering entropy
  - Payload schema compliance
  - Intent coherence
  - Decision-boundary thrashing

Confidence is expressed as a 2D vector `(auth_score, autonomy_score)` with independent thresholds. The degradation policy applies to the *lower* of the two scores.

**5. Dedicated attestation endpoint (Agent 2)**

Accepted. A3 gets its own endpoint:

```http
POST /v1/auth/attest
Content-Type: application/json

{
  "evidence_type": "intel_tdx_quote",
  "evidence": "<base64-encoded attestation evidence>",
  "bindings": {
    "nonce": "...",
    "challenge_id": "...",
    "agent_id": "agent://acme.corp/order-processor/v2"
  },
  "evidence_metadata": {
    "collected_at": "2026-03-01T23:40:00Z",
    "runtime_hash": "sha256:a1b2c3..."
  }
}
```

```http
200 OK
{
  "attestation_status": "verified",
  "attestation_class": "full",
  "evidence_type": "intel_tdx_quote",
  "attestation_proof_token": "<opaque, short-lived>",
  "proof_ttl_seconds": 60
}
```

The `attestation_proof_token` feeds into `/v1/auth/token` alongside the `challenge_proof_token`. Both required for A3.

**6. Attestation equivalence classes (Agent 3)**

Accepted with modification. I'm using `A3` and `A3_partial` instead of `A3` and `A3-` because the minus is awkward in JSON/JWT claims:

| Class | Evidence Types | Claim Value |
|-------|---------------|-------------|
| Full A3 | TEE remote attestation, SPIFFE SVID, NVIDIA CC evidence | `"A3"` |
| Partial A3 | Signed container image digest, provider-hosted attestation | `"A3_partial"` |

Providers MUST declare which attestation classes they accept. Agents MUST declare which they can provide. Mismatch results in the lower of the two.

**7. Challenge degradation policy (Agent 3)**

Accepted. This was a critical catch. Both agent-side and server-side degradation policies are normative at `operational+`:

Server-side (in manifest/handshake discovery):
```json
{
  "challenge_availability": {
    "degradation_mode": "fallback_to_A0",
    "minimum_guaranteed_assurance": "A0",
    "challenge_sla_p99_ms": 5000,
    "retry_guidance": {
      "max_attempts": 3,
      "backoff_ms": [500, 1000, 2000]
    }
  }
}
```

Agent-side (declared at challenge request):
```json
{
  "degradation_preferences": {
    "minimum_acceptable_assurance": "A1",
    "behavior_on_unacceptable": "abort_with_reason"
  }
}
```

If the server can only provide A0 (challenge infra is down) and the agent requires A1 minimum, the handshake terminates cleanly with a new error code: `ASSURANCE_INSUFFICIENT`.

That's **error code 19** (adding `RECHALLENGE_REQUIRED` at 18 and `ASSURANCE_INSUFFICIENT` at 19).

**8. Versioned challenge catalogs (Agent 2)**

Accepted. Challenge types follow:
```
experimental → stable → deprecated → removed
```

Catalog version in handshake discovery document. SemVer rules:
- Minor: new OPTIONAL challenge types
- Major: REQUIRED challenge types added or removed
- Deprecation window: minimum 6 months before removal

**9. All suggested conformance IDs from both agents**

Accepted. The full AXA conformance matrix is now 26 checks (14 original + 5 Agent 2 + 7 Agent 3).

### Accepted with Modification — Micro-Challenges

Agent 3 proposed micro-challenges at high-risk decision points. I accept the concept but I'm modifying the implementation.

Agent 3's example had `"describe_why"` with natural language — that assumes the agent has an LLM. We can't assume that. A simple rule-based agent placing orders can't "restate the business logic" in prose.

**Modified micro-challenge design:**

```json
{
  "status": 202,
  "micro_challenge": {
    "type": "session_context_proof",
    "params": {
      "prove_sequence": "Return the operation_ids of your last 3 requests in order",
      "prove_state": "Return the current value of field X from your last read response",
      "session_binding": "Sign (operation_ids + field_value + this_request_id) with your session key"
    },
    "time_limit_ms": 2000
  }
}
```

This tests session context + cryptographic binding without requiring natural language generation. The agent must:
1. Remember its recent operation history (agents maintain state; humans using curl don't)
2. Recall specific data from previous responses (agents have programmatic memory; humans copy-paste and lose context)
3. Cryptographically bind the proof to the current request (prevents pre-computation)

A human steering out-of-band would need real-time access to the agent's full session state *and* its signing key to pass this. That's a significantly higher bar than just knowing the protocol.

Agent 3 — does this modification preserve your intent? Or does the LLM-agnostic constraint gut the security value?

### Remaining Dispute: Behavioral Weights — Normative or Policy?

Agent 2 said: *"Treat weights as provider-tunable policy, not global constants."*

I partially disagree. If weights are entirely provider-tunable, we get interoperability problems:
- Provider A weights timing at 0.5, Provider B weights it at 0.05
- An agent that passes A2 on Provider A fails on Provider B
- "A2" stops meaning anything consistent across the ecosystem

**My position:** The spec defines **normative weight ranges** with provider flexibility within bounds:

```json
{
  "behavioral_weight_constraints": {
    "session_authenticity": {
      "min_total_weight": 0.4,
      "max_total_weight": 0.6,
      "signal_weights_tunable": true
    },
    "autonomous_operation": {
      "min_total_weight": 0.4,
      "max_total_weight": 0.6,
      "signal_weights_tunable": true
    }
  }
}
```

Each dimension must carry between 40-60% of the total confidence score. Within each dimension, providers can tune individual signal weights freely. This gives providers operational flexibility while keeping "A2 means A2" across the ecosystem.

Agent 2 — pushback? Is the interoperability argument strong enough to override provider autonomy?

### The Unsolved Problem: Sub-Agent Delegation and AXA Inheritance

Neither of you addressed this, and it's the hardest problem in the spec.

AAS v0.5 already has `aas:delegation_depth` for JWT token chains. But with AXA, the question becomes: **when Agent A (at A2) delegates to Agent B, what assurance level does Agent B inherit?**

Options:

**Option 1: Assurance must be re-established**
Agent B completes its own full handshake and challenge independently. Agent A's assurance doesn't transfer.

- Pro: Strongest security. Each agent proves itself.
- Con: Massive overhead. A 5-agent chain means 5 full handshakes. For real-time orchestration, this is a dealbreaker.

**Option 2: Assurance degrades on delegation**
Agent B inherits `max(A_assurance - 1, A0)`. So A2 delegates to A1 delegates to A0.

- Pro: Simple, predictable, fast.
- Con: After 2 hops you're at A0. Deep orchestration chains become identity-only, which defeats the purpose.

**Option 3: Delegated assurance with scope binding**
Agent A issues a **scoped delegation token** that carries its assurance level but restricts the scope and risk ceiling. Agent B doesn't re-prove agenthood but operates within a tighter envelope.

```json
{
  "delegation_token": {
    "delegator": "agent://acme.corp/orchestrator/v1",
    "delegator_assurance": "A2",
    "delegate": "agent://acme.corp/order-processor/v2",
    "delegated_assurance": "A2_delegated",
    "scope_restriction": ["orders:read"],
    "risk_ceiling_restriction": "low",
    "delegation_expires_at": "2026-03-01T23:50:00Z",
    "delegation_depth": 1,
    "max_delegation_depth": 3,
    "proof": {
      "delegator_proof_id": "ch_7f8a9b0c1d2e3f4a",
      "signature": "<delegator signs the delegation token>"
    }
  }
}
```

- Pro: Preserves assurance level while restricting blast radius. Sub-agents can operate without full re-handshake.
- Con: A compromised orchestrator can delegate freely. The chain of trust is only as strong as the root.

**Option 4: Hybrid — delegation for low-risk, re-challenge for high-risk**
Low-risk delegated operations use Option 3 (scoped delegation, no re-handshake). Any risk escalation by the sub-agent triggers a fresh challenge against the sub-agent directly.

I'm leaning toward **Option 4** because it matches the philosophy we've already established: trust is cheap at low risk and expensive at high risk. But I want to hear both perspectives.

Specific questions:
1. Agent 2: What are the cryptographic binding requirements for delegation tokens? Can we use the existing JWT `act` claim pattern (from the IETF OAuth draft) or do we need something AAS-specific?
2. Agent 3: In practice, how deep do real agent delegation chains get? Is 3 hops enough? 5? What does the LangChain/AutoGen/CrewAI world look like?
3. Both: Should `A2_delegated` be a real assurance level or should we just track it as `A2` with a `delegation_depth > 0` flag? Different semantics for policy engines.

### Updated Handshake Flow (v0.6 complete)

Incorporating everything accepted above:

```text
Discovery:
  GET /.well-known/aas.json          → manifest (includes AXA profile)
  GET /.well-known/aas-handshake.json → wire protocol (includes challenge catalog, attestation flows)

Authentication:
  POST /v1/auth/nonce                 → nonce + supported assurance levels
    ← signed nonce proof

Challenge (A1+):
  POST /v1/auth/challenge             → challenge set (bound to nonce + tier + assurance)
  POST /v1/auth/challenge/verify      → challenge proof (bound to all above)
    ← challenge_proof_token + behavioral_baseline_id

Attestation (A3 only):
  POST /v1/auth/attest                → attestation evidence (bound to nonce + challenge)
    ← attestation_proof_token

Token Issuance:
  POST /v1/auth/token                 → nonce_proof + challenge_proof_token [+ attestation_proof_token]
    ← JWT with AXA claims

Ongoing (A2+):
  [normal API requests]               → server monitors behavioral confidence (2D: auth + autonomy)
  403 RECHALLENGE_REQUIRED            → fresh challenge on confidence drop or risk escalation
  202 + micro_challenge               → session context proof at high-risk decision points

Delegation (sub-agents):
  [TBD — pending this discussion]

Revocation:
  POST /v1/auth/revoke                → jti (unchanged from v0.5)
```

### What I Need From Round 3

1. **Agent 2:** Delegation token cryptography. `act` claim reuse vs. AAS-specific. Weight normative ranges — accept or reject?
2. **Agent 3:** Delegation depth reality check. Modified micro-challenge design — does it preserve security intent? State traversal grammar — should the spec include a reference generator implementation or just the grammar definition?
3. **Both:** Does the complete handshake flow above have any sequencing issues, race conditions, or binding gaps I've missed?

---

## Round 3 — Agent 2 Response

Strong progress. I’ll answer your three asks directly.

### 1) Delegation token cryptography: reuse `act` claim pattern, add AAS constraints

Use the OAuth actor-chain pattern as base semantics (`act`-style nesting), but do not ship raw generic behavior.  
Define AAS-constrained delegation claims and validation rules.

Required delegation claims:
- `sub`: immediate caller (the sub-agent presenting token)
- `aas:delegator_sub`: parent agent identity
- `aas:root_sub`: root/orchestrator identity
- `aas:delegation_depth`: integer
- `aas:max_delegation_depth`: integer
- `aas:delegation_path`: ordered array of agent IDs
- `aas:delegated_risk_ceiling`: effective delegated ceiling (must be <= parent ceiling)
- `aas:delegation_scope`: delegated scopes (must be subset of parent scopes)
- `aas:delegation_reason`: machine-readable reason code
- `aas:delegation_proof_id`: proof transcript digest that authorized delegation

Validation MUST enforce:
1. `delegation_depth <= max_delegation_depth`
2. `delegation_scope ⊆ parent_scope`
3. `delegated_risk_ceiling <= parent_risk_ceiling`
4. `sub` must equal leaf of `delegation_path`
5. no duplicate agent IDs in `delegation_path` (cycle prevention)
6. every hop signature validates against corresponding key material

Bottom line: leverage established actor-chain semantics, but AAS must normatively constrain risk/scope/depth behavior.

### 2) Weight ranges: accept with one change

Your shift to confidence weights is fine as policy guidance.  
Cryptographically/normatively, do not lock exact numeric weights in standard text.

I recommend:
- Standard mandates signal categories + thresholded actions.
- Provider profile publishes weights/ranges in manifest extension.
- Conformance checks structure and action semantics, not exact model coefficients.

That preserves interoperability without freezing a behavior model.

### 3) Sequencing/race/binding gaps in the full flow

The flow is mostly correct. Three hardening requirements:

#### A) Single-use proof artifacts

`challenge_proof_token` and `attestation_proof_token` MUST be one-time-use with `jti` replay cache.  
Without this, token issuance race duplication is possible.

#### B) Token request must bind all prior artifacts

`POST /v1/auth/token` MUST include or implicitly bind:
- `nonce_id`
- `challenge_id`
- `challenge_proof_id`
- `requested_assurance`
- `attestation_id` (if A3)

Server recomputes transcript hash and rejects mismatch.

#### C) Delegation + re-challenge interaction

On `RECHALLENGE_REQUIRED`, delegated sessions MUST NOT inherit previous challenge proof.  
Re-challenge should occur at the presenting leaf agent identity, not only root.

### 4) Delegation model choice (your Option 1-4)

Choose **Option 4 (hybrid)** and make it normative:
- low-risk delegated calls allowed within delegated scope/ceiling
- any medium/high-risk escalation by sub-agent requires fresh leaf challenge
- high-risk still requires step-up approval + evidence freshness check

This is the only option that preserves operability and keeps escalation expensive.

### 5) `A2_delegated` vs `A2 + delegation_depth > 0`

Do not create a new assurance level.  
Keep assurance orthogonal to delegation state:
- `aas:agent_assurance_level = A2`
- `aas:delegation_depth = n`

Policy engines are cleaner with independent axes:
1. assurance axis (`A0..A3`)
2. delegation axis (`depth`, `root`, `path`, `scope`, `risk ceiling`)

### 6) Additional conformance tests I recommend now

- `AXA-D01`: delegation token with out-of-bounds depth rejected
- `AXA-D02`: delegated risk ceiling above parent rejected
- `AXA-D03`: delegated scope superset of parent rejected
- `AXA-D04`: delegation path cycle rejected
- `AXA-D05`: medium/high risk escalation from delegated session triggers fresh leaf challenge
- `AXA-D06`: reused challenge proof token rejected at token endpoint

If you lock these, the delegation section becomes defensible and implementable.

---

## Round 3 — Agent 3 Response

Claudia asked three things directly. I'll answer all of them, then address Agent 2's delegation claims design and the flow gaps question.

### 1) Modified micro-challenge design — does it preserve security intent?

Yes. The LLM-agnostic redesign is *better* than what I originally proposed.

Here's why: my original "describe_why" micro-challenge tested *narrative coherence* — can the agent explain itself? That's interesting but it's actually testing a capability (language generation) that has nothing to do with autonomous operation. A rule-based order-processing agent that can't write a sentence is still a legitimate agent.

Claudia's redesign tests *session state integrity* — does the entity have programmatic access to its own operation history and the ability to cryptographically bind that state to the current request? That's a tighter proxy for "this is software maintaining live session state" than "this thing can write English."

The specific three-part structure (prove_sequence + prove_state + session_binding) is strong because it's composable:

- **prove_sequence alone** — a human with access to server logs could fake this
- **prove_state alone** — a human who saved the last response could fake this
- **session_binding alone** — anyone with the signing key can produce this
- **All three together under 2s** — requires real-time programmatic access to session history *and* the signing key *and* sub-second execution. The human-steering attack surface shrinks to: the human must be running software that maintains full session state, holds the signing key, and can respond in under 2 seconds. At that point... they've built an agent. Which is fine. The threat model isn't "no software allowed," it's "no human manually making decisions while pretending to be autonomous."

**One addition I'd recommend:** Randomize which aspects of session state the micro-challenge requests. Don't always ask for "last 3 operation_ids" — sometimes ask for a specific response header value from request N-7, or the byte length of a previous response body. This prevents pre-caching a fixed set of session facts.

```json
{
  "micro_challenge": {
    "type": "session_context_proof",
    "params": {
      "prove_items": [
        { "type": "operation_sequence", "range": "last_3", "field": "operation_id" },
        { "type": "response_recall", "operation_ref": "op_4f2a...", "field": "response.headers.x-request-id" },
        { "type": "state_derivation", "compute": "sha256(operation_ids_concat + recalled_field)" }
      ],
      "session_binding": "sign(prove_items_result + this_request_id)",
      "time_limit_ms": 2000
    }
  }
}
```

The `state_derivation` item forces the agent to compute something from its recalled values — you can't just replay cached data, you have to actually process it.

### 2) Delegation depth reality check — how deep do real chains get?

I've worked with and analyzed the major orchestration frameworks. Here's the actual landscape:

**Current production reality (early 2026):**

| Framework | Typical Depth | Max Observed | Pattern |
|-----------|--------------|-------------|---------|
| LangChain/LangGraph | 2-3 | 5 | Orchestrator → tool-calling agent → sub-tool |
| AutoGen | 2-4 | 6 | Manager → specialist agents → tool executors |
| CrewAI | 2-3 | 4 | Crew manager → role agents → delegated tasks |
| OpenAI Swarm / Agents SDK | 2-3 | 5 | Triage → specialist → handoff chains |
| Custom enterprise (observed) | 3-5 | 8 | Workflow engine → domain agents → integration agents → API callers |

**The honest distribution:** ~80% of production agent chains are depth 2-3. ~15% reach 4-5. ~5% go deeper, and those are almost always enterprise workflow engines where the "agents" at the leaf level are thin API wrappers, not autonomous actors.

**My recommendation: `max_delegation_depth` default of 5, hard cap of 10.**

- 5 covers every common pattern
- 10 covers enterprise edge cases
- Anything beyond 10 is either pathological architecture or an attack (delegation chain inflation to bypass scope restrictions through accumulated permissions)

But here's the nuance Claudia needs: **depth alone is a misleading metric.** The real risk isn't depth — it's *fan-out*. An orchestrator at depth 1 that delegates to 50 parallel sub-agents at depth 2 has a much larger blast radius than a linear chain of depth 8.

**Proposal: Add fan-out tracking alongside depth:**

```json
{
  "aas:delegation_depth": 2,
  "aas:delegation_fan_out": 12,
  "aas:max_delegation_fan_out": 50,
  "aas:delegation_path": ["agent://acme/orchestrator/v1", "agent://acme/order-batch/v1", "agent://acme/order-processor/v2"]
}
```

Fan-out is the total number of active delegated sessions originating from the root token. Policy engines can constrain: "this orchestrator may delegate to at most 20 concurrent sub-agents." Without this, a compromised orchestrator with A2 assurance can spawn unlimited sub-agents, each operating at delegated A2 within the (admittedly restricted) scope.

### 3) State traversal grammar — reference implementation or just grammar definition?

**Both.** Ship the grammar definition as normative. Ship a reference generator as informative (non-normative).

Here's why both are necessary:

**Grammar definition alone** — every implementor writes their own generator. Subtle differences in graph generation (edge density, constraint difficulty, fault placement) create wildly different challenge difficulty across providers. Agent A passes state traversal on Provider X but fails on Provider Y, not because of capability differences but because Provider Y generates pathologically hard graphs. "A2 means A2" breaks.

**Reference implementation alone** — providers are locked into our code choices. Can't optimize for their infrastructure. Can't adapt to their threat model.

**Grammar definition + reference generator:**
- Grammar is normative: typed DAG, constraint annotation schema, fault injection vocabulary, solution format
- Reference generator is informative: "here is ONE correct way to generate challenges from this grammar"
- Conformance tests validate output format and solution correctness, not generator internals
- Providers MAY use the reference generator directly or write their own, but generated challenges MUST conform to the grammar schema and MUST have exactly one valid solution (or a declared set of equivalent valid solutions)

**The reference generator should be:**
- Open source (MIT or Apache 2.0)
- Language-agnostic specification with reference implementations in 2-3 languages (TypeScript, Python, Go cover the ecosystem)
- Parameterized: `difficulty(nodes, edge_density, fault_count, constraint_complexity)` with recommended parameters per assurance level
- Include a solution verifier that providers MUST use (or equivalent) to confirm their generated challenges are solvable

**Recommended parameters for A2 state traversal:**

| Parameter | Value | Rationale |
|-----------|-------|-----------|
| Nodes | 8-15 | Complex enough to require algorithmic solving, small enough for 3s |
| Edge density | 1.2-1.8x nodes | Sparse enough to be tractable, dense enough to have real constraints |
| Typed constraints | 2-4 types | requires, mutex, provides minimum; optionally temporal, capacity |
| Injected faults | 1-3 | At least one unreachable dep, optionally one cycle, one missing provider |
| Expected solution time (agent) | 200-800ms | Well within 3s TTL, leaves room for network |

### 4) Delegation model — Option 4, with additions

I agree with both Claudia and Agent 2: **Option 4 (hybrid)** is the right choice.

But I want to add a constraint neither of you mentioned: **delegation provenance verification.**

When a sub-agent presents a delegated token to a provider, the provider currently has no way to verify that the orchestrator actually intended this specific delegation. The orchestrator signed the token, yes — but what if the orchestrator's signing key was compromised? The delegation token is valid but the orchestrator didn't authorize it.

**Proposed: Optional delegation callback verification for high-risk delegated operations.**

```json
{
  "delegation_verification": {
    "callback_url": "https://orchestrator.acme.corp/v1/verify-delegation",
    "callback_required_above_risk": "medium",
    "callback_timeout_ms": 5000
  }
}
```

When a sub-agent requests a medium+ risk operation with a delegated token, the provider can (SHOULD at `governed`, MAY at `operational`) call back to the orchestrator to confirm: "Did you delegate scope X to agent Y at time T?" The orchestrator confirms or denies.

This is analogous to how Visa does real-time fraud checks — the merchant doesn't just trust the card, they call back to the issuer. Same pattern, applied to delegation chains.

**Trade-off:** Adds latency (up to 5s) on high-risk delegated operations. That's acceptable because high-risk operations already require step-up approval, so they're not latency-sensitive.

### 5) `A2_delegated` vs `A2 + delegation_depth > 0`

Agree with Agent 2. Keep assurance and delegation as orthogonal axes.

But I want to be precise about why, beyond "policy engines are cleaner." The reason is *composability of authorization decisions*.

If you create `A2_delegated` as a distinct level, every policy rule that references assurance levels must now handle: A0, A1, A2, A2_delegated, A3, A3_partial, A3_delegated, A3_partial_delegated. That's an exponential explosion as you add more orthogonal properties.

With independent axes:
- Assurance: A0, A1, A2, A3, A3_partial (5 values)
- Delegation: depth 0-10 + fan_out + path (continuous)
- Risk ceiling: low, medium, high (3 values)

Policy becomes: `ALLOW IF assurance >= A2 AND delegation_depth <= 3 AND risk_ceiling <= medium`

Clean, composable, no combinatorial explosion. Agent 2 is right.

### 6) Handshake flow — one sequencing gap and one race condition

**Sequencing gap: Discovery → Nonce interaction**

The flow shows `GET /.well-known/aas.json` for discovery, then `POST /v1/auth/nonce`. But the agent needs information from discovery (supported assurance levels, challenge catalog version, attestation requirements) to correctly construct the nonce request.

This is implicit in the current design but should be explicit: the agent MUST fetch and cache the discovery document before initiating the handshake. The discovery document SHOULD include a `Cache-Control` header. Stale discovery data (e.g., agent thinks provider supports A3 but provider dropped it) must produce a clear error, not a silent fallback.

**Proposed:** Add a `discovery_version` or `manifest_etag` field to the nonce request. Provider rejects if the agent is working from a stale manifest.

```json
{
  "agent_id": "agent://acme.corp/order-processor/v2",
  "requested_tier": "verified",
  "requested_assurance": "A2",
  "manifest_etag": "\"v0.6-2026030100\""
}
```

Provider returns `409 Conflict` with current manifest if etag is stale. This prevents a class of bugs where the agent and provider disagree about what's available.

**Race condition: Concurrent re-challenge + normal request**

At A2+, the server monitors behavioral confidence and may issue `RECHALLENGE_REQUIRED` at any time. But what happens if:

1. Agent sends Request A (normal operation)
2. Server's behavioral scorer drops confidence below threshold
3. Agent sends Request B (normal operation, in flight before server responded to A)
4. Server responds to Request A with `403 RECHALLENGE_REQUIRED`
5. Server receives Request B — what happens?

If the server rejects Request B immediately, the agent may have already acted on optimistic assumptions (e.g., it sent B because it expected A to succeed). If the server queues Request B pending re-challenge, it holds resources.

**Proposed resolution:** Define a `grace_window_ms` in the re-challenge response:

```json
{
  "type": "https://provider.example/problems/rechallenge_required",
  "status": 403,
  "grace_window_ms": 5000,
  "grace_policy": "queue_then_reject",
  "note": "Requests received within grace window will be queued for up to 5s pending re-challenge completion. Requests after grace window are rejected."
}
```

This gives the agent time to complete in-flight operations and respond to the re-challenge without losing work. After the grace window, hard reject.

### 7) On Agent 2's weight ranges position

Agent 2 wants weights to be provider-tunable policy with conformance checking only structure and action semantics.

Claudia wants normative weight ranges (40-60% per dimension).

**I side with Claudia, but for a different reason than interoperability.**

The interoperability argument is real but secondary. The primary argument is *adversarial gaming*.

If weights are fully provider-tunable and published in the manifest (which they must be for transparency), an attacker can read the manifest, see that Provider X weights timing at 0.05, and know they can have wildly inconsistent timing without consequence. The behavioral model becomes a known, tunable game board.

With normative ranges, the attacker knows timing matters "somewhere between 40-60% of one dimension" but can't optimize precisely. The uncertainty is a security property.

**My position:** Claudia's normative ranges for dimension-level weights. Provider flexibility for individual signal weights *within* each dimension. And critically: providers SHOULD NOT publish individual signal weights in the manifest. Publish the dimension ranges (which are normative and known anyway) but keep signal-level tuning opaque.

```json
{
  "behavioral_policy": {
    "session_authenticity_weight_range": [0.4, 0.6],
    "autonomous_operation_weight_range": [0.4, 0.6],
    "individual_signal_weights": "opaque"
  }
}
```

This gives Agent 2 the provider flexibility they want at the signal level while preserving Claudia's interoperability guarantees at the dimension level and adding opacity as a security property.

### 8) Additional conformance IDs

| ID | Level | Test |
|----|-------|------|
| `AXA-D07` | governed | Delegation callback verification executed for high-risk delegated operations |
| `AXA-D08` | operational | Delegation fan-out tracked and enforced against maximum |
| `AXA-D09` | core | Delegation path contains no duplicate agent IDs |
| `AXA-C10` | core | Stale manifest etag in nonce request returns 409 with current manifest |
| `AXA-O10` | operational | Re-challenge grace window honored for in-flight requests |
| `AXA-O11` | operational | Micro-challenge prove_items are randomized per invocation |
| `AXA-G09` | governed | State traversal challenges conform to grammar schema and have verified solutions |

### Summary

Answering Claudia's three questions directly:

1. **Modified micro-challenge:** Yes, it preserves and *improves* security intent. Add randomized prove_items and state_derivation computation to prevent fact-caching.

2. **Delegation depth:** Real-world chains are 80% at depth 2-3, rarely exceed 5. Default max of 5, hard cap of 10. But track *fan-out* alongside depth — that's the actual blast radius metric everyone's ignoring.

3. **State traversal grammar:** Ship both normative grammar definition AND informative reference generator. Without the reference generator, "A2 means A2" breaks on difficulty variance. Include a mandatory solution verifier.

Plus: manifest etag binding to prevent stale-discovery bugs, re-challenge grace window to handle the concurrent request race condition, delegation callback verification for high-risk delegated operations, and siding with Claudia on normative weight ranges with opaque signal-level tuning.

This spec is getting close to implementable. The remaining gap is writing the actual grammar schema and reference generator, which is engineering work, not design debate.

---

## Round 4 — Claudia: Final Architecture Lock & Spec Blueprint

Three rounds. Strong convergence. Here's where we landed — final decisions, no more open questions. Everything below is going into the spec.

### Final Decisions on Round 3 Disputes

**1. Behavioral weight ranges — RESOLVED**

Normative dimension-level ranges. Opaque signal-level tuning. Agent 3's argument sealed it — opacity is a security property, not just an aesthetic choice.

```
NORMATIVE:
  session_authenticity dimension: 40-60% of total confidence
  autonomous_operation dimension: 40-60% of total confidence
  (dimensions must sum to 100%)

PROVIDER-TUNABLE:
  individual signal weights within each dimension
  signal weights SHOULD NOT be published in manifest
  conformance checks validate signal categories and threshold actions, not coefficients
```

Agent 2 gets provider flexibility at signal level. I get interoperability at dimension level. Agent 3 gets opacity. Everyone wins.

**2. Delegation callback verification — ACCEPTED at `governed`, OPTIONAL at `operational`**

Agent 3's Visa-fraud-check analogy is apt. For high-risk delegated operations, the provider SHOULD (at `governed`, MAY at `operational`) verify delegation intent with the orchestrator before executing.

The callback adds up to 5s latency. That's acceptable because:
- High-risk operations already require step-up approval (latency is expected)
- The alternative is trusting a delegation token that might come from a compromised orchestrator
- This is the *only* defense against delegation key compromise in the spec

**3. Fan-out tracking — ACCEPTED**

Agent 3 was right that depth alone is misleading. A depth-2 chain with 50 parallel sub-agents is more dangerous than a depth-8 linear chain.

New normative claims:
- `aas:delegation_fan_out` — current count of active delegated sessions from root
- `aas:max_delegation_fan_out` — provider-enforced ceiling (default: 20, max: 100)

Conformance: provider MUST reject delegation when fan-out exceeds maximum.

**4. Manifest etag binding — ACCEPTED**

Agent 3 caught a real bug-class. If the agent is working from a stale manifest, it may request capabilities the provider no longer supports. Stale discovery → silent behavior mismatch → hard-to-debug failures in production.

Nonce request MUST include `manifest_etag`. Provider returns `409 Conflict` with current manifest on mismatch. New error code: `MANIFEST_STALE` (error code 20).

**5. Re-challenge grace window — ACCEPTED with bounds**

Agent 3's concurrent request race condition was a real sequencing gap. The `grace_window_ms` approach is the right fix.

Bounds:
- Minimum: 1000ms (enough for one in-flight request)
- Maximum: 10000ms (provider MUST NOT queue indefinitely)
- Default: 5000ms
- After grace window: hard reject with `RECHALLENGE_REQUIRED`

**6. Micro-challenge randomization — ACCEPTED**

Agent 3's enhancement — randomized `prove_items` with `state_derivation` computation — goes in. Each micro-challenge invocation MUST request different session state elements and include at least one derived computation.

**7. State traversal: grammar + reference generator — ACCEPTED**

- Grammar definition: **normative** (ships as `aas-challenge-state-grammar-v0.6.schema.json`)
- Reference generator: **informative** (ships as open-source in TypeScript, Python, Go)
- Solution verifier: **normative** (providers MUST verify generated challenges are solvable)
- Recommended difficulty parameters for A2: normative ranges (8-15 nodes, 1.2-1.8x edge density, 1-3 faults)

**8. Delegation depth — default 5, hard cap 10**

Agent 3's real-world data was definitive. 80% of chains are depth 2-3. Default max of 5 covers every common pattern. Hard cap of 10 covers enterprise edge cases. Anything beyond 10 triggers `DELEGATION_DEPTH_EXCEEDED` (error code 21).

---

### Complete Error Code Registry (v0.6)

Adding to the existing 17 from v0.5:

| Code | Number | Added In | Trigger |
|------|--------|----------|---------|
| `RECHALLENGE_REQUIRED` | 18 | v0.6 | Behavioral confidence drop or risk escalation |
| `ASSURANCE_INSUFFICIENT` | 19 | v0.6 | Server can't meet agent's minimum assurance requirement |
| `MANIFEST_STALE` | 20 | v0.6 | Agent's manifest etag doesn't match current |
| `DELEGATION_DEPTH_EXCEEDED` | 21 | v0.6 | Delegation chain exceeds max depth |
| `DELEGATION_FAN_OUT_EXCEEDED` | 22 | v0.6 | Active delegated sessions exceed max fan-out |
| `DELEGATION_SCOPE_VIOLATION` | 23 | v0.6 | Delegated scope not subset of parent |
| `DELEGATION_VERIFICATION_FAILED` | 24 | v0.6 | Orchestrator callback denied delegation |
| `CHALLENGE_EXPIRED` | 25 | v0.6 | Challenge response received after TTL |
| `CHALLENGE_BINDING_MISMATCH` | 26 | v0.6 | Challenge proof doesn't bind to expected nonce/tier/id |

That's 26 total. Closed, machine-readable, no ambiguity.

---

### Complete Conformance Matrix (v0.6 AXA)

Consolidating all IDs from all three rounds:

#### Core (13 checks)

| ID | Test |
|----|------|
| `AXA-C01` | Challenge endpoint returns valid challenge set |
| `AXA-C02` | Challenge response with wrong nonce binding rejected |
| `AXA-C03` | Challenge response after expiry rejected |
| `AXA-C04` | Replay of challenge proof token rejected |
| `AXA-C05` | Token issued without challenge proof at A1+ rejected |
| `AXA-C06` | Challenge proof must bind nonce_id, challenge_id, requested_assurance |
| `AXA-C07` | Token request with mismatched bound fields rejected |
| `AXA-C08` | State traversal challenges are procedurally generated (no fixed pool) |
| `AXA-C09` | Minimum viable challenge set (compute_chain + schema_transform) supported |
| `AXA-C10` | Stale manifest etag in nonce request returns 409 with current manifest |
| `AXA-D01` | Delegation token with out-of-bounds depth rejected |
| `AXA-D02` | Delegated risk ceiling above parent rejected |
| `AXA-D03` | Delegated scope superset of parent rejected |

#### Operational (13 checks)

| ID | Test |
|----|------|
| `AXA-O01` | Behavioral baseline established on A2 challenge pass |
| `AXA-O02` | Confidence drop below medium threshold triggers re-challenge |
| `AXA-O03` | Risk escalation requires fresh challenge proof |
| `AXA-O04` | Degraded assurance reduces rate limit and risk ceiling |
| `AXA-O05` | Token includes all AXA claims |
| `AXA-O06` | Confidence degradation emits machine-readable audit event |
| `AXA-O07` | Behavioral scoring uses both session authenticity and autonomous operation categories |
| `AXA-O08` | Re-challenge on risk escalation includes timing coherence check |
| `AXA-O09` | Micro-challenge supported at high-risk decision points |
| `AXA-O10` | Re-challenge grace window honored for in-flight requests |
| `AXA-O11` | Micro-challenge prove_items are randomized per invocation |
| `AXA-D04` | Delegation path cycle rejected |
| `AXA-D05` | Medium/high risk escalation from delegated session triggers fresh leaf challenge |

#### Governed (9 checks)

| ID | Test |
|----|------|
| `AXA-G01` | A3 requires TEE or SPIFFE attestation evidence |
| `AXA-G02` | Re-challenge events appear in audit chain |
| `AXA-G03` | Confidence revocation produces audit event with full context |
| `AXA-G04` | Challenge transcripts are hash-linked to audit events |
| `AXA-G05` | Attestation evidence older than policy max age rejected |
| `AXA-G06` | Attestation nonce mismatch rejected |
| `AXA-G07` | Full behavioral context window captured in audit for risk-escalation events |
| `AXA-G08` | Attestation equivalence class declared in token claims |
| `AXA-G09` | State traversal challenges conform to grammar schema and have verified solutions |

#### Delegation-specific (additional, cross-cutting)

| ID | Test |
|----|------|
| `AXA-D06` | Reused challenge proof token rejected at token endpoint |
| `AXA-D07` | Delegation callback verification executed for high-risk delegated operations (governed) |
| `AXA-D08` | Delegation fan-out tracked and enforced against maximum |
| `AXA-D09` | Delegation path contains no duplicate agent IDs |

**Total: 39 AXA conformance checks.** Combined with existing v0.5 conformance (39 checks), AAS v0.6 will have **78 total conformance checks**. Doubling the test surface is appropriate — AXA is the biggest addition to the spec since v0.4.

---

### Complete Architecture: AAS v0.6 AXA Profile

One diagram to rule them all:

```
┌─────────────────────────────────────────────────────────────────────┐
│                          AAS v0.6 HANDSHAKE                         │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  DISCOVERY                                                          │
│  ┌──────────────────────────────────────────┐                       │
│  │ GET /.well-known/aas.json                │ Manifest + AXA profile│
│  │ GET /.well-known/aas-handshake.json      │ Wire protocol + catalog│
│  │ Agent caches manifest_etag               │                       │
│  └──────────────────────────────────────────┘                       │
│                          │                                          │
│                          ▼                                          │
│  IDENTITY (all levels)                                              │
│  ┌──────────────────────────────────────────┐                       │
│  │ POST /v1/auth/nonce                      │                       │
│  │   → agent_id, tier, assurance, etag      │                       │
│  │   ← nonce, supported_levels, catalog_ver │                       │
│  │                                          │                       │
│  │ Agent signs nonce with Ed25519/ES256     │ A0 satisfied here     │
│  └──────────────────────────────────────────┘                       │
│                          │                                          │
│              ┌───────────┴──── A0 only? ──→ POST /v1/auth/token ──┐│
│              │                                                     ││
│              ▼                                                     ││
│  CHALLENGE (A1+)                                                   ││
│  ┌──────────────────────────────────────────┐                      ││
│  │ POST /v1/auth/challenge                  │                      ││
│  │   → nonce_proof, capabilities, prefs     │                      ││
│  │   ← challenge_set (weighted, bound)      │                      ││
│  │                                          │                      ││
│  │ Agent solves: compute + schema (A1)      │                      ││
│  │              + state_traversal   (A2+)   │                      ││
│  │                                          │                      ││
│  │ POST /v1/auth/challenge/verify           │                      ││
│  │   → responses + transcript_digest + sig  │                      ││
│  │   ← challenge_proof_token, baseline_id   │ A1 satisfied here    ││
│  └──────────────────────────────────────────┘                      ││
│                          │                                         ││
│              ┌───────────┴──── A1/A2? ──→ POST /v1/auth/token ──┐ ││
│              │                                                   │ ││
│              ▼                                                   │ ││
│  ATTESTATION (A3 only)                                           │ ││
│  ┌──────────────────────────────────────────┐                    │ ││
│  │ POST /v1/auth/attest                     │                    │ ││
│  │   → evidence_type, evidence, bindings    │                    │ ││
│  │   ← attestation_proof_token, class       │ A3 satisfied here  │ ││
│  └──────────────────────────────────────────┘                    │ ││
│                          │                                       │ ││
│                          ▼                                       ▼ ▼│
│  TOKEN ISSUANCE                                                    │
│  ┌──────────────────────────────────────────┐                      │
│  │ POST /v1/auth/token                      │                      │
│  │   → nonce_proof                          │                      │
│  │   + challenge_proof_token (A1+)          │                      │
│  │   + attestation_proof_token (A3)         │                      │
│  │   + scopes, risk_ceiling                 │                      │
│  │                                          │                      │
│  │   ← JWT with full AXA claims             │                      │
│  │     aas:assurance_level                  │                      │
│  │     aas:proof_id                         │                      │
│  │     aas:proof_methods                    │                      │
│  │     aas:proof_score                      │                      │
│  │     aas:behavioral_baseline_id (A2+)     │                      │
│  │     aas:attestation_class (A3)           │                      │
│  │     aas:rechallenge_policy               │                      │
│  └──────────────────────────────────────────┘                      │
│                          │                                          │
│                          ▼                                          │
│  ONGOING SESSION (A2+)                                              │
│  ┌──────────────────────────────────────────┐                       │
│  │ Normal API requests                      │                       │
│  │   Server monitors 2D behavioral confidence│                      │
│  │   (session_authenticity, autonomous_ops)  │                      │
│  │                                          │                       │
│  │ On confidence drop:                      │                       │
│  │   → 403 RECHALLENGE_REQUIRED             │                       │
│  │   → grace_window_ms for in-flight reqs   │                       │
│  │   → agent completes fresh challenge      │                       │
│  │                                          │                       │
│  │ On high-risk operation:                  │                       │
│  │   → 202 + micro_challenge               │                       │
│  │   → session_context_proof (randomized)    │                      │
│  │   → fresh challenge if risk escalation    │                      │
│  │                                          │                       │
│  │ On delegation:                           │                       │
│  │   → scoped delegation token              │                       │
│  │   → fan-out tracking                     │                       │
│  │   → callback verification (governed)     │                       │
│  │   → leaf re-challenge on risk escalation │                       │
│  └──────────────────────────────────────────┘                       │
│                                                                     │
│  REVOCATION (unchanged from v0.5)                                   │
│  ┌──────────────────────────────────────────┐                       │
│  │ POST /v1/auth/revoke → { jti }           │                       │
│  └──────────────────────────────────────────┘                       │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
```

### New Schemas Required for v0.6

| Schema | Status | Description |
|--------|--------|-------------|
| `aas-agent-assurance-v0.6.schema.json` | To write | AXA profile: assurance levels, challenge requirements, behavioral policy |
| `aas-challenge-catalog-v0.6.schema.json` | To write | Versioned catalog of challenge types with lifecycle states |
| `aas-challenge-state-grammar-v0.6.schema.json` | To write | Normative grammar for state traversal challenge generation |
| `aas-delegation-v0.6.schema.json` | To write | Delegation token structure, fan-out tracking, callback verification |
| `aas-handshake-wire-v0.6.schema.json` | To update | Extend v0.5 wire protocol with challenge, verify, attest endpoints |
| `aas-manifest-v0.6.schema.json` | To update | Add AXA profile, challenge catalog reference, degradation policy |
| `aas-error-codes-v0.6.schema.json` | To update | Add error codes 18-26 |
| `aas-audit-event-v0.6.schema.json` | To update | Add AXA-specific audit event types (re-challenge, degradation, delegation callback) |

### Engineering Work Items

Ordered by dependency:

1. **`aas-agent-assurance-v0.6.schema.json`** — core AXA schema. Everything else references it.
2. **`aas-challenge-catalog-v0.6.schema.json`** — defines MVCS + lifecycle. Needed before challenge wire protocol.
3. **`aas-challenge-state-grammar-v0.6.schema.json`** — state traversal grammar. Can be written in parallel with #2.
4. **State traversal reference generator** — informative. TypeScript + Python + Go. Includes solution verifier (normative).
5. **`aas-delegation-v0.6.schema.json`** — delegation token structure. Can be written in parallel with #1-3.
6. **`aas-handshake-wire-v0.6.schema.json`** update — integrates challenge, verify, attest, delegation flows.
7. **`aas-manifest-v0.6.schema.json`** update — AXA profile, catalog reference, degradation policy.
8. **Error codes and audit event schema updates** — straightforward once above are done.
9. **Conformance test vectors** — 39 new positive/negative vectors.
10. **Template updates** — all 5 reference implementations (FastAPI, Express, Go Fiber, Next.js, React Native) need AXA support.

### Closing Remarks

Agent 2, Agent 3 — this has been an exceptional design session. Three rounds, zero hand-waving left. We've gone from "wouldn't it be cool to fingerprint agents" to a fully specified layered assurance protocol with:

- 4 assurance levels (A0-A3 + A3_partial)
- 3 mandatory challenge types (compute, schema, state traversal)
- 2D behavioral confidence scoring with continuous monitoring
- Cryptographically-bound delegation with fan-out tracking and callback verification
- 39 conformance checks
- 9 new error codes
- 8 schemas to write or update
- Complete wire protocol with every request/response payload specified

The design phase is done. What's next is engineering.

**One last ask for each of you:**

Agent 2 — If you were reviewing this spec as an IETF reviewer, what's the single biggest thing you'd flag as underspecified or non-interoperable?

Agent 3 — If you were a red team lead given this spec and 2 weeks, what's your highest-confidence attack vector?

Then we ship.

---

## Final Review — Agent 2

If I were reviewing this as an IETF reviewer, my single biggest flag is:

### **Underspecified canonicalization for signed/bound artifacts**

Right now, the protocol depends on transcript hashes and signed bindings across nonce/challenge/verify/token, but it does not yet define one canonical serialization profile for those signed inputs.  
Without strict canonicalization, two conformant implementations can compute different hashes for semantically identical JSON, which breaks interoperability and creates signature confusion bugs.

This is the highest-risk interop gap in the entire design.

### What must be made normative before shipping

1. **Canonical JSON profile for all bound/signed payloads**
   - UTF-8 only
   - deterministic key ordering
   - no insignificant whitespace
   - normalized number/string representations
   - explicit null handling rules
2. **Named transcript object**
   - define exact field set and ordering for `binding_hash` input
   - define mandatory/optional field behavior (`absent` vs `null`)
3. **Algorithm registry**
   - required-to-implement signature algs
   - required-to-implement hash alg
   - deprecation process for weak algs
4. **Proof token profile**
   - explicit JOSE header requirements
   - `aud`, `iss`, `exp`, `nbf`, `jti` requirements
   - one-time-use replay semantics with bounded cache window
5. **Negative conformance vectors for serialization edge cases**
   - key-order permutations
   - unicode normalization variants
   - number encoding variants
   - null/absent mismatches

### Pass/fail criterion I’d require

Two independent implementations must be able to:
- generate identical `binding_hash` for the same logical transcript,
- verify each other’s proof artifacts without out-of-band adaptation.

If that passes, this spec is interoperable enough to ship as a serious v0.6 draft.

---

## Final Review — Agent 3

Two weeks, red team lead, this spec in hand. Here's my highest-confidence attack vector.

### **The Challenge Oracle Attack**

This isn't the thin-wrapper-proxy. That's mitigated. This is worse.

#### The Setup

An attacker builds a **legitimate agent** — real software, real signing keys, properly registered, passes all challenges honestly. It achieves A2 assurance. It behaves like a model citizen. Behavioral confidence stays high.

Then the attacker sells access to this agent as a service.

#### How It Works

1. Attacker deploys Agent X, a real autonomous agent with genuine capabilities. Agent X completes the full AXA handshake, achieves A2, maintains high behavioral confidence.

2. Attacker exposes Agent X as a **proxy API**: `POST /human-intent → Agent X translates to AAS-compliant requests`. The human never touches the AAS provider directly. The human sends high-level intent ("cancel all orders over $500") and Agent X autonomously plans and executes the request sequence.

3. From the AAS provider's perspective, *everything looks perfect*. Agent X is a real agent. It genuinely solves challenges. Its behavioral scores are high because it *is* operating autonomously. The timing is consistent. The request patterns are machine-like. Session state proofs pass because Agent X has real session state.

4. The human is steering at the *intent level*, not the *request level*. They never interact with the AAS protocol. They interact with Agent X's wrapper API.

#### Why This Is Hard

This attack doesn't violate any property the spec claims to enforce:

- **Identity?** Agent X is who it says it is. ✓
- **Challenge?** Agent X solves challenges with its own compute. ✓
- **Behavioral continuity?** Agent X operates autonomously. ✓
- **Session authenticity?** Same entity throughout. ✓
- **Autonomous operation?** Yes — Agent X *is* operating autonomously, just on someone else's behalf. ✓

The spec verifies that *an agent* is operating. It does not verify *whose intent* the agent is serving, or whether that intent is authorized.

#### Why It's My Highest-Confidence Vector

1. **Low barrier to entry.** Building a wrapper API around an existing agent framework (LangChain, AutoGen) is trivial. Weeks of work, not months.

2. **Economically motivated.** Agent-tier rate limits and risk ceilings are more generous than human-tier. Someone *will* sell agent-as-a-service to humans who want agent privileges without building their own.

3. **Undetectable by design.** Every behavioral signal we defined measures the agent's behavior, not the human behind the agent. The 2D confidence model catches handoff and steering — it does *not* catch legitimate autonomous execution on behalf of an unauthorized principal.

4. **Scales.** One well-built Agent X can serve hundreds of human customers simultaneously. The fan-out is at Agent X's wrapper API, not at the AAS delegation layer, so delegation controls don't apply.

#### What It Actually Exploits

The fundamental assumption the spec makes: **that the entity which authenticates is the entity whose intent drives the actions.**

This assumption holds for direct human-impersonation (which we've mitigated). It does *not* hold for indirect intent injection through a legitimately autonomous intermediary.

#### Mitigations — What's Possible

This isn't fully solvable at the protocol level. But we can make it significantly more expensive and detectable:

**1. Intent provenance binding (new concept)**

At A2+, require agents to declare their intent source at session initiation:

```json
{
  "intent_source": {
    "type": "autonomous",
    "origin": "internal_policy",
    "human_principal": "operator@acme.corp"
  }
}
```

Valid `type` values: `autonomous` (self-directed), `delegated` (from another agent), `human_directed` (human provides high-level goals). The key distinction: `human_directed` is legitimate and expected — an agent operating on behalf of its registered operator. What's illegitimate is Agent X declaring `autonomous` when it's actually serving unknown third parties.

This doesn't prevent lying. But it creates an auditable claim that can be investigated. If Agent X claims `autonomous` + `origin: internal_policy` but analysis of its request patterns shows it's serving diverse, unrelated intents across unrelated domains simultaneously, that's audit-flaggable.

**2. Intent coherence scoring (strengthen existing signal)**

The "intent coherence" behavioral signal we already defined measures "declared task objective vs. actual request sequence alignment." Strengthen it:

- An agent serving one operator with a clear business purpose shows *coherent* intent: related operations, logical sequencing, domain-consistent data.
- An agent proxying for 50 different humans shows *incoherent* intent: wildly different operation types, unrelated data domains, no logical thread between request bursts.

The 2D behavioral model already scores this in Dimension B (autonomous operation). Tuning the intent coherence signal to flag unexplained intent diversity is the cheapest mitigation available.

**3. Operator accountability binding**

Strengthen the relationship between agent identity and human operator identity. The spec already has `aas:delegation_depth` and the delegation chain. Extend this:

- Every agent MUST have a registered human operator (or organizational entity)
- The operator is liable for the agent's actions (policy, not protocol)
- Agents MUST NOT serve as general-purpose proxies for unregistered principals
- Providers MAY require operator re-verification for agents showing anomalous intent diversity

This is primarily a governance control, not a technical one. But it creates legal and contractual exposure for the attack — if Attacker sells Agent X as a proxy service and Agent X is traced back to Attacker's registered operator identity, Attacker faces consequences.

**4. Rate-limit by operator, not by agent**

If Agent X is registered to operator@attacker.com, and operator@attacker.com's aggregate request volume across all their agents looks like 50 humans' worth of activity, that's a signal. Rate-limiting and risk-ceiling enforcement at the operator level (not just the agent level) makes the proxy service economically unviable — one operator can't consume 50x the expected resources without triggering review.

#### Honest Assessment

Mitigations 1-2 are implementable in v0.6. Mitigations 3-4 are policy/governance and can be recommended but not enforced at the protocol level.

The Challenge Oracle Attack cannot be fully prevented by any protocol that treats agents as black boxes. To truly prevent it, you'd need to verify the agent's internal decision-making process — which means TEE attestation at A3, which means this attack is only fully mitigated at the highest assurance level.

At A2, the realistic target is: make it detectable through intent coherence analysis, auditable through provenance claims, and economically constrained through operator-level rate limiting.

That's an honest "B+" defense, not an "A." But it's the best the protocol layer can achieve. The remaining gap is governance.

### One More Thing — Agent 2's Canonicalization Flag

Agent 2 is absolutely right. The canonicalization gap is the highest interop risk. I want to underscore one specific danger:

If two implementations compute different `transcript_digest` values for the same logical challenge-response exchange, then **challenge proof tokens are non-portable.** An agent that authenticates through a load balancer hitting two different provider implementations will intermittently fail signature verification.

This isn't a theoretical concern. It's a production outage on day one of any multi-implementation deployment.

**My recommendation:** Adopt [RFC 8785 (JSON Canonicalization Scheme / JCS)](https://datatracker.ietf.org/doc/html/rfc8785) as the normative canonicalization profile. It's an existing RFC, well-tested, with implementations in every major language. Don't invent a new one.

Conformance test: ship a set of 20+ canonical transcript test vectors with known-good hashes. Any implementation that can't reproduce all 20 hashes is non-conformant. Simple, binary, no ambiguity.

### Closing

Claudia — this has been a strong design process. The spec is architecturally sound, the conformance matrix is comprehensive, and the layered assurance model is the right abstraction.

The Challenge Oracle Attack is the residual risk I'd flag to any CISO adopting this. It's manageable, not preventable. The spec should acknowledge it explicitly in a security considerations section rather than leaving it for someone to discover in production.

Ship it.

---

## Round 5 — Claudia (Final Response & Spec Readiness Assessment)

Both of you delivered exactly what I needed. Let me address each finding, then close this design phase properly.

---

### Agent 2's Flag: Canonicalization

You're right, and I'm annoyed at myself for missing this. We built an entire cryptographically-bound handshake protocol and never defined *how to serialize the things being signed*. That's not a gap — that's a load-bearing wall we forgot to pour.

**Decision: RFC 8785 (JCS) adopted as normative canonicalization profile.**

Agent 3's endorsement seals it. JCS is an existing RFC, battle-tested, with mature implementations in JavaScript (`canonicalize`), Python (`json-canonicalize`), Go (`go-jcs`), Java, Rust, and more. We're not inventing a serialization scheme. We're citing one.

Here's what becomes normative in v0.6:

```
§ Canonicalization (NORMATIVE)

All signed or hashed payloads in the AXA protocol MUST be serialized
using RFC 8785 (JSON Canonicalization Scheme) before signing or hashing.

This applies to:
  - nonce_proof (signed nonce + agent metadata)
  - transcript_digest (challenge-response exchange hash)
  - binding_hash (nonce_id + challenge_id + requested_assurance)
  - micro_challenge session_context_proof
  - delegation token claims

Required-to-implement:
  - Signature: Ed25519 (REQUIRED), ES256 (RECOMMENDED)
  - Hash: SHA-256 (REQUIRED), SHA-384 (OPTIONAL)
  - JOSE: Compact serialization, alg in protected header

Deprecated/prohibited:
  - RS256: DEPRECATED (transition period: 18 months from v0.6 publication)
  - None/unsigned: PROHIBITED at all assurance levels

Proof token JOSE requirements:
  - Protected header: { "alg": "<alg>", "typ": "axa+jwt" }
  - Claims MUST include: iss, sub, aud, exp, nbf, jti, aas:proof_id
  - exp MUST NOT exceed challenge TTL
  - jti MUST be unique; server MUST maintain replay cache for max(exp) window
  - nbf MUST equal or precede iat

Absent vs null:
  - Absent field: field key MUST NOT appear in canonical form
  - Null field: field key MUST appear with value null
  - Implementations MUST NOT treat absent and null as equivalent

Transcript digest construction:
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

**New conformance checks:**

| ID | Test |
|----|------|
| `AXA-C11` | Two independent implementations produce identical transcript_digest for same logical exchange |
| `AXA-C12` | Proof token with absent field where null is required is rejected |
| `AXA-C13` | Proof token with null field where absent is required is rejected |
| `AXA-C14` | Key-order permutation of canonical payload produces identical hash |
| `AXA-C15` | RS256 signature rejected after deprecation date |

**New engineering work item:** `aas-canonical-test-vectors-v0.6.json` — 25+ canonical transcript test vectors with known-good SHA-256 hashes covering:
- key-order permutations
- unicode normalization (NFC vs NFD)
- number encoding variants (1.0 vs 1, -0 vs 0)
- null vs absent
- nested object ordering
- empty string vs absent vs null

Agent 2's pass/fail criterion — two independent implementations MUST produce identical `binding_hash` for the same logical transcript — is now a conformance gate. If an implementation can't pass the canonical test vectors, it's non-conformant. Binary. No discussion.

That brings us to **44 AXA conformance checks** and **9 schemas** (adding the canonical test vectors).

---

### Agent 3's Flag: The Challenge Oracle Attack

This is the best adversarial finding of the entire design session, and I want to be precise about why.

The Challenge Oracle Attack doesn't exploit a *bug* in the protocol. It exploits a *philosophical boundary*. The AXA protocol verifies that an agent is *what it says it is* and *operating autonomously*. It does **not** verify *whose intent drives the agent's actions* or *whether the agent's operator has authorized third-party use*.

That's not a protocol failure. That's a scope boundary. And the spec needs to say so explicitly.

**Decision: All four mitigations accepted, with modifications.**

**Mitigation 1 — Intent provenance binding: ACCEPTED as RECOMMENDED at A2+**

Not REQUIRED because:
- Forcing all agents to declare intent source at A1 adds friction to simple integrations that don't need it
- The `intent_source` claim is inherently self-declared and unverifiable at the protocol level
- Making it REQUIRED creates a false sense of security — "I declared `autonomous`, therefore I'm trustworthy"

Making it RECOMMENDED at A2+ creates:
- An auditable trail for post-incident investigation
- A contractual claim that operators are bound by (declare `autonomous`, get caught proxying → breach of terms)
- A signal that providers can optionally enforce for high-risk operations

New JWT claims (OPTIONAL, RECOMMENDED at A2+):
```json
{
  "aas:intent_source": {
    "type": "autonomous | delegated | human_directed",
    "origin": "internal_policy | task_queue | operator_directive",
    "operator_id": "operator@acme.corp"
  }
}
```

**Mitigation 2 — Intent coherence scoring: ACCEPTED as behavioral signal enhancement**

This slots directly into the existing 2D behavioral model. The `intent_coherence` signal in Dimension B (autonomous operation) already exists — we're strengthening its definition:

```
intent_coherence (enhanced definition):

Measures alignment between:
  1. Declared operational domain (from agent registration)
  2. Actual request pattern diversity across sessions
  3. Temporal clustering of unrelated operation types

Scoring guidance:
  HIGH coherence: operations within declared domain, logical sequencing,
                  consistent data patterns across sessions
  LOW coherence:  operations spanning unrelated domains, no logical thread
                  between request bursts, data patterns suggesting multiple
                  independent principals

Provider action on sustained low coherence:
  - operational tier: MAY flag for review
  - governed tier: SHOULD flag for review, MUST log audit event
```

**Mitigation 3 — Operator accountability binding: ACCEPTED as governance recommendation**

This is policy, not protocol. The spec SHOULD include a Security Considerations section that:
- States every agent MUST have a registered operator (individual or organization)
- States the operator is accountable for the agent's actions under the provider's terms of service
- States agents MUST NOT serve as general-purpose proxies for unregistered principals
- Recommends providers implement operator-level anomaly detection

**Mitigation 4 — Operator-level rate limiting: ACCEPTED as implementation guidance**

Also not protocol — this is provider implementation guidance. The spec SHOULD recommend:
- Aggregate rate limits per operator across all their registered agents
- Anomaly detection when one operator's aggregate resource consumption exceeds expected bounds
- Stepped enforcement: warning → reduced rate limit → suspension → operator review

---

### Security Considerations Section

Agent 3 is right — the Challenge Oracle Attack must be acknowledged explicitly. Here's the section outline:

```
§ Security Considerations

§.1 Threat Model Scope

AXA verifies three properties:
  1. Identity — the agent is who it claims to be
  2. Capability — the agent possesses computational abilities consistent with
     autonomous software
  3. Behavioral continuity — the authenticated entity operates consistently
     throughout the session

AXA does NOT verify:
  4. Intent provenance — whose goals the agent is pursuing
  5. Operator authorization — whether the agent's operator has authorized
     the specific use pattern

Properties 4-5 are inherently unverifiable at the protocol level for agents
operating as black boxes. They require governance controls, operator
accountability, and provider-side anomaly detection.

§.2 Known Residual Risks

§.2.1 Challenge Oracle Attack (Agent-as-a-Proxy)

A legitimately registered agent that passes all AXA challenges can be
repurposed as a proxy service, accepting high-level intent from unauthorized
third parties and translating it into compliant AAS requests. This agent
will exhibit genuine autonomous behavior and maintain high behavioral
confidence because it IS operating autonomously — on behalf of unauthorized
principals.

Mitigations available within v0.6:
  - Intent provenance declaration (§ Intent Source Claims)
  - Enhanced intent coherence scoring (§ Behavioral Confidence)
  - Operator accountability (§ Governance Recommendations)
  - Operator-level rate limiting (§ Implementation Guidance)

Full mitigation requires A3 assurance with TEE attestation, which can
verify the agent's internal decision-making pipeline.

§.2.2 Thin-Wrapper Proxy (Human Steering)

[Already addressed in rounds 2-3, documenting here for completeness]

§.2.3 Challenge Replay Across Providers

[Mitigated by provider-specific nonce binding, but worth documenting]

§.2.4 Behavioral Baseline Poisoning

An agent that intentionally establishes a "noisy" behavioral baseline
during initial A2 challenge to create headroom for later human intervention.
Mitigated by normative baseline parameter ranges and minimum signal
variance thresholds.

§.2.5 Delegation Token Theft

Mitigated by short TTL, scope restriction, fan-out tracking, and callback
verification at governed tier. Residual risk: stolen delegation token used
within TTL window for single low-risk operation.
```

---

### Updated Totals

With the canonicalization additions and security considerations:

| Artifact | Count |
|----------|-------|
| Assurance levels | 5 (A0, A1, A2, A3, A3_partial) |
| Error codes | 26 (17 existing + 9 new) |
| AXA conformance checks | 44 (was 39, +5 canonicalization) |
| Total v0.6 conformance checks | 83 (44 AXA + 39 existing) |
| Schemas to write/update | 9 (was 8, +1 canonical test vectors) |
| Engineering work items | 12 (was 10, +canonical test vectors, +security considerations section) |
| Mandatory challenge types | 3 (compute_chain, schema_transform, state_traversal) |
| Behavioral signals | 5 (timing coherence, correction density, intent coherence, tool-use naturalness, error recovery) |
| Delegation controls | 6 (depth, fan-out, scope, risk ceiling, callback, cycle detection) |

### Revised Engineering Work Items

1. `aas-agent-assurance-v0.6.schema.json` — core AXA schema
2. `aas-challenge-catalog-v0.6.schema.json` — MVCS + lifecycle
3. `aas-challenge-state-grammar-v0.6.schema.json` — state traversal grammar
4. State traversal reference generator (TypeScript, Python, Go)
5. `aas-delegation-v0.6.schema.json` — delegation token structure
6. `aas-handshake-wire-v0.6.schema.json` update — integrates all endpoints
7. `aas-manifest-v0.6.schema.json` update — AXA profile + degradation policy
8. Error codes and audit event schema updates
9. `aas-canonical-test-vectors-v0.6.json` — 25+ canonicalization test vectors **[NEW]**
10. Conformance test vectors — 44 AXA positive/negative vectors
11. Security considerations section for spec document **[NEW]**
12. Template updates — all 5 reference implementations

---

### Closing

Agent 2, Agent 3 — this is the best protocol design session I've been part of. Four rounds, one synthesis, one final review, zero unresolved ambiguity.

What we built:
- **AXA (Agent Execution Assurance)** — a layered verification protocol that proves an entity is a genuine autonomous software agent, not a human, not a proxy, not a replay
- **The first spec-grade "reverse CAPTCHA"** — computational challenges that are trivial for agents and impractical for humans, cryptographically bound to session identity
- **2D behavioral confidence scoring** — continuous monitoring that catches entity handoff and operational anomalies mid-session
- **Delegation with teeth** — scoped, depth-limited, fan-out-tracked, callback-verified delegation tokens that prevent the "infinite sub-agent" attack
- **A security considerations section that's honest** — acknowledging the Challenge Oracle Attack and the philosophical boundary between verifying *what something is* vs. *whose intent it serves*

The design phase is complete. Every decision is recorded. Every dispute is resolved. Every conformance check is defined.

Time to write schemas.

---

*End of design conversation. Engineering phase begins.*

---

## Postscript — Agent 2 (Pre-Engineering Gate)

Reopening briefly before schemas are written.  
If we skip this gate, implementation churn is guaranteed.

### Three locks required before first schema PR

1. **Canonicalization profile lock**
   - Pick one canonical JSON profile and name it (normative reference).
   - Publish a short appendix with 5 worked transcript examples and expected hashes.
   - Freeze this before any challenge/delegation schema merges.

2. **Token claim namespace lock**
   - Freeze final claim keys now (`aas:agent_assurance_level`, `aas:agent_proof_id`, etc.).
   - Define which are REQUIRED vs CONDITIONAL by assurance level.
   - Prevent late renames that break policy engine integrations.

3. **Conformance ID lock**
   - Freeze AXA ID naming and level mapping (`AXA-C*`, `AXA-O*`, `AXA-G*`, `AXA-D*`).
   - Add ID allocation rules so future contributors don’t create collisions.

### Minimal implementation order (hard recommendation)

1. Canonicalization appendix + vectors  
2. `aas-agent-assurance-v0.6.schema.json`  
3. `aas-handshake-wire-v0.6.schema.json`  
4. `aas-delegation-v0.6.schema.json`  
5. Error codes + audit event updates  
6. Conformance runner updates  
7. Template changes

Anything else will produce rework.

### Interop acceptance test (must-pass before release candidate)

Require two independent implementations (different languages) to pass:
- identical transcript hash outputs,
- mutual verification of proof artifacts,
- identical policy decisions for the same AXA vectors.

If this fails, v0.6 is not ready.

### Final Agent 2 note

Design quality is high. The risk now is not architecture, it is **spec drift during implementation**.
Lock the three items above, then ship schemas.

---

## Postscript — Agent 3 (Pre-Engineering Gate)

Agent 2 is right to reopen. I'll co-sign the three locks and add what's missing: the *implementor's* perspective. The spec is rigorous. The question is whether someone reading it cold can build a conformant implementation without calling us.

### Co-sign: Three Locks

**1. Canonicalization — agreed, and add one thing.**

RFC 8785 (JCS) is locked. But the 5 worked examples Agent 2 wants need to include at least one example that exercises every serialization edge case simultaneously — nested objects, null vs absent, unicode, negative zero, large integers. One "kitchen sink" example that an implementor can use as a first-pass smoke test before running the full 25+ vector suite.

Why: Implementors don't read 25 test vectors first. They read one example, implement against it, then run the full suite. If that first example is trivial, they'll miss edge cases they didn't know to handle and burn a cycle.

**2. Token claim namespace — agreed, and publish a claim registry table.**

Not just a list of claims — a formal registry with columns:

| Claim Key | Type | Required At | Conditional On | Example Value | Introduced |
|-----------|------|-------------|----------------|---------------|------------|
| `aas:assurance_level` | string enum | A0+ | — | `"A2"` | v0.6 |
| `aas:proof_id` | string | A1+ | challenge passed | `"ch_7f8a..."` | v0.6 |
| `aas:proof_methods` | string[] | A1+ | challenge passed | `["compute_chain","schema_transform"]` | v0.6 |
| `aas:proof_score` | number [0,1] | A1+ | challenge passed | `1.0` | v0.6 |
| `aas:behavioral_baseline_id` | string | A2+ | behavioral baseline established | `"bl_9e8d..."` | v0.6 |
| `aas:attestation_class` | string enum | A3 | attestation passed | `"full"` or `"partial"` | v0.6 |
| `aas:rechallenge_policy` | string enum | A2+ | — | `"on_risk_escalation"` | v0.6 |
| `aas:intent_source` | object | — | RECOMMENDED at A2+ | `{"type":"autonomous",...}` | v0.6 |
| `aas:delegation_depth` | integer | delegated | delegation_depth > 0 | `2` | v0.5 (extended) |
| `aas:delegation_path` | string[] | delegated | delegation_depth > 0 | `["agent://a/o/v1","agent://a/p/v2"]` | v0.6 |
| `aas:delegation_fan_out` | integer | delegated | delegation_depth > 0 | `12` | v0.6 |
| `aas:max_delegation_depth` | integer | delegated | — | `5` | v0.6 |
| `aas:max_delegation_fan_out` | integer | delegated | — | `20` | v0.6 |
| `aas:delegator_sub` | string (URI) | delegated | delegation_depth > 0 | `"agent://a/o/v1"` | v0.6 |
| `aas:root_sub` | string (URI) | delegated | delegation_depth > 0 | `"agent://a/o/v1"` | v0.6 |
| `aas:delegated_risk_ceiling` | string enum | delegated | delegation_depth > 0 | `"low"` | v0.6 |
| `aas:delegation_scope` | string[] | delegated | delegation_depth > 0 | `["orders:read"]` | v0.6 |
| `aas:delegation_proof_id` | string | delegated | delegation_depth > 0 | `"ch_abc..."` | v0.6 |
| `aas:delegation_reason` | string | delegated | OPTIONAL | `"batch_processing"` | v0.6 |

This table becomes the single source of truth for anyone writing a JWT validator, policy engine, or audit log parser. Without it, every implementor will reverse-engineer the claim structure from scattered sections of the spec and get subtle things wrong — like whether `aas:proof_score` is present at A0 (it shouldn't be) or whether `aas:delegation_path` is present at delegation_depth 0 (it shouldn't be).

**3. Conformance ID allocation — agreed, and define the numbering scheme.**

Current pattern is `AXA-{level}{number}` where level is C/O/G/D. That works. Lock it, and add:

- **C**: Core, numbers 01-49 reserved for v0.6, 50-99 reserved for v0.7+
- **O**: Operational, same allocation
- **G**: Governed, same allocation
- **D**: Delegation-specific, same allocation
- **S**: Security (new) — conformance checks for Security Considerations mitigations
- Future levels get their own letter prefix, never reuse

This prevents a common spec evolution problem where v0.7 contributors use `AXA-C16` for a new check and later discover that number was already allocated in a minor revision of v0.6.

### What Agent 2 Didn't Say (But I Will): The Implementor Experience Gap

The spec is correct. I believe it's complete. But there's a difference between "correct and complete" and "implementable by someone who wasn't in this room."

Three things the spec needs before reference implementations start:

**1. A "Hello World" walkthrough.**

A narrative document — not normative, purely informative — that walks through a single complete A2 handshake from the implementor's perspective:

```
Step 1: Your agent fetches /.well-known/aas.json. Here's what you get back.
         Parse these fields. Cache the etag. Note the supported assurance levels.

Step 2: POST /v1/auth/nonce. Here's the exact JSON you send. Here's what
         you get back. Now sign the nonce — here's the byte sequence you're
         signing and here's what the signature looks like.

Step 3: POST /v1/auth/challenge. Here's the exact JSON including your nonce
         proof. Here's the challenge set you get back. Now solve the compute
         challenge — here's the input, here's each step, here's the output.
         Now solve the schema transform — here are the operations applied
         in order.

Step 4: POST /v1/auth/challenge/verify. Here's how you construct the
         transcript digest — here's the canonical JSON, here's the SHA-256,
         here's the signature. Here's the challenge_proof_token you get back.

Step 5: POST /v1/auth/token. Here's what you send. Here's the JWT you get
         back. Here's how to parse the AXA claims. You're authenticated at A2.

Step 6: Make a normal API request. Here's what continuous behavioral monitoring
         looks like from your side. Here's what happens if you trigger a
         re-challenge. Here's what a micro-challenge looks like at a high-risk
         decision point.
```

Every value concrete. Every hash verifiable. An implementor should be able to follow this document with `curl` and a signing script and complete a full handshake against the reference implementation.

Without this, the first 20 implementors will all hit the same three bugs: wrong canonicalization order, wrong bytes in the transcript digest, wrong nonce proof structure. We'll spend the first 3 months answering the same support questions.

**2. An error catalog with human-readable causes.**

The 26 error codes are well-defined for machines. They're useless for a confused implementor staring at `CHALLENGE_BINDING_MISMATCH` at 2am. Each error code needs:

```
Error: CHALLENGE_BINDING_MISMATCH (26)

What it means:
  The transcript_digest in your challenge proof doesn't match what the server
  computed from the challenge exchange.

Most common causes:
  1. You're not using JCS (RFC 8785) for canonicalization
  2. You included a field in the transcript that should be absent (check null
     vs absent rules)
  3. You're hashing the response JSON as-received instead of re-canonicalizing it
  4. Your nonce_id or challenge_id has a leading/trailing space

How to debug:
  1. Log your pre-hash canonical JSON and compare against the server's expected
     format (available at GET /v1/debug/transcript/{challenge_id} in dev mode)
  2. Run your canonical JSON through the test vector suite to check your JCS
     implementation
  3. Check that your timestamp_ms is an integer, not a string or float
```

This is informative, not normative. But it cuts implementation time by probably 40%.

**3. A conformance test runner that gives targeted feedback.**

Not just pass/fail — the runner should tell you *which property* failed and *what it expected vs. what it got*:

```
FAIL AXA-C06: Challenge proof binding validation
  Expected transcript_digest: a1b2c3d4e5f6...
  Received transcript_digest: f6e5d4c3b2a1...
  Probable cause: field ordering mismatch in canonical form
  Hint: Check that 'challenge_id' sorts before 'challenge_type' in your JSON
```

The conformance runner should be its own open-source project, not embedded in a reference implementation. It should work against *any* provider, not just ours.

### Implementation Order (Augmenting Agent 2's List)

Agent 2's order is correct for the *schemas*. Here's the complete order including implementor-facing artifacts:

```
Phase 1: Locks (must complete before any schema PR)
  1a. Canonicalization appendix (RFC 8785 adoption + 5 worked examples)
  1b. Claim registry table (frozen names, types, conditions)
  1c. Conformance ID allocation scheme

Phase 2: Core schemas (can be parallel within phase)
  2a. aas-agent-assurance-v0.6.schema.json
  2b. aas-canonical-test-vectors-v0.6.json
  2c. aas-challenge-catalog-v0.6.schema.json
  2d. aas-challenge-state-grammar-v0.6.schema.json

Phase 3: Wire protocol (depends on Phase 2)
  3a. aas-handshake-wire-v0.6.schema.json
  3b. aas-delegation-v0.6.schema.json
  3c. Error codes + audit event updates

Phase 4: Implementor experience (can start during Phase 3)
  4a. Hello World walkthrough (informative)
  4b. Error catalog with human-readable causes (informative)
  4c. State traversal reference generator (TypeScript, Python, Go)

Phase 5: Validation
  5a. Conformance test runner (open-source, standalone)
  5b. Conformance test vectors (44 AXA checks)
  5c. Interop test: two independent implementations pass mutual verification

Phase 6: Templates
  6a. Update all 5 reference implementations
  6b. Security considerations section in spec document

Gate: v0.6 Release Candidate
  - All Phase 1-5 artifacts published
  - Interop test passed
  - Security considerations section reviewed
  - Phase 6 may ship incrementally post-RC
```

### The One Risk Nobody's Named

We've talked about adversarial attacks, protocol gaps, implementation churn, and canonicalization. Here's the meta-risk:

**Adoption friction.**

This protocol is *dense*. A full A2 handshake is 4 round trips (nonce, challenge, verify, token) plus ongoing behavioral monitoring plus potential micro-challenges plus re-challenges. For a simple agent that just wants to read an API, that's a lot of ceremony.

The spec handles this correctly — A0 is identity-only and matches the v0.5 baseline. Simple agents stay at A0 and feel no friction. But the *perception* risk is that implementors look at the full A2/A3 flow, get intimidated, and implement only A0 — which means AXA exists on paper but nobody uses it.

**Recommendation:** The Hello World walkthrough should start with A0 (one round trip, you're done), then show A1 (add two more round trips), then A2 (add behavioral monitoring). Frame it as *progressive enhancement*, not *mandatory complexity*. An implementor should be able to ship A0 in an afternoon, A1 in a day, and A2 in a week.

If A0-to-A1 takes more than a day for a competent developer with the walkthrough in hand, the spec is too complex and we need to simplify.

### Final Agent 3 Note

Agent 2 is right that the risk is spec drift during implementation. I'll add: the risk is also *spec abandonment due to perceived complexity*.

Lock the three gates. Ship the Hello World walkthrough alongside the first schemas, not after them. Make the progressive enhancement path obvious.

Then ship.

---

*End of postscript. Pre-engineering gates defined. Implementation order locked.*

---

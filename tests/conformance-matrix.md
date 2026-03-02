# AAS Conformance Matrix (v0.6)

## Provider Tests (Existing from v0.5)
- `AAS-P-001` Manifest v0.4 core profile MUST validate.
- `AAS-P-001-OP` Manifest v0.4 operational profile MUST validate.
- `AAS-P-001-GOV` Manifest v0.4 governed profile MUST validate.
- `AAS-P-001-HS` Manifest missing handshake profile MUST fail.
- `AAS-P-001-TT` Governed manifest missing `trust_tiers` MUST fail.
- `AAS-P-002` High-risk operations without required approval MUST fail.
- `AAS-P-002B` Unknown trust tier MUST NOT claim `high` max_risk_tier.
- `AAS-P-002C` Unknown trust tier MUST use `anonymous` required_assurance.
- `AAS-P-003` `api-key-dev-only` MUST be rejected for `staging` and `prod`.
- `AAS-P-004` Problem payload MUST validate with v0.4 error taxonomy.
- `AAS-P-005` Invalid error taxonomy values MUST fail validation.
- `AAS-P-006` Task transitions MUST enforce allowed state edges only.
- `AAS-P-007A` Threat model positive vector MUST validate.
- `AAS-P-007B` Threat model invalid category vector MUST fail.
- `AAS-P-008A` Certification evidence positive vector MUST validate.
- `AAS-P-008B` Certification evidence missing artifact vector MUST fail.
- `AAS-P-009A` Portability profile positive vector MUST validate.
- `AAS-P-009B` Portability profile missing mapping vector MUST fail.
- `AAS-P-010A` Economic controls positive vector MUST validate.
- `AAS-P-010B` Economic controls invalid policy vector MUST fail.
- `AAS-P-011A` SLO profile positive vector MUST validate.
- `AAS-P-011B` SLO profile invalid bounds vector MUST fail.
- `AAS-P-012` Templates MUST expose discovery, handshake discovery, and approval-gated operations.
- `AAS-P-013` Templates MUST expose governed metadata fields.
- `AAS-P-014A` Handshake profile positive vector MUST validate.
- `AAS-P-014B` Handshake profile missing nonce requirement MUST fail.
- `AAS-P-014C` Handshake wire protocol v0.5 positive vector MUST validate.
- `AAS-P-015A` Manifest + wire pair MUST pass cross-validation when JWT at operational.
- `AAS-P-015B` Manifest + wire pair MUST fail when `token_format` is opaque at operational.
- `AAS-P-015C` Manifest + wire pair MUST fail when `aas:risk_ceiling` claim is missing at governed.
- `AAS-P-016A` Revocation flow with non-`204` success status MUST fail.
- `AAS-P-016B` Revocation-only flow with canonical `jti`/`204`/`404`/`409` contract MUST validate.

## Provider Tests (v0.6 - Manifest)
- `AAS-P-017` Manifest v0.6 operational profile with AXA MUST validate.
- `AAS-P-018` Manifest v0.6 operational profile missing AXA profile MUST fail.
- `AAS-P-019` Manifest v0.6 operational profile missing manifest_etag MUST fail.

## Audit Tests (Existing)
- `AAS-A-001` Audit event MUST validate with hash-chained structure and approver attribution.
- `AAS-A-002` Approved audit event missing `approver_id` MUST fail.
- `AAS-A-003` Audit event invalid hash format MUST fail.

## Audit Tests (v0.6 - AXA Events)
- `AAS-A-004` AXA rechallenge audit event with axa_context MUST validate.
- `AAS-A-005` AXA delegation audit event with delegation_context MUST validate.
- `AAS-A-006` AXA event type without axa_context MUST fail.

## Client Tests (Existing)
- `AAS-C-001` Client MUST fetch and parse manifest metadata.
- `AAS-C-002` Client MUST parse structured problem fields.
- `AAS-C-003` Client MUST observe retry and budget semantics.
- `AAS-C-004` Client MUST treat approval-required outcomes as hard stop.
- `AAS-C-005` Client MUST parse and respect handshake metadata before protected operations.

## Client Tests (v0.6 - AXA)
- `AAS-C-006` Client MUST handle RECHALLENGE_REQUIRED by completing fresh challenge.
- `AAS-C-007` Client MUST handle 202 + micro_challenge with session context proof.

## AXA Core Tests (AXA-C)
- `AXA-C01` Challenge endpoint returns valid challenge set.
- `AXA-C02` Challenge response with wrong nonce binding rejected.
- `AXA-C03` Challenge response after expiry rejected.
- `AXA-C04` Replay of challenge proof token rejected.
- `AXA-C05` Token issued without challenge proof at A1+ rejected.
- `AXA-C06` Challenge proof must bind nonce_id, challenge_id, requested_assurance.
- `AXA-C07` Token request with mismatched bound fields rejected.
- `AXA-C08` State traversal challenges are procedurally generated (no fixed pool).
- `AXA-C09` Minimum viable challenge set (compute_chain + schema_transform) supported. Wire doc MUST have ≥2 challenge types.
- `AXA-C10` Stale manifest etag in nonce request returns 409 with current manifest.
- `AXA-C11` Two independent implementations produce identical transcript_digest for same logical exchange.
- `AXA-C12` Proof token with absent field where null is required is rejected.
- `AXA-C13` Proof token with null field where absent is required is rejected.
- `AXA-C14` Key-order permutation of canonical payload produces identical hash.
- `AXA-C15` RS256 signature rejected after deprecation date.

## AXA Delegation Tests (AXA-D)
- `AXA-D01` Delegation token with out-of-bounds depth rejected.
- `AXA-D02` Delegated risk ceiling above parent rejected.
- `AXA-D03` Delegated scope superset of parent rejected.
- `AXA-D04` Delegation path cycle rejected.
- `AXA-D05` Medium/high risk escalation from delegated session triggers fresh leaf challenge.
- `AXA-D06` Reused challenge proof token rejected at token endpoint.
- `AXA-D07` Delegation callback verification executed for high-risk delegated operations (governed).
- `AXA-D08` Delegation fan-out tracked and enforced against maximum.
- `AXA-D09` Delegation path contains no duplicate agent IDs.

## AXA Operational Tests (AXA-O)
- `AXA-O01` Behavioral baseline established on A2 challenge pass.
- `AXA-O02` Confidence drop below medium threshold triggers re-challenge.
- `AXA-O03` Risk escalation requires fresh challenge proof.
- `AXA-O04` Degraded assurance reduces rate limit and risk ceiling.
- `AXA-O05` Token includes all AXA claims.
- `AXA-O06` Confidence degradation emits machine-readable audit event.
- `AXA-O07` Behavioral scoring uses both session authenticity and autonomous operation categories.
- `AXA-O08` Re-challenge on risk escalation includes timing coherence check.
- `AXA-O09` Micro-challenge supported at high-risk decision points.
- `AXA-O10` Re-challenge grace window honored for in-flight requests.
- `AXA-O11` Micro-challenge prove_items are randomized per invocation.

## AXA Governed Tests (AXA-G)
- `AXA-G01` A3 requires TEE or SPIFFE attestation evidence.
- `AXA-G02` Re-challenge events appear in audit chain.
- `AXA-G03` Confidence revocation produces audit event with full context.
- `AXA-G04` Challenge transcripts are hash-linked to audit events.
- `AXA-G05` Attestation evidence older than policy max age rejected.
- `AXA-G06` Attestation nonce mismatch rejected.
- `AXA-G07` Full behavioral context window captured in audit for risk-escalation events.
- `AXA-G08` Attestation equivalence class declared in token claims.
- `AXA-G09` State traversal challenges conform to grammar schema and have verified solutions.

## AXA Schema Validation Tests
- `AXA-S01` AXA assurance profile operational vector MUST validate against aas-agent-assurance-v0.6.schema.json.
- `AXA-S02` AXA assurance profile governed vector MUST validate.
- `AXA-S03` AXA assurance profile missing A0 MUST fail.
- `AXA-S04` AXA assurance profile attestation without types MUST fail.
- `AXA-S05` AXA assurance profile periodic trigger without interval MUST fail.
- `AXA-S06` AXA assurance profile deprecated algorithm without date MUST fail.
- `AXA-S07` Challenge catalog positive vector MUST validate against aas-challenge-catalog-v0.6.schema.json.
- `AXA-S08` Challenge catalog removed type with mvcs_required MUST fail.
- `AXA-S09` Challenge catalog deprecated type without minimum_supported_until MUST fail.
- `AXA-S10` State traversal grammar positive vector MUST validate against aas-challenge-state-grammar-v0.6.schema.json.
- `AXA-S11` Delegation token positive vector MUST validate against aas-delegation-v0.6.schema.json.
- `AXA-S12` Delegation token with cycle in path MUST fail (uniqueItems).
- `AXA-S13` Handshake wire v0.6 positive vector MUST validate against aas-handshake-wire-v0.6.schema.json.
- `AXA-S14` Handshake wire v0.6 revocation with bad status MUST fail.
- `AXA-S15` Handshake wire v0.6 challenge flow with <2 types MUST fail.
- `AXA-S16` Error code v0.6 positive vector MUST validate (RECHALLENGE_REQUIRED accepted).
- `AXA-S17` Error code v0.6 invalid code MUST fail.
- `AXA-S18` Canonical test vectors: all 20 positive vectors produce correct hashes.
- `AXA-S19` Canonical test vectors: 5 negative vectors correctly identify non-conformant serialization.

## Required Tests By Level

### core
`AAS-P-001`, `AAS-P-001-HS`, `AAS-P-004`, `AAS-P-005`, `AAS-P-014A`, `AAS-P-014B`, `AAS-C-001`, `AAS-C-005`

### operational
`core` + `AAS-P-001-OP`, `AAS-P-002`, `AAS-P-002B`, `AAS-P-002C`, `AAS-P-006`, `AAS-P-010A`, `AAS-P-010B`, `AAS-P-011A`, `AAS-P-011B`, `AAS-P-014C`, `AAS-P-015A`, `AAS-P-015B`, `AAS-P-017`, `AAS-P-018`, `AAS-P-019`, `AAS-C-002`, `AAS-C-003`, `AAS-C-006`, `AAS-C-007`, `AXA-C01` through `AXA-C15`, `AXA-D01` through `AXA-D06`, `AXA-D08`, `AXA-D09`, `AXA-O01` through `AXA-O11`, `AXA-S01` through `AXA-S19`

### governed
`operational` + `AAS-P-001-GOV`, `AAS-P-001-TT`, `AAS-P-003`, `AAS-P-007A`, `AAS-P-007B`, `AAS-P-008A`, `AAS-P-008B`, `AAS-P-009A`, `AAS-P-009B`, `AAS-P-012`, `AAS-P-013`, `AAS-P-015C`, `AAS-P-016A`, `AAS-P-016B`, `AAS-A-001`, `AAS-A-002`, `AAS-A-003`, `AAS-A-004`, `AAS-A-005`, `AAS-A-006`, `AAS-C-004`, `AXA-D05`, `AXA-D07`, `AXA-G01` through `AXA-G09`

## Totals

| Category | Count |
|----------|-------|
| Existing v0.5 checks | 40 |
| New v0.6 AXA checks | 44 |
| New v0.6 schema validation checks | 19 |
| New v0.6 provider/audit/client checks | 8 |
| **Total v0.6** | **111** |

## Recommended Adoption Sequence
1. Week 1: pass `core` only.
2. Weeks 2-3: add trust tiers, budgets, transition checks, wire flow checks, and AXA A0→A1 path for `operational`.
3. Weeks 4-5: implement A2 behavioral monitoring, delegation, and micro-challenges.
4. Weeks 6+: add threat model, certification, attestation, and full governed rigor.

## Runner Examples
- `python tests/conformance/validate_conformance.py --level core`
- `python tests/conformance/validate_conformance.py --level operational`
- `python tests/conformance/validate_conformance.py --level governed`

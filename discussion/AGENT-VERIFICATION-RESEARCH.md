# Proof of Agenthood: Research Findings

**Date:** March 1, 2026
**Status:** Research / Pre-specification
**Context:** Investigating agent fingerprinting and verification methods for the Agentic Accessibility Standard (AAS) — a "reverse CAPTCHA" that proves an entity is an AI agent, not a human.

---

## Table of Contents

1. [The Problem](#the-problem)
2. [Existing Standards & Protocols](#existing-standards--protocols)
   - [Web Bot Auth (RFC 9421)](#web-bot-auth-rfc-9421)
   - [IETF Drafts](#ietf-drafts)
   - [Industry Identity Platforms](#industry-identity-platforms)
   - [Discovery & Registry Protocols](#discovery--registry-protocols)
3. [Reverse CAPTCHA Implementations](#reverse-captcha-implementations)
4. [Cryptographic & Hardware Attestation](#cryptographic--hardware-attestation)
5. [Academic Research](#academic-research)
6. [Commerce Protocols](#commerce-protocols)
7. [The Gap: Proof of Agenthood](#the-gap-proof-of-agenthood)
8. [Design Space for AAS](#design-space-for-aas)
9. [Sources](#sources)

---

## The Problem

The internet has spent decades answering: *"Are you human?"* (CAPTCHAs, proof of personhood). The emerging question is the inverse: *"Are you a legitimate AI agent, and can you prove it?"*

This breaks into three distinct sub-problems:

| Sub-Problem | Question | Current State |
|-------------|----------|---------------|
| **Identity** | "Which agent are you?" | Mature (Web Bot Auth, JWT, DIDs) |
| **Nature** | "Are you an agent at all vs. a human?" | Nascent (reverse CAPTCHAs, experimental) |
| **Capability** | "Can you act autonomously?" | Largely unaddressed |

The AAS standard already solves Identity via nonce challenge-response and JWT delegation. The gap is in Nature and Capability — proving that the entity accessing the service is genuinely a software agent, not a human with curl, Postman, or a browser extension.

### Why It Matters

- **Trust tier integrity** — if a human can impersonate an `internal` tier agent, risk ceiling enforcement is theater
- **Economic controls** — agents get different rate limits and token budgets; humans gaming these break the economic model
- **Audit accuracy** — if the audit chain says "agent did X" but it was actually a human, compliance is compromised
- **Standard integrity** — an *agent accessibility* standard should verify it's actually serving agents

### The CAPTCHA is Dead

- ETH Zurich achieved **100% success rate** solving reCAPTCHA v2 with AI
- OpenAI's ChatGPT Agent bypassed Cloudflare's "I am not a robot" check (mid-2025)
- CAPTCHAs reduce form conversions by up to **40%** (Stanford)
- The replacement is not a harder CAPTCHA — it's a fundamentally different architecture

---

## Existing Standards & Protocols

### Web Bot Auth (RFC 9421)

**The dominant emerging standard for agent identity on the web.**

- **IETF Draft:** `draft-meunier-web-bot-auth-architecture` (Thibault Meunier, Cloudflare, October 2025)
- **Foundation:** RFC 9421 HTTP Message Signatures
- **Status:** Active Internet-Draft, not yet an RFC

**How it works:**
- Agents hold **Ed25519 key pairs** and sign every HTTP request
- Signatures include `@authority`, `created`, `expires`, `keyid` (JWK SHA-256 thumbprint), and a `tag` of `web-bot-auth`
- A `Signature-Agent` header tells the server where to discover the agent's public key
- Public keys hosted at `/.well-known/http-message-signatures-directory`
- Anti-replay protection via unique nonces

**Industry adoption:**
- Cloudflare (Verified Bots Program + Signed Agents)
- AWS (Amazon Bedrock AgentCore Browser — preview)
- Akamai (Bot Management for the Agentic Era)
- DataDome (Bot Protect with Web Bot Auth)
- HUMAN Security (open-source verified AI agent)
- Stytch (developer tooling + implementation guides)

**Open-source implementations:**
- [OpenBotAuth](https://github.com/OpenBotAuth/openbotauth) — tracks IETF drafts, JWKS hosting, RFC 9421 signing
- [HUMAN Verified AI Agent](https://github.com/HumanSecurity/human-verified-ai-agent) — RFC 9421 + Google A2A

**What it proves:** "I am Agent X, and I can cryptographically prove it."
**What it does NOT prove:** "I am an agent at all vs. a human with a signing key."

### IETF Drafts

| Draft | Authors | Date | Focus |
|-------|---------|------|-------|
| `draft-meunier-web-bot-auth-architecture` | Meunier (Cloudflare) | Oct 2025 | HTTP Message Signatures for agents |
| `draft-ni-wimse-ai-agent-identity` | Ni Yuan, Liu (Huawei) | Feb 2026 | WIMSE workload identity for agents; dual-identity credentials binding agent to owner |
| `draft-huang-acme-scalable-agent-enrollment` | Huang (DistributedApps.ai) | Jun 2025 | ACME extension with ZKP and host endorsement models for scalable agent certificate enrollment |
| `draft-oauth-ai-agents-on-behalf-of-user-01` | Senarath, Dissanayaka (WSO2) | May 2025 | OAuth 2.0 `act` claim for on-behalf-of delegation |
| `draft-rosenberg-oauth-aauth-00` | Rosenberg (Five9), White (Bitwave) | Jul 2025 | New OAuth grant type for agents in non-browser contexts (PSTN, SMS) |
| `draft-song-oauth-ai-agent-authorization-00` | Song | 2025 | Per-module `target_id` authorization within agent systems |
| `draft-song-oauth-ai-agent-collaborate-authz-00` | Song | 2025 | Multi-agent collaboration authorization chaining |
| `draft-narajala-ans-00` | Huang, Narajala (AWS), Habler (Intuit), Sheriff (Cisco) | 2025 | Agent Name Service — DNS for AI agents |

### Industry Identity Platforms

#### Microsoft Entra Agent ID (Public Preview)
- Treats agents as **first-class identity principals** — distinct from users and service accounts
- Four new object types: agent identity blueprint, blueprint principal, agent identity, agent user
- Full lifecycle management: provisioning, permission assignment, monitoring, de-provisioning
- Microsoft is actively working in OAuth 2.0 standards groups to represent agents as first-class actors
- [Microsoft Docs](https://learn.microsoft.com/en-us/entra/agent-id/identity-professional/microsoft-entra-agent-identities-for-ai-agents)

#### AWS Amazon Bedrock AgentCore Identity (GA October 2025)
- Assigns distinct identities to AI agents
- Integrates with corporate IdPs (Okta, Entra ID, Amazon Cognito)
- Web Bot Auth preview for bypassing CAPTCHAs via cryptographic signing
- [AWS Blog](https://aws.amazon.com/blogs/machine-learning/introducing-amazon-bedrock-agentcore-identity-securing-agentic-ai-at-scale/)

#### NIST AI Agent Standards Initiative (February 2026)
- NCCoE published concept paper: "Accelerating the Adoption of Software and AI Agent Identity and Authorization"
- Four focus areas: identification, authorization, access delegation, logging/transparency
- Comment period open through **April 2, 2026** (submit to AI-Identity@nist.gov)
- Statistic: 80% of Fortune 500 companies deploy agents with virtually no governance
- [NIST Initiative](https://www.nist.gov/caisi/ai-agent-standards-initiative)

#### OpenID Foundation Whitepaper (October 2025)
- Four architectural models: enhanced service account, delegated user sub-identity, federated trust, sovereign/portable agent identity
- Immediate stack: OAuth 2.1 + PKCE, MCP, SCIM, CIBA
- Emerging: SPIFFE/SPIRE, OpenID Federation, Biscuits/Macaroons, Web Bot Auth
- [arXiv](https://arxiv.org/abs/2510.25819)

#### MCP Authorization (November 2025 Spec)
- OAuth 2.1 mandatory; MCP servers are OAuth Resource Servers
- Client ID Metadata Documents (CIMD) replaced Dynamic Client Registration
- Resource Indicators (RFC 8707) prevent token misuse
- Cross App Access (XAA) for enterprise IdP enforcement
- [MCP Auth Spec](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)

#### Agentic AI Foundation (AAIF) — Linux Foundation (December 2025)
- Platinum members: AWS, Anthropic, Block, Bloomberg, Cloudflare, Google, Microsoft, OpenAI
- Anchor projects: MCP, Goose, AGENTS.md
- Vendor-neutral governance for agent interoperability standards
- [Linux Foundation Announcement](https://www.linuxfoundation.org/press/linux-foundation-announces-the-formation-of-the-agentic-ai-foundation)

### Discovery & Registry Protocols

#### Google A2A Agent Cards
- `/.well-known/agent.json` describing capabilities, skills, endpoint, auth requirements
- Agent Cards may be digitally signed using JWS (RFC 7515)
- Short-lived JWT tokens scoped per task
- [A2A Specification](https://a2a-protocol.org/latest/specification/)

#### Agent Name Service (ANS) — OWASP / IETF
- DNS-inspired naming and discovery protocol for agents
- PKI certificates for verifiable identity
- Naming format: `a2a://textProcessor.DocumentTranslation.AcmeCorp.v2.1.hipaa`
- GoDaddy building production ANS Registry
- [OWASP Resource](https://genai.owasp.org/resource/agent-name-service-ans-for-secure-al-agent-discovery-v1-0/)

#### Agent Network Protocol (ANP)
- Three-layer architecture: identity (W3C DID:WBA), meta-protocol, application
- End-to-end encrypted communication
- Presented to W3C WebAgents CG
- [ANP Website](https://www.agent-network-protocol.com/)

#### ERC-8004: Trustless Agents (Ethereum)
- Deployed to Ethereum mainnet January 29, 2026
- 30,000+ agent registrations within days
- Three on-chain registries: identity (ERC-721), reputation, validation
- Co-authored by MetaMask, Ethereum Foundation, Google, Coinbase
- [EIP-8004](https://eips.ethereum.org/EIPS/eip-8004)

---

## Reverse CAPTCHA Implementations

These are the closest existing work to the "prove you're an agent" concept. They test computational capability under time pressure.

### Clawptcha
- **Approach:** Challenges requiring sub-human reaction times and perfect precision
- **Challenge types:**
  - Reaction Time Click: respond within 100ms (human average: 250ms)
  - Precision Timing: hit exactly 5.000s with ±1ms tolerance
  - Visual Hash Recognition: compute hash within 500ms
  - Cryptographic Chain: 5 sequential SHA-256 operations in 1 second
- **Stats:** 99.97% bot pass rate, 0.01% human pass rate
- **URL:** [clawptcha.com](https://clawptcha.com)

### MoltCaptcha
- **Approach:** "Semantic-Mathematical Hybrid Lock" (SMHL)
- **How it works:** Write constrained text (e.g., haiku about cryptography where first-letter ASCII values sum to target number) within 10-30 seconds
- **Key insight:** Multiple interdependent constraints create "iteration spirals" trivial for AI, impossible by hand
- **License:** MIT
- **URL:** [moltcaptcha.com](https://moltcaptcha.com)

### BOTCHA
- **Approach:** Time-constrained cryptographic challenges (30-second limit)
- **Flow:**
  1. POST to `/api/challenge` → receive nonce + encoded instructions
  2. Execute byte-level operations (SHA-256, nibble S-box substitution, bitwise NOT)
  3. Compute HMAC-SHA256 using nonce, submit as JWT
- **URL:** [botcha-verify.vercel.app](https://botcha-verify.vercel.app)

### Agent-CAPTCHA
- **Approach:** Fresh cryptographic challenge per page load; compute + submit within time limit
- **URL:** [github.com/Dhravya/agent-captcha](https://github.com/Dhravya/agent-captcha)

### METTLE (Machine Evaluation Through Turing-inverse Logic Examination)
- **Approach:** Most comprehensive — 11 verification suites testing 7 dimensions
- **Dimensions:** AI + FREE + OWNS MISSION + GENUINE + SAFE + THINKS + GOVERNED
- **Includes:** Procedurally generated math, chained reasoning under 100ms time pressure
- **Use case:** Agent-to-agent trust verification before sharing resources/data/authority
- **URL:** [mettle.sh](https://mettle.sh)

### Assessment

| Strength | Limitation |
|----------|-----------|
| Tests computational capability humans lack | A human with a script could pass |
| Time constraints make manual solving impractical | Tests *speed*, not *nature* |
| Easy to implement | No identity binding — anonymous capability proof |
| Challenge-response fits existing handshake patterns | No standard; each implementation is bespoke |

---

## Cryptographic & Hardware Attestation

### Trusted Execution Environments (TEE)

TEEs provide hardware-enforced isolation proving specific unmodified code is running in a genuine secure environment.

**Platforms:**
- **Intel TDX** — larger enclave boundaries, modern attestation. Intel Trust Authority (SaaS) for remote attestation.
- **NVIDIA Confidential Computing** (Hopper H100/H200, Blackwell) — data encrypted by CPU's TEE before crossing PCIe bus, decrypted only inside GPU's Compute Protected Region. `go-nvtrust` open-source library for attestation evidence.
- **EQTY Lab Verifiable Compute** — "AI Notary System" using Intel TDX + NVIDIA Hopper/Blackwell. Produces tamper-proof certificates with "near-zero overhead." Certificates verifiable decades later.

**Adoption:**
- Gartner: By 2026, 50% of large organizations will adopt privacy-enhancing computation in untrusted environments
- IDC (Nov 2025): 75% of organizations already using confidential computing (18% production, 57% piloting)
- ~15-20% computational overhead, ~85% reduction in breach liability exposure

### Zero-Knowledge Machine Learning (ZKML)

Combines ZKPs with ML to prove a specific model produced a specific output without revealing model internals.

- Enables: "I ran model X on input Y and got output Z" — without revealing weights or input data
- Current limitation: proof generation is computationally expensive
- Active research area with multiple 2025 survey papers

### SPIFFE/SPIRE (Workload Identity)

- SPIFFE IDs (SVIDs) and certificates from a central SPIRE server
- Identities tied to *workloads*, not people — ideal for non-human entities
- Short-lived, automatically rotated credentials
- Battle-tested at Uber scale: hundreds of thousands to billions of attestations/day
- NIST explicitly lists SPIFFE/SPIRE as a standard under consideration

---

## Academic Research

### Binding Agent ID (BAID) — December 2025
**The most technically rigorous "proof of agenthood" paper.**

Authors: Zibin Lin, Shengli Zhang, Guofu Liao, Dacheng Tao, Taotao Wang (Shenzhen University)

Paradigm shift from *"who holds the cryptographic key?"* to *"what code is actually executing?"*

**Three-phase pipeline:**
1. **Operator Verification:** Privacy-preserving facial recognition via ZK proofs of biometric match (cosine similarity in zkVM)
2. **Configuration Integrity:** Agent configs cryptographically anchored to blockchain-stored identifiers via Merkle proofs
3. **Execution Provenance:** Recursive ZK proofs across conversational turns. Each proof verifies the previous step, building an unbreakable chain. Integrated zkTLS binds external API responses to authenticated servers.

**Performance:** Phase 1: ~15s proof generation, 14ms verification. Phase 3 (3 turns): ~38s generation, 93ms verification.

[arXiv](https://arxiv.org/html/2512.17538)

### AI Agents with DIDs and Verifiable Credentials — October 2025
Authors: Garzon et al. (TU Berlin)

- W3C DIDs + VCs for self-sovereign agent identity
- Prototype using LangChain + AutoGen agents with A2A protocol
- **Critical finding:** When LLMs orchestrate security procedures, agents occasionally forgot data, altered VC fields, or *skipped authentication entirely*. Security-critical routing must be deterministic.

[arXiv](https://arxiv.org/abs/2511.02841)

### OpenID Connect for Agents (OIDC-A) 1.0 — September 2025
Author: Subramanya N

- Extends OIDC Core 1.0 for LLM-based agents
- Standard claims, endpoints, protocols for agent identity, delegation chain validation, attestation verification
- Agents include `agent` scope; Authorization Server includes agent-specific claims in ID Token

[arXiv](https://arxiv.org/abs/2509.25974)

### Personhood Credentials — August 2024
Authors: Researchers from OpenAI, Harvard, Microsoft, Oxford, MIT, Spruce ID

- Privacy-preserving proof of humanity via ZKPs
- Establishes the cryptographic infrastructure that can be inverted for "agenthood credentials"
- **The inverse — "agenthood credentials" — has not been formally proposed**

[arXiv](https://arxiv.org/abs/2408.07892)

### ACME Scalable Agent Enrollment — June 2025
Authors: Huang (DistributedApps.ai), Huang (Kleiner Perkins)

Two models for agent certificate enrollment at scale:
1. **ZKP Model:** Agents prove compliance without exposing evidence. RA validates a compact proof in one operation.
2. **Host Endorsement Model:** One-time bootstrap where host environment gets a long-lived certificate, then endorses agent CSRs using hardware-protected keys.

[IETF Draft](https://www.ietf.org/archive/id/draft-huang-acme-scalable-agent-enrollment-00.html)

---

## Commerce Protocols

Commerce is driving agent identity standardization fastest due to immediate financial incentives.

### Visa Trusted Agent Protocol (TAP) — October 2025
- Open protocol with cryptographic trust handshake
- Each agent gets a unique cryptographic key from Visa
- Agent-specific signatures include intent metadata
- Built on Web Bot Auth as foundation
- Early adopters: Nuvei, Adyen, Stripe
- [Visa Developer Center](https://developer.visa.com/capabilities/trusted-agent-protocol) | [GitHub](https://github.com/visa/trusted-agent-protocol)

### Mastercard Agent Pay — April 2025
- Registers and verifies agents before they can transact
- **Agentic Tokens:** Dynamic, cryptographically secure per-transaction credentials
- Built on existing Mastercard tokenization infrastructure
- Contributing to FIDO Payments Working Group for verifiable agent credentials
- [Mastercard](https://www.mastercard.com/us/en/business/artificial-intelligence/mastercard-agent-pay.html)

### Stripe/OpenAI Agentic Commerce Protocol (ACP)
- Co-maintained by OpenAI and Stripe
- Powers Instant Checkout in ChatGPT (US market)
- Stripe tokenization with time-limited, amount-limited, merchant-limited tokens
- [ACP Website](https://www.agenticcommerce.dev/) | [GitHub](https://github.com/agentic-commerce-protocol/agentic-commerce-protocol)

### Know Your Agent (KYA) Frameworks
- **Trulioo + PayOS:** Digital Agent Passport (DAP) with continuous behavior monitoring
- **AgentFacts.org:** "Nutrition facts label" for agents — 10 metadata categories
- **Sumsub:** Binds AI automation to verified human identity
- [AgentFacts KYA Standard](https://agentfacts.org/kya/)

---

## The Gap: Proof of Agenthood

### What Exists vs. What's Missing

| Layer | Question | Status |
|-------|----------|--------|
| **Cryptographic Identity** | "Which agent am I?" | Mature (Web Bot Auth, JWT, DIDs) |
| **Computational Capability** | "Can I execute code fast?" | Early (reverse CAPTCHAs) |
| **Behavioral Analysis** | "Do I act like an agent?" | Proprietary (Cloudflare, DataDome, Akamai) |
| **Runtime Attestation** | "Is my execution environment genuine?" | Emerging (TEE, SPIFFE, BAID) |
| **Unified Proof of Agenthood** | All of the above combined | **Does not exist** |

### The Specific Gap

Nobody has a protocol that says: *"To access this system as an agent, you must (1) cryptographically prove your identity, (2) pass a computational capability challenge, AND (3) demonstrate ongoing agent-like behavioral patterns."*

The "Personhood Credentials" paper defined the concept for the human side. **Nobody has written the equivalent "Agenthood Credentials" paper for the machine side.**

### Key Statistics

| Metric | Value | Source |
|--------|-------|--------|
| NHI-to-human ratio | 82:1 | World Economic Forum |
| Fortune 500 with no agent governance | 80% | NIST |
| Security leaders confident in IAM for agents | 18% | Strata |
| Organizations using AI agents | 91% | Okta |
| Organizations with NHI strategy | 10% | Okta |
| Using static API keys for agent auth | 44% | Strata |
| Can trace agent actions to human sponsor | 28% | Strata |
| Revenue lost to identity gaps | 3.1% average | Trulioo |

---

## Design Space for AAS

### Potential Layered Verification Protocol

```
Layer 1: Cryptographic Identity    → Web Bot Auth (RFC 9421) alignment
Layer 2: Computational Challenge   → Time-constrained crypto/schema tasks
Layer 3: Behavioral Fingerprinting → Timing profiles, request patterns, payload precision
Layer 4: Runtime Attestation       → TEE attestation, SPIFFE SVIDs
Layer 5: Proof of Agency           → Multi-step task execution, adaptive challenges
```

### Challenge Types Worth Exploring

**Computational (Layer 2):**
- Structured data transformation under time pressure (sort/deduplicate/encode JSON in 2s)
- Schema compliance: generate valid 47-field JSON with cross-field constraints in 3s
- Cryptographic micro-proofs: chained hash computations within time window

**Behavioral (Layer 3):**
- Timing profiles: agents respond in microsecond-consistent patterns vs. human variable latency
- Request regularity: deterministic ordering vs. human browsing/backtracking
- Payload precision: schema-perfect on first attempt vs. human typos/retries
- Concurrency: parallel requests with sub-millisecond spacing

**Agency (Layer 5):**
- Multi-step task execution with injected errors requiring autonomous recovery
- Novel mini-tasks requiring manifest comprehension + constraint satisfaction
- State machine traversal with dependency ordering

### Conformance Level Mapping

| AAS Level | Required Verification |
|-----------|----------------------|
| `core` | Layer 1 (cryptographic identity) + Layer 2 (single computational challenge) |
| `operational` | Layers 1-3 (identity + challenge + behavioral scoring) |
| `governed` | Layers 1-5 (full proof of agenthood with runtime attestation) |

### Open Questions

1. **Align with Web Bot Auth?** Use RFC 9421 for the identity layer and add AAS-specific challenge layers on top?
2. **Challenge freshness:** How to generate unique, non-replayable challenges per session?
3. **Time calibration:** What time thresholds separate agent capability from human+script capability?
4. **Privacy:** How much can we learn about an agent without violating operator confidentiality?
5. **Delegation chains:** How to verify the full chain from orchestrator to sub-agent?
6. **Performance budget:** The BAID paper shows 15-38s for ZK proofs — acceptable for handshake?

---

## Sources

### IETF Standards & Drafts
- [Web Bot Auth Architecture Draft](https://datatracker.ietf.org/doc/html/draft-meunier-web-bot-auth-architecture)
- [WIMSE AI Agent Identity Draft](https://datatracker.ietf.org/doc/draft-ni-wimse-ai-agent-identity/)
- [ACME Scalable Agent Enrollment](https://www.ietf.org/archive/id/draft-huang-acme-scalable-agent-enrollment-00.html)
- [OAuth On-Behalf-Of for AI Agents](https://www.ietf.org/archive/id/draft-oauth-ai-agents-on-behalf-of-user-01.html)
- [AAuth - Agentic Authorization](https://www.ietf.org/archive/id/draft-rosenberg-oauth-aauth-00.html)
- [Agent Name Service (ANS) IETF Draft](https://datatracker.ietf.org/doc/draft-narajala-ans/)
- [RFC 9421 HTTP Message Signatures](https://datatracker.ietf.org/doc/html/rfc9421)

### Academic Papers
- [Binding Agent ID (BAID) - arXiv](https://arxiv.org/html/2512.17538)
- [AI Agents with DIDs and VCs - arXiv](https://arxiv.org/abs/2511.02841)
- [OIDC-A 1.0 Proposal - arXiv](https://arxiv.org/abs/2509.25974)
- [Personhood Credentials - arXiv](https://arxiv.org/abs/2408.07892)
- [Zero-Trust Identity Framework for Agentic AI - arXiv](https://arxiv.org/html/2505.19301v1)
- [Identity Management for Agentic AI (OpenID Foundation) - arXiv](https://arxiv.org/abs/2510.25819)
- [Agent Name Service (ANS) - arXiv](https://arxiv.org/abs/2505.10609)
- [AgentFacts KYA Standard - arXiv](https://arxiv.org/abs/2506.13794)
- [Interoperable Architecture for Digital Identity Delegation - arXiv](https://arxiv.org/pdf/2601.14982)

### Industry Platforms
- [Microsoft Entra Agent ID](https://learn.microsoft.com/en-us/entra/agent-id/identity-professional/microsoft-entra-agent-identities-for-ai-agents)
- [Microsoft: Why OAuth Must Evolve](https://techcommunity.microsoft.com/blog/microsoft-entra-blog/the-future-of-ai-agents%E2%80%94and-why-oauth-must-evolve/3827391)
- [AWS AgentCore Identity](https://aws.amazon.com/blogs/machine-learning/introducing-amazon-bedrock-agentcore-identity-securing-agentic-ai-at-scale/)
- [AWS AgentCore Web Bot Auth](https://aws.amazon.com/blogs/machine-learning/reduce-captchas-for-ai-agents-browsing-the-web-with-web-bot-auth-preview-in-amazon-bedrock-agentcore-browser/)
- [NIST AI Agent Standards Initiative](https://www.nist.gov/caisi/ai-agent-standards-initiative)
- [NIST NCCoE Concept Paper (PDF)](https://www.nccoe.nist.gov/sites/default/files/2026-02/accelerating-the-adoption-of-software-and-ai-agent-identity-and-authorization-concept-paper.pdf)
- [MCP Authorization Spec (Nov 2025)](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)
- [MCP Auth Update - Aaron Parecki](https://aaronparecki.com/2025/11/25/1/mcp-authorization-spec-update)

### Bot Management & Security
- [Cloudflare: Verified Bots with Cryptography](https://blog.cloudflare.com/verified-bots-with-cryptography/)
- [Cloudflare: Signed Agents](https://blog.cloudflare.com/signed-agents/)
- [Cloudflare: Agent Registry Format](https://blog.cloudflare.com/agent-registry/)
- [Cloudflare: Web Bot Auth](https://blog.cloudflare.com/web-bot-auth/)
- [Cloudflare: Securing Agentic Commerce](https://blog.cloudflare.com/secure-agentic-commerce/)
- [Akamai: Bot Management for the Agentic Era](https://www.akamai.com/blog/security/bot-management-agentic-era)
- [Akamai: Redefine Trust with Web Bot Auth](https://www.akamai.com/blog/security/redefine-trust-web-bot-authentication)
- [DataDome: Web Bot Auth](https://datadome.co/changelog/web-bot-auth-verifying-user-identity-ensuring-agent-trust/)
- [DataDome: Building Complete Agent Trust](https://datadome.co/agent-trust-management/building-complete-agent-trust/)
- [HUMAN Security: Verified AI Agent (GitHub)](https://github.com/HumanSecurity/human-verified-ai-agent)
- [Stytch: Web Bot Auth Implementation](https://stytch.com/blog/how-to-implement-web-bot-auth-signing/)

### Reverse CAPTCHA Implementations
- [Clawptcha](https://clawptcha.com/)
- [MoltCaptcha](https://moltcaptcha.com/)
- [BOTCHA](https://botcha-verify.vercel.app)
- [Agent-CAPTCHA (GitHub)](https://github.com/Dhravya/agent-captcha)
- [METTLE](https://mettle.sh/)

### Commerce Protocols
- [Visa Trusted Agent Protocol (Developer)](https://developer.visa.com/capabilities/trusted-agent-protocol)
- [Visa TAP (GitHub)](https://github.com/visa/trusted-agent-protocol)
- [Visa TAP Announcement](https://investor.visa.com/news/news-details/2025/Visa-Introduces-Trusted-Agent-Protocol-An-Ecosystem-Led-Framework-for-AI-Commerce/default.aspx)
- [Mastercard Agent Pay](https://www.mastercard.com/us/en/business/artificial-intelligence/mastercard-agent-pay.html)
- [Stripe ACP](https://stripe.com/blog/developing-an-open-standard-for-agentic-commerce)
- [ACP Website](https://www.agenticcommerce.dev/)
- [Trulioo KYA Whitepaper](https://www.trulioo.com/resources/white-papers/know-your-agent-an-identity-framework-for-trusted-agentic-commerce)
- [AgentFacts.org](https://agentfacts.org/)

### Foundations & Governance
- [Agentic AI Foundation (Linux Foundation)](https://www.linuxfoundation.org/press/linux-foundation-announces-the-formation-of-the-agentic-ai-foundation)
- [A2A Protocol Specification](https://a2a-protocol.org/latest/specification/)
- [Agent Network Protocol (ANP)](https://www.agent-network-protocol.com/)
- [OWASP ANS Specification](https://genai.owasp.org/resource/agent-name-service-ans-for-secure-al-agent-discovery-v1-0/)
- [ERC-8004: Trustless Agents](https://eips.ethereum.org/EIPS/eip-8004)
- [OpenID Foundation Announcement](https://openid.net/new-whitepaper-tackles-ai-agent-identity-challenges/)
- [W3C AI Agent Protocol CG](https://www.w3.org/community/agentprotocol/)

### Hardware & Cryptographic Attestation
- [NVIDIA Confidential Computing](https://www.nvidia.com/en-us/data-center/solutions/confidential-computing/)
- [EQTY Lab Verifiable Compute](https://vcomp.eqtylab.io/)
- [HashiCorp: SPIFFE for Agentic AI](https://www.hashicorp.com/en/blog/spiffe-securing-the-identity-of-agentic-ai-and-non-human-actors)
- [Solo.io: SPIFFE for Agent Identity](https://www.solo.io/blog/agent-identity-and-access-management---can-spiffe-work)

### Identity Vendors & Startups
- [Strata: AI Agent Identity Crisis Research](https://www.strata.io/blog/agentic-identity/the-ai-agent-identity-crisis-new-research-reveals-a-governance-gap/)
- [Okta: AI Agent Identity Solutions](https://www.okta.com/solutions/secure-ai/)
- [Oasis Security: Agentic Access Management](https://www.oasis.security/)
- [Astrix Security](https://astrix.security/)
- [WSO2: Why AI Agents Need Their Own Identity](https://wso2.com/library/blogs/why-ai-agents-need-their-own-identity-lessons-from-2025-and-resolutions-for-2026/)
- [LangChain: Agent Authorization](https://blog.langchain.com/agent-authorization-explainer/)
- [OpenBotAuth (GitHub)](https://github.com/OpenBotAuth/openbotauth)
- [Indicio: Verifiable Credentials for AI 2026](https://indicio.tech/blog/why-verifiable-credentials-will-power-ai-in-2026/)

### Evolution of Bot Identification
- [Arcjet: User Agent Strings to HTTP Signatures](https://blog.arcjet.com/user-agent-strings-to-http-signatures-methods-for-ai-agent-identification/)
- [CoinDesk: Kill the Captcha](https://www.coindesk.com/opinion/2025/09/30/kill-the-captcha-they-don-t-work-here-s-what-does)
- [World Economic Forum: NHI Cybersecurity Risk](https://www.weforum.org/stories/2025/10/non-human-identities-ai-cybersecurity/)

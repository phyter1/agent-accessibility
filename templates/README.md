# Starter Templates (All Stacks)

This folder provides AAS-ready starters for every supported stack:

- `backend-fastapi`
- `backend-node-express`
- `backend-go-fiber`
- `web-nextjs-react`
- `mobile-react-native`

Each template includes:
- Discovery endpoint pattern for `/.well-known/aas.json` (where applicable)
- Handshake wire discovery endpoint for `/.well-known/aas-handshake.json` (backend/web templates)
- Problem details response shape aligned with `schemas/aas-problem-v0.4.schema.json`
- Example low-risk and high-risk operations
- Risk-tier and approval-token gate pattern
- Handshake metadata (`handshake`) with nonce challenge and delegated flow support
- Wire protocol payload aligned with `schemas/aas-handshake-wire-v0.5.schema.json`
- Governed metadata for v0.4 (`trust_tiers`, `economic_controls`, `portability_profile`, `slos`, `compliance_profile`, `certification`)

## Recommended Workflow

1. Copy a template folder into a new project.
2. Update service name, base URL, and operation schema URLs in manifest.
3. Replace demo handlers with real domain logic.
4. Keep `correlation_id`, `risk_tier`, and approval checks intact.
5. Validate manifest and problem payloads against schemas in this repo.

## Notes By Platform

- Backends expose `/.well-known/aas.json` directly.
- Backends expose `/.well-known/aas-handshake.json` for wire-level handshake discovery.
- Web starter includes route handlers for `/.well-known/aas.json` and `/.well-known/aas-handshake.json` plus API routes.
- Mobile starter consumes an external AAS provider and parses both manifest and handshake wire discovery docs.

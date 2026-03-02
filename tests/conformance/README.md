# AAS Conformance Runner (Baseline + AXA v0.6)

## Run locally

```bash
pip install -r tests/conformance/requirements.txt
python tests/conformance/validate_conformance.py --level core
python tests/conformance/validate_conformance.py --level operational
python tests/conformance/validate_conformance.py --level governed
```

## What it checks
- Baseline profile checks from earlier releases:
  - Manifest v0.4 schema validity by selected level
  - Handshake profile and handshake wire v0.5 checks
  - Manifest + wire cross-document consistency checks
  - Problem payload taxonomy and retry semantics
  - Task transition rules
  - Threat model, certification, portability, economic controls, and SLO schemas
  - Template discovery/handshake/approval and governed metadata patterns
- AXA v0.6 checks:
  - Manifest v0.6 operational profile checks (`AAS-P-017` to `AAS-P-019`)
  - AXA audit event checks (`AAS-A-004` to `AAS-A-006`)
  - AXA schema vector checks (`AXA-S01` to `AXA-S19`) covering:
    - Agent assurance profile
    - Challenge catalog and state-grammar vectors
    - Delegation and handshake wire v0.6 vectors
    - Error-code enum conformance from problem payloads
    - Canonicalization/hash vector verification (positive + negative)

## Default level
- If `--level` is omitted, runner defaults to `core` for faster onboarding.

## Exit codes

- `0`: all checks passed
- `1`: conformance failure
- `2`: missing runtime dependency

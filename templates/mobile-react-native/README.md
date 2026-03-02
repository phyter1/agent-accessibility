# Mobile Template: React Native

This starter demonstrates client-side agent invocation patterns against an AAS provider.

## Included

- `App.tsx` with:
  - Manifest fetch from `/.well-known/aas.json`
  - Handshake wire fetch via `manifest.handshake.discovery_url`
  - Low-risk operation call (`tasks.create`)
  - High-risk operation call (`accounts.delete`) with explicit approval token
  - Problem details parsing for machine-readable errors

## Notes

- Mobile apps generally consume AAS services rather than hosting `/.well-known/aas.json`.
- Keep operation IDs and schema URLs in sync with backend manifest.

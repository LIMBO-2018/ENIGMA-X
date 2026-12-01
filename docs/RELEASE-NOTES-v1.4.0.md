# ENIGMA X v1.4.0 — Companion Hardening & Evidence Review

## Changes

- Added bounded API rate limits for repeated authentication failures and authenticated requests.
- Added restrictive JSON response headers.
- Added fixed Nmap top-1000 TCP scan profile for one exact allowlisted host, with explicit confirmation and no arbitrary flags.
- Added Nuclei JSONL evidence review with size/line/finding limits, deduplication and sensitive data redaction.
- Added response security-header baseline findings to bounded GET-only web assessment.
- Added live Companion readiness status to the Capability Matrix.
- Corrected stale UI and capability descriptions.

## Validation performed

- Companion Node test suite: **55/55 passed**.
- Node syntax check and TypeScript/TSX syntax-only diagnostics are recorded in `STATUS.md`.
- Full semantic TypeScript check, Vitest, Android build, signing and device validation were not run in this environment.

## Important boundaries

Web checks are bounded unauthenticated GET canaries, not a full exploit framework. The Nmap extended profile is a constrained one-host TCP scan. Nuclei result import does not prove a vulnerability. Metasploit remains status/session inventory and selected session cleanup only. External integrations and device features require separate validation.

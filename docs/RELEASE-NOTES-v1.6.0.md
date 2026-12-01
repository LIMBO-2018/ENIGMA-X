# ENIGMA X v1.6.0 — Signed Reports & Release Integrity

## v1.6.0 changes

- Companion `POST /v1/reports/json-signed` creates a canonical JSON report envelope signed with the locally managed Ed25519 key.
- `POST /v1/reports/json-verify` verifies payload digest, Ed25519 signature and public-key fingerprint.
- Canonical JSON recursively sorts object keys, preserves array order, rejects unsupported values/prototype-sensitive property names and limits payload size to 100 KB.
- Reports screen adds **SIGN & SHARE JSON**. The report is sent to the configured authenticated Companion; the app never receives the private signing key.
- Signed envelope includes algorithm, payload SHA-256, public-key PEM and fingerprint. The `signedAt` value is the Companion clock only, not an independent timestamp.
- Release metadata audit checks package/app/native bridge/Companion version alignment, Android versionCode, 14 module workspaces, 7 operating modes and 48 capability registry entries.
- CI runs `pnpm audit:release`; Android build helper creates a `.sha256` sidecar for a successfully built APK.

## Cumulative milestones

- v1.4.0: API rate limiting and response headers; bounded Nmap top-1000 profile; Nuclei JSONL import; Web security-header baseline; live Companion readiness.
- v1.5.0: PCAPNG TLS SNI/version metadata and expanded OpenAPI static contract review.

## Validation record

- Companion Node test suite: **58/58 passed**.
- Release metadata audit: **17 checks passed**.
- JavaScript syntax: PASS.
- TypeScript/TSX transpilation: syntax-only diagnostics; not a semantic type check.
- Full pnpm semantic/type test and Android Gradle build: not run in this build environment.
- APK signing and Redmi K80 Pro physical testing: not run.

## Security notes

The public key is included to allow cryptographic verification. Preserve its SHA-256 fingerprint through an independent trusted channel. If an attacker replaces both a report and its embedded public key, the signature alone does not establish identity. Use RFC 3161 timestamping separately for independent time evidence. The report signature does not certify forensic acquisition or legal admissibility.

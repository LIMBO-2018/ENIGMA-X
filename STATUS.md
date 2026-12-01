# ENIGMA X v1.6.0 — Source Implementation Candidate

This is the cumulative in-place upgrade from v1.3.0 through v1.4.0, v1.5.0 and v1.6.0. App identity (`com.limbo.enigmax`), navigation, all six core workspaces, eight advanced workspaces, seven modes, scope model and native runtime module are retained.

## v1.4.0 — Companion hardening

- Per-client in-memory auth-failure and authorized-request rate limits; restrictive JSON response headers.
- Fixed single-host Nmap top-1000 TCP profile.
- Bounded Nuclei JSONL result import with query/request/response redaction.
- Web security-header baseline using the existing bounded GET requests.
- Live Companion status in Capability Matrix.

## v1.5.0 — Evidence/contract analysis

- PCAPNG/TShark protocol metadata includes bounded TLS SNI, handshake and record version summaries.
- OpenAPI review reports missing responses, missing operation IDs and path parameters not marked required.

## v1.6.0 — Report integrity/release controls

- Companion creates Ed25519-signed JSON report envelopes with sorted-key canonical JSON, SHA-256 digest, public-key PEM and key fingerprint.
- Companion verifies signed JSON report envelopes and detects payload tampering.
- Reports screen offers explicit “SIGN & SHARE JSON” action; signing is performed by the configured authenticated Companion.
- Release metadata audit checks app/package/native bridge/Companion version alignment, Android versionCode, 14 modules, 7 modes and the 48-entry capability registry.
- CI runs the release audit; Android build helper writes a SHA-256 sidecar for the generated APK.

## Current validation record

- Companion Node suite: **58/58 PASS**.
- Release metadata audit: **17/17 checks PASS**.
- JavaScript syntax: PASS (`node --check` across Companion/build scripts).
- TypeScript/TSX syntax-only transpilation: **73 files, 0 syntax diagnostics**; this is not a semantic `tsc` check.
- Full `pnpm check` and `pnpm test`: NOT RUN in this environment because pnpm dependencies were unavailable/offline.
- Android Gradle/Kotlin build, APK signing and Redmi K80 Pro physical validation: NOT RUN (JDK 17 / Android SDK not available).

## Release state

**v1.6.0 is a source implementation candidate, not an APK/device-verified release.** External tools/providers and physical hardware still require deployment-specific tests. See `TODO.md` and the v1.6.0 validation docs.

# ENIGMA X v1.1.0 — Source Security Review Notes

This is a focused source-level review record, not an independent penetration test or certification.

## Controls present in source

- Companion requires a bearer token and uses timing-safe token comparison.
- Default listener is loopback-only; non-loopback binding requires TLS key and certificate configuration.
- Research and automation APIs accept fixed routes and typed fields; request body size is capped.
- Active Nmap/Nuclei execution rechecks an exact-host Companion allowlist; app scope is an independent gate.
- OS fingerprinting additionally checks the Companion process UID. No interactive `su` is invoked.
- Fixed process execution uses `spawn` with `shell: false`, timeouts, concurrency cap and output cap.
- Evidence/APK/JADX paths are resolved against dedicated folders; symlinks and path traversal are blocked in the relevant analyzers.
- XML readers reject DTD/entity declarations; static file inspection does not execute APKs or payloads.
- PCAPNG analyzer asks tshark for selected metadata fields only; raw packet payload is not exported.
- Python plugin execution requires a manifest, exact SHA-256 trust entry, Python, bubblewrap and prlimit; network access is disabled by policy.

## Residual risks / required validation

- The Companion bearer token is a shared secret; protect it and keep remote access behind trusted TLS/private-network controls.
- The app-side scope gate is not tamper-proof and is not legal proof of authorization. The Companion exact-host list is still an operator-managed allowlist.
- NVD, crt.sh, Google DNS and AbuseIPDB results are external intelligence leads; verify source timestamps and applicability.
- The custom workflow is a fixed local evidence analyzer, but its file paths and output limits still require host-side review on each supported OS.
- SearchSploit output format and tshark compatibility vary with host versions; test against installed versions.
- Android Root status in the native app remains heuristic. Companion UID 0 verifies only the Companion process identity, not the security of the whole device.
- No full dependency audit, static analysis tool run, Android/Kotlin build, APK signing verification or physical device assessment has been completed here.

## Release blockers

1. Run `pnpm install`, `pnpm check`, `pnpm test`, and `pnpm test:companion` in a dependency-complete environment.
2. Run Android prebuild and Gradle debug build using the documented JDK/SDK toolchain.
3. Install on Redmi K80 Pro and complete the device checklist, including Root/No-Root, BLE, companion authentication, file access, offline behavior, crash/ANR and thermal review.
4. Test actual Nmap/Nuclei/JADX/APKTool/SearchSploit/tshark binaries and the NVD/CT/DNS provider calls in a controlled lab.
5. Run dependency/secret scanning and an independent security review before production sign-off.

**Review conclusion:** no release approval is granted by this record. v1.1.0 remains a source implementation candidate.

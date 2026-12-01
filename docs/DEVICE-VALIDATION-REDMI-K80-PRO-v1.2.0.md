# Redmi K80 Pro — ENIGMA X v1.2.0 Device Validation

**Status: NOT RUN.** Complete only after a real custom APK is built and installed. A source test or emulator does not replace physical-device verification.

## Build identity
- [ ] App version `1.2.0`, Android versionCode `3`, package `com.limbo.enigmax`.
- [ ] Record APK SHA-256 and signing certificate fingerprint.
- [ ] Record Android API, HyperOS build, security patch and ABI.

## Native runtime and wireless
- [ ] Runtime device/model/API/ABI facts match Android Settings.
- [ ] Root field remains heuristic; it does not grant root execution.
- [ ] BLE permission is requested only after user starts BLE observation; deny/revoke fails closed.
- [ ] BLE output contains only pseudonymous IDs and no raw Bluetooth MAC/name.
- [ ] Bluetooth paired inventory requests Connect permission on Android 12+ and does not connect or pair.
- [ ] NFC is reported only when supported/enabled; reader mode returns tag technology/NDEF metadata only and always exits reader mode after timeout/tag.
- [ ] NFC action never writes to a tag and never returns raw NDEF payload.
- [ ] USB inventory reports descriptors only; no USB device is opened, controlled or written.
- [ ] No unexpected NFC, Bluetooth, USB or location permission prompts occur.

## Companion and wireless capability
- [ ] Companion token authentication succeeds; wrong token is rejected.
- [ ] Same-phone loopback works only via 127.0.0.1/localhost; remote host requires TLS.
- [ ] System profile reports Linux/Termux, ARM64, distro, UID and tool presence accurately.
- [ ] `iw list` output reflects Companion host hardware only; it does not activate monitor mode.
- [ ] Exact app scope and exact Companion allowlist are both enforced for active Nmap/Nuclei jobs.
- [ ] OS fingerprint stays blocked unless Companion process UID is independently verified as 0.

## Research and forensic evidence
- [ ] Passive CT, DNS, NVD and optional AbuseIPDB responses include source/provider timestamps.
- [ ] HAR/OpenAPI/PCAP/PCAPNG/Nmap XML/manifest/JADX/log/payload analysis imports only from configured folders.
- [ ] No PCAP packet payload, cookie, authorization header or raw NDEF payload is exported.
- [ ] Register two harmless evidence samples under different Case IDs; verify chain status is `VERIFIED`.
- [ ] Modify a test copy of a registered evidence file; verify status becomes `ISSUES_FOUND` and evidence status `MISMATCH`.
- [ ] Move/delete one registered sample; verify it is reported `MISSING`.
- [ ] Protect and separately back up `.enigma-x-evidence-chain.jsonl`; do not claim certified custody.

## Reports, automation and reliability
- [ ] Registered and custom workflows reject unknown actions, shell commands and paths outside evidence folders.
- [ ] PDF output structure is valid; Latin-only font caveat shown.
- [ ] UTF-8 HTML report preserves Myanmar text and escapes HTML markup; browser Print → Save as PDF is reviewed.
- [ ] Python plugin execution remains blocked unless exact hash + bubblewrap + prlimit + Python are present; test only harmless offline sample plugin.
- [ ] Offline/local modules continue to work with network disabled where supported.
- [ ] No crash/ANR during navigation, BLE/NFC/USB inventory and file analysis; record battery/thermal behavior.
- [ ] No secrets, tokens, raw device addresses or evidence contents appear in ordinary logs.

Tester / date / APK hash / open defects / result: NOT RUN / PASS WITH ISSUES / FAIL.

# Redmi K80 Pro — ENIGMA X v1.6.0 Device Validation

**Status: NOT RUN.** Complete on the physical phone after a successful signed or debug APK build.

## Build identity

- [ ] App package `com.limbo.enigmax`.
- [ ] App version `1.6.0`, Android versionCode `7`.
- [ ] Record APK SHA-256 and compare it to the `.sha256` sidecar.
- [ ] Record Android/API, HyperOS build, security patch and ABI.

## Application behavior

- [ ] Clean install and upgrade install.
- [ ] Dashboard, Arsenal, Research, Advanced Systems, Reports and Settings open without crash.
- [ ] Seven operating modes render and mode selection persists.
- [ ] Background/resume, screen rotation, 10-minute idle and 5-minute navigation; no ANR/crash.

## Companion / signed JSON

- [ ] Connect to Companion over localhost or TLS remote connection.
- [ ] Invalid token rejected; authenticated health/capabilities display correct version `1.6.0`.
- [ ] Reports → SIGN & SHARE JSON calls the Companion signing endpoint.
- [ ] Verify the returned envelope using `/v1/reports/json-verify` or an independent Ed25519 verifier.
- [ ] Modify one payload field and confirm verification returns INVALID.
- [ ] Compare fingerprint with an independently saved trusted fingerprint.
- [ ] Confirm report data is reviewed before sharing and the private key is never present in the envelope.

## Other feature regression

- [ ] Nmap top-100 / top-1000 against a single owned lab host, with scope rejection and cancellation.
- [ ] Nuclei JSONL import strips query values/request/response bodies.
- [ ] OpenAPI new findings and PCAPNG TLS metadata behave as documented.
- [ ] BLE/NFC/USB permission allow/deny and hardware support are validated; do not infer from flags alone.
- [ ] PDF Myanmar text layout inspected on the actual Companion host/device workflow.

## Sign-off

Tester: ______  Date/time: ______  Build SHA-256: ______
Open defects: ______  Result: NOT RUN / PASS WITH ISSUES / FAIL

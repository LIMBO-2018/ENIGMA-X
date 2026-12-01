# ENIGMA X v1.3.0 — Security Review Notes

## Verified in this source work session

- Companion routes require bearer-token authentication.
- The web smoke-test route requires exact `I AM AUTHORIZED`, exact Companion host allowlisting, app-side scope check, HTTPS except loopback, GET-only, no credentials/cookies, no redirects, 128 KB responses and an 8 second timeout.
- Runner actions remain fixed-argument, shell-free processes. Wi-Fi capture requires `ENIGMA_WIFI_CAPTURE_ENABLED=1`, interface/BSSID allowlists, a 5–20 second duration and exact confirmation.
- Metasploit stop action accepts only a numeric session ID and runs fixed `sessions -k` plus `sessions -l`; exploit/module execution is not exposed.
- CAPE submissions are off by default, limited to evidence-root files <=25 MB, explicit confirmation and token authentication. Non-loopback CAPE hosts require HTTPS and a second explicit opt-in.
- Evidence journal records are signed with Ed25519. Verification independently checks record linkage, record hashes, signatures and evidence file bytes.
- RFC 3161 response verification uses OpenSSL and a configured CA file; no timestamp is claimed until a real trusted TSA response verifies.
- Unicode PDF output requires a configured headless browser and local fonts; remote fonts and JavaScript are disabled in the render process.

## Not verified here

- Kotlin/Gradle compilation and native module installation on Android. NFC NDEF I/O is explicitly moved off the main thread and bounded by a timeout; hardware-level cancellation/compatibility still requires device validation.
- Real NFC tag compatibility, USB descriptor reads across device classes, or phone-specific permissions.
- Linux monitor mode / tshark capture with a real adapter and kernel driver.
- Real CAPE API compatibility or analysis VM isolation; CAPE submission tests use a mocked HTTP API.
- Real RFC 3161 TSA transaction and trust-policy validation; tests verify the not-configured fail-closed behavior.
- Burmese glyph rendering on all host browsers/fonts; browser invocation is tested with a stub, not a full font-shaping compatibility matrix.
- Full TypeScript semantic check, Vitest, Android APK/AAB build, code signing or Redmi K80 Pro physical-device tests.

## Required deployment controls

1. Use a dedicated Companion OS account; bind loopback where possible; use HTTPS and firewall restrictions for remote connections.
2. Store `ENIGMA_EVIDENCE_KEY_DIR` outside the evidence folder, with private key mode 0600 and encrypted/offline backup. Export the public fingerprint into a separate trusted case record.
3. Configure only a trusted RFC 3161 TSA and obtain its CA certificate through a verified channel. Retain timestamp response and metadata separately.
4. Configure CAPE on a disposable VM snapshot with host isolation, egress blocked or controlled, restricted management access, authenticated API, regular snapshots and a separate management network. Never expose CAPE's management API publicly without a reviewed access-control/TLS design.
5. Use a dedicated WLAN you own; allowlist one monitor-mode interface and one BSSID. This capture exports metadata only.
6. Connect only USB hardware you own and use the Android system permission prompt. USB reads are restricted to standard descriptors.
7. Validate Burmese fonts on the actual Companion host; no font files are bundled by ENIGMA X.

## Forensic/legal caveat

A local digital signature and an RFC 3161 timestamp can improve integrity and time evidence. They do not make the product a certified forensic acquisition system, trusted timestamp authority, WORM archive, or guarantee legal admissibility. Jurisdictional evidence procedures, operator identity, acquisition notes, storage controls and independent review remain necessary.

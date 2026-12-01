# ENIGMA X v1.2.0 — Release Notes

## Upgrade base

In-place upgrade from the uploaded ENIGMA X v1.1.0 source. Existing app identity, Expo Router navigation, visual system, scope engine, seven modes, data store and Companion protocol are retained.

## Added

- Android native read-only NFC reader mode: short user-started scan, tag ID pseudonym, technology list and NDEF record metadata. Payload bytes are not returned; no writing is supported.
- Android native USB Host inventory: bounded device/interface descriptors only. No USB endpoint opening or device control.
- Android native paired Bluetooth inventory: type/bond-state metadata and per-request salted pseudonyms; raw device address/name withheld.
- Companion read-only Wi-Fi driver capability inspection using fixed `iw list` arguments, timeout and output bounds; no monitor-mode activation or frame capture.
- Forensics evidence registration and verification: SHA-256 evidence digests, hash-linked JSONL journal, sequence/linkage checks and current-file byte verification.
- UTF-8 HTML report export with escaped user-provided content and common-secret redaction; browser print-to-PDF provides a Unicode-capable alternative when the system has suitable fonts.
- Updated Research/Advanced UI, capability disclosures, docs, tests, app/native/Companion metadata and Android CI artifact name.

## Verification

- Companion automated tests: 38/38 passed.
- HTTP integration tests cover evidence register/verify, read-only wireless capability endpoint and Unicode HTML report.
- JavaScript syntax checks and source ZIP integrity pass.

## Remaining limits

- No full TypeScript semantic check or full Vitest run in the current environment.
- Android/Kotlin/Gradle compilation, APK signing and Redmi K80 Pro physical testing have not been run.
- No active web exploitation, Metasploit module execution/interactive session, Wi-Fi monitor capture, NFC write, USB control or dynamic malware sandbox is provided.
- Forensic journal is local tamper-evident logging, not signed/certified chain-of-custody.
- Built-in PDF font remains Latin-only; UTF-8 HTML + browser print is the Unicode route.

**Classification:** Source implementation candidate, not a compiled, signed or device-validated production release.

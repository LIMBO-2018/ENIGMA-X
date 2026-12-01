# ENIGMA X v1.2.0 — Source Security Review Notes

This is a source-level review record and automated test result, not an independent penetration test, Android build verification or certification.

## Added controls

- NFC uses short, user-started Android Reader Mode. It returns tag technology and NDEF record metadata only; no tag write or raw payload output.
- USB Host inventory reads descriptor/interface metadata only; it does not request device control or open endpoints.
- Paired Bluetooth inventory returns per-request salted pseudonymous IDs, type and bond state; raw address and name are withheld. Android 12+ requires Bluetooth Connect permission.
- Companion `iw list` capability inspection is read-only, fixed-argument, timeout/output-bounded and does not enable monitor mode.
- Evidence registration computes SHA-256 and appends a hash-linked local JSONL journal with restrictive file permissions. Verification checks sequence, previous-hash linkage, record hash and current evidence-file bytes.
- UTF-8 HTML report escapes all user-supplied fields, redacts common secret patterns and does not embed executable scripts.
- Existing bearer authentication, HTTPS requirement for non-loopback listener, typed fixed routes, path containment, `shell: false`, bounded jobs and no arbitrary command endpoint remain in place.

## Limits and residual risk

- Hash-linked local custody is tamper-evident, not tamper-proof. There is no digital signature, independent timestamp, trusted hardware, WORM storage or certified chain-of-custody.
- Evidence journal concurrency is serialized within one Companion process; do not run multiple Companion instances against the same evidence directory.
- Android native NFC/USB/Bluetooth code has not been compiled with Gradle or exercised on physical hardware in this environment.
- `iw` reads the Companion host's driver capability, which may not be the Android phone's Wi-Fi hardware.
- HTML print-to-PDF depends on browser and installed Unicode/Burmese fonts; the built-in PDF generator remains Latin-only.
- No dynamic malware sandbox or active web exploitation adapter was added. Untrusted APKs/payloads are not executed.
- No Metasploit module launch, interactive session or post-exploitation command is enabled.

## Verification performed in this work session

- Companion Node test suite: **38/38 passed**, including new forensic chain, tamper detection, wireless `iw` parser, HTML Unicode/escaping and HTTP endpoint tests.
- `node --check` passed on modified Companion server and engine files.
- ZIP integrity passed after archive generation.

## Not verified / release blockers

1. Install dependencies and run `pnpm check`, `pnpm test`, `pnpm test:companion` and lint in a dependency-complete environment.
2. Run Expo prebuild and Android Gradle compilation with JDK 17 / Android SDK 36.
3. Install on Redmi K80 Pro and complete the v1.2.0 physical-device checklist.
4. Test NFC, USB Host, paired-Bluetooth permission flow and BLE behavior on actual hardware.
5. Validate actual Nmap/Nuclei/JADX/APKTool/SearchSploit/tshark/iw binaries and configured online providers.
6. Verify a harmless Python plugin under a real bubblewrap/prlimit sandbox.
7. Run dependency/secret scanning and an independent security review before production release.

**Conclusion:** v1.2.0 remains a source implementation candidate. No APK build, signing or device-validation approval is claimed.

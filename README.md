# ENIGMA X

> **v1.6.0 — Source Implementation Candidate.** This is an in-place upgrade of ENIGMA X v1.3.0. Existing application identity, navigation, visual system, scope engine, seven operating modes and Android native runtime are preserved.

ENIGMA X is an Android-first cybersecurity research and defensive assessment platform built with Expo Router, React Native and TypeScript. Tool execution is separated into an authenticated Companion running in the user's own Termux or Linux/Kali environment.

## v1.4.0–v1.6.0 additions

- v1.4.0: Companion rate limiting and security headers, fixed Nmap top-1000 TCP profile, bounded Nuclei JSONL import, Web security-header baseline and live Companion readiness in Capability Matrix.
- v1.5.0: PCAPNG TLS SNI/handshake/record-version metadata and expanded OpenAPI contract-quality review.
- v1.6.0: Ed25519-signed JSON report envelopes with public-key fingerprint and a verification endpoint; release metadata audit command and CI gate; Android build script emits an APK SHA-256 sidecar.

See [v1.6.0 release notes](./docs/RELEASE-NOTES-v1.6.0.md), [security review](./docs/SECURITY-REVIEW-v1.6.0.md), [Myanmar build guide](./docs/BUILD-GUIDE-MY-v1.6.0.md), [coverage matrix](./docs/ARSENAL-COVERAGE-v1.6.0.md) and [device checklist](./docs/DEVICE-VALIDATION-REDMI-K80-PRO-v1.6.0.md).

## Module / Mode structure

All six core modules, eight advanced modules and seven operating modes remain represented:

- Core: Network Reconnaissance, Web Exploitation Research, Exploitation Lab, Wireless Arsenal, Android Malware Research and Advanced Threat Intelligence.
- Advanced: Vuln Engine, Password Audit, Traffic Lab, Linux Core, AI Security, Automation, Plugin Engine and Report Engine.
- Modes: RECON, RED TEAM, WIRELESS, ANDROID, FORENSICS, BLUE TEAM and LAB.

## Boundaries

- Scope and exact Companion host allowlist are both required for web active smoke checks and fixed scan jobs.
- The DAST module is not a vulnerability exploit framework. It does not extract SQL data, execute JavaScript, probe internal SSRF addresses, enumerate IDOR object IDs or read sensitive files.
- Metasploit can report readiness/session inventory and stop one selected lab session; it does not offer arbitrary interactive console access or exploit/module launch.
- Wi-Fi capture is passive metadata-only; no injection, deauthentication, handshake capture or packet payload export.
- NFC write is limited to one plain-text NDEF record on a writable user-owned tag. USB is standard descriptor read only.
- CAPE runs samples in an external, user-configured isolated VM; samples are never executed on the Android phone. Submission stays disabled until configured.
- Evidence uses local Ed25519 signatures and optional externally verified RFC 3161 timestamps. This does not automatically confer forensic certification, WORM immutability or legal admissibility.
- Unicode PDF rendering depends on WeasyPrint or Chromium/Chrome/Edge and a locally installed Myanmar Unicode font on the Companion host.

No credential theft, account takeover, online brute force, persistence, stealth/evasion, malware deployment outside a configured sandbox, wireless disruption or destructive testing is provided.

## Build and test

Expected Android build environment: Node.js 22.x, pnpm 9.12.0, JDK 17 and Android SDK Platform/Build Tools 36. The source archive does not include `node_modules` or a compiled APK.

```sh
corepack enable
corepack prepare pnpm@9.12.0 --activate
pnpm install
pnpm test:companion
pnpm audit:release
pnpm check
pnpm test
pnpm android:doctor
pnpm android:build:debug
```

A native development build is required for NFC/USB/Bluetooth module changes; Expo Go does not include this module.

## Companion configuration

Keep all secrets and integration settings on the Companion host. Review `.env.example` and the Myanmar build guide. Important optional settings include:

- `ENIGMA_EVIDENCE_KEY_DIR`, `ENIGMA_TSA_URL`, `ENIGMA_TSA_CA_FILE` for signed evidence and independent RFC 3161 timestamps.
- `ENIGMA_PDF_WEASYPRINT` for Unicode PDF via local WeasyPrint, or `ENIGMA_PDF_BROWSER` for Chromium/Chrome/Edge.
- `ENIGMA_CAPE_URL`, `ENIGMA_CAPE_API_TOKEN`, `ENIGMA_CAPE_SUBMIT_ENABLED=1` to use a self-hosted CAPE sandbox. Remote CAPE requires HTTPS and explicit remote opt-in.
- `ENIGMA_WIFI_CAPTURE_ENABLED=1`, `ENIGMA_WIFI_INTERFACE_ALLOWLIST`, `ENIGMA_WIFI_BSSID_ALLOWLIST` for bounded metadata-only monitor capture.

Start the Companion with only exact, owned/authorized hosts in `ENIGMA_ALLOWED_TARGETS`. Same-device Termux can use `http://127.0.0.1:8765`; remote Companion connections require HTTPS.

## Validation status

The Companion Node test suite passed 58/58, the release metadata audit passed 17/17, JavaScript syntax checks passed, and TypeScript/TSX syntax-only transpilation passed for 73 files with zero syntax diagnostics. A real WeasyPrint Unicode PDF was also generated and text-extracted earlier in the v1.3 baseline. Full TypeScript semantic checking is currently blocked by unavailable Expo, NativeWind and Node type dependencies. These source checks do not prove that an Android APK, physical device, Wi-Fi driver, USB device, NFC tag, CAPE VM, external TSA or host browser works. No Android APK/AAB is claimed as built, signed or Redmi K80 Pro device-validated. See `STATUS.md` and the device checklist for the exact remaining work.

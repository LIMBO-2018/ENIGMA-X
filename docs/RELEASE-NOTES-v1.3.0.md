# ENIGMA X v1.3.0 — Bounded Active Checks & Lab Integrations

This is an in-place update of the existing ENIGMA X project. It preserves the existing application ID, navigation, modules and seven operating modes.

## Implemented source changes

- Four-request, GET-only, unauthenticated web smoke checks with an exact domain allowlist, app-scope check and explicit confirmation. It checks for SQL error disclosure, inert XSS marker reflection, anonymous 2xx access and a non-existent path sentinel. SSRF remains a manual lab verification item; this is not a full exploit scanner.
- Metasploit readiness/session inventory plus a fixed cleanup action that terminates one explicitly selected numeric session when `ENIGMA_LAB_MODE=1`. No module launch, arbitrary console input, payload or interactive shell.
- Opt-in Linux Wi-Fi monitor-mode capture through tshark, limited to an exact interface and BSSID allowlist and 5–20 seconds. Output is restricted to timestamp, frame subtype and RSSI metadata; no packet body, saved capture file, injection or deauthentication.
- Android NFC text-only NDEF write to an existing writable NDEF tag after explicit in-app confirmation. NFC connect/write/close runs on a dedicated worker thread; timeout closes an active operation. No tag formatting, URI, command payload or payment-card operation.
- Android USB Host system permission request and read-only standard device/configuration descriptor fetch with SHA-256. No vendor-specific controls, HID reports, firmware writes or arbitrary USB transfers.
- Optional self-hosted CAPE Sandbox file submission/status adapter with token auth, evidence-directory containment, 25 MB limit, exact confirmation and remote HTTPS opt-in. CAPE executes the sample in its own analysis VM; do not enable until the sandbox is isolated and disposable.
- Ed25519 signatures on evidence journal records, public-key export/fingerprint, verification and optional RFC 3161 timestamp request verified with a configured CA bundle.
- Unicode PDF generation via a configured local WeasyPrint executable or Chromium/Chrome/Edge and locally installed Myanmar fonts; HTML remains available.

## Verification

The Companion Node suite is expected to cover fixed runner actions, safe web checks, CAPE mocked API behavior, signed evidence verification, PDF browser invocation and server routes. Mock tests are not proof that a real CAPE host, TSA, Wi-Fi adapter, NFC tag, USB device, browser font shaping or Android build works on a physical device.

## Explicit non-goals

No general-purpose Metasploit interactive console or exploit launch; no SQL data extraction, XSS script execution, SSRF internal-network/metadata probing, cross-account IDOR enumeration, arbitrary file read, Wi-Fi injection/deauth/handshake capture, arbitrary USB control, or automatic sample execution on the Android device.

## Release status

Source implementation candidate only. Android Gradle/Kotlin compilation, APK signing and Redmi K80 Pro physical-device validation remain open until completed on the user's machine/device.

## v1.3.0 validation update

- Companion test suite: **48/48 passed** after the final v1.3.0 source edits.
- `node --check` passed for all Companion and build-script JavaScript modules.
- TypeScript/TSX transpile-only syntax check: **50 files, 0 syntax diagnostics**. This does not replace semantic type-checking.
- A real Unicode PDF was generated through the local WeasyPrint renderer with Noto Sans Myanmar installed; `pdftotext` confirmed Myanmar Unicode code points in the PDF text layer. Visual shaping/page breaks must still be checked on the deployment host and phone PDF viewer.
- Full `tsc --noEmit` could not run because this workspace does not have installed project dependencies/types (`expo/types`, `nativewind/types`, `@types/node`, and `expo/tsconfig.base`).
- Actual Chromium headless execution in this build container did not complete; use the tested WeasyPrint renderer where installed or validate Edge/Chrome/Chromium on the target host.

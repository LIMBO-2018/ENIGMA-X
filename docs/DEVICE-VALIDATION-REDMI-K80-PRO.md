# Redmi K80 Pro — ENIGMA X v1.0.0 Device Validation

**Status: NOT RUN — requires the physical Redmi K80 Pro.** This checklist is deliberately left open until each item is executed on the device and evidence is recorded. A CI build or emulator result is not a substitute for physical-device verification.

## Record the device baseline

- [ ] Device model / model code:
- [ ] Android version and API level:
- [ ] HyperOS version/build:
- [ ] Android security patch:
- [ ] Installed APK version / versionCode / SHA-256:
- [ ] Root state: heuristic indicator only (`POSSIBLE` / `NOT_DETECTED`); never treat this as proof of usable root:
- [ ] Companion environment and version:

## Install and launch

- [ ] Install the CI `app-debug.apk` or a signed EAS preview APK.
- [ ] Confirm the package is `com.limbo.enigmax` and app version is `1.0.0`.
- [ ] Launch after a clean install and after an in-place upgrade from the previous test build.
- [ ] Check Dashboard, Arsenal, Research, Advanced Systems, Reports and Settings navigation.
- [ ] Rotate screen / background and resume; confirm state remains stable.
- [ ] Confirm no crash or ANR during 10-minute idle and normal navigation.

## Native Runtime / permissions

- [ ] Confirm manufacturer/model/API level/ABI values match Android Settings.
- [ ] Confirm BLE, NFC and USB Host feature flags match device feature support.
- [ ] Confirm Root status wording remains heuristic and does not grant root execution.
- [ ] Confirm no permission prompt appears until the BLE action is explicitly started.
- [ ] Deny BLE permissions and confirm scan fails closed with an understandable message.
- [ ] Grant BLE permissions and run one 5–15 second passive scan; verify names and raw MAC addresses are not returned.
- [ ] Revoke permissions in Android Settings and confirm the next scan reports permission denied.
- [ ] Confirm app does not request NFC payment, USB device control or Wi-Fi disruption permissions.

## Companion / research flows

- [ ] Start Companion on-device Termux or a separately controlled Linux/Kali host.
- [ ] Confirm missing/wrong token is rejected and valid token succeeds.
- [ ] Confirm local loopback HTTP works only for 127.0.0.1 / localhost; remote connections require TLS.
- [ ] Verify exact-host allowlist rejection for an unlisted target.
- [ ] Import a harmless sample HAR/OpenAPI/PCAP/log file and verify local analysis output.
- [ ] Confirm PCAP payload/body content is not exported in metadata-only analysis.
- [ ] Generate a PDF report and inspect it; record the expected current Latin-only limitation.
- [ ] Confirm AI is `NOT_CONFIGURED` unless explicitly configured on Companion; verify provider key never appears in app storage or bundle.
- [ ] Confirm Python plugin stays blocked unless exact hash and sandbox dependencies are present.

## Reliability / thermal / privacy

- [ ] Repeat 5 passive BLE scans with adequate cooling; record battery and thermal behavior.
- [ ] Run one authorized single-host Nmap lab scan and one constrained Nuclei lab scan only against an owned lab host.
- [ ] Verify cancellation and timeout behavior for a running job.
- [ ] Verify app behavior with Wi-Fi/mobile data disabled; local-only features should remain usable where supported.
- [ ] Verify no credentials, tokens, raw Bluetooth addresses or packet payloads are written to ordinary logs.
- [ ] Record crash logs and resolve all critical/high issues before release sign-off.

## Sign-off

- Tester:
- Date/time:
- Build SHA-256:
- Open defects:
- Result: NOT RUN / PASS WITH ISSUES / FAIL

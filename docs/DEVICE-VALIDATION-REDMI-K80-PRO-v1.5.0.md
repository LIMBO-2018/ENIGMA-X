# Redmi K80 Pro — v1.5.0 Device Validation

Status: **NOT RUN**.

- [ ] Record OS/HyperOS/API/ABI, build version `1.5.0`, versionCode `6` and APK SHA-256.
- [ ] Install and check all seven modes / all module screens.
- [ ] Recheck Companion auth and Nmap/Nuclei safe profiles.
- [ ] Test Nuclei JSONL evidence review and confirm secrets remain redacted.
- [ ] Import HAR/OpenAPI evidence; verify the new OpenAPI contract findings.
- [ ] Validate PCAPNG import on a user-owned sample capture and compare the TLS SNI/version output to Wireshark.
- [ ] Review SNI data before export; confirm no payload or credentials are exported.
- [ ] Check BLE/NFC/USB permissions, crash/ANR, battery and thermal behavior.
- [ ] Sign-off: NOT RUN / PASS WITH ISSUES / FAIL.

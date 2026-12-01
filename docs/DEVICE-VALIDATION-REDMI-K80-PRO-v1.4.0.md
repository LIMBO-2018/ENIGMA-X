# Redmi K80 Pro — v1.4.0 Device Validation

Status: **NOT RUN** until performed on the physical phone.

- [ ] Record Android API, HyperOS build, security patch, ABI and APK SHA-256.
- [ ] Install the debug APK; verify package `com.limbo.enigmax`, version 1.4.0, versionCode 5.
- [ ] Check all seven modes and all module screens; background/resume and idle stability.
- [ ] Verify Companion authenticated health, wrong token rejection, request-rate response and reconnect behavior.
- [ ] Test Nmap top-100 and top-1000 against a single owned lab host; verify scope rejection and cancellation.
- [ ] Import a harmless Nuclei JSONL file; verify query tokens and request/response bodies are absent from output.
- [ ] Review web security-header results against a local lab endpoint.
- [ ] Verify BLE/NFC/USB permission-denied and granted flows; do not assume hardware flags prove physical support.
- [ ] Record crash/ANR, battery and thermal behavior.
- [ ] Sign-off: NOT RUN / PASS WITH ISSUES / FAIL.

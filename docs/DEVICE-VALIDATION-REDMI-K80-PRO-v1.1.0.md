# Redmi K80 Pro — ENIGMA X v1.1.0 Device Validation Checklist

**Status: NOT RUN.** Complete this checklist only after producing a real custom Android build.

## Build identity
- [ ] App version `1.1.0`, Android versionCode `2`, package `com.limbo.enigmax`.
- [ ] Record APK SHA-256 and signing certificate fingerprint.
- [ ] Confirm Android API, HyperOS build, security patch and ABI on device.

## Native runtime and radio
- [ ] Device/ABI/Android API facts match Settings.
- [ ] Root indicator is explicitly labeled heuristic and does not grant execution.
- [ ] BLE permissions are requested only after starting passive observation.
- [ ] Denied/revoked BLE permission fails closed; granted scan runs and returns pseudonymous IDs only.
- [ ] NFC and USB are capability disclosures only; no unsupported actions appear as working.

## Companion
- [ ] Start Companion on Termux or a controlled Linux host; token authentication succeeds.
- [ ] Wrong token fails; loopback HTTP works only at 127.0.0.1/localhost; remote connections require TLS.
- [ ] Companion system profile reports platform, architecture, distro, UID and tool availability correctly.
- [ ] No-Root Companion reports nonzero UID; OS fingerprint is blocked.
- [ ] If using a dedicated rooted lab Companion, verify UID 0 independently and use one exact authorized host only.
- [ ] Exact target not allowlisted is rejected; wildcard/CIDR/URL is rejected.

## Research engines
- [ ] CT subdomain lookup requires exact app scope and Companion allowlist; note provider retrieval time.
- [ ] DNS record lookup records provider and retrieval time.
- [ ] CVE lookup uses a complete CPE 2.3 and output is manually validated.
- [ ] SearchSploit returns reference metadata only and local DB is updated.
- [ ] Imported Nmap XML, Android manifest, HAR/OpenAPI, PCAP/PCAPNG and logs are read only from configured folders.
- [ ] PCAPNG requires tshark; confirm output contains metadata only, not packet payload.
- [ ] APK static analysis never installs or executes the APK.

## Automation / reports / reliability
- [ ] Custom workflow accepts only 1–8 registered evidence steps and rejects `shell` or unknown actions.
- [ ] JSON share content reviewed for scope, IOC and audit data before sharing.
- [ ] PDF output is structurally valid; document Latin-only font limitation.
- [ ] App runs offline for local-only features; no crash/ANR during 10-minute normal use.
- [ ] Battery/thermal behavior checked during repeated BLE scans and evidence processing.
- [ ] No secrets, bearer tokens, raw Bluetooth addresses or packet payloads appear in ordinary logs.

Tester/date/build hash/open defects/result: NOT RUN / PASS WITH ISSUES / FAIL.

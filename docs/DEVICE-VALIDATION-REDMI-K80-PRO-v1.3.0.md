# Redmi K80 Pro — ENIGMA X v1.3.0 Device Validation

**Status: NOT RUN.** Complete after building a fresh native Android development APK. Do not treat a TypeScript or Companion test as device validation.

## Build identity
- [ ] Package `com.limbo.enigmax`
- [ ] App version `1.3.0`, Android versionCode `4`
- [ ] APK SHA-256 and signing certificate recorded
- [ ] Android / HyperOS build and security patch recorded

## App and Companion
- [ ] Clean install and in-place upgrade launch
- [ ] Dashboard, all seven modes, Arsenal, Research, Reports and Settings navigation
- [ ] Companion protocol v4 health/capabilities authenticated
- [ ] Unauthorized token rejected
- [ ] Scope/allowlist mismatch rejected

## NFC / USB / Bluetooth
- [ ] BLE passive observation works and permission denial fails closed
- [ ] Paired Bluetooth inventory requires Android 12+ Connect permission
- [ ] NFC read metadata from a test tag
- [ ] Write plain text to a spare writable NDEF tag; verify message on a second reader
- [ ] Confirm locked/read-only and non-NDEF tags are rejected without formatting
- [ ] Attach a harmless USB test device, accept Android permission dialog, read standard descriptors and SHA-256
- [ ] USB denial/timeout fails closed; no device command or write occurs

## Companion host-only integrations
- [ ] HTTPS and local-only Companion binding tested
- [ ] Nondestructive Web smoke checks tested only against an owned lab endpoint
- [ ] Metasploit status and selected-session cleanup tested in a disposable lab only
- [ ] Wi-Fi monitor metadata capture tested on one owned AP with an allowlisted BSSID and a compatible monitor-mode adapter; verify no payload/PCAP output
- [ ] CAPE submission tested with a harmless sample in a disposable, isolated analysis VM; confirm no uncontrolled egress
- [ ] RFC 3161 timestamp verified against the configured CA bundle; export public-key fingerprint independently
- [ ] Unicode PDF opens and Burmese glyph shaping is correct with installed host fonts

## Reliability and privacy
- [ ] Background/resume and 10-minute idle without crash/ANR
- [ ] Permission revocation behavior checked
- [ ] Sensitive tokens, Bluetooth raw addresses and packet payloads absent from ordinary logs
- [ ] Battery/thermal behavior recorded

Tester, date/time, APK SHA-256, open defects and PASS/WARN/FAIL must be recorded before release sign-off.

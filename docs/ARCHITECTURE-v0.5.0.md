# ENIGMA X v0.5.0 — Research Engines

This is an in-place upgrade from v0.4.0. Existing app identity, Expo Router navigation, scope manager, local store, execution console and authenticated Companion job API are retained.

## Research engine boundaries

| Engine | Input | Output | Boundary |
| --- | --- | --- | --- |
| HAR passive review | User-provided `.har` file under `ENIGMA_EVIDENCE_DIR` | Header, cookie-attribute and redirect observations | Offline; no HTTP request is made; header values and bodies are not emitted |
| OpenAPI review | User-provided OpenAPI JSON | Declared security coverage, unauthenticated-operation documentation gaps, object-authorization review points | Static specification review only; no endpoint requests |
| BLE observation | User tap + Android runtime permission | 5–15 sec low-power advertisement metadata | Native Android; no pairing/connection; per-scan salted device IDs; names and raw MAC addresses omitted |
| PCAP metadata | Classic `.pcap` under evidence directory | Link type, IPv4/IPv6 TCP/UDP flow counters, DNS questions | Offline; <=50 MB and <=100,000 packets; no payload export; no PCAPNG |
| Log correlation | User-provided `.log` or `.txt` | Repeated IPv4/domain indicators and frequency | Offline; raw log lines are not returned |
| IP reputation | One IP address | Optional AbuseIPDB v2 score with retrieval timestamp | Public IP only; key is stored on companion host; private/special-use IPs are skipped |

## Companion protocol v3

All routes require the bearer token. Research file routes accept only a relative path below a configured `ENIGMA_EVIDENCE_DIR`, enforce a suffix allowlist, reject symlink/path escapes, and cap file size at 50 MB.

- `POST /v1/research/har-review`
- `POST /v1/research/openapi-review`
- `POST /v1/research/pcap-analysis`
- `POST /v1/research/log-correlation`
- `POST /v1/research/threat-lookup`

The mobile app sends only the evidence path or IP and does not receive the underlying raw source file. Companion response summaries omit cookies, authorization header values, request bodies and log lines.

## BLE native module

`modules/enigma-runtime` adds `scanBlePassive(durationSeconds)`. The caller must first request Android runtime permissions after the user presses the observation control. The Kotlin implementation caps observation to 5–15 seconds, uses low-power scan settings, returns at most 60 pseudonymous observations and stops the scanner at completion. Each ID is salted per scan, so it is not intended as a persistent tracking identifier.

## Threat intelligence provider

The AbuseIPDB adapter uses API v2 `/check`, sends the key via the `Key` header, and requests a 30-day lookback. API keys are read only from `ENIGMA_ABUSEIPDB_API_KEY` on the Companion host; they must never be placed in `EXPO_PUBLIC_*` app config. Provider results are timestamped and labelled as signals, not verdicts.

## What is not implemented

No active SQL injection, XSS, SSRF, IDOR or directory traversal payload runner is bundled. Wi-Fi monitor mode, packet injection, deauthentication, NFC cloning/writing, USB HID injection, PCAPNG parsing, full TCP stream reconstruction, deep application protocol dissection, passive DNS history and a CVE feed are not part of v0.5.0.

## Validation

Run `pnpm test:companion`. This runs unit tests for the research engines, existing v0.4 tool adapters and authenticated Companion routes. Native Kotlin compilation and physical BLE scanning require an Android SDK build and device; these are not covered by Node tests.

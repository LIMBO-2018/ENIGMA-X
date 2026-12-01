# ENIGMA X v1.0.0 — Security Review Record

**Review type:** source/configuration review and automated local tests.  
**Overall disposition:** preliminary source review only; **not a penetration test, not an independent audit, and not a release approval**. Device build, physical testing and dependency audit remain outstanding.

## Controls present in source

| Area | Control found | Verification / limitation |
| --- | --- | --- |
| Companion authentication | Bearer token required for API routes; no-store responses | HTTP integration test covers missing token and valid token |
| Active targets | Exact host allowlist; single-host constrained Nmap/Nuclei profiles | Node tests cover allowlist rejection and fixed arguments; only run against authorized lab targets |
| Process execution | Fixed registered jobs; `spawn` with `shell:false`; bounded output/time/concurrency | Node runner tests; no general shell endpoint registered |
| APK intake | APK path confined below configured input directory; size limit; static JADX/APKTool only | Node integration test; APKs are not installed or executed |
| Evidence intake | Path containment, symlink checks, extension allowlist and size cap | Research-engine unit tests; only known supported file formats |
| PCAP | Classic PCAP metadata parsing; packet payload not exported | Fixture tests; PCAPNG/deep reassembly unsupported |
| BLE | Explicit user-started passive low-power scan; no pairing/connection; pseudonymous per-scan IDs | Source-level review only; Kotlin compile and Redmi test not run |
| Root detection | Read-only filesystem indicators, heuristic labels | Does not prove rooted/unrooted state or grant root access |
| AI provider | HTTPS-only server-side configuration; secret remains on Companion; bounded/redacted summary | Not live-tested; redaction covers common secret patterns only and is not a DLP guarantee |
| Python plugins | Strict manifest, exact SHA-256 trust entry, offline permission policy, bwrap/prlimit gate, bounded I/O | Inspection and block path tested; real sandbox execution not exercised on this host |
| PDF report | Local output directory, unique filename, exclusive file create, mode 0600, SHA-256 | PDF structure/write tested; Latin-only font; directory ownership and host permissions remain operator responsibility |
| Android transport | Cleartext disabled except localhost/127.0.0.1 companion | Config plugin source reviewed; generated Android manifest/network config not built in this environment |

## Manual release checks still required

- [ ] Build generated Android project and inspect merged manifest / exported components.
- [ ] Run dependency vulnerability audit and secret scan on the exact release commit.
- [ ] Review release signing, keystore custody and artifact provenance.
- [ ] Test Companion over TLS from a trusted private network; never expose it directly to the public internet.
- [ ] Review all high/critical findings and retest fixes.
- [ ] Complete `docs/DEVICE-VALIDATION-REDMI-K80-PRO.md`.
- [ ] Obtain independent security review before production deployment.

## Known limits / non-goals

No credential theft, account takeover, malware deployment, persistence, stealth/evasion, destructive payloads, Wi-Fi deauthentication/jamming, NFC payment-card cloning, USB HID injection, or arbitrary remote shell is exposed. Web security features in this release are passive/static evidence review; active web exploitation test engines are not implemented.

## Review result

**PRELIMINARY — NOT RELEASE-SIGNED.** No Android APK was compiled in the current development environment and no physical Redmi K80 Pro test was performed. Do not describe this source archive as a validated production APK.

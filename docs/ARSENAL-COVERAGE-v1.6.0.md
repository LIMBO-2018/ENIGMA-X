# ENIGMA X v1.6.0 — Arsenal Coverage Matrix

Status reflects the source implementation and its dependency boundary, not the appearance of a screen. Current registry: 48 entries.

## Registry totals

| Status | Count | Meaning |
|---|---:|---|
| AVAILABLE | 4 | Implemented local analysis without external tool requirement |
| READY TO CONFIGURE | 1 | Adapter exists but requires configuration |
| EXTERNAL INTEGRATION | 20 | Fixed integration exists; external binary/provider/runtime is required |
| LIMITED | 23 | Partial/metadata-only/static/manual behavior with explicit boundary |

## Core modules

| Module | Source implementation | Remaining validation / capability gap |
|---|---|---|
| Network Recon | Fixed TCP top-100/top-1000 Nmap profiles, light service detection, UID-0 OS fingerprint option, passive CT discovery, Nmap XML topology import | No unrestricted/UDP scan suite; verify real Nmap versions and real hosts; CT names require DNS/availability confirmation |
| Web Research | Four bounded unauthenticated GET canaries, security-header baseline, HAR/OpenAPI static review | SSRF callback/OAST and true two-account IDOR remain manual; no destructive extraction, file read or script execution |
| Exploitation Lab | SearchSploit reference search, NVD CPE lookup, Metasploit lab status/session listing/selected cleanup | No exploit/module launch or interactive shell; validate separate isolated lab installation |
| Wireless | BLE passive scan, paired-device inventory, allowlisted metadata-only monitor capture, NFC one-record text NDEF write, USB standard descriptor read, `iw` capability inspection | Device/hardware/driver tests remain; no injection, disruption, arbitrary tag writes or vendor USB commands |
| Android Malware | JADX/APKTool static analysis, manifest/permission review, static behavior indicators, optional configured CAPE submission/status | CAPE requires isolated external VM; real CAPE endpoint and device APK workflow not tested |
| Threat Intel | IOC/log correlation, CT/DNS/NVD lookups, optional AbuseIPDB | Live telemetry/hunting feeds remain external; provider keys and privacy controls require setup |

## Advanced modules

| Module | Source implementation | Remaining gap |
|---|---|---|
| Vuln Engine | Fixed safe Nuclei profile, JSONL result parser, NVD matching | Custom templates and broad scanning are not enabled; validate false positives manually |
| Password Audit | Offline strength heuristic and hash-format recognition | No password cracking or online login attempts |
| Traffic Lab | Classic PCAP metadata, PCAPNG/tshark protocol/flow/DNS/TLS SNI/version summary | No payload export/decryption; record-layer 0x0303 is labelled as TLS 1.2 / TLS 1.3 legacy metadata, not negotiated version; real tshark corpus and version matrix testing required |
| Linux Core | Companion OS/architecture/UID/tool discovery, fixed adapters | Debian rootfs not bundled; Termux/Kali runtime must be user-installed |
| AI Security | Redacted evidence summary to configured HTTPS provider | Provider, privacy and response quality require live configuration and review |
| Automation | Registered workflows and 1–8 step local evidence analyzer composer | No arbitrary shell or exploit workflow |
| Plugin Engine | Hash/manifest validation; bubblewrap/prlimit sandbox gate | Real host sandbox validation required; execution disabled when dependencies are missing |
| Report Engine | Local JSON, signed Ed25519 JSON envelope + verification, basic/Unicode PDF and HTML | Public-key fingerprint must be independently trusted; local time is not TSA time; PDF layout depends on host font/renderer |

## Seven operating modes

RECON, RED TEAM, WIRELESS, ANDROID, FORENSICS, BLUE TEAM and LAB remain registered. Their individual feature availability follows the capability statuses above; the mode labels do not imply complete feature parity with a commercial exploitation platform.

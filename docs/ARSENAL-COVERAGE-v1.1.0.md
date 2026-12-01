# ENIGMA X v1.1.0 — Advanced Arsenal Coverage

This document maps the requested Advanced Arsenal to the current source implementation. `INTEGRATED` means a bounded code path exists; it does not mean the external tool/provider is installed or the feature has passed physical-device testing.

## 1. Six Core Modules

| Module / requested capability | v1.1.0 source status | Actual behavior / boundary |
|---|---|---|
| **Network Reconnaissance** |||
| Nmap Advanced Scanning | INTEGRATED / LIMITED PROFILE | Single exact-host TCP connect profile, light version detection, top 100 TCP ports; not a full Nmap option surface |
| Service & Version Detection | INTEGRATED | Nmap light service/version probes; banner is not vulnerability proof |
| OS Fingerprinting | INTEGRATED / ROOT-GATED | Fixed Nmap `-O` profile for one exact allowlisted host; Companion process UID must be 0; no NSE/evasion/CIDR |
| Subdomain Enumeration | INTEGRATED / PASSIVE | crt.sh Certificate Transparency names; best-effort certificate names, not current DNS/live-host proof |
| Network Topology Mapping | INTEGRATED / EVIDENCE IMPORT | Nmap XML host/address/open-service summary and service distribution; no inferred routes and no interactive topology graph |
| **Web Exploitation Research** |||
| SQL Injection authorized exploitation | LIMITED / PASSIVE | OpenAPI parameter/schema names flag query/filter fields for manual review; no SQL payload or query is executed |
| XSS authorized exploitation | LIMITED / PASSIVE | OpenAPI schema names flag text/markup fields for output-encoding review; no browser injection is performed |
| SSRF Detection | LIMITED / PASSIVE | OpenAPI schema names flag URL/callback/webhook fields; no outbound request or callback is triggered |
| IDOR Testing | LIMITED / PASSIVE | Identifier-like path parameters are flagged for manual object-authorization review; no cross-account request is sent |
| Directory Traversal authorized exploitation | LIMITED / PASSIVE | File/path/template fields are flagged for canonicalization review; no traversal string or file read is attempted |
| API Security Testing | LIMITED / STATIC | OpenAPI security requirement review and HAR response/header evidence review; not live authenticated API testing |
| **Exploitation Lab** |||
| Metasploit Framework | INTEGRATED / READ-ONLY | Companion can query version, database status and list session metadata in explicitly enabled LAB MODE; no module launch or session interaction |
| Exploit-DB Integration | INTEGRATED / LOCAL REFERENCE | SearchSploit local metadata search; no exploit download, mirror or execution |
| CVE Intelligence | INTEGRATED / ONLINE | NVD API 2.0 CPE applicability query; full CPE 2.3 product/version required |
| Payload Analysis and authorized exploitation | LIMITED / STATIC | File SHA-256, magic format, entropy and bounded string-indicator analysis; no payload execution or delivery |
| Controlled Lab Exploitation | LIMITED | LAB MODE and explicit scope gates exist; exploit execution is not implemented |
| Session Management | LIMITED / READ-ONLY | Read-only session inventory only; no interactive shell or post-exploitation actions |
| **Wireless Arsenal** |||
| Wi-Fi Security authorized exploitation | LIMITED / UNSUPPORTED RADIO ACTIONS | No monitor-mode injection/deauthentication/jamming; compatible external adapters/drivers would need separate review |
| BLE Reconnaissance | LIMITED / PASSIVE | User-started short passive Android BLE advertisement observation in native module source; physical-device validation pending |
| Bluetooth Device authorized exploitation | LIMITED | No broad Bluetooth device-control/exploitation adapter |
| NFC Security Research | LIMITED | Hardware capability disclosure only; no payment-card or credential operations |
| USB Hardware Analysis and authorized exploitation | LIMITED | USB Host capability disclosure only; no HID injection or device control |
| Wireless Protocol Inspection | LIMITED | Offline PCAP/PCAPNG metadata parser is not an RF monitor-mode capture tool |
| **Android Malware Research** |||
| APK Reverse Engineering | INTEGRATED / STATIC | User-provided APK handed to Companion JADX/APKTool jobs; APK not installed or executed |
| JADX Integration | INTEGRATED | Fixed static decompilation action |
| APKTool Integration | INTEGRATED | Fixed static resource/manifest decode action |
| Manifest Analysis | INTEGRATED | Decoded AndroidManifest.xml package/SDK/components review |
| Permission Risk Detection | INTEGRATED | Static rules flag selected sensitive declared permissions and exported components; risk signal only |
| Malware Behavior Analysis | LIMITED / STATIC | JADX output code-pattern indicators; not dynamic sandbox observation or malware verdict |
| **Advanced Threat Intelligence** |||
| IOC Analysis | AVAILABLE / LOCAL | IOC normalization and validation |
| Threat Hunting | LIMITED / LOCAL | User-supplied logs and IOC correlation; no live telemetry agent |
| DNS Intelligence | INTEGRATED / ONLINE | Google Public DNS JSON A/AAAA/MX/NS/TXT/CAA/SOA lookups; not passive DNS history |
| IP Reputation | LIMITED / OPTIONAL | Existing server-side AbuseIPDB lookup when configured; private/reserved IPs are not submitted |
| Log Correlation | AVAILABLE / LOCAL | Local indicator frequency analysis; raw log lines are not returned |
| Incident Investigation | LIMITED | Local audit/IOC context; tamper-proof chain-of-custody is not implemented |

## 2. Advanced Modules

| Module | v1.1.0 implementation | Limits |
|---|---|---|
| Vuln Engine | Fixed Nuclei technology/misconfiguration profile; NVD CPE matching | Not arbitrary Nuclei templates/flags; NVD applicability needs analyst validation |
| Password Audit | Offline hash-format identification and password-strength heuristics | No cracking, recovery or online login attempts |
| Traffic Lab | Classic PCAP parser plus tshark-backed PCAPNG metadata analysis | Selected metadata only; no packet payload/content export |
| Linux Core | Companion reports Linux/Termux, architecture/ARM64, distro, UID, package manager and fixed tool paths | No Debian ARM64 rootfs is bundled; tool availability is not version/configuration proof |
| AI Security | Optional HTTPS provider for redacted evidence summaries | Must be configured server-side; AI output is advisory and not evidence |
| Automation | Three fixed workflows plus custom 1–8 step allowlisted local evidence-analysis composer | No arbitrary shell, active scan, exploit, or wireless actions |
| Plugin Engine | SHA-256 allowlist and bubblewrap/prlimit/Python execution gate | Sandbox execution must be independently verified on the user's Linux host |
| Report Engine | Local app JSON share plus Companion PDF evidence summary | Current PDF renderer is Latin-only; no signed bundle or raw evidence attachment pipeline |

## 3. Operating Modes

All seven modes remain defined in the existing app model and UI:

- RECON MODE — target discovery and scoped reconnaissance.
- RED TEAM MODE — authorized assessment workspace; active exploit adapters remain unavailable.
- WIRELESS MODE — passive observation and hardware disclosure; unsupported radio actions are not simulated.
- ANDROID MODE — APK/device static analysis and manifest review.
- FORENSICS MODE — local evidence review, hashes and analysis summaries; forensic chain-of-custody is not certified.
- BLUE TEAM MODE — IOC/log correlation and defensive triage.
- LAB MODE — explicit isolated-lab status gate and read-only Metasploit inventory; not an exploit launcher.

## 4. Security invariants

- App scope and Companion exact-host allowlist are independent gates for active Nmap/Nuclei jobs.
- OS fingerprinting additionally checks Companion process UID 0; Android root heuristics do not authorize the operation.
- No generic shell endpoint is exposed. Child processes use fixed executable paths/arguments with `shell: false`, bounded output and timeouts.
- Local evidence paths are restricted to configured evidence/APK/output directories.
- Malware and payload review is static. APKs and payload files are never executed by these analyzers.
- No credential theft, account takeover, online brute force, exploit deployment, persistence, stealth/evasion or destructive testing is provided.

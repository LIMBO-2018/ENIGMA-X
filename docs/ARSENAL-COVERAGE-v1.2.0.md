# ENIGMA X v1.2.0 — Advanced Arsenal Coverage

This is an in-place upgrade of the existing ENIGMA X project. `IMPLEMENTED` means a code path exists and is covered by local tests where stated; it does not mean external tools are installed or hardware/device behavior has been physically verified. `LIMITED` describes a bounded defensive, passive or metadata-only capability. `PLANNED` means no usable adapter exists.

## 1. Six Core Modules

| Module / requested capability | v1.2.0 status | Actual behavior and remaining boundary |
|---|---|---|
| **01. Network Reconnaissance** |||
| Nmap Advanced Scanning | LIMITED / EXTERNAL | Fixed single-host TCP connect scan, light service/version detection and top-100 TCP profile. Not the full Nmap option set. |
| Service & Version Detection | INTEGRATED / EXTERNAL | Nmap light probes through Companion; a banner is not proof of a vulnerability. |
| OS Fingerprinting | LIMITED / ROOT-GATED | Fixed single-host `-O` profile; requires Companion process UID 0 and both scope/allowlist gates. No NSE or evasion. |
| Subdomain Enumeration | INTEGRATED / PASSIVE | crt.sh CT search; certificate names are not proof of current DNS resolution or live services. |
| Network Topology Mapping | LIMITED / IMPORT | Nmap XML host/address/open-service topology evidence; interactive graph and route inference remain outstanding. |
| **02. Web Exploitation Research** |||
| SQL Injection authorized exploitation | LIMITED / PASSIVE | HAR/OpenAPI candidates for manual parameterization review. No SQL payload or query executes. |
| XSS authorized exploitation | LIMITED / PASSIVE | Static input/output-encoding review candidates. No script injection or browser execution. |
| SSRF Detection | LIMITED / PASSIVE | URL/callback/webhook input review. No outbound callback, metadata-service or internal-network probe. |
| IDOR Testing | LIMITED / PASSIVE | Identifier and authorization review candidates. No cross-account request or data access. |
| Directory Traversal authorized exploitation | LIMITED / PASSIVE | File/path/template normalization review. No traversal payload or file read. |
| API Security Testing | LIMITED / STATIC | OpenAPI security requirement and HAR header review. Live authenticated API testing is not implemented. |
| **03. Exploitation Lab** |||
| Metasploit Framework | LIMITED / READ-ONLY | Version, DB status and session metadata in explicitly enabled LAB MODE. No module launch or shell interaction. |
| Exploit-DB Integration | INTEGRATED / REFERENCE | Local SearchSploit reference metadata only. No exploit code download or execution. |
| CVE Intelligence | INTEGRATED / ONLINE | NVD API 2.0 CPE 2.3 applicability lookup; analyst must verify product build/configuration. |
| Payload Analysis and authorized exploitation | LIMITED / STATIC | SHA-256, file format, entropy and bounded string indicators. Files are not executed or delivered. |
| Controlled Lab Exploitation | LIMITED / LAB GATE | Explicit LAB MODE, exact-host allowlist and read-only Metasploit inventory are available. A verified exploit-execution adapter is not provided. |
| Session Management | LIMITED / READ-ONLY | Read-only session inventory only. No interactive session control or post-exploitation. |
| **04. Wireless Arsenal** |||
| Wi-Fi Security authorized exploitation | LIMITED / CAPABILITY ONLY | `iw list` on Companion can report driver-advertised interface modes/monitor capability. It does not activate monitor mode or capture/inject frames. |
| BLE Reconnaissance | LIMITED / NATIVE | User-started short passive advertisement observation with per-scan pseudonymous IDs. Physical-device validation pending. |
| Bluetooth Device authorized exploitation | LIMITED / INVENTORY | Read-only list of already-paired device type/bond state; names/raw addresses withheld. No connection, pairing or device control. |
| NFC Security Research | LIMITED / READ-ONLY | User-started NFC reader mode reports tag technology and NDEF record metadata. NDEF payload is withheld; no writing. |
| USB Hardware Analysis and authorized exploitation | LIMITED / INVENTORY | USB Host descriptor/interface inventory only; devices are not opened or controlled. |
| Wireless Protocol Inspection | LIMITED / OFFLINE | PCAP/PCAPNG metadata review plus Companion driver capability inventory; no live RF capture/deep RF dissection. |
| **05. Android Malware Research** |||
| APK Reverse Engineering | INTEGRATED / STATIC | User-supplied APK is analyzed by installed JADX/APKTool on Companion. APK is not installed or run. |
| JADX Integration | INTEGRATED / EXTERNAL | Fixed static decompilation job; tool and real APK tests remain host-dependent. |
| APKTool Integration | INTEGRATED / EXTERNAL | Fixed static decode job. Rebuilding/signing APKs is not enabled. |
| Manifest Analysis | INTEGRATED / STATIC | Package/SDK/permission/component/exported-setting review of decoded XML. |
| Permission Risk Detection | INTEGRATED / STATIC | Selected sensitive permissions and exported component rules. Risk signals require contextual review. |
| Malware Behavior Analysis | LIMITED / STATIC | JADX source-pattern indicators; no dynamic sandbox, runtime telemetry or malware verdict. |
| **06. Advanced Threat Intelligence** |||
| IOC Analysis | AVAILABLE / LOCAL | IOC normalization/validation and local evidence workflows. Provider confidence is not inferred. |
| Threat Hunting | LIMITED / LOCAL | User-supplied log/IOC correlation; no live endpoint telemetry connector. |
| DNS Intelligence | INTEGRATED / ONLINE | Timestamped Google Public DNS JSON records; not passive DNS history. |
| IP Reputation | LIMITED / OPTIONAL | AbuseIPDB when server-side key configured; private/reserved IPs are skipped. |
| Log Correlation | AVAILABLE / LOCAL | Local IP/domain frequency analysis; raw log lines are not returned. |
| Incident Investigation | LIMITED / FORENSICS | SHA-256 evidence registration, hash-linked local custody journal and re-verification of stored evidence bytes. Not signed or certified chain-of-custody. |

## 2. Eight Advanced Modules

| Module | v1.2.0 implementation | Remaining limitation |
|---|---|---|
| Vuln Engine | Fixed safe Nuclei technology/misconfiguration profile and NVD CPE matching | Custom template sets and broad scan profiles are not accepted; real binary/feed verification required. |
| Password Audit | Offline hash-format recognition and local password-strength heuristics | No cracking, recovery, credential stuffing or online login testing. |
| Traffic Lab | Classic PCAP metadata parser and tshark-backed PCAPNG metadata extraction | No raw packet payload export; tshark availability and version need host validation. |
| Linux Core | Authenticated Companion system profile, architecture/ARM64, distro, UID and fixed tool discovery | No Debian ARM64 rootfs bundled; user must install/manage Linux/Termux/Kali independently. |
| AI Security | Optional HTTPS provider for redacted evidence explanations | Requires server-side provider configuration; advisory only. |
| Automation | Registered workflows and custom 1–8 step local evidence analyzer | No arbitrary shell, active exploit, RF action or arbitrary URL step. |
| Plugin Engine | Python manifest/hash verification and bubblewrap/prlimit/network-isolated execution gate | Real sandbox execution still requires validation on the operator's Linux host. |
| Report Engine | JSON share, Latin-font PDF and UTF-8 HTML report with print-to-PDF workflow | Browser print uses installed system fonts; evidence attachments/signature bundle are not embedded. |

## 3. Operating Modes

- **RECON MODE:** scoped discovery, Nmap jobs, CT and DNS research.
- **RED TEAM MODE:** authorized assessment workspace; active exploit execution remains unavailable.
- **WIRELESS MODE:** passive BLE, paired-Bluetooth metadata, NFC tag metadata, USB descriptors and offline PCAP review.
- **ANDROID MODE:** static APK, JADX/APKTool, manifest and permission analysis.
- **FORENSICS MODE:** hash-linked evidence register/verify and local analysis; no certified chain-of-custody.
- **BLUE TEAM MODE:** IOC, log correlation, reputation and evidence-led triage.
- **LAB MODE:** exact allowlist and read-only Metasploit readiness/session inventory; not an exploit launcher.

## 4. Security Invariants

- App scope and Companion exact-host allowlist are independent gates for active Nmap/Nuclei jobs.
- OS fingerprinting additionally requires the Companion process itself to run as UID 0. Android Root heuristics do not grant this.
- Process execution uses fixed executable/argument profiles, `shell: false`, bounded timeouts and output caps.
- Imported evidence paths must remain below the configured evidence/output folders.
- APK/payload review is static; these analyzers never execute untrusted APKs or payloads.
- NFC/USB/Bluetooth actions expose metadata only; no pairing, tag writing, HID injection or device control exists.
- Evidence journal detects accidental or unsophisticated local changes by hash linkage and file re-hashing; it is not signed, WORM-backed or independently timestamped.
- No credential theft, account takeover, online brute force, exploit deployment, persistence, stealth/evasion or destructive testing is provided.

## 5. Release Verification

Companion Node test suite: **38/38 passed** in this work session. ZIP integrity and JavaScript syntax checks passed. Full TypeScript semantic checks, full Vitest, Kotlin/Gradle APK build, real Termux/Kali binary integration, and Redmi K80 Pro physical testing remain outstanding. See `STATUS.md` and `docs/DEVICE-VALIDATION-REDMI-K80-PRO-v1.2.0.md`.

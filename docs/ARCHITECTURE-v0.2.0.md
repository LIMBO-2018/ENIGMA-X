# ENIGMA X — v0.2.0 Architecture and Integration Roadmap

## Product constraint

This is an upgrade to the existing ENIGMA X v0.1.0 Expo Router / React Native / TypeScript project. It is not a new application. The application identity, navigation, current dashboard, local data store, scope engine, operating modes, and visual system are retained.

## Architecture selected

- **Hybrid / local-first:** local validation and offline review do not depend on a cloud server. Online providers are optional and must show source and retrieval time.
- **Root + No-Root:** the product model covers both device postures. Root is not inferred from Android model, OS version, or user preference. The current managed Expo build has no signed ENIGMA native runtime bridge, so root remains `NOT VERIFIED`.
- **Execution separation:** screens and local state do not invoke a shell, exploit, scanner, radio operation or downloaded plugin directly. Each execution integration must be a separately verified native or user-owned companion adapter.
- **Fail-closed scope:** any future active adapter must revalidate authorization, target, dates, exclusions, allowed method, rate limit and user approval on the execution side. A local scope record is not legal permission and is not tamper-proof.
- **Evidence first:** no scan progress, vulnerability counts, reputation status, malware verdict or exploit session is generated without a real source.

## Existing foundation retained

- Expo Router and current five-tab navigation.
- Seven operating modes.
- Fourteen existing module workspaces.
- AsyncStorage-backed local state and migrations.
- Scope editor and scope validation for IP, IPv6, CIDR, domain, URL/API, exclusions and time windows.
- IOC normalization/validation, local audit history, local report drafts and local job request history.
- Existing colors, shared UI primitives and application ID.

## v0.2.0 additions

1. A detailed capability registry that lists every requested feature across all six core and eight advanced modules.
2. A Capability Matrix screen with per-feature status, execution dependency, root requirement, and safety boundary.
3. Runtime disclosure that separates No-Root local features from the unverified Root bridge and native radio capabilities.
4. Offline Password Audit: local password-strength heuristics and hash-format recognition. Inputs are component state only; they are not written to AsyncStorage or sent to a provider. No cracking or recovery is provided.
5. Structured JSON report sharing through the native share sheet. This shares a JSON text payload; it is not a signed file export or a PDF generator.
6. Module detail pages now render the complete per-feature capability status instead of only a coarse summary.

## Module coverage

### Six core modules
- Network Reconnaissance: Nmap advanced scanning, service/version detection, OS fingerprinting, subdomain enumeration, topology mapping.
- Web Exploitation Research: authorized SQL injection and XSS testing, SSRF detection, IDOR testing, directory traversal testing, API security testing.
- Exploitation Lab: Metasploit, Exploit-DB, CVE intelligence, payload analysis, controlled lab exploitation, session management.
- Wireless Arsenal: Wi-Fi security, BLE reconnaissance, Bluetooth security assessment, NFC research, USB hardware analysis, wireless protocol inspection.
- Android Malware Research: APK reverse engineering, JADX, APKTool, manifest review, permission risk, malware behavior analysis.
- Advanced Threat Intelligence: IOC analysis, threat hunting, DNS intelligence, IP reputation, log correlation, incident investigation.

### Eight advanced modules
- Vulnerability Engine: Nuclei and CVE matching.
- Password Audit: hash-format audit and offline password-strength heuristics.
- Traffic Lab: PCAP analysis and protocol inspection.
- Linux Core: Debian ARM64 and Kali-compatible tool adapters.
- AI Security: vulnerability explanation.
- Automation Engine: custom security workflows.
- Plugin Engine: Python security modules with a future sandboxed adapter.
- Report Engine: JSON sharing and planned PDF generation.

## Adapter contract for future native work

A future native module named `EnigmaRuntime` may report:
- bridge version and Android API compatibility;
- root access as an explicit boolean result, or unknown;
- supported local feature IDs;
- radio capabilities as an explicit list;
- health and permission state for each adapter.

The bridge must not expose generic arbitrary shell execution to the UI. Each adapter should use a typed request model, a per-feature allowlist, scope revalidation, explicit user confirmation for active actions, cancellation, timeouts, structured evidence, and a redacted audit event. The current build only checks whether the bridge metadata exists; it does not execute these operations.

## Recommended implementation order

1. **Build foundation:** install dependencies, run TypeScript checks and Vitest, then build a debug Android artifact.
2. **No-Root local workspaces:** implement APK metadata/manifest import, PCAP import/parser, evidence timeline and JSON/PDF report pipeline with explicit file permissions.
3. **No-Root companion adapters:** connect user-owned Termux/Kali services over a local authenticated channel. Verify app identity, endpoint, version, health, target scope, and cancellation.
4. **Root-specific adapter:** add a separately reviewed Android native module. Verify root with an explicit native permission/check result. Root grants never override scope and authorization.
5. **Wireless native modules:** implement BLE/NFC/USB only where Android permission and hardware APIs allow. Wi-Fi monitor mode and packet injection require compatible external hardware/driver support and may remain unsupported on some devices.
6. **Online intelligence:** add provider configuration for NVD/CVE, DNS, IP reputation and Exploit-DB references. Store provider, timestamp, response ID and confidence.
7. **AI, automation and plugin sandbox:** only after data redaction, permission model, timeouts, signing and sandbox isolation are implemented.

## Safety boundaries

ENIGMA X is for authorized assessment, defensive analysis, forensics and isolated labs. This project does not add credential theft, account takeover, online brute force, phishing, stealth/evasion, persistence, malware deployment, destructive payloads, unauthorized wireless disruption, or exfiltration workflows.

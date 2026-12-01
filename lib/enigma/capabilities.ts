import { Platform } from "react-native";
import type { Status } from "./model";

export type Capability = {
  id: string;
  moduleSlug: string;
  name: string;
  status: Status;
  execution: "LOCAL" | "NATIVE BRIDGE" | "EXTERNAL COMPANION" | "ONLINE PROVIDER" | "PLANNED";
  requiresRoot: boolean;
  description: string;
  boundary: string;
  route?: "/password-audit";
};

const c = (
  id: string,
  moduleSlug: string,
  name: string,
  status: Status,
  execution: Capability["execution"],
  requiresRoot: boolean,
  description: string,
  boundary: string,
  route?: Capability["route"],
): Capability => ({ id, moduleSlug, name, status, execution, requiresRoot, description, boundary, route });

/**
 * Capability registry for every item requested in the ENIGMA X brief.
 * Status is an implementation claim, not a marketing label. Anything that
 * does not have a working local implementation or connected adapter stays
 * LIMITED, EXTERNAL INTEGRATION, or PLANNED.
 */
export const CAPABILITIES: Capability[] = [
  // 01 / Network Reconnaissance
  c("nmap-advanced", "network-recon", "Nmap Advanced Scanning", "EXTERNAL INTEGRATION", "EXTERNAL COMPANION", false, "Two fixed TCP connect profiles (top 100 and extended top 1000 TCP ports, with light version detection) can run against one exact host through the authenticated Companion.", "Requires an installed Nmap binary, an active app scope, explicit confirmation and the companion exact-host allowlist. No CIDR or wildcard request is accepted."),
  c("service-version", "network-recon", "Service & Version Detection", "EXTERNAL INTEGRATION", "EXTERNAL COMPANION", false, "Nmap -sV with the lightweight probe profile returns service/version evidence for discovered TCP ports.", "Results are limited to the selected TCP profile; a detected banner is not proof of a vulnerable product."),
  c("os-fingerprint", "network-recon", "OS Fingerprinting", "EXTERNAL INTEGRATION", "EXTERNAL COMPANION", true, "A fixed single-host Nmap -O profile is available through Companion when that process itself runs as UID 0; it uses no NSE scripts, evasion or CIDR ranges.", "Requires exact app scope, Companion allowlist, explicit confirmation and verified Companion UID 0. Android root heuristics alone do not satisfy this gate."),
  c("subdomain-enum", "network-recon", "Subdomain Enumeration", "EXTERNAL INTEGRATION", "ONLINE PROVIDER", false, "Passive Certificate Transparency lookup through crt.sh is connected and returns best-effort certificate names with retrieval time.", "The exact domain must be in both app scope and Companion allowlist. Certificate names do not prove current DNS resolution or host availability."),
  c("topology-map", "network-recon", "Network Topology Mapping", "EXTERNAL INTEGRATION", "EXTERNAL COMPANION", false, "Imported Nmap XML is parsed into host, address, open-port, service and service-distribution evidence. No scan is launched by the import action.", "Only topology present in the supplied Nmap XML is shown; missing routes or hosts are not inferred."),
  // 02 / Web Exploitation Research
  c("sql-injection", "web-research", "SQL Injection — Authorized Testing", "LIMITED", "EXTERNAL COMPANION", false, "A bounded four-request GET-only smoke test sends one single-quote canary and checks for known database error disclosure; it does not execute SQL logic, authenticate, extract data or modify records.", "Use an isolated lab or explicitly authorized targets; destructive data changes are excluded."),
  c("xss-testing", "web-research", "XSS — Authorized Testing", "LIMITED", "EXTERNAL COMPANION", false, "A bounded GET-only check looks for reflection of a random inert alphanumeric marker; it is not executable HTML/JavaScript and does not prove or exclude XSS.", "Test with inert markers in a controlled application; no credential capture or exfiltration."),
  c("ssrf-detection", "web-research", "SSRF Detection", "LIMITED", "EXTERNAL COMPANION", false, "OpenAPI review identifies URL-like inputs; SSRF status remains MANUAL LAB VERIFICATION REQUIRED because no internal-address probe or callback/OAST test is sent.", "Do not trigger requests to cloud metadata or third-party internal networks."),
  c("idor-testing", "web-research", "IDOR Testing", "LIMITED", "EXTERNAL COMPANION", false, "One unauthenticated GET checks whether the supplied exact endpoint responds anonymously. No cross-account object-pair test or identifier guessing is performed; true IDOR validation requires two approved test accounts and records.", "Use accounts and records created for the authorized test."),
  c("directory-traversal", "web-research", "Directory Traversal — Authorized Testing", "LIMITED", "EXTERNAL COMPANION", false, "A bounded GET-only request uses a random non-existent sentinel in one specified query parameter; no sensitive file path or file-read payload is attempted.", "No file read, write, or extraction against systems without explicit permission."),
  c("api-security", "web-research", "API Security Testing", "LIMITED", "LOCAL", false, "OpenAPI 3.x static review identifies missing documented security requirements and object-authorization review points.", "Respect scope paths, rate limits, excluded endpoints and data minimization."),
  // 03 / Exploitation Lab
  c("metasploit", "exploit-lab", "Metasploit Framework", "EXTERNAL INTEGRATION", "EXTERNAL COMPANION", false, "The Companion can query local msfconsole readiness/session inventory in LAB MODE and terminate one explicitly selected numeric session as a cleanup action.", "Only status/list and selected-session termination are exposed. Interactive console commands, exploit/module launch, payload generation/deployment and post-exploitation remain unavailable."),
  c("exploit-db", "exploit-lab", "Exploit-DB Integration", "EXTERNAL INTEGRATION", "EXTERNAL COMPANION", false, "SearchSploit can query the Companion host local Exploit-DB metadata database and returns reference metadata only.", "Requires SearchSploit and an updated local database. ENIGMA X does not download or execute referenced exploit code."),
  c("cve-intel", "exploit-lab", "CVE Intelligence", "EXTERNAL INTEGRATION", "ONLINE PROVIDER", false, "NVD CVE API 2.0 CPE applicability matching is connected for complete CPE 2.3 product/version identifiers.", "An applicability match is not a confirmed vulnerability; validate exact deployed build, configuration and vendor advisory."),
  c("payload-analysis", "exploit-lab", "Payload Analysis", "EXTERNAL INTEGRATION", "EXTERNAL COMPANION", false, "Read-only file hash, magic-byte format, entropy and bounded string-indicator analysis is available for evidence files.", "The file is never executed. No payload generation, deployment, persistence or destructive actions are provided."),
  c("controlled-lab", "exploit-lab", "Controlled Lab Exploitation", "LIMITED", "EXTERNAL COMPANION", false, "LAB MODE and exact host allowlists are available; Metasploit integration is limited to readiness, session inventory and stop/cleanup. No exploit execution adapter is provided.", "Use a dedicated isolated lab. No exploit launch, payload delivery, shell interaction or destructive action is exposed."),
  c("session-management", "exploit-lab", "Session Management", "LIMITED", "EXTERNAL COMPANION", false, "LAB MODE can list sessions and stop one explicitly selected session. No interactive shell or post-exploitation command channel is exposed.", "No remote shell interaction, post-exploitation commands, covert control or persistence."),
  // 04 / Wireless Arsenal
  c("wifi-security", "wireless", "Wi-Fi Security Assessment", "LIMITED", "EXTERNAL COMPANION", false, "An opt-in Companion Linux adapter can request monitor-mode metadata capture for one exact allowlisted interface/BSSID for 5–20 seconds; it exports only timestamp, frame subtype and RSSI fields. Driver/root/capture permissions remain host-dependent.", "No deauthentication, jamming, handshake collection, packet injection, payload/body capture or disruption is exposed. Capture is disabled by default and restricted by interface/BSSID allowlists."),
  c("ble-recon", "wireless", "BLE Reconnaissance", "LIMITED", "NATIVE BRIDGE", false, "An 8-second, user-started BLE advertisement observation is implemented in the native module source; APK/device validation is pending.", "No connection or pairing attempt is made automatically."),
  c("bluetooth-security", "wireless", "Bluetooth Device Security Assessment", "LIMITED", "NATIVE BRIDGE", false, "Read-only metadata inventory lists already-bonded devices using per-request pseudonymous IDs; it does not connect, pair or expose raw addresses/names.", "Requires Bluetooth Connect permission on Android 12+. Inspect only devices you own or have permission to assess."),
  c("nfc-research", "wireless", "NFC Security Research", "LIMITED", "NATIVE BRIDGE", false, "NFC reader mode exposes tag technology/NDEF metadata. An explicit confirmation can write one plain-text NDEF record to a writable user-owned tag; it does not format non-NDEF tags or write URI/command payloads.", "Requires NFC hardware and a rebuilt Android client. Writing replaces the current NDEF message on the selected tag; use only owned test tags. No payment-card data, credential interception or cloning."),
  c("usb-analysis", "wireless", "USB Hardware Analysis", "LIMITED", "NATIVE BRIDGE", false, "USB Host can request Android system permission and read only standard device/configuration descriptors for the selected connected device; it also returns a descriptor hash.", "Requires a compatible USB Host adapter and Android user approval. No vendor-specific transfers, HID injection, keystroke emulation, firmware writes, mass-storage writes or arbitrary device control."),
  c("wireless-protocols", "wireless", "Wireless Protocol Inspection", "LIMITED", "EXTERNAL COMPANION", false, "Offline PCAP/PCAPNG metadata review and read-only Linux wireless driver capability inspection are available; live RF capture and deep protocol dissection are not.", "Passive evidence only; no RF interference, injection, capture activation or evasion."),
  // 05 / Android Malware Research
  c("apk-reverse", "android-analysis", "APK Reverse Engineering", "LIMITED", "LOCAL", false, "A user-provided APK can be handed to the companion for static decompilation/resource decoding through JADX or APKTool.", "The file must be below the configured APK directory and <=150 MB. The APK is never installed or executed."),
  c("jadx", "android-analysis", "JADX Integration", "EXTERNAL INTEGRATION", "EXTERNAL COMPANION", false, "A fixed static decompilation job invokes the installed JADX binary through the authenticated companion.", "Requires ENIGMA_APK_DIR; output is a local directory. No APK execution or dynamic behavior claim."),
  c("apktool", "android-analysis", "APKTool Integration", "EXTERNAL INTEGRATION", "EXTERNAL COMPANION", false, "A fixed APKTool decode job extracts static resources and manifest data through the authenticated companion.", "Requires ENIGMA_APK_DIR; rebuilding and signing packages are not enabled."),
  c("manifest-analysis", "android-analysis", "Manifest Analysis", "EXTERNAL INTEGRATION", "EXTERNAL COMPANION", false, "APKTool-decoded AndroidManifest.xml is parsed for package, SDK, features, components and exported configuration.", "Binary AXML must be decoded first. Results describe declarations, not actual runtime behavior."),
  c("permission-risk", "android-analysis", "Permission Risk Detection", "EXTERNAL INTEGRATION", "EXTERNAL COMPANION", false, "Static manifest review flags selected sensitive permissions with a risk level and explanation.", "Permission declarations are risk signals, not proof of malware or abuse."),
  c("malware-behavior", "android-analysis", "Malware Behavior Analysis", "LIMITED", "EXTERNAL COMPANION", false, "JADX static behavior review is available, and samples can be explicitly submitted to a configured self-hosted CAPE Sandbox for dynamic execution in its analysis VM.", "CAPE submission requires a separately installed and isolated sandbox; ENIGMA does not execute the sample on the phone. The adapter is configurable but remains unverified against a live CAPE installation; any static or automated result is advisory, not a final malware verdict."),
  // 06 / Advanced Threat Intelligence
  c("ioc-analysis", "threat-intel", "IOC Analysis", "AVAILABLE", "LOCAL", false, "Local IOC format validation, normalization, source labeling and basic severity triage are implemented.", "No IP/domain reputation verdict is implied; confidence remains UNVERIFIED unless sourced."),
  c("threat-hunting", "threat-intel", "Threat Hunting", "LIMITED", "LOCAL", false, "Local log correlation extracts repeated IP/domain indicators from user-supplied evidence; no live telemetry connector exists.", "Requires user-provided logs or authorized telemetry."),
  c("dns-intel", "threat-intel", "DNS Intelligence", "EXTERNAL INTEGRATION", "ONLINE PROVIDER", false, "Timestamped Google Public DNS JSON lookups are connected for A, AAAA, MX, NS, TXT, CAA and SOA records.", "This is resolver output, not passive DNS history. Results vary by resolver, geography and cache state."),
  c("ip-reputation", "threat-intel", "IP Reputation", "LIMITED", "ONLINE PROVIDER", false, "Optional AbuseIPDB v2 lookup is available when a server-side key is configured; private/reserved IPs are never sent.", "Reputation must include provider, retrieval time and confidence."),
  c("log-correlation", "threat-intel", "Log Correlation", "AVAILABLE", "LOCAL", false, "Offline log correlation extracts and ranks repeated IPv4/domain indicators without returning raw log lines.", "Redact passwords, session tokens, personal data and secrets before import."),
  c("incident-investigation", "threat-intel", "Incident Investigation", "LIMITED", "EXTERNAL COMPANION", false, "Evidence registration signs each hash-linked record with a local Ed25519 key; verification checks the chain, signatures and source-file bytes. An optional RFC 3161 TSA can independently timestamp the latest chain hash.", "Keep the private signing key separate, preserve the public-key fingerprint independently, and retain TSA token-response evidence. This does not itself confer forensic certification, WORM immutability or legal admissibility."),
  // 07 / Vulnerability Engine
  c("nuclei", "vulnerability-engine", "Nuclei Integration", "EXTERNAL INTEGRATION", "EXTERNAL COMPANION", false, "A fixed Nuclei companion profile runs only tech/misconfiguration tags at info/low/medium severity with a rate limit of 3 and Interactsh disabled.", "Requires an exact allowlisted host and active app scope. Custom templates, CIDR ranges and arbitrary Nuclei flags are not accepted."),
  c("cve-matching", "vulnerability-engine", "CVE Matching", "EXTERNAL INTEGRATION", "ONLINE PROVIDER", false, "NVD API 2.0 CPE matching returns current CVE status, descriptions, references and available CVSS metadata.", "Use a complete CPE 2.3 identifier; applicability results require manual validation and are not proof of exploitability."),
  // 08 / Password Audit
  c("hash-audit", "password-audit", "Hash Format Auditing", "AVAILABLE", "LOCAL", false, "Offline hash-format identification is implemented; it does not crack or recover passwords.", "Never submit real account credentials or hashes from systems without permission.", "/password-audit"),
  c("password-strength", "password-audit", "Password Strength Analysis", "AVAILABLE", "LOCAL", false, "Local heuristic strength feedback is implemented and the input is not saved or transmitted.", "Use synthetic examples; heuristic scores are not a guarantee against guessing.", "/password-audit"),
  // 09 / Traffic Lab
  c("pcap-analysis", "traffic-lab", "PCAP Analysis", "EXTERNAL INTEGRATION", "EXTERNAL COMPANION", false, "Classic PCAP and tshark-backed PCAPNG analysis summarize protocols, flows, packet lengths, DNS questions and TLS SNI/handshake-version metadata when available.", "Requires tshark for PCAPNG. Selected metadata fields only; packet payloads and application content are not exported."),
  c("protocol-inspection", "traffic-lab", "Protocol Inspection", "LIMITED", "LOCAL", false, "Metadata-level TCP/UDP, DNS and selected TLS handshake fields (SNI and version) are available; decrypted traffic and application payload inspection are not available.", "Sensitive payloads, cookies and tokens must be redacted."),
  // 10 / Linux Core
  c("debian-arm64", "linux-core", "Debian ARM64 Environment", "EXTERNAL INTEGRATION", "EXTERNAL COMPANION", false, "No Debian rootfs or terminal runtime is packaged inside this app.", "Use a separately installed, user-controlled Linux environment."),
  c("kali-tools", "linux-core", "Kali-Compatible Tool Adapters", "EXTERNAL INTEGRATION", "EXTERNAL COMPANION", false, "Companion reports Termux/Linux/architecture/UID profile and discovers a fixed set of supported tool binaries, including Nmap, Nuclei, JADX, APKTool, SearchSploit and tshark.", "Binary presence is not version or runtime validation. Debian ARM64 is not bundled; use a separately installed and user-controlled environment."),
  // 11 / AI Security
  c("vuln-explain", "ai-security", "Vulnerability Explanation", "READY TO CONFIGURE", "ONLINE PROVIDER", false, "A server-side HTTPS OpenAI-compatible adapter explains a redacted finding summary after an explicit request; provider credentials remain on the companion.", "Do not upload secrets, customer data or private evidence without approval."),
  // 12 / Automation
  c("custom-workflows", "automation", "Custom Security Workflows", "LIMITED", "EXTERNAL COMPANION", false, "Three registered local-only workflows and a custom 1–8 step composer are executable using a fixed read-only evidence-analyzer allowlist.", "No arbitrary shell, exploit or wireless actions are accepted. Active actions require independent backend scope validation."),
  // 13 / Plugin Engine
  c("python-security", "plugin-manager", "Python Security Modules", "LIMITED", "EXTERNAL COMPANION", false, "Manifest and SHA-256 trust inspection are implemented; execution is disabled unless bubblewrap + prlimit + Python are available and the exact hash is allowlisted.", "Arbitrary downloaded code is never executed inside the app."),
  // 14 / Report Engine
  c("json-reports", "reports", "JSON Report Export", "LIMITED", "LOCAL", false, "A structured local JSON payload can be shared; the authenticated Companion can also return an Ed25519-signed JSON envelope with a public-key fingerprint and verification route. Companion also generates evidence-summary PDFs; raw-evidence attachments are not embedded.", "Signing requires a configured Companion evidence/key directory. Preserve the public-key fingerprint independently; local signedAt is not an independent timestamp. Exports contain only selected report data."),
  c("pdf-reports", "reports", "Professional PDF Reports", "EXTERNAL INTEGRATION", "EXTERNAL COMPANION", false, "Companion provides a basic Latin PDF route and a Unicode PDF route using configured local WeasyPrint or headless Chromium/Chrome/Edge plus system-installed Myanmar fonts and internally generated UTF-8 HTML.", "Unicode PDF requires ENIGMA_PDF_WEASYPRINT or ENIGMA_PDF_BROWSER and a correctly installed local Myanmar Unicode font (for example Noto Sans Myanmar or Pyidaungsu) on the Companion host. Glyph shaping needs validation on the deployment host; raw evidence is not embedded."),
];

export function getCapabilitiesForModule(moduleSlug: string): Capability[] {
  return CAPABILITIES.filter((capability) => capability.moduleSlug === moduleSlug);
}

export function countCapabilitiesByStatus() {
  return CAPABILITIES.reduce<Record<string, number>>((counts, capability) => {
    counts[capability.status] = (counts[capability.status] ?? 0) + 1;
    return counts;
  }, {});
}

/**
 * Lightweight dashboard summary. Detailed hardware/root values are loaded
 * asynchronously by the Native Runtime screen from the read-only bridge.
 */
export function getRuntimeProfile() {
  const android = Platform.OS === "android";
  const version = typeof Platform.Version === "string" || typeof Platform.Version === "number"
    ? String(Platform.Version)
    : "unknown";
  return {
    platform: Platform.OS.toUpperCase(),
    androidApi: android ? `API ${version}` : "Not Android",
    root: "LIVE CHECK REQUIRED",
    noRoot: android ? "LOCAL-ONLY FEATURES AVAILABLE" : "ANDROID DEVICE REQUIRED",
    nativeBridge: "OPEN RUNTIME MANAGER",
    wireless: "HARDWARE / PERMISSION CHECK REQUIRED",
    warning: "Open Native Runtime for read-only Android hardware, permission and root-indicator inspection. A root indicator is heuristic, not proof of usable root.",
  };
}

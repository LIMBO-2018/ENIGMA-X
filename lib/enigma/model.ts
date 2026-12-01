import { Platform } from "react-native";

export const COLORS = {
  ink: "#07110E",
  canvas: "#0A1512",
  panel: "#101F1A",
  panelRaised: "#142821",
  panelSoft: "#172E26",
  line: "#244238",
  lineBright: "#315C4B",
  text: "#EFF7F1",
  textMuted: "#9DB4A6",
  textDim: "#6E897A",
  emerald: "#9DFF4A",
  emeraldDeep: "#4D9E47",
  cyan: "#7EE8DF",
  amber: "#F6C85F",
  red: "#F07C70",
  blue: "#8DB7FF",
  white: "#FFFFFF",
  black: "#000000",
} as const;

export type Status =
  | "AVAILABLE"
  | "READY TO CONFIGURE"
  | "EXTERNAL INTEGRATION"
  | "LIMITED"
  | "UNSUPPORTED"
  | "PLANNED";

export type ModeId =
  | "recon"
  | "red-team"
  | "wireless"
  | "android"
  | "forensics"
  | "blue-team"
  | "lab";

export type ModuleGroup = "RECON" | "RESEARCH" | "LAB" | "DEFENSIVE" | "CORE";

export type ModuleDefinition = {
  slug: string;
  name: string;
  eyebrow: string;
  description: string;
  group: ModuleGroup;
  status: Status;
  statusNote: string;
  icon: string;
  accent: string;
  capabilities: string[];
  safeAlternative: string;
};

export type ModeDefinition = {
  id: ModeId;
  label: string;
  purpose: string;
  short: string;
  accent: string;
  modules: string[];
};

export type ScopeTargetType = "IP" | "CIDR" | "DOMAIN" | "URL" | "API" | "APK" | "DEVICE" | "LAB_ASSET";
export type ScopeStatus = "DRAFT" | "ACTIVE" | "EXPIRED" | "INVALID";

export type ScopeRecord = {
  assessmentId: string;
  owner: string;
  project: string;
  target: string;
  targetType: ScopeTargetType;
  authorization: string;
  authorizationRef: string;
  startsAt: string;
  expiresAt: string;
  allowedMethods: string[];
  prohibitedMethods: string[];
  rateLimit: string;
  excludedHosts: string[];
  excludedPaths: string[];
  excludedPorts: string[];
  excludedServices: string[];
  notes: string;
  status: ScopeStatus;
};

export type AuditEvent = {
  id: string;
  action: string;
  detail: string;
  time: string;
  tone: "neutral" | "success" | "warning";
};

export type IocRecord = {
  id: string;
  value: string;
  type: "IP" | "DOMAIN" | "URL" | "HASH" | "EMAIL" | "CERTIFICATE" | "NETWORK";
  normalized: string;
  source: string;
  confidence: "UNVERIFIED" | "LOW" | "MEDIUM" | "HIGH";
  severity: "LOW" | "MEDIUM" | "HIGH";
  createdAt: string;
};

export type JobStatus = "QUEUED" | "RUNNING" | "COMPLETED" | "FAILED" | "CANCELLED" | "TIMED OUT";

export type JobRecord = {
  id: string;
  kind: string;
  target: string;
  scopeId: string;
  status: JobStatus;
  requestedAt: string;
  startedAt?: string;
  completedAt?: string;
  error?: string;
  backendJobId?: string;
  resultSummary?: string;
  outputPath?: string;
};

export type ReportRecord = {
  id: string;
  title: string;
  kind: string;
  createdAt: string;
  status: "DRAFT" | "READY";
};

export type EnigmaState = {
  activeMode: ModeId;
  scope: ScopeRecord;
  audit: AuditEvent[];
  iocs: IocRecord[];
  reports: ReportRecord[];
  jobs: JobRecord[];
  hydrated: boolean;
};

export const MODES: ModeDefinition[] = [
  { id: "recon", label: "RECON MODE", purpose: "Authorized target discovery", short: "DISCOVER", accent: COLORS.cyan, modules: ["Network Recon", "DNS Intelligence", "Topology"] },
  { id: "red-team", label: "RED TEAM MODE", purpose: "Authorized security assessment", short: "ASSESS", accent: COLORS.red, modules: ["Web Research", "Vulnerability Engine", "Exploit Lab"] },
  { id: "wireless", label: "WIRELESS MODE", purpose: "Wireless security research", short: "OBSERVE", accent: COLORS.blue, modules: ["Wi-Fi", "BLE", "NFC / USB"] },
  { id: "android", label: "ANDROID MODE", purpose: "Application and device research", short: "INSPECT", accent: COLORS.emerald, modules: ["APK Import", "Manifest", "Permissions"] },
  { id: "forensics", label: "FORENSICS MODE", purpose: "Digital evidence and investigation", short: "PRESERVE", accent: COLORS.amber, modules: ["Evidence", "PCAP", "Timeline"] },
  { id: "blue-team", label: "BLUE TEAM MODE", purpose: "Defensive detection and response", short: "DEFEND", accent: COLORS.cyan, modules: ["Threat Hunting", "IOC Intake", "Incidents"] },
  { id: "lab", label: "LAB MODE", purpose: "Isolated security testing", short: "VALIDATE", accent: COLORS.emerald, modules: ["Lab Targets", "Safe Tests", "Sessions"] },
];

export const MODULES: ModuleDefinition[] = [
  { slug: "network-recon", name: "Network Reconnaissance", eyebrow: "01 / RECON", description: "Scope-first discovery workspace for authorized hosts, services, DNS and topology.", group: "RECON", status: "EXTERNAL INTEGRATION", statusNote: "Quick TCP top-100 and bounded extended top-1000 profiles are available through Companion; OS fingerprinting needs Companion UID 0. Passive CT results require DNS confirmation and topology uses imported Nmap XML.", icon: "radar", accent: COLORS.cyan, capabilities: ["Scope configuration", "Scan profile design", "Result schema ready"], safeAlternative: "Configure an authorized companion backend before any active scan." },
  { slug: "web-research", name: "Web Exploitation Research", eyebrow: "02 / WEB", description: "Evidence-led web security research from HAR captures and OpenAPI specifications.", group: "RESEARCH", status: "LIMITED", statusNote: "Bounded GET-only inert-canary checks and security-header baseline are available. SSRF callback validation and true two-account IDOR verification remain manual lab procedures.", icon: "language", accent: COLORS.red, capabilities: ["Target scope manager", "Evidence model", "Remediation notes"], safeAlternative: "Use a controlled lab application and document test markers." },
  { slug: "exploit-lab", name: "Exploitation Lab", eyebrow: "03 / LAB", description: "Controlled lab inventory and session overview without auto-execution.", group: "LAB", status: "READY TO CONFIGURE", statusNote: "SearchSploit references, NVD CPE lookup, and LAB-only Metasploit status/session cleanup are connected when local tools are configured. No exploit/module launcher or interactive shell.", icon: "science", accent: COLORS.red, capabilities: ["Lab target inventory", "Authorization gate", "Session audit model"], safeAlternative: "Connect a documented Kali / Metasploit companion environment." },
  { slug: "wireless", name: "Wireless Arsenal", eyebrow: "04 / RF", description: "Hardware-aware BLE observation with constrained Wi-Fi, NFC and USB support disclosure.", group: "RESEARCH", status: "LIMITED", statusNote: "BLE passive scan, paired-device inventory, NFC NDEF read/text-write, USB standard descriptor read, and allowlisted Wi-Fi metadata capture have separate hardware/permission requirements; device validation pending.", icon: "wifi", accent: COLORS.blue, capabilities: ["Capability disclosure", "Permission guidance", "Observation schema"], safeAlternative: "Use OS settings or a verified native companion for radio inspection." },
  { slug: "android-analysis", name: "Android Malware Research", eyebrow: "05 / APK", description: "User-provided package research entry point with safe static-analysis boundaries.", group: "RESEARCH", status: "LIMITED", statusNote: "JADX/APKTool static analysis, manifest/permission review, payload metadata, and optional isolated CAPE submission are connected; CAPE server and physical APK workflow require verification.", icon: "adb", accent: COLORS.emerald, capabilities: ["Import workflow", "Manifest review plan", "Permission risk model"], safeAlternative: "Analyze only user-provided APKs in an isolated environment." },
  { slug: "threat-intel", name: "Advanced Threat Intelligence", eyebrow: "06 / INTEL", description: "Normalize IOCs, correlate local logs and optionally enrich public IPs with a named provider.", group: "DEFENSIVE", status: "LIMITED", statusNote: "Local IOC/log analysis, DNS-over-HTTPS and optional AbuseIPDB public-IP lookup are connected. Live telemetry and advanced correlation feeds remain external.", icon: "travel-explore", accent: COLORS.cyan, capabilities: ["IOC normalization", "Severity triage", "Local investigation notes"], safeAlternative: "Add a provider only when its source and retrieval time can be shown." },
  { slug: "vulnerability-engine", name: "Vulnerability Engine", eyebrow: "07 / VULN", description: "Finding model and remediation workspace for verified assessment evidence.", group: "DEFENSIVE", status: "EXTERNAL INTEGRATION", statusNote: "Nuclei fixed profile and NVD CPE applicability lookup are connected through Companion", icon: "bug-report", accent: COLORS.amber, capabilities: ["Finding schema", "Severity classification", "Evidence references"], safeAlternative: "Import verified results from an authorized scanner and preserve source metadata." },
  { slug: "password-audit", name: "Password Audit", eyebrow: "08 / AUDIT", description: "Offline-only password-strength heuristics and hash-format identification; no cracking or online login attempts.", group: "DEFENSIVE", status: "AVAILABLE", statusNote: "Local heuristic strength and hash-format review available", icon: "password", accent: COLORS.amber, capabilities: ["Hash format identification", "Offline strength heuristics", "No credential storage"], safeAlternative: "Use synthetic test data; never submit real or reused credentials." },
  { slug: "traffic-lab", name: "Traffic Lab", eyebrow: "09 / PCAP", description: "Offline classic PCAP and PCAPNG metadata analysis for protocol distribution, network flows, DNS questions and bounded TLS handshake metadata.", group: "RESEARCH", status: "EXTERNAL INTEGRATION", statusNote: "Classic PCAP and tshark-backed PCAPNG metadata analysis summarize protocol, flow, DNS and bounded TLS handshake fields; payload extraction is excluded.", icon: "timeline", accent: COLORS.blue, capabilities: ["Import contract", "Flow schema", "Protocol distribution model"], safeAlternative: "Redact secrets before analysis and use a dedicated offline parser." },
  { slug: "linux-core", name: "Linux Core", eyebrow: "10 / CORE", description: "Compatibility layer for Termux, Kali and verified external execution paths.", group: "CORE", status: "READY TO CONFIGURE", statusNote: "Companion reports Linux/Termux/ARM64 posture and discovers fixed tool adapters. Debian rootfs is not bundled; tool availability is not proof of runtime compatibility.", icon: "terminal", accent: COLORS.textMuted, capabilities: ["Backend health model", "Tool path checks", "Version disclosure"], safeAlternative: "Configure a user-owned Termux or Kali backend explicitly." },
  { slug: "ai-security", name: "AI Security", eyebrow: "11 / AI", description: "Explain findings and concepts without inventing evidence or scan output.", group: "CORE", status: "READY TO CONFIGURE", statusNote: "Optional server-side HTTPS provider explains redacted evidence only. API key remains on the Companion host; result is advisory.", icon: "auto-awesome", accent: COLORS.cyan, capabilities: ["Finding explanation", "Remediation summaries", "Provider disclosure"], safeAlternative: "Use local notes when no AI provider is configured." },
  { slug: "automation", name: "Automation Engine", eyebrow: "12 / FLOW", description: "Registered, local-only workflows for web, network and log evidence triage.", group: "CORE", status: "LIMITED", statusNote: "Registered local evidence workflows and custom 1–8-step allowlisted analyzer chains are supported. No arbitrary command or exploit chain.", icon: "account-tree", accent: COLORS.emerald, capabilities: ["Workflow model", "Action approval gate", "Execution history"], safeAlternative: "Document the workflow manually until approved actions are registered." },
  { slug: "plugin-manager", name: "Plugin Engine", eyebrow: "13 / PLUGINS", description: "SHA-256-trusted offline Python plugin manifests with a host sandbox gate.", group: "CORE", status: "LIMITED", statusNote: "Execution requires a manifest, exact SHA-256 trust, Python, bubblewrap network isolation and prlimit; otherwise execution is blocked. Real host sandbox verification remains required.", icon: "extension", accent: COLORS.textMuted, capabilities: ["Manifest model", "Permission model", "Compatibility checks"], safeAlternative: "Only use reviewed plugins from a trusted source." },
  { slug: "reports", name: "Report Engine", eyebrow: "14 / REPORTS", description: "Evidence-backed local report drafts, JSON and Companion-generated PDF exports.", group: "CORE", status: "EXTERNAL INTEGRATION", statusNote: "Unicode PDF can use configured local WeasyPrint or Chromium/Chrome/Edge plus a Myanmar font; HTML remains fallback. Renderer and glyph layout need deployment-host validation.", icon: "description", accent: COLORS.emerald, capabilities: ["Local report drafts", "Structured JSON share", "PDF export via Companion"], safeAlternative: "Export only records backed by actual collected evidence." },
];

export function getMode(id: ModeId): ModeDefinition {
  return MODES.find((mode) => mode.id === id) ?? MODES[0];
}

export function getModule(slug: string): ModuleDefinition {
  return MODULES.find((module) => module.slug === slug) ?? MODULES[0];
}

export function nowLabel(): string {
  return new Intl.DateTimeFormat(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" }).format(new Date());
}

export function detectRuntime() {
  const platform = Platform.OS === "web" ? "EXPO WEB PREVIEW" : Platform.OS.toUpperCase();
  const version = typeof Platform.Version === "string" || typeof Platform.Version === "number" ? String(Platform.Version) : "n/a";
  const reactNativeVersion = Platform.constants?.reactNativeVersion;
  return {
    platform,
    version: Platform.OS === "android" ? `Android API ${version}` : `Runtime ${version}`,
    cpu: reactNativeVersion ? `RN ${reactNativeVersion.major}.${reactNativeVersion.minor}.${reactNativeVersion.patch}` : "Native ABI not exposed",
    root: "NOT VERIFIED",
    storage: "Managed by OS",
    radio: Platform.OS === "web" ? "Web APIs limited" : "Requires native capability check",
  };
}

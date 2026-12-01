import * as SecureStore from "expo-secure-store";

const SECURE_STORE_KEY = "enigma-x-companion-v1";
const MAX_RESPONSE_BYTES = 1024 * 1024;
const REQUEST_TIMEOUT_MS = 10_000;

export type CompanionConfig = {
  baseUrl: string;
  token: string;
};

export type CompanionHealth = {
  service: "enigma-companion";
  protocolVersion: 4;
  version: string;
  environment: "TERMUX" | "LINUX" | "OTHER";
  platform: string;
  architecture: string;
  nodeVersion: string;
  startedAt: string;
  timestamp: string;
};

export type CompanionTool = {
  id: string;
  available: boolean;
  path: string | null;
};

export type CompanionCapabilities = {
  service: "enigma-companion";
  protocolVersion: 4;
  evidenceDirectoryConfigured?: boolean;
  evidenceSigningConfigured?: boolean;
  independentTimestampConfigured?: boolean;
  unicodePdfBrowserConfigured?: boolean;
  unicodePdfRendererConfigured?: boolean;
  dynamicSandbox?: { provider: string; configured: boolean; submissionEnabled: boolean };
  wirelessCapture?: { enabled: boolean; interfaceAllowlistConfigured: boolean; bssidAllowlistConfigured: boolean; metadataOnly: boolean };
  threatProviders?: { abuseIpDb?: boolean; nvdApiKey?: boolean; certificateTransparency?: boolean; googleDnsJson?: boolean };
  system?: { platform: string; architecture: string; isArm64: boolean; isLinux: boolean; isTermux: boolean; distro: string; uid: number | null; elevated: boolean; elevatedCheck: string; packageManager: string; checkedAt: string };
  tools: CompanionTool[];
  execution: "SAFE_ALLOWLISTED_JOBS";
  allowedTargets: string[];
  apkDirectoryConfigured: boolean;
  labModeEnabled: boolean;
  maxActiveJobs: number;
  actions: string[];
  safety: string;
};

export type CompanionCheckResult = {
  health: CompanionHealth;
  capabilities: CompanionCapabilities;
};

export type CompanionAction =
  | { type: "nmap_safe_scan"; target: string; confirmation: "I AM AUTHORIZED" }
  | { type: "nmap_extended_safe_scan"; target: string; confirmation: "I AM AUTHORIZED" }
  | { type: "nmap_os_fingerprint"; target: string; confirmation: "I AM AUTHORIZED" }
  | { type: "nuclei_safe_scan"; target: string; confirmation: "I AM AUTHORIZED" }
  | { type: "apk_jadx"; apkPath: string; confirmation: "STATIC ANALYSIS ONLY" }
  | { type: "apk_apktool"; apkPath: string; confirmation: "STATIC ANALYSIS ONLY" }
  | { type: "metasploit_lab_status"; confirmation: "ISOLATED LAB" }
  | { type: "metasploit_lab_stop_session"; sessionId: string; confirmation: "STOP LAB SESSION" }
  | { type: "wifi_monitor_metadata_capture"; interface: string; bssid: string; durationSeconds: number; confirmation: "I OWN THIS WLAN" };

export type CompanionJobStatus = "QUEUED" | "RUNNING" | "COMPLETED" | "FAILED" | "CANCELLED" | "TIMED OUT";

export type CompanionJob = {
  id: string;
  kind: string;
  target: string;
  summaryLabel: string;
  status: CompanionJobStatus;
  requestedAt: string;
  startedAt: string | null;
  completedAt: string | null;
  exitCode: number | null;
  output: string;
  outputPath: string | null;
  error: string | null;
  truncated: boolean;
};

export function normalizeCompanionBaseUrl(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    throw new Error("Enter a valid URL, for example http://127.0.0.1:8765");
  }

  const hostname = url.hostname.toLowerCase();
  const loopback = hostname === "127.0.0.1" || hostname === "localhost";
  if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) {
    throw new Error("Use HTTPS for remote hosts. Plain HTTP is allowed only for localhost loopback.");
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error("Do not put credentials, query strings or fragments in the companion URL.");
  }
  if (url.pathname !== "/") {
    throw new Error("The companion URL must point to the server origin without a path.");
  }
  return url.origin;
}

export function validateCompanionToken(token: string): string {
  const normalized = token.trim();
  if (normalized.length < 32 || normalized.length > 256) {
    throw new Error("The companion token must contain 32–256 characters.");
  }
  if (/\s/.test(normalized)) {
    throw new Error("The companion token cannot contain whitespace.");
  }
  return normalized;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseHealth(value: unknown): CompanionHealth {
  if (!isRecord(value)
    || value.service !== "enigma-companion"
    || value.protocolVersion !== 4
    || typeof value.version !== "string"
    || !["TERMUX", "LINUX", "OTHER"].includes(String(value.environment))
    || typeof value.platform !== "string"
    || typeof value.architecture !== "string"
    || typeof value.nodeVersion !== "string"
    || typeof value.startedAt !== "string"
    || typeof value.timestamp !== "string") {
    throw new Error("The endpoint did not return a compatible ENIGMA Companion health response (protocol v4).");
  }
  return value as unknown as CompanionHealth;
}

function parseCapabilities(value: unknown): CompanionCapabilities {
  if (!isRecord(value) || value.service !== "enigma-companion" || value.protocolVersion !== 4 || !Array.isArray(value.tools)) {
    throw new Error("The companion capability response is invalid or too old. Update the Companion to v1.6.0 or newer.");
  }
  const tools = value.tools.map((item): CompanionTool => {
    if (!isRecord(item) || typeof item.id !== "string" || typeof item.available !== "boolean" || !(typeof item.path === "string" || item.path === null)) {
      throw new Error("The companion returned a malformed tool entry.");
    }
    return { id: item.id, available: item.available, path: item.path };
  });
  if (value.execution !== "SAFE_ALLOWLISTED_JOBS"
    || !Array.isArray(value.allowedTargets)
    || !value.allowedTargets.every((item) => typeof item === "string")
    || typeof value.apkDirectoryConfigured !== "boolean"
    || typeof value.labModeEnabled !== "boolean"
    || typeof value.maxActiveJobs !== "number"
    || !Array.isArray(value.actions)
    || typeof value.safety !== "string") {
    throw new Error("The companion execution capability response is incomplete.");
  }
  const threatProviders = isRecord(value.threatProviders)
    && typeof value.threatProviders.abuseIpDb === "boolean"
    && typeof value.threatProviders.nvdApiKey === "boolean"
    && typeof value.threatProviders.certificateTransparency === "boolean"
    && typeof value.threatProviders.googleDnsJson === "boolean"
    ? {
      abuseIpDb: value.threatProviders.abuseIpDb,
      nvdApiKey: value.threatProviders.nvdApiKey,
      certificateTransparency: value.threatProviders.certificateTransparency,
      googleDnsJson: value.threatProviders.googleDnsJson,
    }
    : undefined;
  const sys = value.system;
  const system = isRecord(sys)
    && typeof sys.platform === "string"
    && typeof sys.architecture === "string"
    && typeof sys.isArm64 === "boolean"
    && typeof sys.isLinux === "boolean"
    && typeof sys.isTermux === "boolean"
    && typeof sys.distro === "string"
    && (typeof sys.uid === "number" || sys.uid === null)
    && typeof sys.elevated === "boolean"
    && typeof sys.elevatedCheck === "string"
    && typeof sys.packageManager === "string"
    && typeof sys.checkedAt === "string"
    ? {
      platform: sys.platform, architecture: sys.architecture, isArm64: sys.isArm64,
      isLinux: sys.isLinux, isTermux: sys.isTermux, distro: sys.distro,
      uid: sys.uid, elevated: sys.elevated, elevatedCheck: sys.elevatedCheck,
      packageManager: sys.packageManager, checkedAt: sys.checkedAt,
    }
    : undefined;
  return {
    service: "enigma-companion",
    protocolVersion: 4,
    ...(typeof value.evidenceDirectoryConfigured === "boolean" ? { evidenceDirectoryConfigured: value.evidenceDirectoryConfigured } : {}),
    ...(typeof value.evidenceSigningConfigured === "boolean" ? { evidenceSigningConfigured: value.evidenceSigningConfigured } : {}),
    ...(typeof value.independentTimestampConfigured === "boolean" ? { independentTimestampConfigured: value.independentTimestampConfigured } : {}),
    ...(typeof value.unicodePdfBrowserConfigured === "boolean" ? { unicodePdfBrowserConfigured: value.unicodePdfBrowserConfigured } : {}),
    ...(typeof value.unicodePdfRendererConfigured === "boolean" ? { unicodePdfRendererConfigured: value.unicodePdfRendererConfigured } : {}),
    ...(isRecord(value.dynamicSandbox) && typeof value.dynamicSandbox.provider === "string" && typeof value.dynamicSandbox.configured === "boolean" && typeof value.dynamicSandbox.submissionEnabled === "boolean" ? { dynamicSandbox: { provider: value.dynamicSandbox.provider, configured: value.dynamicSandbox.configured, submissionEnabled: value.dynamicSandbox.submissionEnabled } } : {}),
    ...(isRecord(value.wirelessCapture) && typeof value.wirelessCapture.enabled === "boolean" && typeof value.wirelessCapture.interfaceAllowlistConfigured === "boolean" && typeof value.wirelessCapture.bssidAllowlistConfigured === "boolean" && typeof value.wirelessCapture.metadataOnly === "boolean" ? { wirelessCapture: { enabled: value.wirelessCapture.enabled, interfaceAllowlistConfigured: value.wirelessCapture.interfaceAllowlistConfigured, bssidAllowlistConfigured: value.wirelessCapture.bssidAllowlistConfigured, metadataOnly: value.wirelessCapture.metadataOnly } } : {}),
    ...(threatProviders ? { threatProviders } : {}),
    ...(system ? { system } : {}),
    tools,
    execution: "SAFE_ALLOWLISTED_JOBS",
    allowedTargets: value.allowedTargets as string[],
    apkDirectoryConfigured: value.apkDirectoryConfigured,
    labModeEnabled: value.labModeEnabled,
    maxActiveJobs: value.maxActiveJobs,
    actions: value.actions as string[],
    safety: value.safety,
  };
}

function parseJob(value: unknown): CompanionJob {
  if (!isRecord(value)
    || typeof value.id !== "string"
    || typeof value.kind !== "string"
    || typeof value.target !== "string"
    || typeof value.summaryLabel !== "string"
    || !["QUEUED", "RUNNING", "COMPLETED", "FAILED", "CANCELLED", "TIMED OUT"].includes(String(value.status))
    || typeof value.requestedAt !== "string"
    || !(typeof value.startedAt === "string" || value.startedAt === null)
    || !(typeof value.completedAt === "string" || value.completedAt === null)
    || !(typeof value.exitCode === "number" || value.exitCode === null)
    || typeof value.output !== "string"
    || !(typeof value.outputPath === "string" || value.outputPath === null)
    || !(typeof value.error === "string" || value.error === null)
    || typeof value.truncated !== "boolean") {
    throw new Error("The companion returned an invalid job record.");
  }
  return value as unknown as CompanionJob;
}

async function requestJson<T>(
  config: CompanionConfig,
  method: "GET" | "POST" | "DELETE",
  route: string,
  parser: (value: unknown) => T,
  body?: unknown,
): Promise<T> {
  const baseUrl = normalizeCompanionBaseUrl(config.baseUrl);
  const token = validateCompanionToken(config.token);
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const response = await fetch(`${baseUrl}${route}`, {
      method,
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token}`,
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      redirect: "error",
      signal: controller.signal,
    });
    const declaredLength = Number(response.headers.get("content-length") ?? 0);
    if (declaredLength > MAX_RESPONSE_BYTES) throw new Error("Companion response exceeded the size limit.");
    const text = await response.text();
    if (text.length > MAX_RESPONSE_BYTES) throw new Error("Companion response exceeded the size limit.");
    let parsed: unknown;
    try { parsed = JSON.parse(text); } catch { throw new Error("Companion returned invalid JSON."); }
    if (!response.ok) {
      const detail = isRecord(parsed) && typeof parsed.error === "string" ? parsed.error : `HTTP ${response.status}`;
      throw new Error(detail);
    }
    return parser(parsed);
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw new Error("Companion request timed out.");
    throw error;
  } finally {
    clearTimeout(timeout);
  }
}

export async function checkCompanion(config: CompanionConfig): Promise<CompanionCheckResult> {
  const health = await requestJson(config, "GET", "/v1/health", parseHealth);
  const capabilities = await requestJson(config, "GET", "/v1/capabilities", parseCapabilities);
  return { health, capabilities };
}

export async function submitCompanionJob(config: CompanionConfig, action: CompanionAction): Promise<CompanionJob> {
  return requestJson(config, "POST", "/v1/jobs", (value) => {
    if (!isRecord(value)) throw new Error("Companion did not return a job.");
    return parseJob(value.job);
  }, action);
}

export async function getCompanionJob(config: CompanionConfig, id: string): Promise<CompanionJob> {
  if (!/^[a-f0-9]{16,64}$/i.test(id)) throw new Error("Invalid companion job ID.");
  return requestJson(config, "GET", `/v1/jobs/${id}`, (value) => {
    if (!isRecord(value)) throw new Error("Companion did not return a job.");
    return parseJob(value.job);
  });
}

export async function cancelCompanionJob(config: CompanionConfig, id: string): Promise<CompanionJob> {
  if (!/^[a-f0-9]{16,64}$/i.test(id)) throw new Error("Invalid companion job ID.");
  return requestJson(config, "DELETE", `/v1/jobs/${id}`, (value) => {
    if (!isRecord(value)) throw new Error("Companion did not return a job.");
    return parseJob(value.job);
  });
}

export type ResearchAction = "har-review" | "openapi-review" | "pcap-analysis" | "log-correlation" | "threat-lookup" | "topology-review" | "manifest-review" | "payload-analysis" | "jadx-behavior-review" | "subdomain-enum" | "dns-intelligence" | "cve-matching" | "exploitdb-search" | "wireless-capabilities" | "evidence-register" | "evidence-verify" | "evidence-public-key" | "evidence-timestamp" | "web-safe-assessment" | "nuclei-results";
export type ResearchBody = { evidencePath: string; caseId?: string; source?: string; collectedBy?: string; notes?: string } | { analysisPath: string } | { ip: string } | { domain: string } | { cpe: string } | { query: string } | { url: string; parameter: string; confirmation: "I AM AUTHORIZED" } | Record<string, never>;

export async function runCompanionResearch(config: CompanionConfig, action: ResearchAction, body: ResearchBody): Promise<Record<string, unknown>> {
  const result = await requestJson(config, "POST", `/v1/research/${action}`, (value) => {
    if (!isRecord(value) || !isRecord(value.result)) throw new Error("Companion returned an invalid research result.");
    return value.result;
  }, body);
  return result;
}

export type AdvancedAction = "automation/run" | "automation/custom-run" | "ai/explain" | "reports/pdf" | "reports/pdf-unicode" | "reports/html" | "reports/json-signed" | "reports/json-verify" | "plugins/inspect" | "plugins/run" | "malware-sandbox/submit" | "malware-sandbox/status";

export async function runCompanionAdvanced(config: CompanionConfig, action: AdvancedAction, body: Record<string, unknown>): Promise<Record<string, unknown>> {
  return requestJson(config, "POST", `/v1/${action}`, (value) => {
    if (!isRecord(value) || !isRecord(value.result)) throw new Error("Companion returned an invalid advanced-system response.");
    return value.result;
  }, body);
}

export async function getCompanionWorkflowList(config: CompanionConfig): Promise<Array<Record<string, unknown>>> {
  return requestJson(config, "GET", "/v1/automation/workflows", (value) => {
    if (!isRecord(value) || !Array.isArray(value.workflows)) throw new Error("Companion workflow registry response is invalid.");
    return value.workflows.filter(isRecord);
  });
}

export async function saveCompanionConfig(config: CompanionConfig): Promise<void> {
  const normalized = {
    baseUrl: normalizeCompanionBaseUrl(config.baseUrl),
    token: validateCompanionToken(config.token),
  };
  if (!(await SecureStore.isAvailableAsync())) throw new Error("Secure storage is unavailable on this device.");
  await SecureStore.setItemAsync(SECURE_STORE_KEY, JSON.stringify(normalized));
}

export async function loadCompanionConfig(): Promise<CompanionConfig | null> {
  if (!(await SecureStore.isAvailableAsync())) return null;
  const raw = await SecureStore.getItemAsync(SECURE_STORE_KEY);
  if (!raw) return null;
  try {
    const value = JSON.parse(raw) as Partial<CompanionConfig>;
    if (typeof value.baseUrl !== "string" || typeof value.token !== "string") return null;
    return {
      baseUrl: normalizeCompanionBaseUrl(value.baseUrl),
      token: validateCompanionToken(value.token),
    };
  } catch {
    return null;
  }
}

export async function clearCompanionConfig(): Promise<void> {
  await SecureStore.deleteItemAsync(SECURE_STORE_KEY);
}

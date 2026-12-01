import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdir, realpath, stat } from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";

export const EXECUTION_PROTOCOL_VERSION = 4;
export const MAX_OUTPUT_BYTES = 512 * 1024;
export const MAX_ACTIVE_JOBS = 2;

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const ALLOWED_CONFIRMATIONS = {
  nmap_safe_scan: "I AM AUTHORIZED",
  nmap_extended_safe_scan: "I AM AUTHORIZED",
  nmap_os_fingerprint: "I AM AUTHORIZED",
  nuclei_safe_scan: "I AM AUTHORIZED",
  apk_jadx: "STATIC ANALYSIS ONLY",
  apk_apktool: "STATIC ANALYSIS ONLY",
  metasploit_lab_status: "ISOLATED LAB",
  metasploit_lab_stop_session: "STOP LAB SESSION",
  wifi_monitor_metadata_capture: "I OWN THIS WLAN",
};

export function normalizeHostTarget(raw) {
  if (typeof raw !== "string") throw new Error("Target must be a hostname or IP address.");
  const target = raw.trim().toLowerCase().replace(/\.$/, "");
  if (!target || target.length > 253 || /[\s\/*?#@]/.test(target) || target.includes("..") || target.includes("://")) {
    throw new Error("Use one exact hostname or IP address; URLs, paths, wildcards and CIDR ranges are not accepted.");
  }
  if (net.isIP(target) || target === "localhost" || DOMAIN_RE.test(target)) return target;
  throw new Error("Target is not a valid exact hostname, IPv4 or IPv6 address.");
}

export function parseAllowedTargets(raw = process.env.ENIGMA_ALLOWED_TARGETS || "") {
  return new Set(raw.split(/[;,\n]/).map((item) => item.trim()).filter(Boolean).map(normalizeHostTarget));
}

export function assertTargetAllowed(raw, allowedTargets) {
  const target = normalizeHostTarget(raw);
  if (!allowedTargets.has(target)) {
    throw new Error("Target is not in the companion's exact ENIGMA_ALLOWED_TARGETS allowlist.");
  }
  return target;
}

function requireTool(toolPaths, id) {
  const binary = toolPaths?.[id];
  if (typeof binary !== "string" || !binary) throw new Error(`${id} was not found on the companion PATH.`);
  return binary;
}

function requireConfirmation(request, expected) {
  if (request.confirmation !== expected) throw new Error(`Type the exact confirmation phrase: ${expected}`);
}

function requireKnownFields(request, allowed) {
  for (const key of Object.keys(request)) {
    if (!allowed.includes(key)) throw new Error(`Unsupported request field: ${key}`);
  }
}

async function resolveApkInput(rawPath, env) {
  const configuredRoot = env.ENIGMA_APK_DIR;
  if (!configuredRoot) throw new Error("Set ENIGMA_APK_DIR to a dedicated folder containing APK files.");
  if (typeof rawPath !== "string" || !rawPath.trim()) throw new Error("Enter an APK path inside ENIGMA_APK_DIR.");

  const root = await realpath(path.resolve(configuredRoot));
  const candidate = path.isAbsolute(rawPath) ? path.resolve(rawPath) : path.resolve(root, rawPath);
  const actual = await realpath(candidate);
  const relative = path.relative(root, actual);
  if (!relative || relative.startsWith("..") || path.isAbsolute(relative)) {
    throw new Error("APK path must point to a file below ENIGMA_APK_DIR, not the directory itself or a path outside it.");
  }
  if (path.extname(actual).toLowerCase() !== ".apk") throw new Error("Only .apk files are accepted for static analysis.");
  const info = await stat(actual);
  if (!info.isFile()) throw new Error("The APK path must be a regular file.");
  if (info.size <= 0 || info.size > 150 * 1024 * 1024) throw new Error("APK file must be between 1 byte and 150 MB.");
  return { apkPath: actual, apkSize: info.size, apkRoot: root };
}

async function makeOutputDirectory(env, apkRoot, jobId) {
  const configured = env.ENIGMA_OUTPUT_DIR ? path.resolve(env.ENIGMA_OUTPUT_DIR) : path.join(apkRoot, ".enigma-x-results");
  await mkdir(configured, { recursive: true, mode: 0o700 });
  const root = await realpath(configured);
  const outputPath = path.join(root, `${Date.now()}-${jobId}-${randomBytes(4).toString("hex")}`);
  await mkdir(outputPath, { recursive: false, mode: 0o700 });
  return outputPath;
}

export async function buildExecutionSpec(request, options = {}) {
  const env = options.env ?? process.env;
  const toolPaths = options.toolPaths ?? {};
  const allowedTargets = options.allowedTargets ?? parseAllowedTargets(env.ENIGMA_ALLOWED_TARGETS || "");
  const jobId = options.jobId ?? randomBytes(12).toString("hex");

  if (!request || typeof request !== "object" || Array.isArray(request) || typeof request.type !== "string") {
    throw new Error("Invalid execution request.");
  }

  const common = { jobId, timeoutMs: 180_000, outputPath: null, target: "", summaryLabel: "" };

  if (request.type === "nmap_safe_scan") {
    requireKnownFields(request, ["type", "target", "confirmation"]);
    requireConfirmation(request, ALLOWED_CONFIRMATIONS.nmap_safe_scan);
    const target = assertTargetAllowed(request.target, allowedTargets);
    return {
      ...common,
      kind: request.type,
      target,
      summaryLabel: "Nmap TCP connect scan / service detection / top 100 TCP ports",
      binary: requireTool(toolPaths, "nmap"),
      args: ["-sT", "-sV", "--version-light", "--top-ports", "100", "-n", "-T3", "--max-retries", "1", "--host-timeout", "180s", "--reason", "-oX", "-", target],
    };
  }

  if (request.type === "nmap_extended_safe_scan") {
    requireKnownFields(request, ["type", "target", "confirmation"]);
    requireConfirmation(request, ALLOWED_CONFIRMATIONS.nmap_extended_safe_scan);
    const target = assertTargetAllowed(request.target, allowedTargets);
    return {
      ...common,
      timeoutMs: 240_000,
      kind: request.type,
      target,
      summaryLabel: "Nmap bounded extended TCP connect scan / service version / top 1000 ports / one exact host",
      binary: requireTool(toolPaths, "nmap"),
      args: ["-sT", "-sV", "--version-light", "--top-ports", "1000", "-n", "-T2", "--max-retries", "1", "--host-timeout", "240s", "--reason", "-oX", "-", target],
    };
  }

  if (request.type === "nmap_os_fingerprint") {
    requireKnownFields(request, ["type", "target", "confirmation"]);
    requireConfirmation(request, ALLOWED_CONFIRMATIONS.nmap_os_fingerprint);
    const target = assertTargetAllowed(request.target, allowedTargets);
    const companionUid = typeof options.uid === "number" ? options.uid : (typeof process.getuid === "function" ? process.getuid() : null);
    if (companionUid !== 0) {
      throw new Error("Nmap OS fingerprinting is blocked because the Companion process is not running as UID 0. Start the Companion in a controlled, authorized lab with verified elevated permissions; this adapter will not invoke an interactive su shell.");
    }
    return {
      ...common,
      timeoutMs: 180_000,
      kind: request.type,
      target,
      summaryLabel: "Nmap single-host OS fingerprint / top 100 TCP ports / no scripts or evasion",
      binary: requireTool(toolPaths, "nmap"),
      args: ["-sT", "-sV", "--version-light", "-O", "--osscan-limit", "--top-ports", "100", "-n", "-T3", "--max-retries", "1", "--host-timeout", "180s", "--reason", "-oX", "-", target],
    };
  }

  if (request.type === "nuclei_safe_scan") {
    requireKnownFields(request, ["type", "target", "confirmation"]);
    requireConfirmation(request, ALLOWED_CONFIRMATIONS.nuclei_safe_scan);
    const target = assertTargetAllowed(request.target, allowedTargets);
    return {
      ...common,
      timeoutMs: 300_000,
      kind: request.type,
      target,
      summaryLabel: "Nuclei safe template subset / tech + misconfiguration / info-low-medium only",
      binary: requireTool(toolPaths, "nuclei"),
      args: ["-u", target, "-tags", "tech,misconfig", "-severity", "info,low,medium", "-rl", "3", "-c", "2", "-timeout", "5", "-retries", "0", "-no-interactsh", "-disable-update-check", "-jsonl", "-silent"],
    };
  }

  if (request.type === "apk_jadx" || request.type === "apk_apktool") {
    requireKnownFields(request, ["type", "apkPath", "confirmation"]);
    requireConfirmation(request, ALLOWED_CONFIRMATIONS[request.type]);
    const { apkPath, apkSize, apkRoot } = await resolveApkInput(request.apkPath, env);
    const outputPath = await makeOutputDirectory(env, apkRoot, jobId);
    if (request.type === "apk_jadx") {
      return {
        ...common,
        timeoutMs: 600_000,
        kind: request.type,
        target: path.basename(apkPath),
        outputPath,
        summaryLabel: `JADX static decompilation (${Math.round(apkSize / 1024)} KB APK)`,
        binary: requireTool(toolPaths, "jadx"),
        args: ["--no-res", "--no-imports", "--output-dir", outputPath, apkPath],
      };
    }
    return {
      ...common,
      timeoutMs: 600_000,
      kind: request.type,
      target: path.basename(apkPath),
      outputPath,
      summaryLabel: `APKTool static resource/manifest decode (${Math.round(apkSize / 1024)} KB APK)`,
      binary: requireTool(toolPaths, "apktool"),
      args: ["d", "--force", "--output", outputPath, apkPath],
    };
  }

  if (request.type === "metasploit_lab_status") {
    requireKnownFields(request, ["type", "confirmation"]);
    requireConfirmation(request, ALLOWED_CONFIRMATIONS.metasploit_lab_status);
    if (env.ENIGMA_LAB_MODE !== "1") throw new Error("Metasploit status is disabled. Set ENIGMA_LAB_MODE=1 only on a dedicated isolated lab environment.");
    return {
      ...common,
      timeoutMs: 120_000,
      kind: request.type,
      target: "LOCAL ISOLATED LAB",
      summaryLabel: "Metasploit version and database status only; no modules or payloads are executed",
      binary: requireTool(toolPaths, "msfconsole"),
      args: ["-q", "-x", "version; db_status; sessions -l; exit"],
    };
  }

  if (request.type === "metasploit_lab_stop_session") {
    requireKnownFields(request, ["type", "sessionId", "confirmation"]);
    requireConfirmation(request, ALLOWED_CONFIRMATIONS.metasploit_lab_stop_session);
    if (env.ENIGMA_LAB_MODE !== "1") throw new Error("Metasploit session cleanup is disabled unless ENIGMA_LAB_MODE=1 is set for a dedicated isolated lab.");
    if (typeof request.sessionId !== "string" || !/^[1-9][0-9]{0,5}$/.test(request.sessionId)) throw new Error("Provide one numeric session ID from the current local lab session list.");
    return {
      ...common,
      timeoutMs: 60_000,
      kind: request.type,
      target: "LOCAL ISOLATED LAB",
      summaryLabel: `Stop selected Metasploit lab session ${request.sessionId} and verify remaining sessions`,
      binary: requireTool(toolPaths, "msfconsole"),
      args: ["-q", "-x", `sessions -k ${request.sessionId}; sessions -l; exit`],
    };
  }

  if (request.type === "wifi_monitor_metadata_capture") {
    requireKnownFields(request, ["type", "interface", "bssid", "durationSeconds", "confirmation"]);
    requireConfirmation(request, ALLOWED_CONFIRMATIONS.wifi_monitor_metadata_capture);
    if (env.ENIGMA_WIFI_CAPTURE_ENABLED !== "1") throw new Error("Wi-Fi monitor capture is disabled. Set ENIGMA_WIFI_CAPTURE_ENABLED=1 only on a dedicated lab host after verifying local law and permission.");
    const iface = request.interface;
    if (typeof iface !== "string" || !/^[A-Za-z0-9_.:-]{1,15}$/.test(iface)) throw new Error("Use one exact Linux wireless interface name.");
    const allowedInterfaces = new Set(String(env.ENIGMA_WIFI_INTERFACE_ALLOWLIST || "").split(/[;,\n]/).map((value) => value.trim()).filter(Boolean));
    if (!allowedInterfaces.has(iface)) throw new Error("Wireless interface is not in ENIGMA_WIFI_INTERFACE_ALLOWLIST.");
    const bssid = typeof request.bssid === "string" ? request.bssid.toLowerCase() : "";
    if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(bssid) || bssid === "ff:ff:ff:ff:ff:ff" || (parseInt(bssid.slice(0, 2), 16) & 1) === 1) throw new Error("Provide one unicast BSSID in AA:BB:CC:DD:EE:FF format.");
    const allowedBssids = new Set(String(env.ENIGMA_WIFI_BSSID_ALLOWLIST || "").split(/[;,\n]/).map((value) => value.trim().toLowerCase()).filter(Boolean));
    if (!allowedBssids.has(bssid)) throw new Error("BSSID is not in ENIGMA_WIFI_BSSID_ALLOWLIST.");
    const duration = Number(request.durationSeconds);
    if (!Number.isInteger(duration) || duration < 5 || duration > 20) throw new Error("Capture duration must be 5–20 seconds.");
    return {
      ...common,
      timeoutMs: (duration + 15) * 1000,
      kind: request.type,
      target: bssid,
      summaryLabel: `Passive 802.11 metadata capture on ${iface}, BSSID ${bssid}, ${duration}s; no payload export or injection`,
      binary: requireTool(toolPaths, "tshark"),
      args: ["-I", "-i", iface, "-a", `duration:${duration}`, "-Y", `wlan.bssid == ${bssid}`, "-T", "fields", "-E", "header=y", "-E", "separator=,", "-e", "frame.time_epoch", "-e", "wlan.fc.type_subtype", "-e", "radiotap.dbm_antsignal"],
    };
  }

  throw new Error("Execution action is not registered. Arbitrary commands are not accepted.");
}

function cleanOutput(value) {
  return value
    .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, "")
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, "")
    .slice(0, MAX_OUTPUT_BYTES);
}

export function createJobManager(options = {}) {
  const spawnProcess = options.spawnProcess ?? spawn;
  const maxActive = options.maxActive ?? MAX_ACTIVE_JOBS;
  const jobs = new Map();

  function snapshot(job) {
    const { process: _process, timeout: _timeout, ...publicJob } = job;
    return { ...publicJob };
  }

  function list() {
    return [...jobs.values()].sort((a, b) => b.requestedAt.localeCompare(a.requestedAt)).map((job) => {
      const { output: _output, ...short } = snapshot(job);
      return short;
    });
  }

  function get(jobId) {
    const job = jobs.get(jobId);
    return job ? snapshot(job) : null;
  }

  function submit(spec) {
    const active = [...jobs.values()].filter((job) => job.status === "QUEUED" || job.status === "RUNNING").length;
    if (active >= maxActive) throw new Error(`Companion concurrency limit reached (${maxActive} active jobs).`);

    const id = spec.jobId;
    const job = {
      id,
      kind: spec.kind,
      target: spec.target,
      summaryLabel: spec.summaryLabel,
      status: "QUEUED",
      requestedAt: new Date().toISOString(),
      startedAt: null,
      completedAt: null,
      exitCode: null,
      output: "",
      outputPath: spec.outputPath,
      error: null,
      truncated: false,
      process: null,
      timeout: null,
    };
    jobs.set(id, job);

    const outputChunks = [];
    let outputBytes = 0;
    let didTruncate = false;
    const append = (chunk) => {
      if (didTruncate) return;
      const buffer = Buffer.from(chunk);
      const remaining = MAX_OUTPUT_BYTES - outputBytes;
      if (remaining <= 0) {
        didTruncate = true;
        return;
      }
      if (buffer.length > remaining) {
        outputChunks.push(buffer.subarray(0, remaining));
        outputBytes += remaining;
        didTruncate = true;
      } else {
        outputChunks.push(buffer);
        outputBytes += buffer.length;
      }
    };

    job.status = "RUNNING";
    job.startedAt = new Date().toISOString();
    try {
      const child = spawnProcess(spec.binary, spec.args, {
        shell: false,
        windowsHide: true,
        stdio: ["ignore", "pipe", "pipe"],
        env: { ...process.env, NO_COLOR: "1", CI: "1" },
      });
      job.process = child;
      child.stdout?.on("data", append);
      child.stderr?.on("data", append);
      job.timeout = setTimeout(() => {
        if (job.status !== "RUNNING") return;
        job.status = "TIMED OUT";
        job.error = `Execution exceeded the ${Math.round(spec.timeoutMs / 1000)} second time limit.`;
        child.kill("SIGTERM");
        setTimeout(() => { if (job.status === "TIMED OUT") child.kill("SIGKILL"); }, 2500).unref();
      }, spec.timeoutMs);
      job.timeout.unref?.();

      child.on("error", (error) => {
        if (job.status === "CANCELLED" || job.status === "TIMED OUT") return;
        job.status = "FAILED";
        job.error = error.message.slice(0, 500);
        job.completedAt = new Date().toISOString();
        clearTimeout(job.timeout);
        job.process = null;
        job.output = cleanOutput(Buffer.concat(outputChunks).toString("utf8"));
        job.truncated = didTruncate;
      });

      child.on("close", (code, signal) => {
        clearTimeout(job.timeout);
        job.process = null;
        job.completedAt = new Date().toISOString();
        job.exitCode = typeof code === "number" ? code : null;
        job.output = cleanOutput(Buffer.concat(outputChunks).toString("utf8"));
        job.truncated = didTruncate;
        if (job.status === "CANCELLED" || job.status === "TIMED OUT") return;
        if (code === 0) {
          job.status = "COMPLETED";
        } else {
          job.status = "FAILED";
          job.error = `Process exited with code ${code ?? "unknown"}${signal ? ` (${signal})` : ""}.`;
        }
      });
    } catch (error) {
      clearTimeout(job.timeout);
      job.status = "FAILED";
      job.error = error instanceof Error ? error.message.slice(0, 500) : "Unable to start execution process.";
      job.completedAt = new Date().toISOString();
    }

    // Keep the in-memory queue bounded.
    const finished = [...jobs.values()].filter((item) => !["QUEUED", "RUNNING"].includes(item.status));
    for (const old of finished.slice(0, Math.max(0, finished.length - 40))) jobs.delete(old.id);
    return snapshot(job);
  }

  function cancel(jobId) {
    const job = jobs.get(jobId);
    if (!job) return null;
    if (job.status === "QUEUED" || job.status === "RUNNING") {
      job.status = "CANCELLED";
      job.error = "Cancelled by the connected ENIGMA X user.";
      job.completedAt = new Date().toISOString();
      clearTimeout(job.timeout);
      job.process?.kill("SIGTERM");
      const child = job.process;
      if (child) setTimeout(() => { if (job.status === "CANCELLED") child.kill("SIGKILL"); }, 2500).unref();
    }
    return snapshot(job);
  }

  return { submit, get, list, cancel };
}

export function getCompanionExecutionConfig(env = process.env) {
  let allowedTargets = [];
  try { allowedTargets = [...parseAllowedTargets(env.ENIGMA_ALLOWED_TARGETS || "")]; } catch { allowedTargets = []; }
  return {
    execution: "SAFE_ALLOWLISTED_JOBS",
    allowedTargets,
    apkDirectoryConfigured: Boolean(env.ENIGMA_APK_DIR),
    labModeEnabled: env.ENIGMA_LAB_MODE === "1",
    maxActiveJobs: MAX_ACTIVE_JOBS,
    actions: ["nmap_safe_scan", "nmap_extended_safe_scan", "nmap_os_fingerprint", "nuclei_safe_scan", "apk_jadx", "apk_apktool", "metasploit_lab_status", "metasploit_lab_stop_session", "wifi_monitor_metadata_capture"],
    safety: "No arbitrary shell commands, exploit launch, payload deployment, credential attacks, destructive tests, packet injection, deauthentication or payload capture. Metasploit is lab status/session cleanup only. Wi-Fi capture is opt-in, interface/BSSID allowlisted, passive metadata-only and time-bounded.",
  };
}

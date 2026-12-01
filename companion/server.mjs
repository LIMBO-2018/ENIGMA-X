#!/usr/bin/env node
import http from "node:http";
import https from "node:https";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { accessSync, constants, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildExecutionSpec, createJobManager, EXECUTION_PROTOCOL_VERSION, getCompanionExecutionConfig } from "./runner.mjs";
import { analyzePcapBuffer, correlateLogText, lookupAbuseIpDb, readEvidenceFile, reviewHarDocument, reviewOpenApiDocument } from "./research-engines.mjs";
import { analyzeJadxOutputTree, analyzePayloadMetadata, analyzePcapNgWithTshark, discoverSubdomains, lookupDnsIntelligence, matchCvesByCpe, reviewAndroidManifestXml, reviewNmapXml, parseNucleiJsonl, searchExploitDbReferences, inspectWirelessCapabilities } from "./arsenal-engines.mjs";
import { explainFindingWithConfiguredAi, inspectPythonPlugin, listRegisteredWorkflows, runCustomEvidenceWorkflow, runRegisteredWorkflow, runTrustedPythonPlugin, writeEvidencePdf, writeEvidenceHtml, writeUnicodeEvidencePdf } from "./advanced-engines.mjs";
import { registerEvidence, verifyEvidenceChain, exportEvidencePublicKey, timestampEvidenceChain, signJsonReportPayload, verifySignedJsonReport } from "./forensics-engine.mjs";
import { runSafeWebAssessment } from "./web-safe-assessment.mjs";
import { getCapeTaskStatus, submitToCapeSandbox } from "./cape-sandbox.mjs";
import { createRateLimiter } from "./rate-limiter.mjs";

const VERSION = "1.6.0";
const HOST = process.env.ENIGMA_COMPANION_HOST || "127.0.0.1";
const PORT = Number(process.env.ENIGMA_COMPANION_PORT || 8765);
const isLoopback = HOST === "127.0.0.1" || HOST === "localhost";
const token = process.env.ENIGMA_COMPANION_TOKEN || randomBytes(32).toString("hex");
const startedAt = new Date().toISOString();
const MAX_BODY_BYTES = 128 * 1024;
const authFailureLimiter = createRateLimiter({ limit: 8, windowMs: 60_000 });
const requestLimiter = createRateLimiter({ limit: 240, windowMs: 60_000 });

if (!Number.isInteger(PORT) || PORT < 1024 || PORT > 65535) throw new Error("ENIGMA_COMPANION_PORT must be an integer from 1024 to 65535.");
if (token.length < 32 || /\s/.test(token)) throw new Error("ENIGMA_COMPANION_TOKEN must be at least 32 non-whitespace characters.");

const tlsKeyPath = process.env.ENIGMA_COMPANION_TLS_KEY;
const tlsCertPath = process.env.ENIGMA_COMPANION_TLS_CERT;
let serverFactory = http.createServer;
let serverOptions;
if (!isLoopback) {
  if (!tlsKeyPath || !tlsCertPath) throw new Error("Non-loopback binding is blocked without ENIGMA_COMPANION_TLS_KEY and ENIGMA_COMPANION_TLS_CERT.");
  serverFactory = https.createServer;
  serverOptions = { key: readFileSync(path.resolve(tlsKeyPath)), cert: readFileSync(path.resolve(tlsCertPath)) };
}

function sameToken(provided) {
  if (typeof provided !== "string") return false;
  const left = Buffer.from(provided);
  const right = Buffer.from(token);
  return left.length === right.length && timingSafeEqual(left, right);
}

function findExecutable(binary) {
  const pathEntries = (process.env.PATH || "").split(path.delimiter).filter(Boolean);
  for (const entry of pathEntries) {
    const candidate = path.resolve(entry, binary);
    try { accessSync(candidate, constants.X_OK); return candidate; } catch { /* keep looking */ }
  }
  return null;
}

const TOOL_IDS = ["nmap", "nuclei", "msfconsole", "jadx", "apktool", "searchsploit", "tshark", "iw", "airmon-ng", "adb", "dpkg-query", "python3", "bwrap", "prlimit"];
const toolPaths = Object.fromEntries(TOOL_IDS.map((id) => [id, findExecutable(id)]));
const tools = TOOL_IDS.map((id) => ({ id, available: Boolean(toolPaths[id]), path: toolPaths[id] }));
const environment = process.env.PREFIX?.includes("com.termux") ? "TERMUX" : process.platform === "linux" ? "LINUX" : "OTHER";
const jobManager = createJobManager();

function readLinuxDistro() {
  try {
    const text = readFileSync("/etc/os-release", "utf8");
    const value = text.match(/^PRETTY_NAME=(.*)$/m)?.[1]?.trim() ?? "UNKNOWN";
    return value.replace(/^['"]|['"]$/g, "").slice(0, 120);
  } catch { return "NOT_AVAILABLE"; }
}

function getSystemProfile() {
  const uid = typeof process.getuid === "function" ? process.getuid() : null;
  return {
    platform: process.platform,
    architecture: os.arch(),
    isArm64: os.arch() === "arm64",
    isLinux: process.platform === "linux",
    isTermux: Boolean(process.env.PREFIX?.includes("com.termux")),
    distro: process.platform === "linux" ? readLinuxDistro() : "NOT_LINUX",
    uid,
    elevated: uid === 0,
    elevatedCheck: uid === null ? "NOT_SUPPORTED" : uid === 0 ? "PROCESS_UID_ZERO" : "STANDARD_USER",
    packageManager: toolPaths["dpkg-query"] ? "DPKG_AVAILABLE" : "NOT_DETECTED",
    checkedAt: new Date().toISOString(),
  };
}

function sendJson(response, statusCode, value) {
  const body = JSON.stringify(value);
  response.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store, max-age=0",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  });
  response.end(body);
}

async function readJsonBody(request) {
  if (!String(request.headers["content-type"] || "").toLowerCase().includes("application/json")) throw Object.assign(new Error("Content-Type must be application/json."), { statusCode: 415 });
  let body = "";
  for await (const chunk of request) {
    body += chunk.toString("utf8");
    if (Buffer.byteLength(body) > MAX_BODY_BYTES) throw Object.assign(new Error("Request body exceeded the size limit."), { statusCode: 413 });
  }
  try {
    const parsed = JSON.parse(body || "{}");
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("JSON body must be an object.");
    return parsed;
  } catch (error) {
    throw Object.assign(new Error(error instanceof Error ? error.message : "Invalid JSON body."), { statusCode: 400 });
  }
}

async function handle(request, response) {
  let requestUrl;
  try { requestUrl = new URL(request.url || "/", `http://${request.headers.host || "localhost"}`); }
  catch { sendJson(response, 400, { error: "BAD_REQUEST" }); return; }
  if (requestUrl.search || requestUrl.hash) { request.resume(); sendJson(response, 400, { error: "QUERY_NOT_ALLOWED" }); return; }
  const remoteAddress = request.socket.remoteAddress || "unknown";
  if (!sameToken(request.headers.authorization?.startsWith("Bearer ") ? request.headers.authorization.slice(7) : undefined)) {
    request.resume();
    const authLimit = authFailureLimiter.consume(remoteAddress);
    if (!authLimit.allowed) {
      response.setHeader("Retry-After", String(authLimit.retryAfterSeconds));
      sendJson(response, 429, { error: "AUTH_RATE_LIMITED", retryAfterSeconds: authLimit.retryAfterSeconds });
      return;
    }
    sendJson(response, 401, { error: "UNAUTHORIZED" });
    return;
  }
  const requestLimit = requestLimiter.consume(remoteAddress);
  if (!requestLimit.allowed) {
    request.resume();
    response.setHeader("Retry-After", String(requestLimit.retryAfterSeconds));
    sendJson(response, 429, { error: "REQUEST_RATE_LIMITED", retryAfterSeconds: requestLimit.retryAfterSeconds });
    return;
  }

  const route = requestUrl.pathname;
  if (request.method === "GET" && route === "/v1/health") {
    sendJson(response, 200, {
      service: "enigma-companion", protocolVersion: 4, version: VERSION,
      environment, platform: process.platform, architecture: os.arch(), nodeVersion: process.version,
      startedAt, timestamp: new Date().toISOString(),
    });
    return;
  }

  if (request.method === "GET" && route === "/v1/capabilities") {
    sendJson(response, 200, {
      service: "enigma-companion", protocolVersion: 4, version: VERSION, tools,
      evidenceDirectoryConfigured: Boolean(process.env.ENIGMA_EVIDENCE_DIR),
      evidenceSigningConfigured: Boolean(process.env.ENIGMA_EVIDENCE_DIR),
      independentTimestampConfigured: Boolean(process.env.ENIGMA_TSA_URL && process.env.ENIGMA_TSA_CA_FILE),
      unicodePdfBrowserConfigured: Boolean(process.env.ENIGMA_PDF_BROWSER || process.env.ENIGMA_PDF_WEASYPRINT),
      unicodePdfRendererConfigured: Boolean(process.env.ENIGMA_PDF_BROWSER || process.env.ENIGMA_PDF_WEASYPRINT),
      dynamicSandbox: { provider: "CAPE", configured: Boolean(process.env.ENIGMA_CAPE_URL && process.env.ENIGMA_CAPE_API_TOKEN), submissionEnabled: process.env.ENIGMA_CAPE_SUBMIT_ENABLED === "1" },
      threatProviders: { abuseIpDb: Boolean(process.env.ENIGMA_ABUSEIPDB_API_KEY), nvdApiKey: Boolean(process.env.ENIGMA_NVD_API_KEY), certificateTransparency: true, googleDnsJson: true },
      wirelessCapture: { enabled: process.env.ENIGMA_WIFI_CAPTURE_ENABLED === "1", interfaceAllowlistConfigured: Boolean(process.env.ENIGMA_WIFI_INTERFACE_ALLOWLIST), bssidAllowlistConfigured: Boolean(process.env.ENIGMA_WIFI_BSSID_ALLOWLIST), metadataOnly: true },
      system: getSystemProfile(), ...getCompanionExecutionConfig()
    });
    return;
  }

  if (request.method === "GET" && route === "/v1/system/profile") {
    sendJson(response, 200, { system: getSystemProfile(), tools });
    return;
  }

  if (request.method === "GET" && route === "/v1/automation/workflows") {
    sendJson(response, 200, { workflows: listRegisteredWorkflows(), execution: "LOCAL_EVIDENCE_ONLY" });
    return;
  }

  if (request.method === "GET" && route === "/v1/plugins/capabilities") {
    sendJson(response, 200, {
      pluginDirectoryConfigured: Boolean(process.env.ENIGMA_PLUGIN_DIR),
      trustedPluginCount: (process.env.ENIGMA_TRUSTED_PLUGIN_SHA256 || "").split(/[;,\n]/).filter((item) => /^[a-z][a-z0-9_-]{1,47}=[a-f0-9]{64}$/i.test(item.trim())).length,
      sandboxTools: { python3: Boolean(toolPaths.python3), bubblewrap: Boolean(toolPaths.bwrap), prlimit: Boolean(toolPaths.prlimit) },
      executionPolicy: "HASH_ALLOWLISTED_OFFLINE_PLUGIN_ONLY",
      executionEnabled: Boolean(process.env.ENIGMA_PLUGIN_DIR && toolPaths.python3 && toolPaths.bwrap && toolPaths.prlimit),
      networkAccess: false,
    });
    return;
  }

  if (request.method === "POST" && route === "/v1/automation/custom-run") {
    try {
      const body = await readJsonBody(request);
      if (Object.keys(body).some((key) => !["steps", "confirmation"].includes(key)) || body.confirmation !== "RUN LOCAL EVIDENCE WORKFLOW") {
        throw new Error("Only registered local evidence steps and the exact confirmation phrase are accepted.");
      }
      const result = await runCustomEvidenceWorkflow(body.steps, process.env, { tsharkPath: toolPaths.tshark });
      sendJson(response, 200, { result });
    } catch (error) { sendJson(response, 400, { error: error instanceof Error ? error.message : "Custom workflow rejected." }); }
    return;
  }

  if (request.method === "POST" && route === "/v1/automation/run") {
    try {
      const body = await readJsonBody(request);
      if (Object.keys(body).some((key) => !["workflowId", "inputs"].includes(key)) || typeof body.workflowId !== "string" || !body.inputs || typeof body.inputs !== "object" || Array.isArray(body.inputs)) throw new Error("Provide workflowId and an inputs object only.");
      const result = await runRegisteredWorkflow(body.workflowId, body.inputs, process.env);
      sendJson(response, 200, { result });
    } catch (error) { sendJson(response, 400, { error: error instanceof Error ? error.message : "Workflow rejected." }); }
    return;
  }

  if (request.method === "POST" && route === "/v1/ai/explain") {
    try {
      const body = await readJsonBody(request);
      if (Object.keys(body).some((key) => !["title", "severity", "evidenceSummary", "question"].includes(key))) throw new Error("Only finding title, severity, redacted evidenceSummary and question are accepted.");
      const result = await explainFindingWithConfiguredAi(body, process.env);
      sendJson(response, 200, { result });
    } catch (error) { sendJson(response, 400, { error: error instanceof Error ? error.message : "AI explanation rejected." }); }
    return;
  }

  if (request.method === "POST" && route === "/v1/reports/json-signed") {
    try {
      const body = await readJsonBody(request);
      if (Object.keys(body).length !== 1 || !body.report || typeof body.report !== "object" || Array.isArray(body.report)) throw new Error("Provide one JSON report object only.");
      const result = await signJsonReportPayload(body.report, process.env);
      sendJson(response, 201, { result });
    } catch (error) { sendJson(response, 400, { error: error instanceof Error ? error.message : "Signed JSON report generation failed." }); }
    return;
  }

  if (request.method === "POST" && route === "/v1/reports/json-verify") {
    try {
      const body = await readJsonBody(request);
      if (Object.keys(body).length !== 1 || !body.envelope || typeof body.envelope !== "object" || Array.isArray(body.envelope)) throw new Error("Provide one signed JSON envelope only.");
      const result = verifySignedJsonReport(body.envelope);
      sendJson(response, 200, { result });
    } catch (error) { sendJson(response, 400, { error: error instanceof Error ? error.message : "Signed JSON report verification failed." }); }
    return;
  }

  if (request.method === "POST" && route === "/v1/reports/html") {
    try {
      const body = await readJsonBody(request);
      if (Object.keys(body).length !== 1 || !body.report || typeof body.report !== "object" || Array.isArray(body.report)) throw new Error("Provide one report object only.");
      const result = await writeEvidenceHtml(body.report, process.env);
      sendJson(response, 201, { result });
    } catch (error) { sendJson(response, 400, { error: error instanceof Error ? error.message : "HTML report generation failed." }); }
    return;
  }

  if (request.method === "POST" && route === "/v1/reports/pdf") {
    try {
      const body = await readJsonBody(request);
      if (Object.keys(body).length !== 1 || !body.report || typeof body.report !== "object" || Array.isArray(body.report)) throw new Error("Provide one report object only.");
      const result = await writeEvidencePdf(body.report, process.env);
      sendJson(response, 201, { result });
    } catch (error) { sendJson(response, 400, { error: error instanceof Error ? error.message : "PDF report generation failed." }); }
    return;
  }

  if (request.method === "POST" && route === "/v1/reports/pdf-unicode") {
    try {
      const body = await readJsonBody(request);
      if (Object.keys(body).length !== 1 || !body.report || typeof body.report !== "object" || Array.isArray(body.report)) throw new Error("Provide one report object only.");
      const result = await writeUnicodeEvidencePdf(body.report, process.env);
      sendJson(response, 201, { result });
    } catch (error) { sendJson(response, 400, { error: error instanceof Error ? error.message : "Unicode PDF report generation failed." }); }
    return;
  }

  if (request.method === "POST" && route === "/v1/plugins/inspect") {
    try {
      const body = await readJsonBody(request);
      if (Object.keys(body).length !== 1 || typeof body.pluginId !== "string") throw new Error("Provide pluginId only.");
      const result = await inspectPythonPlugin(body.pluginId, { env: process.env, bwrapPath: toolPaths.bwrap, prlimitPath: toolPaths.prlimit, pythonPath: toolPaths.python3 });
      sendJson(response, 200, { result });
    } catch (error) { sendJson(response, 400, { error: error instanceof Error ? error.message : "Plugin inspection failed." }); }
    return;
  }

  if (request.method === "POST" && route === "/v1/plugins/run") {
    try {
      const body = await readJsonBody(request);
      if (Object.keys(body).some((key) => !["pluginId", "input", "confirmation"].includes(key)) || typeof body.pluginId !== "string" || body.confirmation !== "RUN TRUSTED OFFLINE PLUGIN") throw new Error("A valid pluginId and exact offline-plugin confirmation are required.");
      const result = await runTrustedPythonPlugin(body.pluginId, body.input ?? {}, { env: process.env, bwrapPath: toolPaths.bwrap, prlimitPath: toolPaths.prlimit, pythonPath: toolPaths.python3 });
      sendJson(response, 200, { result });
    } catch (error) { sendJson(response, 400, { error: error instanceof Error ? error.message : "Plugin execution blocked." }); }
    return;
  }

  if (request.method === "POST" && route.startsWith("/v1/research/")) {
    try {
      const body = await readJsonBody(request);
      let result;
      if (route === "/v1/research/web-safe-assessment") {
        if (Object.keys(body).some((key) => !["url", "parameter", "confirmation"].includes(key)) || typeof body.url !== "string" || typeof body.parameter !== "string" || body.confirmation !== "I AM AUTHORIZED") throw new Error("Provide one in-scope URL, one exact query parameter name and the exact authorization confirmation.");
        result = await runSafeWebAssessment(body, { allowedTargets: new Set(getCompanionExecutionConfig().allowedTargets) });
      } else if (route === "/v1/research/har-review") {
        if (Object.keys(body).some((key) => key !== "evidencePath") || typeof body.evidencePath !== "string") throw new Error("Provide only evidencePath for HAR review.");
        const file = await readEvidenceFile(body.evidencePath, process.env, [".har", ".json"]);
        let document; try { document = JSON.parse(file.buffer.toString("utf8")); } catch { throw new Error("HAR evidence is not valid JSON."); }
        result = reviewHarDocument(document);
        result.input = { fileName: path.basename(file.path), sizeBytes: file.size };
      } else if (route === "/v1/research/openapi-review") {
        if (Object.keys(body).some((key) => key !== "evidencePath") || typeof body.evidencePath !== "string") throw new Error("Provide only evidencePath for OpenAPI review.");
        const file = await readEvidenceFile(body.evidencePath, process.env, [".json"]);
        let document; try { document = JSON.parse(file.buffer.toString("utf8")); } catch { throw new Error("OpenAPI evidence is not valid JSON."); }
        result = reviewOpenApiDocument(document);
        result.input = { fileName: path.basename(file.path), sizeBytes: file.size };
      } else if (route === "/v1/research/pcap-analysis") {
        if (Object.keys(body).some((key) => key !== "evidencePath") || typeof body.evidencePath !== "string") throw new Error("Provide only evidencePath for PCAP/PCAPNG analysis.");
        if (/\.pcapng$/i.test(body.evidencePath)) {
          result = await analyzePcapNgWithTshark(body.evidencePath, { env: process.env, tsharkPath: toolPaths.tshark });
          result.input = { fileName: path.basename(body.evidencePath) };
        } else {
          const file = await readEvidenceFile(body.evidencePath, process.env, [".pcap", ".cap"]);
          result = analyzePcapBuffer(file.buffer);
          result.input = { fileName: path.basename(file.path), sizeBytes: file.size };
        }
      } else if (route === "/v1/research/nuclei-results") {
        if (Object.keys(body).some((key) => key !== "evidencePath") || typeof body.evidencePath !== "string") throw new Error("Provide only evidencePath for Nuclei JSONL result review.");
        const file = await readEvidenceFile(body.evidencePath, process.env, [".jsonl", ".ndjson"]);
        result = parseNucleiJsonl(file.buffer.toString("utf8"));
        result.input = { fileName: path.basename(file.path), sizeBytes: file.size };
      } else if (route === "/v1/research/topology-review") {
        if (Object.keys(body).some((key) => key !== "evidencePath") || typeof body.evidencePath !== "string") throw new Error("Provide only evidencePath for Nmap XML topology review.");
        const file = await readEvidenceFile(body.evidencePath, process.env, [".xml"]);
        result = reviewNmapXml(file.buffer.toString("utf8"));
        result.input = { fileName: path.basename(file.path), sizeBytes: file.size };
      } else if (route === "/v1/research/manifest-review") {
        if (Object.keys(body).some((key) => key !== "evidencePath") || typeof body.evidencePath !== "string") throw new Error("Provide only evidencePath for decoded Android manifest review.");
        const file = await readEvidenceFile(body.evidencePath, process.env, [".xml"]);
        result = reviewAndroidManifestXml(file.buffer.toString("utf8"));
        result.input = { fileName: path.basename(file.path), sizeBytes: file.size };
      } else if (route === "/v1/research/payload-analysis") {
        if (Object.keys(body).some((key) => key !== "evidencePath") || typeof body.evidencePath !== "string") throw new Error("Provide only evidencePath for static payload metadata analysis.");
        result = await analyzePayloadMetadata(body.evidencePath, process.env);
      } else if (route === "/v1/research/jadx-behavior-review") {
        if (Object.keys(body).some((key) => key !== "analysisPath") || typeof body.analysisPath !== "string") throw new Error("Provide only analysisPath for JADX static behavior review.");
        result = await analyzeJadxOutputTree(body.analysisPath, process.env);
      } else if (route === "/v1/research/subdomain-enum") {
        if (Object.keys(body).some((key) => key !== "domain") || typeof body.domain !== "string") throw new Error("Provide one exact authorized domain.");
        result = await discoverSubdomains(body.domain, { allowedTargets: new Set(getCompanionExecutionConfig().allowedTargets) });
      } else if (route === "/v1/research/dns-intelligence") {
        if (Object.keys(body).some((key) => key !== "domain") || typeof body.domain !== "string") throw new Error("Provide one exact authorized domain.");
        result = await lookupDnsIntelligence(body.domain, { allowedTargets: new Set(getCompanionExecutionConfig().allowedTargets) });
      } else if (route === "/v1/research/cve-matching") {
        if (Object.keys(body).some((key) => key !== "cpe") || typeof body.cpe !== "string") throw new Error("Provide one complete CPE 2.3 name.");
        result = await matchCvesByCpe(body.cpe, process.env);
      } else if (route === "/v1/research/exploitdb-search") {
        if (Object.keys(body).some((key) => key !== "query") || typeof body.query !== "string") throw new Error("Provide one product or vulnerability search phrase.");
        result = await searchExploitDbReferences(body.query, { searchsploitPath: toolPaths.searchsploit });
      } else if (route === "/v1/research/evidence-register") {
        if (Object.keys(body).some((key) => !["evidencePath", "caseId", "source", "collectedBy", "notes"].includes(key)) || typeof body.evidencePath !== "string") throw new Error("Provide evidencePath and optional case metadata only.");
        result = await registerEvidence(body.evidencePath, { caseId: body.caseId, source: body.source, collectedBy: body.collectedBy, notes: body.notes }, process.env);
      } else if (route === "/v1/research/evidence-verify") {
        if (Object.keys(body).length !== 0) throw new Error("Evidence chain verification accepts an empty JSON object only.");
        result = await verifyEvidenceChain(process.env);
      } else if (route === "/v1/research/evidence-public-key") {
        if (Object.keys(body).length !== 0) throw new Error("Public-key export accepts an empty JSON object only.");
        result = await exportEvidencePublicKey(process.env);
      } else if (route === "/v1/research/evidence-timestamp") {
        if (Object.keys(body).length !== 0) throw new Error("Evidence timestamping accepts an empty JSON object only.");
        result = await timestampEvidenceChain(process.env);
      } else if (route === "/v1/research/wireless-capabilities") {
        if (Object.keys(body).length !== 0) throw new Error("Wireless capability inspection accepts an empty JSON object only.");
        result = await inspectWirelessCapabilities(toolPaths.iw);
      } else if (route === "/v1/research/log-correlation") {
        if (Object.keys(body).some((key) => key !== "evidencePath") || typeof body.evidencePath !== "string") throw new Error("Provide only evidencePath for log correlation.");
        const file = await readEvidenceFile(body.evidencePath, process.env, [".log", ".txt"]);
        result = correlateLogText(file.buffer.toString("utf8"));
        result.input = { fileName: path.basename(file.path), sizeBytes: file.size };
      } else if (route === "/v1/research/threat-lookup") {
        if (Object.keys(body).some((key) => key !== "ip") || typeof body.ip !== "string") throw new Error("Provide only one IP address for threat lookup.");
        result = await lookupAbuseIpDb(body.ip, process.env);
      } else {
        request.resume(); sendJson(response, 404, { error: "RESEARCH_ROUTE_NOT_FOUND" }); return;
      }
      sendJson(response, 200, { result });
    } catch (error) {
      const statusCode = error?.name === "AbortError" ? 504 : error?.statusCode || (String(error?.message || "").includes("not configured") ? 503 : 400);
      sendJson(response, statusCode, { error: error instanceof Error ? error.message : "Research request rejected." });
    }
    return;
  }

  if (request.method === "POST" && route === "/v1/malware-sandbox/submit") {
    try {
      const body = await readJsonBody(request);
      if (Object.keys(body).some((key) => !["evidencePath", "confirmation"].includes(key)) || typeof body.evidencePath !== "string" || typeof body.confirmation !== "string") throw new Error("Provide one evidencePath and explicit CAPE confirmation only.");
      const result = await submitToCapeSandbox(body.evidencePath, body.confirmation, process.env);
      sendJson(response, 202, { result });
    } catch (error) { sendJson(response, 400, { error: error instanceof Error ? error.message : "CAPE submission failed." }); }
    return;
  }

  if (request.method === "POST" && route === "/v1/malware-sandbox/status") {
    try {
      const body = await readJsonBody(request);
      if (Object.keys(body).length !== 1 || !(typeof body.taskId === "string" || typeof body.taskId === "number")) throw new Error("Provide one CAPE taskId only.");
      const result = await getCapeTaskStatus(body.taskId, process.env);
      sendJson(response, 200, { result });
    } catch (error) { sendJson(response, 400, { error: error instanceof Error ? error.message : "CAPE status lookup failed." }); }
    return;
  }

  if (request.method === "POST" && route === "/v1/jobs") {
    try {
      const body = await readJsonBody(request);
      const spec = await buildExecutionSpec(body, { toolPaths });
      const job = jobManager.submit(spec);
      sendJson(response, 202, { job });
    } catch (error) {
      const statusCode = error?.statusCode || (String(error?.message || "").includes("concurrency limit") ? 429 : String(error?.message || "").includes("not found on the companion PATH") ? 503 : 400);
      sendJson(response, statusCode, { error: error instanceof Error ? error.message : "Execution request rejected." });
    }
    return;
  }

  if (request.method === "GET" && route === "/v1/jobs") {
    sendJson(response, 200, { jobs: jobManager.list() });
    return;
  }

  const jobMatch = route.match(/^\/v1\/jobs\/([a-f0-9]{16,64})$/i);
  if (jobMatch && request.method === "GET") {
    const job = jobManager.get(jobMatch[1]);
    if (!job) { sendJson(response, 404, { error: "JOB_NOT_FOUND" }); return; }
    sendJson(response, 200, { job });
    return;
  }

  if (jobMatch && request.method === "DELETE") {
    const job = jobManager.cancel(jobMatch[1]);
    if (!job) { sendJson(response, 404, { error: "JOB_NOT_FOUND" }); return; }
    sendJson(response, 200, { job });
    return;
  }

  if (request.method !== "GET" && request.method !== "POST" && request.method !== "DELETE") {
    request.resume(); response.setHeader("Allow", "GET, POST, DELETE"); sendJson(response, 405, { error: "METHOD_NOT_ALLOWED" }); return;
  }
  request.resume();
  sendJson(response, 404, { error: "NOT_FOUND" });
}

const server = serverFactory(serverOptions, (request, response) => {
  void handle(request, response).catch((error) => {
    if (!response.headersSent) sendJson(response, 500, { error: error instanceof Error ? error.message : "Internal companion error." });
    else response.destroy();
  });
});
server.requestTimeout = 10_000;
server.headersTimeout = 12_000;
server.keepAliveTimeout = 3_000;
server.listen(PORT, HOST, () => {
  const scheme = isLoopback ? "http" : "https";
  process.stdout.write(`ENIGMA Companion ${VERSION} ready\n`);
  process.stdout.write(`Endpoint: ${scheme}://${HOST}:${PORT}\n`);
  process.stdout.write(`Environment: ${environment} / ${process.platform} / ${os.arch()}\n`);
  process.stdout.write(`Allowed targets: ${getCompanionExecutionConfig().allowedTargets.length} exact host(s)\n`);
  process.stdout.write(`APK directory: ${process.env.ENIGMA_APK_DIR ? "configured" : "not configured"}\n`);
  process.stdout.write(`Metasploit lab mode: ${process.env.ENIGMA_LAB_MODE === "1" ? "enabled" : "disabled"}\n`);
  process.stdout.write("Execution is limited to fixed safe actions; arbitrary commands and exploit launch are not available. Read-only research endpoints now include passive DNS/CT, NVD CPE lookup, imported topology and static Android/payload review.\n");
  process.stdout.write(`Companion token (copy once into ENIGMA X): ${token}\n`);
  if (!process.env.ENIGMA_COMPANION_TOKEN) process.stdout.write("This generated token is temporary. Set ENIGMA_COMPANION_TOKEN to reuse a fixed token after restart.\n");
});

function shutdown() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 3000).unref();
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

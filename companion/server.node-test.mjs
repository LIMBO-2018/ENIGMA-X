import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, mkdir, chmod, writeFile, rm } from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { once } from "node:events";

async function getFreePort() {
  const server = net.createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  return port;
}

async function waitForReady(child, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    let output = "";
    const timeout = setTimeout(() => reject(new Error(`Companion did not start. Output: ${output}`)), timeoutMs);
    child.stdout.on("data", (chunk) => {
      output += chunk.toString();
      if (output.includes("ready") && output.includes("Companion token")) {
        clearTimeout(timeout);
        resolve(output);
      }
    });
    child.stderr.on("data", (chunk) => { output += chunk.toString(); });
    child.once("exit", (code) => {
      clearTimeout(timeout);
      reject(new Error(`Companion exited early (${code}). Output: ${output}`));
    });
  });
}

async function waitForJob(baseUrl, token, id) {
  for (let attempt = 0; attempt < 80; attempt += 1) {
    const response = await fetch(`${baseUrl}/v1/jobs/${id}`, { headers: { Authorization: `Bearer ${token}` } });
    assert.equal(response.status, 200);
    const payload = await response.json();
    if (["COMPLETED", "FAILED", "CANCELLED", "TIMED OUT"].includes(payload.job.status)) return payload.job;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error("Job did not reach a terminal state in the integration test.");
}

test("companion HTTP API authenticates and runs only registered fixed jobs", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "enigma-companion-http-"));
  const bin = path.join(root, "bin");
  const apkDir = path.join(root, "apks");
  const evidenceDir = path.join(root, "evidence");
  const reportDir = path.join(root, "reports");
  const pluginDir = path.join(root, "plugins");
  await mkdir(bin, { recursive: true });
  await mkdir(apkDir, { recursive: true });
  await mkdir(evidenceDir, { recursive: true });
  await mkdir(reportDir, { recursive: true });
  await mkdir(pluginDir, { recursive: true });
  const token = "a".repeat(64);
  const port = await getFreePort();
  const serverPath = path.resolve("companion/server.mjs");
  const stub = `#!/usr/bin/env node\nprocess.stdout.write(process.env.STUB_OUTPUT || "stub ok\\n");\n`;
  for (const name of ["nmap", "nuclei", "msfconsole", "jadx", "apktool", "python3"]) {
    const file = path.join(bin, name);
    await writeFile(file, stub, "utf8");
    await chmod(file, 0o755);
  }
  const apkPath = path.join(apkDir, "sample.apk");
  await writeFile(apkPath, Buffer.from("PK\x03\x04sample"));

  const child = spawn(process.execPath, [serverPath], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      PATH: `${bin}${path.delimiter}${process.env.PATH || ""}`,
      ENIGMA_COMPANION_HOST: "127.0.0.1",
      ENIGMA_COMPANION_PORT: String(port),
      ENIGMA_COMPANION_TOKEN: token,
      ENIGMA_ALLOWED_TARGETS: "lab.example.com",
      ENIGMA_APK_DIR: apkDir,
      ENIGMA_EVIDENCE_DIR: evidenceDir,
      ENIGMA_REPORT_DIR: reportDir,
      ENIGMA_PLUGIN_DIR: pluginDir,
      ENIGMA_LAB_MODE: "1",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  t.after(async () => {
    child.kill("SIGTERM");
    await Promise.race([once(child, "exit"), new Promise((resolve) => setTimeout(resolve, 2000))]);
    await rm(root, { recursive: true, force: true });
  });

  await waitForReady(child);
  const baseUrl = `http://127.0.0.1:${port}`;
  const unauthenticated = await fetch(`${baseUrl}/v1/health`);
  assert.equal(unauthenticated.status, 401);
  for (let index = 0; index < 7; index += 1) {
    const denied = await fetch(`${baseUrl}/v1/health`);
    assert.equal(denied.status, 401);
  }
  const rateLimited = await fetch(`${baseUrl}/v1/health`);
  assert.equal(rateLimited.status, 429);

  const healthResponse = await fetch(`${baseUrl}/v1/health`, { headers: { Authorization: `Bearer ${token}` } });
  assert.equal(healthResponse.status, 200);
  const health = await healthResponse.json();
  assert.equal(health.protocolVersion, 4);
  assert.equal(health.version, "1.6.0");
  assert.equal(healthResponse.headers.get("x-content-type-options"), "nosniff");
  assert.equal(healthResponse.headers.get("x-frame-options"), "DENY");

  const capabilitiesResponse = await fetch(`${baseUrl}/v1/capabilities`, { headers: { Authorization: `Bearer ${token}` } });
  const capabilities = await capabilitiesResponse.json();
  assert.equal(capabilities.execution, "SAFE_ALLOWLISTED_JOBS");
  assert.deepEqual(capabilities.allowedTargets, ["lab.example.com"]);
  assert.equal(capabilities.apkDirectoryConfigured, true);
  assert.equal(capabilities.labModeEnabled, true);
  assert.equal(capabilities.evidenceDirectoryConfigured, true);
  assert.equal(capabilities.system.platform, process.platform);
  assert.equal(capabilities.system.architecture, process.arch);
  assert.equal(capabilities.threatProviders.certificateTransparency, true);
  assert.ok(capabilities.actions.includes("nmap_os_fingerprint"));
  assert.ok(capabilities.actions.includes("nmap_extended_safe_scan"));
  assert.ok(capabilities.actions.includes("metasploit_lab_stop_session"));
  assert.ok(capabilities.actions.includes("wifi_monitor_metadata_capture"));
  assert.equal(capabilities.wirelessCapture.metadataOnly, true);
  assert.equal(capabilities.dynamicSandbox.provider, "CAPE");

  const jobResponse = await fetch(`${baseUrl}/v1/jobs`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ type: "nmap_safe_scan", target: "lab.example.com", confirmation: "I AM AUTHORIZED" }),
  });
  assert.equal(jobResponse.status, 202);
  const submitted = await jobResponse.json();
  const finished = await waitForJob(baseUrl, token, submitted.job.id);
  assert.equal(finished.status, "COMPLETED");
  assert.match(finished.output, /stub ok/);


  await writeFile(path.join(evidenceDir, "sample.har"), JSON.stringify({ log: { entries: [{ request: { url: "https://lab.example.com/" }, response: { status: 200, headers: [] } }] } }));
  const harResponse = await fetch(`${baseUrl}/v1/research/har-review`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ evidencePath: "sample.har" }),
  });
  assert.equal(harResponse.status, 200);
  const har = await harResponse.json();
  assert.equal(har.result.engine, "har-passive-review");
  assert.equal(har.result.summary.entries, 1);

  await writeFile(path.join(evidenceDir, "nmap.xml"), '<nmaprun><host><status state="up"/><address addr="192.0.2.5" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host></nmaprun>');
  const topologyResponse = await fetch(`${baseUrl}/v1/research/topology-review`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ evidencePath: "nmap.xml" }),
  });
  assert.equal(topologyResponse.status, 200);
  assert.equal((await topologyResponse.json()).result.summary.openPorts, 1);

  await writeFile(path.join(evidenceDir, "nuclei.jsonl"), JSON.stringify({ "template-id": "missing-csp", type: "http", host: "https://lab.example.com", "matched-at": "https://lab.example.com/health?token=redact", info: { name: "Missing CSP", severity: "low", tags: ["misconfig"] }, request: "private request", response: "private response" }) + "\n");
  const nucleiResponse = await fetch(`${baseUrl}/v1/research/nuclei-results`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ evidencePath: "nuclei.jsonl" }),
  });
  assert.equal(nucleiResponse.status, 200);
  const nuclei = await nucleiResponse.json();
  assert.equal(nuclei.result.summary.findings, 1);
  assert.equal(nuclei.result.findings[0].matchedAt, "https://lab.example.com/health");
  assert.ok(!JSON.stringify(nuclei).includes("private response"));

  await writeFile(path.join(evidenceDir, "AndroidManifest.xml"), '<manifest package="org.example.test"><uses-permission android:name="android.permission.READ_SMS"/><application android:debuggable="true" /></manifest>');
  const manifestResponse = await fetch(`${baseUrl}/v1/research/manifest-review`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ evidencePath: "AndroidManifest.xml" }),
  });
  assert.equal(manifestResponse.status, 200);
  assert.ok((await manifestResponse.json()).result.findings.some((finding) => finding.code === "APP_DEBUGGABLE"));

  const registerResponse = await fetch(`${baseUrl}/v1/research/evidence-register`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ evidencePath: "nmap.xml", caseId: "IR-2026-01", source: "LAB_SCAN" }),
  });
  assert.equal(registerResponse.status, 200);
  const registered = (await registerResponse.json()).result;
  assert.equal(registered.status, "REGISTERED_SIGNED");
  const verifyResponse = await fetch(`${baseUrl}/v1/research/evidence-verify`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: JSON.stringify({}),
  });
  assert.equal(verifyResponse.status, 200);
  assert.equal((await verifyResponse.json()).result.status, "VERIFIED_SIGNED");

  const publicKeyResponse = await fetch(`${baseUrl}/v1/research/evidence-public-key`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: JSON.stringify({}),
  });
  assert.equal(publicKeyResponse.status, 200);
  assert.equal((await publicKeyResponse.json()).result.status, "PUBLIC_KEY_READY");

  const timestampResponse = await fetch(`${baseUrl}/v1/research/evidence-timestamp`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: JSON.stringify({}),
  });
  assert.equal(timestampResponse.status, 200);
  assert.equal((await timestampResponse.json()).result.status, "NOT_CONFIGURED");

  const signedReportResponse = await fetch(`${baseUrl}/v1/reports/json-signed`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ report: { title: "Lab report", summary: "Verified local test evidence", findings: [{ severity: "LOW", title: "Test finding" }] } }),
  });
  assert.equal(signedReportResponse.status, 201);
  const signedReport = (await signedReportResponse.json()).result;
  const { verifySignedJsonReport } = await import("./forensics-engine.mjs");
  assert.equal(verifySignedJsonReport(signedReport).status, "VALID");
  const signedReportTampered = structuredClone(signedReport); signedReportTampered.payload.summary = "tampered";
  assert.equal(verifySignedJsonReport(signedReportTampered).status, "INVALID");
  const verifySignedEndpoint = await fetch(`${baseUrl}/v1/reports/json-verify`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ envelope: signedReport }),
  });
  assert.equal(verifySignedEndpoint.status, 200);
  assert.equal((await verifySignedEndpoint.json()).result.status, "VALID");

  const sandboxDisabledResponse = await fetch(`${baseUrl}/v1/malware-sandbox/submit`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ evidencePath: "nmap.xml", confirmation: "SUBMIT TO MY ISOLATED CAPE SANDBOX" }),
  });
  assert.equal(sandboxDisabledResponse.status, 400);

  const sandboxStatusDisabled = await fetch(`${baseUrl}/v1/malware-sandbox/status`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ taskId: 1 }),
  });
  assert.equal(sandboxStatusDisabled.status, 400);

  const wirelessResponse = await fetch(`${baseUrl}/v1/research/wireless-capabilities`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: JSON.stringify({}),
  });
  assert.equal(wirelessResponse.status, 200);
  assert.equal((await wirelessResponse.json()).result.status, "NOT_CONFIGURED");

  const webChecksWithoutConfirmation = await fetch(`${baseUrl}/v1/research/web-safe-assessment`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ url: "https://lab.example.com/search", parameter: "q" }),
  });
  assert.equal(webChecksWithoutConfirmation.status, 400);

  const privateIpResponse = await fetch(`${baseUrl}/v1/research/threat-lookup`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ ip: "192.168.1.10" }),
  });
  assert.equal(privateIpResponse.status, 200);
  assert.equal((await privateIpResponse.json()).result.status, "SKIPPED_NON_PUBLIC_IP");

  const workflowListResponse = await fetch(`${baseUrl}/v1/automation/workflows`, { headers: { Authorization: `Bearer ${token}` } });
  assert.equal(workflowListResponse.status, 200);
  assert.ok((await workflowListResponse.json()).workflows.some((workflow) => workflow.id === "log_triage"));

  await writeFile(path.join(evidenceDir, "server.log"), "failed login from 203.0.113.25\n");
  const workflowRunResponse = await fetch(`${baseUrl}/v1/automation/run`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ workflowId: "log_triage", inputs: { logPath: "server.log" } }),
  });
  assert.equal(workflowRunResponse.status, 200);
  assert.equal((await workflowRunResponse.json()).result.steps[0].result.summary.uniqueIpv4, 1);

  const customWorkflowResponse = await fetch(`${baseUrl}/v1/automation/custom-run`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ steps: [{ action: "log-correlation", path: "server.log" }], confirmation: "RUN LOCAL EVIDENCE WORKFLOW" }),
  });
  assert.equal(customWorkflowResponse.status, 200);
  assert.equal((await customWorkflowResponse.json()).result.execution, "LOCAL_EVIDENCE_ONLY");

  const customShellRejected = await fetch(`${baseUrl}/v1/automation/custom-run`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ steps: [{ action: "shell", path: "id" }], confirmation: "RUN LOCAL EVIDENCE WORKFLOW" }),
  });
  assert.equal(customShellRejected.status, 400);

  const aiResponse = await fetch(`${baseUrl}/v1/ai/explain`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ title: "Missing CSP", severity: "MEDIUM", evidenceSummary: "No CSP header in local HAR capture." }),
  });
  assert.equal(aiResponse.status, 200);
  assert.equal((await aiResponse.json()).result.status, "NOT_CONFIGURED");

  const pdfResponse = await fetch(`${baseUrl}/v1/reports/pdf`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ report: { title: "Test report", summary: "Static test evidence.", findings: [{ title: "Missing CSP", severity: "MEDIUM", evidence: "A test HAR response did not include CSP." }] } }),
  });
  assert.equal(pdfResponse.status, 201);
  const pdfResult = (await pdfResponse.json()).result;
  assert.equal(pdfResult.mimeType, "application/pdf");
  assert.equal((await (await import("node:fs/promises")).readFile(pdfResult.outputPath)).subarray(0, 8).toString("ascii"), "%PDF-1.4");

  const htmlResponse = await fetch(`${baseUrl}/v1/reports/html`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ report: { title: "လုံခြုံရေးအစီရင်ခံစာ", summary: "မြန်မာစာ Unicode စမ်းသပ်မှု", findings: [{ title: "HTML escaping", severity: "LOW", evidence: "<script>alert(1)</script>" }] } }),
  });
  assert.equal(htmlResponse.status, 201);
  const htmlResult = (await htmlResponse.json()).result;
  const htmlContent = await (await import("node:fs/promises")).readFile(htmlResult.outputPath, "utf8");
  assert.match(htmlContent, /လုံခြုံရေးအစီရင်ခံစာ/);
  assert.doesNotMatch(htmlContent, /<script>alert/);
  assert.match(htmlContent, /&lt;script&gt;/);

  const pluginInspectResponse = await fetch(`${baseUrl}/v1/plugins/inspect`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ pluginId: "not_installed" }),
  });
  assert.equal(pluginInspectResponse.status, 400);

  const unsupportedResearch = await fetch(`${baseUrl}/v1/research/pcap-analysis`, {
    method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ evidencePath: "../secret.pcap", extra: "no" }),
  });
  assert.equal(unsupportedResearch.status, 400);

  const arbitrary = await fetch(`${baseUrl}/v1/jobs`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ type: "shell", command: "id" }),
  });
  assert.equal(arbitrary.status, 400);

  const outOfAllowlist = await fetch(`${baseUrl}/v1/jobs`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ type: "nmap_safe_scan", target: "other.example.com", confirmation: "I AM AUTHORIZED" }),
  });
  assert.equal(outOfAllowlist.status, 400);

  const apkJobResponse = await fetch(`${baseUrl}/v1/jobs`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ type: "apk_jadx", apkPath: "sample.apk", confirmation: "STATIC ANALYSIS ONLY" }),
  });
  assert.equal(apkJobResponse.status, 202);
  const apkSubmitted = await apkJobResponse.json();
  const apkFinished = await waitForJob(baseUrl, token, apkSubmitted.job.id);
  assert.equal(apkFinished.status, "COMPLETED");
  assert.ok(apkFinished.outputPath.startsWith(apkDir));
});

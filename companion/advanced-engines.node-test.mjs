import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, mkdir, writeFile, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
  buildEvidencePdf,
  buildUnicodeEvidenceHtml,
  writeEvidenceHtml,
  explainFindingWithConfiguredAi,
  inspectPythonPlugin,
  listRegisteredWorkflows,
  runRegisteredWorkflow,
  runCustomEvidenceWorkflow,
  runTrustedPythonPlugin,
  writeEvidencePdf,
  writeUnicodeEvidencePdf,
} from "./advanced-engines.mjs";

async function fixtureDir(t) {
  const root = await mkdtemp(path.join(os.tmpdir(), "enigma-advanced-test-"));
  t.after(async () => rm(root, { recursive: true, force: true }));
  const evidence = path.join(root, "evidence"); const reports = path.join(root, "reports"); const plugins = path.join(root, "plugins");
  await mkdir(evidence); await mkdir(reports); await mkdir(plugins);
  return { root, evidence, reports, plugins };
}

test("AI explanation is not configured unless server-side HTTPS provider credentials exist", async () => {
  const result = await explainFindingWithConfiguredAi({ title: "Missing CSP", severity: "MEDIUM", evidenceSummary: "No CSP header in captured response." }, {});
  assert.equal(result.status, "NOT_CONFIGURED");
  await assert.rejects(() => explainFindingWithConfiguredAi({ title: "x", severity: "BOGUS", evidenceSummary: "y" }, {}), /Severity must be/i);
});

test("registered automation workflows reject arbitrary workflow IDs and unsupported fields", async (t) => {
  const { evidence } = await fixtureDir(t);
  await writeFile(path.join(evidence, "server.log"), "auth failed from 203.0.113.4\n");
  assert.ok(listRegisteredWorkflows().some((item) => item.id === "log_triage"));
  const result = await runRegisteredWorkflow("log_triage", { logPath: "server.log" }, { ENIGMA_EVIDENCE_DIR: evidence });
  assert.equal(result.status, "COMPLETED");
  assert.equal(result.steps[0].result.summary.uniqueIpv4, 1);
  await assert.rejects(() => runRegisteredWorkflow("shell", { command: "id" }, {}), /not registered/i);
  await assert.rejects(() => runRegisteredWorkflow("log_triage", { logPath: "server.log", command: "id" }, { ENIGMA_EVIDENCE_DIR: evidence }), /unsupported fields/i);
});

test("custom evidence workflow composes only allowlisted read-only analyzers", async (t) => {
  const { evidence } = await fixtureDir(t);
  await writeFile(path.join(evidence, "server.log"), "failed auth from 203.0.113.9\nfailed auth from 203.0.113.9\n");
  const result = await runCustomEvidenceWorkflow([
    { action: "log-correlation", path: "server.log" },
  ], { ENIGMA_EVIDENCE_DIR: evidence });
  assert.equal(result.execution, "LOCAL_EVIDENCE_ONLY");
  assert.equal(result.stepCount, 1);
  assert.equal(result.steps[0].result.summary.uniqueIpv4, 1);
  await assert.rejects(() => runCustomEvidenceWorkflow([{ action: "shell", path: "id" }], { ENIGMA_EVIDENCE_DIR: evidence }), /registered action/i);
  await assert.rejects(() => runCustomEvidenceWorkflow([{ action: "log-correlation", path: "../outside.log" }], { ENIGMA_EVIDENCE_DIR: evidence }), /below|outside/i);
  await assert.rejects(() => runCustomEvidenceWorkflow(Array.from({ length: 9 }, () => ({ action: "log-correlation", path: "server.log" })), { ENIGMA_EVIDENCE_DIR: evidence }), /between 1 and 8/i);
});

test("PDF renderer creates a structurally complete PDF and writes it to the configured folder", async (t) => {
  const { reports } = await fixtureDir(t);
  const input = { title: "ENIGMA research report", summary: "Static evidence review; token=must-not-leak no active requests made.", findings: [{ title: "Missing CSP", severity: "MEDIUM", evidence: "HAR capture had no CSP response header; api_key=must-not-leak", remediation: "Define a restrictive policy and validate in staging.", source: "sample.har" }] };
  const pdf = buildEvidencePdf(input);
  assert.equal(pdf.subarray(0, 8).toString("ascii"), "%PDF-1.4");
  assert.ok(pdf.toString("ascii").includes("startxref"));
  assert.equal(pdf.toString("ascii").includes("must-not-leak"), false);
  const result = await writeEvidencePdf(input, { ENIGMA_REPORT_DIR: reports });
  const saved = await readFile(result.outputPath);
  assert.equal(saved.subarray(0, 8).toString("ascii"), "%PDF-1.4");
  assert.equal(result.mimeType, "application/pdf");
});

test("UTF-8 HTML report preserves Burmese and safely escapes untrusted content", async (t) => {
  const { reports } = await fixtureDir(t);
  const input = { title: "လုံခြုံရေးအစီရင်ခံစာ", summary: "မြန်မာစာ စမ်းသပ်မှု", findings: [{ title: "Output encoding", severity: "LOW", evidence: "<script>alert(1)</script>" }] };
  const html = buildUnicodeEvidenceHtml(input);
  assert.match(html, /charset=\"utf-8\"/);
  assert.match(html, /လုံခြုံရေးအစီရင်ခံစာ/);
  assert.doesNotMatch(html, /<script>alert/);
  assert.match(html, /&lt;script&gt;/);
  const saved = await writeEvidenceHtml(input, { ENIGMA_REPORT_DIR: reports });
  assert.equal(saved.mimeType, "text/html; charset=utf-8");
  assert.match(await readFile(saved.outputPath, "utf8"), /မြန်မာစာ/);
});

test("Python plugin inspection requires manifest policy and an exact trusted hash", async (t) => {
  const { plugins } = await fixtureDir(t);
  const folder = path.join(plugins, "offline_summary"); await mkdir(folder);
  const script = "import json,sys\ndata=json.load(sys.stdin)\nprint(json.dumps({'count':len(data.get('items',[]))}))\n";
  await writeFile(path.join(folder, "main.py"), script);
  await writeFile(path.join(folder, "manifest.json"), JSON.stringify({ id: "offline_summary", name: "Offline Summary", version: "1.0.0", runtime: "python3", network: false, permissions: ["offline:json-input"] }));
  const hash = createHash("sha256").update(script).digest("hex");
  const result = await inspectPythonPlugin("offline_summary", { env: { ENIGMA_PLUGIN_DIR: plugins, ENIGMA_TRUSTED_PLUGIN_SHA256: `offline_summary=${hash}` }, bwrapPath: null, prlimitPath: null, pythonPath: null });
  assert.equal(result.hashTrusted, true);
  assert.equal(result.executionEnabled, false);
  assert.equal(result.status, "SANDBOX_UNAVAILABLE");
  const sandboxOptions = { env: { ENIGMA_PLUGIN_DIR: plugins, ENIGMA_TRUSTED_PLUGIN_SHA256: `offline_summary=${hash}` }, bwrapPath: "/usr/bin/bwrap", prlimitPath: "/usr/bin/prlimit", pythonPath: "/usr/bin/python3" };
  await assert.rejects(() => runTrustedPythonPlugin("offline_summary", [], sandboxOptions), /JSON object/i);
  await writeFile(path.join(folder, "manifest.json"), JSON.stringify({ id: "offline_summary", name: "Offline Summary", version: "1.0.0", runtime: "python3", network: false, permissions: ["offline:json-input", "filesystem"] }));
  await assert.rejects(() => inspectPythonPlugin("offline_summary", { env: { ENIGMA_PLUGIN_DIR: plugins }, bwrapPath: "/usr/bin/bwrap", prlimitPath: "/usr/bin/prlimit", pythonPath: "/usr/bin/python3" }), /manifest is invalid/i);
});


test("Unicode PDF renderer invokes the configured headless browser and validates the PDF artifact", async (t) => {
  const { reports, root } = await fixtureDir(t);
  const browser = path.join(root, "fake-chromium.mjs");
  await writeFile(browser, `#!/usr/bin/env node\nimport { writeFile } from 'node:fs/promises';\nconst output = process.argv.find((arg) => arg.startsWith('--print-to-pdf='))?.slice('--print-to-pdf='.length);\nif (!output) process.exit(4);\nawait writeFile(output, Buffer.concat([Buffer.from([37,80,68,70,45,49,46,52,10,37,116,101,115,116,10,37,37,69,79,70,10]), Buffer.alloc(120)]));\n`);
  const { chmod } = await import("node:fs/promises");
  await chmod(browser, 0o755);
  const input = { title: "လုံခြုံရေးအစီရင်ခံစာ", summary: "မြန်မာ Unicode", findings: [] };
  const result = await writeUnicodeEvidencePdf(input, { ENIGMA_REPORT_DIR: reports, ENIGMA_PDF_BROWSER: browser });
  assert.equal(result.textSupport, "UNICODE_VIA_SYSTEM_FONTS");
  assert.equal(result.mimeType, "application/pdf");
  const saved = await readFile(result.outputPath);
  assert.equal(saved.subarray(0, 5).toString("ascii"), "%PDF-");
  await assert.rejects(() => writeUnicodeEvidencePdf(input, { ENIGMA_REPORT_DIR: reports }), /ENIGMA_PDF_BROWSER/);

  const weasyprint = path.join(root, "fake-weasyprint.mjs");
  await writeFile(weasyprint, `#!/usr/bin/env node\nimport { writeFile } from 'node:fs/promises';\nconst output = process.argv[3];\nif (!output) process.exit(5);\nawait writeFile(output, Buffer.concat([Buffer.from([37,80,68,70,45,49,46,52,10,37,119,101,97,115,121,10,37,37,69,79,70,10]), Buffer.alloc(120)]));\n`);
  await chmod(weasyprint, 0o755);
  const viaWeasy = await writeUnicodeEvidencePdf(input, { ENIGMA_REPORT_DIR: reports, ENIGMA_PDF_WEASYPRINT: weasyprint });
  assert.equal(viaWeasy.renderer, "WeasyPrint");
  assert.equal((await readFile(viaWeasy.outputPath)).subarray(0, 5).toString("ascii"), "%PDF-");
});

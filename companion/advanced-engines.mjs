import { createHash, randomBytes } from 'node:crypto';
import { mkdir, readFile, realpath, stat, writeFile, rm } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { analyzePcapBuffer, correlateLogText, readEvidenceFile, reviewHarDocument, reviewOpenApiDocument } from './research-engines.mjs';
import { analyzeJadxOutputTree, analyzePayloadMetadata, analyzePcapNgWithTshark, reviewAndroidManifestXml, reviewNmapXml } from './arsenal-engines.mjs';

const MAX_PLUGIN_INPUT = 8 * 1024;
const MAX_PLUGIN_OUTPUT = 64 * 1024;
const SAFE_PLUGIN_ID = /^[a-z][a-z0-9_-]{1,47}$/;

function boundedText(value, label, max) {
  if (typeof value !== 'string' || !value.trim() || value.length > max) throw new Error(`${label} must be a non-empty string no longer than ${max} characters.`);
  return value.trim();
}

function redactSecrets(value) {
  return value
    .replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED]')
    .replace(/(password|passwd|token|api[_-]?key|secret|authorization)\s*[:=]\s*[^\s,;]+/gi, '$1=[REDACTED]')
    .slice(0, 3000);
}

export async function explainFindingWithConfiguredAi(input, env = process.env) {
  const title = redactSecrets(boundedText(input?.title, 'Finding title', 200));
  const severity = boundedText(input?.severity, 'Severity', 20).toUpperCase();
  const evidenceSummary = redactSecrets(boundedText(input?.evidenceSummary, 'Evidence summary', 3000));
  const question = typeof input?.question === 'string' ? redactSecrets(input.question).slice(0, 1000) : 'Explain impact and remediation.';
  if (!['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'UNKNOWN'].includes(severity)) throw new Error('Severity must be INFO, LOW, MEDIUM, HIGH, CRITICAL or UNKNOWN.');
  const endpoint = env.ENIGMA_AI_API_URL;
  const apiKey = env.ENIGMA_AI_API_KEY;
  const model = env.ENIGMA_AI_MODEL || 'gpt-4o-mini';
  if (!endpoint || !apiKey) return { status: 'NOT_CONFIGURED', provider: 'OpenAI-compatible HTTPS endpoint', detail: 'Set ENIGMA_AI_API_URL and ENIGMA_AI_API_KEY on the companion host. The mobile app does not store the API key.' };
  let url;
  try { url = new URL(endpoint); } catch { throw new Error('ENIGMA_AI_API_URL must be a valid HTTPS chat-completions endpoint.'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) throw new Error('AI provider must use HTTPS and must not include URL credentials, query strings or fragments.');
  if (url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname.endsWith('.local')) throw new Error('Local AI endpoints are not supported by the remote provider adapter.');

  const controller = new AbortController(); const timeout = setTimeout(() => controller.abort(), 20_000);
  try {
    const response = await fetch(url, {
      method: 'POST', redirect: 'error', signal: controller.signal,
      headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        model,
        temperature: 0.2,
        max_tokens: 600,
        messages: [
          { role: 'system', content: 'You are an application security analyst. Explain only the evidence supplied. Separate observed fact, plausible risk, and unknowns. Do not claim exploitability from missing headers or static schema signals alone. Do not provide exploit payloads, persistence, credential theft, evasion, or destructive instructions. Never invent source citations; say when external verification is needed.' },
          { role: 'user', content: `Finding: ${title}\nSeverity label: ${severity}\nEvidence summary: ${evidenceSummary}\nQuestion: ${question}\nReturn concise sections: Interpretation, Limitations, Defensive remediation.` },
        ],
      }),
    });
    if (!response.ok) throw new Error(`Configured AI provider returned HTTP ${response.status}.`);
    const responseText = await response.text();
    if (Buffer.byteLength(responseText, 'utf8') > 256 * 1024) throw new Error('AI provider response exceeded 256 KB.');
    let data; try { data = JSON.parse(responseText); } catch { throw new Error('AI provider returned invalid JSON.'); }
    const explanation = data?.choices?.[0]?.message?.content;
    if (typeof explanation !== 'string' || !explanation.trim()) throw new Error('AI provider returned no explanation text.');
    return { status: 'COMPLETE', provider: url.hostname, model, retrievedAt: new Date().toISOString(), explanation: explanation.slice(0, 6000), privacy: 'Only the finding title, severity, redacted evidence summary and question were sent. Raw packet captures and logs were not sent.', caveat: 'AI-generated interpretation is advisory and requires analyst verification.' };
  } catch (error) {
    if (error?.name === 'AbortError') throw new Error('AI explanation request timed out.');
    throw error;
  } finally { clearTimeout(timeout); }
}

const BUILTIN_WORKFLOWS = {
  web_evidence_review: { title: 'Web evidence review', description: 'Offline HAR and OpenAPI specification review.', inputs: ['harPath', 'openApiPath'] },
  network_evidence_triage: { title: 'Network evidence triage', description: 'Offline PCAP metadata analysis followed by local log correlation.', inputs: ['pcapPath', 'logPath'] },
  log_triage: { title: 'Local log triage', description: 'Local-only IP and domain frequency correlation.', inputs: ['logPath'] },
};

const CUSTOM_EVIDENCE_ACTIONS = new Set([
  'har-review', 'openapi-review', 'pcap-analysis', 'log-correlation',
  'topology-review', 'manifest-review', 'payload-analysis', 'jadx-behavior-review',
]);

/**
 * Execute a user-composed sequence of explicitly registered, local evidence
 * analyzers. This is not a generic workflow runner: arbitrary commands, URLs,
 * active scans and exploit actions are not part of its schema.
 */
export async function runCustomEvidenceWorkflow(rawSteps, env = process.env, options = {}) {
  if (!Array.isArray(rawSteps) || rawSteps.length < 1 || rawSteps.length > 8) {
    throw new Error('Custom evidence workflow must contain between 1 and 8 registered analysis steps.');
  }
  const steps = [];
  for (let index = 0; index < rawSteps.length; index += 1) {
    const step = rawSteps[index];
    if (!step || typeof step !== 'object' || Array.isArray(step)
      || Object.keys(step).some((key) => !['action', 'path'].includes(key))
      || typeof step.action !== 'string' || !CUSTOM_EVIDENCE_ACTIONS.has(step.action)
      || typeof step.path !== 'string' || !step.path.trim() || step.path.length > 1024) {
      throw new Error(`Step ${index + 1} must contain only a registered action and a contained evidence path.`);
    }
    let result;
    if (step.action === 'har-review') {
      const file = await readEvidenceFile(step.path, env, ['.har', '.json']);
      let doc; try { doc = JSON.parse(file.buffer.toString('utf8')); } catch { throw new Error(`Step ${index + 1}: HAR input is not valid JSON.`); }
      result = reviewHarDocument(doc);
      result.input = { fileName: path.basename(file.path), sizeBytes: file.size };
    } else if (step.action === 'openapi-review') {
      const file = await readEvidenceFile(step.path, env, ['.json']);
      let doc; try { doc = JSON.parse(file.buffer.toString('utf8')); } catch { throw new Error(`Step ${index + 1}: OpenAPI input is not valid JSON.`); }
      result = reviewOpenApiDocument(doc);
      result.input = { fileName: path.basename(file.path), sizeBytes: file.size };
    } else if (step.action === 'pcap-analysis') {
      if (/\.pcapng$/i.test(step.path)) {
        result = await analyzePcapNgWithTshark(step.path, { env, tsharkPath: options.tsharkPath });
      } else {
        const file = await readEvidenceFile(step.path, env, ['.pcap', '.cap']);
        result = analyzePcapBuffer(file.buffer);
        result.input = { fileName: path.basename(file.path), sizeBytes: file.size };
      }
    } else if (step.action === 'log-correlation') {
      const file = await readEvidenceFile(step.path, env, ['.log', '.txt']);
      result = correlateLogText(file.buffer.toString('utf8'));
      result.input = { fileName: path.basename(file.path), sizeBytes: file.size };
    } else if (step.action === 'topology-review') {
      const file = await readEvidenceFile(step.path, env, ['.xml']);
      result = reviewNmapXml(file.buffer.toString('utf8'));
      result.input = { fileName: path.basename(file.path), sizeBytes: file.size };
    } else if (step.action === 'manifest-review') {
      const file = await readEvidenceFile(step.path, env, ['.xml']);
      result = reviewAndroidManifestXml(file.buffer.toString('utf8'));
      result.input = { fileName: path.basename(file.path), sizeBytes: file.size };
    } else if (step.action === 'payload-analysis') {
      result = await analyzePayloadMetadata(step.path, env);
    } else if (step.action === 'jadx-behavior-review') {
      result = await analyzeJadxOutputTree(step.path, env);
    }
    steps.push({ index: index + 1, action: step.action, status: 'COMPLETED', result });
  }
  return {
    workflowId: 'custom-evidence-workflow',
    title: 'Custom Local Evidence Workflow',
    status: 'COMPLETED',
    startedAt: new Date().toISOString(),
    execution: 'LOCAL_EVIDENCE_ONLY',
    stepCount: steps.length,
    steps,
    boundary: 'Only registered evidence analyzers ran. No target was contacted, no shell command was accepted, and no exploit or payload was executed.',
  };
}

export function listRegisteredWorkflows() {
  return Object.entries(BUILTIN_WORKFLOWS).map(([id, workflow]) => ({ id, ...workflow, execution: 'LOCAL_EVIDENCE_ONLY' }));
}

export async function runRegisteredWorkflow(workflowId, input, env = process.env) {
  const workflow = BUILTIN_WORKFLOWS[workflowId];
  if (!workflow) throw new Error('Workflow is not registered. Arbitrary steps are not accepted.');
  if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).some((key) => !workflow.inputs.includes(key))) throw new Error('Workflow input contains unsupported fields.');
  const steps = [];
  if (workflowId === 'web_evidence_review') {
    const har = await readEvidenceFile(input.harPath, env, ['.har', '.json']);
    const openApi = await readEvidenceFile(input.openApiPath, env, ['.json']);
    const harDoc = JSON.parse(har.buffer.toString('utf8'));
    const apiDoc = JSON.parse(openApi.buffer.toString('utf8'));
    steps.push({ id: 'har-review', result: reviewHarDocument(harDoc) });
    steps.push({ id: 'openapi-review', result: reviewOpenApiDocument(apiDoc) });
  } else if (workflowId === 'network_evidence_triage') {
    const pcap = await readEvidenceFile(input.pcapPath, env, ['.pcap', '.cap']);
    const logs = await readEvidenceFile(input.logPath, env, ['.log', '.txt']);
    steps.push({ id: 'pcap-analysis', result: analyzePcapBuffer(pcap.buffer) });
    steps.push({ id: 'log-correlation', result: correlateLogText(logs.buffer.toString('utf8')) });
  } else {
    const logs = await readEvidenceFile(input.logPath, env, ['.log', '.txt']);
    steps.push({ id: 'log-correlation', result: correlateLogText(logs.buffer.toString('utf8')) });
  }
  return { workflowId, title: workflow.title, status: 'COMPLETED', startedAt: new Date().toISOString(), execution: 'LOCAL_EVIDENCE_ONLY', steps };
}

function ascii(value) {
  return String(value ?? '').normalize('NFKD').replace(/[^\x20-\x7E]/g, '?');
}

function wrap(text, max = 92) {
  const words = ascii(text).replace(/\s+/g, ' ').trim().split(' ');
  const lines = []; let current = '';
  for (const word of words) {
    if (!word) continue;
    if (current && `${current} ${word}`.length > max) { lines.push(current); current = word; }
    else current = current ? `${current} ${word}` : word;
  }
  if (current) lines.push(current);
  return lines.length ? lines : [''];
}

function escapePdfText(value) { return ascii(value).replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)'); }

export function buildEvidencePdf(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('Report payload must be an object.');
  const title = redactSecrets(boundedText(input.title, 'Report title', 160));
  const summary = redactSecrets(boundedText(input.summary, 'Report summary', 3000));
  const findings = Array.isArray(input.findings) ? input.findings : [];
  if (findings.length > 50) throw new Error('A PDF report can contain at most 50 findings.');
  const lines = [
    'ENIGMA X / SECURITY RESEARCH REPORT',
    `Title: ${title}`,
    `Generated: ${new Date().toISOString()}`,
    '', 'EXECUTIVE SUMMARY', ...wrap(summary), '', 'FINDINGS',
  ];
  findings.forEach((finding, index) => {
    if (!finding || typeof finding !== 'object') return;
    const severity = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'UNKNOWN'].includes(String(finding.severity).toUpperCase()) ? String(finding.severity).toUpperCase() : 'UNKNOWN';
    lines.push(`${index + 1}. [${severity}] ${redactSecrets(boundedText(String(finding.title ?? 'Untitled finding'), 'Finding title', 200))}`);
    if (typeof finding.evidence === 'string' && finding.evidence.trim()) lines.push(...wrap(`Evidence: ${redactSecrets(finding.evidence).slice(0, 1200)}`));
    if (typeof finding.remediation === 'string' && finding.remediation.trim()) lines.push(...wrap(`Remediation: ${redactSecrets(finding.remediation).slice(0, 1200)}`));
    if (typeof finding.source === 'string' && finding.source.trim()) lines.push(...wrap(`Source: ${redactSecrets(finding.source).slice(0, 300)}`));
    lines.push('');
  });
  if (typeof input.analystNotes === 'string' && input.analystNotes.trim()) lines.push('ANALYST NOTES', ...wrap(redactSecrets(input.analystNotes).slice(0, 3000)), '');
  lines.push('LIMITATIONS', 'This report contains only the supplied findings and evidence summaries.', 'AI-generated content, if included, is advisory. Validate each claim independently.', 'Non-ASCII characters are replaced because this built-in PDF font uses a basic Latin character set.');
  const pageLines = [];
  for (let index = 0; index < lines.length; index += 48) pageLines.push(lines.slice(index, index + 48));
  const objects = [];
  objects[1] = '<< /Type /Catalog /Pages 2 0 R >>';
  objects[3] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>';
  const pageRefs = [];
  pageLines.forEach((pageLinesList, pageIndex) => {
    const pageObjectId = 4 + pageIndex * 2;
    const contentObjectId = pageObjectId + 1;
    pageRefs.push(`${pageObjectId} 0 R`);
    const commands = ['BT', '/F1 9 Tf', '50 755 Td', '12 TL'];
    pageLinesList.forEach((line) => commands.push(`(${escapePdfText(line)}) Tj`, 'T*'));
    commands.push('ET');
    const content = commands.join('\n');
    objects[pageObjectId] = `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents ${contentObjectId} 0 R >>`;
    objects[contentObjectId] = `<< /Length ${Buffer.byteLength(content, 'ascii')} >>\nstream\n${content}\nendstream`;
  });
  objects[2] = `<< /Type /Pages /Kids [${pageRefs.join(' ')}] /Count ${pageRefs.length} >>`;
  let pdf = '%PDF-1.4\n%ENIGMAX\n';
  const offsets = [0];
  for (let id = 1; id < objects.length; id += 1) {
    offsets[id] = Buffer.byteLength(pdf, 'ascii');
    pdf += `${id} 0 obj\n${objects[id]}\nendobj\n`;
  }
  const xrefOffset = Buffer.byteLength(pdf, 'ascii');
  pdf += `xref\n0 ${objects.length}\n0000000000 65535 f \n`;
  for (let id = 1; id < objects.length; id += 1) pdf += `${String(offsets[id]).padStart(10, '0')} 00000 n \n`;
  pdf += `trailer\n<< /Size ${objects.length} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  return Buffer.from(pdf, 'ascii');
}

export async function writeEvidencePdf(input, env = process.env) {
  if (!env.ENIGMA_REPORT_DIR) throw new Error('Set ENIGMA_REPORT_DIR to a dedicated report output folder.');
  const reportDir = path.resolve(env.ENIGMA_REPORT_DIR);
  await mkdir(reportDir, { recursive: true, mode: 0o700 });
  const root = await realpath(reportDir);
  const name = `enigma-report-${Date.now()}-${randomBytes(4).toString('hex')}.pdf`;
  const outputPath = path.join(root, name);
  const pdf = buildEvidencePdf(input);
  await writeFile(outputPath, pdf, { mode: 0o600, flag: 'wx' });
  return { fileName: name, outputPath, sizeBytes: pdf.length, sha256: createHash('sha256').update(pdf).digest('hex'), mimeType: 'application/pdf' };
}

function parseTrustedHashes(raw = '') {
  const hashes = new Map();
  for (const item of raw.split(/[;,\n]/)) {
    const [id, hash] = item.trim().split('=');
    if (SAFE_PLUGIN_ID.test(id || '') && /^[a-f0-9]{64}$/i.test(hash || '')) hashes.set(id, hash.toLowerCase());
  }
  return hashes;
}

export async function inspectPythonPlugin(pluginId, options = {}) {
  if (typeof pluginId !== 'string' || !SAFE_PLUGIN_ID.test(pluginId)) throw new Error('Plugin ID is invalid.');
  const env = options.env ?? process.env;
  if (!env.ENIGMA_PLUGIN_DIR) throw new Error('Set ENIGMA_PLUGIN_DIR to a dedicated plugin directory.');
  const root = await realpath(path.resolve(env.ENIGMA_PLUGIN_DIR));
  const folder = await realpath(path.join(root, pluginId));
  const relative = path.relative(root, folder);
  if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) throw new Error('Plugin folder must be below ENIGMA_PLUGIN_DIR.');
  const manifestPath = await realpath(path.join(folder, 'manifest.json'));
  const entrypoint = await realpath(path.join(folder, 'main.py'));
  if (!manifestPath.startsWith(`${folder}${path.sep}`) || !entrypoint.startsWith(`${folder}${path.sep}`)) throw new Error('Plugin files must remain within their plugin folder.');
  const manifestInfo = await stat(manifestPath); const scriptInfo = await stat(entrypoint);
  if (!manifestInfo.isFile() || manifestInfo.size > 16 * 1024 || !scriptInfo.isFile() || scriptInfo.size > 256 * 1024) throw new Error('Plugin manifest or entrypoint exceeds the allowed size.');
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  if (manifest.id !== pluginId || typeof manifest.name !== 'string' || typeof manifest.version !== 'string' || manifest.runtime !== 'python3' || manifest.network !== false || !Array.isArray(manifest.permissions) || manifest.permissions.length !== 1 || manifest.permissions[0] !== 'offline:json-input') throw new Error('Plugin manifest is invalid. Only offline:json-input plugins are accepted.');
  const hash = createHash('sha256').update(await readFile(entrypoint)).digest('hex');
  const trustedHash = parseTrustedHashes(env.ENIGMA_TRUSTED_PLUGIN_SHA256).get(pluginId);
  return { id: pluginId, name: manifest.name.slice(0, 120), version: manifest.version.slice(0, 40), runtime: 'python3', permissions: manifest.permissions, entrypointHash: hash, hashTrusted: trustedHash === hash, sandbox: { required: 'bubblewrap + prlimit + isolated network namespace', available: Boolean(options.bwrapPath && options.prlimitPath && options.pythonPath) }, executionEnabled: trustedHash === hash && Boolean(options.bwrapPath && options.prlimitPath && options.pythonPath), status: trustedHash !== hash ? 'NOT_TRUSTED' : !(options.bwrapPath && options.prlimitPath && options.pythonPath) ? 'SANDBOX_UNAVAILABLE' : 'READY' };
}

export async function runTrustedPythonPlugin(pluginId, input, options = {}) {
  const env = options.env ?? process.env;
  const inspected = await inspectPythonPlugin(pluginId, options);
  if (!inspected.executionEnabled) throw new Error(`Plugin execution blocked: ${inspected.status}. Trust the exact SHA-256 and install a working bubblewrap + prlimit sandbox first.`);
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('Python plugin input must be one JSON object.');
  const inputText = JSON.stringify(input);
  if (Buffer.byteLength(inputText) > MAX_PLUGIN_INPUT) throw new Error('Plugin JSON input exceeds 8 KB.');
  const root = await realpath(path.resolve(env.ENIGMA_PLUGIN_DIR));
  const script = path.join(root, pluginId, 'main.py');
  const currentHash = createHash('sha256').update(await readFile(script)).digest('hex');
  if (currentHash !== inspected.entrypointHash) throw new Error('Plugin entrypoint changed after hash verification. Inspect and trust it again.');
  const bwrapArgs = [
    '--die-with-parent', '--new-session', '--unshare-net', '--ro-bind', '/usr', '/usr',
  ];
  for (const directory of ['/lib', '/lib64']) {
    try { await stat(directory); bwrapArgs.push('--ro-bind', directory, directory); } catch { /* optional platform library path */ }
  }
  bwrapArgs.push('--tmpfs', '/tmp', '--proc', '/proc', '--dir', '/plugin', '--ro-bind', script, '/plugin/main.py', '--chdir', '/plugin', '--setenv', 'HOME', '/tmp', '--setenv', 'PYTHONDONTWRITEBYTECODE', '1', options.pythonPath, '-I', '/plugin/main.py');

  return new Promise((resolve, reject) => {
    const child = spawn(options.prlimitPath, ['--cpu=5', '--as=268435456', '--nproc=16', '--fsize=1048576', '--nofile=64', '--', options.bwrapPath, ...bwrapArgs], { shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'], env: { PATH: '/usr/bin:/bin', LANG: 'C.UTF-8' } });
    let stdout = ''; let stderr = ''; let outputSize = 0; let settled = false;
    const timeout = setTimeout(() => { if (!settled) { child.kill('SIGKILL'); reject(new Error('Python plugin exceeded the 5-second execution limit.')); settled = true; } }, 5000);
    const collect = (target, chunk) => {
      outputSize += chunk.length;
      if (outputSize > MAX_PLUGIN_OUTPUT) { child.kill('SIGKILL'); if (!settled) { settled = true; clearTimeout(timeout); reject(new Error('Python plugin output exceeded 64 KB.')); } return; }
      if (target === 'stdout') stdout += chunk.toString('utf8'); else stderr += chunk.toString('utf8');
    };
    child.stdout.on('data', (chunk) => collect('stdout', chunk));
    child.stderr.on('data', (chunk) => collect('stderr', chunk));
    child.on('error', (error) => { if (!settled) { settled = true; clearTimeout(timeout); reject(error); } });
    child.on('close', (code) => {
      if (settled) return;
      settled = true; clearTimeout(timeout);
      if (code !== 0) return reject(new Error(`Sandboxed Python plugin exited with code ${code}: ${stderr.slice(0, 1000)}`));
      try { resolve({ pluginId, status: 'COMPLETED', output: JSON.parse(stdout), sandbox: 'bubblewrap network namespace + resource limits' }); }
      catch { reject(new Error('Python plugin must write one valid JSON object to stdout.')); }
    });
    child.stdin.end(inputText);
  });
}


function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (character) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[character]);
}

export function buildUnicodeEvidenceHtml(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('Report input must be one JSON object.');
  const title = escapeHtml(redactSecrets(boundedText(input.title, 'Report title', 160)));
  const summary = escapeHtml(redactSecrets(boundedText(input.summary, 'Executive summary', 3000)));
  const findings = Array.isArray(input.findings) ? input.findings.slice(0, 100) : [];
  const generatedAt = new Date().toISOString();
  const cards = findings.map((finding, index) => {
    if (!finding || typeof finding !== 'object' || Array.isArray(finding)) return '';
    const severityRaw = String(finding.severity ?? 'UNKNOWN').toUpperCase();
    const severity = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'UNKNOWN'].includes(severityRaw) ? severityRaw : 'UNKNOWN';
    const detail = (label, value, limit) => typeof value === 'string' && value.trim()
      ? `<h3>${label}</h3><p>${escapeHtml(redactSecrets(value).slice(0, limit))}</p>` : '';
    return `<article class="finding"><div class="finding-head"><h2>${index + 1}. ${escapeHtml(redactSecrets(String(finding.title ?? 'Untitled finding')).slice(0, 200))}</h2><span class="severity ${severity.toLowerCase()}">${severity}</span></div>${detail('Evidence', finding.evidence, 2000)}${detail('Remediation', finding.remediation, 2000)}${detail('Source', finding.source, 300)}</article>`;
  }).join('\n');
  return `<!doctype html>
<html lang="my">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title}</title>
<style>
:root{color-scheme:light;font-family:"Noto Sans Myanmar","Myanmar Text","Pyidaungsu","Segoe UI",Arial,sans-serif;color:#17221d;background:#f4f7f5}
*{box-sizing:border-box}body{margin:0;padding:32px;line-height:1.6}.page{max-width:920px;margin:0 auto;background:#fff;padding:40px;border:1px solid #d9e4dd;border-radius:16px}header{border-bottom:3px solid #26734c;padding-bottom:20px;margin-bottom:24px}h1{font-size:28px;margin:0 0 8px}h2{font-size:17px;margin:0}.meta{font-size:12px;color:#53675c}.summary{white-space:pre-wrap;background:#f0f6f2;padding:18px;border-left:4px solid #26734c;border-radius:8px}.finding{padding:18px 0;border-bottom:1px solid #e0e8e3}.finding-head{display:flex;justify-content:space-between;gap:16px;align-items:flex-start}.severity{font-size:11px;font-weight:800;padding:4px 9px;border-radius:999px;background:#e8ece9}.severity.high,.severity.critical{background:#fee9e5;color:#9f2715}.severity.medium{background:#fff2d7;color:#805100}.severity.low{background:#e8f2ff;color:#245b93}h3{font-size:12px;margin:14px 0 2px;color:#426253}p{margin:4px 0;white-space:pre-wrap;overflow-wrap:anywhere}.limits{font-size:11px;color:#627168;margin-top:30px;border-top:1px solid #dce5df;padding-top:14px}@media print{body{padding:0;background:#fff}.page{border:0;border-radius:0;max-width:none;padding:18mm}article{break-inside:avoid}button{display:none}}
</style></head>
<body><main class="page"><header><div class="meta">ENIGMA X · EVIDENCE REPORT</div><h1>${title}</h1><div class="meta">Generated: ${escapeHtml(generatedAt)} · Findings: ${findings.length}</div></header>
<h2>Executive Summary</h2><div class="summary">${summary}</div><h2 style="margin-top:28px">Findings</h2>${cards || '<p>No findings were supplied.</p>'}
<div class="limits">This report contains only supplied summaries. Verify all findings against original evidence. AI-generated interpretations are advisory. HTML is UTF-8 and uses fonts available on the viewing device; print-to-PDF output depends on the installed Burmese/Unicode fonts and browser print settings.</div></main></body></html>`;
}

export async function writeEvidenceHtml(input, env = process.env) {
  if (!env.ENIGMA_REPORT_DIR) throw new Error('Set ENIGMA_REPORT_DIR to a dedicated report output folder.');
  const reportDir = path.resolve(env.ENIGMA_REPORT_DIR);
  await mkdir(reportDir, { recursive: true, mode: 0o700 });
  const root = await realpath(reportDir);
  const name = `enigma-report-${Date.now()}-${randomBytes(4).toString('hex')}.html`;
  const outputPath = path.join(root, name);
  const html = buildUnicodeEvidenceHtml(input);
  const buffer = Buffer.from(html, 'utf8');
  await writeFile(outputPath, buffer, { mode: 0o600, flag: 'wx' });
  return { fileName: name, outputPath, sizeBytes: buffer.length, sha256: createHash('sha256').update(buffer).digest('hex'), mimeType: 'text/html; charset=utf-8', printHint: 'Open the HTML report in a browser and use Print → Save as PDF. Unicode rendering uses installed system fonts.' };
}


function runHeadlessBrowser(browserPath, args, timeoutMs = 45_000) {
  return new Promise((resolve, reject) => {
    const child = spawn(browserPath, args, { shell: false, windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, LANG: 'C.UTF-8' } });
    let stderr = '';
    const timeout = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('Unicode PDF browser exceeded the 45-second time limit.')); }, timeoutMs);
    child.stderr?.on('data', (chunk) => { if (stderr.length < 16_000) stderr += chunk.toString('utf8'); });
    child.on('error', (error) => { clearTimeout(timeout); reject(new Error(`Unable to start the configured Unicode PDF renderer: ${error.message}`)); });
    child.on('close', (code) => {
      clearTimeout(timeout);
      if (code === 0) resolve();
      else reject(new Error(`Unicode PDF renderer failed with exit code ${code}: ${stderr.slice(0, 800)}`));
    });
  });
}

export async function writeUnicodeEvidencePdf(input, env = process.env) {
  if (!env.ENIGMA_REPORT_DIR) throw new Error('Set ENIGMA_REPORT_DIR to a dedicated report output folder.');
  const pdfEngine = env.ENIGMA_PDF_WEASYPRINT ? 'weasyprint' : 'browser';
  const rendererPath = env.ENIGMA_PDF_WEASYPRINT || env.ENIGMA_PDF_BROWSER;
  if (!rendererPath) throw new Error('Unicode PDF export requires either ENIGMA_PDF_WEASYPRINT (WeasyPrint) or ENIGMA_PDF_BROWSER (Chromium/Chrome/Edge). The UTF-8 HTML report remains available without a renderer.');
  const reportDir = path.resolve(env.ENIGMA_REPORT_DIR);
  await mkdir(reportDir, { recursive: true, mode: 0o700 });
  const root = await realpath(reportDir);
  const nonce = randomBytes(6).toString('hex');
  const htmlPath = path.join(root, `.enigma-print-${nonce}.html`);
  const outputPath = path.join(root, `enigma-report-unicode-${Date.now()}-${nonce}.pdf`);
  const html = buildUnicodeEvidenceHtml(input);
  await writeFile(htmlPath, Buffer.from(html, 'utf8'), { mode: 0o600, flag: 'wx' });
  try {
    const args = pdfEngine === 'weasyprint'
      ? [htmlPath, outputPath]
      : [
        '--headless=new', '--disable-gpu', '--disable-extensions', '--disable-background-networking',
        '--disable-sync', '--disable-javascript', '--disable-remote-fonts', '--no-pdf-header-footer',
        `--print-to-pdf=${outputPath}`, pathToFileURL(htmlPath).href,
      ];
    await runHeadlessBrowser(rendererPath, args);
    const info = await stat(outputPath);
    if (!info.isFile() || info.size < 100 || info.size > 20 * 1024 * 1024) throw new Error('Browser did not produce a valid PDF file within the 20 MB limit.');
    const buffer = await readFile(outputPath);
    if (buffer.subarray(0, 5).toString('ascii') !== '%PDF-') throw new Error('Browser output does not have a valid PDF signature.');
    return {
      fileName: path.basename(outputPath), outputPath, sizeBytes: buffer.length,
      sha256: createHash('sha256').update(buffer).digest('hex'), mimeType: 'application/pdf',
      textSupport: 'UNICODE_VIA_SYSTEM_FONTS', renderer: pdfEngine === 'weasyprint' ? 'WeasyPrint' : path.basename(rendererPath),
      caveat: 'Burmese/Unicode glyph shaping depends on a correctly installed and licensed local font such as Noto Sans Myanmar or Pyidaungsu on the Companion host. The report HTML is generated internally with escaped input and local CSS; no font files are bundled.',
    };
  } finally {
    await rm(htmlPath, { force: true });
  }
}

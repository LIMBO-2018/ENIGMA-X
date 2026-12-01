import { createHash } from 'node:crypto';
import net from 'node:net';
import path from 'node:path';
import { readEvidenceFile } from './research-engines.mjs';

const MAX_SAMPLE_BYTES = 25 * 1024 * 1024;
const SAMPLE_EXTENSIONS = ['.apk', '.dex', '.jar', '.so', '.elf', '.bin', '.exe', '.dll', '.doc', '.docm', '.xls', '.xlsm', '.ps1', '.py', '.js', '.vbs'];

function capeConfig(env) {
  if (env.ENIGMA_CAPE_SUBMIT_ENABLED !== '1') throw new Error('CAPE submission is disabled. Set ENIGMA_CAPE_SUBMIT_ENABLED=1 only after verifying a disposable, isolated CAPE deployment.');
  if (!env.ENIGMA_CAPE_URL || !env.ENIGMA_CAPE_API_TOKEN) throw new Error('Set ENIGMA_CAPE_URL and ENIGMA_CAPE_API_TOKEN on the Companion host.');
  let base;
  try { base = new URL(env.ENIGMA_CAPE_URL); } catch { throw new Error('ENIGMA_CAPE_URL must be a valid URL.'); }
  if (base.username || base.password || base.search || base.hash || base.pathname !== '/' && base.pathname !== '') throw new Error('ENIGMA_CAPE_URL must be an origin only, without credentials, path, query or fragment.');
  const loopback = ['localhost', '127.0.0.1', '::1'].includes(base.hostname) || net.isIP(base.hostname) === 4 && base.hostname.startsWith('127.');
  if (base.protocol !== 'https:' && !(base.protocol === 'http:' && loopback)) throw new Error('CAPE must use HTTPS, except an HTTP loopback lab service.');
  if (!loopback && env.ENIGMA_CAPE_ALLOW_REMOTE !== '1') throw new Error('Remote CAPE submission is blocked by default. Set ENIGMA_CAPE_ALLOW_REMOTE=1 only after reviewing data handling and TLS trust.');
  if (env.ENIGMA_CAPE_API_TOKEN.length < 16 || /\s/.test(env.ENIGMA_CAPE_API_TOKEN)) throw new Error('CAPE API token must contain at least 16 non-whitespace characters.');
  return { base, token: env.ENIGMA_CAPE_API_TOKEN };
}

async function capeRequest(url, token, options = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), options.timeoutMs ?? 15_000);
  try {
    const response = await (options.fetchImpl ?? fetch)(url, {
      method: options.method ?? 'GET', headers: { Accept: 'application/json', Authorization: `Token ${token}`, ...(options.headers ?? {}) },
      ...(options.body ? { body: options.body } : {}), redirect: 'error', signal: controller.signal,
    });
    const declared = Number(response.headers.get('content-length') ?? 0);
    if (declared > 2 * 1024 * 1024) throw new Error('CAPE response exceeded the 2 MB limit.');
    const raw = await response.text();
    if (Buffer.byteLength(raw) > 2 * 1024 * 1024) throw new Error('CAPE response exceeded the 2 MB limit.');
    let data; try { data = JSON.parse(raw); } catch { throw new Error(`CAPE returned non-JSON HTTP ${response.status}.`); }
    if (!response.ok) throw new Error(`CAPE API returned HTTP ${response.status}: ${String(data?.detail ?? data?.error_value ?? data?.error ?? 'request rejected').slice(0, 300)}`);
    return data;
  } catch (error) {
    if (error?.name === 'AbortError') throw new Error('CAPE API request timed out.');
    throw error;
  } finally { clearTimeout(timeout); }
}


function configuredApiPath(raw, fallback, label, taskId) {
  const value = typeof raw === 'string' && raw.trim() ? raw.trim() : fallback;
  if (!value.startsWith('/apiv2/') || value.includes('\\') || value.includes('?') || value.includes('#') || value.split('/').includes('..')) {
    throw new Error(`${label} must be a relative path below /apiv2/ with no query, fragment or traversal segments.`);
  }
  const filled = taskId === undefined ? value : value.replaceAll('{id}', String(taskId));
  if (filled.includes('{') || filled.includes('}')) throw new Error(`${label} contains an unsupported path placeholder.`);
  return filled;
}

function normalizeTaskId(data) {
  const candidates = [data?.task_id, data?.taskId, data?.data?.task_id, data?.data?.task_ids?.[0], data?.task_ids?.[0]];
  const taskId = candidates.find((value) => Number.isSafeInteger(Number(value)) && Number(value) > 0);
  if (!taskId) throw new Error('CAPE accepted a response but did not return a recognizable positive task ID. Check the CAPE task list before retrying to avoid duplicate submissions.');
  return Number(taskId);
}

export async function submitToCapeSandbox(rawEvidencePath, confirmation, env = process.env, options = {}) {
  if (confirmation !== 'SUBMIT TO MY ISOLATED CAPE SANDBOX') throw new Error('Exact confirmation required: SUBMIT TO MY ISOLATED CAPE SANDBOX');
  const { base, token } = capeConfig(env);
  const file = await readEvidenceFile(rawEvidencePath, env, SAMPLE_EXTENSIONS);
  if (file.size > MAX_SAMPLE_BYTES) throw new Error('CAPE sample size is limited to 25 MB.');
  const sha256 = createHash('sha256').update(file.buffer).digest('hex');
  const form = new FormData();
  form.append('file', new Blob([file.buffer], { type: 'application/octet-stream' }), path.basename(file.path));
  const created = await capeRequest(new URL(configuredApiPath(env.ENIGMA_CAPE_SUBMIT_PATH, '/apiv2/tasks/create/file/', 'ENIGMA_CAPE_SUBMIT_PATH'), base), token, { method: 'POST', body: form, timeoutMs: 30_000, fetchImpl: options.fetchImpl });
  const taskId = normalizeTaskId(created);
  return {
    engine: 'cape-dynamic-malware-sandbox', schemaVersion: 1, status: 'SUBMITTED', provider: 'User-configured CAPE Sandbox',
    taskId, sample: { fileName: path.basename(file.path), sizeBytes: file.size, sha256 },
    submittedAt: new Date().toISOString(), statusPath: configuredApiPath(env.ENIGMA_CAPE_STATUS_PATH_TEMPLATE, '/apiv2/tasks/view/{id}/', 'ENIGMA_CAPE_STATUS_PATH_TEMPLATE', taskId),
    caveat: 'This submits the file to the configured CAPE instance for execution inside its disposable analysis VM. Confirm the VM snapshot, no-egress network policy, host isolation, API authentication and data-retention policy on the CAPE host before enabling submission.',
  };
}

export async function getCapeTaskStatus(rawTaskId, env = process.env, options = {}) {
  const taskId = Number(rawTaskId);
  if (!Number.isSafeInteger(taskId) || taskId <= 0 || String(rawTaskId).trim() !== String(taskId)) throw new Error('CAPE task ID must be a positive integer.');
  const { base, token } = capeConfig(env);
  const data = await capeRequest(new URL(configuredApiPath(env.ENIGMA_CAPE_STATUS_PATH_TEMPLATE, '/apiv2/tasks/view/{id}/', 'ENIGMA_CAPE_STATUS_PATH_TEMPLATE', taskId), base), token, { fetchImpl: options.fetchImpl });
  const task = data?.task ?? data?.data ?? data;
  return {
    engine: 'cape-dynamic-malware-sandbox', schemaVersion: 1, taskId,
    status: String(task?.status ?? task?.task_status ?? 'UNKNOWN').slice(0, 40),
    startedOn: task?.started_on ?? task?.startedOn ?? null, completedOn: task?.completed_on ?? task?.completedOn ?? null,
    package: task?.package ?? null, machine: task?.machine ?? null,
    reportAvailable: ['reported', 'completed', 'success', 'done'].includes(String(task?.status ?? '').toLowerCase()),
    provider: 'User-configured CAPE Sandbox', caveat: 'Task metadata only. Retrieve and validate the original CAPE report from the trusted CAPE console; do not treat an automated score as a final malware verdict.',
  };
}

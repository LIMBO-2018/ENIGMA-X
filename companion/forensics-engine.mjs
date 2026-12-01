import {
  createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as signEd25519,
  verify as verifyEd25519, randomBytes,
} from 'node:crypto';
import {
  appendFile, chmod, lstat, mkdir, readFile, realpath, stat, writeFile,
} from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import net from 'node:net';
import path from 'node:path';
import { resolveEvidenceFile } from './research-engines.mjs';

const JOURNAL_NAME = '.enigma-x-evidence-chain.jsonl';
const ZERO_HASH = '0'.repeat(64);
const MAX_JOURNAL_BYTES = 25 * 1024 * 1024;
const MAX_RECORDS = 10_000;
const MAX_TSA_BYTES = 2 * 1024 * 1024;
let writeQueue = Promise.resolve();

function sha256(value) { return createHash('sha256').update(value).digest('hex'); }
function safeText(value, label, max, fallback = '') {
  if (value === undefined || value === null || value === '') return fallback;
  if (typeof value !== 'string' || value.length > max || /[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(value)) throw new Error(`${label} must be plain text no longer than ${max} characters.`);
  return value.trim();
}
function redactNotes(value) {
  return value.replace(/\b(Bearer\s+)[A-Za-z0-9._~+\/-]+=*/gi, '$1[REDACTED]')
    .replace(/(password|passwd|token|api[_-]?key|secret|authorization)\s*[:=]\s*[^\s,;]+/gi, '$1=[REDACTED]');
}
async function getJournalPaths(env) {
  if (!env.ENIGMA_EVIDENCE_DIR) throw new Error('Set ENIGMA_EVIDENCE_DIR to a dedicated evidence folder.');
  const root = await realpath(path.resolve(env.ENIGMA_EVIDENCE_DIR));
  return { root, journalPath: path.join(root, JOURNAL_NAME) };
}

async function getSigningKeys(env, root, create = true) {
  const keyDirRaw = env.ENIGMA_EVIDENCE_KEY_DIR || path.join(root, '.enigma-keys');
  await mkdir(path.resolve(keyDirRaw), { recursive: true, mode: 0o700 });
  const keyDir = await realpath(path.resolve(keyDirRaw));
  const privatePath = path.join(keyDir, 'ed25519-private.pem');
  const publicPath = path.join(keyDir, 'ed25519-public.pem');
  const exists = async (file) => { try { const info = await lstat(file); if (!info.isFile() || info.isSymbolicLink()) throw new Error('Forensic signing key path must be a regular file, not a symlink.'); return true; } catch (error) { if (error?.code === 'ENOENT') return false; throw error; } };
  const hasPrivate = await exists(privatePath);
  const hasPublic = await exists(publicPath);
  if (!hasPrivate && !hasPublic && create) {
    const pair = generateKeyPairSync('ed25519');
    const privatePem = pair.privateKey.export({ type: 'pkcs8', format: 'pem' });
    const publicPem = pair.publicKey.export({ type: 'spki', format: 'pem' });
    await writeFile(privatePath, privatePem, { encoding: 'ascii', mode: 0o600, flag: 'wx' });
    await writeFile(publicPath, publicPem, { encoding: 'ascii', mode: 0o644, flag: 'wx' });
    await chmod(privatePath, 0o600);
    await chmod(publicPath, 0o644);
  } else if (hasPrivate !== hasPublic) {
    throw new Error('Forensic signing key pair is incomplete. Restore both Ed25519 key files from a trusted backup or configure a new case/key directory.');
  }
  if (!(await exists(privatePath)) || !(await exists(publicPath))) return null;
  const privateInfo = await stat(privatePath);
  if (process.platform !== 'win32' && (privateInfo.mode & 0o077) !== 0) throw new Error('Forensic private key permissions are too broad. Set its mode to 0600.');
  const privateKey = createPrivateKey(await readFile(privatePath, 'utf8'));
  const publicKey = createPublicKey(await readFile(publicPath, 'utf8'));
  const publicDer = publicKey.export({ type: 'spki', format: 'der' });
  return { privateKey, publicKey, privatePath, publicPath, keyDir, fingerprint: sha256(publicDer) };
}

async function readJournal(journalPath) {
  try {
    const info = await lstat(journalPath);
    if (!info.isFile() || info.isSymbolicLink() || info.size > MAX_JOURNAL_BYTES) throw new Error('Evidence journal must be a regular file no larger than 25 MB.');
    const raw = await readFile(journalPath, 'utf8');
    const lines = raw.split(/\r?\n/).filter(Boolean);
    if (lines.length > MAX_RECORDS) throw new Error('Evidence journal contains too many records; archive it before continuing.');
    return lines.map((line, index) => { try { return JSON.parse(line); } catch { throw new Error(`Evidence journal has invalid JSON at record ${index + 1}.`); } });
  } catch (error) { if (error?.code === 'ENOENT') return []; throw error; }
}
function recordHash(recordWithoutHash) { return sha256(Buffer.from(JSON.stringify(recordWithoutHash), 'utf8')); }

async function verifyRecords(records, root, env) {
  let previous = ZERO_HASH;
  let chainValid = true;
  let signatureFailures = 0;
  let legacyUnsignedRecords = 0;
  const results = [];
  let publicKey = null;
  let trustedFingerprint = null;
  try {
    const keys = await getSigningKeys(env, root, false);
    publicKey = keys?.publicKey ?? null;
    trustedFingerprint = keys?.fingerprint ?? null;
  } catch { publicKey = null; }

  for (let index = 0; index < records.length; index += 1) {
    const record = records[index];
    const { recordHash: suppliedHash, signature, signatureAlgorithm, signatureKeyFingerprint, ...hashable } = record ?? {};
    const expectedHash = recordHash(hashable);
    const linked = hashable.previousRecordHash === previous;
    const numbered = hashable.sequence === index + 1;
    const hashValid = typeof suppliedHash === 'string' && suppliedHash === expectedHash;
    let signatureStatus = 'UNSIGNED_LEGACY';
    if (!signature) {
      legacyUnsignedRecords += 1;
    } else if (signatureAlgorithm !== 'Ed25519' || !publicKey || signatureKeyFingerprint !== trustedFingerprint) {
      signatureStatus = 'UNVERIFIABLE_KEY';
      signatureFailures += 1;
    } else {
      try {
        const validSignature = verifyEd25519(null, Buffer.from(String(suppliedHash), 'hex'), publicKey, Buffer.from(signature, 'base64'));
        signatureStatus = validSignature ? 'VALID' : 'INVALID';
        if (!validSignature) signatureFailures += 1;
      } catch { signatureStatus = 'INVALID'; signatureFailures += 1; }
    }

    let evidenceStatus = 'NOT_CHECKED';
    try {
      const rel = typeof hashable.evidence?.relativePath === 'string' ? hashable.evidence.relativePath : '';
      if (!rel || path.isAbsolute(rel) || rel.split(/[\\/]/).includes('..')) evidenceStatus = 'INVALID_PATH';
      else {
        const resolved = await realpath(path.resolve(root, rel));
        const relative = path.relative(root, resolved);
        if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) evidenceStatus = 'OUTSIDE_EVIDENCE_ROOT';
        else {
          const info = await stat(resolved);
          if (!info.isFile()) evidenceStatus = 'NOT_A_FILE';
          else evidenceStatus = sha256(await readFile(resolved)) === hashable.evidence.sha256 ? 'MATCH' : 'MISMATCH';
        }
      }
    } catch (error) { evidenceStatus = error?.code === 'ENOENT' ? 'MISSING' : 'UNREADABLE'; }
    const valid = linked && numbered && hashValid;
    if (!valid) chainValid = false;
    results.push({ sequence: hashable.sequence ?? index + 1, event: hashable.event ?? 'UNKNOWN', recordedAt: hashable.recordedAt ?? null, caseId: hashable.caseId ?? null, fileName: hashable.evidence?.fileName ?? null, evidenceSha256: hashable.evidence?.sha256 ?? null, recordHash: suppliedHash ?? null, recordValid: valid, signatureStatus, evidenceStatus });
    previous = typeof suppliedHash === 'string' ? suppliedHash : expectedHash;
  }
  const filesMatch = results.every((item) => item.evidenceStatus === 'MATCH');
  const allSigned = records.length > 0 && legacyUnsignedRecords === 0 && signatureFailures === 0 && results.every((item) => item.signatureStatus === 'VALID');
  const status = records.length === 0 ? 'EMPTY' : !chainValid || !filesMatch || signatureFailures > 0 ? 'ISSUES_FOUND' : allSigned ? 'VERIFIED_SIGNED' : 'VERIFIED_WITH_LEGACY_UNSIGNED_RECORDS';
  return {
    status, chainValid, evidenceFilesMatch: filesMatch, signaturesValid: signatureFailures === 0,
    legacyUnsignedRecords, records: records.length, firstRecordHash: results[0]?.recordHash ?? null,
    latestRecordHash: results.at(-1)?.recordHash ?? null, signatureKeyFingerprint: trustedFingerprint,
    timeline: results,
    caveat: 'Ed25519 signatures verify against the local public-key file; copy the public-key fingerprint to an independent trusted system. RFC 3161 timestamping is a separate optional step. This is not automatically a certified/legal chain-of-custody service.',
  };
}

export async function exportEvidencePublicKey(env = process.env) {
  const { root } = await getJournalPaths(env);
  const keys = await getSigningKeys(env, root, true);
  const publicKeyPem = await readFile(keys.publicPath, 'utf8');
  return { status: 'PUBLIC_KEY_READY', algorithm: 'Ed25519', fingerprintSha256: keys.fingerprint, publicKeyFile: keys.publicPath, publicKeyPem, privateKeyFile: keys.privatePath, privateKeyMode: '0600', instruction: 'Export the public key and fingerprint to an independently controlled case record. Never upload or share the private key.' };
}

export async function registerEvidence(rawPath, metadata = {}, env = process.env) {
  const { root, journalPath } = await getJournalPaths(env);
  if (path.basename(String(rawPath ?? '')) === JOURNAL_NAME) throw new Error('The custody journal cannot register itself as evidence.');
  const extension = path.extname(String(rawPath ?? '')).toLowerCase();
  if (!extension || extension.length > 12) throw new Error('Evidence file must have a normal file extension.');
  const resolved = await resolveEvidenceFile(rawPath, env, [extension]);
  const data = await readFile(resolved.path);
  const info = await stat(resolved.path);
  if (data.length !== info.size) throw new Error('Evidence file changed while it was being registered. Retry with a stable copy.');
  const caseId = safeText(metadata.caseId, 'Case ID', 64, 'UNASSIGNED');
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/i.test(caseId)) throw new Error('Case ID may contain letters, numbers, dot, underscore and hyphen only.');
  const source = safeText(metadata.source, 'Evidence source', 100, 'USER_SUPPLIED');
  const collectedBy = safeText(metadata.collectedBy, 'Collected by', 80, 'UNSPECIFIED');
  const notes = redactNotes(safeText(metadata.notes, 'Notes', 500, ''));
  const relativePath = path.relative(root, resolved.path).split(path.sep).join('/');
  const keys = await getSigningKeys(env, root, true);

  const task = async () => {
    const records = await readJournal(journalPath);
    const previousRecordHash = records.at(-1)?.recordHash ?? ZERO_HASH;
    const hashable = {
      sequence: records.length + 1, event: 'EVIDENCE_REGISTERED', recordedAt: new Date().toISOString(),
      caseId, source, collectedBy, notes, previousRecordHash,
      evidence: { relativePath, fileName: path.basename(resolved.path), sizeBytes: data.length, modifiedAt: info.mtime.toISOString(), sha256: sha256(data) },
    };
    const digest = recordHash(hashable);
    const signature = signEd25519(null, Buffer.from(digest, 'hex'), keys.privateKey).toString('base64');
    const record = { ...hashable, recordHash: digest, signatureAlgorithm: 'Ed25519', signatureKeyFingerprint: keys.fingerprint, signature };
    await appendFile(journalPath, `${JSON.stringify(record)}\n`, { encoding: 'utf8', mode: 0o600, flag: 'a' });
    await chmod(journalPath, 0o600);
    return { status: 'REGISTERED_SIGNED', sequence: record.sequence, caseId, fileName: record.evidence.fileName, sizeBytes: record.evidence.sizeBytes, sha256: record.evidence.sha256, recordedAt: record.recordedAt, recordHash: record.recordHash, previousRecordHash, signatureAlgorithm: record.signatureAlgorithm, signatureKeyFingerprint: keys.fingerprint, publicKeyFile: keys.publicPath, journal: JOURNAL_NAME, caveat: 'Signed with the local Ed25519 key. Preserve the public-key fingerprint independently and configure an RFC 3161 TSA for independent time evidence.' };
  };
  const pending = writeQueue.then(task);
  writeQueue = pending.catch(() => {});
  return pending;
}

export async function verifyEvidenceChain(env = process.env) {
  const { root, journalPath } = await getJournalPaths(env);
  return verifyRecords(await readJournal(journalPath), root, env);
}



function canonicalJson(value, depth = 0) {
  if (depth > 24) throw new Error('Signed JSON report nesting exceeds 24 levels.');
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('Signed JSON report contains a non-finite number.');
    return value;
  }
  if (Array.isArray(value)) {
    if (value.length > 5000) throw new Error('Signed JSON report array exceeds 5000 entries.');
    return value.map((item) => canonicalJson(item, depth + 1));
  }
  if (typeof value === 'object' && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) {
    const entries = Object.entries(value);
    if (entries.length > 1000) throw new Error('Signed JSON report object exceeds 1000 properties.');
    const normalized = Object.create(null);
    for (const [key, item] of entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      if (['__proto__', 'prototype', 'constructor'].includes(key)) throw new Error('Signed JSON report contains a prohibited property name.');
      normalized[key] = canonicalJson(item, depth + 1);
    }
    return normalized;
  }
  throw new Error('Signed JSON report contains an unsupported value.');
}

export async function signJsonReportPayload(report, env = process.env) {
  if (!report || typeof report !== 'object' || Array.isArray(report)) throw new Error('A JSON report object is required.');
  const payload = canonicalJson(report);
  const canonical = JSON.stringify(payload);
  const bytes = Buffer.from(canonical, 'utf8');
  if (bytes.length > 100 * 1024) throw new Error('Signed JSON report payload is limited to 100 KB.');
  const { root } = await getJournalPaths(env);
  const keys = await getSigningKeys(env, root, true);
  const payloadSha256 = sha256(bytes);
  const signature = signEd25519(null, bytes, keys.privateKey).toString('base64');
  const publicKeyPem = await readFile(keys.publicPath, 'utf8');
  return {
    schema: 'enigma-x-signed-json-report', schemaVersion: 1, algorithm: 'Ed25519',
    canonicalization: 'UTF-8 JSON with recursively sorted object keys; array order preserved.',
    signedAt: new Date().toISOString(), payloadSha256, signature,
    keyFingerprintSha256: keys.fingerprint, publicKeyPem, payload,
    caveat: 'Signature proves integrity against the included public key. Independently preserve and trust the fingerprint; signedAt is local system time, not an independent timestamp. Use the RFC 3161 evidence timestamp workflow when independent time evidence is required.',
  };
}

export function verifySignedJsonReport(envelope) {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)
    || envelope.schema !== 'enigma-x-signed-json-report' || envelope.schemaVersion !== 1
    || envelope.algorithm !== 'Ed25519' || typeof envelope.signature !== 'string' || envelope.signature.length > 512
    || typeof envelope.payloadSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(envelope.payloadSha256)
    || typeof envelope.publicKeyPem !== 'string' || envelope.publicKeyPem.length > 16 * 1024
    || typeof envelope.keyFingerprintSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(envelope.keyFingerprintSha256)) {
    throw new Error('Signed JSON report envelope is malformed.');
  }
  const payload = canonicalJson(envelope.payload);
  const bytes = Buffer.from(JSON.stringify(payload), 'utf8');
  if (bytes.length > 100 * 1024) throw new Error('Signed JSON report payload is limited to 100 KB.');
  const actualHash = sha256(bytes);
  if (!envelope.publicKeyPem.includes('-----BEGIN PUBLIC KEY-----') || envelope.publicKeyPem.includes('PRIVATE KEY')) throw new Error('A public Ed25519 key is required; private keys are never accepted in report envelopes.');
  const publicKey = createPublicKey(envelope.publicKeyPem);
  const fingerprint = sha256(publicKey.export({ type: 'spki', format: 'der' }));
  const hashMatches = actualHash === envelope.payloadSha256;
  const fingerprintMatches = fingerprint === envelope.keyFingerprintSha256;
  let signatureValid = false;
  try { signatureValid = verifyEd25519(null, bytes, publicKey, Buffer.from(envelope.signature, 'base64')); } catch { signatureValid = false; }
  return { status: hashMatches && fingerprintMatches && signatureValid ? 'VALID' : 'INVALID', hashMatches, fingerprintMatches, signatureValid, payloadSha256: actualHash, keyFingerprintSha256: fingerprint, signedAt: typeof envelope.signedAt === 'string' ? envelope.signedAt : null, caveat: 'Local-key signature verification only. Trust the public-key fingerprint through an independent channel; signedAt is not an independent timestamp.' };
}

function runOpenSsl(binary, args, options = {}) {
  const result = spawnSync(binary, args, { encoding: options.encoding ?? 'buffer', timeout: 15_000, maxBuffer: MAX_TSA_BYTES, windowsHide: true });
  if (result.error) throw new Error(`OpenSSL timestamp operation failed: ${result.error.message}`);
  if (result.status !== 0) throw new Error(`OpenSSL timestamp operation rejected the response: ${String(result.stderr ?? '').slice(0, 500)}`);
  return result.stdout;
}

export async function timestampEvidenceChain(env = process.env, options = {}) {
  const { root, journalPath } = await getJournalPaths(env);
  const records = await readJournal(journalPath);
  if (records.length === 0) throw new Error('There is no evidence-chain record to timestamp. Register at least one evidence file first.');
  if (!env.ENIGMA_TSA_URL || !env.ENIGMA_TSA_CA_FILE) return { status: 'NOT_CONFIGURED', detail: 'Set ENIGMA_TSA_URL and ENIGMA_TSA_CA_FILE to a trusted RFC 3161 timestamp authority and its trusted CA certificate bundle.' };
  let tsa;
  try { tsa = new URL(env.ENIGMA_TSA_URL); } catch { throw new Error('ENIGMA_TSA_URL must be a valid RFC 3161 endpoint URL.'); }
  if (tsa.username || tsa.password || tsa.search || tsa.hash) throw new Error('TSA URL cannot contain credentials, query parameters or fragments.');
  const loopback = ['localhost', '127.0.0.1', '::1'].includes(tsa.hostname) || net.isIP(tsa.hostname) === 4 && tsa.hostname.startsWith('127.');
  if (tsa.protocol !== 'https:' && !(tsa.protocol === 'http:' && loopback)) throw new Error('TSA endpoint must use HTTPS, except a loopback lab TSA.');
  const caPath = path.resolve(env.ENIGMA_TSA_CA_FILE);
  const caInfo = await lstat(caPath);
  if (!caInfo.isFile() || caInfo.isSymbolicLink() || caInfo.size > 4 * 1024 * 1024) throw new Error('TSA CA file must be a regular PEM bundle no larger than 4 MB.');
  const openssl = env.ENIGMA_OPENSSL_PATH || 'openssl';
  const latestRecordHash = records.at(-1).recordHash;
  const inputPath = path.join(root, `.enigma-ts-input-${randomBytes(5).toString('hex')}.txt`);
  const queryPath = path.join(root, `.enigma-ts-query-${randomBytes(5).toString('hex')}.tsq`);
  const replyPath = path.join(root, `.enigma-ts-reply-${randomBytes(5).toString('hex')}.tsr`);
  try {
    await writeFile(inputPath, `${latestRecordHash}\n`, { mode: 0o600, flag: 'wx' });
    runOpenSsl(openssl, ['ts', '-query', '-data', inputPath, '-sha256', '-no_nonce', '-out', queryPath]);
    const query = await readFile(queryPath);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 20_000);
    let response;
    try {
      response = await (options.fetchImpl ?? fetch)(tsa, { method: 'POST', headers: { 'Content-Type': 'application/timestamp-query', Accept: 'application/timestamp-reply' }, body: query, redirect: 'error', signal: controller.signal });
    } catch (error) {
      if (error?.name === 'AbortError') throw new Error('RFC 3161 timestamp authority request timed out.');
      throw error;
    } finally { clearTimeout(timeout); }
    if (!response.ok) throw new Error(`RFC 3161 timestamp authority returned HTTP ${response.status}.`);
    const contentType = (response.headers.get('content-type') || '').toLowerCase();
    if (!contentType.includes('timestamp-reply') && !contentType.includes('application/octet-stream')) throw new Error('TSA response content type is not an RFC 3161 timestamp reply.');
    const reply = Buffer.from(await response.arrayBuffer());
    if (!reply.length || reply.length > MAX_TSA_BYTES) throw new Error('TSA reply is empty or exceeds the 2 MB limit.');
    await writeFile(replyPath, reply, { mode: 0o600, flag: 'wx' });
    const verifyText = runOpenSsl(openssl, ['ts', '-verify', '-in', replyPath, '-queryfile', queryPath, '-CAfile', caPath], { encoding: 'utf8' });
    const details = runOpenSsl(openssl, ['ts', '-reply', '-in', replyPath, '-text'], { encoding: 'utf8' });
    const timestampMatch = String(details).match(/Time stamp:\s*(.+)/i);
    const result = {
      status: 'TIMESTAMP_VERIFIED', protocol: 'RFC3161', tsaHost: tsa.host,
      timestamp: timestampMatch?.[1]?.trim() ?? null, latestRecordHash,
      requestSha256: sha256(query), replySha256: sha256(reply), verifyOutput: String(verifyText).trim().slice(0, 300),
      queryFile: path.basename(queryPath), replyFile: path.basename(replyPath),
      verifiedAt: new Date().toISOString(), caveat: 'The TSA signature and certificate chain were verified against the configured CA file. Legal admissibility and TSA trust policy must be assessed for the jurisdiction and case.'
    };
    const metadataPath = path.join(root, `${path.basename(replyPath, '.tsr')}.json`);
    await writeFile(metadataPath, JSON.stringify(result, null, 2), { mode: 0o600, flag: 'wx' });
    return { ...result, metadataFile: path.basename(metadataPath) };
  } finally {
    await Promise.all([inputPath, queryPath].map((file) => import('node:fs/promises').then(({ unlink }) => unlink(file).catch(() => {}))));
  }
}

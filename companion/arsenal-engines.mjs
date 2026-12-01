import { createHash } from 'node:crypto';
import { readFile, readdir, realpath, stat } from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import { spawn } from 'node:child_process';

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const MAX_REMOTE_BYTES = 4 * 1024 * 1024;
const MAX_EVIDENCE_BYTES = 50 * 1024 * 1024;

function validateDomain(raw) {
  if (typeof raw !== 'string') throw new Error('Enter one exact domain name.');
  const domain = raw.trim().toLowerCase().replace(/\.$/, '');
  if (!DOMAIN_RE.test(domain) || domain.includes('..') || net.isIP(domain)) throw new Error('Enter one valid public DNS domain without a URL, wildcard, path or IP address.');
  if (domain === 'localhost' || domain.endsWith('.localhost') || domain.endsWith('.local') || domain.endsWith('.test') || domain.endsWith('.example')) throw new Error('Local and reserved test domains are not accepted for external intelligence lookups.');
  return domain;
}

function requireExactDomainAllowlist(domain, allowedTargets) {
  if (!(allowedTargets instanceof Set) || !allowedTargets.has(domain)) throw new Error('Domain is not in the Companion exact ENIGMA_ALLOWED_TARGETS allowlist. Add the exact domain after confirming authorization.');
}

async function boundedFetchJson(url, options = {}) {
  const timeoutMs = options.timeoutMs ?? 10_000;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await (options.fetchImpl ?? fetch)(url, {
      method: 'GET',
      headers: { Accept: 'application/json', 'User-Agent': 'ENIGMA-X/1.6.0 security-research-client', ...(options.headers ?? {}) },
      redirect: 'error',
      signal: controller.signal,
    });
    const length = Number(response.headers.get('content-length') ?? 0);
    if (length > MAX_REMOTE_BYTES) throw new Error('Remote intelligence response exceeded the 4 MB limit.');
    if (!response.ok) throw new Error(`${options.provider ?? 'Provider'} returned HTTP ${response.status}.`);
    const raw = await response.text();
    if (Buffer.byteLength(raw, 'utf8') > MAX_REMOTE_BYTES) throw new Error('Remote intelligence response exceeded the 4 MB limit.');
    try { return JSON.parse(raw); } catch { throw new Error(`${options.provider ?? 'Provider'} returned invalid JSON.`); }
  } catch (error) {
    if (error?.name === 'AbortError') throw new Error(`${options.provider ?? 'Provider'} request timed out.`);
    throw error;
  } finally { clearTimeout(timeout); }
}

export async function discoverSubdomains(rawDomain, options = {}) {
  const domain = validateDomain(rawDomain);
  requireExactDomainAllowlist(domain, options.allowedTargets ?? new Set());
  const url = new URL('https://crt.sh/');
  url.searchParams.set('q', `%.${domain}`);
  url.searchParams.set('output', 'json');
  url.searchParams.set('exclude', 'expired');
  url.searchParams.set('deduplicate', 'Y');
  const rows = await boundedFetchJson(url, { timeoutMs: 20_000, provider: 'Certificate Transparency (crt.sh)', fetchImpl: options.fetchImpl });
  if (!Array.isArray(rows)) throw new Error('crt.sh returned an unexpected response; no result was recorded.');
  const names = new Set([domain]);
  const certificateIds = new Set();
  for (const row of rows.slice(0, 20_000)) {
    if (!row || typeof row !== 'object') continue;
    if (row.id !== undefined) certificateIds.add(String(row.id));
    const entries = String(row.name_value ?? row.common_name ?? '').split(/[\n,]/);
    for (let item of entries) {
      item = item.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
      if (DOMAIN_RE.test(item) && (item === domain || item.endsWith(`.${domain}`))) names.add(item);
    }
    if (names.size >= 1000) break;
  }
  const subdomains = [...names].filter((name) => name !== domain).sort().slice(0, 500);
  return {
    engine: 'passive-certificate-transparency-subdomain-discovery', schemaVersion: 1,
    domain, provider: 'crt.sh / public Certificate Transparency logs', retrievedAt: new Date().toISOString(),
    certificateLogEntries: certificateIds.size, uniqueNames: subdomains.length, subdomains,
    completeness: 'BEST_EFFORT_PROVIDER_RESULTS',
    caveat: 'Certificate Transparency results are passive certificate names, not proof that DNS currently resolves or that a host is in service. Large-domain results may be incomplete or delayed.',
  };
}

export async function lookupDnsIntelligence(rawDomain, options = {}) {
  const domain = validateDomain(rawDomain);
  requireExactDomainAllowlist(domain, options.allowedTargets ?? new Set());
  const types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CAA', 'SOA'];
  const records = await Promise.all(types.map(async (type) => {
    const url = new URL('https://dns.google/resolve');
    url.searchParams.set('name', domain);
    url.searchParams.set('type', type);
    url.searchParams.set('edns_client_subnet', '0.0.0.0/0');
    try {
      const result = await boundedFetchJson(url, { timeoutMs: 8_000, provider: 'Google Public DNS', fetchImpl: options.fetchImpl });
      const answers = Array.isArray(result.Answer) ? result.Answer.slice(0, 30).map((entry) => ({ type, ttl: Number(entry.TTL) || 0, value: String(entry.data ?? '').slice(0, 500) })) : [];
      return { type, status: Number(result.Status) === 0 ? 'NOERROR' : `DNS_STATUS_${Number(result.Status)}`, dnssecAuthenticated: result.AD === true, answers, comment: typeof result.Comment === 'string' ? result.Comment.slice(0, 200) : undefined };
    } catch (error) {
      return { type, status: 'LOOKUP_FAILED', answers: [], error: error instanceof Error ? error.message : 'DNS lookup failed.' };
    }
  }));
  return { engine: 'dns-over-https-intelligence', schemaVersion: 1, domain, provider: 'Google Public DNS JSON API', retrievedAt: new Date().toISOString(), records, caveat: 'Public DNS answers can vary by resolver, geography and cache state. This is not passive DNS history or proof of asset ownership.' };
}

function extractCvss(metrics) {
  const order = ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'];
  for (const key of order) {
    const entry = metrics?.[key]?.[0];
    if (!entry) continue;
    const data = entry.cvssData ?? {};
    return { version: data.version ?? key, baseScore: data.baseScore ?? null, severity: data.baseSeverity ?? entry.baseSeverity ?? null, vector: data.vectorString ?? null };
  }
  return null;
}

export async function matchCvesByCpe(rawCpe, env = process.env, options = {}) {
  if (typeof rawCpe !== 'string') throw new Error('Provide a CPE 2.3 name.');
  const cpeName = rawCpe.trim();
  const parts = cpeName.split(':');
  if (!cpeName.startsWith('cpe:2.3:') || parts.length !== 13 || !['a', 'o', 'h'].includes(parts[2]) || ['*', '-'].includes(parts[3]) || ['*', '-'].includes(parts[4]) || ['*', '-'].includes(parts[5])) {
    throw new Error('CPE must be a complete cpe:2.3 name with part, vendor, product and version specified.');
  }
  const url = new URL('https://services.nvd.nist.gov/rest/json/cves/2.0');
  url.searchParams.set('cpeName', cpeName);
  url.searchParams.set('isVulnerable', 'true');
  url.searchParams.set('noRejected', 'true');
  url.searchParams.set('resultsPerPage', '20');
  const headers = env.ENIGMA_NVD_API_KEY ? { apiKey: env.ENIGMA_NVD_API_KEY } : {};
  const result = await boundedFetchJson(url, { timeoutMs: 15_000, provider: 'NVD CVE API 2.0', headers, fetchImpl: options.fetchImpl });
  const vulnerabilities = Array.isArray(result.vulnerabilities) ? result.vulnerabilities : [];
  const cves = vulnerabilities.slice(0, 20).map((row) => {
    const cve = row?.cve ?? {};
    const description = Array.isArray(cve.descriptions) ? cve.descriptions.find((item) => item.lang === 'en')?.value : '';
    const references = Array.isArray(cve.references) ? cve.references.slice(0, 8).map((item) => ({ url: item.url, tags: Array.isArray(item.tags) ? item.tags.slice(0, 6) : [] })) : [];
    return { id: cve.id ?? 'UNKNOWN', status: cve.vulnStatus ?? 'UNKNOWN', published: cve.published ?? null, lastModified: cve.lastModified ?? null, description: String(description ?? '').slice(0, 1200), cvss: extractCvss(cve.metrics), references, cisaKev: Array.isArray(cve.cveTags) && cve.cveTags.some((tag) => tag.tags?.includes('CISA-ADP')) };
  });
  return { engine: 'nvd-cpe-vulnerability-matching', schemaVersion: 1, cpeName, provider: 'NIST National Vulnerability Database API 2.0', retrievedAt: new Date().toISOString(), totalResults: Number(result.totalResults) || cves.length, returned: cves.length, cves, matchingNote: 'NVD CPE applicability matching; verify the exact deployed product build, configuration and vendor advisory before treating a match as affected.' };
}

function safeSearchQuery(raw) {
  if (typeof raw !== 'string') throw new Error('Enter a product or vulnerability search phrase.');
  const query = raw.trim().replace(/\s+/g, ' ');
  if (!query || query.length > 100 || !/^[a-z0-9 ._:+()\-]+$/i.test(query) || query.startsWith('-')) throw new Error('Search phrase may contain only letters, numbers, spaces and basic product punctuation (max 100 characters).');
  return query;
}

export async function searchExploitDbReferences(rawQuery, options = {}) {
  const query = safeSearchQuery(rawQuery);
  const binary = options.searchsploitPath;
  if (typeof binary !== 'string' || !binary) return { engine: 'exploit-db-searchsploit', status: 'NOT_CONFIGURED', query, detail: 'Install SearchSploit from the official Exploit-DB repository and reconnect the Companion.' };
  const args = ['--json', ...query.split(' ').slice(0, 10)];
  const output = await new Promise((resolve, reject) => {
    const child = spawn(binary, args, { shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    const chunks = []; let bytes = 0; let stderr = ''; let settled = false;
    const timer = setTimeout(() => { child.kill('SIGKILL'); if (!settled) { settled = true; reject(new Error('SearchSploit lookup timed out.')); } }, 12_000);
    const append = (chunk) => { bytes += chunk.length; if (bytes > 1024 * 1024) { child.kill('SIGKILL'); if (!settled) { settled = true; reject(new Error('SearchSploit output exceeded 1 MB.')); } return; } chunks.push(chunk); };
    child.stdout.on('data', append);
    child.stderr.on('data', (chunk) => { if (stderr.length < 4000) stderr += chunk.toString('utf8').slice(0, 4000 - stderr.length); });
    child.on('error', (error) => { clearTimeout(timer); if (!settled) { settled = true; reject(error); } });
    child.on('close', (code) => {
      clearTimeout(timer); if (settled) return; settled = true;
      const text = Buffer.concat(chunks).toString('utf8').trim();
      if (code !== 0 && !text) return reject(new Error(stderr.trim() || `SearchSploit exited with code ${code}.`));
      let parsed; try { parsed = JSON.parse(text || '{}'); } catch { return reject(new Error('SearchSploit returned invalid JSON. Update its local database and try again.')); }
      resolve(parsed);
    });
  });
  const extract = (items, type) => (Array.isArray(items) ? items : []).slice(0, 100).map((item) => ({ id: String(item.EDB-ID ?? item.edb_id ?? ''), title: String(item.Title ?? item.title ?? '').slice(0, 300), date: String(item.Date ?? item.date ?? '').slice(0, 30), type, platform: String(item.Platform ?? item.platform ?? '').slice(0, 80), path: path.basename(String(item.Path ?? item.path ?? '')) }));
  const results = [
    ...extract(output.RESULTS_EXPLOIT, 'EXPLOIT REFERENCE'),
    ...extract(output.RESULTS_SHELLCODE, 'SHELLCODE REFERENCE'),
    ...extract(output.RESULTS_PAPER, 'PAPER REFERENCE'),
  ];
  return { engine: 'exploit-db-searchsploit', status: 'COMPLETE', query, retrievedAt: new Date().toISOString(), resultCount: results.length, results, caveat: 'Reference metadata only. ENIGMA X does not download, launch, mirror or execute exploit code.' };
}

function decodeXml(text) {
  return String(text ?? '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
}
function attr(tag, name) {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return decodeXml(tag.match(new RegExp(`\\b${escaped}\\s*=\\s*(["'])(.*?)\\1`, 'i'))?.[2] ?? '');
}

export function reviewNmapXml(xmlText) {
  if (typeof xmlText !== 'string' || !xmlText.trim() || xmlText.length > 20 * 1024 * 1024) throw new Error('Nmap XML must be a non-empty document no larger than 20 MB.');
  if (!/<nmaprun\b/i.test(xmlText) || /<!DOCTYPE|<!ENTITY/i.test(xmlText)) throw new Error('Input is not a safe Nmap XML document. DTD/entity declarations are rejected.');
  const hosts = [];
  for (const match of xmlText.matchAll(/<host\b[\s\S]*?<\/host>/gi)) {
    const block = match[0];
    const statusTag = block.match(/<status\b[^>]*>/i)?.[0] ?? '';
    const addresses = [...block.matchAll(/<address\b[^>]*\/?\s*>/gi)].map((m) => ({ address: attr(m[0], 'addr'), type: attr(m[0], 'addrtype') })).filter((x) => x.address);
    const names = [...block.matchAll(/<hostname\b[^>]*\/?\s*>/gi)].map((m) => attr(m[0], 'name')).filter(Boolean).slice(0, 20);
    const ports = [];
    for (const portMatch of block.matchAll(/<port\b[^>]*>[\s\S]*?<\/port>/gi)) {
      const portBlock = portMatch[0];
      const open = portBlock.match(/<state\b[^>]*>/i)?.[0] ?? '';
      if (attr(open, 'state') !== 'open') continue;
      const portTag = portBlock.match(/<port\b[^>]*>/i)?.[0] ?? '';
      const serviceTag = portBlock.match(/<service\b[^>]*\/?\s*>/i)?.[0] ?? '';
      ports.push({ port: Number(attr(portTag, 'portid')) || 0, protocol: attr(portTag, 'protocol'), service: attr(serviceTag, 'name') || 'unknown', product: attr(serviceTag, 'product').slice(0, 100), version: attr(serviceTag, 'version').slice(0, 80), tunnel: attr(serviceTag, 'tunnel') || null });
    }
    hosts.push({ status: attr(statusTag, 'state') || 'unknown', addresses, hostnames: names, openPorts: ports.slice(0, 256) });
    if (hosts.length >= 500) break;
  }
  const serviceCounts = new Map();
  for (const host of hosts) for (const port of host.openPorts) serviceCounts.set(`${port.service}/${port.protocol}`, (serviceCounts.get(`${port.service}/${port.protocol}`) ?? 0) + 1);
  return { engine: 'nmap-xml-topology-review', schemaVersion: 1, analyzedAt: new Date().toISOString(), source: 'User-provided Nmap XML; no scan was launched by this import action.', summary: { hosts: hosts.length, upHosts: hosts.filter((x) => x.status === 'up').length, openPorts: hosts.reduce((sum, x) => sum + x.openPorts.length, 0) }, serviceDistribution: [...serviceCounts.entries()].map(([service, hosts]) => ({ service, hosts })).sort((a, b) => b.hosts - a.hosts), topology: hosts, caveat: 'Topology is limited to host and service data contained in the imported Nmap XML. Missing hosts or links are not inferred.' };
}

const PERMISSION_RULES = [
  [/READ_SMS|RECEIVE_SMS|SEND_SMS|RECEIVE_MMS/i, 'HIGH', 'SMS access'],
  [/READ_CALL_LOG|WRITE_CALL_LOG|PROCESS_OUTGOING_CALLS/i, 'HIGH', 'Call-log or call control access'],
  [/READ_CONTACTS|WRITE_CONTACTS/i, 'MEDIUM', 'Contacts access'],
  [/RECORD_AUDIO/i, 'MEDIUM', 'Microphone access'],
  [/CAMERA/i, 'MEDIUM', 'Camera access'],
  [/REQUEST_INSTALL_PACKAGES|INSTALL_PACKAGES/i, 'HIGH', 'Package installation capability'],
  [/SYSTEM_ALERT_WINDOW/i, 'HIGH', 'Overlay window capability'],
  [/MANAGE_EXTERNAL_STORAGE|READ_EXTERNAL_STORAGE|WRITE_EXTERNAL_STORAGE/i, 'MEDIUM', 'Broad storage access'],
  [/QUERY_ALL_PACKAGES/i, 'MEDIUM', 'Installed-package inventory access'],
  [/READ_PHONE_STATE|READ_PHONE_NUMBERS/i, 'MEDIUM', 'Telephony identifiers or state access'],
  [/RECEIVE_BOOT_COMPLETED/i, 'LOW', 'Boot receiver declared'],
];

export function reviewAndroidManifestXml(xmlText) {
  if (typeof xmlText !== 'string' || !xmlText.trim() || xmlText.length > 10 * 1024 * 1024) throw new Error('Decoded AndroidManifest.xml must be a non-empty XML document no larger than 10 MB.');
  if (!/<manifest\b/i.test(xmlText) || /<!DOCTYPE|<!ENTITY/i.test(xmlText)) throw new Error('Input is not a safe decoded Android manifest. Binary AXML must first be decoded with APKTool.');
  const manifestTag = xmlText.match(/<manifest\b[^>]*>/i)?.[0] ?? '';
  const applicationTag = xmlText.match(/<application\b[^>]*>/i)?.[0] ?? '';
  const permissions = [...xmlText.matchAll(/<uses-permission(?:-sdk-\d+)?\b[^>]*>/gi)].map((m) => attr(m[0], 'android:name') || attr(m[0], 'name')).filter(Boolean);
  const features = [...xmlText.matchAll(/<uses-feature\b[^>]*>/gi)].map((m) => ({ name: attr(m[0], 'android:name') || attr(m[0], 'name'), required: attr(m[0], 'android:required') !== 'false' })).filter((x) => x.name).slice(0, 100);
  const components = [];
  for (const type of ['activity', 'activity-alias', 'service', 'receiver', 'provider']) {
    const regex = new RegExp(`<${type}\\b[^>]*>(?:[\\s\\S]*?<\\/${type}\\s*>|)`, 'gi');
    for (const m of xmlText.matchAll(regex)) {
      const tag = m[0].match(new RegExp(`<${type}\\b[^>]*>`, 'i'))?.[0] ?? '';
      const name = attr(tag, 'android:name') || attr(tag, 'name');
      if (!name) continue;
      const exported = attr(tag, 'android:exported');
      const permission = attr(tag, 'android:permission');
      components.push({ type, name: name.slice(0, 180), exported: exported === 'true' ? true : exported === 'false' ? false : null, permission: permission || null });
      if (components.length >= 300) break;
    }
  }
  const findings = [];
  const add = (severity, code, title, evidence) => findings.push({ severity, code, title, evidence });
  for (const [pattern, severity, title] of PERMISSION_RULES) if (permissions.some((permission) => pattern.test(permission))) add(severity, 'PERMISSION_' + title.toUpperCase().replace(/[^A-Z0-9]+/g, '_'), title, 'Declared permission matched a static risk rule.');
  if (attr(applicationTag, 'android:debuggable') === 'true') add('HIGH', 'APP_DEBUGGABLE', 'Application debuggable flag enabled', 'The decoded manifest declares android:debuggable="true".');
  if (attr(applicationTag, 'android:allowBackup') !== 'false') add('LOW', 'APP_BACKUP_NOT_DISABLED', 'Application backup is not explicitly disabled', 'The decoded manifest does not declare android:allowBackup="false".');
  if (attr(applicationTag, 'android:usesCleartextTraffic') === 'true') add('MEDIUM', 'CLEARTEXT_TRAFFIC_ALLOWED', 'Cleartext traffic allowed', 'The application manifest declares usesCleartextTraffic="true".');
  for (const component of components.filter((item) => item.exported === true && !item.permission)) add('MEDIUM', 'EXPORTED_COMPONENT_WITHOUT_PERMISSION', 'Exported component has no manifest permission', `${component.type}: ${component.name}`);
  return { engine: 'android-manifest-static-risk-review', schemaVersion: 1, analyzedAt: new Date().toISOString(), packageName: attr(manifestTag, 'package') || null, versionCode: attr(manifestTag, 'android:versionCode') || null, versionName: attr(manifestTag, 'android:versionName') || null, minSdk: xmlText.match(/<uses-sdk\b[^>]*>/i)?.[0] ? attr(xmlText.match(/<uses-sdk\b[^>]*>/i)[0], 'android:minSdkVersion') || null : null, targetSdk: xmlText.match(/<uses-sdk\b[^>]*>/i)?.[0] ? attr(xmlText.match(/<uses-sdk\b[^>]*>/i)[0], 'android:targetSdkVersion') || null : null, permissions: [...new Set(permissions)].sort(), features, components, findings, summary: { permissions: permissions.length, components: components.length, findings: findings.length }, caveat: 'Static manifest indicators are not proof of malicious behavior. A permission or exported component requires contextual review; the APK was not executed.' };
}

function shannonEntropy(buffer) {
  if (!buffer.length) return 0;
  const counts = new Uint32Array(256);
  for (const byte of buffer) counts[byte]++;
  let entropy = 0;
  for (const count of counts) if (count) { const p = count / buffer.length; entropy -= p * Math.log2(p); }
  return Number(entropy.toFixed(3));
}

export async function analyzePayloadMetadata(rawPath, env = process.env) {
  if (!env.ENIGMA_EVIDENCE_DIR) throw new Error('Set ENIGMA_EVIDENCE_DIR to a dedicated evidence folder.');
  if (typeof rawPath !== 'string' || !rawPath.trim() || rawPath.length > 1024) throw new Error('Enter an evidence file path.');
  const root = await realpath(path.resolve(env.ENIGMA_EVIDENCE_DIR));
  const candidate = path.isAbsolute(rawPath) ? path.resolve(rawPath) : path.resolve(root, rawPath);
  const actual = await realpath(candidate);
  const relative = path.relative(root, actual);
  if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) throw new Error('Payload file must be below ENIGMA_EVIDENCE_DIR.');
  const info = await stat(actual);
  if (!info.isFile() || info.size <= 0 || info.size > MAX_EVIDENCE_BYTES) throw new Error('Payload must be a regular file between 1 byte and 50 MB.');
  const data = await readFile(actual);
  const sha256 = createHash('sha256').update(data).digest('hex');
  const head = data.subarray(0, 16);
  const format = head.subarray(0, 4).toString('hex') === '7f454c46' ? 'ELF'
    : head.subarray(0, 2).toString('ascii') === 'MZ' ? 'PE/DOS'
      : head.subarray(0, 4).toString('ascii') === 'dex\n' ? 'DEX'
        : head.subarray(0, 4).toString('ascii') === 'PK\x03\x04' ? 'ZIP/APK/JAR'
          : head.subarray(0, 5).toString('ascii') === '%PDF-' ? 'PDF' : 'UNKNOWN';
  const asciiStrings = data.toString('latin1').match(/[\x20-\x7e]{5,}/g) ?? [];
  const joined = asciiStrings.join('\n').toLowerCase();
  const signatures = [
    ['SHELL_EXECUTION_REFERENCE', /\b(?:cmd\.exe|powershell(?:\.exe)?|\/bin\/sh|\/system\/bin\/sh)\b/],
    ['DYNAMIC_CODE_LOADING_REFERENCE', /\b(?:dexclassloader|pathclassloader|loadlibrary|system\.load)\b/],
    ['NETWORK_SOCKET_REFERENCE', /\b(?:java\.net\.socket|socket\(|httpclient|okhttp|websocket)\b/],
    ['PERSISTENCE_OR_BOOT_REFERENCE', /\b(?:boot_completed|startup|runonce|scheduledtask)\b/],
    ['ENCODING_OR_OBFUSCATION_REFERENCE', /\b(?:base64|frombase64string|decode\(|xor\b|reflective)\b/],
    ['PRIVILEGE_OR_DEBUG_REFERENCE', /\b(?:supersu|magisk|kernelsu|debuggable|request_install_packages)\b/],
  ];
  const indicators = signatures.filter(([, pattern]) => pattern.test(joined)).map(([code]) => code);
  return { engine: 'static-payload-metadata', schemaVersion: 1, analyzedAt: new Date().toISOString(), file: { name: path.basename(actual), sizeBytes: info.size, sha256, format, entropy: shannonEntropy(data) }, indicators, stringCount: asciiStrings.length, analysis: 'Read-only metadata, magic-byte and bounded ASCII string-pattern review. No file was executed, unpacked or modified.', caveat: 'High entropy or a string indicator is not proof of malware. Validate in an isolated malware-analysis lab.' };
}

export async function analyzeJadxOutputTree(rawPath, env = process.env) {
  const configuredRoot = env.ENIGMA_OUTPUT_DIR || (env.ENIGMA_APK_DIR ? path.join(env.ENIGMA_APK_DIR, '.enigma-x-results') : '');
  if (!configuredRoot) throw new Error('Set ENIGMA_OUTPUT_DIR or ENIGMA_APK_DIR before reviewing JADX output.');
  if (typeof rawPath !== 'string' || !rawPath.trim() || rawPath.length > 1024) throw new Error('Enter a JADX output directory below ENIGMA_OUTPUT_DIR.');
  const root = await realpath(path.resolve(configuredRoot));
  const candidate = await realpath(path.isAbsolute(rawPath) ? path.resolve(rawPath) : path.resolve(root, rawPath));
  const relative = path.relative(root, candidate);
  if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) throw new Error('JADX output directory must be below ENIGMA_OUTPUT_DIR.');
  const info = await stat(candidate);
  if (!info.isDirectory()) throw new Error('JADX output path must be a directory.');
  const files = [];
  const walk = async (dir) => {
    for (const item of await readdir(dir, { withFileTypes: true })) {
      if (files.length >= 3000) return;
      const full = path.join(dir, item.name);
      if (item.isSymbolicLink()) continue;
      if (item.isDirectory()) await walk(full);
      else if (item.isFile() && /\.(?:java|smali|xml|kt)$/i.test(item.name)) files.push(full);
    }
  };
  await walk(candidate);
  let scannedBytes = 0; const counts = new Map();
  const patterns = [
    ['DYNAMIC_CODE_LOADING', /DexClassLoader|PathClassLoader|InMemoryDexClassLoader/g],
    ['COMMAND_EXECUTION', /Runtime\.getRuntime\(\)\.exec|ProcessBuilder\s*\(/g],
    ['ACCESSIBILITY_SERVICE', /BIND_ACCESSIBILITY_SERVICE/g],
    ['DEVICE_ADMIN', /BIND_DEVICE_ADMIN|DeviceAdminReceiver/g],
    ['BOOT_PERSISTENCE', /BOOT_COMPLETED/g],
    ['PACKAGE_INSTALL_REQUEST', /REQUEST_INSTALL_PACKAGES/g],
    ['WEBVIEW_JAVASCRIPT', /setJavaScriptEnabled\s*\(\s*true/g],
    ['NATIVE_LIBRARY_LOAD', /System\.loadLibrary|System\.load\s*\(/g],
    ['HARD_CODED_HTTP_URL', /http:\/\//g],
    ['REFLECTION', /Class\.forName|Method\.invoke/g],
  ];
  for (const file of files) {
    if (scannedBytes >= 50 * 1024 * 1024) break;
    const buffer = await readFile(file);
    scannedBytes += buffer.length;
    const content = buffer.toString('utf8');
    for (const [code, pattern] of patterns) { pattern.lastIndex = 0; const matches = content.match(pattern); if (matches?.length) counts.set(code, (counts.get(code) ?? 0) + matches.length); }
  }
  return { engine: 'jadx-static-behavior-indicators', schemaVersion: 1, analyzedAt: new Date().toISOString(), directory: path.basename(candidate), filesScanned: files.length, bytesScanned: scannedBytes, indicators: [...counts.entries()].map(([code, occurrences]) => ({ code, occurrences })).sort((a, b) => b.occurrences - a.occurrences), caveat: 'These are static code-pattern indicators, not observed runtime behavior or a malware verdict. Code can be obfuscated, unused or benign; APKs are never executed by this analyzer.' };
}

export async function analyzePcapNgWithTshark(rawPath, options = {}) {
  if (typeof rawPath !== 'string' || !rawPath.trim()) throw new Error('Enter a PCAPNG evidence file path.');
  const binary = options.tsharkPath;
  if (!binary) return { engine: 'tshark-pcapng-metadata', status: 'NOT_CONFIGURED', detail: 'Install tshark on the Companion host to analyze PCAPNG files.' };
  const env = options.env ?? process.env;
  if (!env.ENIGMA_EVIDENCE_DIR) throw new Error('Set ENIGMA_EVIDENCE_DIR to a dedicated evidence folder.');
  const root = await realpath(path.resolve(env.ENIGMA_EVIDENCE_DIR));
  const actual = await realpath(path.isAbsolute(rawPath) ? path.resolve(rawPath) : path.resolve(root, rawPath));
  const relative = path.relative(root, actual);
  if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) throw new Error('PCAPNG path must be below ENIGMA_EVIDENCE_DIR.');
  const info = await stat(actual);
  if (!info.isFile() || info.size <= 0 || info.size > MAX_EVIDENCE_BYTES || !/\.pcapng$/i.test(actual)) throw new Error('PCAPNG must be a regular .pcapng file no larger than 50 MB.');
  const fields = ['frame.protocols', 'ip.src', 'ipv6.src', 'tcp.srcport', 'udp.srcport', 'ip.dst', 'ipv6.dst', 'tcp.dstport', 'udp.dstport', 'frame.len', 'dns.qry.name', 'tls.handshake.extensions_server_name', 'tls.handshake.version', 'tls.record.version'];
  const args = ['-n', '-r', actual, '-c', '100000', '-T', 'fields', '-E', 'separator=|', '-E', 'occurrence=f', ...fields.flatMap((field) => ['-e', field])];
  const spawnImpl = options.spawnImpl ?? spawn;
  const output = await new Promise((resolve, reject) => {
    const child = spawnImpl(binary, args, { shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    const chunks = []; let bytes = 0; let stderr = ''; let settled = false;
    const timer = setTimeout(() => { child.kill('SIGKILL'); if (!settled) { settled = true; reject(new Error('tshark analysis timed out.')); } }, 30_000);
    child.stdout.on('data', (chunk) => { bytes += chunk.length; if (bytes > 8 * 1024 * 1024) { child.kill('SIGKILL'); if (!settled) { settled = true; reject(new Error('tshark metadata output exceeded 8 MB.')); } } else chunks.push(chunk); });
    child.stderr.on('data', (chunk) => { if (stderr.length < 3000) stderr += chunk.toString('utf8').slice(0, 3000 - stderr.length); });
    child.on('error', (error) => { clearTimeout(timer); if (!settled) { settled = true; reject(error); } });
    child.on('close', (code) => { clearTimeout(timer); if (settled) return; settled = true; if (code !== 0) return reject(new Error(stderr.trim() || `tshark exited with code ${code}.`)); resolve(Buffer.concat(chunks).toString('utf8')); });
  });
  const protocols = new Map(); const flows = new Map(); const dns = new Map(); const tlsSni = new Map(); const tlsHandshakeVersions = new Map(); const tlsRecordVersions = new Map(); let packetCount = 0;
  for (const line of output.split(/\r?\n/)) {
    if (!line) continue; packetCount++;
    const parts = line.split('|'); const src = parts[1] || parts[2] || 'unknown'; const dst = parts[5] || parts[6] || 'unknown';
    const sport = parts[3] || parts[4] || '0'; const dport = parts[7] || parts[8] || '0'; const length = Number(parts[9]) || 0;
    const names = String(parts[0] || '').split(':').filter(Boolean);
    for (const protocol of names) protocols.set(protocol, (protocols.get(protocol) ?? 0) + 1);
    const left = `${src}:${sport}`; const right = `${dst}:${dport}`; const key = left < right ? `${left} <-> ${right}` : `${right} <-> ${left}`;
    const flow = flows.get(key) ?? { id: `FLOW-${flows.size + 1}`, source: left, destination: right, packets: 0, bytes: 0 };
    flow.packets++; flow.bytes += length; flows.set(key, flow);
    const qname = parts[10]?.trim(); if (qname) dns.set(qname, (dns.get(qname) ?? 0) + 1);
    const sni = parts[11]?.trim().toLowerCase(); if (sni && /^[a-z0-9.-]{1,253}$/.test(sni)) tlsSni.set(sni, (tlsSni.get(sni) ?? 0) + 1);
    const handshakeVersion = parts[12]?.trim().toLowerCase(); if (handshakeVersion) tlsHandshakeVersions.set(handshakeVersion, (tlsHandshakeVersions.get(handshakeVersion) ?? 0) + 1);
    const recordVersion = parts[13]?.trim().toLowerCase(); if (recordVersion) tlsRecordVersions.set(recordVersion, (tlsRecordVersions.get(recordVersion) ?? 0) + 1);
    if (packetCount >= 100_000) break;
  }
  const tlsHandshakeLabel = (version) => ({ '0x0301': 'TLS 1.0', '0x0302': 'TLS 1.1', '0x0303': 'TLS 1.2', '0x0304': 'TLS 1.3', '0xfeff': 'DTLS 1.0', '0xfefd': 'DTLS 1.2' }[String(version).toLowerCase()] ?? String(version).slice(0, 24));
  // TLS 1.3 deliberately uses 0x0303 as the legacy record-layer version;
  // do not infer the negotiated protocol version from tls.record.version.
  const tlsRecordLabel = (version) => ({ '0x0301': 'TLS 1.0 record', '0x0302': 'TLS 1.1 record', '0x0303': 'TLS 1.2 / TLS 1.3 legacy record', '0x0304': 'TLS 1.3 record marker', '0xfeff': 'DTLS 1.0 record', '0xfefd': 'DTLS 1.2 record' }[String(version).toLowerCase()] ?? String(version).slice(0, 24));
  const boundedCounts = (map, keyName) => [...map.entries()].map(([value, packets]) => ({ [keyName]: value, packets })).sort((a, b) => b.packets - a.packets).slice(0, 200);
  return {
    engine: 'tshark-pcapng-metadata', schemaVersion: 2, analyzedAt: new Date().toISOString(),
    capture: { format: 'PCAPNG', packetCount, packetLimitReached: packetCount >= 100_000 },
    protocolDistribution: [...protocols.entries()].map(([protocol, packets]) => ({ protocol, packets })).sort((a, b) => b.packets - a.packets).slice(0, 100),
    flows: [...flows.values()].sort((a, b) => b.packets - a.packets).slice(0, 200),
    dnsQuestions: [...dns.entries()].map(([name, requests]) => ({ name, requests })).sort((a, b) => b.requests - a.requests).slice(0, 300),
    tls: { serverNames: boundedCounts(tlsSni, 'name'), handshakeVersions: [...tlsHandshakeVersions.entries()].map(([version, packets]) => ({ version: tlsHandshakeLabel(version), rawVersion: version, packets })).sort((a, b) => b.packets - a.packets).slice(0, 20), recordVersions: [...tlsRecordVersions.entries()].map(([version, packets]) => ({ version: tlsRecordLabel(version), rawVersion: version, packets })).sort((a, b) => b.packets - a.packets).slice(0, 20) },
    privacy: 'Tshark selected metadata fields only. Packet payloads, credentials and application content are not exported. TLS SNI can disclose hostnames; review before sharing.'
  };
}



/** Normalize Nuclei JSONL scanner output without returning raw request/response data. */
export function parseNucleiJsonl(rawText) {
  if (typeof rawText !== 'string' || !rawText.trim() || Buffer.byteLength(rawText, 'utf8') > 5 * 1024 * 1024) {
    throw new Error('Nuclei JSONL input must be non-empty and no larger than 5 MB.');
  }
  const severities = new Set(['info', 'low', 'medium', 'high', 'critical', 'unknown']);
  const findings = [];
  const seen = new Set();
  let malformedLines = 0;
  const lines = rawText.split(/\r?\n/).filter((line) => line.trim());
  if (lines.length > 10_000) throw new Error('Nuclei JSONL input is limited to 10000 result lines.');
  for (const line of lines) {
    let item;
    try { item = JSON.parse(line); } catch { malformedLines += 1; continue; }
    if (!item || typeof item !== 'object' || Array.isArray(item)) { malformedLines += 1; continue; }
    const info = item.info && typeof item.info === 'object' && !Array.isArray(item.info) ? item.info : {};
    const templateId = typeof item['template-id'] === 'string' ? item['template-id'].slice(0, 160) : 'unknown-template';
    const severityRaw = String(info.severity ?? 'unknown').toLowerCase();
    const severity = severities.has(severityRaw) ? severityRaw.toUpperCase() : 'UNKNOWN';
    const rawMatched = typeof item['matched-at'] === 'string' ? item['matched-at'] : (typeof item.host === 'string' ? item.host : '');
    let matchedAt = rawMatched.slice(0, 2048);
    try {
      const url = new URL(rawMatched);
      if (!['http:', 'https:'].includes(url.protocol)) matchedAt = url.hostname;
      else matchedAt = `${url.origin}${url.pathname}`.slice(0, 512);
    } catch { matchedAt = matchedAt.split(/[?#]/, 1)[0].slice(0, 512); }
    const matcher = typeof item['matcher-name'] === 'string' ? item['matcher-name'].slice(0, 120) : null;
    const protocol = typeof item.type === 'string' ? item.type.slice(0, 32).toLowerCase() : null;
    const key = `${templateId}|${matchedAt}|${matcher ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push({
      id: `NUCLEI-${findings.length + 1}`,
      templateId,
      title: typeof info.name === 'string' ? info.name.slice(0, 240) : templateId,
      severity,
      matchedAt,
      matcher,
      protocol,
      tags: Array.isArray(info.tags) ? info.tags.filter((tag) => typeof tag === 'string').slice(0, 20).map((tag) => tag.slice(0, 48)) : [],
      observedAt: typeof item.timestamp === 'string' ? item.timestamp.slice(0, 48) : null,
      confidence: 'UNVERIFIED',
      disposition: 'REVIEW_REQUIRED',
    });
    if (findings.length >= 1000) break;
  }
  const severityCounts = Object.fromEntries(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN'].map((severity) => [severity, findings.filter((finding) => finding.severity === severity).length]));
  return {
    engine: 'nuclei-jsonl-result-review', schemaVersion: 1, analyzedAt: new Date().toISOString(),
    summary: { inputLines: lines.length, findings: findings.length, malformedLines, severityCounts, truncated: findings.length >= 1000 },
    findings,
    caveat: 'Nuclei result metadata was normalized. No request or response body is returned. Scanner matches require manual reproduction and version/configuration verification; a match is not automatically a confirmed vulnerability.',
  };
}

export function parseIwListOutput(text) {
  if (typeof text !== 'string' || text.length > 512 * 1024) throw new Error('iw capability output is invalid or too large.');
  const lines = text.split(/\r?\n/);
  const modesStart = lines.findIndex((line) => /Supported interface modes:/i.test(line));
  const modes = [];
  if (modesStart >= 0) {
    for (let index = modesStart + 1; index < lines.length; index += 1) {
      const line = lines[index];
      const trimmed = line.trim();
      if (!trimmed) continue;
      const match = trimmed.match(/^\*\s*(.+?)\s*$/);
      if (match) modes.push(match[1].trim());
      else break;
    }
  }
  const frequencies = [];
  for (const line of lines) {
    const match = line.match(/^\s*\*\s*(\d{4,5})\s+MHz\s+\[(\d+)\](?:\s+\(([^)]*)\))?/);
    if (match) frequencies.push({ frequencyMhz: Number(match[1]), channel: Number(match[2]), regulatory: (match[3] ?? '').slice(0, 80) });
    if (frequencies.length >= 256) break;
  }
  const bands = [...new Set(frequencies.map((item) => item.frequencyMhz < 3000 ? '2.4 GHz' : item.frequencyMhz < 5925 ? '5 GHz' : '6 GHz'))];
  return {
    engine: 'linux-wireless-capability-inspection', schemaVersion: 1,
    status: modes.length || frequencies.length ? 'INSPECTED' : 'NO_CAPABILITY_DATA',
    supportedInterfaceModes: [...new Set(modes)].slice(0, 20),
    monitorModeSupported: modes.some((mode) => /^monitor$/i.test(mode)),
    bands, channels: frequencies,
    caveat: 'This is a read-only report of iw-advertised driver capabilities on the Companion host. It does not enable monitor mode, capture frames, inject packets, bypass permissions or prove that an external adapter is connected to the Android phone.',
  };
}

export async function inspectWirelessCapabilities(iwPath, options = {}) {
  if (typeof iwPath !== 'string' || !iwPath) {
    return { engine: 'linux-wireless-capability-inspection', schemaVersion: 1, status: 'NOT_CONFIGURED', detail: 'Install the iw utility on the Companion host to inspect its wireless driver capabilities.' };
  }
  const spawnImpl = options.spawnImpl ?? spawn;
  const output = await new Promise((resolve, reject) => {
    const child = spawnImpl(iwPath, ['list'], { shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = ''; let stderr = ''; let settled = false;
    const timer = setTimeout(() => { child.kill('SIGKILL'); if (!settled) { settled = true; reject(new Error('iw capability inspection timed out.')); } }, 8_000);
    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString('utf8');
      if (stdout.length > 512 * 1024) { child.kill('SIGKILL'); if (!settled) { settled = true; clearTimeout(timer); reject(new Error('iw capability output exceeded 512 KB.')); } }
    });
    child.stderr.on('data', (chunk) => { if (stderr.length < 2048) stderr += chunk.toString('utf8').slice(0, 2048 - stderr.length); });
    child.on('error', (error) => { if (!settled) { settled = true; clearTimeout(timer); reject(error); } });
    child.on('close', (code) => {
      if (settled) return;
      settled = true; clearTimeout(timer);
      if (code !== 0) return reject(new Error(stderr.trim() || `iw exited with code ${code}.`));
      resolve(stdout);
    });
  });
  return { ...parseIwListOutput(output), source: 'iw list on Companion host', inspectedAt: new Date().toISOString() };
}

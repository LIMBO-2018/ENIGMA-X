import { readFile, realpath, stat } from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';

const MAX_EVIDENCE_BYTES = 50 * 1024 * 1024;
const MAX_PCAP_PACKETS = 100_000;
const DOMAIN_RE = /\b(?=.{1,253}\b)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b/ig;
const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;

function assertRecord(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`${label} must be a JSON object.`);
  return value;
}

function headersToMap(headers) {
  const result = new Map();
  for (const item of Array.isArray(headers) ? headers : []) {
    if (!item || typeof item.name !== 'string') continue;
    const key = item.name.trim().toLowerCase();
    if (!key) continue;
    const value = typeof item.value === 'string' ? item.value : '';
    result.set(key, result.has(key) ? `${result.get(key)}, ${value}` : value);
  }
  return result;
}

export async function resolveEvidenceFile(rawPath, env = process.env, allowedExtensions = ['.har', '.json', '.pcap', '.cap', '.log', '.txt']) {
  const configuredRoot = env.ENIGMA_EVIDENCE_DIR;
  if (!configuredRoot) throw new Error('Set ENIGMA_EVIDENCE_DIR to a dedicated evidence folder on the companion.');
  if (typeof rawPath !== 'string' || !rawPath.trim() || rawPath.length > 1024) throw new Error('Enter a file path inside ENIGMA_EVIDENCE_DIR.');
  const root = await realpath(path.resolve(configuredRoot));
  const candidate = path.isAbsolute(rawPath) ? path.resolve(rawPath) : path.resolve(root, rawPath);
  const actual = await realpath(candidate);
  const relative = path.relative(root, actual);
  if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) throw new Error('Evidence path must point to a file below ENIGMA_EVIDENCE_DIR.');
  if (!allowedExtensions.includes(path.extname(actual).toLowerCase())) throw new Error(`File extension must be one of: ${allowedExtensions.join(', ')}.`);
  const info = await stat(actual);
  if (!info.isFile() || info.size <= 0 || info.size > MAX_EVIDENCE_BYTES) throw new Error('Evidence must be a regular file between 1 byte and 50 MB.');
  return { path: actual, size: info.size };
}

export async function readEvidenceFile(rawPath, env = process.env, allowedExtensions) {
  const resolved = await resolveEvidenceFile(rawPath, env, allowedExtensions);
  return { ...resolved, buffer: await readFile(resolved.path) };
}

export function reviewHarDocument(document) {
  assertRecord(document, 'HAR document');
  const entries = document.log?.entries;
  if (!Array.isArray(entries) || entries.length > 20_000) throw new Error('HAR log.entries must be an array with at most 20,000 entries.');
  const findings = [];
  const hostCounts = new Map();
  const checkedHeaders = new Map();
  let httpsEntries = 0;
  let credentialedEntries = 0;
  let corsWildcard = 0;
  let totalBytes = 0;

  const add = (code, severity, title, detail, count = 1) => {
    const existing = findings.find((item) => item.code === code);
    if (existing) existing.occurrences += count;
    else findings.push({ code, severity, title, detail, occurrences: count });
  };

  for (const entry of entries) {
    const urlText = typeof entry?.request?.url === 'string' ? entry.request.url : '';
    let url;
    try { url = new URL(urlText); } catch { continue; }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') continue;
    hostCounts.set(url.hostname, (hostCounts.get(url.hostname) ?? 0) + 1);
    if (url.protocol === 'https:') httpsEntries += 1;
    const requestHeaders = headersToMap(entry.request?.headers);
    const responseHeaders = headersToMap(entry.response?.headers);
    const status = Number(entry.response?.status ?? 0);
    totalBytes += Number(entry.response?.bodySize ?? 0) > 0 ? Number(entry.response.bodySize) : 0;
    if (requestHeaders.has('authorization') || requestHeaders.has('cookie')) credentialedEntries += 1;
    for (const name of ['content-security-policy', 'strict-transport-security', 'x-content-type-options', 'referrer-policy', 'permissions-policy']) {
      if (responseHeaders.has(name)) checkedHeaders.set(name, (checkedHeaders.get(name) ?? 0) + 1);
    }
    if (url.protocol === 'https:' && !responseHeaders.has('strict-transport-security')) add('MISSING_HSTS', 'MEDIUM', 'HSTS header not observed', 'HTTPS responses in this capture did not include Strict-Transport-Security. Check the live response and deployment policy.');
    if (!responseHeaders.has('content-security-policy')) add('MISSING_CSP', 'MEDIUM', 'Content Security Policy not observed', 'A Content-Security-Policy response header was not present in the captured response.');
    if (!responseHeaders.has('x-content-type-options')) add('MISSING_NOSNIFF', 'LOW', 'X-Content-Type-Options not observed', 'The response did not include X-Content-Type-Options: nosniff.');
    if (!responseHeaders.has('referrer-policy')) add('MISSING_REFERRER_POLICY', 'LOW', 'Referrer-Policy not observed', 'The response did not include a Referrer-Policy header.');
    if (!responseHeaders.has('permissions-policy')) add('MISSING_PERMISSIONS_POLICY', 'LOW', 'Permissions-Policy not observed', 'The response did not include a Permissions-Policy header.');
    if (!responseHeaders.has('x-frame-options') && !(responseHeaders.get('content-security-policy') || '').toLowerCase().includes('frame-ancestors')) add('MISSING_FRAME_GUARD', 'MEDIUM', 'Framing protection not observed', 'Neither X-Frame-Options nor CSP frame-ancestors was present in the captured response.');
    const allowOrigin = responseHeaders.get('access-control-allow-origin') || '';
    const allowCredentials = (responseHeaders.get('access-control-allow-credentials') || '').toLowerCase();
    if (allowOrigin.trim() === '*' && allowCredentials === 'true') {
      corsWildcard += 1;
      add('CORS_WILDCARD_CREDENTIALS', 'HIGH', 'Wildcard CORS with credentials', 'The capture contains Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true. Verify the actual browser behavior and gateway configuration.');
    }
    if (responseHeaders.has('server')) add('SERVER_HEADER_DISCLOSURE', 'INFO', 'Server header disclosed', 'A Server response header was present; its value is intentionally omitted from this report.');
    if (responseHeaders.has('x-powered-by')) add('X_POWERED_BY_DISCLOSURE', 'LOW', 'X-Powered-By header disclosed', 'An X-Powered-By response header was present; its value is intentionally omitted.');
    const setCookies = entry.response?.cookies;
    for (const cookie of Array.isArray(setCookies) ? setCookies : []) {
      const cookieName = typeof cookie?.name === 'string' ? cookie.name : 'cookie';
      const secure = Boolean(cookie.secure);
      const httpOnly = Boolean(cookie.httpOnly);
      const sameSite = typeof cookie.sameSite === 'string' ? cookie.sameSite.toLowerCase() : '';
      if (!secure && url.protocol === 'https:') add('COOKIE_MISSING_SECURE', 'MEDIUM', 'Cookie missing Secure attribute', `At least one cookie (${cookieName.slice(0, 32)}) in an HTTPS response did not set Secure.`);
      if (!httpOnly) add('COOKIE_MISSING_HTTPONLY', 'LOW', 'Cookie missing HttpOnly attribute', `At least one cookie (${cookieName.slice(0, 32)}) did not set HttpOnly.`);
      if (!sameSite) add('COOKIE_MISSING_SAMESITE', 'LOW', 'Cookie missing SameSite attribute', `At least one cookie (${cookieName.slice(0, 32)}) did not declare SameSite.`);
    }
    if (status >= 300 && status < 400 && typeof entry.response?.redirectURL === 'string' && entry.response.redirectURL) {
      let redirect;
      try { redirect = new URL(entry.response.redirectURL, url); } catch { redirect = null; }
      if (redirect && redirect.protocol !== 'https:') add('REDIRECT_TO_HTTP', 'MEDIUM', 'Redirect downgraded to HTTP', 'A captured redirect points to a non-HTTPS URL. Review whether downgrade is intended.');
    }
  }

  return {
    engine: 'har-passive-review',
    schemaVersion: 1,
    source: 'User-provided HAR; no network requests were made by ENIGMA X.',
    analyzedAt: new Date().toISOString(),
    summary: { entries: entries.length, httpsEntries, credentialedEntries, hosts: [...hostCounts.entries()].slice(0, 100).map(([host, requests]) => ({ host, requests })), capturedBodyBytes: totalBytes, wildcardCorsCredentialEntries: corsWildcard },
    headerCoverage: Object.fromEntries(checkedHeaders),
    findings: findings.sort((a, b) => ({ HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3 }[a.severity] - ({ HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3 }[b.severity]))),
    privacy: 'Header values, cookies, request bodies, query strings and authorization values are not copied into findings.',
  };
}

export function reviewOpenApiDocument(document) {
  assertRecord(document, 'OpenAPI document');
  const paths = document.paths;
  if (!paths || typeof paths !== 'object' || Array.isArray(paths)) throw new Error('OpenAPI document must contain a paths object.');
  const operations = [];
  const findings = [];
  const globalSecurity = Array.isArray(document.security) ? document.security : null;
  const schemes = document.components?.securitySchemes && typeof document.components.securitySchemes === 'object'
    ? Object.keys(document.components.securitySchemes)
    : [];
  const servers = Array.isArray(document.servers) ? document.servers : [];
  const candidateRules = [
    { code: 'INPUT_REVIEW_SQLI', pattern: /(query|search|filter|sort|orderby|where|expression|sql|condition)/i, detail: 'A parameter name suggests free-form query/filter input. Review server-side parameterization and query construction; no SQL payload was sent.' },
    { code: 'INPUT_REVIEW_XSS', pattern: /(html|markup|comment|description|message|content|template|caption)/i, detail: 'A parameter name suggests user-controlled text or markup. Review output encoding and sanitization in the consuming context; no script or browser payload was injected.' },
    { code: 'INPUT_REVIEW_SSRF', pattern: /(url|uri|callback|webhook|fetch|endpoint|target|redirect)/i, detail: 'A parameter name suggests a server-side URL or destination. Review URL allowlisting, DNS/IP resolution and redirect handling; no outbound test request was made.' },
    { code: 'INPUT_REVIEW_PATH_TRAVERSAL', pattern: /(file|path|filename|template|resource|document|download)/i, detail: 'A parameter name suggests file or path selection. Review canonicalization and storage-boundary enforcement; no traversal string or file-read request was sent.' },
  ];
  const collectPropertyNames = (schema, target = [], depth = 0) => {
    if (!schema || typeof schema !== 'object' || depth > 7 || target.length >= 200) return target;
    if (schema.properties && typeof schema.properties === 'object' && !Array.isArray(schema.properties)) {
      for (const [name, child] of Object.entries(schema.properties)) {
        target.push(String(name).slice(0, 100));
        if (target.length >= 200) break;
        collectPropertyNames(child, target, depth + 1);
      }
    }
    for (const key of ['items', 'additionalProperties', 'not', 'if', 'then', 'else']) {
      if (schema[key] && typeof schema[key] === 'object') collectPropertyNames(schema[key], target, depth + 1);
    }
    for (const key of ['allOf', 'anyOf', 'oneOf']) {
      if (Array.isArray(schema[key])) for (const child of schema[key].slice(0, 20)) collectPropertyNames(child, target, depth + 1);
    }
    return target;
  };
  for (const [route, item] of Object.entries(paths)) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    for (const method of ['get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'trace']) {
      const operation = item[method];
      if (!operation || typeof operation !== 'object') continue;
      const effectiveSecurity = Array.isArray(operation.security) ? operation.security : globalSecurity;
      const hasSecurity = Array.isArray(effectiveSecurity) && effectiveSecurity.length > 0 && effectiveSecurity.some((requirement) => requirement && typeof requirement === 'object' && Object.keys(requirement).length > 0);
      const parameters = [
        ...(Array.isArray(item.parameters) ? item.parameters : []),
        ...(Array.isArray(operation.parameters) ? operation.parameters : []),
      ];
      const parameterNames = parameters.map((parameter) => typeof parameter?.name === 'string' ? parameter.name : '').filter(Boolean);
      const pathParameters = parameters.filter((parameter) => parameter?.in === 'path');
      const hasPathParameter = pathParameters.length > 0;
      const bodyPropertyNames = [];
      const requestContent = operation.requestBody?.content;
      if (requestContent && typeof requestContent === 'object') {
        for (const media of Object.values(requestContent).slice(0, 10)) collectPropertyNames(media?.schema, bodyPropertyNames);
      }
      const allInputNames = [...new Set([...parameterNames, ...bodyPropertyNames])].slice(0, 220);
      const safePath = String(route).slice(0, 240);
      const operationId = typeof operation.operationId === 'string' ? operation.operationId.slice(0, 100) : undefined;
      const responseEntries = operation.responses && typeof operation.responses === 'object' && !Array.isArray(operation.responses) ? Object.keys(operation.responses) : [];
      const pathParamProblems = pathParameters.filter((parameter) => parameter.required !== true).map((parameter) => String(parameter.name ?? '').slice(0, 100));
      operations.push({ method: method.toUpperCase(), path: safePath, hasSecurity, hasPathParameter, inputFieldCount: allInputNames.length, responseCount: responseEntries.length, hasOperationId: Boolean(operationId), operationId });
      if (!hasSecurity) findings.push({ code: 'OPERATION_WITHOUT_SECURITY', severity: 'MEDIUM', method: method.toUpperCase(), path: safePath, detail: 'No effective OpenAPI security requirement is declared for this operation. This is a documentation signal, not proof that the deployed API is unauthenticated.' });
      if (responseEntries.length === 0) findings.push({ code: 'OPERATION_WITHOUT_RESPONSES', severity: 'LOW', method: method.toUpperCase(), path: safePath, detail: 'No response definitions are present. Add documented success and relevant error responses for contract completeness.' });
      if (!operationId) findings.push({ code: 'MISSING_OPERATION_ID', severity: 'INFO', method: method.toUpperCase(), path: safePath, detail: 'No operationId is declared; this can make client generation and inventory mapping less reliable.' });
      if (pathParamProblems.length) findings.push({ code: 'PATH_PARAMETER_NOT_REQUIRED', severity: 'MEDIUM', method: method.toUpperCase(), path: safePath, fields: pathParamProblems, detail: 'OpenAPI path parameters should be marked required: true. Correct the specification and verify route binding in the deployed API.' });
      if (hasPathParameter) {
        const objectIds = pathParameters.filter((parameter) => /(^id$|uuid|user.?id|account.?id|tenant.?id|order.?id|record.?id|resource.?id)/i.test(parameter.name ?? ''));
        findings.push({ code: 'REVIEW_OBJECT_AUTHORIZATION', severity: 'INFO', method: method.toUpperCase(), path: safePath, detail: `${objectIds.length ? `${objectIds.length} identifier-like path parameter(s) were found. ` : ''}Verify object-level authorization and tenant isolation using separately provisioned test accounts.` });
      }
      for (const rule of candidateRules) {
        const candidates = allInputNames.filter((name) => rule.pattern.test(name)).slice(0, 10);
        if (candidates.length) findings.push({ code: rule.code, severity: 'INFO', method: method.toUpperCase(), path: safePath, fields: candidates, detail: rule.detail });
      }
    }
  }
  if (schemes.length === 0) findings.push({ code: 'NO_SECURITY_SCHEMES', severity: 'MEDIUM', detail: 'No reusable components.securitySchemes are defined in the document.' });
  const insecureServerCount = servers.filter((server) => typeof server?.url === 'string' && server.url.startsWith('http://')).length;
  if (insecureServerCount > 0) findings.push({ code: 'HTTP_SERVER_URL', severity: 'MEDIUM', detail: `${insecureServerCount} server URL(s) use HTTP rather than HTTPS in the specification.` });
  return {
    engine: 'openapi-static-review', schemaVersion: 3, analyzedAt: new Date().toISOString(),
    specVersion: typeof document.openapi === 'string' ? document.openapi : 'unknown',
    summary: {
      operations: operations.length,
      securitySchemes: schemes.length,
      operationsWithoutSecurity: operations.filter((item) => !item.hasSecurity).length,
      pathParameterOperations: operations.filter((item) => item.hasPathParameter).length,
      operationsWithoutResponses: operations.filter((item) => item.responseCount === 0).length,
      missingOperationIds: operations.filter((item) => !item.hasOperationId).length,
      passiveCandidateCounts: Object.fromEntries(candidateRules.map((rule) => [rule.code, findings.filter((finding) => finding.code === rule.code).length])),
    },
    operations: operations.slice(0, 300), findings: findings.slice(0, 600),
    caveat: 'Static OpenAPI specification review only. Findings are candidate input-review leads, not vulnerability confirmations. No API endpoints were requested and no runtime access-control or exploit behavior was tested.',
  };
}

function parseDnsName(buffer, offset, limit) {
  const labels = [];
  let cursor = offset;
  let jumped = false;
  let resume = offset;
  let loops = 0;
  while (cursor < limit && loops++ < 128) {
    const length = buffer[cursor];
    if (length === 0) {
      if (!jumped) resume = cursor + 1;
      return { name: labels.join('.'), next: resume };
    }
    if ((length & 0xc0) === 0xc0) {
      if (cursor + 1 >= limit) return null;
      const pointer = ((length & 0x3f) << 8) | buffer[cursor + 1];
      if (pointer >= buffer.length) return null;
      if (!jumped) resume = cursor + 2;
      cursor = pointer;
      jumped = true;
      continue;
    }
    if (length > 63 || cursor + 1 + length > limit) return null;
    labels.push(buffer.subarray(cursor + 1, cursor + 1 + length).toString('ascii').replace(/[^a-z0-9_-]/gi, '').slice(0, 63));
    cursor += 1 + length;
    if (!jumped) resume = cursor;
  }
  return null;
}

function parsePacket(frame, linkType) {
  let offset = 0;
  let etherType = null;
  if (linkType === 1) {
    if (frame.length < 14) return null;
    etherType = frame.readUInt16BE(12);
    offset = 14;
    while (etherType === 0x8100 || etherType === 0x88a8 || etherType === 0x9100) {
      if (frame.length < offset + 4) return null;
      etherType = frame.readUInt16BE(offset + 2);
      offset += 4;
    }
  } else if (linkType === 113) {
    if (frame.length < 16) return null;
    etherType = frame.readUInt16BE(14);
    offset = 16;
  } else if (linkType === 101 || linkType === 12) {
    if (frame.length < 1) return null;
    etherType = (frame[0] >> 4) === 4 ? 0x0800 : (frame[0] >> 4) === 6 ? 0x86dd : null;
  } else if (linkType === 276) {
    if (frame.length < 20) return null;
    etherType = frame.readUInt16BE(0);
    offset = 20;
  } else {
    return { unsupportedLinkType: true };
  }

  if (etherType === 0x0800) {
    if (frame.length < offset + 20 || (frame[offset] >> 4) !== 4) return null;
    const ihl = (frame[offset] & 0x0f) * 4;
    if (ihl < 20 || frame.length < offset + ihl) return null;
    const totalLen = frame.readUInt16BE(offset + 2);
    const proto = frame[offset + 9];
    const src = [...frame.subarray(offset + 12, offset + 16)].join('.');
    const dst = [...frame.subarray(offset + 16, offset + 20)].join('.');
    const fragment = frame.readUInt16BE(offset + 6);
    if ((fragment & 0x1fff) !== 0) return { src, dst, protocol: `IP-${proto}`, srcPort: 0, dstPort: 0, payload: null, bytes: totalLen };
    const l4 = offset + ihl;
    return parseTransport(frame, l4, proto, src, dst, totalLen - ihl);
  }

  if (etherType === 0x86dd) {
    if (frame.length < offset + 40 || (frame[offset] >> 4) !== 6) return null;
    const payloadLength = frame.readUInt16BE(offset + 4);
    const proto = frame[offset + 6];
    const src = formatIpv6(frame.subarray(offset + 8, offset + 24));
    const dst = formatIpv6(frame.subarray(offset + 24, offset + 40));
    if (proto !== 6 && proto !== 17) return { src, dst, protocol: `IP6-${proto}`, srcPort: 0, dstPort: 0, payload: null, bytes: payloadLength };
    return parseTransport(frame, offset + 40, proto, src, dst, payloadLength);
  }
  return null;
}

function formatIpv6(bytes) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(bytes.readUInt16BE(i).toString(16));
  return groups.join(':');
}

function parseTransport(frame, offset, proto, src, dst, ipBytes) {
  if (proto !== 6 && proto !== 17) return { src, dst, protocol: `IP-${proto}`, srcPort: 0, dstPort: 0, payload: null, bytes: ipBytes };
  if (frame.length < offset + 4) return null;
  const srcPort = frame.readUInt16BE(offset);
  const dstPort = frame.readUInt16BE(offset + 2);
  if (proto === 6) {
    if (frame.length < offset + 20) return { src, dst, srcPort, dstPort, protocol: 'TCP', payload: null, bytes: ipBytes };
    const headerLength = (frame[offset + 12] >> 4) * 4;
    const payloadOffset = headerLength >= 20 ? offset + headerLength : offset + 20;
    return { src, dst, srcPort, dstPort, protocol: 'TCP', payload: payloadOffset <= frame.length ? frame.subarray(payloadOffset) : null, bytes: ipBytes };
  }
  if (frame.length < offset + 8) return null;
  return { src, dst, srcPort, dstPort, protocol: 'UDP', payload: frame.subarray(offset + 8), bytes: ipBytes };
}

function extractDnsQuestions(packet, cap) {
  if (packet.protocol !== 'UDP' || (packet.srcPort !== 53 && packet.dstPort !== 53) || !packet.payload || packet.payload.length < 12) return [];
  const payload = packet.payload;
  const qdCount = Math.min(payload.readUInt16BE(4), 8);
  let offset = 12;
  const results = [];
  for (let i = 0; i < qdCount; i++) {
    const parsed = parseDnsName(payload, offset, payload.length);
    if (!parsed || parsed.next + 4 > payload.length) break;
    const type = payload.readUInt16BE(parsed.next);
    const klass = payload.readUInt16BE(parsed.next + 2);
    if (parsed.name) results.push({ name: parsed.name.slice(0, 253), type, class: klass });
    offset = parsed.next + 4;
  }
  return results.slice(0, cap);
}

export function analyzePcapBuffer(buffer, options = {}) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 24 || buffer.length > MAX_EVIDENCE_BYTES) throw new Error('PCAP must be a valid classic capture between 24 bytes and 50 MB.');
  const magic = buffer.subarray(0, 4).toString('hex');
  const endian = magic === 'd4c3b2a1' || magic === '4d3cb2a1' ? 'LE' : magic === 'a1b2c3d4' || magic === 'a1b23c4d' ? 'BE' : null;
  if (!endian) throw new Error('Unsupported capture format. This release accepts classic PCAP only; PCAPNG is not supported yet.');
  const le = endian === 'LE';
  const read16 = (offset) => le ? buffer.readUInt16LE(offset) : buffer.readUInt16BE(offset);
  const read32 = (offset) => le ? buffer.readUInt32LE(offset) : buffer.readUInt32BE(offset);
  const major = read16(4); const minor = read16(6); const snapLength = read32(16); const linkType = read32(20);
  if (major !== 2 || minor < 4 || snapLength <= 0 || snapLength > 16 * 1024 * 1024) throw new Error('PCAP global header is unsupported or invalid.');
  let offset = 24; let packetCount = 0; let truncatedPackets = 0; let unsupportedLinkPackets = 0;
  const protocols = new Map(); const flows = new Map(); const dns = new Map();
  while (offset + 16 <= buffer.length && packetCount < (options.maxPackets ?? MAX_PCAP_PACKETS)) {
    const included = read32(offset + 8); const original = read32(offset + 12); offset += 16;
    if (included > snapLength || included > buffer.length - offset) { truncatedPackets += 1; if (included > buffer.length - offset) break; offset += included; continue; }
    const frame = buffer.subarray(offset, offset + included); offset += included; packetCount += 1;
    const packet = parsePacket(frame, linkType);
    if (!packet) continue;
    if (packet.unsupportedLinkType) { unsupportedLinkPackets += 1; continue; }
    protocols.set(packet.protocol, (protocols.get(packet.protocol) ?? 0) + 1);
    const left = `${packet.src}:${packet.srcPort}`; const right = `${packet.dst}:${packet.dstPort}`;
    const key = left < right ? `${left} <-> ${right}/${packet.protocol}` : `${right} <-> ${left}/${packet.protocol}`;
    const flow = flows.get(key) ?? { id: `FLOW-${flows.size + 1}`, source: left, destination: right, protocol: packet.protocol, packets: 0, bytes: 0 };
    flow.packets += 1; flow.bytes += Math.max(0, Number(packet.bytes) || original); flows.set(key, flow);
    for (const item of extractDnsQuestions(packet, 10)) {
      const keyDns = `${item.name}|${item.type}`;
      if (!dns.has(keyDns)) dns.set(keyDns, { name: item.name, recordType: item.type, requests: 0 });
      dns.get(keyDns).requests += 1;
    }
  }
  return {
    engine: 'classic-pcap-metadata', schemaVersion: 1, analyzedAt: new Date().toISOString(),
    capture: { format: 'PCAP', byteOrder: endian, version: `${major}.${minor}`, snapLength, linkType, packetCount, truncatedPackets, unsupportedLinkPackets, packetLimitReached: packetCount >= (options.maxPackets ?? MAX_PCAP_PACKETS) },
    protocolDistribution: [...protocols.entries()].map(([protocol, packets]) => ({ protocol, packets })).sort((a, b) => b.packets - a.packets),
    flows: [...flows.values()].sort((a, b) => b.packets - a.packets).slice(0, 200),
    dnsQuestions: [...dns.values()].sort((a, b) => b.requests - a.requests).slice(0, 300),
    privacy: 'Packet payloads, DNS answer data, credentials and application content are not exported; this is metadata-only analysis.',
  };
}

function isPublicIp(ip) {
  if (net.isIP(ip) === 4) {
    const [a, b] = ip.split('.').map(Number);
    return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)));
  }
  if (net.isIP(ip) === 6) {
    // Query only global-unicast 2000::/3; this excludes loopback, link-local,
    // ULA, IPv4-mapped and other special-purpose IPv6 address classes.
    const first = Number.parseInt(ip.split(':')[0] || '0', 16);
    return Number.isFinite(first) && first >= 0x2000 && first <= 0x3fff && !ip.toLowerCase().startsWith('2001:db8:');
  }
  return false;
}

export async function lookupAbuseIpDb(rawIp, env = process.env) {
  if (typeof rawIp !== 'string' || net.isIP(rawIp.trim()) === 0) throw new Error('Enter one valid IPv4 or IPv6 address.');
  const ip = rawIp.trim();
  if (!isPublicIp(ip)) return { provider: 'AbuseIPDB', status: 'SKIPPED_NON_PUBLIC_IP', ip, retrievedAt: new Date().toISOString(), detail: 'Private, loopback, link-local or reserved IPs are not sent to external providers.' };
  const key = env.ENIGMA_ABUSEIPDB_API_KEY;
  if (!key) return { provider: 'AbuseIPDB', status: 'NOT_CONFIGURED', ip, retrievedAt: new Date().toISOString(), detail: 'Set ENIGMA_ABUSEIPDB_API_KEY on the companion host. No API key is stored in the mobile app.' };
  const controller = new AbortController(); const timeout = setTimeout(() => controller.abort(), 8_000);
  try {
    const url = new URL('https://api.abuseipdb.com/api/v2/check');
    url.searchParams.set('ipAddress', ip);
    url.searchParams.set('maxAgeInDays', '30');
    const response = await fetch(url, { method: 'GET', headers: { Accept: 'application/json', Key: key }, redirect: 'error', signal: controller.signal });
    if (!response.ok) throw new Error(`AbuseIPDB returned HTTP ${response.status}.`);
    const result = await response.json();
    const data = result?.data;
    if (!data || typeof data.abuseConfidenceScore !== 'number') throw new Error('AbuseIPDB returned an unexpected response.');
    return { provider: 'AbuseIPDB', status: 'LOOKUP_COMPLETE', ip, retrievedAt: new Date().toISOString(), abuseConfidenceScore: data.abuseConfidenceScore, totalReports: Number(data.totalReports) || 0, lastReportedAt: typeof data.lastReportedAt === 'string' ? data.lastReportedAt : null, countryCode: typeof data.countryCode === 'string' ? data.countryCode : null, usageType: typeof data.usageType === 'string' ? data.usageType : null, domain: typeof data.domain === 'string' ? data.domain : null, caveat: 'A reputation score is a provider signal, not proof of malicious behavior.' };
  } catch (error) {
    if (error?.name === 'AbortError') throw new Error('AbuseIPDB request timed out.');
    throw error;
  } finally { clearTimeout(timeout); }
}

export function correlateLogText(text) {
  if (typeof text !== 'string' || text.length > 10 * 1024 * 1024) throw new Error('Log text must be a string no larger than 10 MB.');
  const ipCounts = new Map(); const domainCounts = new Map();
  const lines = text.split(/\r?\n/).slice(0, 100_000);
  for (const line of lines) {
    for (const ip of line.match(IPV4_RE) ?? []) if (net.isIP(ip) === 4) ipCounts.set(ip, (ipCounts.get(ip) ?? 0) + 1);
    for (const match of line.match(DOMAIN_RE) ?? []) {
      const domain = match.toLowerCase();
      if (net.isIP(domain) === 0 && !domain.endsWith('.local') && !domain.endsWith('.example') && !domain.endsWith('.test')) domainCounts.set(domain, (domainCounts.get(domain) ?? 0) + 1);
    }
  }
  const rank = (map) => [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, 100).map(([indicator, occurrences]) => ({ indicator, occurrences, public: net.isIP(indicator) ? isPublicIp(indicator) : undefined }));
  return { engine: 'local-log-correlation', schemaVersion: 1, analyzedAt: new Date().toISOString(), summary: { linesAnalyzed: lines.length, uniqueIpv4: ipCounts.size, uniqueDomains: domainCounts.size }, topIps: rank(ipCounts), topDomains: rank(domainCounts), privacy: 'Raw log lines are not returned or stored by this endpoint. Review and redact secrets before analysis.' };
}

import { randomBytes } from 'node:crypto';
import net from 'node:net';

const MAX_BODY_BYTES = 128 * 1024;
const MAX_TIMEOUT_MS = 8_000;
const SQL_ERROR_PATTERN = /(?:SQLSTATE\[[0-9A-Z]+\]|syntax error at or near|you have an error in your SQL syntax|sqlite_exception|sqlite error|ODBC SQL|unclosed quotation mark|mysql_fetch_|mysqli_sql_exception|postgresql.*error)/i;
const PARAM_RE = /^[A-Za-z0-9_.-]{1,64}$/;

function validateTargetUrl(raw, allowedTargets) {
  if (typeof raw !== 'string' || raw.length > 2048) throw new Error('Provide one exact in-scope HTTP(S) URL (max 2048 characters).');
  let url;
  try { url = new URL(raw); } catch { throw new Error('The target URL is invalid.'); }
  if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.hash || url.search) throw new Error('Only HTTP(S) URLs without embedded credentials, pre-existing query strings or fragments are accepted; provide the tested parameter separately.');
  if (url.port && !['80', '443'].includes(url.port)) throw new Error('Only standard HTTP/HTTPS ports 80 and 443 are accepted by the safe probe runner.');
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  if (!allowedTargets?.has(host)) throw new Error('Target host is not in the Companion exact ENIGMA_ALLOWED_TARGETS allowlist.');
  if (url.protocol === 'http:' && !(host === 'localhost' || host === '127.0.0.1' || host === '::1' || net.isIP(host) === 4 && host.startsWith('127.'))) {
    throw new Error('Plain HTTP is allowed only for loopback lab targets. Use HTTPS for other hosts.');
  }
  url.hash = '';
  return url;
}

async function boundedGet(url, options = {}) {
  const timeoutMs = Math.max(1000, Math.min(MAX_TIMEOUT_MS, options.timeoutMs ?? MAX_TIMEOUT_MS));
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await (options.fetchImpl ?? fetch)(url, {
      method: 'GET',
      headers: { Accept: 'text/html,application/json,text/plain;q=0.9,*/*;q=0.1', 'User-Agent': 'ENIGMA-X-safe-assessment/1.6.0' },
      redirect: 'error', credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer', signal: controller.signal,
    });
    const declared = Number(response.headers.get('content-length') ?? 0);
    if (declared > MAX_BODY_BYTES) throw new Error('Target response exceeds the 128 KB safe-assessment limit.');
    const reader = response.body?.getReader();
    let body = '';
    if (reader) {
      let size = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          size += value.byteLength;
          if (size > MAX_BODY_BYTES) { await reader.cancel(); throw new Error('Target response exceeds the 128 KB safe-assessment limit.'); }
          body += new TextDecoder().decode(value, { stream: true });
        }
        body += new TextDecoder().decode();
      } finally { try { reader.releaseLock(); } catch { /* no-op */ } }
    }
    return { status: response.status, ok: response.ok, headers: Object.fromEntries([...response.headers.entries()].slice(0, 80)), body };
  } catch (error) {
    if (error?.name === 'AbortError') throw new Error('Safe web assessment timed out.');
    throw error;
  } finally { clearTimeout(timeout); }
}

/**
 * Runs only four bounded, unauthenticated GET smoke checks with inert canaries.
 * It never sends executable script, SQL logic, internal URLs, credentials or file-read paths.
 */
export async function runSafeWebAssessment(input, options = {}) {
  const base = validateTargetUrl(input?.url, options.allowedTargets ?? new Set());
  const parameter = input?.parameter;
  if (typeof parameter !== 'string' || !PARAM_RE.test(parameter)) throw new Error('Provide the exact query parameter name to assess (letters, numbers, dot, underscore or hyphen).');
  const fetchImpl = options.fetchImpl ?? fetch;
  const nonce = randomBytes(6).toString('hex');
  const results = [];

  // 1. Single quote only: look for database error disclosure, never modify data or extract records.
  const sqlUrl = new URL(base);
  sqlUrl.searchParams.set(parameter, `ENIGMA_SQL_CANARY_${nonce}'`);
  const sql = await boundedGet(sqlUrl, { fetchImpl });
  const sqlError = SQL_ERROR_PATTERN.test(sql.body);
  results.push({ test: 'SQL_ERROR_DISCLOSURE', status: sqlError ? 'REVIEW_REQUIRED' : 'NO_ERROR_SIGNATURE_OBSERVED', httpStatus: sql.status, evidence: sqlError ? 'A known database error signature appeared in the bounded response.' : 'No known database error signature appeared in the bounded response.', limitation: 'A single-quote canary cannot prove the absence of SQL injection and does not test authentication bypass, blind extraction or data modification.' });

  // 2. Alphanumeric reflection canary only; it is not HTML or JavaScript.
  const xssUrl = new URL(base);
  const marker = `ENIGMAXREFLECT${nonce}`;
  xssUrl.searchParams.set(parameter, marker);
  const xss = await boundedGet(xssUrl, { fetchImpl });
  const reflected = xss.body.includes(marker);
  results.push({ test: 'XSS_INPUT_REFLECTION', status: reflected ? 'REFLECTION_OBSERVED' : 'NO_REFLECTION_OBSERVED', httpStatus: xss.status, evidence: reflected ? 'An inert alphanumeric marker was reflected in the response.' : 'The inert marker was not found in the bounded response.', limitation: 'The marker is deliberately non-executable; this is not proof of script execution or absence of XSS.' });

  // 3. Anonymous access smoke check. No cookies, Authorization header or identifier guessing.
  const anonymous = await boundedGet(base, { fetchImpl });
  const anonymousStatus = anonymous.status >= 200 && anonymous.status < 300 ? 'ANONYMOUS_2XX_REVIEW' : [401, 403].includes(anonymous.status) ? 'AUTH_REQUIRED' : 'INCONCLUSIVE';
  results.push({ test: 'IDOR_AUTHORIZATION_BOUNDARY_SMOKE', status: anonymousStatus, httpStatus: anonymous.status, evidence: 'One unauthenticated GET to the exact user-supplied in-scope URL; no alternate object IDs were generated.', limitation: 'A 2xx response may be public content and is not proof of IDOR. A proper IDOR assessment requires separately authorized test accounts and owner-supplied object pairs; this runner does not impersonate users or enumerate IDs.' });

  // Header review reuses the same anonymous response; it makes no additional request.
  const headerMap = new Map(Object.entries(anonymous.headers).map(([key, value]) => [key.toLowerCase(), String(value)]));
  const missingHeaders = [];
  if (base.protocol === 'https:' && !headerMap.has('strict-transport-security')) missingHeaders.push('STRICT_TRANSPORT_SECURITY');
  if (!headerMap.has('content-security-policy')) missingHeaders.push('CONTENT_SECURITY_POLICY');
  if ((headerMap.get('x-content-type-options') || '').toLowerCase() !== 'nosniff') missingHeaders.push('X_CONTENT_TYPE_OPTIONS_NOSNIFF');
  if (!headerMap.has('referrer-policy')) missingHeaders.push('REFERRER_POLICY');
  if (!headerMap.has('permissions-policy')) missingHeaders.push('PERMISSIONS_POLICY');
  results.push({
    test: 'SECURITY_HEADER_BASELINE',
    status: missingHeaders.length ? 'REVIEW_REQUIRED' : 'BASELINE_PRESENT',
    httpStatus: anonymous.status,
    missing: missingHeaders,
    observed: ['strict-transport-security', 'content-security-policy', 'x-content-type-options', 'referrer-policy', 'permissions-policy'].filter((name) => headerMap.has(name)),
    evidence: 'Security headers were inspected from the existing anonymous response; no extra request was sent.',
    limitation: 'Header presence does not prove a secure policy. Review directives, application context and browser behavior manually.'
  });

  // 4. Non-existent sentinel path only; it never requests operating-system files or known secrets.
  const traversalUrl = new URL(base);
  traversalUrl.searchParams.set(parameter, `../ENIGMA_NONEXISTENT_${nonce}`);
  const traversal = await boundedGet(traversalUrl, { fetchImpl });
  results.push({ test: 'PATH_NORMALIZATION_SMOKE', status: traversal.status >= 500 ? 'SERVER_ERROR_REVIEW' : 'SENTINEL_ONLY', httpStatus: traversal.status, evidence: 'A random non-existent sentinel was supplied in one query parameter; no real file path was requested.', limitation: 'This does not attempt file disclosure and cannot establish directory traversal exploitability.' });

  results.push({ test: 'SSRF', status: 'MANUAL_LAB_VERIFICATION_REQUIRED', httpStatus: null, evidence: 'No callback URL, internal IP, cloud metadata address or server-side fetch payload was sent.', limitation: 'Confirm SSRF only in a dedicated lab with a controlled callback collector and server-side egress monitoring.' });
  return {
    engine: 'enigma-safe-web-assessment', schemaVersion: 1, target: base.origin + base.pathname,
    queryParameter: parameter, requestedAt: new Date().toISOString(), requestsMade: 4,
    requestPolicy: 'GET_ONLY_NO_AUTH_NO_COOKIES_NO_REDIRECTS_128KB_8S', results,
    caveat: 'This is a non-destructive assessment smoke test, not a penetration-test exploit engine. A clean result is not proof that the application is secure.',
  };
}

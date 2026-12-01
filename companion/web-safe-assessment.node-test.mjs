import test from 'node:test';
import assert from 'node:assert/strict';
import { runSafeWebAssessment } from './web-safe-assessment.mjs';

test('safe web assessment makes only bounded unauthenticated GET requests with inert canaries', async () => {
  const requests = [];
  const result = await runSafeWebAssessment({ url: 'https://lab.example.org/search', parameter: 'q' }, {
    allowedTargets: new Set(['lab.example.org']),
    fetchImpl: async (url, init) => {
      requests.push({ url: new URL(url), init });
      const isSql = String(url).includes("ENIGMA_SQL_CANARY_");
      const isXss = String(url).includes('ENIGMAXREFLECT');
      const body = isSql ? 'SQLSTATE[42000]' : isXss ? new URL(url).searchParams.get('q') : 'normal response';
      return new Response(body, { status: 200, headers: { 'content-type': 'text/plain' } });
    },
  });
  assert.equal(requests.length, 4);
  assert.ok(requests.every((item) => item.init.method === 'GET'));
  assert.ok(requests.every((item) => item.init.redirect === 'error'));
  assert.ok(requests.every((item) => item.init.credentials === 'omit'));
  assert.ok(requests.every((item) => !item.init.headers.Authorization && !item.init.headers.Cookie));
  assert.equal(result.requestsMade, 4);
  assert.equal(result.results.find((item) => item.test === 'SQL_ERROR_DISCLOSURE').status, 'REVIEW_REQUIRED');
  assert.equal(result.results.find((item) => item.test === 'XSS_INPUT_REFLECTION').status, 'REFLECTION_OBSERVED');
  assert.equal(result.results.find((item) => item.test === 'SSRF').status, 'MANUAL_LAB_VERIFICATION_REQUIRED');
});

test('safe web assessment rejects unlisted targets, non-loopback HTTP and malformed parameter names before fetch', async () => {
  let calls = 0;
  const options = { allowedTargets: new Set(['lab.example.org']), fetchImpl: async () => { calls++; return new Response('ok'); } };
  await assert.rejects(() => runSafeWebAssessment({ url: 'https://other.example.org/', parameter: 'q' }, options), /exact ENIGMA_ALLOWED_TARGETS/);
  await assert.rejects(() => runSafeWebAssessment({ url: 'http://lab.example.org/', parameter: 'q' }, options), /loopback lab/);
  await assert.rejects(() => runSafeWebAssessment({ url: 'https://lab.example.org/', parameter: 'q&evil' }, options), /query parameter name/);
  assert.equal(calls, 0);
});

test('safe web assessment reviews security headers without an extra request', async () => {
  let calls = 0;
  const response = (status, body = '', headers = {}) => new Response(body, { status, headers });
  const result = await runSafeWebAssessment(
    { url: 'https://lab.example.org/account', parameter: 'q' },
    {
      allowedTargets: new Set(['lab.example.org']),
      fetchImpl: async () => {
        calls += 1;
        return response(200, '<html>ok</html>', {
          'content-security-policy': "default-src 'self'",
          'x-content-type-options': 'nosniff',
        });
      },
    },
  );
  assert.equal(calls, 4);
  const headerReview = result.results.find((item) => item.test === 'SECURITY_HEADER_BASELINE');
  assert.equal(headerReview.status, 'REVIEW_REQUIRED');
  assert.ok(headerReview.missing.includes('STRICT_TRANSPORT_SECURITY'));
  assert.ok(headerReview.missing.includes('REFERRER_POLICY'));
  assert.equal(result.requestsMade, 4);
});

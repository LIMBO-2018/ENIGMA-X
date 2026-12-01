import test from 'node:test';
import assert from 'node:assert/strict';
import { createRateLimiter } from './rate-limiter.mjs';

test('rate limiter allows the configured count and blocks excess requests', () => {
  let clock = 1000;
  const limiter = createRateLimiter({ limit: 2, windowMs: 5000, now: () => clock });
  assert.deepEqual(limiter.consume('client'), { allowed: true, remaining: 1, retryAfterSeconds: 0 });
  assert.deepEqual(limiter.consume('client'), { allowed: true, remaining: 0, retryAfterSeconds: 0 });
  assert.deepEqual(limiter.consume('client'), { allowed: false, remaining: 0, retryAfterSeconds: 5 });
  clock += 5000;
  assert.deepEqual(limiter.consume('client'), { allowed: true, remaining: 1, retryAfterSeconds: 0 });
});

test('rate limiter isolates clients and handles clock rollback safely', () => {
  let clock = 10_000;
  const limiter = createRateLimiter({ limit: 1, windowMs: 3000, now: () => clock });
  assert.equal(limiter.consume('a').allowed, true);
  assert.equal(limiter.consume('b').allowed, true);
  assert.equal(limiter.consume('a').allowed, false);
  clock = 1;
  assert.equal(limiter.consume('a').allowed, true);
});

test('rate limiter rejects invalid configuration', () => {
  assert.throws(() => createRateLimiter({ limit: 0, windowMs: 5000 }), /positive integer/);
  assert.throws(() => createRateLimiter({ limit: 1, windowMs: 10 }), /at least 1000 ms/);
});

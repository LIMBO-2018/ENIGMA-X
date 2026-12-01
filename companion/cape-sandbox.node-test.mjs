import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { getCapeTaskStatus, submitToCapeSandbox } from './cape-sandbox.mjs';

test('CAPE adapter submits only an evidence-folder file with explicit confirmation and token auth', async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'enigma-cape-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(path.join(root, 'sample.apk'), Buffer.from('PK\x03\x04sample-apk'));
  const env = { ENIGMA_EVIDENCE_DIR: root, ENIGMA_CAPE_URL: 'http://127.0.0.1:8000', ENIGMA_CAPE_API_TOKEN: 'a'.repeat(32), ENIGMA_CAPE_SUBMIT_ENABLED: '1' };
  let receivedFile;
  const result = await submitToCapeSandbox('sample.apk', 'SUBMIT TO MY ISOLATED CAPE SANDBOX', env, {
    fetchImpl: async (url, init) => {
      assert.equal(new URL(url).pathname, '/apiv2/tasks/create/file/');
      assert.equal(init.method, 'POST');
      assert.equal(init.headers.Authorization, `Token ${env.ENIGMA_CAPE_API_TOKEN}`);
      receivedFile = init.body.get('file');
      return new Response(JSON.stringify({ data: { task_ids: [42] } }), { status: 200, headers: { 'content-type': 'application/json' } });
    },
  });
  assert.equal(receivedFile.name, 'sample.apk');
  assert.equal(result.taskId, 42);
  assert.equal(result.sample.sha256.length, 64);
  assert.equal(result.status, 'SUBMITTED');
});

test('CAPE adapter blocks unconfirmed, disabled and remote destinations by default', async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'enigma-cape-guards-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(path.join(root, 'sample.apk'), 'sample');
  const env = { ENIGMA_EVIDENCE_DIR: root, ENIGMA_CAPE_URL: 'http://127.0.0.1:8000', ENIGMA_CAPE_API_TOKEN: 'a'.repeat(32), ENIGMA_CAPE_SUBMIT_ENABLED: '0' };
  await assert.rejects(() => submitToCapeSandbox('sample.apk', 'wrong', env), /Exact confirmation/);
  await assert.rejects(() => submitToCapeSandbox('sample.apk', 'SUBMIT TO MY ISOLATED CAPE SANDBOX', env), /disabled/);
  await assert.rejects(() => getCapeTaskStatus(42, { ...env, ENIGMA_CAPE_SUBMIT_ENABLED: '1', ENIGMA_CAPE_URL: 'https://cape.example.org' }), /Remote CAPE submission is blocked/);
});

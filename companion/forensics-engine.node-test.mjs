import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { exportEvidencePublicKey, registerEvidence, timestampEvidenceChain, verifyEvidenceChain, signJsonReportPayload, verifySignedJsonReport } from './forensics-engine.mjs';

test('evidence registration creates a verifiable hash-linked custody timeline', async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'enigma-forensics-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(path.join(root, 'capture.pcap'), Buffer.from('pcap-evidence-one'));
  await writeFile(path.join(root, 'server.log'), Buffer.from('log-evidence-two'));
  const env = { ENIGMA_EVIDENCE_DIR: root };
  const first = await registerEvidence('capture.pcap', { caseId: 'IR-2026-01', source: 'LAB_CAPTURE', notes: 'token=do-not-save' }, env);
  const second = await registerEvidence('server.log', { caseId: 'IR-2026-01', collectedBy: 'analyst-1' }, env);
  assert.equal(first.status, 'REGISTERED_SIGNED');
  assert.equal(first.signatureAlgorithm, 'Ed25519');
  assert.equal(second.sequence, 2);
  assert.equal(second.previousRecordHash, first.recordHash);
  const verification = await verifyEvidenceChain(env);
  assert.equal(verification.status, 'VERIFIED_SIGNED');
  assert.equal(verification.signaturesValid, true);
  assert.equal(verification.legacyUnsignedRecords, 0);
  assert.equal(verification.chainValid, true);
  assert.equal(verification.evidenceFilesMatch, true);
  assert.equal(verification.records, 2);
  const journal = await readFile(path.join(root, '.enigma-x-evidence-chain.jsonl'), 'utf8');
  assert.doesNotMatch(journal, /do-not-save/);
});

test('evidence verification detects modified evidence bytes', async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'enigma-forensics-tamper-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const evidence = path.join(root, 'disk.img');
  await writeFile(evidence, Buffer.from('original evidence'));
  const env = { ENIGMA_EVIDENCE_DIR: root };
  await registerEvidence('disk.img', { caseId: 'CASE-2' }, env);
  await writeFile(evidence, Buffer.from('changed evidence'));
  const verification = await verifyEvidenceChain(env);
  assert.equal(verification.chainValid, true);
  assert.equal(verification.evidenceFilesMatch, false);
  assert.equal(verification.timeline[0].evidenceStatus, 'MISMATCH');
  assert.equal(verification.status, 'ISSUES_FOUND');
});

test('evidence registration blocks path traversal and invalid case identifiers', async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'enigma-forensics-path-'));
  const parent = path.dirname(root);
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(path.join(parent, 'outside-enigma.txt'), 'not in evidence folder');
  await assert.rejects(() => registerEvidence('../outside-enigma.txt', {}, { ENIGMA_EVIDENCE_DIR: root }));
  await writeFile(path.join(root, 'note.txt'), 'test');
  await assert.rejects(() => registerEvidence('note.txt', { caseId: '../escape' }, { ENIGMA_EVIDENCE_DIR: root }), /Case ID/);
});


test('evidence journal signs records with Ed25519 and exposes only the public key', async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'enigma-forensics-signatures-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(path.join(root, 'case.txt'), 'signed evidence');
  const keyDir = path.join(root, 'separate-keys');
  const env = { ENIGMA_EVIDENCE_DIR: root, ENIGMA_EVIDENCE_KEY_DIR: keyDir };
  await registerEvidence('case.txt', { caseId: 'SIGNED-1' }, env);
  const publicKey = await exportEvidencePublicKey(env);
  assert.equal(publicKey.algorithm, 'Ed25519');
  assert.equal(publicKey.fingerprintSha256.length, 64);
  assert.match(publicKey.publicKeyPem, /BEGIN PUBLIC KEY/);
  assert.doesNotMatch(publicKey.publicKeyPem, /PRIVATE KEY/);
  const verified = await verifyEvidenceChain(env);
  assert.equal(verified.status, 'VERIFIED_SIGNED');
  assert.equal(verified.timeline[0].signatureStatus, 'VALID');
  assert.equal(verified.signatureKeyFingerprint, publicKey.fingerprintSha256);
});

test('evidence signature tampering is detected independently from journal hash continuity', async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'enigma-forensics-sign-tamper-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(path.join(root, 'case.txt'), 'signed evidence');
  const env = { ENIGMA_EVIDENCE_DIR: root };
  await registerEvidence('case.txt', { caseId: 'SIGNED-2' }, env);
  const journalPath = path.join(root, '.enigma-x-evidence-chain.jsonl');
  const journal = await readFile(journalPath, 'utf8');
  const record = JSON.parse(journal.trim());
  record.signature = Buffer.from('not a valid Ed25519 signature').toString('base64');
  await writeFile(journalPath, `${JSON.stringify(record)}\n`);
  const result = await verifyEvidenceChain(env);
  assert.equal(result.status, 'ISSUES_FOUND');
  assert.equal(result.chainValid, true);
  assert.equal(result.timeline[0].signatureStatus, 'INVALID');
});

test('independent RFC 3161 timestamp reports not configured until trusted TSA and CA are set', async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'enigma-forensics-tsa-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(path.join(root, 'case.txt'), 'timestamp me');
  const env = { ENIGMA_EVIDENCE_DIR: root };
  await registerEvidence('case.txt', { caseId: 'TSA-1' }, env);
  const result = await timestampEvidenceChain(env);
  assert.equal(result.status, 'NOT_CONFIGURED');
});

test('signed JSON report envelope verifies with its included public key and detects payload tampering', async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'enigma-signed-json-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const report = { title: 'မြန်မာ security report', summary: 'Evidence summary', findings: [{ severity: 'MEDIUM', title: 'Missing CSP' }] };
  const envelope = await signJsonReportPayload(report, { ENIGMA_EVIDENCE_DIR: root });
  const valid = verifySignedJsonReport(envelope);
  assert.equal(valid.status, 'VALID');
  assert.equal(valid.signatureValid, true);
  assert.equal(valid.fingerprintMatches, true);
  assert.match(envelope.publicKeyPem, /BEGIN PUBLIC KEY/);
  assert.doesNotMatch(envelope.publicKeyPem, /PRIVATE KEY/);
  assert.equal(JSON.stringify(envelope).includes('privateKey'), false);
  const tampered = structuredClone(envelope);
  tampered.payload.summary = 'changed';
  assert.equal(verifySignedJsonReport(tampered).status, 'INVALID');
  await assert.rejects(() => signJsonReportPayload({ title: 'x'.repeat(110 * 1024) }, { ENIGMA_EVIDENCE_DIR: root }), /100 KB/);
});

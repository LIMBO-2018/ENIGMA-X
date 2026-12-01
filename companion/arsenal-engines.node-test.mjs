import test from 'node:test';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  analyzeJadxOutputTree,
  analyzePayloadMetadata,
  analyzePcapNgWithTshark,
  discoverSubdomains,
  lookupDnsIntelligence,
  matchCvesByCpe,
  reviewAndroidManifestXml,
  reviewNmapXml,
  parseNucleiJsonl,
  searchExploitDbReferences,
  parseIwListOutput,
  inspectWirelessCapabilities,
} from './arsenal-engines.mjs';

const allowlisted = new Set(['lab.example.org']);

test('passive subdomain discovery enforces exact allowlist and normalizes certificate names', async () => {
  let calls = 0;
  const fetchImpl = async (url) => {
    calls++;
    assert.equal(new URL(url).hostname, 'crt.sh');
    return new Response(JSON.stringify([
      { id: 1, name_value: '*.lab.example.org\napi.lab.example.org' },
      { id: 2, name_value: 'outside.example.net' },
    ]), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  await assert.rejects(() => discoverSubdomains('other.example.org', { allowedTargets: allowlisted, fetchImpl }), /exact ENIGMA_ALLOWED_TARGETS/);
  assert.equal(calls, 0);
  const result = await discoverSubdomains('lab.example.org', { allowedTargets: allowlisted, fetchImpl });
  assert.deepEqual(result.subdomains, ['api.lab.example.org']);
  assert.equal(result.provider, 'crt.sh / public Certificate Transparency logs');
});

test('DNS intelligence requests a bounded set of record types and keeps provider time', async () => {
  const requested = [];
  const result = await lookupDnsIntelligence('lab.example.org', {
    allowedTargets: allowlisted,
    fetchImpl: async (url) => {
      const parsed = new URL(url); requested.push(parsed.searchParams.get('type'));
      return new Response(JSON.stringify({ Status: 0, AD: true, Answer: [{ TTL: 60, data: '192.0.2.10' }] }), { status: 200 });
    },
  });
  assert.deepEqual(requested.sort(), ['A', 'AAAA', 'CAA', 'MX', 'NS', 'SOA', 'TXT']);
  assert.equal(result.records.length, 7);
  assert.equal(result.records.find((record) => record.type === 'A').dnssecAuthenticated, true);
  assert.ok(result.retrievedAt);
});

test('NVD CPE matching validates CPE 2.3 and uses vulnerable applicability query', async () => {
  let requested;
  const cpe = 'cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*';
  await assert.rejects(() => matchCvesByCpe('product 1.2.3', {}, { fetchImpl: async () => { throw new Error('should not fetch'); } }), /complete cpe:2.3/);
  const result = await matchCvesByCpe(cpe, {}, {
    fetchImpl: async (url) => {
      requested = new URL(url);
      return new Response(JSON.stringify({ totalResults: 1, vulnerabilities: [{ cve: { id: 'CVE-2025-1234', vulnStatus: 'Analyzed', descriptions: [{ lang: 'en', value: 'Test vulnerability description' }], metrics: { cvssMetricV31: [{ cvssData: { version: '3.1', baseScore: 8.2, baseSeverity: 'HIGH', vectorString: 'CVSS:3.1/AV:N' } }] }, references: [{ url: 'https://example.org/advisory', tags: ['Vendor Advisory'] }] } }] }), { status: 200 });
    },
  });
  assert.equal(requested.searchParams.get('isVulnerable'), 'true');
  assert.equal(result.cves[0].id, 'CVE-2025-1234');
  assert.equal(result.cves[0].cvss.severity, 'HIGH');
});

test('Exploit-DB reference search reports not configured without SearchSploit', async () => {
  const result = await searchExploitDbReferences('Apache httpd 2.4', {});
  assert.equal(result.status, 'NOT_CONFIGURED');
  await assert.rejects(() => searchExploitDbReferences('--exec id', {}), /Search phrase/);
});

test('Nmap XML topology review extracts only open port evidence and rejects DTD', () => {
  const xml = `<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.0.2.4" addrtype="ipv4"/><hostnames><hostname name="lab.example.org" type="user"/></hostnames><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.24"/></port><port protocol="tcp" portid="22"><state state="closed"/></port></ports></host></nmaprun>`;
  const result = reviewNmapXml(xml);
  assert.equal(result.summary.upHosts, 1);
  assert.equal(result.summary.openPorts, 1);
  assert.equal(result.topology[0].openPorts[0].service, 'https');
  assert.throws(() => reviewNmapXml('<!DOCTYPE x [<!ENTITY y "z">]><nmaprun/>'), /DTD\/entity/);
});

test('decoded Android manifest review flags declared permission and exported components', () => {
  const xml = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.example.app"><uses-sdk android:minSdkVersion="23" android:targetSdkVersion="28"/><uses-permission android:name="android.permission.READ_SMS"/><uses-permission android:name="android.permission.RECORD_AUDIO"/><application android:debuggable="true" android:allowBackup="true"><activity android:name=".MainActivity" android:exported="true"/></application></manifest>`;
  const result = reviewAndroidManifestXml(xml);
  assert.equal(result.packageName, 'org.example.app');
  assert.ok(result.findings.some((item) => item.code === 'PERMISSION_SMS_ACCESS' && item.severity === 'HIGH'));
  assert.ok(result.components.some((item) => item.name === '.MainActivity' && item.exported === true));
  assert.ok(result.findings.some((item) => item.code === 'APP_DEBUGGABLE'));
});

test('payload analysis is read-only, hashes evidence and blocks path traversal', async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'enigma-payload-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(path.join(root, 'sample.bin'), Buffer.from('MZ\x90\x00cmd.exe powershell.exe sample'));
  const result = await analyzePayloadMetadata('sample.bin', { ENIGMA_EVIDENCE_DIR: root });
  assert.equal(result.file.format, 'PE/DOS');
  assert.equal(result.file.sha256.length, 64);
  assert.ok(result.indicators.includes('SHELL_EXECUTION_REFERENCE'));
  await assert.rejects(() => analyzePayloadMetadata('../outside.bin', { ENIGMA_EVIDENCE_DIR: root }));
});

test('JADX static behavior review scans contained source but does not execute it', async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'enigma-jadx-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const output = path.join(root, 'job-1');
  await mkdir(output);
  await writeFile(path.join(output, 'Main.java'), 'Runtime.getRuntime().exec("id"); new DexClassLoader("x");');
  const result = await analyzeJadxOutputTree('job-1', { ENIGMA_OUTPUT_DIR: root });
  assert.equal(result.filesScanned, 1);
  assert.ok(result.indicators.some((item) => item.code === 'COMMAND_EXECUTION'));
  assert.match(result.caveat, /not observed runtime behavior/);
});

test('PCAPNG analyzer reports missing tshark honestly', async () => {
  const result = await analyzePcapNgWithTshark('capture.pcapng', {});
  assert.equal(result.status, 'NOT_CONFIGURED');
});



test('PCAPNG tshark metadata includes TLS SNI and negotiated version summaries without packet bodies', async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'enigma-pcapng-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(path.join(root, 'capture.pcapng'), Buffer.from('sample-pcapng'));
  const output = 'eth:ip:tcp:tls|192.0.2.10||51500||198.51.100.20||443||120||www.example.org|0x0304|0x0303\n';
  const result = await analyzePcapNgWithTshark('capture.pcapng', {
    env: { ENIGMA_EVIDENCE_DIR: root }, tsharkPath: 'tshark',
    spawnImpl: (binary, args, options) => {
      assert.equal(binary, 'tshark'); assert.equal(options.shell, false);
      assert.ok(args.includes('tls.handshake.extensions_server_name'));
      const child = new EventEmitter(); child.stdout = new PassThrough(); child.stderr = new PassThrough(); child.kill = () => {};
      process.nextTick(() => { child.stdout.end(output); child.stderr.end(); child.emit('close', 0); });
      return child;
    },
  });
  assert.equal(result.schemaVersion, 2);
  assert.deepEqual(result.tls.serverNames, [{ name: 'www.example.org', packets: 1 }]);
  assert.equal(result.tls.handshakeVersions[0].version, 'TLS 1.3');
  assert.equal(result.tls.recordVersions[0].version, 'TLS 1.2 / TLS 1.3 legacy record');
  assert.match(result.privacy, /SNI can disclose hostnames/);
});

test('iw capability parser reports monitor support without enabling it', () => {
  const parsed = parseIwListOutput(`Wiphy phy0\n\tSupported interface modes:\n\t\t * managed\n\t\t * monitor\n\tBand 1:\n\t\tFrequencies:\n\t\t\t * 2412 MHz [1] (20.0 dBm)\n\t\t\t * 5180 MHz [36] (20.0 dBm)`);
  assert.equal(parsed.monitorModeSupported, true);
  assert.deepEqual(parsed.bands, ['2.4 GHz', '5 GHz']);
  assert.equal(parsed.channels.length, 2);
});

test('wireless capability inspection reports missing iw honestly', async () => {
  const result = await inspectWirelessCapabilities(null);
  assert.equal(result.status, 'NOT_CONFIGURED');
});


test('Nuclei JSONL parser normalizes findings, redacts query data and skips malformed records', () => {
  const input = [
    JSON.stringify({ 'template-id': 'http-missing-header', type: 'http', host: 'https://lab.example.org', 'matched-at': 'https://lab.example.org/admin?token=secret', 'matcher-name': 'missing-csp', timestamp: '2026-12-01T00:00:00Z', info: { name: 'Missing CSP', severity: 'medium', tags: ['misconfig', 'headers'] }, request: 'Authorization: Bearer SECRET', response: 'private response body' }),
    'not-json',
  ].join('\n');
  const result = parseNucleiJsonl(input);
  assert.equal(result.summary.findings, 1);
  assert.equal(result.summary.malformedLines, 1);
  assert.equal(result.findings[0].matchedAt, 'https://lab.example.org/admin');
  assert.equal(result.findings[0].severity, 'MEDIUM');
  assert.equal(result.findings[0].confidence, 'UNVERIFIED');
  assert.ok(!JSON.stringify(result).includes('SECRET'));
  assert.ok(!JSON.stringify(result).includes('private response body'));
});

test('Nuclei JSONL parser rejects empty, oversized and excessive-line input', () => {
  assert.throws(() => parseNucleiJsonl('  '), /non-empty/);
  assert.throws(() => parseNucleiJsonl('x'.repeat(5 * 1024 * 1024 + 1)), /5 MB/);
  assert.throws(() => parseNucleiJsonl(Array.from({ length: 10001 }, () => '{}').join('\n')), /10000/);
});

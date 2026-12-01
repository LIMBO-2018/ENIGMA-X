import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import {
  assertTargetAllowed,
  buildExecutionSpec,
  createJobManager,
  normalizeHostTarget,
  parseAllowedTargets,
} from "./runner.mjs";

const toolPaths = {
  nmap: "/test/bin/nmap",
  nuclei: "/test/bin/nuclei",
  msfconsole: "/test/bin/msfconsole",
  jadx: "/test/bin/jadx",
  apktool: "/test/bin/apktool",
};

test("target parser accepts exact hostnames and IPs only", () => {
  assert.equal(normalizeHostTarget("LAB.Example.com."), "lab.example.com");
  assert.equal(normalizeHostTarget("192.168.10.20"), "192.168.10.20");
  assert.equal(normalizeHostTarget("2001:db8::1"), "2001:db8::1");
  assert.throws(() => normalizeHostTarget("https://lab.example.com"), /exact hostname/i);
  assert.throws(() => normalizeHostTarget("192.168.10.0/24"), /exact hostname/i);
  assert.throws(() => normalizeHostTarget("*.example.com"), /exact hostname/i);
  assert.throws(() => normalizeHostTarget("lab.example.com/admin"), /exact hostname/i);
});

test("target allowlist is exact and does not accept unlisted subdomains", () => {
  const allowlist = parseAllowedTargets("lab.example.com;192.168.10.20");
  assert.equal(assertTargetAllowed("lab.example.com", allowlist), "lab.example.com");
  assert.throws(() => assertTargetAllowed("api.lab.example.com", allowlist), /exact ENIGMA_ALLOWED_TARGETS/i);
  assert.throws(() => parseAllowedTargets("bad wildcard *.example.com"), /exact hostname/i);
});

test("Nmap profile uses a constrained TCP connect scan and no shell", async () => {
  const spec = await buildExecutionSpec({ type: "nmap_safe_scan", target: "lab.example.com", confirmation: "I AM AUTHORIZED" }, {
    toolPaths,
    allowedTargets: new Set(["lab.example.com"]),
    env: {},
    jobId: "aabbccddeeff001122334455",
  });
  assert.equal(spec.binary, toolPaths.nmap);
  assert.deepEqual(spec.args.slice(0, 5), ["-sT", "-sV", "--version-light", "--top-ports", "100"]);
  assert.ok(spec.args.includes("-T3"));
  assert.ok(!spec.args.includes("-sC"));
  assert.ok(!spec.args.includes("-O"));
  assert.ok(!spec.args.includes("--script"));
  assert.equal(spec.target, "lab.example.com");
});

test("Nmap OS fingerprint is exact-host only and requires UID 0", async () => {
  const request = { type: "nmap_os_fingerprint", target: "lab.example.com", confirmation: "I AM AUTHORIZED" };
  const base = { env: { ENIGMA_ALLOWED_TARGETS: "lab.example.com" }, toolPaths: { nmap: "/usr/bin/nmap" } };
  await assert.rejects(() => buildExecutionSpec(request, { ...base, uid: 1000 }), /not running as UID 0/);
  const spec = await buildExecutionSpec(request, { ...base, uid: 0 });
  assert.deepEqual(spec.args.slice(0, 8), ["-sT", "-sV", "--version-light", "-O", "--osscan-limit", "--top-ports", "100", "-n"]);
  assert.equal(spec.target, "lab.example.com");
  assert.equal(spec.args.includes("--script"), false);
});

test("Nmap rejects targets not present in companion allowlist", async () => {
  await assert.rejects(() => buildExecutionSpec({ type: "nmap_safe_scan", target: "other.example.com", confirmation: "I AM AUTHORIZED" }, {
    toolPaths, allowedTargets: new Set(["lab.example.com"]), env: {},
  }), /exact ENIGMA_ALLOWED_TARGETS/i);
});

test("Nuclei profile is limited to technology and misconfiguration templates", async () => {
  const spec = await buildExecutionSpec({ type: "nuclei_safe_scan", target: "lab.example.com", confirmation: "I AM AUTHORIZED" }, {
    toolPaths, allowedTargets: new Set(["lab.example.com"]), env: {},
  });
  assert.ok(spec.args.includes("-tags"));
  assert.ok(spec.args.includes("tech,misconfig"));
  assert.ok(spec.args.includes("info,low,medium"));
  assert.ok(spec.args.includes("-no-interactsh"));
  assert.ok(spec.args.includes("-rl") && spec.args.includes("3"));
  assert.ok(!spec.args.includes("-t"));
  assert.ok(!spec.args.includes("-headless"));
});

test("APK analysis accepts only an APK below configured input directory", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "enigma-apk-test-"));
  const outside = await mkdtemp(path.join(os.tmpdir(), "enigma-apk-outside-"));
  t.after(async () => { await rm(root, { recursive: true, force: true }); await rm(outside, { recursive: true, force: true }); });
  const apk = path.join(root, "sample.apk");
  const bad = path.join(root, "not-apk.zip");
  const outsideApk = path.join(outside, "outside.apk");
  await writeFile(apk, Buffer.from("PK\x03\x04sample"));
  await writeFile(bad, "not an apk");
  await writeFile(outsideApk, Buffer.from("PK\x03\x04outside"));
  const env = { ENIGMA_APK_DIR: root };
  const jadx = await buildExecutionSpec({ type: "apk_jadx", apkPath: "sample.apk", confirmation: "STATIC ANALYSIS ONLY" }, { toolPaths, env, jobId: "aabbccddeeff001122334455" });
  assert.equal(jadx.binary, toolPaths.jadx);
  assert.ok(jadx.args.includes(apk));
  assert.ok(jadx.outputPath.startsWith(root));
  assert.ok(jadx.args.includes("--output-dir"));
  const apktool = await buildExecutionSpec({ type: "apk_apktool", apkPath: "sample.apk", confirmation: "STATIC ANALYSIS ONLY" }, { toolPaths, env, jobId: "bbccddeeff00112233445566" });
  assert.equal(apktool.binary, toolPaths.apktool);
  assert.deepEqual(apktool.args.slice(0, 3), ["d", "--force", "--output"]);
  assert.ok(apktool.args.includes(apk));
  await assert.rejects(() => buildExecutionSpec({ type: "apk_apktool", apkPath: bad, confirmation: "STATIC ANALYSIS ONLY" }, { toolPaths, env }), /\.apk files/i);
  await assert.rejects(() => buildExecutionSpec({ type: "apk_jadx", apkPath: outsideApk, confirmation: "STATIC ANALYSIS ONLY" }, { toolPaths, env }), /below ENIGMA_APK_DIR/i);
});

test("Metasploit is disabled unless lab mode is explicitly enabled", async () => {
  await assert.rejects(() => buildExecutionSpec({ type: "metasploit_lab_status", confirmation: "ISOLATED LAB" }, { toolPaths, env: {} }), /ENIGMA_LAB_MODE=1/);
  const spec = await buildExecutionSpec({ type: "metasploit_lab_status", confirmation: "ISOLATED LAB" }, { toolPaths, env: { ENIGMA_LAB_MODE: "1" } });
  assert.deepEqual(spec.args, ["-q", "-x", "version; db_status; sessions -l; exit"]);
  await assert.rejects(() => buildExecutionSpec({ type: "metasploit_lab_status", confirmation: "ISOLATED LAB", command: "exploit" }, { toolPaths, env: { ENIGMA_LAB_MODE: "1" } }), /Unsupported request field/i);
});

test("arbitrary command action is not registered", async () => {
  await assert.rejects(() => buildExecutionSpec({ type: "shell", command: "id" }, { toolPaths, env: {} }), /not registered/i);
});

test("job manager starts a process without a shell and captures bounded output", async () => {
  let spawnOptions;
  const spawnFake = (_binary, _args, options) => {
    spawnOptions = options;
    const child = new EventEmitter();
    child.stdout = new PassThrough();
    child.stderr = new PassThrough();
    child.kill = () => true;
    setImmediate(() => {
      child.stdout.write("safe test output\n");
      child.emit("close", 0, null);
    });
    return child;
  };
  const manager = createJobManager({ spawnProcess: spawnFake });
  const submitted = manager.submit({ jobId: "aabbccddeeff001122334455", kind: "nmap_safe_scan", target: "127.0.0.1", summaryLabel: "test", binary: "/test/bin/nmap", args: [], timeoutMs: 5000, outputPath: null });
  assert.equal(submitted.status, "RUNNING");
  assert.equal(spawnOptions.shell, false);
  await new Promise((resolve) => setTimeout(resolve, 20));
  const finished = manager.get(submitted.id);
  assert.equal(finished.status, "COMPLETED");
  assert.match(finished.output, /safe test output/);
});

test('Metasploit lab cleanup terminates only a numeric selected session and never launches modules', async () => {
  const base = { toolPaths, env: { ENIGMA_LAB_MODE: '1' } };
  await assert.rejects(() => buildExecutionSpec({ type: 'metasploit_lab_stop_session', sessionId: '1; exploit', confirmation: 'STOP LAB SESSION' }, base), /numeric session ID/);
  const spec = await buildExecutionSpec({ type: 'metasploit_lab_stop_session', sessionId: '7', confirmation: 'STOP LAB SESSION' }, base);
  assert.deepEqual(spec.args, ['-q', '-x', 'sessions -k 7; sessions -l; exit']);
});

test('Wi-Fi monitor capture is gated by exact interface and BSSID allowlists and exports metadata only', async () => {
  const env = {
    ENIGMA_WIFI_CAPTURE_ENABLED: '1',
    ENIGMA_WIFI_INTERFACE_ALLOWLIST: 'wlan1',
    ENIGMA_WIFI_BSSID_ALLOWLIST: '02:11:22:33:44:55',
  };
  const request = { type: 'wifi_monitor_metadata_capture', interface: 'wlan1', bssid: '02:11:22:33:44:55', durationSeconds: 10, confirmation: 'I OWN THIS WLAN' };
  const spec = await buildExecutionSpec(request, { toolPaths: { tshark: '/usr/bin/tshark' }, env });
  assert.equal(spec.binary, '/usr/bin/tshark');
  assert.ok(spec.args.includes('-I'));
  assert.ok(spec.args.includes('wlan.bssid == 02:11:22:33:44:55'));
  assert.ok(!spec.args.includes('-w'));
  assert.ok(!spec.args.includes('-e') || !spec.args.includes('data.data'));
  await assert.rejects(() => buildExecutionSpec({ ...request, interface: 'wlan0' }, { toolPaths, env }), /not in ENIGMA_WIFI_INTERFACE_ALLOWLIST/);
  await assert.rejects(() => buildExecutionSpec({ ...request, bssid: 'ff:ff:ff:ff:ff:ff' }, { toolPaths, env }), /unicast BSSID/);
  await assert.rejects(() => buildExecutionSpec(request, { toolPaths, env: { ...env, ENIGMA_WIFI_CAPTURE_ENABLED: '0' } }), /disabled/);
});


test('extended Nmap scan stays bounded to one allowlisted host and top 1000 TCP ports', async () => {
  const base = { toolPaths, allowedTargets: new Set(['lab.example.com']), env: {}, jobId: 'ccddeeff0011223344556677' };
  const spec = await buildExecutionSpec({ type: 'nmap_extended_safe_scan', target: 'lab.example.com', confirmation: 'I AM AUTHORIZED' }, base);
  assert.ok(spec.args.includes('--top-ports') && spec.args.includes('1000'));
  assert.ok(spec.args.includes('-sT') && spec.args.includes('-sV'));
  assert.ok(!spec.args.includes('-sC') && !spec.args.includes('--script') && !spec.args.includes('-oA'));
  await assert.rejects(() => buildExecutionSpec({ type: 'nmap_extended_safe_scan', target: 'other.example.com', confirmation: 'I AM AUTHORIZED' }, base), /exact ENIGMA_ALLOWED_TARGETS/i);
  await assert.rejects(() => buildExecutionSpec({ type: 'nmap_extended_safe_scan', target: 'lab.example.com', confirmation: 'I AM AUTHORIZED', ports: '1-65535' }, base), /Unsupported request field/i);
});

import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
  analyzePcapBuffer,
  correlateLogText,
  lookupAbuseIpDb,
  readEvidenceFile,
  reviewHarDocument,
  reviewOpenApiDocument,
} from "./research-engines.mjs";

function makeSimpleTcpPcap() {
  const global = Buffer.alloc(24);
  global.writeUInt32LE(0xa1b2c3d4, 0); global.writeUInt16LE(2, 4); global.writeUInt16LE(4, 6);
  global.writeUInt32LE(65535, 16); global.writeUInt32LE(1, 20);
  const frame = Buffer.alloc(14 + 20 + 20);
  frame.writeUInt16BE(0x0800, 12);
  const ip = 14; frame[ip] = 0x45; frame.writeUInt16BE(40, ip + 2); frame[ip + 8] = 64; frame[ip + 9] = 6;
  Buffer.from([192, 168, 1, 10]).copy(frame, ip + 12); Buffer.from([192, 168, 1, 20]).copy(frame, ip + 16);
  const tcp = ip + 20; frame.writeUInt16BE(52344, tcp); frame.writeUInt16BE(443, tcp + 2); frame[tcp + 12] = 0x50;
  const packet = Buffer.alloc(16); packet.writeUInt32LE(1700000000, 0); packet.writeUInt32LE(0, 4); packet.writeUInt32LE(frame.length, 8); packet.writeUInt32LE(frame.length, 12);
  return Buffer.concat([global, packet, frame]);
}

test("HAR passive review identifies missing security headers without exporting secrets", () => {
  const result = reviewHarDocument({ log: { entries: [{ request: { url: "https://lab.example.test/login", headers: [{ name: "Cookie", value: "session=super-secret" }] }, response: { status: 200, headers: [{ name: "Server", value: "private-server" }], cookies: [{ name: "session", value: "secret", secure: false, httpOnly: false }] } }] } });
  assert.equal(result.summary.entries, 1);
  assert.ok(result.findings.some((finding) => finding.code === "MISSING_CSP"));
  assert.ok(result.findings.some((finding) => finding.code === "COOKIE_MISSING_SECURE"));
  assert.ok(!JSON.stringify(result).includes("super-secret"));
  assert.ok(!JSON.stringify(result).includes("private-server"));
});

test("OpenAPI static review flags auth and passive SQLi, XSS, SSRF and traversal review candidates", () => {
  const document = {
    openapi: "3.1.0",
    paths: {
      "/users/{userId}": {
        get: { parameters: [
          { name: "userId", in: "path" },
          { name: "filter", in: "query" },
          { name: "callbackUrl", in: "query" },
        ] },
      },
      "/comments": {
        post: {
          security: [{ bearerAuth: [] }],
          requestBody: {
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    comment: { type: "string" },
                    filePath: { type: "string" },
                  },
                },
              },
            },
          },
        },
      },
    },
    components: { securitySchemes: { bearerAuth: { type: "http", scheme: "bearer" } } },
  };
  const result = reviewOpenApiDocument(document);
  assert.equal(result.summary.operations, 2);
  assert.equal(result.summary.operationsWithoutSecurity, 1);
  for (const code of ["REVIEW_OBJECT_AUTHORIZATION", "INPUT_REVIEW_SQLI", "INPUT_REVIEW_XSS", "INPUT_REVIEW_SSRF", "INPUT_REVIEW_PATH_TRAVERSAL"]) {
    assert.ok(result.findings.some((finding) => finding.code === code), `missing ${code}`);
  }
  assert.match(result.caveat, /not vulnerability confirmations/i);
});


test("OpenAPI review flags missing response contracts and invalid path-parameter required flags", () => {
  const result = reviewOpenApiDocument({
    openapi: "3.1.0", paths: { "/accounts/{accountId}": { get: { parameters: [{ name: "accountId", in: "path", required: false }] } } },
  });
  assert.equal(result.schemaVersion, 3);
  assert.ok(result.findings.some((item) => item.code === "PATH_PARAMETER_NOT_REQUIRED"));
  assert.ok(result.findings.some((item) => item.code === "OPERATION_WITHOUT_RESPONSES"));
  assert.ok(result.findings.some((item) => item.code === "MISSING_OPERATION_ID"));
  assert.equal(result.summary.operationsWithoutResponses, 1);
});

test("classic PCAP parser summarizes TCP flows without payload output", () => {
  const result = analyzePcapBuffer(makeSimpleTcpPcap());
  assert.equal(result.capture.packetCount, 1);
  assert.equal(result.protocolDistribution[0].protocol, "TCP");
  assert.equal(result.flows[0].source, "192.168.1.10:52344");
  assert.equal(result.flows[0].destination, "192.168.1.20:443");
  assert.equal(Object.hasOwn(result.flows[0], "payload"), false);
});

test("PCAP parser rejects PCAPNG and invalid magic", () => {
  assert.throws(() => analyzePcapBuffer(Buffer.alloc(32)), /classic PCAP only/i);
});

test("log correlation extracts repeated IPs and domains but does not return raw lines", () => {
  const result = correlateLogText("failed auth from 203.0.113.10 host node.example.org\nfailed auth from 203.0.113.10");
  assert.equal(result.summary.uniqueIpv4, 1);
  assert.equal(result.topIps[0].occurrences, 2);
  assert.equal(result.topDomains[0].indicator, "node.example.org");
  assert.ok(!JSON.stringify(result).includes("failed auth"));
});

test("private IPs are never sent to external reputation services", async () => {
  const result = await lookupAbuseIpDb("192.168.1.1", {});
  assert.equal(result.status, "SKIPPED_NON_PUBLIC_IP");
  await assert.rejects(() => lookupAbuseIpDb("invalid", {}), /valid IPv4 or IPv6/i);
});

test("evidence file resolution blocks traversal and enforces allowed suffixes", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "enigma-evidence-test-"));
  const outside = await mkdtemp(path.join(os.tmpdir(), "enigma-evidence-outside-"));
  t.after(async () => { await rm(root, { recursive: true, force: true }); await rm(outside, { recursive: true, force: true }); });
  await writeFile(path.join(root, "capture.har"), JSON.stringify({ log: { entries: [] } }));
  await writeFile(path.join(root, "capture.exe"), "no");
  await writeFile(path.join(outside, "secret.har"), "no");
  assert.equal((await readEvidenceFile("capture.har", { ENIGMA_EVIDENCE_DIR: root }, [".har"])).size > 0, true);
  await assert.rejects(() => readEvidenceFile("../" + path.basename(outside) + "/secret.har", { ENIGMA_EVIDENCE_DIR: root }, [".har"]), /below ENIGMA_EVIDENCE_DIR/i);
  await assert.rejects(() => readEvidenceFile("capture.exe", { ENIGMA_EVIDENCE_DIR: root }, [".har"]), /File extension/i);
});

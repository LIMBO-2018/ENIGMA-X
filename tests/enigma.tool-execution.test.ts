import { describe, expect, it } from "vitest";
import { getToolActionGate } from "@/lib/enigma/tool-execution";
import { DEFAULT_SCOPE, createAssessmentId } from "@/lib/enigma/scope";
import type { ScopeRecord } from "@/lib/enigma/model";

const now = Date.now();
const activeScope = (overrides: Partial<ScopeRecord> = {}): ScopeRecord => ({
  ...DEFAULT_SCOPE,
  assessmentId: createAssessmentId(now),
  owner: "Lab owner",
  project: "Authorized test lab",
  target: "lab.example.com",
  targetType: "DOMAIN",
  authorization: "Owner authorization",
  authorizationRef: "LAB-APPROVAL-001",
  startsAt: new Date(now - 60_000).toISOString(),
  expiresAt: new Date(now + 60 * 60_000).toISOString(),
  allowedMethods: ["Nmap service discovery", "Nuclei vulnerability scanning", "Controlled lab validation"],
  prohibitedMethods: [],
  ...overrides,
});

describe("ENIGMA tool execution gates", () => {
  it("allows an in-scope Nmap host when the method is explicitly allowed", () => {
    expect(getToolActionGate("nmap_safe_scan", "lab.example.com", activeScope(), "recon").allowed).toBe(true);
  });

  it("rejects out-of-scope hosts", () => {
    const gate = getToolActionGate("nmap_safe_scan", "other.example.net", activeScope(), "recon");
    expect(gate.allowed).toBe(false);
    expect(gate.reason).toMatch(/outside/i);
  });

  it("rejects missing method authorization", () => {
    const gate = getToolActionGate("nuclei_safe_scan", "lab.example.com", activeScope({ allowedMethods: ["Passive analysis"] }), "recon");
    expect(gate.allowed).toBe(false);
    expect(gate.reason).toMatch(/Allowed Testing Methods/i);
  });

  it("rejects URL path scopes for host-wide scanners", () => {
    const gate = getToolActionGate("nuclei_safe_scan", "lab.example.com", activeScope({ targetType: "URL", target: "https://lab.example.com/api/v1" }), "recon");
    expect(gate.allowed).toBe(false);
    expect(gate.reason).toMatch(/path-only boundaries/i);
  });

  it("requires LAB MODE for Metasploit status", () => {
    expect(getToolActionGate("metasploit_lab_status", "lab.example.com", activeScope(), "recon").allowed).toBe(false);
    expect(getToolActionGate("metasploit_lab_status", "lab.example.com", activeScope(), "lab").allowed).toBe(true);
  });

  it("allows local APK static analysis without a network scope", () => {
    expect(getToolActionGate("apk_jadx", "", DEFAULT_SCOPE, "android").allowed).toBe(true);
  });
});

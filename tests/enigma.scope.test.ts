import { describe, expect, it } from "vitest";
import { canRunActiveAction, getScopeStatus, isTargetInScope, isValidIpv6, validateScope } from "../lib/enigma/scope";
import type { ScopeRecord } from "../lib/enigma/model";

const NOW = Date.parse("2026-11-30T12:00:00Z");
const scope = (patch: Partial<ScopeRecord> = {}): ScopeRecord => ({
  assessmentId: "ENIGMA-TEST", owner: "Blue Team", project: "Lab review", target: "example.com", targetType: "DOMAIN",
  authorization: "Written approval", authorizationRef: "TICKET-1", startsAt: "2026-11-30T00:00:00Z", expiresAt: "2026-12-01T00:00:00Z",
  allowedMethods: ["Passive analysis"], prohibitedMethods: ["Destructive testing"], rateLimit: "1 request/sec",
  excludedHosts: [], excludedPaths: [], excludedPorts: [], excludedServices: [], notes: "test", status: "ACTIVE", ...patch,
});

describe("scope foundation", () => {
  it("validates IP and CIDR targets", () => {
    expect(validateScope(scope({ target: "192.168.1.10", targetType: "IP" }), NOW).valid).toBe(true);
    expect(validateScope(scope({ target: "192.168.1.0/24", targetType: "CIDR" }), NOW).valid).toBe(true);
    expect(validateScope(scope({ target: "192.168.1.999", targetType: "IP" }), NOW).valid).toBe(false);
  });

  it("matches domains and subdomains but rejects unrelated hosts", () => {
    const record = scope();
    expect(isTargetInScope("example.com", record, NOW).allowed).toBe(true);
    expect(isTargetInScope("api.example.com", record, NOW).allowed).toBe(true);
    expect(isTargetInScope("example.net", record, NOW).allowed).toBe(false);
  });

  it("matches IPv6 CIDR ranges correctly", () => {
    const v6 = scope({ target: "2001:db8:abcd::/48", targetType: "CIDR" });
    expect(isTargetInScope("2001:db8:abcd::10", v6, NOW).allowed).toBe(true);
    expect(isTargetInScope("2001:db8:abce::10", v6, NOW).allowed).toBe(false);
    expect(isValidIpv6("2001:db8::1")).toBe(true);
    expect(isValidIpv6("2001:db8:1:2:3:4:5:6")).toBe(true);
    expect(isValidIpv6("2001:::1")).toBe(false);
    expect(isValidIpv6("2001:db8:1:2:3:4:5:6:7")).toBe(false);
    expect(isValidIpv6("::ffff:192.0.2.1")).toBe(true);
  });

  it("enforces URL path segment and origin boundaries", () => {
    const urlScope = scope({ target: "https://example.com/api", targetType: "URL" });
    expect(isTargetInScope("https://example.com/api/v1", urlScope, NOW).allowed).toBe(true);
    expect(isTargetInScope("https://example.com/apix", urlScope, NOW).allowed).toBe(false);
    expect(isTargetInScope("https://example.com:8443/api/v1", urlScope, NOW).allowed).toBe(false);
  });

  it("enforces exclusions and expiration", () => {
    const excluded = scope({ excludedHosts: ["admin.example.com"], excludedPaths: ["/billing"] });
    expect(isTargetInScope("admin.example.com", excluded, NOW).allowed).toBe(false);
    expect(isTargetInScope("https://example.com/billing/invoices", scope({ target: "https://example.com", targetType: "URL", excludedPaths: ["/billing"] }), NOW).allowed).toBe(false);
    const expired = scope({ startsAt: "2026-11-28T00:00:00Z", expiresAt: "2026-11-29T00:00:00Z" });
    expect(getScopeStatus(expired, NOW)).toBe("EXPIRED");
    expect(canRunActiveAction(expired, "example.com", NOW).allowed).toBe(false);
  });

  it("rejects absent and malformed scopes instead of treating them as active", () => {
    const absent = scope({ assessmentId: "", authorizationRef: "" });
    expect(canRunActiveAction(absent, "example.com", NOW).allowed).toBe(false);
    expect(getScopeStatus(scope({ expiresAt: "not-a-date" }), NOW)).toBe("INVALID");
    expect(getScopeStatus(scope({ startsAt: "2026-12-02T00:00:00Z", expiresAt: "2026-12-31T00:00:00Z" }), NOW)).toBe("DRAFT");
  });
});

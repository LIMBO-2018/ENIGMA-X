import { describe, expect, it } from "vitest";
import { normalizeCompanionBaseUrl, validateCompanionToken } from "@/lib/enigma/companion";

describe("ENIGMA Companion connection validation", () => {
  it("allows Android loopback HTTP", () => {
    expect(normalizeCompanionBaseUrl("http://127.0.0.1:8765/")).toBe("http://127.0.0.1:8765");
    expect(normalizeCompanionBaseUrl("http://localhost:8765")).toBe("http://localhost:8765");
  });

  it("requires HTTPS for remote hosts", () => {
    expect(() => normalizeCompanionBaseUrl("http://192.168.1.20:8765")).toThrow(/HTTPS/);
    expect(normalizeCompanionBaseUrl("https://companion.example.com:8765")).toBe("https://companion.example.com:8765");
  });

  it("rejects credentials, paths, queries and fragments in the base URL", () => {
    expect(() => normalizeCompanionBaseUrl("https://user:pass@example.com")).toThrow();
    expect(() => normalizeCompanionBaseUrl("https://example.com/api")).toThrow();
    expect(() => normalizeCompanionBaseUrl("https://example.com?token=x")).toThrow();
    expect(() => normalizeCompanionBaseUrl("https://example.com#fragment")).toThrow();
  });

  it("rejects non-HTTP protocols and IPv6 loopback HTTP that is not allowlisted", () => {
    expect(() => normalizeCompanionBaseUrl("ftp://127.0.0.1:8765")).toThrow();
    expect(() => normalizeCompanionBaseUrl("http://[::1]:8765")).toThrow(/HTTPS/);
  });

  it("requires a sufficiently long bearer token", () => {
    expect(validateCompanionToken("a".repeat(64))).toHaveLength(64);
    expect(() => validateCompanionToken("short-token")).toThrow(/32/);
    expect(() => validateCompanionToken("a".repeat(16) + " " + "b".repeat(16))).toThrow(/whitespace/);
  });
});

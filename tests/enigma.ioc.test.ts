import { describe, expect, it } from "vitest";
import { normalizeIoc, validateIoc } from "../lib/enigma/ioc";

describe("IOC validation", () => {
  it("normalizes supported indicators and preserves type", () => {
    expect(normalizeIoc(' "Example.COM" ')).toBe("example.com");
    expect(validateIoc(" 203.0.113.10 ")).toMatchObject({ valid: true, type: "IP", normalized: "203.0.113.10" });
    expect(validateIoc("HTTPS://Example.com/path")).toMatchObject({ valid: true, type: "URL", normalized: "https://example.com/path" });
    expect(validateIoc("analyst@example.com")).toMatchObject({ valid: true, type: "EMAIL" });
    expect(validateIoc("SHA256:AA:BB:CC:DD:EE:FF:00:11")).toMatchObject({ valid: true, type: "CERTIFICATE" });
  });

  it("rejects malformed IOCs and CIDR scope inputs", () => {
    expect(validateIoc("192.168.1.0/24")).toMatchObject({ valid: false });
    expect(validateIoc("999.999.999.999")).toMatchObject({ valid: false });
    expect(validateIoc("https://not a valid host")).toMatchObject({ valid: false });
    expect(validateIoc("not-an-indicator")).toMatchObject({ valid: false });
  });
});

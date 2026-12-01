import { describe, expect, it } from "vitest";
import { assessPasswordStrength, identifyHashFormat } from "../lib/enigma/password-audit";

describe("offline password audit", () => {
  it("identifies common fixed-length digest families without claiming certainty", () => {
    expect(identifyHashFormat("d41d8cd98f00b204e9800998ecf8427e")?.likelyAlgorithm).toContain("MD5 or NTLM");
    expect(identifyHashFormat("a".repeat(40))?.confidence).toBe("MEDIUM");
    expect(identifyHashFormat("a".repeat(64))?.likelyAlgorithm).toContain("SHA-256");
  });

  it("recognizes adaptive password hash encodings", () => {
    expect(identifyHashFormat("$2b$12$" + "A".repeat(53))?.format).toBe("Bcrypt");
    expect(identifyHashFormat("$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$ZGF0YQ")?.format).toBe("Argon2");
    expect(identifyHashFormat("$scrypt$ln=15,r=8,p=1$salt$hash")?.format).toBe("scrypt");
  });

  it("does not infer a hash format from unrecognized input", () => {
    expect(identifyHashFormat("not-a-hash")?.format).toBe("Unrecognized");
    expect(identifyHashFormat("")).toBeNull();
  });

  it("flags common weak samples and rewards long mixed samples", () => {
    expect(assessPasswordStrength("password").label).toBe("VERY WEAK");
    expect(assessPasswordStrength("River!Stone#Moon-Blue-2028").score).toBeGreaterThanOrEqual(3);
    expect(assessPasswordStrength("").estimatedEntropyBits).toBe(0);
  });
});

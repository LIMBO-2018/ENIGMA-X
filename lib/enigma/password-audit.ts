export type HashIdentification = {
  format: string;
  likelyAlgorithm: string;
  confidence: "HIGH" | "MEDIUM" | "LOW";
  note: string;
};

export type PasswordAssessment = {
  score: number;
  label: "VERY WEAK" | "WEAK" | "FAIR" | "STRONG" | "VERY STRONG";
  feedback: string[];
  estimatedEntropyBits: number;
};

export function identifyHashFormat(raw: string): HashIdentification | null {
  const value = raw.trim();
  if (!value) return null;
  if (/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(value)) {
    return { format: "Bcrypt", likelyAlgorithm: "bcrypt", confidence: "HIGH", note: "Adaptive password hash format; cost is encoded in the prefix." };
  }
  if (/^\$argon2(id|i|d)\$/.test(value)) {
    return { format: "Argon2", likelyAlgorithm: `argon2${value.match(/^\$(argon2(?:id|i|d))/)?.[1]?.replace("argon2", "") ?? ""}`, confidence: "HIGH", note: "Argon2 encoded hash; parameters and salt are embedded in the string." };
  }
  if (/^\$scrypt\$/.test(value)) {
    return { format: "scrypt", likelyAlgorithm: "scrypt", confidence: "HIGH", note: "Structured scrypt encoding; exact variant depends on the application format." };
  }
  if (/^\$pbkdf2-(sha256|sha512)\$/.test(value)) {
    return { format: "PBKDF2", likelyAlgorithm: value.slice(1, value.indexOf("$")), confidence: "HIGH", note: "PBKDF2 encoding; verify iteration count and salt policy at the source." };
  }
  if (/^[a-f0-9]{32}$/i.test(value)) {
    return { format: "32-character hex digest", likelyAlgorithm: "MD5 or NTLM (ambiguous)", confidence: "LOW", note: "Length alone cannot distinguish MD5 from NTLM or other 128-bit formats." };
  }
  if (/^[a-f0-9]{40}$/i.test(value)) {
    return { format: "40-character hex digest", likelyAlgorithm: "SHA-1 (or another 160-bit digest)", confidence: "MEDIUM", note: "Format/length identification only; algorithm cannot be proven from length." };
  }
  if (/^[a-f0-9]{64}$/i.test(value)) {
    return { format: "64-character hex digest", likelyAlgorithm: "SHA-256 (or another 256-bit digest)", confidence: "MEDIUM", note: "Format/length identification only; algorithm cannot be proven from length." };
  }
  if (/^[a-f0-9]{96}$/i.test(value)) {
    return { format: "96-character hex digest", likelyAlgorithm: "SHA-384 (or another 384-bit digest)", confidence: "MEDIUM", note: "Format/length identification only; algorithm cannot be proven from length." };
  }
  if (/^[a-f0-9]{128}$/i.test(value)) {
    return { format: "128-character hex digest", likelyAlgorithm: "SHA-512 (or another 512-bit digest)", confidence: "MEDIUM", note: "Format/length identification only; algorithm cannot be proven from length." };
  }
  return {
    format: "Unrecognized",
    likelyAlgorithm: "Unknown",
    confidence: "LOW",
    note: "No supported format matched. This tool does not attempt cracking or recovery.",
  };
}

const COMMON_PASSWORDS = new Set([
  "password", "password1", "123456", "123456789", "qwerty", "admin", "letmein",
  "welcome", "iloveyou", "monkey", "dragon", "abc123", "111111", "000000",
]);
const SEQUENCES = ["123456", "654321", "qwerty", "asdfgh", "zxcvbn", "abcdef"];

export function assessPasswordStrength(raw: string): PasswordAssessment {
  const value = raw;
  if (!value) return { score: 0, label: "VERY WEAK", feedback: ["Enter a sample password to assess it locally."], estimatedEntropyBits: 0 };

  const lower = value.toLowerCase();
  const classes = [
    /[a-z]/.test(value),
    /[A-Z]/.test(value),
    /\d/.test(value),
    /[^A-Za-z0-9]/.test(value),
  ].filter(Boolean).length;
  let pool = 0;
  if (/[a-z]/.test(value)) pool += 26;
  if (/[A-Z]/.test(value)) pool += 26;
  if (/\d/.test(value)) pool += 10;
  if (/[^A-Za-z0-9]/.test(value)) pool += 33;

  const entropy = pool > 0 ? Math.round(value.length * Math.log2(pool)) : 0;
  const feedback: string[] = [];
  let score = 0;

  if (value.length >= 8) score += 1;
  else feedback.push("Use at least 8 characters; 14 or more is a better target.");
  if (value.length >= 14) score += 1;
  if (classes >= 3) score += 1;
  else feedback.push("Mix at least three character classes, or use several unrelated words.");
  if (value.length >= 20) score += 1;
  if (COMMON_PASSWORDS.has(lower)) {
    score = 0;
    feedback.push("This matches a very common password pattern.");
  }
  if (SEQUENCES.some((sequence) => lower.includes(sequence))) {
    score = Math.max(0, score - 1);
    feedback.push("Avoid keyboard or numeric sequences.");
  }
  if (/^(.)\1{3,}$/.test(value) || /(.)\1{3,}/.test(value)) {
    score = Math.max(0, score - 1);
    feedback.push("Avoid long repeated-character runs.");
  }
  if (/(19|20)\d{2}$/.test(value)) {
    score = Math.max(0, score - 1);
    feedback.push("A predictable year suffix adds little protection.");
  }
  if (!feedback.length) feedback.push("No obvious weak pattern was detected by the local heuristic.");
  if (value.length < 14) feedback.push("A longer unique passphrase is usually easier to improve than adding symbols to a short password.");

  const bounded = Math.max(0, Math.min(4, score));
  const labels: PasswordAssessment["label"][] = ["VERY WEAK", "WEAK", "FAIR", "STRONG", "VERY STRONG"];
  return { score: bounded, label: labels[bounded], feedback, estimatedEntropyBits: entropy };
}

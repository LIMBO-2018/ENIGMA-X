import { isValidDomain, isValidIp } from "./scope";
import type { IocRecord } from "./model";

export type IocType = IocRecord["type"];
export type IocValidation = { valid: boolean; type?: IocType; normalized?: string; reason?: string };

const SHA = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{96}|[a-f0-9]{128})$/i;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const CERTIFICATE = /^(?:sha1|sha256):[a-f0-9:]{16,}$/i;
const CIDR = /.+\/\d{1,3}$/;

export function normalizeIoc(value: string): string {
  return value.trim().replace(/^['"]|['"]$/g, "").toLowerCase();
}

export function validateIoc(value: string): IocValidation {
  const normalized = normalizeIoc(value);
  if (!normalized || normalized.length < 3) return { valid: false, reason: "Indicator is empty or too short." };
  if (SHA.test(normalized)) return { valid: true, type: "HASH", normalized };
  if (CERTIFICATE.test(normalized)) return { valid: true, type: "CERTIFICATE", normalized };
  if (EMAIL.test(normalized)) return { valid: true, type: "EMAIL", normalized };
  if (/^https?:\/\//i.test(normalized)) {
    try {
      const url = new URL(normalized);
      if (!isValidDomain(url.hostname) && !isValidIp(url.hostname)) return { valid: false, reason: "URL hostname is invalid." };
      return { valid: true, type: "URL", normalized };
    } catch {
      return { valid: false, reason: "URL is malformed." };
    }
  }
  if (CIDR.test(normalized)) return { valid: false, reason: "CIDR ranges are scope inputs, not IOC records." };
  if (isValidIp(normalized)) return { valid: true, type: "IP", normalized };
  if (isValidDomain(normalized)) return { valid: true, type: "DOMAIN", normalized };
  return { valid: false, reason: "Indicator must be a valid IP, domain, URL, hash, email, or certificate fingerprint." };
}

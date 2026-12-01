import type { ScopeRecord, ScopeTargetType } from "./model";

export type ScopeValidation = { valid: boolean; errors: string[] };
export type ScopeDecision = { allowed: boolean; reason: string };

const IPV4 = /^(\d{1,3})(?:\.(\d{1,3})){3}$/;
const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const HASH = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{96}|[a-f0-9]{128})$/i;

export const DEFAULT_SCOPE: ScopeRecord = {
  assessmentId: "",
  owner: "",
  project: "No active assessment",
  target: "No target authorized",
  targetType: "DOMAIN",
  authorization: "Not recorded",
  authorizationRef: "",
  startsAt: "",
  expiresAt: "",
  allowedMethods: [],
  prohibitedMethods: [],
  rateLimit: "",
  excludedHosts: [],
  excludedPaths: [],
  excludedPorts: [],
  excludedServices: [],
  notes: "Create a project before any active testing.",
  status: "DRAFT",
};

export function createAssessmentId(now = Date.now()): string {
  return `ENIGMA-${new Date(now).toISOString().slice(0, 10).replace(/-/g, "")}-${String(now).slice(-6)}`;
}

export function isValidIpv4(value: string): boolean {
  if (!IPV4.test(value)) return false;
  return value.split(".").every((part) => Number(part) >= 0 && Number(part) <= 255);
}

export function isValidIpv6(value: string): boolean {
  const input = value.trim();
  if (!input || input.includes("%")) return false; // zone identifiers are not accepted as scope literals
  if ((input.match(/::/g) ?? []).length > 1) return false;

  const hasCompression = input.includes("::");
  const [leftText, rightText = ""] = hasCompression ? input.split("::") : [input, ""];
  const left = leftText ? leftText.split(":") : [];
  const right = rightText ? rightText.split(":") : [];
  const groups = [...left, ...right];

  // Embedded IPv4 is allowed only as the final 32 bits.
  let ipv4TailGroups = 0;
  if (groups.some((part) => part.includes("."))) {
    const tail = groups[groups.length - 1];
    if (!tail || !isValidIpv4(tail)) return false;
    ipv4TailGroups = 2;
    groups.pop();
  }
  if (!groups.every((part) => /^[0-9a-f]{1,4}$/i.test(part))) return false;

  const total = groups.length + ipv4TailGroups;
  return hasCompression ? total < 8 : total === 8;
}

export function isValidIp(value: string): boolean {
  return isValidIpv4(value) || isValidIpv6(value);
}

export function isValidCidr(value: string): boolean {
  const [address, prefix] = value.split("/");
  if (!address || !prefix || !/^\d+$/.test(prefix) || !isValidIp(address)) return false;
  const max = isValidIpv4(address) ? 32 : 128;
  return Number(prefix) >= 0 && Number(prefix) <= max;
}

export function isValidDomain(value: string): boolean {
  return DOMAIN.test(value.toLowerCase().replace(/\.$/, ""));
}

function isValidUrlHost(hostname: string): boolean {
  const unwrapped = hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
  return isValidDomain(unwrapped) || isValidIp(unwrapped);
}

export function isValidTarget(value: string, type: ScopeTargetType): boolean {
  const target = value.trim();
  if (!target || target.includes("*") || target.includes("..")) return false;
  if (type === "IP") return isValidIp(target);
  if (type === "CIDR") return isValidCidr(target);
  if (type === "DOMAIN") return isValidDomain(target);
  if (type === "URL" || type === "API") {
    try {
      const url = new URL(target);
      const validProtocol = url.protocol === "https:" || url.protocol === "http:";
      const validHost = isValidUrlHost(url.hostname);
      return validProtocol && validHost && !url.username && !url.password;
    } catch {
      return false;
    }
  }
  return target.length >= 2;
}

function toDate(value: string): number | null {
  if (!value.trim()) return null;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
}

export function getScopeStatus(scope: ScopeRecord, now = Date.now()): ScopeRecord["status"] {
  const validation = validateScope(scope, now, false);
  if (!validation.valid) return "INVALID";
  const start = toDate(scope.startsAt);
  const expiry = toDate(scope.expiresAt);
  if (start !== null && now < start) return "DRAFT";
  if (expiry !== null && now >= expiry) return "EXPIRED";
  return "ACTIVE";
}

export function validateScope(scope: ScopeRecord, now = Date.now(), checkWindow = true): ScopeValidation {
  const errors: string[] = [];
  if (!scope.assessmentId.trim()) errors.push("Assessment ID is required.");
  if (!scope.project.trim()) errors.push("Project name is required.");
  if (!scope.owner.trim()) errors.push("Owner or organization is required.");
  if (!scope.authorization.trim()) errors.push("Authorization type is required.");
  if (!scope.authorizationRef.trim()) errors.push("Authorization reference or evidence is required.");
  if (!isValidTarget(scope.target, scope.targetType)) errors.push(`Target is not a valid ${scope.targetType} value.`);
  if (!scope.startsAt.trim()) errors.push("Start time is required.");
  if (!scope.expiresAt.trim()) errors.push("Expiration time is required.");
  const start = toDate(scope.startsAt);
  const expiry = toDate(scope.expiresAt);
  if (scope.startsAt && start === null) errors.push("Start time must be an ISO date/time.");
  if (scope.expiresAt && expiry === null) errors.push("Expiration time must be an ISO date/time.");
  if (start !== null && expiry !== null && expiry <= start) errors.push("Expiration must be after the start time.");
  if (checkWindow && start !== null && now < start) errors.push("Scope is not active yet.");
  if (checkWindow && expiry !== null && now >= expiry) errors.push("Scope has expired.");
  if (scope.allowedMethods.length === 0) errors.push("At least one allowed testing method is required.");
  if (scope.prohibitedMethods.some((method) => scope.allowedMethods.includes(method))) errors.push("A method cannot be both allowed and prohibited.");
  return { valid: errors.length === 0, errors };
}

function normalizeHost(value: string): string {
  try { return new URL(value).hostname.toLowerCase().replace(/\.$/, ""); } catch { return value.toLowerCase().replace(/\.$/, ""); }
}

function ipv4ToInt(value: string): number {
  return value.split(".").reduce((result, part) => result * 256 + Number(part), 0) >>> 0;
}

function ipv4InCidr(ip: string, cidr: string): boolean {
  const [network, prefixText] = cidr.split("/");
  if (!isValidIpv4(ip) || !isValidIpv4(network)) return false;
  const prefix = Number(prefixText);
  if (prefix === 0) return true;
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(network) & mask);
}

function ipv6ToBigInt(value: string): bigint | null {
  if (!isValidIpv6(value)) return null;
  let input = value.toLowerCase();
  if (input.includes(".")) {
    const lastColon = input.lastIndexOf(":");
    const ipv4Tail = input.slice(lastColon + 1);
    const ipv4Value = ipv4ToInt(ipv4Tail);
    input = `${input.slice(0, lastColon)}:${((ipv4Value >>> 16) & 0xffff).toString(16)}:${(ipv4Value & 0xffff).toString(16)}`;
  }
  const [leftText, rightText = ""] = input.split("::");
  const left = leftText ? leftText.split(":") : [];
  const right = rightText ? rightText.split(":") : [];
  const missing = 8 - left.length - right.length;
  const groups = input.includes("::") ? [...left, ...Array(missing).fill("0"), ...right] : left;
  if (groups.length !== 8) return null;
  return groups.reduce((result, group) => (result << 16n) | BigInt(`0x${group || "0"}`), 0n);
}

function ipInCidr(ip: string, cidr: string): boolean {
  const [network, prefixText] = cidr.split("/");
  if (isValidIpv4(ip) && isValidIpv4(network)) return ipv4InCidr(ip, cidr);
  if (!isValidIpv6(ip) || !isValidIpv6(network)) return false;
  const prefix = Number(prefixText);
  const address = ipv6ToBigInt(ip);
  const base = ipv6ToBigInt(network);
  if (address === null || base === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 128) return false;
  const mask = prefix === 0 ? 0n : ((1n << BigInt(prefix)) - 1n) << BigInt(128 - prefix);
  return (address & mask) === (base & mask);
}

function sameUrlOrigin(requested: URL, scope: URL): boolean {
  return requested.protocol === scope.protocol
    && requested.hostname.toLowerCase() === scope.hostname.toLowerCase()
    && requested.port === scope.port;
}

function pathWithinScope(requestedPath: string, scopePath: string): boolean {
  const normalizedScope = scopePath.length > 1 ? scopePath.replace(/\/+$/, "") : "/";
  const base = normalizedScope === "/" ? "/" : `${normalizedScope}/`;
  return requestedPath === normalizedScope || requestedPath.startsWith(base);
}

function pathMatches(path: string, excluded: string): boolean {
  return excluded === "/" || path === excluded || path.startsWith(`${excluded.replace(/\/$/, "")}/`);
}

export function isTargetInScope(requestedTarget: string, scope: ScopeRecord, now = Date.now()): ScopeDecision {
  const status = getScopeStatus(scope, now);
  if (status !== "ACTIVE") return { allowed: false, reason: `Scope is ${status.toLowerCase()}.` };
  const requested = requestedTarget.trim();
  const target = scope.target.trim();
  let matches = false;
  if (scope.targetType === "IP") matches = requested === target;
  else if (scope.targetType === "CIDR") matches = ipInCidr(requested, target);
  else if (scope.targetType === "DOMAIN") {
    const host = normalizeHost(requested);
    const root = normalizeHost(target);
    matches = host === root || host.endsWith(`.${root}`);
  } else if (scope.targetType === "URL" || scope.targetType === "API") {
    try {
      const requestedUrl = new URL(requested);
      const scopeUrl = new URL(target);
      matches = sameUrlOrigin(requestedUrl, scopeUrl) && pathWithinScope(requestedUrl.pathname, scopeUrl.pathname);
    } catch { matches = false; }
  } else matches = requested === target;
  if (!matches) return { allowed: false, reason: "Requested target is outside the authorized boundary." };
  const host = normalizeHost(requested);
  if (scope.excludedHosts.some((excluded) => host === normalizeHost(excluded) || host.endsWith(`.${normalizeHost(excluded)}`))) return { allowed: false, reason: "Requested target matches an excluded host." };
  try {
    const url = new URL(requested.includes("://") ? requested : `https://${requested}`);
    if (scope.excludedPaths.some((excluded) => pathMatches(url.pathname, excluded))) return { allowed: false, reason: "Requested path is excluded from the scope." };
    if (scope.excludedPorts.includes(url.port || (url.protocol === "https:" ? "443" : "80"))) return { allowed: false, reason: "Requested port is excluded from the scope." };
  } catch { /* non-URL targets have already passed their boundary check */ }
  return { allowed: true, reason: "Target is within the active authorized scope." };
}

export function canRunActiveAction(scope: ScopeRecord, requestedTarget: string, now = Date.now()): ScopeDecision {
  const validation = validateScope(scope, now);
  if (!validation.valid) return { allowed: false, reason: validation.errors[0] ?? "Scope is invalid." };
  return isTargetInScope(requestedTarget, scope, now);
}

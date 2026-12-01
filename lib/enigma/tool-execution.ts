import type { ModeId, ScopeRecord } from "./model";
import { canRunActiveAction, validateScope } from "./scope";

export type ToolAction = "nmap_safe_scan" | "nmap_extended_safe_scan" | "nmap_os_fingerprint" | "nuclei_safe_scan" | "apk_jadx" | "apk_apktool" | "metasploit_lab_status";
export type ToolGate = { allowed: boolean; reason: string; requiresTarget: boolean; requiredMethod?: string };

const METHOD_PATTERNS: Record<"nmap_safe_scan" | "nmap_extended_safe_scan" | "nmap_os_fingerprint" | "nuclei_safe_scan" | "metasploit_lab_status", RegExp> = {
  nmap_safe_scan: /\b(nmap|network scan(?:ning)?|service discovery|active scan(?:ning)?)\b/i,
  nmap_extended_safe_scan: /\b(nmap extended scan|top 1000 tcp ports|extended tcp discovery)\b/i,
  nmap_os_fingerprint: /\b(nmap os fingerprint(?:ing)?|os fingerprint(?:ing)?)\b/i,
  nuclei_safe_scan: /\b(nuclei|vulnerability scan(?:ning)?|web security testing|active web testing)\b/i,
  metasploit_lab_status: /\b(metasploit lab|controlled lab|lab validation|isolated lab)\b/i,
};

export function getToolActionGate(action: ToolAction, target: string, scope: ScopeRecord, activeMode: ModeId): ToolGate {
  if (action === "apk_jadx" || action === "apk_apktool") {
    return { allowed: true, reason: "Static analysis only. APK path is still restricted by the companion's configured APK directory.", requiresTarget: false };
  }

  if (action === "metasploit_lab_status") {
    if (activeMode !== "lab") {
      return { allowed: false, reason: "Switch to LAB MODE before connecting to the Metasploit lab status adapter.", requiresTarget: false, requiredMethod: "Controlled lab" };
    }
    const validation = validateScope(scope);
    if (!validation.valid) return { allowed: false, reason: validation.errors[0] ?? "The lab scope is invalid or inactive.", requiresTarget: false };
    const allowedMethod = scope.allowedMethods.find((method) => METHOD_PATTERNS.metasploit_lab_status.test(method));
    if (!allowedMethod) return { allowed: false, reason: "Add “Controlled lab validation” to Allowed Testing Methods and save the scope.", requiresTarget: false, requiredMethod: "Controlled lab validation" };
    if (scope.prohibitedMethods.some((method) => METHOD_PATTERNS.metasploit_lab_status.test(method))) {
      return { allowed: false, reason: "The active lab scope prohibits controlled lab validation.", requiresTarget: false };
    }
    return { allowed: true, reason: `Active lab scope permits ${allowedMethod}. Only local Metasploit status is queried.`, requiresTarget: false, requiredMethod: allowedMethod };
  }

  if (!["IP", "CIDR", "DOMAIN"].includes(scope.targetType)) {
    return {
      allowed: false,
      reason: "This action needs an exact host/IP scope. URL/API path scopes are not accepted because the fixed scanner profile cannot enforce path-only boundaries.",
      requiresTarget: true,
    };
  }

  const decision = canRunActiveAction(scope, target);
  if (!decision.allowed) return { allowed: false, reason: decision.reason, requiresTarget: true };

  const methodPattern = METHOD_PATTERNS[action];
  const allowedMethod = scope.allowedMethods.find((method) => methodPattern.test(method));
  if (!allowedMethod) {
    const example = action === "nmap_safe_scan" ? "Nmap service discovery"
      : action === "nmap_extended_safe_scan" ? "Nmap extended TCP discovery"
      : action === "nmap_os_fingerprint" ? "Nmap OS fingerprinting"
        : action === "nuclei_safe_scan" ? "Nuclei vulnerability scanning"
          : "Controlled lab validation";
    return {
      allowed: false,
      reason: `The active scope does not list an allowed method for this action. Add “${example}” to Allowed Testing Methods and save the scope.`,
      requiresTarget: true,
      requiredMethod: example,
    };
  }

  if (scope.prohibitedMethods.some((method) => methodPattern.test(method))) {
    return { allowed: false, reason: "The active scope explicitly prohibits this type of testing.", requiresTarget: true, requiredMethod: allowedMethod };
  }

  return { allowed: true, reason: `Scope permits ${allowedMethod}; the companion independently enforces its exact target allowlist.`, requiresTarget: true, requiredMethod: allowedMethod };
}

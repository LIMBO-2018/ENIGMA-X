import AsyncStorage from "@react-native-async-storage/async-storage";
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { AuditEvent, EnigmaState, IocRecord, JobRecord, ModeId, ReportRecord, ScopeRecord, nowLabel } from "./model";
import { DEFAULT_SCOPE, canRunActiveAction, getScopeStatus } from "./scope";
import { validateIoc } from "./ioc";
import { cancelActiveJobs } from "./jobs";

const STORAGE_KEY = "enigma-x-state-v2";
const STORAGE_VERSION = 2;

type AddIocInput = Omit<IocRecord, "id" | "createdAt" | "normalized" | "source" | "confidence"> & { source?: string };
type JobDecision = { accepted: boolean; job?: JobRecord; reason?: string };

const DEFAULT_STATE: EnigmaState = { activeMode: "recon", scope: DEFAULT_SCOPE, audit: [], iocs: [], reports: [], jobs: [], hydrated: false };


type EnigmaContextValue = EnigmaState & {
  setActiveMode: (mode: ModeId) => void;
  setScope: (scope: ScopeRecord) => void;
  addIoc: (ioc: AddIocInput) => JobDecision | { accepted: boolean; reason?: string };
  addReport: (report: Omit<ReportRecord, "id" | "createdAt">) => void;
  requestJob: (kind: string, target: string) => JobDecision;
  recordLocalJob: (kind: string, target: string) => JobRecord;
  updateJob: (id: string, patch: Partial<Omit<JobRecord, "id" | "kind" | "target" | "scopeId" | "requestedAt">>) => void;
  stopAllJobs: () => void;
  addAudit: (action: string, detail: string, tone?: AuditEvent["tone"]) => void;
  clearLocalData: () => void;
};

const EnigmaContext = createContext<EnigmaContextValue | null>(null);

function event(action: string, detail: string, tone: AuditEvent["tone"] = "neutral"): AuditEvent {
  return { id: `${Date.now()}-${Math.random().toString(16).slice(2)}`, action, detail, time: nowLabel(), tone };
}

function migrateScope(raw: Partial<ScopeRecord> | undefined): ScopeRecord {
  if (!raw) return DEFAULT_SCOPE;
  const legacy = raw as Partial<ScopeRecord> & { expires?: string };
  return {
    ...DEFAULT_SCOPE,
    ...raw,
    assessmentId: raw.assessmentId || `LEGACY-${Date.now()}`,
    owner: raw.owner || "Not recorded",
    targetType: raw.targetType || "DOMAIN",
    authorizationRef: raw.authorizationRef || "Legacy local record",
    startsAt: raw.startsAt || "",
    expiresAt: raw.expiresAt || legacy.expires || "",
    allowedMethods: raw.allowedMethods?.length ? raw.allowedMethods : ["Passive analysis"],
    prohibitedMethods: raw.prohibitedMethods ?? ["Destructive testing", "Credential attacks", "Data exfiltration"],
    rateLimit: raw.rateLimit || "Not specified",
    excludedHosts: raw.excludedHosts ?? [],
    excludedPaths: raw.excludedPaths ?? [],
    excludedPorts: raw.excludedPorts ?? [],
    excludedServices: raw.excludedServices ?? [],
    status: raw.status || "DRAFT",
  };
}

function hydrateState(raw: string | null): EnigmaState {
  if (!raw) return { ...DEFAULT_STATE, hydrated: true };
  try {
    const parsed = JSON.parse(raw) as Partial<EnigmaState> & { version?: number; scope?: Partial<ScopeRecord> };
    const scope = migrateScope(parsed.scope);
    const iocs = Array.isArray(parsed.iocs) ? parsed.iocs.filter((ioc): ioc is IocRecord => {
      const check = validateIoc(String(ioc?.value ?? ""));
      return check.valid && Boolean(ioc?.id && ioc?.createdAt && ioc?.type);
    }).map((ioc) => ({ ...ioc, normalized: ioc.normalized || String(ioc.value).toLowerCase(), source: ioc.source || "User-provided", confidence: ioc.confidence || "UNVERIFIED" })) : [];
    const jobs = Array.isArray(parsed.jobs) ? parsed.jobs.filter((job): job is JobRecord => Boolean(job?.id && job?.kind && job?.target && job?.scopeId && job?.status)) : [];
    return { ...DEFAULT_STATE, ...parsed, scope: { ...scope, status: getScopeStatus(scope) }, iocs, jobs, hydrated: true };
  } catch {
    return { ...DEFAULT_STATE, hydrated: true, audit: [event("STORAGE RECOVERY", "Invalid local state was ignored", "warning")] };
  }
}

export function EnigmaProvider({ children }: { children: React.ReactNode }) {
  const [state, setState] = useState<EnigmaState>(DEFAULT_STATE);

  useEffect(() => {
    AsyncStorage.getItem(STORAGE_KEY).then((raw) => setState(hydrateState(raw))).catch(() => setState({ ...DEFAULT_STATE, hydrated: true, audit: [event("STORAGE RECOVERY", "Local storage could not be read", "warning")] }));
  }, []);

  useEffect(() => {
    if (!state.hydrated) return;
    const { hydrated: _hydrated, ...persisted } = state;
    AsyncStorage.setItem(STORAGE_KEY, JSON.stringify({ version: STORAGE_VERSION, ...persisted })).catch(() => undefined);
  }, [state]);

  const addAudit = useCallback((action: string, detail: string, tone: AuditEvent["tone"] = "neutral") => {
    setState((current) => ({ ...current, audit: [event(action, detail, tone), ...current.audit].slice(0, 80) }));
  }, []);

  const setActiveMode = useCallback((activeMode: ModeId) => {
    setState((current) => ({ ...current, activeMode, audit: [event("MODE CHANGED", activeMode.toUpperCase(), "success"), ...current.audit].slice(0, 80) }));
  }, []);

  const setScope = useCallback((scope: ScopeRecord) => {
    const normalized = { ...scope, status: getScopeStatus(scope) };
    setState((current) => ({ ...current, scope: normalized, audit: [event("SCOPE UPDATED", `${normalized.assessmentId} / ${normalized.target}`, normalized.status === "ACTIVE" ? "success" : "warning"), ...current.audit].slice(0, 80) }));
  }, []);

  const addIoc = useCallback((ioc: AddIocInput) => {
    const check = validateIoc(ioc.value);
    if (!check.valid || !check.type || !check.normalized) {
      addAudit("IOC REJECTED", check.reason ?? "Invalid indicator", "warning");
      return { accepted: false, reason: check.reason };
    }
    const record: IocRecord = { ...ioc, id: `${Date.now()}`, createdAt: nowLabel(), type: check.type, normalized: check.normalized, source: ioc.source || "User-provided", confidence: "UNVERIFIED" };
    setState((current) => ({ ...current, iocs: [record, ...current.iocs], audit: [event("IOC ADDED", `${record.type} / ${record.normalized}`, "success"), ...current.audit].slice(0, 80) }));
    return { accepted: true };
  }, [addAudit]);

  const addReport = useCallback((report: Omit<ReportRecord, "id" | "createdAt">) => {
    const record: ReportRecord = { ...report, id: `${Date.now()}`, createdAt: nowLabel() };
    setState((current) => ({ ...current, reports: [record, ...current.reports], audit: [event("REPORT CREATED", record.title, "success"), ...current.audit].slice(0, 80) }));
  }, []);

  const requestJob = useCallback((kind: string, target: string): JobDecision => {
    // Compute the synchronous decision from the committed render state. Never
    // depend on a React state-updater callback running before this function returns.
    const checked = canRunActiveAction(state.scope, target);
    if (!checked.allowed) {
      setState((current) => ({ ...current, audit: [event("JOB REJECTED", `${kind} / ${checked.reason}`, "warning"), ...current.audit].slice(0, 80) }));
      return { accepted: false, reason: checked.reason };
    }
    const job: JobRecord = {
      id: `JOB-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
      kind,
      target,
      scopeId: state.scope.assessmentId,
      status: "QUEUED",
      requestedAt: nowLabel(),
    };
    setState((current) => ({
      ...current,
      jobs: [job, ...current.jobs].slice(0, 60),
      audit: [event("JOB QUEUED", `${kind} / ${target}`, "success"), ...current.audit].slice(0, 80),
    }));
    return { accepted: true, job };
  }, [state.scope]);

  const recordLocalJob = useCallback((kind: string, target: string): JobRecord => {
    const job: JobRecord = {
      id: `JOB-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
      kind,
      target,
      scopeId: state.scope.assessmentId || "LOCAL-ANALYSIS",
      status: "QUEUED",
      requestedAt: nowLabel(),
    };
    setState((current) => ({
      ...current,
      jobs: [job, ...current.jobs].slice(0, 60),
      audit: [event("LOCAL ANALYSIS QUEUED", `${kind} / ${target}`, "success"), ...current.audit].slice(0, 80),
    }));
    return job;
  }, [state.scope.assessmentId]);

  const updateJob = useCallback((id: string, patch: Partial<Omit<JobRecord, "id" | "kind" | "target" | "scopeId" | "requestedAt">>) => {
    setState((current) => ({
      ...current,
      jobs: current.jobs.map((job) => job.id === id ? { ...job, ...patch } : job),
      audit: patch.status && ["COMPLETED", "FAILED", "CANCELLED", "TIMED OUT"].includes(patch.status)
        ? [event("JOB FINISHED", `${id} / ${patch.status}`, patch.status === "COMPLETED" ? "success" : "warning"), ...current.audit].slice(0, 80)
        : current.audit,
    }));
  }, []);

  const stopAllJobs = useCallback(() => {
    setState((current) => ({ ...current, jobs: cancelActiveJobs(current.jobs), audit: [event("STOP ALL", "Queued and running jobs cancelled", "warning"), ...current.audit].slice(0, 80) }));
  }, []);

  const clearLocalData = useCallback(() => {
    setState({ ...DEFAULT_STATE, hydrated: true, audit: [event("LOCAL DATA RESET", "Scope, indicators, reports and jobs cleared", "warning")] });
  }, []);

  const value = useMemo(() => ({ ...state, setActiveMode, setScope, addIoc, addReport, requestJob, recordLocalJob, updateJob, stopAllJobs, addAudit, clearLocalData }), [state, setActiveMode, setScope, addIoc, addReport, requestJob, recordLocalJob, updateJob, stopAllJobs, addAudit, clearLocalData]);
  return <EnigmaContext.Provider value={value}>{children}</EnigmaContext.Provider>;
}

export function useEnigma(): EnigmaContextValue {
  const value = useContext(EnigmaContext);
  if (!value) throw new Error("useEnigma must be used inside EnigmaProvider");
  return value;
}

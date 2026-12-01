import MaterialIcons from "@expo/vector-icons/MaterialIcons";
import { router, useLocalSearchParams } from "expo-router";
import { useEffect, useMemo, useState, type ComponentProps } from "react";
import { Alert, Pressable, Text, TextInput, View } from "react-native";
import { Divider, Field, PrimaryButton, ScreenShell, SectionTitle, StatusPill } from "@/components/enigma-ui";
import {
  cancelCompanionJob,
  checkCompanion,
  CompanionAction,
  CompanionCapabilities,
  CompanionConfig,
  CompanionJob,
  getCompanionJob,
  loadCompanionConfig,
  submitCompanionJob,
} from "@/lib/enigma/companion";
import { COLORS } from "@/lib/enigma/model";
import { useEnigma } from "@/lib/enigma/store";
import { getToolActionGate, ToolAction } from "@/lib/enigma/tool-execution";

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const terminalStatuses = new Set(["COMPLETED", "FAILED", "CANCELLED", "TIMED OUT"]);

type ActionOption = { id: ToolAction; label: string; detail: string; icon: ComponentProps<typeof MaterialIcons>["name"]; confirmation: string };
const ACTIONS: ActionOption[] = [
  { id: "nmap_safe_scan", label: "NMAP QUICK", detail: "TCP connect · service version · top 100 ports", icon: "radar", confirmation: "I AM AUTHORIZED" },
  { id: "nmap_extended_safe_scan", label: "NMAP EXTENDED", detail: "One exact host · top 1000 TCP ports · bounded rate", icon: "travel-explore", confirmation: "I AM AUTHORIZED" },
  { id: "nmap_os_fingerprint", label: "OS FINGERPRINT", detail: "Single exact host · requires elevated Companion", icon: "devices", confirmation: "I AM AUTHORIZED" },
  { id: "nuclei_safe_scan", label: "NUCLEI", detail: "Tech + misconfiguration · info / low / medium", icon: "bug-report", confirmation: "I AM AUTHORIZED" },
  { id: "apk_jadx", label: "JADX", detail: "Static APK decompilation · no APK execution", icon: "code", confirmation: "STATIC ANALYSIS ONLY" },
  { id: "apk_apktool", label: "APKTOOL", detail: "Static resources + manifest decode", icon: "archive", confirmation: "STATIC ANALYSIS ONLY" },
  { id: "metasploit_lab_status", label: "MSF LAB", detail: "Version + database + read-only session inventory", icon: "science", confirmation: "ISOLATED LAB" },
];

function isTerminal(status: CompanionJob["status"]): boolean {
  return terminalStatuses.has(status);
}

function ActionCard({ option, selected, onPress }: { option: ActionOption; selected: boolean; onPress: () => void }) {
  return (
    <Pressable onPress={onPress} style={{ width: "48%", minHeight: 94, padding: 11, borderRadius: 12, borderWidth: 1, borderColor: selected ? COLORS.emerald : COLORS.line, backgroundColor: selected ? `${COLORS.emerald}12` : COLORS.panel, gap: 7 }}>
      <View style={{ flexDirection: "row", alignItems: "center", justifyContent: "space-between" }}>
        <MaterialIcons name={option.icon} size={19} color={selected ? COLORS.emerald : COLORS.textMuted} />
        {selected ? <MaterialIcons name="check-circle" size={16} color={COLORS.emerald} /> : null}
      </View>
      <Text style={{ color: selected ? COLORS.emerald : COLORS.text, fontWeight: "900", fontSize: 11, letterSpacing: 0.6 }}>{option.label}</Text>
      <Text style={{ color: COLORS.textDim, fontSize: 9, lineHeight: 13 }}>{option.detail}</Text>
    </Pressable>
  );
}

export default function ToolsExecutionScreen() {
  const params = useLocalSearchParams<{ kind?: string }>();
  const { scope, activeMode, requestJob, recordLocalJob, updateJob, addAudit } = useEnigma();
  const initialAction = ACTIONS.find((item) => item.id === params.kind)?.id ?? "nmap_safe_scan";
  const [action, setAction] = useState<ToolAction>(initialAction);
  const [target, setTarget] = useState(scope.target === "No target authorized" ? "" : scope.target);
  const [apkPath, setApkPath] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [config, setConfig] = useState<CompanionConfig | null>(null);
  const [capabilities, setCapabilities] = useState<CompanionCapabilities | null>(null);
  const [connectionMessage, setConnectionMessage] = useState("Checking saved companion configuration...");
  const [busy, setBusy] = useState(false);
  const [localJobId, setLocalJobId] = useState<string | null>(null);
  const [remoteJob, setRemoteJob] = useState<CompanionJob | null>(null);
  const [screenError, setScreenError] = useState("");

  const selected = ACTIONS.find((item) => item.id === action) ?? ACTIONS[0];
  const isNetworkAction = action === "nmap_safe_scan" || action === "nmap_extended_safe_scan" || action === "nmap_os_fingerprint" || action === "nuclei_safe_scan";
  const isApkAction = action === "apk_jadx" || action === "apk_apktool";
  const gate = useMemo(() => getToolActionGate(action, target, scope, activeMode), [action, target, scope, activeMode]);
  const confirmationReady = confirmation.trim() === selected.confirmation;
  const targetReady = isApkAction ? apkPath.trim().length > 0 : action === "metasploit_lab_status" ? true : target.trim().length > 0;
  const allowlisted = !isNetworkAction || Boolean(capabilities?.allowedTargets.includes(target.trim().toLowerCase().replace(/\.$/, "")));
  const actionTool = action === "nmap_safe_scan" || action === "nmap_extended_safe_scan" || action === "nmap_os_fingerprint" ? "nmap"
    : action === "nuclei_safe_scan" ? "nuclei"
      : action === "apk_jadx" ? "jadx"
        : action === "apk_apktool" ? "apktool" : "msfconsole";
  const toolAvailable = Boolean(capabilities?.tools.find((tool) => tool.id === actionTool)?.available);

  useEffect(() => {
    let live = true;
    void (async () => {
      const saved = await loadCompanionConfig().catch(() => null);
      if (!live) return;
      setConfig(saved);
      if (!saved) {
        setConnectionMessage("No saved companion connection. Open Native Runtime settings and connect Termux/Kali first.");
        return;
      }
      try {
        const result = await checkCompanion(saved);
        if (!live) return;
        setCapabilities(result.capabilities);
        setConnectionMessage(`Connected · ${result.health.environment} · companion v${result.health.version}`);
      } catch (error) {
        if (!live) return;
        setConnectionMessage(error instanceof Error ? error.message : "Companion connection failed.");
      }
    })();
    return () => { live = false; };
  }, []);

  const markLocalJob = (id: string, result: CompanionJob) => {
    updateJob(id, {
      status: result.status,
      backendJobId: result.id,
      startedAt: result.startedAt ?? undefined,
      completedAt: result.completedAt ?? undefined,
      error: result.error ?? undefined,
      resultSummary: `${result.summaryLabel} / exit ${result.exitCode ?? "n/a"}${result.truncated ? " / output truncated" : ""}`,
      outputPath: result.outputPath ?? undefined,
    });
  };

  const cancelCurrent = async () => {
    if (!config || !remoteJob || !localJobId || isTerminal(remoteJob.status)) return;
    try {
      const cancelled = await cancelCompanionJob(config, remoteJob.id);
      setRemoteJob(cancelled);
      markLocalJob(localJobId, cancelled);
      addAudit("COMPANION JOB CANCELLED", `${cancelled.kind} / ${cancelled.target}`, "warning");
    } catch (error) {
      setScreenError(error instanceof Error ? error.message : "Unable to cancel the companion job.");
    }
  };

  const run = async () => {
    setScreenError("");
    setRemoteJob(null);
    if (!config) {
      setScreenError("Connect the Companion first in Settings → Native Runtime & Companion.");
      return;
    }
    if (!capabilities) {
      setScreenError("Companion capabilities are unavailable. Reconnect to the ENIGMA Companion v1.6.0+.");
      return;
    }
    if (!targetReady) {
      setScreenError(isApkAction ? "Enter the APK file path inside the configured ENIGMA_APK_DIR." : "Enter one exact hostname or IP address.");
      return;
    }
    if (!confirmationReady) {
      setScreenError(`Type the exact confirmation phrase: ${selected.confirmation}`);
      return;
    }
    if (!gate.allowed) {
      setScreenError(gate.reason);
      return;
    }
    if (isNetworkAction && !allowlisted) {
      setScreenError("This exact target is not in the companion ENIGMA_ALLOWED_TARGETS allowlist. Add it to the Termux/Kali companion configuration first.");
      return;
    }
    if (!toolAvailable) {
      setScreenError(`${actionTool} was not detected on the connected companion PATH. Install/configure it in Termux/Kali and reconnect.`);
      return;
    }
    if (isApkAction && !capabilities.apkDirectoryConfigured) {
      setScreenError("The companion has no ENIGMA_APK_DIR. Configure a dedicated APK input folder and restart the companion.");
      return;
    }
    if (action === "nmap_os_fingerprint" && capabilities.system?.elevated !== true) {
      setScreenError("Nmap OS fingerprinting requires the Companion process itself to run with verified UID 0. Root indicators on the Android phone are not sufficient.");
      return;
    }
    if (action === "metasploit_lab_status" && !capabilities.labModeEnabled) {
      setScreenError("Metasploit lab mode is disabled. Set ENIGMA_LAB_MODE=1 only on an isolated lab host, then restart companion.");
      return;
    }

    let localRecord: { id: string } | undefined;
    if (isNetworkAction) {
      const decision = requestJob(selected.label, target.trim());
      if (!decision.accepted || !decision.job) {
        setScreenError(decision.reason ?? "The scope engine rejected this job.");
        return;
      }
      localRecord = decision.job;
    } else {
      localRecord = recordLocalJob(selected.label, isApkAction ? apkPath.trim() : "LOCAL ISOLATED LAB");
    }

    setLocalJobId(localRecord.id);
    setBusy(true);
    try {
      const request: CompanionAction = action === "nmap_safe_scan" || action === "nmap_extended_safe_scan" || action === "nmap_os_fingerprint" || action === "nuclei_safe_scan"
        ? { type: action, target: target.trim(), confirmation: "I AM AUTHORIZED" }
        : action === "apk_jadx" || action === "apk_apktool"
          ? { type: action, apkPath: apkPath.trim(), confirmation: "STATIC ANALYSIS ONLY" }
          : { type: "metasploit_lab_status", confirmation: "ISOLATED LAB" };

      const submitted = await submitCompanionJob(config, request);
      setRemoteJob(submitted);
      markLocalJob(localRecord.id, submitted);
      addAudit("COMPANION JOB STARTED", `${submitted.kind} / ${submitted.target}`, "success");

      let latest = submitted;
      const deadline = Date.now() + 11 * 60_000;
      while (!isTerminal(latest.status) && Date.now() < deadline) {
        await sleep(1500);
        latest = await getCompanionJob(config, submitted.id);
        setRemoteJob(latest);
        markLocalJob(localRecord.id, latest);
      }
      if (!isTerminal(latest.status)) {
        setScreenError("Polling window ended while the companion job may still be running. Use Job Manager to review the recorded request.");
        return;
      }
      addAudit("COMPANION JOB FINISHED", `${latest.kind} / ${latest.status} / exit ${latest.exitCode ?? "n/a"}`, latest.status === "COMPLETED" ? "success" : "warning");
    } catch (error) {
      const message = error instanceof Error ? error.message : "Companion execution failed.";
      setScreenError(message);
      updateJob(localRecord.id, { status: "FAILED", error: message, completedAt: new Date().toISOString() });
      addAudit("COMPANION JOB FAILED", `${selected.label} / ${message}`, "warning");
    } finally {
      setBusy(false);
    }
  };

  const changeAction = (next: ToolAction) => {
    setAction(next);
    setConfirmation("");
    setRemoteJob(null);
    setScreenError("");
  };

  return (
    <ScreenShell>
      <View style={{ flexDirection: "row", alignItems: "center", gap: 12 }}>
        <Pressable onPress={() => router.back()} hitSlop={12}><MaterialIcons name="arrow-back" size={22} color={COLORS.textMuted} /></Pressable>
        <View style={{ flex: 1, gap: 4 }}>
          <Text style={{ color: COLORS.text, fontSize: 26, fontWeight: "800" }}>Execution Console</Text>
          <Text style={{ color: COLORS.textMuted, fontSize: 11 }}>Fixed tool adapters · scope gate · Companion v1.6.0+</Text>
        </View>
        <StatusPill status={capabilities ? "AVAILABLE" : "LIMITED"} compact />
      </View>

      <View style={{ padding: 13, borderWidth: 1, borderColor: capabilities ? `${COLORS.emerald}55` : `${COLORS.amber}55`, backgroundColor: COLORS.panelRaised, borderRadius: 13, gap: 6 }}>
        <View style={{ flexDirection: "row", alignItems: "center", gap: 8 }}><MaterialIcons name={capabilities ? "link" : "link-off"} size={17} color={capabilities ? COLORS.emerald : COLORS.amber} /><Text style={{ color: capabilities ? COLORS.emerald : COLORS.amber, fontWeight: "900", fontSize: 10 }}>COMPANION CONNECTION</Text></View>
        <Text style={{ color: COLORS.text, fontSize: 11, lineHeight: 16 }}>{connectionMessage}</Text>
        <Pressable onPress={() => router.push("/runtime")} style={{ alignSelf: "flex-start", paddingVertical: 5 }}><Text style={{ color: COLORS.cyan, fontSize: 10, fontWeight: "800" }}>OPEN COMPANION SETTINGS →</Text></Pressable>
      </View>

      <View style={{ gap: 10 }}>
        <SectionTitle eyebrow="V0.4.0 FIXED ADAPTERS" title="Select a tool" />
        <View style={{ flexDirection: "row", flexWrap: "wrap", justifyContent: "space-between", rowGap: 9 }}>
          {ACTIONS.map((option) => <ActionCard key={option.id} option={option} selected={option.id === action} onPress={() => changeAction(option.id)} />)}
        </View>
      </View>

      <View style={{ padding: 14, borderWidth: 1, borderColor: COLORS.line, borderRadius: 14, backgroundColor: COLORS.panel, gap: 12 }}>
        <SectionTitle eyebrow={selected.label} title="Execution parameters" />
        {isNetworkAction ? <>
          <Field label="ONE EXACT HOSTNAME OR IP" value={target} placeholder="e.g. lab.example.com or 192.168.1.20" onChangeText={setTarget} />
          <View style={{ gap: 5 }}>
            <Text style={{ color: COLORS.textDim, fontSize: 9, fontWeight: "800", letterSpacing: 1 }}>ACTIVE ASSESSMENT</Text>
            <Text style={{ color: COLORS.text, fontSize: 11 }}>{scope.assessmentId || "No assessment"} · {scope.target}</Text>
            <Text style={{ color: COLORS.textDim, fontSize: 10, lineHeight: 15 }}>Allowed methods: {scope.allowedMethods.join(", ") || "none recorded"}</Text>
            <Text style={{ color: gate.allowed ? COLORS.emerald : COLORS.amber, fontSize: 10, lineHeight: 15 }}>{gate.reason}</Text>
          </View>
          <View style={{ padding: 10, backgroundColor: COLORS.panelRaised, borderRadius: 10, gap: 4 }}>
            <Text style={{ color: COLORS.textDim, fontSize: 9, fontWeight: "800" }}>COMPANION EXACT-TARGET ALLOWLIST</Text>
            <Text style={{ color: allowlisted ? COLORS.emerald : COLORS.amber, fontSize: 11 }}>{capabilities?.allowedTargets.join(", ") || "No targets configured"}</Text>
          </View>
        </> : isApkAction ? <>
          <Field label="APK FILE PATH (INSIDE ENIGMA_APK_DIR)" value={apkPath} placeholder="e.g. sample-app.apk or apks/sample-app.apk" onChangeText={setApkPath} />
          <Text style={{ color: capabilities?.apkDirectoryConfigured ? COLORS.emerald : COLORS.amber, fontSize: 10 }}>APK input folder: {capabilities?.apkDirectoryConfigured ? "configured on companion" : "not configured"}</Text>
          <Text style={{ color: COLORS.textMuted, fontSize: 10, lineHeight: 15 }}>Static analysis only. The companion accepts only regular .apk files below its configured directory, up to 150 MB. It will not install or execute the APK.</Text>
        </> : <>
          <View style={{ gap: 5 }}><Text style={{ color: COLORS.textDim, fontSize: 9, fontWeight: "800" }}>ACTIVE OPERATING MODE</Text><Text style={{ color: activeMode === "lab" ? COLORS.emerald : COLORS.amber, fontSize: 11 }}>{activeMode.toUpperCase()}</Text><Text style={{ color: COLORS.textMuted, fontSize: 10, lineHeight: 15 }}>This adapter reports Metasploit version, database status and read-only session inventory. It does not load exploit modules, create payloads, launch exploits or provide interactive sessions.</Text></View>
          <Text style={{ color: capabilities?.labModeEnabled ? COLORS.emerald : COLORS.amber, fontSize: 10 }}>Companion isolated lab mode: {capabilities?.labModeEnabled ? "ENABLED" : "DISABLED"}</Text>
        </>}

        <Divider />
        <Field label={`TYPE TO CONFIRM: ${selected.confirmation}`} value={confirmation} placeholder={selected.confirmation} onChangeText={setConfirmation} />
        {screenError ? <View style={{ padding: 10, borderRadius: 10, backgroundColor: `${COLORS.red}10`, borderWidth: 1, borderColor: `${COLORS.red}55` }}><Text style={{ color: COLORS.red, fontSize: 11, lineHeight: 16 }}>{screenError}</Text></View> : null}
        <PrimaryButton label={busy ? "EXECUTION IN PROGRESS..." : `RUN ${selected.label}`} icon="play-arrow" onPress={run} disabled={busy || !config || !capabilities || !targetReady || !confirmationReady || !gate.allowed || !toolAvailable || (isNetworkAction && !allowlisted)} />
        {busy && remoteJob ? <PrimaryButton label="CANCEL COMPANION JOB" icon="stop" tone={COLORS.red} onPress={cancelCurrent} /> : null}
      </View>

      {remoteJob ? <View style={{ padding: 14, borderWidth: 1, borderColor: COLORS.lineBright, backgroundColor: COLORS.panelRaised, borderRadius: 14, gap: 9 }}>
        <View style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "center" }}><SectionTitle eyebrow="REAL COMPANION PROCESS" title="Job result" /><StatusPill status={remoteJob.status} compact /></View>
        <Text style={{ color: COLORS.text, fontSize: 11, fontWeight: "800" }}>{remoteJob.summaryLabel}</Text>
        <Text style={{ color: COLORS.textDim, fontSize: 9 }}>Job {remoteJob.id} · Exit {remoteJob.exitCode ?? "pending"}</Text>
        {remoteJob.error ? <Text style={{ color: COLORS.amber, fontSize: 10 }}>{remoteJob.error}</Text> : null}
        {remoteJob.outputPath ? <Text selectable style={{ color: COLORS.emerald, fontSize: 10, lineHeight: 15 }}>OUTPUT: {remoteJob.outputPath}</Text> : null}
        {remoteJob.output ? <View style={{ padding: 10, borderRadius: 10, backgroundColor: COLORS.ink, gap: 5 }}><Text style={{ color: COLORS.textDim, fontSize: 9, fontWeight: "800" }}>PROCESS OUTPUT (PREVIEW)</Text><Text selectable style={{ color: COLORS.textMuted, fontSize: 9, lineHeight: 14, fontFamily: "monospace" }}>{remoteJob.output.slice(0, 9000)}{remoteJob.output.length > 9000 ? "\n… preview truncated in app" : ""}</Text></View> : null}
        {remoteJob.truncated ? <Text style={{ color: COLORS.amber, fontSize: 9 }}>Companion output exceeded the 512 KB capture cap and was truncated.</Text> : null}
      </View> : null}

      <View style={{ padding: 13, borderWidth: 1, borderColor: `${COLORS.cyan}55`, backgroundColor: `${COLORS.cyan}0D`, borderRadius: 13, gap: 6 }}>
        <Text style={{ color: COLORS.cyan, fontSize: 10, fontWeight: "900", letterSpacing: 1 }}>EXECUTION SAFETY MODEL</Text>
        <Text style={{ color: COLORS.textMuted, fontSize: 10, lineHeight: 16 }}>The companion uses spawn() without a shell and accepts only five registered actions. Nmap/Nuclei require an active app scope and a second exact-host allowlist on the companion. OS fingerprinting additionally requires the Companion process to run as UID 0. APK tools are static-only and path-restricted. Metasploit is status/catalog readiness only in an explicitly enabled isolated lab. Arbitrary shell, exploit launch, payload deployment, credential attacks and destructive actions are not exposed.</Text>
      </View>
    </ScreenShell>
  );
}

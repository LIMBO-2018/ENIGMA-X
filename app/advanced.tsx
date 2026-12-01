import MaterialIcons from "@expo/vector-icons/MaterialIcons";
import { router } from "expo-router";
import { useState } from "react";
import { Alert, Pressable, ScrollView, Text, View } from "react-native";
import { Field, PrimaryButton, ScreenShell, SectionTitle, StatusPill } from "@/components/enigma-ui";
import { loadCompanionConfig, runCompanionAdvanced } from "@/lib/enigma/companion";
import { COLORS } from "@/lib/enigma/model";

const WORKFLOWS = [
  { id: "web_evidence_review", label: "WEB REVIEW", inputs: 2, first: "HAR file path", second: "OpenAPI JSON path", firstHint: "captures/site.har", secondHint: "specs/openapi.json" },
  { id: "network_evidence_triage", label: "NETWORK TRIAGE", inputs: 2, first: "PCAP file path", second: "Log file path", firstHint: "captures/lab.pcap", secondHint: "logs/server.log" },
  { id: "log_triage", label: "LOG TRIAGE", inputs: 1, first: "Log file path", second: "", firstHint: "logs/server.log", secondHint: "" },
] as const;

export default function AdvancedScreen() {
  const [workflowId, setWorkflowId] = useState<string>(WORKFLOWS[0].id);
  const [customWorkflowJson, setCustomWorkflowJson] = useState('[\n  { "action": "log-correlation", "path": "logs/server.log" }\n]');
  const [customWorkflowConfirmation, setCustomWorkflowConfirmation] = useState("");
  const [firstPath, setFirstPath] = useState(""); const [secondPath, setSecondPath] = useState("");
  const [aiTitle, setAiTitle] = useState(""); const [aiSeverity, setAiSeverity] = useState("MEDIUM"); const [aiEvidence, setAiEvidence] = useState(""); const [aiQuestion, setAiQuestion] = useState("Explain impact and remediation.");
  const [reportTitle, setReportTitle] = useState("ENIGMA X Security Research Report"); const [reportSummary, setReportSummary] = useState(""); const [findingTitle, setFindingTitle] = useState(""); const [findingSeverity, setFindingSeverity] = useState("MEDIUM"); const [findingEvidence, setFindingEvidence] = useState(""); const [remediation, setRemediation] = useState("");
  const [pluginId, setPluginId] = useState(""); const [pluginInput, setPluginInput] = useState('{"items":[]}'); const [pluginConfirmation, setPluginConfirmation] = useState(""); const [pluginReady, setPluginReady] = useState(false);
  const [busy, setBusy] = useState(false); const [result, setResult] = useState<Record<string, unknown> | null>(null); const [resultLabel, setResultLabel] = useState("");

  const withCompanion = async (action: () => Promise<Record<string, unknown>>, label: string) => {
    setBusy(true); setResult(null); setResultLabel(label);
    try { const config = await loadCompanionConfig(); if (!config) throw new Error("Configure the authenticated Companion in Settings first."); setResult(await action()); }
    catch (error) { Alert.alert("Advanced system unavailable", error instanceof Error ? error.message : "Request failed."); }
    finally { setBusy(false); }
  };

  const workflow = WORKFLOWS.find((item) => item.id === workflowId)!;
  const runWorkflow = () => withCompanion(async () => runCompanionAdvanced(await requireConfig(), "automation/run", {
    workflowId,
    inputs: workflowId === "log_triage" ? { logPath: firstPath.trim() } : workflowId === "web_evidence_review" ? { harPath: firstPath.trim(), openApiPath: secondPath.trim() } : { pcapPath: firstPath.trim(), logPath: secondPath.trim() },
  }), "REGISTERED WORKFLOW");
  const requireConfig = async () => {
    const config = await loadCompanionConfig(); if (!config) throw new Error("Configure the authenticated Companion in Settings first."); return config;
  };

  const runCustomWorkflow = () => withCompanion(async () => {
    if (customWorkflowConfirmation !== "RUN LOCAL EVIDENCE WORKFLOW") throw new Error("Type the exact confirmation phrase before executing a custom local evidence workflow.");
    let steps: unknown;
    try { steps = JSON.parse(customWorkflowJson); } catch { throw new Error("Custom workflow must be a valid JSON array."); }
    return runCompanionAdvanced(await requireConfig(), "automation/custom-run", { steps, confirmation: customWorkflowConfirmation });
  }, "CUSTOM LOCAL EVIDENCE WORKFLOW");

  const runAi = () => withCompanion(async () => runCompanionAdvanced(await requireConfig(), "ai/explain", { title: aiTitle, severity: aiSeverity, evidenceSummary: aiEvidence, question: aiQuestion }), "AI SECURITY EXPLANATION");
  const reportPayload = () => ({ title: reportTitle, summary: reportSummary, findings: findingTitle.trim() ? [{ title: findingTitle, severity: findingSeverity, evidence: findingEvidence, remediation, source: "Analyst-supplied evidence summary" }] : [] });
  const makePdf = () => withCompanion(async () => runCompanionAdvanced(await requireConfig(), "reports/pdf", { report: reportPayload() }), "PDF REPORT");
  const makeUnicodePdf = () => withCompanion(async () => runCompanionAdvanced(await requireConfig(), "reports/pdf-unicode", { report: reportPayload() }), "UNICODE PDF REPORT");
  const makeHtml = () => withCompanion(async () => runCompanionAdvanced(await requireConfig(), "reports/html", { report: reportPayload() }), "UNICODE HTML REPORT");
  const inspectPlugin = () => withCompanion(async () => {
    const response = await runCompanionAdvanced(await requireConfig(), "plugins/inspect", { pluginId: pluginId.trim() });
    setPluginReady(response.executionEnabled === true); return response;
  }, "PYTHON PLUGIN INSPECTION");
  const runPlugin = () => withCompanion(async () => {
    if (pluginConfirmation !== "RUN TRUSTED OFFLINE PLUGIN") throw new Error("Type the exact confirmation phrase before running a trusted offline plugin.");
    let input: unknown; try { input = JSON.parse(pluginInput); } catch { throw new Error("Plugin input must be valid JSON."); }
    return runCompanionAdvanced(await requireConfig(), "plugins/run", { pluginId: pluginId.trim(), input, confirmation: pluginConfirmation });
  }, "SANDBOXED PYTHON PLUGIN");

  return <ScreenShell>
    <View style={{ flexDirection: "row", alignItems: "center", gap: 12 }}>
      <Pressable onPress={() => router.back()} hitSlop={12}><MaterialIcons name="arrow-back" size={22} color={COLORS.textMuted} /></Pressable>
      <View style={{ flex: 1, gap: 3 }}><Text style={{ color: COLORS.text, fontSize: 27, fontWeight: "800" }}>Advanced Systems</Text><Text style={{ color: COLORS.textDim, fontSize: 10, letterSpacing: 1 }}>ENIGMA X / V1.6.0</Text></View>
      <StatusPill status="CONFIGURABLE" compact />
    </View>

    <View style={{ padding: 14, backgroundColor: COLORS.panel, borderColor: COLORS.line, borderWidth: 1, borderRadius: 14, gap: 11 }}>
      <SectionTitle eyebrow="AUTOMATION / REGISTERED ACTIONS" title="Offline evidence workflow" />
      <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 7 }}>{WORKFLOWS.map((item) => <Pressable key={item.id} onPress={() => { setWorkflowId(item.id); setFirstPath(""); setSecondPath(""); setResult(null); }} style={{ borderWidth: 1, borderColor: workflowId === item.id ? COLORS.emerald : COLORS.line, backgroundColor: workflowId === item.id ? `${COLORS.emerald}14` : COLORS.panelRaised, borderRadius: 999, paddingHorizontal: 11, paddingVertical: 8 }}><Text style={{ color: workflowId === item.id ? COLORS.emerald : COLORS.textDim, fontSize: 9, fontWeight: "800" }}>{item.label}</Text></Pressable>)}</View>
      <Field label={workflow.first.toUpperCase()} value={firstPath} placeholder={workflow.firstHint} onChangeText={setFirstPath} />
      {workflow.inputs === 2 ? <Field label={workflow.second.toUpperCase()} value={secondPath} placeholder={workflow.secondHint} onChangeText={setSecondPath} /> : null}
      <Text style={{ color: COLORS.textDim, fontSize: 10, lineHeight: 15 }}>Three registered workflows and a custom 1–8 step local evidence composer are supported. Only fixed read-only analyzers can run; arbitrary shell commands, target scans and exploit actions are rejected.</Text>
      <PrimaryButton label={busy ? "RUNNING..." : "RUN REGISTERED WORKFLOW"} icon="play-arrow" onPress={runWorkflow} disabled={busy || !firstPath.trim() || (workflow.inputs === 2 && !secondPath.trim())} />
    </View>

    <View style={{ padding: 14, backgroundColor: COLORS.panel, borderColor: COLORS.line, borderWidth: 1, borderRadius: 14, gap: 10 }}>
      <SectionTitle eyebrow="AUTOMATION / CUSTOM LOCAL PIPELINE" title="Compose evidence steps" />
      <Field label="REGISTERED STEP JSON (1–8 STEPS)" value={customWorkflowJson} placeholder='[{"action":"log-correlation","path":"logs/server.log"}]' onChangeText={setCustomWorkflowJson} multiline />
      <Text style={{ color: COLORS.textDim, fontSize: 10, lineHeight: 15 }}>Allowed actions: har-review, openapi-review, pcap-analysis, log-correlation, topology-review, manifest-review, payload-analysis and jadx-behavior-review. Each path must point inside the Companion evidence/output directories. No shell, URL target, scan or exploit action is accepted.</Text>
      <Field label="TYPE TO CONFIRM" value={customWorkflowConfirmation} placeholder="RUN LOCAL EVIDENCE WORKFLOW" onChangeText={setCustomWorkflowConfirmation} />
      <PrimaryButton label="RUN CUSTOM EVIDENCE WORKFLOW" icon="account-tree" onPress={runCustomWorkflow} disabled={busy || customWorkflowConfirmation !== "RUN LOCAL EVIDENCE WORKFLOW" || !customWorkflowJson.trim()} tone={COLORS.cyan} />
    </View>

    <View style={{ padding: 14, backgroundColor: COLORS.panel, borderColor: COLORS.line, borderWidth: 1, borderRadius: 14, gap: 10 }}>
      <SectionTitle eyebrow="AI SECURITY / OPTIONAL HTTPS PROVIDER" title="Explain a finding" />
      <Field label="FINDING TITLE" value={aiTitle} placeholder="Missing Content Security Policy" onChangeText={setAiTitle} />
      <Field label="SEVERITY" value={aiSeverity} placeholder="INFO / LOW / MEDIUM / HIGH" onChangeText={setAiSeverity} />
      <Field label="REDACTED EVIDENCE SUMMARY" value={aiEvidence} placeholder="Describe only the relevant observation; omit tokens, cookies and personal data." onChangeText={setAiEvidence} multiline />
      <Field label="QUESTION" value={aiQuestion} placeholder="Explain impact and remediation" onChangeText={setAiQuestion} />
      <Text style={{ color: COLORS.amber, fontSize: 10, lineHeight: 15 }}>Only the title, severity, redacted summary and question are sent to the configured AI provider. Raw HAR, PCAP and logs are not sent. API key remains on the Companion host.</Text>
      <PrimaryButton label="REQUEST AI EXPLANATION" icon="auto-awesome" onPress={runAi} disabled={busy || !aiTitle.trim() || !aiEvidence.trim()} tone={COLORS.cyan} />
    </View>

    <View style={{ padding: 14, backgroundColor: COLORS.panel, borderColor: COLORS.line, borderWidth: 1, borderRadius: 14, gap: 10 }}>
      <SectionTitle eyebrow="PYTHON PLUGIN ENGINE / HASH-ALLOWLISTED" title="Inspect trusted plugin" />
      <Field label="PLUGIN ID" value={pluginId} placeholder="offline_summary" onChangeText={(value) => { setPluginId(value); setPluginReady(false); }} />
      <PrimaryButton label="INSPECT MANIFEST + SHA-256" icon="verified-user" onPress={inspectPlugin} disabled={busy || !pluginId.trim()} />
      {pluginReady ? <><Field label="PLUGIN INPUT JSON" value={pluginInput} placeholder='{"items":[]}' onChangeText={setPluginInput} multiline /><Field label="TYPE TO CONFIRM" value={pluginConfirmation} placeholder="RUN TRUSTED OFFLINE PLUGIN" onChangeText={setPluginConfirmation} /><PrimaryButton label="RUN IN OFFLINE SANDBOX" icon="play-arrow" onPress={runPlugin} disabled={busy || pluginConfirmation !== "RUN TRUSTED OFFLINE PLUGIN"} /></> : <Text style={{ color: COLORS.textDim, fontSize: 10, lineHeight: 15 }}>Execution stays blocked unless the exact plugin SHA-256 is allowlisted and bubblewrap + prlimit + Python are detected. Plugins have no network access and receive JSON input only.</Text>}
    </View>

    <View style={{ padding: 14, backgroundColor: COLORS.panel, borderColor: COLORS.line, borderWidth: 1, borderRadius: 14, gap: 10 }}>
      <SectionTitle eyebrow="REPORT ENGINE / LOCAL COMPANION OUTPUT" title="Generate PDF report" />
      <Field label="REPORT TITLE" value={reportTitle} placeholder="Security research report" onChangeText={setReportTitle} />
      <Field label="EXECUTIVE SUMMARY" value={reportSummary} placeholder="Summarize verified evidence and scope." onChangeText={setReportSummary} multiline />
      <Field label="FINDING TITLE (OPTIONAL)" value={findingTitle} placeholder="Missing CSP" onChangeText={setFindingTitle} />
      {findingTitle.trim() ? <><Field label="FINDING SEVERITY" value={findingSeverity} placeholder="LOW / MEDIUM / HIGH" onChangeText={setFindingSeverity} /><Field label="EVIDENCE SUMMARY" value={findingEvidence} placeholder="Observed evidence only" onChangeText={setFindingEvidence} multiline /><Field label="REMEDIATION" value={remediation} placeholder="Recommended defensive fix" onChangeText={setRemediation} multiline /></> : null}
      <PrimaryButton label="GENERATE STANDARD PDF" icon="picture-as-pdf" onPress={makePdf} disabled={busy || !reportTitle.trim() || !reportSummary.trim()} tone={COLORS.amber} />
      <PrimaryButton label="GENERATE UNICODE PDF ON COMPANION" icon="translate" onPress={makeUnicodePdf} disabled={busy || !reportTitle.trim() || !reportSummary.trim()} tone={COLORS.emerald} />
      <PrimaryButton label="GENERATE UTF-8 HTML" icon="language" onPress={makeHtml} disabled={busy || !reportTitle.trim() || !reportSummary.trim()} tone={COLORS.cyan} />
      <Text style={{ color: COLORS.textDim, fontSize: 10, lineHeight: 15 }}>Unicode PDF uses a local WeasyPrint executable or Chromium/Chrome/Edge on the Companion host plus a locally installed Myanmar font such as Noto Sans Myanmar or Pyidaungsu. Configure ENIGMA_PDF_WEASYPRINT or ENIGMA_PDF_BROWSER. HTML is also available as a fallback.</Text>
    </View>

    {result ? <View style={{ padding: 14, backgroundColor: COLORS.panelRaised, borderColor: COLORS.lineBright, borderWidth: 1, borderRadius: 14, gap: 9 }}>
      <SectionTitle eyebrow={resultLabel} title="Advanced system result" />
      <ScrollView horizontal><Text selectable style={{ color: COLORS.cyan, fontSize: 10, lineHeight: 16, fontFamily: "monospace" }}>{JSON.stringify(result, null, 2)}</Text></ScrollView>
    </View> : null}
  </ScreenShell>;
}

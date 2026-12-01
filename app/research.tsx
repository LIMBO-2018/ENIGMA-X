import MaterialIcons from "@expo/vector-icons/MaterialIcons";
import { router } from "expo-router";
import { useState } from "react";
import { Alert, Pressable, ScrollView, Text, View } from "react-native";
import { Field, PrimaryButton, ScreenShell, SectionTitle, StatusPill } from "@/components/enigma-ui";
import { getCompanionJob, loadCompanionConfig, runCompanionAdvanced, runCompanionResearch, submitCompanionJob, type ResearchAction } from "@/lib/enigma/companion";
import { COLORS } from "@/lib/enigma/model";
import { useEnigma } from "@/lib/enigma/store";
import { isTargetInScope } from "@/lib/enigma/scope";
import { inspectBondedBluetoothDevices, inspectUsbHostDevice, inspectUsbHostDevices, scanNfcTagReadOnly, scanNearbyBle, writeNfcPlainText, type BleObservation, type BluetoothBondObservation, type NfcTagObservation, type UsbDescriptorInspection, type UsbHostObservation } from "@/lib/enigma/wireless";

type InputKind = "evidence" | "ip" | "domain" | "cpe" | "query" | "analysis" | "none";
const OPERATIONS: Array<{ id: ResearchAction; label: string; helper: string; input: InputKind; placeholder: string; inputLabel: string }> = [
  { id: "har-review", label: "HAR", helper: "Passive HTTP response/header review from a user-supplied HAR file.", input: "evidence", placeholder: "captures/site.har", inputLabel: "HAR FILE PATH" },
  { id: "openapi-review", label: "OPENAPI", helper: "Static API spec review for declared security requirements and object-authorization review points.", input: "evidence", placeholder: "specs/openapi.json", inputLabel: "OPENAPI JSON PATH" },
  { id: "pcap-analysis", label: "PCAP / PCAPNG", helper: "Offline packet metadata analysis. PCAPNG requires tshark. Payloads are not exported.", input: "evidence", placeholder: "captures/lab.pcapng", inputLabel: "PCAP / PCAPNG FILE PATH" },
  { id: "nuclei-results", label: "NUCLEI RESULTS", helper: "Review saved Nuclei JSONL output. Normalizes severity and matched URL metadata; response bodies are not displayed and all matches remain unverified until manually confirmed.", input: "evidence", placeholder: "scans/nuclei-results.jsonl", inputLabel: "NUCLEI JSONL FILE PATH" },
  { id: "topology-review", label: "TOPOLOGY", helper: "Import Nmap XML and summarize hosts, open services and topology evidence. No scan runs during import.", input: "evidence", placeholder: "scans/lab-nmap.xml", inputLabel: "NMAP XML FILE PATH" },
  { id: "manifest-review", label: "MANIFEST", helper: "Static AndroidManifest.xml permission, exported-component and configuration risk review. APKTool-decoded XML only.", input: "evidence", placeholder: "apktool/AndroidManifest.xml", inputLabel: "DECODED MANIFEST XML PATH" },
  { id: "payload-analysis", label: "PAYLOAD META", helper: "Read-only SHA-256, format, entropy and bounded string-indicator analysis. The file is never executed.", input: "evidence", placeholder: "samples/suspicious.bin", inputLabel: "FILE PATH" },
  { id: "jadx-behavior-review", label: "APK STATIC BEHAVIOR", helper: "Scan JADX output source files for behavior indicators. Static indicators are not a malware verdict.", input: "analysis", placeholder: "2026-12-01-job-result", inputLabel: "JADX OUTPUT DIRECTORY" },
  { id: "log-correlation", label: "LOGS", helper: "Local IP/domain frequency correlation. Raw log lines are not returned.", input: "evidence", placeholder: "logs/server.log", inputLabel: "LOG FILE PATH" },
  { id: "threat-lookup", label: "IP INTEL", helper: "Optional AbuseIPDB lookup through a key configured on the companion host. Public IP only.", input: "ip", placeholder: "203.0.113.20", inputLabel: "ONE PUBLIC IP ADDRESS" },
  { id: "subdomain-enum", label: "SUBDOMAINS", helper: "Passive Certificate Transparency search. Requires the exact authorized domain in app scope and Companion allowlist.", input: "domain", placeholder: "example.org", inputLabel: "EXACT AUTHORIZED DOMAIN" },
  { id: "dns-intelligence", label: "DNS INTEL", helper: "Read-only DNS A, AAAA, MX, NS, TXT, CAA and SOA lookups using DNS over HTTPS.", input: "domain", placeholder: "example.org", inputLabel: "EXACT AUTHORIZED DOMAIN" },
  { id: "cve-matching", label: "CVE / CPE", helper: "NVD CPE applicability lookup. Use a complete CPE 2.3 product/version identifier, not just a banner string.", input: "cpe", placeholder: "cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*", inputLabel: "COMPLETE CPE 2.3" },
  { id: "exploitdb-search", label: "EXPLOIT-DB", helper: "Search the local SearchSploit metadata database. References only; no exploit code is downloaded or executed.", input: "query", placeholder: "Apache httpd 2.4", inputLabel: "PRODUCT / VERSION SEARCH" },
  { id: "wireless-capabilities", label: "WIRELESS CAPABILITIES", helper: "Read-only iw capability inventory on the Companion host. It does not enable monitor mode or capture traffic.", input: "none", placeholder: "", inputLabel: "NO INPUT REQUIRED" },
  { id: "evidence-register", label: "REGISTER EVIDENCE", helper: "Hash a user-supplied evidence file and append a hash-linked custody record to the Companion journal.", input: "evidence", placeholder: "cases/case-01/evidence.pcap", inputLabel: "EVIDENCE FILE PATH" },
  { id: "evidence-verify", label: "VERIFY EVIDENCE CHAIN", helper: "Verify hash links, Ed25519 signatures and re-hash registered evidence files. Copy the public-key fingerprint to an independent trusted record.", input: "none", placeholder: "", inputLabel: "NO INPUT REQUIRED" },
  { id: "evidence-public-key", label: "EXPORT PUBLIC KEY", helper: "Export the Ed25519 public key and SHA-256 fingerprint. Keep the private signing key on the Companion host and protect it separately.", input: "none", placeholder: "", inputLabel: "NO INPUT REQUIRED" },
  { id: "evidence-timestamp", label: "RFC3161 TIMESTAMP", helper: "Request an independent RFC 3161 timestamp from the configured trusted TSA. Requires ENIGMA_TSA_URL and ENIGMA_TSA_CA_FILE.", input: "none", placeholder: "", inputLabel: "NO INPUT REQUIRED" },
];

export default function ResearchScreen() {
  const [selected, setSelected] = useState<ResearchAction>("har-review");
  const [evidencePath, setEvidencePath] = useState("");
  const [analysisPath, setAnalysisPath] = useState("");
  const [ip, setIp] = useState("");
  const [domain, setDomain] = useState("");
  const [cpe, setCpe] = useState("");
  const [query, setQuery] = useState("");
  const [caseId, setCaseId] = useState("CASE-001");
  const { scope } = useEnigma();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Record<string, unknown> | null>(null);
  const [bleBusy, setBleBusy] = useState(false);
  const [ble, setBle] = useState<BleObservation[] | null>(null);
  const [nfcBusy, setNfcBusy] = useState(false);
  const [nfc, setNfc] = useState<NfcTagObservation | undefined>(undefined);
  const [usbBusy, setUsbBusy] = useState(false);
  const [usb, setUsb] = useState<UsbHostObservation[] | null>(null);
  const [btBusy, setBtBusy] = useState(false);
  const [bt, setBt] = useState<BluetoothBondObservation[] | null>(null);
  const [usbDescriptor, setUsbDescriptor] = useState<UsbDescriptorInspection | null>(null);
  const [usbInspecting, setUsbInspecting] = useState<number | null>(null);
  const [nfcText, setNfcText] = useState("");
  const [nfcWriteBusy, setNfcWriteBusy] = useState(false);
  const [webUrl, setWebUrl] = useState("");
  const [webParameter, setWebParameter] = useState("q");
  const [webBusy, setWebBusy] = useState(false);
  const [capePath, setCapePath] = useState("");
  const [capeConfirmation, setCapeConfirmation] = useState("");
  const [capeTaskId, setCapeTaskId] = useState("");
  const [capeBusy, setCapeBusy] = useState(false);
  const [wifiInterface, setWifiInterface] = useState("");
  const [wifiBssid, setWifiBssid] = useState("");
  const [wifiDuration, setWifiDuration] = useState("10");
  const [wifiBusy, setWifiBusy] = useState(false);
  const [wifiResult, setWifiResult] = useState<Record<string, unknown> | null>(null);
  const [sessionId, setSessionId] = useState("");
  const [sessionBusy, setSessionBusy] = useState(false);
  const [sessionResult, setSessionResult] = useState<Record<string, unknown> | null>(null);

  const run = async () => {
    setBusy(true); setResult(null);
    try {
      const config = await loadCompanionConfig();
      if (!config) throw new Error("Configure the authenticated companion in Settings first.");
      let body: { evidencePath: string; caseId?: string } | { analysisPath: string } | { ip: string } | { domain: string } | { cpe: string } | { query: string } | Record<string, never>;
      if (selected === "evidence-register") body = { evidencePath: evidencePath.trim(), caseId: caseId.trim() || "UNASSIGNED" };
      else if (current.input === "none") body = {};
      else if (current.input === "ip") body = { ip: ip.trim() };
      else if (current.input === "domain") {
        const normalized = domain.trim().toLowerCase().replace(/\.$/, "");
        const decision = isTargetInScope(normalized, scope);
        if (!decision.allowed) throw new Error(`Domain scope rejected: ${decision.reason}`);
        body = { domain: normalized };
      } else if (current.input === "cpe") body = { cpe: cpe.trim() };
      else if (current.input === "query") body = { query: query.trim() };
      else if (current.input === "analysis") body = { analysisPath: analysisPath.trim() };
      else body = { evidencePath: evidencePath.trim() };
      const value = await runCompanionResearch(config, selected, body);
      setResult(value);
    } catch (error) {
      Alert.alert("Research engine unavailable", error instanceof Error ? error.message : "The request failed.");
    } finally { setBusy(false); }
  };

  const runBle = async () => {
    setBleBusy(true); setBle(null);
    try { setBle(await scanNearbyBle(8)); }
    catch (error) { Alert.alert("BLE observation unavailable", error instanceof Error ? error.message : "The BLE scan failed."); }
    finally { setBleBusy(false); }
  };

  const runNfc = async () => {
    setNfcBusy(true); setNfc(undefined);
    try { setNfc(await scanNfcTagReadOnly(8)); }
    catch (error) { Alert.alert("NFC read-only observation unavailable", error instanceof Error ? error.message : "NFC observation failed."); }
    finally { setNfcBusy(false); }
  };
  const runUsb = async () => {
    setUsbBusy(true); setUsb(null);
    try { setUsb(await inspectUsbHostDevices()); }
    catch (error) { Alert.alert("USB inventory unavailable", error instanceof Error ? error.message : "USB inventory failed."); }
    finally { setUsbBusy(false); }
  };
  const runBluetoothInventory = async () => {
    setBtBusy(true); setBt(null);
    try { setBt(await inspectBondedBluetoothDevices()); }
    catch (error) { Alert.alert("Bluetooth inventory unavailable", error instanceof Error ? error.message : "Bluetooth inventory failed."); }
    finally { setBtBusy(false); }
  };

  const waitForJobResult = async (config: Awaited<ReturnType<typeof loadCompanionConfig>>, jobId: string) => {
    if (!config) throw new Error("Configure the authenticated Companion in Settings first.");
    let latest = await getCompanionJob(config, jobId);
    for (let attempt = 0; attempt < 40 && ["QUEUED", "RUNNING"].includes(latest.status); attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 500));
      latest = await getCompanionJob(config, jobId);
    }
    return latest;
  };

  const runSafeWebAssessment = () => {
    Alert.alert("Run authorized safe web checks?", "The Companion will send four bounded unauthenticated GET requests with inert canaries to this exact in-scope URL. No data modification, login bypass, file read or SSRF callback is attempted.", [
      { text: "Cancel", style: "cancel" },
      { text: "I am authorized", onPress: () => { void (async () => {
        setWebBusy(true); setResult(null);
        try {
          const config = await loadCompanionConfig();
          if (!config) throw new Error("Configure the authenticated Companion in Settings first.");
          const parsed = new URL(webUrl.trim());
          const scopeDecision = isTargetInScope(parsed.hostname.toLowerCase(), scope);
          if (!scopeDecision.allowed) throw new Error(`Domain scope rejected: ${scopeDecision.reason}`);
          const value = await runCompanionResearch(config, "web-safe-assessment", { url: webUrl.trim(), parameter: webParameter.trim(), confirmation: "I AM AUTHORIZED" });
          setResult(value);
        } catch (error) { Alert.alert("Safe web assessment blocked", error instanceof Error ? error.message : "The test request failed."); }
        finally { setWebBusy(false); }
      })(); } },
    ]);
  };

  const runNfcWrite = () => {
    if (!nfcText.trim() || nfcText.length > 500) { Alert.alert("Invalid NFC text", "Enter 1–500 characters of plain text."); return; }
    Alert.alert("Write to your NFC tag?", "This writes one plain-text NDEF record and replaces the tag's current NDEF message. Use only a tag you own and are authorized to modify.", [
      { text: "Cancel", style: "cancel" },
      { text: "Write text", onPress: () => { void (async () => {
        setNfcWriteBusy(true);
        try { const written = await writeNfcPlainText(nfcText); Alert.alert("NFC write complete", `${written.recordType} · ${written.messageBytes} bytes written.`); }
        catch (error) { Alert.alert("NFC write failed", error instanceof Error ? error.message : "Tag write failed."); }
        finally { setNfcWriteBusy(false); }
      })(); } },
    ]);
  };

  const inspectUsb = async (deviceId: number) => {
    setUsbInspecting(deviceId); setUsbDescriptor(null);
    try { setUsbDescriptor(await inspectUsbHostDevice(deviceId)); }
    catch (error) { Alert.alert("USB descriptor read failed", error instanceof Error ? error.message : "USB access failed."); }
    finally { setUsbInspecting(null); }
  };

  const submitCapeSample = async () => {
    setCapeBusy(true); setResult(null);
    try {
      if (capeConfirmation !== "SUBMIT TO MY ISOLATED CAPE SANDBOX") throw new Error("Type the exact confirmation phrase before submitting a sample.");
      const config = await loadCompanionConfig();
      if (!config) throw new Error("Configure the authenticated Companion in Settings first.");
      const value = await runCompanionAdvanced(config, "malware-sandbox/submit", { evidencePath: capePath.trim(), confirmation: capeConfirmation });
      setResult(value);
      if (typeof value.taskId === "number" || typeof value.taskId === "string") setCapeTaskId(String(value.taskId));
    } catch (error) { Alert.alert("CAPE submission blocked", error instanceof Error ? error.message : "Sandbox submission failed."); }
    finally { setCapeBusy(false); }
  };

  const checkCapeTask = async () => {
    setCapeBusy(true);
    try {
      const config = await loadCompanionConfig();
      if (!config) throw new Error("Configure the authenticated Companion in Settings first.");
      const value = await runCompanionAdvanced(config, "malware-sandbox/status", { taskId: capeTaskId.trim() });
      setResult(value);
    } catch (error) { Alert.alert("CAPE task lookup failed", error instanceof Error ? error.message : "Task lookup failed."); }
    finally { setCapeBusy(false); }
  };

  const captureWifiMetadata = () => {
    if (!wifiInterface.trim() || !wifiBssid.trim()) { Alert.alert("Wireless settings required", "Enter an allowlisted interface name and BSSID."); return; }
    Alert.alert("Capture metadata from owned WLAN?", "This requests monitor mode for up to 20 seconds and records only frame time, subtype and RSSI for the exact allowlisted BSSID. Packet contents are not saved.", [
      { text: "Cancel", style: "cancel" },
      { text: "Start metadata capture", onPress: () => { void (async () => {
        setWifiBusy(true); setWifiResult(null);
        try {
          const config = await loadCompanionConfig();
          if (!config) throw new Error("Configure the authenticated Companion in Settings first.");
          const job = await submitCompanionJob(config, { type: "wifi_monitor_metadata_capture", interface: wifiInterface.trim(), bssid: wifiBssid.trim(), durationSeconds: Number(wifiDuration), confirmation: "I OWN THIS WLAN" });
          const finished = await waitForJobResult(config, job.id);
          setWifiResult({ jobId: finished.id, status: finished.status, output: finished.output, error: finished.error });
        } catch (error) { Alert.alert("Wi-Fi capture blocked", error instanceof Error ? error.message : "Capture failed."); }
        finally { setWifiBusy(false); }
      })(); } },
    ]);
  };

  const stopLabSession = () => {
    if (!/^[1-9][0-9]{0,5}$/.test(sessionId.trim())) { Alert.alert("Invalid session ID", "Enter one numeric session ID shown by the local isolated Metasploit lab."); return; }
    Alert.alert("Stop selected lab session?", "This only terminates the selected local Metasploit session. It does not launch exploits or commands on a target.", [
      { text: "Cancel", style: "cancel" },
      { text: "Stop session", style: "destructive", onPress: () => { void (async () => {
        setSessionBusy(true); setSessionResult(null);
        try {
          const config = await loadCompanionConfig();
          if (!config) throw new Error("Configure the authenticated Companion in Settings first.");
          const job = await submitCompanionJob(config, { type: "metasploit_lab_stop_session", sessionId: sessionId.trim(), confirmation: "STOP LAB SESSION" });
          const finished = await waitForJobResult(config, job.id);
          setSessionResult({ jobId: finished.id, status: finished.status, output: finished.output, error: finished.error });
        } catch (error) { Alert.alert("Session cleanup blocked", error instanceof Error ? error.message : "Cleanup failed."); }
        finally { setSessionBusy(false); }
      })(); } },
    ]);
  };

  const exportUnicodePdf = async () => {
    if (!result) { Alert.alert("No result to export", "Run a research task first."); return; }
    try {
      const config = await loadCompanionConfig();
      if (!config) throw new Error("Configure the authenticated Companion in Settings first.");
      const report = { title: "ENIGMA X Research Report", summary: "Burmese Unicode-ready report generated from the latest research result.", findings: [{ title: "Research output", severity: "INFO", evidence: JSON.stringify(result) }] };
      const pdf = await runCompanionAdvanced(config, "reports/pdf-unicode", { report });
      Alert.alert("Unicode PDF generated", typeof pdf.outputPath === "string" ? pdf.outputPath : "PDF file created on the Companion host.");
    } catch (error) { Alert.alert("Unicode PDF unavailable", error instanceof Error ? error.message : "PDF export failed."); }
  };

  const current = OPERATIONS.find((item) => item.id === selected)!;
  const inputValue = current.input === "none" ? "" : current.input === "evidence" ? evidencePath : current.input === "analysis" ? analysisPath : current.input === "ip" ? ip : current.input === "domain" ? domain : current.input === "cpe" ? cpe : query;
  const inputSetter = current.input === "evidence" ? setEvidencePath : current.input === "analysis" ? setAnalysisPath : current.input === "ip" ? setIp : current.input === "domain" ? setDomain : current.input === "cpe" ? setCpe : setQuery;
  return <ScreenShell>
    <View style={{ flexDirection: "row", alignItems: "center", gap: 12 }}>
      <Pressable onPress={() => router.back()} hitSlop={12}><MaterialIcons name="arrow-back" size={22} color={COLORS.textMuted} /></Pressable>
      <View style={{ flex: 1, gap: 3 }}><Text style={{ color: COLORS.text, fontSize: 27, fontWeight: "800" }}>Research Engines</Text><Text style={{ color: COLORS.textDim, fontSize: 10, letterSpacing: 1 }}>ENIGMA X / V1.6.0</Text></View>
      <StatusPill status="LOCAL / COMPANION" compact />
    </View>

    <View style={{ padding: 14, backgroundColor: COLORS.panel, borderColor: COLORS.line, borderWidth: 1, borderRadius: 14, gap: 9 }}>
      <SectionTitle eyebrow="RESEARCH PIPELINE" title="Choose an engine" />
      <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 7 }}>{OPERATIONS.map((item) => <Pressable key={item.id} onPress={() => { setSelected(item.id); setResult(null); }} style={{ borderWidth: 1, borderColor: selected === item.id ? COLORS.emerald : COLORS.line, backgroundColor: selected === item.id ? `${COLORS.emerald}14` : COLORS.panelRaised, borderRadius: 999, paddingHorizontal: 12, paddingVertical: 9 }}><Text style={{ color: selected === item.id ? COLORS.emerald : COLORS.textDim, fontSize: 10, fontWeight: "800" }}>{item.label}</Text></Pressable>)}</View>
      <Text style={{ color: COLORS.textMuted, fontSize: 11, lineHeight: 17 }}>{current.helper}</Text>
      {current.input !== "none" ? <Field label={current.inputLabel} value={inputValue} placeholder={current.placeholder} onChangeText={inputSetter} /> : null}
      {selected === "evidence-register" ? <Field label="CASE ID" value={caseId} placeholder="CASE-001" onChangeText={setCaseId} /> : null}
      <Text style={{ color: COLORS.textDim, fontSize: 10, lineHeight: 15 }}>{current.input === "none" ? "This is a read-only local capability or forensic journal check; no target is contacted." : current.input === "evidence" ? "Evidence is read from the Companion's dedicated ENIGMA_EVIDENCE_DIR. Copy the file there first." : current.input === "analysis" ? "JADX output must be below the Companion ENIGMA_OUTPUT_DIR. Only source, smali and XML files are read." : current.input === "domain" ? "The exact domain must be active in the app scope and present in the Companion exact-target allowlist." : current.input === "ip" ? "Private, loopback, link-local and reserved IPs are not sent to external reputation providers." : current.input === "cpe" ? "CPE results are vendor applicability references. Confirm exact product and version before prioritizing." : "Requires SearchSploit installed and its local Exploit-DB database updated on the Companion."}</Text>
      <PrimaryButton label={busy ? "ANALYZING..." : `RUN ${current.label}`} icon="play-arrow" onPress={run} disabled={busy || (current.input !== "none" && !inputValue.trim())} />
    </View>

    <View style={{ padding: 14, backgroundColor: COLORS.panel, borderColor: COLORS.line, borderWidth: 1, borderRadius: 14, gap: 10 }}>
      <SectionTitle eyebrow="WIRELESS SECURITY / BOUNDED" title="BLE observation" />
      <Text style={{ color: COLORS.textMuted, fontSize: 11, lineHeight: 17 }}>BLE and paired Bluetooth are passive inventory. NFC can read metadata or write one explicit plain-text NDEF record to your own writable tag. USB can request Android permission then read standard descriptors only. Optional Wi-Fi capture runs on the Companion host for 5–20 seconds, exact interface/BSSID allowlisted, metadata-only; no packet contents, injection or deauthentication.</Text>
      <PrimaryButton label={bleBusy ? "OBSERVING..." : "START 8-SECOND BLE OBSERVATION"} icon="bluetooth-searching" onPress={runBle} tone={COLORS.cyan} disabled={bleBusy} />
      {ble ? <Text style={{ color: COLORS.cyan, fontSize: 11 }}>Observed {ble.length} device(s) in this scan.</Text> : null}
      {ble?.map((item) => <View key={item.deviceId} style={{ padding: 10, borderRadius: 9, backgroundColor: COLORS.panelRaised, gap: 3 }}><Text style={{ color: COLORS.text, fontSize: 11, fontWeight: "800" }}>{item.deviceId} · RSSI {item.rssi} dBm</Text><Text style={{ color: COLORS.textDim, fontSize: 9 }}>{item.serviceUuids.length ? item.serviceUuids.join(" · ") : "No advertised service UUIDs"}</Text></View>)}
      <PrimaryButton label={nfcBusy ? "WAITING FOR NFC TAG..." : "READ NFC TAG METADATA · 8 SEC"} icon="nfc" onPress={runNfc} tone={COLORS.cyan} disabled={nfcBusy} />
      {nfc !== undefined ? <Text style={{ color: COLORS.cyan, fontSize: 11 }}>{nfc ? `Tag ${nfc.tagId} · ${nfc.technologies.join(", ")} · ${nfc.ndef?.records.length ?? 0} NDEF record(s)` : "No NFC tag observed during this window."}</Text> : null}
      {nfc?.ndef?.records.map((record, index) => <Text key={`ndef-${index}`} style={{ color: COLORS.textDim, fontSize: 9 }}>NDEF {index + 1}: TNF {record.tnf} · {record.type || "UNSPECIFIED"} · {record.payloadBytes} payload bytes (content withheld)</Text>)}
      <Field label="NFC TEXT TO WRITE · 1–500 CHARACTERS" value={nfcText} placeholder="My owned tag text" onChangeText={setNfcText} />
      <PrimaryButton label={nfcWriteBusy ? "WRITING TEXT TO NFC TAG..." : "WRITE PLAIN-TEXT NDEF TO MY TAG"} icon="edit" onPress={runNfcWrite} tone={COLORS.amber} disabled={nfcWriteBusy || !nfcText.trim()} />
      <PrimaryButton label={btBusy ? "READING PAIRED DEVICES..." : "LIST PAIRED BLUETOOTH DEVICES"} icon="bluetooth" onPress={runBluetoothInventory} tone={COLORS.cyan} disabled={btBusy} />
      {bt?.map((item) => <Text key={item.deviceId} style={{ color: COLORS.textDim, fontSize: 9 }}>Device {item.deviceId} · type {item.type} · bond state {item.bondState}</Text>)}
      <PrimaryButton label={usbBusy ? "READING USB HOST..." : "LIST USB HOST DESCRIPTORS"} icon="usb" onPress={runUsb} tone={COLORS.cyan} disabled={usbBusy} />
      {usb?.map((item) => <View key={`${item.deviceId}-${item.vendorId}-${item.productId}`} style={{ padding: 8, borderRadius: 8, backgroundColor: COLORS.panelRaised, gap: 5 }}><Text style={{ color: COLORS.textDim, fontSize: 9 }}>USB #{item.deviceId} · VID {item.vendorId.toString(16)} · PID {item.productId.toString(16)} · {item.interfaceCount} interface(s)</Text><PrimaryButton label={usbInspecting === item.deviceId ? "READING DESCRIPTORS..." : `READ STANDARD DESCRIPTORS · #${item.deviceId}`} icon="usb" onPress={() => void inspectUsb(item.deviceId)} tone={COLORS.cyan} disabled={usbInspecting !== null} /></View>)}
      {usbDescriptor ? <Text selectable style={{ color: COLORS.cyan, fontSize: 9, lineHeight: 15 }}>USB descriptor SHA-256: {usbDescriptor.descriptorSha256} · Device {usbDescriptor.deviceDescriptorBytes} B · Config {usbDescriptor.configurationDescriptorBytes} B · {usbDescriptor.limitations}</Text> : null}
      {usb && usb.length === 0 ? <Text style={{ color: COLORS.textDim, fontSize: 10 }}>No USB Host device is currently enumerated.</Text> : null}
    </View>

    <View style={{ padding: 14, backgroundColor: COLORS.panel, borderColor: COLORS.line, borderWidth: 1, borderRadius: 14, gap: 9 }}>
      <SectionTitle eyebrow="OWNED LAB ONLY" title="Wi-Fi monitor metadata capture" />
      <Text style={{ color: COLORS.textMuted, fontSize: 11, lineHeight: 17 }}>Companion-host Linux adapter only. Enable only on a dedicated test host with monitor-mode driver support. Configure ENIGMA_WIFI_CAPTURE_ENABLED=1, ENIGMA_WIFI_INTERFACE_ALLOWLIST and ENIGMA_WIFI_BSSID_ALLOWLIST. This does not store packet payloads or create a PCAP file.</Text>
      <Field label="ALLOWLISTED WIRELESS INTERFACE" value={wifiInterface} placeholder="wlan1mon" onChangeText={setWifiInterface} />
      <Field label="EXACT ALLOWLISTED BSSID" value={wifiBssid} placeholder="AA:BB:CC:DD:EE:FF" onChangeText={setWifiBssid} />
      <Field label="DURATION · 5–20 SECONDS" value={wifiDuration} placeholder="10" onChangeText={setWifiDuration} />
      <PrimaryButton label={wifiBusy ? "CAPTURE RUNNING..." : "CAPTURE OWN WLAN METADATA"} icon="wifi" onPress={captureWifiMetadata} tone={COLORS.amber} disabled={wifiBusy} />
      {wifiResult ? <Text selectable style={{ color: COLORS.cyan, fontSize: 9 }}>{JSON.stringify(wifiResult)}</Text> : null}
    </View>

    <View style={{ padding: 14, backgroundColor: COLORS.panel, borderColor: COLORS.line, borderWidth: 1, borderRadius: 14, gap: 9 }}>
      <SectionTitle eyebrow="LOCAL ISOLATED LAB" title="Metasploit session cleanup" />
      <Text style={{ color: COLORS.textMuted, fontSize: 11, lineHeight: 17 }}>This is restricted to listing and stopping a selected local lab session. It does not expose an interactive msfconsole, module execution, payload generation or target-side commands. Requires ENIGMA_LAB_MODE=1.</Text>
      <Field label="SESSION ID FROM LOCAL LAB SESSION LIST" value={sessionId} placeholder="1" onChangeText={setSessionId} />
      <PrimaryButton label={sessionBusy ? "STOPPING SESSION..." : "STOP SELECTED LAB SESSION"} icon="stop-circle" onPress={stopLabSession} tone={COLORS.amber} disabled={sessionBusy || !sessionId.trim()} />
      {sessionResult ? <Text selectable style={{ color: COLORS.cyan, fontSize: 9 }}>{JSON.stringify(sessionResult)}</Text> : null}
    </View>

    <View style={{ padding: 14, backgroundColor: COLORS.panel, borderColor: COLORS.line, borderWidth: 1, borderRadius: 14, gap: 9 }}>
      <SectionTitle eyebrow="SAFE DAST SMOKE TEST" title="Non-destructive web checks" />
      <Text style={{ color: COLORS.textMuted, fontSize: 11, lineHeight: 17 }}>Runs four bounded unauthenticated GET requests with inert markers only: SQL error disclosure, XSS reflection, anonymous access smoke check and non-existent path normalization. SSRF is reported as a manual lab check. Exact host must be both app-scoped and Companion-allowlisted.</Text>
      <Field label="FULL IN-SCOPE HTTPS URL" value={webUrl} placeholder="https://lab.example.com/search" onChangeText={setWebUrl} />
      <Field label="ONE QUERY PARAMETER NAME" value={webParameter} placeholder="q" onChangeText={setWebParameter} />
      <PrimaryButton label={webBusy ? "RUNNING SAFE WEB CHECKS..." : "RUN NON-DESTRUCTIVE WEB CHECKS"} icon="security" onPress={runSafeWebAssessment} tone={COLORS.cyan} disabled={webBusy || !webUrl.trim() || !webParameter.trim()} />
    </View>

    <View style={{ padding: 14, backgroundColor: COLORS.panel, borderColor: COLORS.line, borderWidth: 1, borderRadius: 14, gap: 9 }}>
      <SectionTitle eyebrow="DYNAMIC MALWARE ANALYSIS" title="Submit to self-hosted CAPE" />
      <Text style={{ color: COLORS.textMuted, fontSize: 11, lineHeight: 17 }}>CAPE submission executes the selected sample in the configured sandbox VM. Configure and harden your own isolated CAPE server first; remote submission is disabled by default. Put the sample inside ENIGMA_EVIDENCE_DIR on the Companion host.</Text>
      <Field label="EVIDENCE FILE PATH ON COMPANION HOST" value={capePath} placeholder="samples/suspicious.apk" onChangeText={setCapePath} />
      <Field label="TYPE EXACT CONFIRMATION TO SUBMIT" value={capeConfirmation} placeholder="SUBMIT TO MY ISOLATED CAPE SANDBOX" onChangeText={setCapeConfirmation} />
      <PrimaryButton label={capeBusy ? "SUBMITTING / CHECKING..." : "SUBMIT SAMPLE TO CAPE"} icon="bug-report" onPress={submitCapeSample} tone={COLORS.amber} disabled={capeBusy || !capePath.trim() || capeConfirmation !== "SUBMIT TO MY ISOLATED CAPE SANDBOX"} />
      <Field label="CAPE TASK ID" value={capeTaskId} placeholder="123" onChangeText={setCapeTaskId} />
      <PrimaryButton label="CHECK CAPE TASK STATUS" icon="refresh" onPress={checkCapeTask} tone={COLORS.cyan} disabled={capeBusy || !capeTaskId.trim()} />
    </View>

    <View style={{ padding: 14, backgroundColor: COLORS.panel, borderColor: COLORS.line, borderWidth: 1, borderRadius: 14, gap: 9 }}>
      <SectionTitle eyebrow="SIGNED FORENSIC EVIDENCE" title="Key, timestamp and Unicode PDF" />
      <Text style={{ color: COLORS.textMuted, fontSize: 11, lineHeight: 17 }}>Use EXPORT PUBLIC KEY and copy its fingerprint to independent trusted storage. RFC 3161 timestamp requires a trusted TSA endpoint and CA certificate configured on the Companion. After running a report, export its result as a Unicode PDF using the Companion host's local WeasyPrint or Chromium/Chrome/Edge and installed Myanmar font.</Text>
      <PrimaryButton label="GENERATE UNICODE PDF FROM LATEST RESULT" icon="picture-as-pdf" onPress={exportUnicodePdf} tone={COLORS.cyan} disabled={!result} />
      <Text style={{ color: COLORS.textDim, fontSize: 9 }}>Use the EXPORT PUBLIC KEY and RFC3161 TIMESTAMP operations above to create and verify the signed custody chain.</Text>
    </View>

    {result ? <View style={{ padding: 14, backgroundColor: COLORS.panelRaised, borderColor: COLORS.lineBright, borderWidth: 1, borderRadius: 14, gap: 9 }}>
      <SectionTitle eyebrow="EVIDENCE-BASED OUTPUT" title="Research result" />
      <ScrollView horizontal><Text selectable style={{ color: COLORS.cyan, fontSize: 10, lineHeight: 16, fontFamily: "monospace" }}>{JSON.stringify(result, null, 2)}</Text></ScrollView>
    </View> : null}
    <View style={{ flexDirection: "row", gap: 9, padding: 12, borderRadius: 12, borderColor: `${COLORS.amber}55`, borderWidth: 1, backgroundColor: `${COLORS.amber}0A` }}><MaterialIcons name="privacy-tip" size={18} color={COLORS.amber} /><Text style={{ flex: 1, color: COLORS.textMuted, fontSize: 10, lineHeight: 15 }}>Imported-file analysis runs locally on the Companion; named online intelligence actions query their configured public providers. A static risk indicator, CVE applicability match or certificate name is a research lead, not proof of an exploitable vulnerability or live host.</Text></View>
  </ScreenShell>;
}

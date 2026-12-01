import MaterialIcons from "@expo/vector-icons/MaterialIcons";
import { router } from "expo-router";
import { useCallback, useEffect, useState } from "react";
import { ActivityIndicator, Pressable, Text, TextInput, View } from "react-native";
import { Divider, Field, PrimaryButton, ScreenShell, SectionTitle, StatusPill } from "@/components/enigma-ui";
import { COLORS } from "@/lib/enigma/model";
import { useEnigma } from "@/lib/enigma/store";
import { checkCompanion, clearCompanionConfig, loadCompanionConfig, saveCompanionConfig, type CompanionCheckResult } from "@/lib/enigma/companion";
import { readNativeRuntime, type RuntimeReadResult } from "@/lib/enigma/native-runtime";

function Row({ label, value, tone = COLORS.text }: { label: string; value: string; tone?: string }) {
  return <View style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "flex-start", gap: 12 }}><Text style={{ color: COLORS.textDim, fontSize: 10, fontWeight: "800", width: 112 }}>{label}</Text><Text style={{ color: tone, fontSize: 11, flex: 1, textAlign: "right" }}>{value}</Text></View>;
}

export default function RuntimeScreen() {
  const { addAudit } = useEnigma();
  const [runtime, setRuntime] = useState<RuntimeReadResult | null>(null);
  const [baseUrl, setBaseUrl] = useState("http://127.0.0.1:8765");
  const [token, setToken] = useState("");
  const [companion, setCompanion] = useState<CompanionCheckResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [runtimeBusy, setRuntimeBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [hasStoredConfig, setHasStoredConfig] = useState(false);

  const refreshRuntime = useCallback(async () => {
    setRuntimeBusy(true);
    try {
      setRuntime(await readNativeRuntime());
    } finally {
      setRuntimeBusy(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    void (async () => {
      await refreshRuntime();
      const stored = await loadCompanionConfig().catch(() => null);
      if (active && stored) {
        setBaseUrl(stored.baseUrl);
        setToken(stored.token);
        setHasStoredConfig(true);
      }
    })();
    return () => { active = false; };
  }, [refreshRuntime]);

  const testAndSave = async () => {
    setBusy(true);
    setMessage("");
    try {
      const config = { baseUrl, token };
      const result = await checkCompanion(config);
      await saveCompanionConfig(config);
      setCompanion(result);
      setHasStoredConfig(true);
      setMessage("Authenticated discovery handshake succeeded. No tools were executed.");
      addAudit("COMPANION CONNECTED", `${result.health.environment} / ${result.health.platform} / protocol ${result.health.protocolVersion}`, "success");
    } catch (error) {
      setCompanion(null);
      setMessage(error instanceof Error ? error.message : "Companion connection failed.");
      addAudit("COMPANION CONNECTION FAILED", error instanceof Error ? error.message : "Unknown connection failure", "warning");
    } finally {
      setBusy(false);
    }
  };

  const disconnect = async () => {
    try {
      await clearCompanionConfig();
      setToken("");
      setCompanion(null);
      setHasStoredConfig(false);
      setMessage("Companion credentials removed from secure storage.");
      addAudit("COMPANION DISCONNECTED", "Stored companion token and endpoint removed", "warning");
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Unable to remove the saved companion token.");
    }
  };

  const snapshot = runtime?.snapshot;
  const rootStatus = snapshot?.root.status ?? "UNKNOWN";
  return (
    <ScreenShell>
      <View style={{ flexDirection: "row", alignItems: "center", gap: 12 }}>
        <Pressable onPress={() => router.back()} hitSlop={12}><MaterialIcons name="arrow-back" size={22} color={COLORS.textMuted} /></Pressable>
        <View style={{ flex: 1, gap: 4 }}>
          <Text style={{ color: COLORS.text, fontSize: 26, fontWeight: "800" }}>Native Runtime</Text>
          <Text style={{ color: COLORS.textMuted, fontSize: 12 }}>Device posture, permissions and an optional local companion.</Text>
        </View>
        <Pressable onPress={refreshRuntime} disabled={runtimeBusy} accessibilityRole="button" accessibilityLabel="Refresh native runtime" style={{ padding: 10, borderRadius: 10, borderWidth: 1, borderColor: COLORS.lineBright }}>
          {runtimeBusy ? <ActivityIndicator color={COLORS.emerald} /> : <MaterialIcons name="refresh" size={19} color={COLORS.emerald} />}
        </Pressable>
      </View>

      <View style={{ padding: 14, borderWidth: 1, borderColor: COLORS.lineBright, backgroundColor: COLORS.panelRaised, borderRadius: 15, gap: 11 }}>
        <SectionTitle eyebrow="ANDROID NATIVE BRIDGE" title="Runtime inspection" />
        <Row label="PLATFORM" value={runtime?.platform ?? "CHECKING"} />
        <Row label="BRIDGE" value={runtime?.bridgeStatus ?? "CHECKING"} tone={runtime?.bridgeStatus === "AVAILABLE" ? COLORS.emerald : COLORS.amber} />
        {snapshot ? <>
          <Row label="DEVICE" value={`${snapshot.device.manufacturer} ${snapshot.device.model}`} />
          <Row label="ANDROID" value={`${snapshot.device.androidRelease} / API ${snapshot.device.androidApiLevel}`} />
          <Row label="ABIs" value={snapshot.device.supportedAbis.join(", ")} />
          <Divider />
          <Row label="ROOT INDICATORS" value={rootStatus} tone={rootStatus === "POSSIBLE" ? COLORS.amber : COLORS.text} />
          <Row label="EVIDENCE COUNT" value={String(snapshot.root.evidence.length)} />
          <Text style={{ color: COLORS.textDim, fontSize: 10, lineHeight: 15 }}>{snapshot.root.caveat}</Text>
          <Divider />
          <SectionTitle eyebrow="HARDWARE FEATURES" title="Reported by Android" />
          <Row label="BLUETOOTH LE" value={snapshot.hardware.bluetoothLe ? "SUPPORTED" : "NOT REPORTED"} />
          <Row label="NFC" value={snapshot.hardware.nfc ? "SUPPORTED" : "NOT REPORTED"} />
          <Row label="USB HOST" value={snapshot.hardware.usbHost ? "SUPPORTED" : "NOT REPORTED"} />
          <Divider />
          <SectionTitle eyebrow="PERMISSIONS" title="Current grant state" />
          <Row label="BLUETOOTH SCAN" value={snapshot.permissions.bluetoothScan} tone={snapshot.permissions.bluetoothScan === "GRANTED" ? COLORS.emerald : COLORS.amber} />
          <Row label="BLUETOOTH CONNECT" value={snapshot.permissions.bluetoothConnect} tone={snapshot.permissions.bluetoothConnect === "GRANTED" ? COLORS.emerald : COLORS.amber} />
          <Row label="LEGACY LOCATION" value={snapshot.permissions.legacyFineLocation} tone={snapshot.permissions.legacyFineLocation === "GRANTED" ? COLORS.emerald : COLORS.amber} />
        </> : <Text style={{ color: COLORS.textMuted, fontSize: 11, lineHeight: 17 }}>{runtime?.message ?? "Reading Android runtime..."}</Text>}
        {runtime?.message ? <Text style={{ color: COLORS.textDim, fontSize: 10, lineHeight: 15 }}>{runtime.message}</Text> : null}
      </View>

      <View style={{ padding: 14, borderWidth: 1, borderColor: COLORS.line, backgroundColor: COLORS.panel, borderRadius: 15, gap: 12 }}>
        <SectionTitle eyebrow="TERMUX / KALI COMPANION" title="Connect owned environment" />
        <Text style={{ color: COLORS.textMuted, fontSize: 11, lineHeight: 17 }}>The v1.6.0 Companion reports its Linux/Termux architecture and fixed tool adapters. It supports scoped Nmap/Nuclei jobs, passive DNS/CVE/Exploit-DB research, static APK analysis, read-only radio capability inventory and hash-linked evidence custody. It never exposes an arbitrary shell or exploit launch.</Text>
        <Field label="COMPANION BASE URL" value={baseUrl} placeholder="http://127.0.0.1:8765" onChangeText={(value) => { setBaseUrl(value); }} />
        <View style={{ gap: 7 }}>
          <Text style={{ color: COLORS.textDim, fontSize: 10, fontWeight: "800", letterSpacing: 1 }}>BEARER TOKEN</Text>
          <TextInput value={token} onChangeText={(value) => { setToken(value); }} placeholder="Paste the token shown by companion server" placeholderTextColor={COLORS.textDim} secureTextEntry autoCapitalize="none" autoCorrect={false} accessibilityLabel="Companion bearer token" style={{ backgroundColor: COLORS.panelRaised, borderColor: COLORS.line, borderWidth: 1, borderRadius: 11, color: COLORS.text, paddingHorizontal: 12, paddingVertical: 12, fontSize: 12 }} />
        </View>
        <PrimaryButton label={busy ? "CHECKING CONNECTION..." : "TEST CONNECTION & SAVE"} icon="link" onPress={testAndSave} disabled={busy || !baseUrl.trim() || !token.trim()} />
        {hasStoredConfig ? <Pressable onPress={disconnect} style={{ alignSelf: "flex-start", paddingVertical: 7 }}><Text style={{ color: COLORS.red, fontSize: 11, fontWeight: "800" }}>DISCONNECT AND REMOVE SAVED TOKEN</Text></Pressable> : null}
        {message ? <View style={{ borderWidth: 1, borderColor: `${message.includes("succeeded") ? COLORS.emerald : COLORS.amber}55`, borderRadius: 10, padding: 10 }}><Text style={{ color: message.includes("succeeded") ? COLORS.emerald : COLORS.amber, fontSize: 11, lineHeight: 16 }}>{message}</Text></View> : null}
      </View>

      {companion ? <View style={{ padding: 14, borderWidth: 1, borderColor: COLORS.lineBright, backgroundColor: COLORS.panelRaised, borderRadius: 15, gap: 10 }}>
        <View style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "center" }}><SectionTitle eyebrow="AUTHENTICATED RESPONSE" title="Companion status" /><StatusPill status="AVAILABLE" compact /></View>
        <Row label="ENVIRONMENT" value={companion.health.environment} />
        <Row label="PLATFORM" value={companion.health.platform} />
        <Row label="ARCHITECTURE" value={companion.health.architecture} />
        <Row label="NODE VERSION" value={companion.health.nodeVersion} />
        <Row label="PROTOCOL" value={`v${companion.health.protocolVersion}`} />
        <Row label="EXECUTION" value={companion.capabilities.execution} tone={COLORS.emerald} />
        {companion.capabilities.system ? <>
          <Row label="LINUX PROFILE" value={companion.capabilities.system.isLinux ? companion.capabilities.system.distro : "NOT LINUX"} />
          <Row label="ARM64" value={companion.capabilities.system.isArm64 ? "SUPPORTED" : "NOT DETECTED"} />
          <Row label="TERMUX" value={companion.capabilities.system.isTermux ? "DETECTED" : "NOT DETECTED"} />
          <Row label="COMPANION UID" value={companion.capabilities.system.uid === null ? "UNAVAILABLE" : String(companion.capabilities.system.uid)} />
          <Row label="COMPANION ELEVATION" value={companion.capabilities.system.elevated ? "UID 0 VERIFIED" : "STANDARD USER"} tone={companion.capabilities.system.elevated ? COLORS.emerald : COLORS.amber} />
          <Row label="PACKAGE MANAGER" value={companion.capabilities.system.packageManager} />
        </> : null}
        <Row label="TARGET ALLOWLIST" value={`${companion.capabilities.allowedTargets.length} exact host(s)`} />
        <Row label="APK DIRECTORY" value={companion.capabilities.apkDirectoryConfigured ? "CONFIGURED" : "NOT CONFIGURED"} />
        <Row label="METASPLOIT LAB" value={companion.capabilities.labModeEnabled ? "ENABLED" : "DISABLED"} />
        <Row label="SIGNED EVIDENCE KEY" value={companion.capabilities.evidenceSigningConfigured ? "EVIDENCE DIRECTORY CONFIGURED" : "NOT CONFIGURED"} />
        <Row label="RFC 3161 TSA" value={companion.capabilities.independentTimestampConfigured ? "ENDPOINT + CA CONFIGURED" : "NOT CONFIGURED"} />
        <Row label="UNICODE PDF RENDERER" value={companion.capabilities.unicodePdfRendererConfigured || companion.capabilities.unicodePdfBrowserConfigured ? "CONFIGURED" : "NOT CONFIGURED"} />
        {companion.capabilities.dynamicSandbox ? <Row label="CAPE SANDBOX" value={!companion.capabilities.dynamicSandbox.configured ? "NOT CONFIGURED" : companion.capabilities.dynamicSandbox.submissionEnabled ? "SUBMISSION ENABLED" : "CONFIGURED · DISABLED"} /> : null}
        {companion.capabilities.wirelessCapture ? <Row label="WI-FI CAPTURE" value={!companion.capabilities.wirelessCapture.enabled ? "DISABLED" : companion.capabilities.wirelessCapture.interfaceAllowlistConfigured && companion.capabilities.wirelessCapture.bssidAllowlistConfigured ? "ENABLED · ALLOWLISTS SET" : "ENABLED · ALLOWLISTS INCOMPLETE"} /> : null}
        <Divider />
        <SectionTitle eyebrow="ONLINE RESEARCH PROVIDERS" title="Configured availability" />
        {companion.capabilities.threatProviders ? <>
          <Row label="ABUSEIPDB KEY" value={companion.capabilities.threatProviders.abuseIpDb ? "CONFIGURED" : "NOT CONFIGURED"} />
          <Row label="NVD API KEY" value={companion.capabilities.threatProviders.nvdApiKey ? "CONFIGURED" : "PUBLIC API MODE"} />
          <Row label="CERTIFICATE TRANSPARENCY" value={companion.capabilities.threatProviders.certificateTransparency ? "AVAILABLE" : "UNAVAILABLE"} />
          <Row label="GOOGLE DNS JSON" value={companion.capabilities.threatProviders.googleDnsJson ? "AVAILABLE" : "UNAVAILABLE"} />
        </> : <Text style={{ color: COLORS.textDim, fontSize: 10 }}>Reconnect with Companion v1.6.0 to read provider availability.</Text>}
        <Divider />
        <SectionTitle eyebrow="FIXED ADAPTERS / EXECUTION READY" title="Tool presence" />
        {companion.capabilities.tools.map((tool) => <Row key={tool.id} label={tool.id.toUpperCase()} value={tool.available ? `FOUND · ${tool.path ?? "path hidden"}` : "NOT FOUND ON PATH"} tone={tool.available ? COLORS.emerald : COLORS.textDim} />)}
        <Text style={{ color: COLORS.amber, fontSize: 10, lineHeight: 15 }}>Detection confirms only that a binary exists on PATH. It does not confirm version, configuration or permissions. Active network jobs still require app scope AND the companion's exact host allowlist.</Text>
        <PrimaryButton label="OPEN EXECUTION CONSOLE" icon="play-arrow" onPress={() => router.push("/tools")} />
      </View> : null}

      <View style={{ padding: 13, borderRadius: 13, borderWidth: 1, borderColor: `${COLORS.cyan}55`, backgroundColor: `${COLORS.cyan}0D`, gap: 6 }}>
        <Text style={{ color: COLORS.cyan, fontSize: 10, fontWeight: "900", letterSpacing: 1 }}>V1.6.0 EXECUTION BOUNDARY</Text>
        <Text style={{ color: COLORS.textMuted, fontSize: 10, lineHeight: 16 }}>The Android native bridge reads device facts and permission grants only; its Root indicator remains heuristic. Companion UID 0 is verified independently by the authenticated Companion profile. Companion URLs must use HTTPS except 127.0.0.1 / localhost. The companion token is stored using Android secure storage. Fixed jobs and bounded research endpoints are separately allowlisted. Optional features include metadata-only Wi-Fi monitor capture (exact interface/BSSID allowlists), selected Metasploit lab-session cleanup, signed evidence records with optional RFC 3161 TSA, configured CAPE sandbox submission, and Unicode PDF rendering. These require Companion-side configuration and hardware/services; discovery does not prove they are enabled. Arbitrary shell execution, payload deployment, exploit launch, RF injection and destructive USB operations are disabled.</Text>
      </View>
    </ScreenShell>
  );
}

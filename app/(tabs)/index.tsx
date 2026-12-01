import MaterialIcons from "@expo/vector-icons/MaterialIcons";
import { router } from "expo-router";
import { useMemo } from "react";
import { Pressable, Text, View } from "react-native";
import { COLORS, getMode, MODULES } from "@/lib/enigma/model";
import { getRuntimeProfile } from "@/lib/enigma/capabilities";
import { useEnigma } from "@/lib/enigma/store";
import { Eyebrow, IconBox, MetricTile, ModuleCard, ScopeBanner, ScreenShell, SectionTitle, styles } from "@/components/enigma-ui";

export default function DashboardScreen() {
  const { activeMode, scope, audit, iocs, reports, jobs, hydrated } = useEnigma();
  const runtime = useMemo(() => getRuntimeProfile(), []);
  const mode = getMode(activeMode);
  const dashboardModules = MODULES.filter((module) => ["network-recon", "android-analysis", "threat-intel", "reports"].includes(module.slug));

  return (
    <ScreenShell>
      <View style={{ gap: 16 }}>
        <View style={{ flexDirection: "row", alignItems: "center", justifyContent: "space-between" }}>
          <View style={{ flexDirection: "row", alignItems: "center", gap: 11 }}>
            <View style={{ width: 38, height: 38, backgroundColor: COLORS.black, borderRadius: 11, alignItems: "center", justifyContent: "center", borderWidth: 1, borderColor: COLORS.lineBright }}><Text style={{ color: COLORS.white, fontSize: 25, fontWeight: "900", letterSpacing: -3 }}>E</Text></View>
            <View><Text style={{ color: COLORS.text, fontSize: 19, letterSpacing: 2.2, fontWeight: "800" }}>ENIGMA X</Text><Eyebrow color={COLORS.emerald}>ENIGMA2K1 / COMMAND CENTER</Eyebrow></View>
          </View>
          <View style={{ alignItems: "flex-end", gap: 4 }}><View style={{ flexDirection: "row", gap: 5, alignItems: "center" }}><View style={{ width: 7, height: 7, borderRadius: 4, backgroundColor: COLORS.emerald }} /><Text style={{ color: COLORS.emerald, fontSize: 10, fontWeight: "800" }}>LOCAL</Text></View><Text style={{ color: COLORS.textDim, fontSize: 10 }}>{hydrated ? "STORAGE SYNCED" : "LOADING STATE"}</Text></View>
        </View>
        <Text style={{ color: COLORS.textMuted, fontSize: 13, lineHeight: 19 }}>Advanced cybersecurity research, built for authorized work and honest capability boundaries.</Text>
      </View>

      <ScopeBanner target={scope.target} authorization={scope.authorization} status={scope.status} onPress={() => router.push("/scope")} />

      <View style={{ gap: 10 }}>
        <View style={{ flexDirection: "row", alignItems: "center", justifyContent: "space-between" }}><Eyebrow color={mode.accent}>ACTIVE OPERATING MODE</Eyebrow><Pressable onPress={() => router.push("/modes")}><Text style={{ color: COLORS.emerald, fontSize: 11, fontWeight: "800" }}>CHANGE MODE</Text></Pressable></View>
        <Pressable onPress={() => router.push("/modes")} style={({ pressed }) => [{ borderWidth: 1, borderColor: `${mode.accent}66`, backgroundColor: `${mode.accent}10`, borderRadius: 16, padding: 15, flexDirection: "row", alignItems: "center", gap: 13 }, pressed && styles.pressed]}>
          <View style={{ width: 45, height: 45, borderRadius: 13, backgroundColor: `${mode.accent}18`, borderWidth: 1, borderColor: `${mode.accent}66`, alignItems: "center", justifyContent: "center" }}><MaterialIcons name="adjust" size={25} color={mode.accent} /></View>
          <View style={{ flex: 1 }}><Text style={{ color: mode.accent, fontSize: 11, fontWeight: "800", letterSpacing: 1 }}>{mode.label}</Text><Text style={{ color: COLORS.text, fontSize: 16, fontWeight: "700", marginTop: 4 }}>{mode.purpose}</Text><Text style={{ color: COLORS.textDim, fontSize: 11, marginTop: 4 }}>{mode.modules.join("  /  ")}</Text></View><MaterialIcons name="chevron-right" size={20} color={COLORS.textDim} />
        </Pressable>
      </View>

      <View style={{ flexDirection: "row", gap: 9 }}>
        <MetricTile label="LOCAL IOCs" value={String(iocs.length).padStart(2, "0")} note="user-provided" tone={COLORS.cyan} />
        <MetricTile label="REPORTS" value={String(reports.length).padStart(2, "0")} note="evidence-backed" tone={COLORS.emerald} />
        <MetricTile label="ACTIVE JOBS" value={String(jobs.filter((job) => job.status === "QUEUED" || job.status === "RUNNING").length).padStart(2, "0")} note="local requests" tone={COLORS.amber} />
      </View>

      <View style={{ gap: 11 }}>
        <SectionTitle eyebrow="DEVICE POSTURE" title="What this runtime exposes" />
        <View style={{ borderWidth: 1, borderColor: COLORS.line, backgroundColor: COLORS.panel, borderRadius: 15, padding: 14, gap: 13 }}>
          {[["PLATFORM", runtime.platform, "check-circle"], ["ANDROID API", runtime.androidApi, "verified-user"], ["NATIVE BRIDGE", runtime.nativeBridge, "memory"], ["ROOT", runtime.root, "lock"], ["NO-ROOT", runtime.noRoot, "shield"], ["RADIO", runtime.wireless, "sensors"]].map(([label, value, icon], index) => <View key={label} style={{ flexDirection: "row", alignItems: "center", gap: 10, paddingBottom: index === 4 ? 0 : 10, borderBottomWidth: index === 5 ? 0 : 1, borderBottomColor: COLORS.line }}><MaterialIcons name={icon as React.ComponentProps<typeof MaterialIcons>["name"]} size={17} color={index === 0 || index === 1 ? COLORS.emerald : COLORS.textDim} /><Text style={{ color: COLORS.textDim, width: 74, fontSize: 10, fontWeight: "800", letterSpacing: 0.8 }}>{label}</Text><Text style={{ color: COLORS.text, fontSize: 12, flex: 1, textAlign: "right" }}>{value}</Text></View>)}
        </View>
      </View>

      <Pressable onPress={() => router.push("/capabilities")} style={{ padding: 13, borderRadius: 13, borderWidth: 1, borderColor: COLORS.lineBright, backgroundColor: COLORS.panelRaised, flexDirection: "row", alignItems: "center", gap: 10 }}><MaterialIcons name="fact-check" size={19} color={COLORS.emerald} /><View style={{ flex: 1 }}><Text style={{ color: COLORS.text, fontSize: 12, fontWeight: "800" }}>CAPABILITY MATRIX</Text><Text style={{ color: COLORS.textDim, fontSize: 10, marginTop: 3 }}>Review feature coverage, integration state and Root / No-Root support</Text></View><MaterialIcons name="chevron-right" size={19} color={COLORS.textDim} /></Pressable>
      <Pressable onPress={() => router.push("/runtime")} style={{ padding: 13, borderRadius: 13, borderWidth: 1, borderColor: COLORS.line, backgroundColor: COLORS.panel, flexDirection: "row", alignItems: "center", gap: 10 }}><MaterialIcons name="memory" size={19} color={COLORS.cyan} /><View style={{ flex: 1 }}><Text style={{ color: COLORS.text, fontSize: 12, fontWeight: "800" }}>NATIVE RUNTIME MANAGER</Text><Text style={{ color: COLORS.textDim, fontSize: 10, marginTop: 3 }}>Inspect Android hardware, permissions and companion link</Text></View><MaterialIcons name="chevron-right" size={19} color={COLORS.textDim} /></Pressable>

      <View style={{ gap: 11 }}>
        <SectionTitle eyebrow="QUICK ACCESS" title="Research workspaces" action="VIEW ALL" onAction={() => router.push("/arsenal")} />
        {dashboardModules.map((module) => <ModuleCard key={module.slug} {...module} title={module.name} icon={module.icon as React.ComponentProps<typeof MaterialIcons>["name"]} onPress={() => router.push({ pathname: "/module/[slug]", params: { slug: module.slug } })} />)}
      </View>

      <View style={{ gap: 11 }}>
        <SectionTitle eyebrow="ACTIVITY / LOCAL ONLY" title="Recent audit trail" action="OPEN LOG" onAction={() => router.push("/settings")} />
        {audit.length === 0 ? <View style={{ borderWidth: 1, borderColor: COLORS.line, borderRadius: 14, backgroundColor: COLORS.panel, padding: 14, flexDirection: "row", gap: 10, alignItems: "center" }}><IconBox name="history" color={COLORS.textDim} size={18} /><Text style={{ color: COLORS.textMuted, fontSize: 12, flex: 1, lineHeight: 17 }}>No local actions yet. Mode changes, scope edits and user-provided indicators will appear here.</Text></View> : audit.slice(0, 3).map((item) => <View key={item.id} style={{ flexDirection: "row", gap: 10, alignItems: "center" }}><View style={{ width: 7, height: 7, borderRadius: 4, backgroundColor: item.tone === "success" ? COLORS.emerald : item.tone === "warning" ? COLORS.amber : COLORS.textDim }} /><View style={{ flex: 1 }}><Text style={{ color: COLORS.text, fontSize: 12, fontWeight: "700" }}>{item.action}</Text><Text style={{ color: COLORS.textDim, fontSize: 10, marginTop: 2 }}>{item.detail}</Text></View><Text style={{ color: COLORS.textDim, fontSize: 10 }}>{item.time}</Text></View>)}
      </View>

      <View style={{ borderWidth: 1, borderColor: `${COLORS.amber}55`, borderRadius: 14, backgroundColor: `${COLORS.amber}0D`, padding: 14, flexDirection: "row", gap: 11 }}><MaterialIcons name="verified-user" size={19} color={COLORS.amber} /><View style={{ flex: 1, gap: 4 }}><Text style={{ color: COLORS.amber, fontSize: 12, fontWeight: "800" }}>SCOPE BEFORE ACTION</Text><Text style={{ color: COLORS.textMuted, fontSize: 11, lineHeight: 17 }}>ENIGMA X will not simulate tools or authorize testing by itself. Add a target scope, then connect a verified backend for active assessment.</Text></View></View>
    </ScreenShell>
  );
}

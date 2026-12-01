import MaterialIcons from "@expo/vector-icons/MaterialIcons";
import { router } from "expo-router";
import { useEffect, useMemo, useState } from "react";
import { Pressable, Text, View } from "react-native";
import { CAPABILITIES, countCapabilitiesByStatus, getRuntimeProfile } from "@/lib/enigma/capabilities";
import { checkCompanion, loadCompanionConfig, type CompanionCapabilities } from "@/lib/enigma/companion";
import { COLORS, MODULES, Status } from "@/lib/enigma/model";
import { ScreenShell, SectionTitle, StatusPill, styles } from "@/components/enigma-ui";

type Filter = "ALL" | "AVAILABLE" | "LIMITED" | "EXTERNAL INTEGRATION" | "PLANNED" | "READY TO CONFIGURE";
const filters: Filter[] = ["ALL", "AVAILABLE", "LIMITED", "EXTERNAL INTEGRATION", "PLANNED", "READY TO CONFIGURE"];

export default function CapabilitiesScreen() {
  const [filter, setFilter] = useState<Filter>("ALL");
  const [companion, setCompanion] = useState<{ version: string; capabilities: CompanionCapabilities } | null>(null);
  const [companionState, setCompanionState] = useState<"CHECKING" | "CONNECTED" | "NOT_CONNECTED">("CHECKING");
  const runtime = useMemo(() => getRuntimeProfile(), []);
  const counts = useMemo(() => countCapabilitiesByStatus(), []);
  const visible = useMemo(() => filter === "ALL" ? CAPABILITIES : CAPABILITIES.filter((item) => item.status === filter), [filter]);

  useEffect(() => {
    let active = true;
    void (async () => {
      const config = await loadCompanionConfig().catch(() => null);
      if (!active) return;
      if (!config) { setCompanionState("NOT_CONNECTED"); return; }
      try {
        const result = await checkCompanion(config);
        if (!active) return;
        setCompanion({ version: result.health.version, capabilities: result.capabilities });
        setCompanionState("CONNECTED");
      } catch {
        if (active) setCompanionState("NOT_CONNECTED");
      }
    })();
    return () => { active = false; };
  }, []);

  return (
    <ScreenShell>
      <View style={{ flexDirection: "row", alignItems: "center", gap: 12 }}>
        <Pressable onPress={() => router.back()} hitSlop={12}><MaterialIcons name="arrow-back" size={22} color={COLORS.textMuted} /></Pressable>
        <View style={{ flex: 1, gap: 4 }}>
          <Text style={{ color: COLORS.text, fontSize: 27, fontWeight: "800" }}>Capability Matrix</Text>
          <Text style={{ color: COLORS.textMuted, fontSize: 12 }}>All requested ENIGMA X features and their real implementation state.</Text>
        </View>
      </View>

      <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 8 }}>
        <View style={{ flexGrow: 1, minWidth: 90, backgroundColor: COLORS.panel, borderColor: COLORS.line, borderWidth: 1, borderRadius: 12, padding: 12 }}>
          <Text style={{ color: COLORS.textDim, fontSize: 9, fontWeight: "800" }}>REGISTERED</Text>
          <Text style={{ color: COLORS.text, fontSize: 22, fontWeight: "900", marginTop: 3 }}>{CAPABILITIES.length}</Text>
        </View>
        <View style={{ flexGrow: 1, minWidth: 90, backgroundColor: COLORS.panel, borderColor: COLORS.line, borderWidth: 1, borderRadius: 12, padding: 12 }}>
          <Text style={{ color: COLORS.emerald, fontSize: 9, fontWeight: "800" }}>LOCAL READY</Text>
          <Text style={{ color: COLORS.text, fontSize: 22, fontWeight: "900", marginTop: 3 }}>{counts.AVAILABLE ?? 0}</Text>
        </View>
        <View style={{ flexGrow: 1, minWidth: 90, backgroundColor: COLORS.panel, borderColor: COLORS.line, borderWidth: 1, borderRadius: 12, padding: 12 }}>
          <Text style={{ color: COLORS.amber, fontSize: 9, fontWeight: "800" }}>INTEGRATION / PLANNED</Text>
          <Text style={{ color: COLORS.text, fontSize: 22, fontWeight: "900", marginTop: 3 }}>{(counts["EXTERNAL INTEGRATION"] ?? 0) + (counts.PLANNED ?? 0) + (counts.LIMITED ?? 0)}</Text>
        </View>
      </View>

      <View style={{ padding: 13, borderRadius: 14, borderWidth: 1, borderColor: companionState === "CONNECTED" ? `${COLORS.emerald}66` : COLORS.line, backgroundColor: COLORS.panel, gap: 8 }}>
        <View style={{ flexDirection: "row", alignItems: "center", justifyContent: "space-between" }}>
          <Text style={{ color: COLORS.text, fontSize: 11, fontWeight: "900" }}>LIVE COMPANION READINESS</Text>
          <StatusPill status={companionState === "CONNECTED" ? "AVAILABLE" : "LIMITED"} compact />
        </View>
        {companionState === "CHECKING" ? <Text style={{ color: COLORS.textMuted, fontSize: 10 }}>Checking secure Companion connection…</Text>
          : companionState === "NOT_CONNECTED" ? <Text style={{ color: COLORS.textMuted, fontSize: 10 }}>No verified Companion session. Connect it in Native Runtime settings to inspect external tool/provider readiness.</Text>
            : <>
              <Text style={{ color: COLORS.emerald, fontSize: 11, fontWeight: "800" }}>Companion v{companion?.version} · protocol v{companion?.capabilities.protocolVersion}</Text>
              <Text style={{ color: COLORS.textMuted, fontSize: 10 }}>Tools present: {companion?.capabilities.tools.filter((tool) => tool.available).length ?? 0}/{companion?.capabilities.tools.length ?? 0} · Exact allowed hosts: {companion?.capabilities.allowedTargets.length ?? 0}</Text>
              <Text style={{ color: COLORS.textMuted, fontSize: 10 }}>CAPE: {companion?.capabilities.dynamicSandbox?.submissionEnabled ? "SUBMISSION ENABLED — CHECK ISOLATION" : "NOT ENABLED"} · TSA: {companion?.capabilities.independentTimestampConfigured ? "CONFIGURED" : "NOT CONFIGURED"} · Unicode PDF: {companion?.capabilities.unicodePdfRendererConfigured ? "RENDERER CONFIGURED" : "NOT CONFIGURED"}</Text>
            </>}
      </View>

      <Pressable onPress={() => router.push("/runtime")} style={{ padding: 12, borderRadius: 12, borderWidth: 1, borderColor: COLORS.lineBright, backgroundColor: COLORS.panel, flexDirection: "row", alignItems: "center", gap: 10 }}>
        <MaterialIcons name="memory" size={18} color={COLORS.cyan} />
        <View style={{ flex: 1 }}><Text style={{ color: COLORS.text, fontSize: 11, fontWeight: "800" }}>OPEN NATIVE RUNTIME MANAGER</Text><Text style={{ color: COLORS.textDim, fontSize: 10, marginTop: 3 }}>Live Android hardware, permission and companion inspection</Text></View>
        <MaterialIcons name="chevron-right" size={18} color={COLORS.textDim} />
      </Pressable>

      <View style={{ padding: 14, borderRadius: 15, borderWidth: 1, borderColor: COLORS.lineBright, backgroundColor: COLORS.panelRaised, gap: 10 }}>
        <SectionTitle eyebrow="DEVICE / RUNTIME CHECK" title="Root + No-Root posture" />
        {[
          ["PLATFORM", runtime.platform],
          ["ANDROID API", runtime.androidApi],
          ["NO-ROOT MODE", runtime.noRoot],
          ["ROOT MODE", runtime.root],
          ["NATIVE BRIDGE", runtime.nativeBridge],
          ["WIRELESS ACCESS", runtime.wireless],
        ].map(([label, value]) => (
          <View key={label} style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "flex-start", gap: 12 }}>
            <Text style={{ color: COLORS.textDim, fontSize: 10, fontWeight: "800", width: 105 }}>{label}</Text>
            <Text style={{ color: label === "ROOT MODE" || label === "NATIVE BRIDGE" ? COLORS.amber : COLORS.text, fontSize: 11, flex: 1, textAlign: "right" }}>{value}</Text>
          </View>
        ))}
        <Text style={{ color: COLORS.textMuted, fontSize: 10, lineHeight: 16 }}>{runtime.warning}</Text>
      </View>

      <View style={{ padding: 13, borderRadius: 14, borderWidth: 1, borderColor: `${COLORS.cyan}55`, backgroundColor: `${COLORS.cyan}0D`, flexDirection: "row", gap: 10 }}>
        <MaterialIcons name="info-outline" size={18} color={COLORS.cyan} />
        <Text style={{ color: COLORS.textMuted, fontSize: 11, lineHeight: 17, flex: 1 }}>
          Both Root and No-Root modes are accounted for in the design. Root is not claimed as detected until a verified native bridge reports it. External tools require the authenticated Companion, a detected binary, exact target allowlisting and backend scope enforcement. Android native radio features require a rebuilt APK, granted permissions and compatible hardware. No arbitrary shell or automatic exploit launcher is exposed.
        </Text>
      </View>

      <View style={{ gap: 8 }}>
        <Text style={{ color: COLORS.textDim, fontSize: 10, fontWeight: "800", letterSpacing: 1 }}>FILTER FEATURES</Text>
        <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 7 }}>
          {filters.map((item) => (
            <Pressable key={item} onPress={() => setFilter(item)} style={[{ borderWidth: 1, borderColor: filter === item ? COLORS.emerald : COLORS.line, backgroundColor: filter === item ? `${COLORS.emerald}12` : COLORS.panel, borderRadius: 999, paddingHorizontal: 10, paddingVertical: 8 }, filter === item && styles.pressed]}>
              <Text style={{ color: filter === item ? COLORS.emerald : COLORS.textDim, fontSize: 9, fontWeight: "800" }}>{item}</Text>
            </Pressable>
          ))}
        </View>
      </View>

      {MODULES.map((module) => {
        const items = visible.filter((item) => item.moduleSlug === module.slug);
        if (!items.length) return null;
        return (
          <View key={module.slug} style={{ gap: 9 }}>
            <View style={{ flexDirection: "row", alignItems: "center", justifyContent: "space-between" }}>
              <View style={{ flex: 1, gap: 3 }}>
                <Text style={{ color: module.accent, fontSize: 9, fontWeight: "900", letterSpacing: 1 }}>{module.eyebrow}</Text>
                <Text style={{ color: COLORS.text, fontSize: 16, fontWeight: "800" }}>{module.name}</Text>
              </View>
              <Text style={{ color: COLORS.textDim, fontSize: 10 }}>{items.length} feature(s)</Text>
            </View>
            {items.map((item) => (
              <View key={item.id} style={{ padding: 12, borderWidth: 1, borderColor: COLORS.line, backgroundColor: COLORS.panel, borderRadius: 12, gap: 7 }}>
                <View style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
                  <View style={{ flex: 1 }}>
                    <Text style={{ color: COLORS.text, fontSize: 12, fontWeight: "800" }}>{item.name}</Text>
                  </View>
                  <StatusPill status={item.status as Status} compact />
                </View>
                <Text style={{ color: COLORS.textMuted, fontSize: 10, lineHeight: 15 }}>{item.description}</Text>
                <Text style={{ color: COLORS.textDim, fontSize: 9, lineHeight: 14 }}>EXECUTION: {item.execution}  /  ROOT: {item.requiresRoot ? "REQUIRED OR SPECIAL ACCESS" : "NOT REQUIRED BY DESIGN"}</Text>
                <Text style={{ color: COLORS.amber, fontSize: 10, lineHeight: 15 }}>BOUNDARY: {item.boundary}</Text>
                {item.route ? <Pressable onPress={() => router.push(item.route!)} style={{ alignSelf: "flex-start", borderWidth: 1, borderColor: COLORS.lineBright, borderRadius: 9, paddingHorizontal: 10, paddingVertical: 8 }}><Text style={{ color: COLORS.emerald, fontSize: 10, fontWeight: "800" }}>OPEN OFFLINE AUDIT</Text></Pressable> : null}
              </View>
            ))}
          </View>
        );
      })}
    </ScreenShell>
  );
}

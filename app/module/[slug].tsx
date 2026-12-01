import MaterialIcons from "@expo/vector-icons/MaterialIcons";
import { router, useLocalSearchParams } from "expo-router";
import { Pressable, Text, View } from "react-native";
import { COLORS, getModule } from "@/lib/enigma/model";
import { getCapabilitiesForModule } from "@/lib/enigma/capabilities";
import { useEnigma } from "@/lib/enigma/store";
import { IconBox, PrimaryButton, ScreenShell, SectionTitle, StatusPill } from "@/components/enigma-ui";

export default function ModuleDetailScreen() {
  const { slug } = useLocalSearchParams<{ slug: string }>();
  const module = getModule(String(slug ?? "network-recon"));
  const capabilities = getCapabilitiesForModule(module.slug);
  const { scope, addAudit } = useEnigma();
  const inspect = () => addAudit("MODULE REVIEWED", module.name);
  const passwordWorkspace = module.slug === "password-audit";
  const executionKind = module.slug === "network-recon" ? "nmap_safe_scan"
    : module.slug === "vulnerability-engine" ? "nuclei_safe_scan"
      : module.slug === "android-analysis" ? "apk_jadx"
        : module.slug === "exploit-lab" ? "metasploit_lab_status" : null;

  return (
    <ScreenShell>
      <View style={{ flexDirection: "row", alignItems: "center", gap: 12 }}>
        <Pressable onPress={() => router.back()} hitSlop={12}><MaterialIcons name="arrow-back" size={22} color={COLORS.textMuted} /></Pressable>
        <View style={{ flex: 1, gap: 4 }}>
          <Text style={{ color: module.accent, fontSize: 10, fontWeight: "900", letterSpacing: 1.2 }}>{module.eyebrow}</Text>
          <Text style={{ color: COLORS.text, fontSize: 24, fontWeight: "800", letterSpacing: -0.6 }}>{module.name}</Text>
        </View>
        <IconBox name={module.icon as React.ComponentProps<typeof MaterialIcons>["name"]} color={module.accent} filled />
      </View>

      <View style={{ padding: 16, backgroundColor: `${module.accent}10`, borderColor: `${module.accent}66`, borderWidth: 1, borderRadius: 16, gap: 11 }}>
        <StatusPill status={module.status} />
        <Text style={{ color: COLORS.text, fontSize: 16, lineHeight: 22, fontWeight: "700" }}>{module.description}</Text>
        <Text style={{ color: COLORS.textMuted, fontSize: 12, lineHeight: 18 }}>{module.statusNote}. The detailed registry below shows which sub-features are implemented, limited, or still require an integration.</Text>
      </View>

      <View style={{ gap: 11 }}>
        <SectionTitle eyebrow={`${capabilities.length} REGISTERED SUB-FEATURES`} title="Capability breakdown" />
        {capabilities.map((capability) => (
          <View key={capability.id} style={{ padding: 13, borderWidth: 1, borderColor: COLORS.line, borderRadius: 13, backgroundColor: COLORS.panel, gap: 8 }}>
            <View style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
              <Text style={{ color: COLORS.text, fontSize: 12, fontWeight: "800", flex: 1 }}>{capability.name}</Text>
              <StatusPill status={capability.status} compact />
            </View>
            <Text style={{ color: COLORS.textMuted, fontSize: 11, lineHeight: 16 }}>{capability.description}</Text>
            <Text style={{ color: COLORS.textDim, fontSize: 9, lineHeight: 14 }}>EXECUTION: {capability.execution}  /  ROOT: {capability.requiresRoot ? "REQUIRED OR SPECIAL ACCESS" : "NOT REQUIRED BY DESIGN"}</Text>
            <Text style={{ color: COLORS.amber, fontSize: 10, lineHeight: 15 }}>{capability.boundary}</Text>
            {capability.route ? <Pressable onPress={() => router.push(capability.route!)} style={{ alignSelf: "flex-start", paddingHorizontal: 10, paddingVertical: 8, borderRadius: 9, borderWidth: 1, borderColor: COLORS.lineBright }}><Text style={{ color: COLORS.emerald, fontSize: 10, fontWeight: "800" }}>OPEN WORKSPACE</Text></Pressable> : null}
          </View>
        ))}
      </View>

      {passwordWorkspace ? <PrimaryButton label="OPEN OFFLINE PASSWORD AUDIT" icon="password" onPress={() => router.push("/password-audit")} /> : null}
      {executionKind ? <PrimaryButton label="OPEN REAL TOOL EXECUTION" icon="play-arrow" onPress={() => router.push({ pathname: "/tools", params: { kind: executionKind } })} /> : null}

      <View style={{ gap: 11 }}>
        <SectionTitle eyebrow="AUTHORIZATION GATE" title="Before any active action" />
        <View style={{ padding: 14, borderWidth: 1, borderColor: COLORS.line, borderRadius: 14, backgroundColor: COLORS.panel, gap: 8 }}>
          <Text style={{ color: COLORS.textDim, fontSize: 10, fontWeight: "800" }}>CURRENT TARGET</Text>
          <Text style={{ color: COLORS.text, fontSize: 13, fontWeight: "700" }}>{scope.target}</Text>
          <Text style={{ color: scope.target === "No target authorized" ? COLORS.amber : COLORS.textMuted, fontSize: 11, lineHeight: 17 }}>{scope.target === "No target authorized" ? "No action can be authorized yet. Create a scope record first." : `Authorization: ${scope.authorization}. An active execution adapter is still required.`}</Text>
        </View>
        <PrimaryButton label="REVIEWED — RECORD IN AUDIT" icon="fact-check" onPress={inspect} tone={COLORS.panel} />
      </View>

      <View style={{ padding: 14, borderWidth: 1, borderColor: `${COLORS.cyan}40`, backgroundColor: `${COLORS.cyan}0D`, borderRadius: 14, flexDirection: "row", gap: 10 }}>
        <MaterialIcons name="shield" size={19} color={COLORS.cyan} />
        <View style={{ flex: 1, gap: 5 }}>
          <Text style={{ color: COLORS.cyan, fontSize: 11, fontWeight: "900" }}>SAFE ALTERNATIVE</Text>
          <Text style={{ color: COLORS.textMuted, fontSize: 11, lineHeight: 17 }}>{module.safeAlternative}</Text>
        </View>
      </View>
    </ScreenShell>
  );
}

import MaterialIcons from "@expo/vector-icons/MaterialIcons";
import { router } from "expo-router";
import { useMemo, useState } from "react";
import { Pressable, Text, TextInput, View } from "react-native";
import { assessPasswordStrength, identifyHashFormat } from "@/lib/enigma/password-audit";
import { COLORS } from "@/lib/enigma/model";
import { ScreenShell, SectionTitle, StatusPill } from "@/components/enigma-ui";

export default function PasswordAuditScreen() {
  const [password, setPassword] = useState("");
  const [hash, setHash] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const assessment = useMemo(() => assessPasswordStrength(password), [password]);
  const hashResult = useMemo(() => identifyHashFormat(hash), [hash]);

  return (
    <ScreenShell>
      <View style={{ flexDirection: "row", alignItems: "center", gap: 12 }}>
        <Pressable onPress={() => router.back()} hitSlop={12}><MaterialIcons name="arrow-back" size={22} color={COLORS.textMuted} /></Pressable>
        <View style={{ flex: 1, gap: 4 }}>
          <Text style={{ color: COLORS.text, fontSize: 27, fontWeight: "800" }}>Password Audit</Text>
          <Text style={{ color: COLORS.textMuted, fontSize: 12 }}>Offline-only strength and hash-format review.</Text>
        </View>
      </View>

      <View style={{ padding: 14, borderWidth: 1, borderColor: COLORS.lineBright, backgroundColor: COLORS.panelRaised, borderRadius: 15, gap: 11 }}>
        <SectionTitle eyebrow="LOCAL STRENGTH CHECK" title="Password strength" />
        <Text style={{ color: COLORS.textDim, fontSize: 10, lineHeight: 15 }}>Use a synthetic sample, not a password you currently use. Input is held only in this screen's memory and is never added to ENIGMA X storage or sent to a server.</Text>
        <View style={{ gap: 7 }}>
          <Text style={{ color: COLORS.textDim, fontSize: 9, fontWeight: "800" }}>SAMPLE PASSWORD</Text>
          <View style={{ flexDirection: "row", alignItems: "center", borderWidth: 1, borderColor: COLORS.line, backgroundColor: COLORS.panel, borderRadius: 11, paddingRight: 8 }}>
            <TextInput value={password} onChangeText={setPassword} secureTextEntry={!showPassword} autoCapitalize="none" autoCorrect={false} placeholder="Enter a synthetic sample" placeholderTextColor={COLORS.textDim} style={{ flex: 1, color: COLORS.text, paddingHorizontal: 12, paddingVertical: 12, fontSize: 13 }} />
            <Pressable onPress={() => setShowPassword((value) => !value)} hitSlop={8} style={{ padding: 7 }}><MaterialIcons name={showPassword ? "visibility-off" : "visibility"} size={18} color={COLORS.textDim} /></Pressable>
          </View>
        </View>
        <View style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "center" }}>
          <Text style={{ color: COLORS.text, fontSize: 15, fontWeight: "900" }}>{password ? assessment.label : "NOT ASSESSED"}</Text>
          <StatusPill status={password ? (assessment.score >= 3 ? "AVAILABLE" : "LIMITED") : "NOT ASSESSED"} compact />
        </View>
        <View style={{ flexDirection: "row", gap: 5 }}>
          {[0, 1, 2, 3].map((part) => <View key={part} style={{ height: 6, flex: 1, borderRadius: 4, backgroundColor: password && assessment.score > part ? (assessment.score >= 3 ? COLORS.emerald : COLORS.amber) : COLORS.line }} />)}
        </View>
        <Text style={{ color: COLORS.textDim, fontSize: 10 }}>Heuristic entropy estimate: {assessment.estimatedEntropyBits} bits. This is not a crack-time prediction.</Text>
        {password ? assessment.feedback.map((note, index) => <Text key={`${index}-${note}`} style={{ color: COLORS.textMuted, fontSize: 11, lineHeight: 16 }}>• {note}</Text>) : null}
        <Pressable onPress={() => setPassword("")} style={{ alignSelf: "flex-start", paddingVertical: 6 }}><Text style={{ color: COLORS.cyan, fontSize: 10, fontWeight: "800" }}>CLEAR SAMPLE</Text></Pressable>
      </View>

      <View style={{ padding: 14, borderWidth: 1, borderColor: COLORS.lineBright, backgroundColor: COLORS.panelRaised, borderRadius: 15, gap: 11 }}>
        <SectionTitle eyebrow="FORMAT RECOGNITION / NO CRACKING" title="Hash identification" />
        <Text style={{ color: COLORS.textDim, fontSize: 10, lineHeight: 15 }}>Paste a synthetic digest or a hash you are authorized to examine. The tool only identifies likely formats by structure and length.</Text>
        <View style={{ gap: 7 }}>
          <Text style={{ color: COLORS.textDim, fontSize: 9, fontWeight: "800" }}>HASH / ENCODED STRING</Text>
          <TextInput value={hash} onChangeText={setHash} autoCapitalize="none" autoCorrect={false} multiline placeholder="$2b$12$..." placeholderTextColor={COLORS.textDim} style={{ minHeight: 46, maxHeight: 90, borderWidth: 1, borderColor: COLORS.line, backgroundColor: COLORS.panel, borderRadius: 11, color: COLORS.text, paddingHorizontal: 12, paddingVertical: 11, fontSize: 12 }} />
        </View>
        {hash ? (
          <View style={{ padding: 12, borderRadius: 11, borderWidth: 1, borderColor: COLORS.line, backgroundColor: COLORS.panel, gap: 7 }}>
            <Text style={{ color: COLORS.text, fontSize: 13, fontWeight: "900" }}>{hashResult?.format ?? "Unrecognized"}</Text>
            <Text style={{ color: COLORS.textMuted, fontSize: 11 }}>Likely algorithm: {hashResult?.likelyAlgorithm ?? "Unknown"}</Text>
            <Text style={{ color: COLORS.textMuted, fontSize: 10 }}>Identification confidence: {hashResult?.confidence ?? "LOW"}</Text>
            <Text style={{ color: COLORS.textDim, fontSize: 10, lineHeight: 15 }}>{hashResult?.note ?? "No supported format matched."}</Text>
          </View>
        ) : null}
        <Pressable onPress={() => setHash("")} style={{ alignSelf: "flex-start", paddingVertical: 6 }}><Text style={{ color: COLORS.cyan, fontSize: 10, fontWeight: "800" }}>CLEAR HASH</Text></Pressable>
      </View>

      <View style={{ padding: 13, borderWidth: 1, borderColor: `${COLORS.amber}55`, backgroundColor: `${COLORS.amber}0D`, borderRadius: 13, flexDirection: "row", gap: 9 }}>
        <MaterialIcons name="shield" size={18} color={COLORS.amber} />
        <Text style={{ color: COLORS.textMuted, fontSize: 10, lineHeight: 16, flex: 1 }}>No password cracking, online login attempts, credential collection, wordlist attacks, or password recovery is included. Hash names are heuristic and can be ambiguous.</Text>
      </View>
    </ScreenShell>
  );
}

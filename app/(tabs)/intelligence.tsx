import MaterialIcons from "@expo/vector-icons/MaterialIcons";
import { useMemo, useState } from "react";
import { Alert, Text, View } from "react-native";
import { COLORS } from "@/lib/enigma/model";
import { validateIoc } from "@/lib/enigma/ioc";
import { useEnigma } from "@/lib/enigma/store";
import { EmptyState, Field, IconBox, PrimaryButton, ScreenShell, SectionTitle, StatusPill } from "@/components/enigma-ui";

export default function IntelligenceScreen() {
  const { iocs, addIoc } = useEnigma();
  const [value, setValue] = useState("");
  const check = useMemo(() => validateIoc(value), [value]);
  const save = () => {
    if (!check.valid || !check.type) { Alert.alert("Indicator rejected", check.reason ?? "The indicator is malformed."); return; }
    const result = addIoc({ value, type: check.type, severity: check.type === "HASH" || check.type === "CERTIFICATE" ? "MEDIUM" : "LOW", source: "User-provided" });
    if (!result.accepted) { Alert.alert("Indicator rejected", result.reason ?? "The indicator was not stored."); return; }
    setValue("");
  };
  return <ScreenShell><View style={{ gap: 8 }}><Text style={{ color: COLORS.text, fontSize: 28, fontWeight: "800", letterSpacing: -0.8 }}>Threat Intel</Text><Text style={{ color: COLORS.textMuted, fontSize: 13, lineHeight: 19 }}>Normalize user-provided indicators locally. Reputation is never implied without a named source.</Text></View><View style={{ backgroundColor: COLORS.panelRaised, borderColor: COLORS.lineBright, borderWidth: 1, borderRadius: 16, padding: 15, gap: 13 }}><SectionTitle eyebrow="IOC INTAKE / VALIDATED" title="Add an indicator" /><Field label="IP / DOMAIN / URL / HASH / EMAIL / CERTIFICATE" value={value} placeholder="e.g. 203.0.113.10" onChangeText={setValue} />{value ? <Text style={{ color: check.valid ? COLORS.emerald : COLORS.red, fontSize: 11 }}>{check.valid ? `${check.type} / normalized: ${check.normalized} / confidence: UNVERIFIED` : check.reason}</Text> : null}<View style={{ flexDirection: "row", alignItems: "center", justifyContent: "space-between" }}><StatusPill status={value ? (check.valid ? `${check.type} / UNVERIFIED` : "REJECTED") : "WAITING FOR INPUT"} compact /><PrimaryButton label="ADD TO CASE FILE" icon="add" onPress={save} disabled={!check.valid} /></View></View><View style={{ gap: 11 }}><SectionTitle eyebrow={`${iocs.length} LOCAL RECORDS`} title="Indicator ledger" />{iocs.length === 0 ? <EmptyState icon="travel-explore" title="No indicators stored" body="Add an indicator to create a local, timestamped record. External reputation checks remain disconnected until configured." /> : iocs.map((ioc) => <View key={ioc.id} style={{ flexDirection: "row", alignItems: "center", gap: 11, padding: 13, backgroundColor: COLORS.panel, borderWidth: 1, borderColor: COLORS.line, borderRadius: 14 }}><IconBox name={ioc.type === "IP" ? "language" : ioc.type === "HASH" ? "fingerprint" : "link"} color={COLORS.cyan} filled /><View style={{ flex: 1 }}><Text style={{ color: COLORS.text, fontSize: 13, fontWeight: "700" }} numberOfLines={1}>{ioc.normalized}</Text><Text style={{ color: COLORS.textDim, fontSize: 10, marginTop: 3 }}>{ioc.type} / {ioc.confidence} / {ioc.source} / {ioc.createdAt}</Text></View><Text style={{ color: COLORS.amber, fontSize: 9, fontWeight: "800" }}>{ioc.severity}</Text></View>)}</View><View style={{ flexDirection: "row", gap: 10, backgroundColor: `${COLORS.cyan}0D`, borderColor: `${COLORS.cyan}40`, borderWidth: 1, padding: 13, borderRadius: 14 }}><MaterialIcons name="info-outline" size={18} color={COLORS.cyan} /><Text style={{ color: COLORS.textMuted, flex: 1, fontSize: 11, lineHeight: 17 }}>This ledger is not a verdict. Validation, normalization, source attribution, and confidence are stored separately.</Text></View></ScreenShell>;
}

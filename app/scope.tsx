import MaterialIcons from "@expo/vector-icons/MaterialIcons";
import { router } from "expo-router";
import { useState } from "react";
import { Alert, Pressable, Text, View } from "react-native";
import { COLORS, ScopeRecord, ScopeTargetType } from "@/lib/enigma/model";
import { useEnigma } from "@/lib/enigma/store";
import { createAssessmentId, DEFAULT_SCOPE, getScopeStatus, validateScope } from "@/lib/enigma/scope";
import { Field, PrimaryButton, ScreenShell, SectionTitle, StatusPill } from "@/components/enigma-ui";

const TARGET_TYPES: ScopeTargetType[] = ["IP", "CIDR", "DOMAIN", "URL", "API", "APK", "DEVICE", "LAB_ASSET"];
const listValue = (value: string) => value.split(",").map((item) => item.trim()).filter(Boolean);
const joinValue = (value: string[]) => value.join(", ");

export default function ScopeScreen() {
  const { scope, setScope } = useEnigma();
  const [form, setForm] = useState<ScopeRecord>(scope);
  const [errors, setErrors] = useState<string[]>([]);
  const update = <K extends keyof ScopeRecord>(key: K, value: ScopeRecord[K]) => setForm((current) => ({ ...current, [key]: value }));
  const save = () => {
    const candidate: ScopeRecord = {
      ...form,
      assessmentId: form.assessmentId || createAssessmentId(),
      project: form.project.trim(),
      owner: form.owner.trim(),
      target: form.target.trim(),
      authorization: form.authorization.trim(),
      authorizationRef: form.authorizationRef.trim(),
      startsAt: form.startsAt.trim(),
      expiresAt: form.expiresAt.trim(),
      allowedMethods: form.allowedMethods,
      prohibitedMethods: form.prohibitedMethods,
      rateLimit: form.rateLimit.trim(),
      excludedHosts: form.excludedHosts,
      excludedPaths: form.excludedPaths,
      excludedPorts: form.excludedPorts,
      excludedServices: form.excludedServices,
      notes: form.notes.trim(),
      status: "DRAFT",
    };
    const result = validateScope(candidate);
    if (!result.valid) {
      setErrors(result.errors);
      Alert.alert("Scope rejected", result.errors.slice(0, 3).join("\n"));
      return;
    }
    setErrors([]);
    setScope({ ...candidate, status: getScopeStatus(candidate) });
    router.back();
  };
  const reset = () => setForm({ ...DEFAULT_SCOPE, assessmentId: createAssessmentId() });
  return <ScreenShell><View style={{ flexDirection: "row", alignItems: "center", gap: 12 }}><Pressable onPress={() => router.back()} hitSlop={12}><MaterialIcons name="arrow-back" size={22} color={COLORS.textMuted} /></Pressable><View style={{ flex: 1, gap: 5 }}><Text style={{ color: COLORS.text, fontSize: 25, fontWeight: "800", letterSpacing: -0.7 }}>Scope manager</Text><Text style={{ color: COLORS.textMuted, fontSize: 12 }}>P0 authorization boundary. Nothing here proves legal permission.</Text></View></View><View style={{ padding: 14, borderWidth: 1, borderColor: `${COLORS.amber}55`, backgroundColor: `${COLORS.amber}0D`, borderRadius: 14, flexDirection: "row", gap: 10 }}><MaterialIcons name="gpp-maybe" size={19} color={COLORS.amber} /><Text style={{ color: COLORS.textMuted, fontSize: 11, lineHeight: 17, flex: 1 }}>Active actions require an active, valid scope and a verified backend. Out-of-scope, expired, ambiguous, and excluded targets are denied.</Text></View><View style={{ gap: 15 }}><SectionTitle eyebrow={`ASSESSMENT ID / ${form.assessmentId || "NEW"}`} title="Identity and boundary" /><Field label="PROJECT / ASSESSMENT NAME" value={form.project === "No active assessment" ? "" : form.project} placeholder="e.g. Home lab review" onChangeText={(value) => update("project", value)} /><Field label="OWNER / ORGANIZATION" value={form.owner} placeholder="e.g. Security team" onChangeText={(value) => update("owner", value)} /><Field label="AUTHORIZED TARGET" value={form.target === "No target authorized" ? "" : form.target} placeholder="e.g. 192.168.1.20 or lab.example" onChangeText={(value) => update("target", value)} /><View style={{ gap: 8 }}><Text style={{ color: COLORS.textDim, fontSize: 10, fontWeight: "800", letterSpacing: 1.2 }}>TARGET TYPE</Text><View style={{ flexDirection: "row", flexWrap: "wrap", gap: 7 }}>{TARGET_TYPES.map((type) => <Pressable key={type} onPress={() => update("targetType", type)} style={{ borderWidth: 1, borderColor: form.targetType === type ? COLORS.emerald : COLORS.line, backgroundColor: form.targetType === type ? `${COLORS.emerald}12` : COLORS.panel, borderRadius: 999, paddingHorizontal: 10, paddingVertical: 7 }}><Text style={{ color: form.targetType === type ? COLORS.emerald : COLORS.textDim, fontSize: 10, fontWeight: "800" }}>{type}</Text></Pressable>)}</View></View><Field label="AUTHORIZATION TYPE" value={form.authorization === "Not recorded" ? "" : form.authorization} placeholder="e.g. Owner approval / lab asset" onChangeText={(value) => update("authorization", value)} /><Field label="AUTHORIZATION REFERENCE / EVIDENCE" value={form.authorizationRef} placeholder="Ticket, contract, approval ID, or lab record" onChangeText={(value) => update("authorizationRef", value)} /><Field label="START TIME / ISO 8601" value={form.startsAt} placeholder="2026-11-30T00:00:00Z" onChangeText={(value) => update("startsAt", value)} /><Field label="EXPIRATION TIME / ISO 8601" value={form.expiresAt} placeholder="2026-12-31T23:59:59Z" onChangeText={(value) => update("expiresAt", value)} /><Field label="ALLOWED TESTING METHODS / COMMA SEPARATED" value={joinValue(form.allowedMethods)} placeholder="Passive analysis, service discovery" onChangeText={(value) => update("allowedMethods", listValue(value))} /><Field label="PROHIBITED METHODS / COMMA SEPARATED" value={joinValue(form.prohibitedMethods)} placeholder="Destructive testing, credential attacks" onChangeText={(value) => update("prohibitedMethods", listValue(value))} /><Field label="RATE LIMIT / TEST CONSTRAINT" value={form.rateLimit} placeholder="e.g. 1 request/sec, business hours only" onChangeText={(value) => update("rateLimit", value)} /><Field label="EXCLUDED HOSTS / COMMA SEPARATED" value={joinValue(form.excludedHosts)} placeholder="admin.example.com" onChangeText={(value) => update("excludedHosts", listValue(value))} /><Field label="EXCLUDED PATHS / COMMA SEPARATED" value={joinValue(form.excludedPaths)} placeholder="/admin, /billing" onChangeText={(value) => update("excludedPaths", listValue(value))} /><Field label="EXCLUDED PORTS / COMMA SEPARATED" value={joinValue(form.excludedPorts)} placeholder="22, 3389" onChangeText={(value) => update("excludedPorts", listValue(value))} /><Field label="EXCLUDED SERVICES / COMMA SEPARATED" value={joinValue(form.excludedServices)} placeholder="production-db" onChangeText={(value) => update("excludedServices", listValue(value))} /><Field label="NOTES" value={form.notes} placeholder="Record permission context and constraints" onChangeText={(value) => update("notes", value)} multiline />{errors.length > 0 ? <View style={{ gap: 5, padding: 12, borderColor: `${COLORS.red}55`, borderWidth: 1, borderRadius: 12, backgroundColor: `${COLORS.red}0D` }}>{errors.slice(0, 6).map((error) => <Text key={error} style={{ color: COLORS.red, fontSize: 11 }}>• {error}</Text>)}</View> : null}<PrimaryButton label="VALIDATE & SAVE SCOPE" icon="verified-user" onPress={save} /><Pressable onPress={reset} style={{ alignItems: "center", paddingVertical: 8 }}><Text style={{ color: COLORS.textDim, fontSize: 11, fontWeight: "700" }}>RESET FORM</Text></Pressable></View><View style={{ padding: 14, borderWidth: 1, borderColor: COLORS.line, borderRadius: 14, backgroundColor: COLORS.panel, gap: 8 }}><View style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "center" }}><Text style={{ color: COLORS.text, fontSize: 12, fontWeight: "800" }}>CURRENT RECORD STATUS</Text><StatusPill status={getScopeStatus(form)} compact /></View><Text style={{ color: COLORS.textMuted, fontSize: 11, lineHeight: 17 }}>A local record is not tamper-proof and is not proof of legal authorization. Backend enforcement must recheck the same scope before execution.</Text></View></ScreenShell>;
}

import MaterialIcons from "@expo/vector-icons/MaterialIcons";
import { ReactNode } from "react";
import { Pressable, ScrollView, StyleProp, StyleSheet, Text, TextInput, TextStyle, View, ViewStyle } from "react-native";
import { COLORS, Status } from "@/lib/enigma/model";

export function Eyebrow({ children, color = COLORS.textDim }: { children: ReactNode; color?: string }) {
  return <Text style={[styles.eyebrow, { color }]}>{children}</Text>;
}

export function SectionTitle({ eyebrow, title, action, onAction }: { eyebrow?: string; title: string; action?: string; onAction?: () => void }) {
  return (
    <View style={styles.sectionHeader}>
      <View style={{ flex: 1 }}>
        {eyebrow ? <Eyebrow>{eyebrow}</Eyebrow> : null}
        <Text style={styles.sectionTitle}>{title}</Text>
      </View>
      {action && onAction ? <Pressable onPress={onAction} style={styles.textAction}><Text style={styles.textActionLabel}>{action}</Text><MaterialIcons name="arrow-forward" size={15} color={COLORS.emerald} /></Pressable> : null}
    </View>
  );
}

export function StatusPill({ status, compact = false }: { status: Status | string; compact?: boolean }) {
  const tone = status === "AVAILABLE" ? COLORS.emerald : status === "LIMITED" ? COLORS.amber : status === "UNSUPPORTED" ? COLORS.red : status === "PLANNED" ? COLORS.textDim : COLORS.cyan;
  return <View style={[styles.statusPill, { borderColor: `${tone}55`, backgroundColor: `${tone}12` }, compact && styles.statusPillCompact]}><View style={[styles.statusDot, { backgroundColor: tone }]} /><Text style={[styles.statusText, { color: tone }, compact && styles.statusTextCompact]}>{status}</Text></View>;
}

export function IconBox({ name, color = COLORS.emerald, size = 20, filled = false }: { name: React.ComponentProps<typeof MaterialIcons>["name"]; color?: string; size?: number; filled?: boolean }) {
  return <View style={[styles.iconBox, { borderColor: `${color}55`, backgroundColor: filled ? `${color}18` : COLORS.panel }]}><MaterialIcons name={name} size={size} color={color} /></View>;
}

export function MetricTile({ label, value, note, tone = COLORS.emerald }: { label: string; value: string; note: string; tone?: string }) {
  return <View style={styles.metricTile}><View style={[styles.metricRail, { backgroundColor: tone }]} /><Eyebrow color={COLORS.textDim}>{label}</Eyebrow><Text style={styles.metricValue}>{value}</Text><Text style={styles.metricNote}>{note}</Text></View>;
}

export function ModuleCard({ title, eyebrow, description, status, statusNote, icon, accent, onPress }: { title: string; eyebrow: string; description: string; status: Status; statusNote: string; icon: React.ComponentProps<typeof MaterialIcons>["name"]; accent: string; onPress?: () => void }) {
  return <Pressable onPress={onPress} style={({ pressed }) => [styles.moduleCard, pressed && styles.pressed]}><View style={styles.moduleTop}><IconBox name={icon} color={accent} filled /><StatusPill status={status} compact /></View><Eyebrow color={accent}>{eyebrow}</Eyebrow><Text style={styles.moduleTitle}>{title}</Text><Text style={styles.moduleDescription}>{description}</Text><View style={styles.moduleFoot}><Text style={styles.moduleNote}>{statusNote}</Text><MaterialIcons name="chevron-right" size={18} color={COLORS.textDim} /></View></Pressable>;
}

export function ScopeBanner({ target, authorization, status, onPress }: { target: string; authorization: string; status?: string; onPress?: () => void }) {
  const active = status === "ACTIVE" || (!status && target !== "No target authorized");
  const label = status ? `SCOPE / ${status}` : active ? "AUTHORIZED SCOPE" : "SCOPE REQUIRED";
  return <Pressable onPress={onPress} style={styles.scopeBanner}><View style={[styles.scopeSignal, { backgroundColor: active ? COLORS.emerald : COLORS.amber }]} /><View style={{ flex: 1 }}><Eyebrow color={active ? COLORS.emerald : COLORS.amber}>{label}</Eyebrow><Text style={styles.scopeTarget} numberOfLines={1}>{target}</Text><Text style={styles.scopeMeta}>{authorization}</Text></View><MaterialIcons name="tune" size={19} color={COLORS.textMuted} /></Pressable>;
}

export function EmptyState({ icon, title, body, action, onAction }: { icon: React.ComponentProps<typeof MaterialIcons>["name"]; title: string; body: string; action?: string; onAction?: () => void }) {
  return <View style={styles.emptyState}><IconBox name={icon} color={COLORS.textDim} size={22} /><Text style={styles.emptyTitle}>{title}</Text><Text style={styles.emptyBody}>{body}</Text>{action && onAction ? <Pressable onPress={onAction} style={styles.secondaryButton}><Text style={styles.secondaryButtonText}>{action}</Text></Pressable> : null}</View>;
}

export function PrimaryButton({ label, icon, onPress, tone = COLORS.emerald, disabled = false }: { label: string; icon?: React.ComponentProps<typeof MaterialIcons>["name"]; onPress: () => void; tone?: string; disabled?: boolean }) {
  return <Pressable disabled={disabled} onPress={onPress} style={({ pressed }) => [styles.primaryButton, { backgroundColor: disabled ? COLORS.panelRaised : tone }, pressed && styles.pressed]}>{icon ? <MaterialIcons name={icon} size={17} color={COLORS.ink} /> : null}<Text style={[styles.primaryButtonText, disabled && { color: COLORS.textDim }]}>{label}</Text></Pressable>;
}

export function Field({ label, value, placeholder, onChangeText, multiline = false }: { label: string; value: string; placeholder?: string; onChangeText: (text: string) => void; multiline?: boolean }) {
  return <View style={styles.field}><Eyebrow>{label}</Eyebrow><TextInput value={value} placeholder={placeholder} placeholderTextColor={COLORS.textDim} onChangeText={onChangeText} multiline={multiline} style={[styles.input, multiline && styles.inputMultiline]} /></View>;
}

export function Divider() { return <View style={styles.divider} />; }

export function ScreenShell({ children, scroll = true, style }: { children: ReactNode; scroll?: boolean; style?: StyleProp<ViewStyle> }) {
  const content = <View style={[styles.screenContent, style]}>{children}</View>;
  return scroll ? <ScrollView style={styles.screen} contentContainerStyle={styles.scrollContent} showsVerticalScrollIndicator={false}>{content}</ScrollView> : <View style={[styles.screen, style]}>{content}</View>;
}

export const styles = StyleSheet.create({
  screen: { flex: 1, backgroundColor: COLORS.canvas },
  scrollContent: { paddingBottom: 36 },
  screenContent: { paddingHorizontal: 18, paddingTop: 18, gap: 20 },
  eyebrow: { fontSize: 10, lineHeight: 14, letterSpacing: 1.4, fontWeight: "700" },
  sectionHeader: { flexDirection: "row", alignItems: "flex-end", gap: 12 },
  sectionTitle: { color: COLORS.text, fontSize: 21, lineHeight: 26, fontWeight: "700", letterSpacing: -0.3 },
  textAction: { flexDirection: "row", gap: 3, alignItems: "center", paddingBottom: 2 },
  textActionLabel: { color: COLORS.emerald, fontSize: 12, fontWeight: "700" },
  statusPill: { alignSelf: "flex-start", flexDirection: "row", alignItems: "center", gap: 6, paddingHorizontal: 9, paddingVertical: 6, borderRadius: 999, borderWidth: 1 },
  statusPillCompact: { paddingHorizontal: 7, paddingVertical: 5 },
  statusDot: { width: 6, height: 6, borderRadius: 3 },
  statusText: { fontSize: 9, lineHeight: 11, letterSpacing: 0.7, fontWeight: "800" },
  statusTextCompact: { fontSize: 8, lineHeight: 10 },
  iconBox: { width: 40, height: 40, borderWidth: 1, borderRadius: 12, alignItems: "center", justifyContent: "center" },
  metricTile: { flex: 1, minWidth: 95, padding: 13, borderWidth: 1, borderColor: COLORS.line, borderRadius: 14, backgroundColor: COLORS.panel, overflow: "hidden" },
  metricRail: { position: "absolute", left: 0, top: 0, bottom: 0, width: 3 },
  metricValue: { color: COLORS.text, fontSize: 22, lineHeight: 28, fontWeight: "800", marginTop: 5 },
  metricNote: { color: COLORS.textDim, fontSize: 10, lineHeight: 14, marginTop: 2 },
  moduleCard: { backgroundColor: COLORS.panel, borderColor: COLORS.line, borderWidth: 1, borderRadius: 16, padding: 14, gap: 9, minHeight: 176 },
  moduleTop: { flexDirection: "row", justifyContent: "space-between", alignItems: "center", marginBottom: 2 },
  moduleTitle: { color: COLORS.text, fontSize: 16, fontWeight: "700", lineHeight: 20 },
  moduleDescription: { color: COLORS.textMuted, fontSize: 12, lineHeight: 18, flex: 1 },
  moduleFoot: { flexDirection: "row", alignItems: "center", gap: 5, borderTopColor: COLORS.line, borderTopWidth: 1, paddingTop: 10 },
  moduleNote: { color: COLORS.textDim, fontSize: 10, flex: 1 },
  scopeBanner: { borderWidth: 1, borderColor: COLORS.lineBright, borderRadius: 15, padding: 13, flexDirection: "row", alignItems: "center", gap: 11, backgroundColor: COLORS.panelRaised },
  scopeSignal: { width: 7, height: 42, borderRadius: 4 },
  scopeTarget: { color: COLORS.text, fontSize: 14, fontWeight: "700", marginTop: 3 },
  scopeMeta: { color: COLORS.textDim, fontSize: 10, marginTop: 3 },
  emptyState: { alignItems: "center", borderWidth: 1, borderStyle: "dashed", borderColor: COLORS.lineBright, borderRadius: 16, padding: 24, gap: 10, backgroundColor: COLORS.panel },
  emptyTitle: { color: COLORS.text, fontSize: 16, fontWeight: "700", textAlign: "center" },
  emptyBody: { color: COLORS.textMuted, fontSize: 12, lineHeight: 18, textAlign: "center", maxWidth: 290 },
  primaryButton: { borderRadius: 12, paddingHorizontal: 15, paddingVertical: 12, flexDirection: "row", alignItems: "center", justifyContent: "center", gap: 8 },
  primaryButtonText: { color: COLORS.ink, fontSize: 12, letterSpacing: 0.2, fontWeight: "800" },
  secondaryButton: { paddingHorizontal: 13, paddingVertical: 10, borderRadius: 10, borderColor: COLORS.lineBright, borderWidth: 1 },
  secondaryButtonText: { color: COLORS.emerald, fontSize: 12, fontWeight: "700" },
  field: { gap: 7 },
  input: { backgroundColor: COLORS.panel, borderColor: COLORS.line, borderWidth: 1, borderRadius: 11, color: COLORS.text, paddingHorizontal: 12, paddingVertical: 11, fontSize: 13 },
  inputMultiline: { minHeight: 84, textAlignVertical: "top" },
  divider: { height: 1, backgroundColor: COLORS.line },
  pressed: { opacity: 0.78, transform: [{ scale: 0.99 }] },
});

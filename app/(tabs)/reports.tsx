import MaterialIcons from "@expo/vector-icons/MaterialIcons";
import { router } from "expo-router";
import { Alert, Share, Text, View } from "react-native";
import { COLORS } from "@/lib/enigma/model";
import { loadCompanionConfig, runCompanionAdvanced } from "@/lib/enigma/companion";
import { useEnigma } from "@/lib/enigma/store";
import { EmptyState, PrimaryButton, ScreenShell, SectionTitle, StatusPill } from "@/components/enigma-ui";

export default function ReportsScreen() {
  const { reports, iocs, scope, addReport, jobs, audit } = useEnigma();

  const buildLocalExportPayload = () => ({
    schema: "enigma-x-local-assessment-export",
    schemaVersion: "1.6.0",
    generatedAt: new Date().toISOString(),
    evidenceWarning: "This export contains only locally recorded records. It does not contain scanner output unless separately imported and verified.",
    scope,
    indicators: iocs,
    localJobs: jobs,
    auditTrail: audit,
    reportDrafts: reports,
    implementationLimits: [
      "Some tools run through a separate authenticated Companion; this local export contains only records present in the app state.",
      "Local scope validation is a client-side control and is not tamper-proof.",
      "IOC reputation is not verified unless a named source and retrieval time are recorded.",
    ],
  });

  const performJsonShare = async () => {
    try {
      const payload = buildLocalExportPayload();
      await Share.share({ title: "ENIGMA X JSON export", message: JSON.stringify(payload, null, 2) });
    } catch (error) {
      Alert.alert("JSON share failed", error instanceof Error ? error.message : "The device share sheet could not be opened.");
    }
  };

  const shareJson = () => Alert.alert(
    "Share local JSON data?",
    "The export may contain target names, IOC values, authorization references, job history and audit details. Review the content before choosing a destination.",
    [
      { text: "Cancel", style: "cancel" },
      { text: "Continue", onPress: () => { void performJsonShare(); } },
    ],
  );

  const shareSignedJson = () => Alert.alert(
    "Sign and share JSON report?",
    "The full local export will be sent to your authenticated Companion for Ed25519 signing. Review it before sharing. The signedAt field uses the Companion host clock, not an independent timestamp.",
    [
      { text: "Cancel", style: "cancel" },
      { text: "Sign & Share", onPress: () => { void (async () => {
        try {
          const config = await loadCompanionConfig();
          if (!config) throw new Error("Connect and authenticate a Companion in Native Runtime settings first.");
          const signed = await runCompanionAdvanced(config, "reports/json-signed", { report: buildLocalExportPayload() });
          await Share.share({ title: "ENIGMA X signed JSON report", message: JSON.stringify(signed, null, 2) });
        } catch (error) {
          Alert.alert("Signed JSON failed", error instanceof Error ? error.message : "Companion signing or share failed.");
        }
      })(); } },
    ],
  );

  const createDraft = () => {
    if (scope.status !== "ACTIVE") {
      Alert.alert("Active scope required", `The current scope is ${scope.status.toLowerCase()}. Create or renew an assessment scope before starting an evidence-backed report.`);
      router.push("/scope");
      return;
    }
    addReport({ title: `${scope.project} / assessment brief`, kind: "LOCAL ASSESSMENT", status: "DRAFT" });
  };

  return (
    <ScreenShell>
      <View style={{ gap: 8 }}>
        <Text style={{ color: COLORS.text, fontSize: 28, fontWeight: "800", letterSpacing: -0.8 }}>Reports</Text>
        <Text style={{ color: COLORS.textMuted, fontSize: 13, lineHeight: 19 }}>A report is a record of collected evidence, not a container for guesses.</Text>
      </View>
      <View style={{ padding: 15, backgroundColor: COLORS.panelRaised, borderRadius: 16, borderWidth: 1, borderColor: COLORS.lineBright, gap: 13 }}>
        <SectionTitle eyebrow="REPORT ENGINE / LIMITED" title="Assessment brief" />
        <Text style={{ color: COLORS.textMuted, fontSize: 12, lineHeight: 18 }}>
          Create a local draft and share structured JSON. The authenticated Companion can sign JSON with Ed25519 and generate evidence-summary PDFs; Unicode PDF rendering uses a configured local renderer and system fonts. Raw evidence attachments are not embedded.
        </Text>
        <View style={{ flexDirection: "row", gap: 9 }}>
          <View style={{ flex: 1, borderWidth: 1, borderColor: COLORS.line, borderRadius: 12, padding: 11 }}>
            <Text style={{ color: COLORS.textDim, fontSize: 10, fontWeight: "800" }}>SCOPE</Text>
            <Text style={{ color: COLORS.text, fontSize: 13, fontWeight: "700", marginTop: 5 }} numberOfLines={1}>{scope.target}</Text>
          </View>
          <View style={{ flex: 1, borderWidth: 1, borderColor: COLORS.line, borderRadius: 12, padding: 11 }}>
            <Text style={{ color: COLORS.textDim, fontSize: 10, fontWeight: "800" }}>IOCS</Text>
            <Text style={{ color: COLORS.text, fontSize: 13, fontWeight: "700", marginTop: 5 }}>{iocs.length} local</Text>
          </View>
        </View>
        <PrimaryButton label="CREATE LOCAL DRAFT" icon="post-add" onPress={createDraft} />
        <PrimaryButton label="SHARE JSON EXPORT" icon="data-object" tone={COLORS.cyan} onPress={shareJson} />
        <PrimaryButton label="SIGN & SHARE JSON" icon="verified-user" tone={COLORS.emerald} onPress={shareSignedJson} />
      </View>
      <View style={{ gap: 11 }}>
        <SectionTitle eyebrow={`${reports.length} RECORDS`} title="Report history" />
        {reports.length === 0 ? (
          <EmptyState icon="description" title="No reports yet" body="Create a draft after adding an authorized assessment scope. Only real local records will appear here." action="SET UP SCOPE" onAction={() => router.push("/scope")} />
        ) : reports.map((report) => (
          <View key={report.id} style={{ padding: 14, backgroundColor: COLORS.panel, borderColor: COLORS.line, borderWidth: 1, borderRadius: 14, gap: 9 }}>
            <View style={{ flexDirection: "row", justifyContent: "space-between", gap: 12 }}>
              <View style={{ flex: 1 }}>
                <Text style={{ color: COLORS.text, fontSize: 14, fontWeight: "800" }}>{report.title}</Text>
                <Text style={{ color: COLORS.textDim, fontSize: 10, marginTop: 4 }}>{report.kind} / {report.createdAt}</Text>
              </View>
              <StatusPill status={report.status} compact />
            </View>
            <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
              <MaterialIcons name="lock-outline" size={14} color={COLORS.amber} />
              <Text style={{ color: COLORS.textDim, fontSize: 10 }}>JSON share is available; signed JSON uses the Companion Ed25519 key. PDF export is a separate evidence-summary workflow.</Text>
            </View>
          </View>
        ))}
      </View>
    </ScreenShell>
  );
}

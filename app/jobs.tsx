import MaterialIcons from "@expo/vector-icons/MaterialIcons";
import { router } from "expo-router";
import { useState } from "react";
import { Alert, Pressable, Text, View } from "react-native";
import { EmptyState, PrimaryButton, ScreenShell, SectionTitle, StatusPill } from "@/components/enigma-ui";
import { cancelCompanionJob, loadCompanionConfig } from "@/lib/enigma/companion";
import { COLORS } from "@/lib/enigma/model";
import { useEnigma } from "@/lib/enigma/store";

export default function JobsScreen() {
  const { jobs, stopAllJobs, scope, addAudit } = useEnigma();
  const [stopping, setStopping] = useState(false);
  const active = jobs.filter((job) => job.status === "QUEUED" || job.status === "RUNNING");

  const stop = () => Alert.alert(
    "Stop all jobs?",
    "Running companion processes with a recorded backend job ID will be cancelled, then local queued/running records will be marked cancelled.",
    [
      { text: "Cancel", style: "cancel" },
      {
        text: "Stop all",
        style: "destructive",
        onPress: () => {
          void (async () => {
            setStopping(true);
            let remoteCancelled = 0;
            let remoteFailed = 0;
            try {
              const config = await loadCompanionConfig();
              for (const job of active) {
                if (!job.backendJobId || !config) continue;
                try {
                  await cancelCompanionJob(config, job.backendJobId);
                  remoteCancelled += 1;
                } catch {
                  remoteFailed += 1;
                }
              }
              stopAllJobs();
              addAudit("STOP ALL REQUESTED", `${remoteCancelled} companion process(es) cancelled; ${remoteFailed} cancellation error(s)`, remoteFailed ? "warning" : "success");
            } finally {
              setStopping(false);
            }
          })();
        },
      },
    ],
  );

  return (
    <ScreenShell>
      <View style={{ flexDirection: "row", alignItems: "center", gap: 12 }}>
        <Pressable onPress={() => router.back()} hitSlop={12}><MaterialIcons name="arrow-back" size={22} color={COLORS.textMuted} /></Pressable>
        <View style={{ flex: 1, gap: 4 }}>
          <Text style={{ color: COLORS.text, fontSize: 27, fontWeight: "800" }}>Job manager</Text>
          <Text style={{ color: COLORS.textMuted, fontSize: 12 }}>Companion process history and local audit records.</Text>
        </View>
      </View>

      <View style={{ padding: 14, borderWidth: 1, borderColor: COLORS.lineBright, backgroundColor: COLORS.panelRaised, borderRadius: 14, gap: 9 }}>
        <View style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "center" }}>
          <Text style={{ color: COLORS.text, fontSize: 12, fontWeight: "800" }}>ACTIVE REQUESTS</Text>
          <Text style={{ color: active.length ? COLORS.amber : COLORS.emerald, fontSize: 19, fontWeight: "900" }}>{active.length}</Text>
        </View>
        <Text style={{ color: COLORS.textMuted, fontSize: 11, lineHeight: 17 }}>Scope: {scope.assessmentId || "none"}. Companion processes can be cancelled by their backend job ID while the companion is reachable.</Text>
        {active.length > 0 ? <PrimaryButton label={stopping ? "CANCELLING..." : "STOP ALL"} icon="stop" tone={COLORS.red} onPress={stop} disabled={stopping} /> : null}
        <PrimaryButton label="OPEN EXECUTION CONSOLE" icon="play-arrow" onPress={() => router.push("/tools")} />
      </View>

      <View style={{ gap: 11 }}>
        <SectionTitle eyebrow={`${jobs.length} LOCAL RECORDS`} title="Execution history" />
        {jobs.length === 0 ? <EmptyState icon="hourglass-empty" title="No jobs recorded" body="Run a fixed tool job or local static-analysis task from the Execution Console." /> : jobs.map((job) => (
          <View key={job.id} style={{ padding: 13, borderWidth: 1, borderColor: COLORS.line, backgroundColor: COLORS.panel, borderRadius: 14, gap: 8 }}>
            <View style={{ flexDirection: "row", alignItems: "center", gap: 9 }}>
              <MaterialIcons name={job.status === "CANCELLED" ? "cancel" : "work-history"} size={18} color={job.status === "CANCELLED" ? COLORS.amber : COLORS.cyan} />
              <View style={{ flex: 1 }}>
                <Text style={{ color: COLORS.text, fontSize: 13, fontWeight: "800" }}>{job.kind}</Text>
                <Text style={{ color: COLORS.textDim, fontSize: 10, marginTop: 3 }}>{job.target} / {job.requestedAt}</Text>
              </View>
              <StatusPill status={job.status} compact />
            </View>
            {job.resultSummary ? <Text style={{ color: COLORS.textMuted, fontSize: 10, lineHeight: 15 }}>{job.resultSummary}</Text> : null}
            {job.outputPath ? <Text selectable style={{ color: COLORS.emerald, fontSize: 10, lineHeight: 15 }}>OUTPUT: {job.outputPath}</Text> : null}
            {job.backendJobId ? <Text style={{ color: COLORS.textDim, fontSize: 9 }}>COMPANION JOB: {job.backendJobId}</Text> : null}
            {job.error ? <Text style={{ color: COLORS.amber, fontSize: 11 }}>{job.error}</Text> : null}
          </View>
        ))}
      </View>
    </ScreenShell>
  );
}

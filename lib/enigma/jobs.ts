import type { JobRecord } from "./model";

export function cancelActiveJobs(jobs: JobRecord[], completedAt = new Date().toISOString()): JobRecord[] {
  return jobs.map((job) => job.status === "QUEUED" || job.status === "RUNNING"
    ? { ...job, status: "CANCELLED", completedAt, error: "Stopped by user" }
    : job);
}

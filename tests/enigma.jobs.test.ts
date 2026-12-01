import { describe, expect, it } from "vitest";
import { cancelActiveJobs } from "../lib/enigma/jobs";

describe("job cancellation", () => {
  it("cancels queued and running jobs without changing terminal jobs", () => {
    const jobs = [
      { id: "1", kind: "recon", target: "example.com", scopeId: "S1", status: "QUEUED", requestedAt: "now" },
      { id: "2", kind: "research", target: "example.com", scopeId: "S1", status: "RUNNING", requestedAt: "now" },
      { id: "3", kind: "report", target: "example.com", scopeId: "S1", status: "COMPLETED", requestedAt: "now" },
    ] as Parameters<typeof cancelActiveJobs>[0];
    const cancelled = cancelActiveJobs(jobs, "done");
    expect(cancelled[0]).toMatchObject({ status: "CANCELLED", completedAt: "done", error: "Stopped by user" });
    expect(cancelled[1].status).toBe("CANCELLED");
    expect(cancelled[2]).toEqual(jobs[2]);
  });
});

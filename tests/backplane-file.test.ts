import { describe, expect, it, vi } from "vitest";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { FileExecutionBackplane } from "../src/core/backplane/execution-backplane.js";

describe("FileExecutionBackplane", () => {
  it("enqueues, claims, completes, and enforces inflight idempotency", async () => {
    const baseDir = mkdtempSync(join(tmpdir(), "oars-backplane-"));
    const queuePath = join(baseDir, "queue.json");
    try {
      const backplane = new FileExecutionBackplane(queuePath, { lockTimeoutSeconds: 1, maxAttempts: 1 });
      const job1 = await backplane.enqueue({ tenantId: "tenant_alpha", actionId: "act_1", requestId: "req_1" });
      const job2 = await backplane.enqueue({ tenantId: "tenant_alpha", actionId: "act_1", requestId: "req_1" });
      expect(job2.id).toBe(job1.id);

      const claimed = await backplane.claim("worker_a", 10);
      expect(claimed).toHaveLength(1);
      expect(claimed[0]!.id).toBe(job1.id);

      expect(await backplane.complete(claimed[0]!)).toBe(true);
      const after = await backplane.claim("worker_a", 10);
      expect(after).toHaveLength(0);
    } finally {
      rmSync(baseDir, { force: true, recursive: true });
    }
  });

  it("retries until maxAttempts and then dead-letters", async () => {
    const baseDir = mkdtempSync(join(tmpdir(), "oars-backplane-"));
    const queuePath = join(baseDir, "queue.json");
    try {
      const backplane = new FileExecutionBackplane(queuePath, { lockTimeoutSeconds: 1, maxAttempts: 2 });
      await backplane.enqueue({ tenantId: "tenant_alpha", actionId: "act_retry", requestId: "req_1" });

      const first = await backplane.claim("worker_a", 1);
      expect(first).toHaveLength(1);
      await backplane.fail(first[0]!, "boom", 0);

      const second = await backplane.claim("worker_a", 1);
      expect(second).toHaveLength(1);
      const updated = await backplane.fail(second[0]!, "boom2", 0);
      expect(updated?.status).toBe("dead");
    } finally {
      rmSync(baseDir, { force: true, recursive: true });
    }
  });

  it("renews the current attempt, fences a stale attempt and exhausts interrupted jobs", async () => {
    const baseDir = mkdtempSync(join(tmpdir(), "oars-backplane-"));
    const queuePath = join(baseDir, "queue.json");
    vi.useFakeTimers();
    try {
      const backplane = new FileExecutionBackplane(queuePath, { lockTimeoutSeconds: 1, maxAttempts: 2 });
      const action = { tenantId: "tenant_alpha", actionId: "act_lease", requestId: "req_1" };
      await backplane.enqueue(action);
      const [first] = await backplane.claim("stable-worker-id", 1);
      expect(first?.attemptCount).toBe(1);
      vi.advanceTimersByTime(600);
      expect(await backplane.renew(first!)).toBe(true);
      vi.advanceTimersByTime(600);
      expect(await backplane.claim("other-worker", 1)).toEqual([]);
      vi.advanceTimersByTime(401);
      const [second] = await backplane.claim("stable-worker-id", 1);
      expect(second?.attemptCount).toBe(2);
      expect(await backplane.complete(first!)).toBe(false);
      expect(await backplane.fail(first!, "stale failure", 0)).toBeNull();
      expect(await backplane.renew(first!)).toBe(false);
      vi.advanceTimersByTime(1000);
      expect(await backplane.complete(second!)).toBe(false);
      expect(await backplane.claim("other-worker", 1)).toEqual([]);
      const stored = JSON.parse(readFileSync(queuePath, "utf8"));
      expect(stored.jobs[0]).toMatchObject({ status: "dead", attemptCount: 2, lockedBy: null });
    } finally {
      vi.useRealTimers();
      rmSync(baseDir, { force: true, recursive: true });
    }
  });
});


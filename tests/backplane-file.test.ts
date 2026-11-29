import { describe, expect, it, vi } from "vitest";
import { execFile } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { promisify } from "node:util";
import { setTimeout as sleep } from "node:timers/promises";
import { FileExecutionBackplane, type ExecutionJobRecord } from "../src/core/backplane/execution-backplane.js";
import { withAsyncFileWriteLock } from "../src/lib/atomic-file.js";

const run = promisify(execFile);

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

  it("serializes enqueue and claim across independent processes", async () => {
    const baseDir = mkdtempSync(join(tmpdir(), "oars-backplane-processes-"));
    const queuePath = join(baseDir, "queue.json");
    const child = `
      import { FileExecutionBackplane } from './src/core/backplane/execution-backplane.ts';
      const [path, operation, actor, actionId] = process.argv.slice(1);
      const queue = new FileExecutionBackplane(path);
      const result = operation === 'enqueue'
        ? await queue.enqueue({ tenantId: actor, actionId, requestId: 'fixture' })
        : await queue.claim(actor, 1);
      console.log(JSON.stringify(result));
    `;
    async function execute<T>(operation: string, actor: string, actionId = ""): Promise<T> {
      const args = ["--import", "tsx", "--input-type=module", "-e", child, queuePath, operation, actor, actionId];
      const { stdout } = await run(process.execPath, args, { timeout: 5000 });
      return JSON.parse(stdout) as T;
    }
    try {
      const inserted = await Promise.all([
        execute<ExecutionJobRecord>("enqueue", "tenant-a", "same-action"),
        execute<ExecutionJobRecord>("enqueue", "tenant-a", "same-action"),
        execute<ExecutionJobRecord>("enqueue", "tenant-b", "other-action")
      ]);
      expect(inserted[0]?.id).toBe(inserted[1]?.id);
      expect(inserted[2]?.id).not.toBe(inserted[0]?.id);
      await expect(new FileExecutionBackplane(queuePath).enqueue({
        tenantId: "tenant-b", actionId: "same-action", requestId: "fixture"
      })).rejects.toThrow("Execution job does not match the submitting tenant.");
      const claimed = (await Promise.all(["worker-a", "worker-b", "worker-c"].map((worker) =>
        execute<ExecutionJobRecord[]>("claim", worker)
      ))).flat();
      expect(claimed.map(({ id }) => id).sort()).toEqual([...new Set(inserted.map(({ id }) => id))].sort());
      expect(claimed.every((job) => job.attemptCount === 1)).toBe(true);
    } finally {
      rmSync(baseDir, { force: true, recursive: true });
    }
  });

  it("preserves unreadable queue contents and fails closed on a retained writer lock", async () => {
    const baseDir = mkdtempSync(join(tmpdir(), "oars-backplane-locked-"));
    const queuePath = join(baseDir, "queue.json");
    const queue = new FileExecutionBackplane(queuePath);
    const action = { tenantId: "tenant-a", actionId: "fixture-action", requestId: "fixture" };
    try {
      writeFileSync(queuePath, "{invalid", "utf8");
      await expect(queue.enqueue(action)).rejects.toThrow("invalid JSON");
      expect(readFileSync(queuePath, "utf8")).toBe("{invalid");
      writeFileSync(queuePath, '{"jobs":[]}', "utf8");
      mkdirSync(`${queuePath}.lock`);
      const started = performance.now();
      await expect(queue.enqueue(action)).rejects.toThrow("Execution queue file is locked.");
      expect(performance.now() - started).toBeGreaterThanOrEqual(1_900);
      expect(existsSync(`${queuePath}.lock`)).toBe(true);
      expect(readFileSync(queuePath, "utf8")).toBe('{"jobs":[]}');
    } finally {
      rmSync(baseDir, { force: true, recursive: true });
    }
  });

  it("waits for an active owner beyond the old contention budget", async () => {
    const baseDir = mkdtempSync(join(tmpdir(), "oars-backplane-contention-"));
    const queuePath = join(baseDir, "queue.json");
    const lock = `${queuePath}.lock`;
    try {
      const queue = new FileExecutionBackplane(queuePath);
      const action = { tenantId: "fixture", actionId: "first-action", requestId: "fixture-request" };
      const expected = await queue.enqueue(action);
      const backup = readFileSync(queuePath);
      mkdirSync(lock);
      const release = sleep(250).then(() => rmdirSync(lock));
      try {
        await expect(queue.enqueue(action)).resolves.toEqual(expected);
      } finally {
        await release;
      }
      expect(readFileSync(queuePath)).toEqual(backup);
      expect(existsSync(lock)).toBe(false);
    } finally {
      rmSync(baseDir, { force: true, recursive: true });
    }
  });

  it("releases an acquisition that completes too late without mutating the queue", async () => {
    const baseDir = mkdtempSync(join(tmpdir(), "oars-backplane-late-lock-"));
    const queuePath = join(baseDir, "queue.json");
    const lock = `${queuePath}.lock`;
    const clock = vi.spyOn(performance, "now").mockImplementation(() => existsSync(lock) ? 301 : 0);
    const update = vi.fn();
    try {
      await expect(withAsyncFileWriteLock(queuePath, "Execution queue file", 300, update))
        .rejects.toThrow("Execution queue file is locked.");
      expect(update).not.toHaveBeenCalled();
      expect(existsSync(lock)).toBe(false);
    } finally {
      clock.mockRestore();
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


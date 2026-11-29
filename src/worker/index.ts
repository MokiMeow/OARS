import { createPlatformContext } from "../core/services/platform-context.js";
import { createId } from "../lib/id.js";
import { retryDelaySecondsFromEnv, type ExecutionJobRecord } from "../core/backplane/execution-backplane.js";

function parseIntWithMin(value: string | undefined, fallback: number, min: number): number {
  if (!value) return fallback;
  const parsed = Number.parseInt(value, 10);
  if (Number.isNaN(parsed) || parsed < min) return fallback;
  return parsed;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

const workerId = (process.env.OARS_WORKER_ID ?? createId("worker")).trim();
const pollIntervalMs = parseIntWithMin(process.env.OARS_BACKPLANE_POLL_INTERVAL_MS, 500, 50);
const claimLimit = parseIntWithMin(process.env.OARS_BACKPLANE_CLAIM_LIMIT, 5, 1);
const retryDelaySeconds = retryDelaySecondsFromEnv();

const context = createPlatformContext();

function requireBackplane(value: typeof context.executionBackplane) {
  if (!value) {
    throw new Error("Worker requires OARS_BACKPLANE_MODE=queue (execution backplane not configured).");
  }
  return value;
}
const backplane = requireBackplane(context.executionBackplane);

let isShuttingDown = false;

function requestShutdown(signal: string): void {
  if (isShuttingDown) {
    return;
  }
  isShuttingDown = true;
  console.log(`\n${signal} received. Worker will finish its claimed jobs before closing.`);
}

process.on("SIGTERM", () => requestShutdown("SIGTERM"));
process.on("SIGINT", () => requestShutdown("SIGINT"));

async function processBatch(jobs: ExecutionJobRecord[]): Promise<void> {
  const active = new Map(jobs.map((job) => [job.id, job]));
  let renewal: Promise<void> | undefined;
  const timer = setInterval(() => {
    if (renewal) return;
    renewal = Promise.all([...active.values()].map(async (job) => {
      try {
        if (!await backplane.renew(job)) active.delete(job.id);
      } catch (error) {
        console.error("Worker lease renewal error:", error);
      }
    })).then(() => undefined).finally(() => { renewal = undefined; });
  }, Math.max(100, Math.floor(backplane.leaseDurationMs / 3)));

  try {
    for (const job of jobs) {
      try {
        if (!active.has(job.id) || !await backplane.renew(job)) {
          console.warn(`Skipping job ${job.id}: ownership of its lease was lost.`);
          continue;
        }
        let failure: string | undefined;
        try {
          const result = await context.actionService.executeApprovedAction(job.actionId, job.requestId);
          if (result.state !== "executed") failure = result.error ?? `Action ended in state: ${result.state}`;
        } catch (error) {
          failure = error instanceof Error ? error.message : "Unknown worker error.";
        }
        const recorded = failure === undefined
          ? await backplane.complete(job)
          : Boolean(await backplane.fail(job, failure, retryDelaySeconds));
        if (!recorded) console.warn(`Outcome for job ${job.id} was rejected after its lease expired.`);
      } finally {
        active.delete(job.id);
      }
    }
  } finally {
    clearInterval(timer);
    await renewal;
  }
}

async function runLoop() {
  await context.store.ensureReady?.();
  if (isShuttingDown) return;
  console.log(`OARS worker ${workerId} started (poll=${pollIntervalMs}ms, claimLimit=${claimLimit}).`);

  while (!isShuttingDown) {
    try {
      const jobs = await backplane.claim(workerId, claimLimit);
      if (jobs.length === 0) {
        await sleep(pollIntervalMs);
        continue;
      }

      await processBatch(jobs);
    } catch (error) {
      console.error("Worker loop error:", error);
      await sleep(Math.min(5_000, pollIntervalMs * 2));
    }
  }
}

runLoop().finally(async () => {
  await Promise.all([backplane.close?.(), context.store.close?.()]);
}).catch((error) => {
  console.error("Worker failed:", error);
  process.exitCode = 1;
});

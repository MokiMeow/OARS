import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { withAsyncFileWriteLock, writeJsonAtomically } from "../../lib/atomic-file.js";
import { nowIso } from "../../lib/time.js";
import { createId } from "../../lib/id.js";
import type { Pool as PgPool } from "pg";

const require = createRequire(import.meta.url);
const { Pool } = require("pg") as { Pool: new (opts: { connectionString: string }) => PgPool };

export type ExecutionJobStatus = "pending" | "running" | "succeeded" | "failed" | "dead";

export interface ExecutionJobRecord {
  id: string;
  tenantId: string;
  actionId: string;
  requestId: string;
  status: ExecutionJobStatus;
  attemptCount: number;
  maxAttempts: number;
  availableAt: string;
  lockedAt: string | null;
  lockedBy: string | null;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ExecutionBackplane {
  readonly leaseDurationMs: number;
  close?(): Promise<void>;
  enqueue(action: { tenantId: string; actionId: string; requestId: string }): Promise<ExecutionJobRecord>;
  claim(workerId: string, limit: number): Promise<ExecutionJobRecord[]>;
  renew(lease: ExecutionLease): Promise<boolean>;
  complete(lease: ExecutionLease): Promise<boolean>;
  fail(lease: ExecutionLease, error: string, retryDelaySeconds: number): Promise<ExecutionJobRecord | null>;
}

export type ExecutionLease = Pick<ExecutionJobRecord, "id" | "lockedBy" | "attemptCount">;
const LEASE_EXPIRED = "Execution lease expired before an outcome was recorded.";
const FILE_QUEUE_LOCK_WAIT_MS = 2_000;

function safeParseInt(value: string | undefined, fallback: number, min: number): number {
  if (!value) return fallback;
  const parsed = Number.parseInt(value, 10);
  if (Number.isNaN(parsed) || parsed < min) return fallback;
  return parsed;
}

type NewJob = Pick<ExecutionJobRecord, "tenantId" | "actionId" | "requestId">;
type FileQueueState = { jobs: ExecutionJobRecord[] };

function createJob(action: NewJob, maxAttempts: number): ExecutionJobRecord {
  const now = nowIso();
  return {
    id: createId("job"),
    tenantId: action.tenantId,
    actionId: action.actionId,
    requestId: action.requestId,
    status: "pending",
    attemptCount: 0,
    maxAttempts,
    availableAt: now,
    lockedAt: null,
    lockedBy: null,
    lastError: null,
    createdAt: now,
    updatedAt: now
  };
}

function checkJobTenant(job: ExecutionJobRecord, action: NewJob): ExecutionJobRecord {
  if (job.tenantId !== action.tenantId) throw new Error("Execution job does not match the submitting tenant.");
  return job;
}

export class FileExecutionBackplane implements ExecutionBackplane {
  private readonly lockTimeoutSeconds: number;
  private readonly maxAttempts: number;

  constructor(
    readonly filePath: string,
    options?: { lockTimeoutSeconds?: number | undefined; maxAttempts?: number | undefined }
  ) {
    this.lockTimeoutSeconds = options?.lockTimeoutSeconds ?? 60;
    this.maxAttempts = options?.maxAttempts ?? 1;
  }

  get leaseDurationMs(): number {
    return this.lockTimeoutSeconds * 1000;
  }

  async enqueue(action: NewJob): Promise<ExecutionJobRecord> {
    return this.withState((state) => {
      const existing = state.jobs.find((job) => job.actionId === action.actionId &&
        (job.status === "pending" || job.status === "running"));
      if (existing) return checkJobTenant(existing, action);
      const job = createJob(action, this.maxAttempts);
      state.jobs.push(job);
      this.save(state);
      return job;
    });
  }

  async claim(workerId: string, limit: number): Promise<ExecutionJobRecord[]> {
    return this.withState((state) => this.claimPending(state, workerId, limit));
  }

  private claimPending(state: FileQueueState, workerId: string, limit: number): ExecutionJobRecord[] {
    const now = Date.now();
    const lockCutoff = now - this.leaseDurationMs;
    let expired = false;

    for (const job of state.jobs) {
      if (job.status === "running" && job.lockedAt) {
        const lockedMs = Date.parse(job.lockedAt);
        if (!Number.isNaN(lockedMs) && lockedMs <= lockCutoff) {
          job.status = job.attemptCount >= job.maxAttempts ? "dead" : "pending";
          job.lastError = LEASE_EXPIRED;
          job.lockedAt = null;
          job.lockedBy = null;
          job.updatedAt = nowIso();
          expired = true;
        }
      }
    }

    const eligible = state.jobs
      .filter((job) => job.status === "pending" && job.attemptCount < job.maxAttempts)
      .filter((job) => Date.parse(job.availableAt) <= now)
      .sort((a, b) => a.availableAt.localeCompare(b.availableAt));

    const claimed: ExecutionJobRecord[] = [];
    for (const job of eligible) {
      if (claimed.length >= Math.max(1, limit)) break;
      job.status = "running";
      job.attemptCount += 1;
      job.lockedAt = nowIso();
      job.lockedBy = workerId;
      job.updatedAt = nowIso();
      claimed.push(job);
    }

    if (expired || claimed.length > 0) {
      this.save(state);
    }
    return claimed;
  }

  private findOwnedJob(state: FileQueueState, lease: ExecutionLease): ExecutionJobRecord | undefined {
    const cutoff = Date.now() - this.leaseDurationMs;
    return state.jobs.find((job) => job.id === lease.id && job.status === "running" &&
      job.lockedBy !== null && job.lockedBy === lease.lockedBy && job.attemptCount === lease.attemptCount &&
      job.lockedAt !== null && Date.parse(job.lockedAt) > cutoff);
  }

  async renew(lease: ExecutionLease): Promise<boolean> {
    return this.withState((state) => {
      const job = this.findOwnedJob(state, lease);
      if (!job) return false;
      job.lockedAt = job.updatedAt = nowIso();
      this.save(state);
      return true;
    });
  }

  async complete(lease: ExecutionLease): Promise<boolean> {
    return this.withState((state) => {
      const job = this.findOwnedJob(state, lease);
      if (!job) return false;
      job.status = "succeeded";
      job.lockedAt = null;
      job.lockedBy = null;
      job.updatedAt = nowIso();
      this.save(state);
      return true;
    });
  }

  async fail(lease: ExecutionLease, error: string, retryDelaySeconds: number): Promise<ExecutionJobRecord | null> {
    return this.withState((state) => {
      const job = this.findOwnedJob(state, lease);
      if (!job) return null;
      job.lastError = error;
      job.lockedAt = null;
      job.lockedBy = null;
      job.updatedAt = nowIso();

      if (job.attemptCount >= job.maxAttempts) {
        job.status = "dead";
      } else {
        job.status = "pending";
        job.availableAt = new Date(Date.now() + Math.max(0, retryDelaySeconds) * 1000).toISOString();
      }

      this.save(state);
      return job;
    });
  }

  private load(): FileQueueState {
    let raw: string;
    try {
      raw = readFileSync(this.filePath, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return { jobs: [] };
      throw error;
    }
    let state: Partial<FileQueueState> | null;
    try {
      state = JSON.parse(raw) as Partial<FileQueueState> | null;
    } catch {
      throw new Error("Execution queue file contains invalid JSON.");
    }
    if (!Array.isArray(state?.jobs)) throw new Error("Execution queue file must contain a jobs array.");
    return { jobs: state.jobs };
  }

  private save(state: FileQueueState): void {
    writeJsonAtomically(this.filePath, state);
  }

  private withState<T>(update: (state: FileQueueState) => T): Promise<T> {
    return withAsyncFileWriteLock(this.filePath, "Execution queue file", FILE_QUEUE_LOCK_WAIT_MS, () => update(this.load()));
  }
}

type PgRow<T> = { data: T };
const ACTIVE_LEASE = "id=$1 AND status='running' AND locked_by=$2 AND attempt_count=$3 AND locked_at > NOW() - ($4::int * INTERVAL '1 second')";

export class PostgresExecutionBackplane implements ExecutionBackplane {
  private readonly pool: PgPool;
  private readonly lockTimeoutSeconds: number;
  private readonly maxAttempts: number;

  constructor(
    connectionString: string,
    options?: { lockTimeoutSeconds?: number | undefined; maxAttempts?: number | undefined }
  ) {
    this.pool = new Pool({ connectionString });
    this.pool.on("error", () => {
      console.warn("PostgreSQL execution backplane lost an idle connection.");
    });
    this.lockTimeoutSeconds = options?.lockTimeoutSeconds ?? 60;
    this.maxAttempts = options?.maxAttempts ?? 1;
  }

  async close(): Promise<void> {
    await this.pool.end();
  }

  async enqueue(action: NewJob): Promise<ExecutionJobRecord> {
    const client = await this.pool.connect();
    try {
      // Resolve an existing active job after acquiring the lock so this query
      // sees the committed write of any preceding enqueuer for this action.
      await client.query("BEGIN ISOLATION LEVEL READ COMMITTED");
      const scope = JSON.stringify(["oars.execution.enqueue", action.actionId]);
      await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [scope]);
      const inflight = await client.query<PgRow<ExecutionJobRecord>>(
        `SELECT data FROM oars_execution_jobs WHERE action_id=$1
         AND status IN ('pending','running') ORDER BY created_at ASC, id ASC LIMIT 1`,
        [action.actionId]
      );
      const existing = inflight.rows[0]?.data;
      if (existing) {
        checkJobTenant(existing, action);
        await client.query("COMMIT");
        return existing;
      }

      const job = createJob(action, this.maxAttempts);
      await client.query(
        `INSERT INTO oars_execution_jobs (id, tenant_id, action_id, request_id, status, attempt_count, max_attempts, available_at, locked_at, locked_by, last_error, created_at, updated_at, data)
         VALUES ($1,$2,$3,$4,'pending',0,$5,$6,NULL,NULL,NULL,$6,$6,$7::jsonb)`,
        [job.id, job.tenantId, job.actionId, job.requestId, job.maxAttempts, new Date(job.createdAt), JSON.stringify(job)]
      );
      await client.query("COMMIT");
      return job;
    } catch (error) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  }

  get leaseDurationMs(): number {
    return this.lockTimeoutSeconds * 1000;
  }

  async claim(workerId: string, limit: number): Promise<ExecutionJobRecord[]> {
    const safeLimit = Math.min(50, Math.max(1, Math.floor(limit)));
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query(
        `WITH exhausted AS (
           SELECT id FROM oars_execution_jobs
           WHERE status='running' AND locked_at <= NOW() - ($1::int * INTERVAL '1 second')
             AND attempt_count >= max_attempts
           ORDER BY locked_at ASC
           LIMIT $2 FOR UPDATE SKIP LOCKED
         )
         UPDATE oars_execution_jobs j
         SET status='dead', locked_at=NULL, locked_by=NULL, last_error=$3, updated_at=NOW(),
             data=j.data || jsonb_build_object('status','dead','lockedAt',NULL,'lockedBy',NULL,'lastError',$3::text,'updatedAt',NOW()::text)
         FROM exhausted WHERE j.id=exhausted.id`,
        [this.lockTimeoutSeconds, safeLimit, LEASE_EXPIRED]
      );
      const result = await client.query<PgRow<ExecutionJobRecord>>(
        `WITH candidate AS (
           SELECT id FROM oars_execution_jobs
           WHERE attempt_count < max_attempts AND (
             (status='pending' AND available_at <= NOW())
             OR (status='running' AND locked_at <= NOW() - ($1::int * INTERVAL '1 second'))
           )
           ORDER BY available_at ASC, created_at ASC
           LIMIT $2 FOR UPDATE SKIP LOCKED
         )
         UPDATE oars_execution_jobs j
         SET status='running', attempt_count=j.attempt_count + 1,
             locked_at=NOW(), locked_by=$3, updated_at=NOW(),
             data=j.data || jsonb_build_object(
               'status','running','attemptCount',j.attempt_count+1,
               'lockedAt',NOW()::text,'lockedBy',$3::text,'updatedAt',NOW()::text
             )
         FROM candidate WHERE j.id=candidate.id
         RETURNING j.data`,
        [this.lockTimeoutSeconds, safeLimit, workerId]
      );
      await client.query("COMMIT");
      return result.rows.map((row) => row.data);
    } catch (error) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  }

  private leaseParameters(lease: ExecutionLease) {
    return [lease.id, lease.lockedBy, lease.attemptCount, this.lockTimeoutSeconds];
  }

  async renew(lease: ExecutionLease): Promise<boolean> {
    const result = await this.pool.query(
      `UPDATE oars_execution_jobs
       SET locked_at=NOW(), updated_at=NOW(),
           data=data || jsonb_build_object('lockedAt', NOW()::text, 'updatedAt', NOW()::text)
       WHERE ${ACTIVE_LEASE}`,
      this.leaseParameters(lease)
    );
    return result.rowCount === 1;
  }

  async complete(lease: ExecutionLease): Promise<boolean> {
    const result = await this.pool.query(
      `UPDATE oars_execution_jobs
       SET status='succeeded', locked_at=NULL, locked_by=NULL, updated_at=NOW(),
           data=data || jsonb_build_object('status','succeeded','lockedAt',NULL,'lockedBy',NULL,'updatedAt',NOW()::text)
       WHERE ${ACTIVE_LEASE}`,
      this.leaseParameters(lease)
    );
    return result.rowCount === 1;
  }

  async fail(lease: ExecutionLease, error: string, retryDelaySeconds: number): Promise<ExecutionJobRecord | null> {
    const delaySeconds = Math.max(0, Math.floor(retryDelaySeconds));
    const result = await this.pool.query<PgRow<ExecutionJobRecord>>(
      `UPDATE oars_execution_jobs
       SET status = CASE WHEN attempt_count >= max_attempts THEN 'dead' ELSE 'pending' END,
           available_at = CASE WHEN attempt_count >= max_attempts THEN available_at ELSE NOW() + ($5::int * INTERVAL '1 second') END,
           locked_at=NULL, locked_by=NULL, last_error=$6, updated_at=NOW(),
           data=data || jsonb_build_object(
             'status', CASE WHEN attempt_count >= max_attempts THEN 'dead' ELSE 'pending' END,
             'availableAt', CASE WHEN attempt_count >= max_attempts THEN available_at ELSE NOW() + ($5::int * INTERVAL '1 second') END,
             'lockedAt', NULL, 'lockedBy', NULL, 'lastError', $6::text, 'updatedAt', NOW()::text
           )
       WHERE ${ACTIVE_LEASE}
       RETURNING data`,
      [...this.leaseParameters(lease), delaySeconds, error]
    );
    return result.rows[0]?.data ?? null;
  }
}

export function createExecutionBackplaneFromEnv(input?: {
  postgresUrl?: string | undefined;
  dataDir?: string | undefined;
}): ExecutionBackplane | null {
  const mode = (process.env.OARS_BACKPLANE_MODE ?? "inline").trim().toLowerCase();
  if (mode !== "queue") {
    return null;
  }

  const lockTimeoutSeconds = safeParseInt(process.env.OARS_BACKPLANE_LOCK_TIMEOUT_SECONDS, 60, 5);
  const maxAttempts = safeParseInt(process.env.OARS_BACKPLANE_MAX_ATTEMPTS, 1, 1);
  const driver = (process.env.OARS_BACKPLANE_DRIVER ?? "postgres").trim().toLowerCase();
  if (driver === "file") {
    const dataDir = input?.dataDir ?? "data";
    const filePath = process.env.OARS_BACKPLANE_FILE_PATH ?? join(dataDir, "execution-queue.json");
    return new FileExecutionBackplane(filePath, { lockTimeoutSeconds, maxAttempts });
  }

  const postgresUrl = input?.postgresUrl ?? process.env.OARS_POSTGRES_URL ?? process.env.DATABASE_URL;
  if (!postgresUrl) {
    throw new Error("OARS_BACKPLANE_MODE=queue requires OARS_POSTGRES_URL (or DATABASE_URL).");
  }
  return new PostgresExecutionBackplane(postgresUrl, { lockTimeoutSeconds, maxAttempts });
}

export function retryDelaySecondsFromEnv(): number {
  return safeParseInt(process.env.OARS_BACKPLANE_RETRY_DELAY_SECONDS, 15, 0);
}


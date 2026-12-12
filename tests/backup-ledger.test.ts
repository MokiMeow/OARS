import { describe, expect, it, afterEach, vi } from "vitest";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createId } from "../src/lib/id.js";
import { ImmutableLedgerService } from "../src/core/services/immutable-ledger-service.js";
import { BackupRecoveryService } from "../src/core/services/backup-recovery-service.js";
import { createPlatformContext } from "../src/core/services/platform-context.js";
import type { ActionReceipt, SecurityEventRecord } from "../src/core/types/domain.js";

const testDataDir = mkdtempSync(join(tmpdir(), "oars-backup-ledger-"));

function ensureDir(dir: string) {
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }
}

function cleanDir(dir: string) {
  if (existsSync(dir)) {
    rmSync(dir, { recursive: true, force: true });
  }
}

function makeSecurityEvent(tenantId: string): SecurityEventRecord {
  return {
    id: createId("evt"),
    tenantId,
    source: "admin",
    eventType: "test.event",
    occurredAt: new Date().toISOString(),
    payload: { test: true }
  };
}

describe("ImmutableLedgerService", () => {
  afterEach(() => {
    cleanDir(testDataDir);
  });

  it("appends security events and maintains chain", () => {
    ensureDir(testDataDir);
    const ledgerPath = join(testDataDir, `ledger-${createId("t")}.ndjson`);
    const ledger = new ImmutableLedgerService(ledgerPath);

    ledger.appendSecurityEvent(makeSecurityEvent("tenant_alpha"));
    ledger.appendSecurityEvent(makeSecurityEvent("tenant_alpha"));

    const s = ledger.status();
    expect(s.totalEntries).toBe(2);
  });

  it("verifies integrity of valid chain", () => {
    ensureDir(testDataDir);
    const ledgerPath = join(testDataDir, `ledger-${createId("t")}.ndjson`);
    const ledger = new ImmutableLedgerService(ledgerPath);

    ledger.appendSecurityEvent(makeSecurityEvent("tenant_alpha"));
    ledger.appendSecurityEvent(makeSecurityEvent("tenant_alpha"));

    const verification = ledger.verifyIntegrity();
    expect(verification.isValid).toBe(true);
    expect(verification.checkedEntries).toBe(2);
    expect(verification.errors.length).toBe(0);
  });

  it("detects tampered entries on startup", () => {
    ensureDir(testDataDir);
    const ledgerPath = join(testDataDir, `ledger-${createId("t")}.ndjson`);
    const ledger = new ImmutableLedgerService(ledgerPath);

    ledger.appendSecurityEvent(makeSecurityEvent("tenant_alpha"));
    ledger.appendSecurityEvent(makeSecurityEvent("tenant_alpha"));

    // Tamper with the ledger file
    const { readFileSync: readFs } = require("node:fs") as typeof import("node:fs");
    const content = readFs(ledgerPath, "utf8");
    const lines = content.trim().split("\n");
    if (lines.length >= 2 && lines[1]) {
      const entry = JSON.parse(lines[1]) as Record<string, unknown>;
      entry.payloadHash = "tampered_hash_value";
      lines[1] = JSON.stringify(entry);
      writeFileSync(ledgerPath, lines.join("\n") + "\n", "utf8");
    }

    // Tampered ledger should throw on startup verification
    expect(() => new ImmutableLedgerService(ledgerPath)).toThrow("verification failed");
  });

  it("lists entries filtered by tenant", () => {
    ensureDir(testDataDir);
    const ledgerPath = join(testDataDir, `ledger-${createId("t")}.ndjson`);
    const ledger = new ImmutableLedgerService(ledgerPath);

    ledger.appendSecurityEvent(makeSecurityEvent("tenant_alpha"));
    ledger.appendSecurityEvent(makeSecurityEvent("tenant_bravo"));
    ledger.appendSecurityEvent(makeSecurityEvent("tenant_alpha"));

    const result = ledger.listEntriesByTenant("tenant_alpha", 100);
    expect(result.items.length).toBe(2);
  });

  it("detects tampering with prototype-named keys in nested event payloads", () => {
    ensureDir(testDataDir);
    const ledgerPath = join(testDataDir, `ledger-${createId("t")}.ndjson`);
    const ledger = new ImmutableLedgerService(ledgerPath);
    const event = makeSecurityEvent("tenant_alpha");
    event.payload = JSON.parse('{"details":{"__proto__":{"amount":1},"status":"approved"}}');
    ledger.appendSecurityEvent(event);
    expect(new ImmutableLedgerService(ledgerPath).verifyIntegrity().isValid).toBe(true);

    const entry = JSON.parse(readFileSync(ledgerPath, "utf8").trim());
    entry.payload.payload.details.__proto__.amount = 999;
    writeFileSync(ledgerPath, `${JSON.stringify(entry)}\n`, "utf8");

    expect(ledger.verifyIntegrity().isValid).toBe(false);
    expect(() => new ImmutableLedgerService(ledgerPath)).toThrow("Payload hash mismatch");
  });
});

describe("BackupRecoveryService", () => {
  afterEach(() => {
    cleanDir(testDataDir);
  });

  it("creates a backup and lists it in catalog", async () => {
    ensureDir(testDataDir);
    const suffix = createId("bak");
    const ctx = createPlatformContext({
      dataFilePath: join(testDataDir, `${suffix}-state.json`),
      keyFilePath: join(testDataDir, `${suffix}-keys.json`),
      ledgerFilePath: join(testDataDir, `${suffix}-ledger.ndjson`),
      vaultFilePath: join(testDataDir, `${suffix}-vault.json`),
      backupRootPath: join(testDataDir, `backups-${suffix}`),
      drillReportsPath: join(testDataDir, `drills-${suffix}`),
      drillWorkspacePath: join(testDataDir, `drill-ws-${suffix}`)
    });

    const backup = ctx.backupRecoveryService.createBackup("test_user", "test_backup");
    expect(backup.reason).toBe("test_backup");
    expect(backup.files.length).toBeGreaterThan(0);

    const catalog = ctx.backupRecoveryService.listBackups(10);
    expect(catalog.length).toBe(1);
    expect(catalog[0]?.backupId).toBe(backup.backupId);
  });

  it.each([0, 131072, 262161])("round-trips %i bytes across checksum boundaries", (size) => {
    ensureDir(testDataDir);
    const path = join(testDataDir, "record.bin");
    const bytes = Buffer.alloc(size, 0xa5);
    if (size) bytes[size - 1] = 0xff;
    writeFileSync(path, bytes);
    const recovery = new BackupRecoveryService({
      backupRootPath: join(testDataDir, "backups"), managedFiles: [{ id: "record", path }]
    });
    const backup = recovery.createBackup("operator");
    expect(backup.files[0]?.sha256).toBe(createHash("sha256").update(bytes).digest("hex"));
    writeFileSync(path, "current");
    recovery.restoreBackup(backup.backupId, "operator", undefined, { createPreRestoreSnapshot: false });
    expect(readFileSync(path).equals(bytes)).toBe(true);
  });

  it("leaves the previous archive intact and no partial files when a later copy fails", () => {
    ensureDir(testDataDir);
    const backupRootPath = join(testDataDir, "backups");
    const path = join(testDataDir, "record.bin");
    writeFileSync(path, "first");
    const second = join(testDataDir, "other");
    const recovery = new BackupRecoveryService({
      backupRootPath, managedFiles: [{ id: "record", path }, { id: "other", path: second }]
    });
    const backup = recovery.createBackup("operator");
    mkdirSync(second);
    expect(() => recovery.createBackup("operator")).toThrow();
    expect(readdirSync(backupRootPath)).toEqual([backup.backupId]);
    expect(recovery.listBackups()[0]?.manifestHash).toBe(backup.manifestHash);
  });

  it("rejects a changed final chunk before creating a snapshot or replacing active data", () => {
    ensureDir(testDataDir);
    const path = join(testDataDir, "record.bin");
    const bytes = Buffer.alloc(262161);
    writeFileSync(path, bytes);
    const recovery = new BackupRecoveryService({
      backupRootPath: join(testDataDir, "backups"), managedFiles: [{ id: "record", path }]
    });
    const backup = recovery.createBackup("operator");
    bytes[bytes.length - 1] = 1;
    writeFileSync(join(backup.backupPath, backup.files[0]!.relativePath!), bytes);
    writeFileSync(path, "current");
    expect(() => recovery.restoreBackup(backup.backupId, "operator")).toThrow("checksum mismatch");
    expect(readFileSync(path, "utf8")).toBe("current");
    expect(recovery.listBackups()).toHaveLength(1);
  });

  it("discards staged bytes when the artifact changes after preflight", () => {
    ensureDir(testDataDir);
    const path = join(testDataDir, "record.bin");
    writeFileSync(path, Buffer.alloc(131073));
    const recovery = new BackupRecoveryService({
      backupRootPath: join(testDataDir, "backups"), managedFiles: [{ id: "record", path }]
    });
    const backup = recovery.createBackup("operator");
    writeFileSync(path, "current");
    const snapshot = recovery.createBackup.bind(recovery);
    vi.spyOn(recovery, "createBackup").mockImplementationOnce((actor, reason) => {
      const result = snapshot(actor, reason);
      writeFileSync(join(backup.backupPath, backup.files[0]!.relativePath!), "truncated");
      return result;
    });
    expect(() => recovery.restoreBackup(backup.backupId, "operator")).toThrow("checksum mismatch");
    expect(readFileSync(path, "utf8")).toBe("current");
    expect(readdirSync(testDataDir).sort()).toEqual(["backups", "record.bin"]);
  });

  it("keeps all live files and pending prunes when the last artifact changes after preflight", () => {
    ensureDir(testDataDir);
    const managedFiles = ["first", "optional", "last"].map((id) => ({
      id, path: join(testDataDir, id + ".bin")
    }));
    const recovery = new BackupRecoveryService({
      backupRootPath: join(testDataDir, "backups"), managedFiles
    });
    writeFileSync(managedFiles[0]!.path, "saved first");
    writeFileSync(managedFiles[2]!.path, Buffer.alloc(131073, 7));
    const archive = recovery.createBackup("operator");
    for (const { id, path } of managedFiles) writeFileSync(path, "live " + id);
    const last = join(archive.backupPath, archive.files[2]!.relativePath!);
    const snapshot = recovery.createBackup.bind(recovery);
    vi.spyOn(recovery, "createBackup").mockImplementationOnce((actor, reason) => {
      const result = snapshot(actor, reason);
      const changed = readFileSync(last);
      changed[changed.length - 1] = 8;
      writeFileSync(last, changed);
      return result;
    });
    const restore = () => recovery.restoreBackup(archive.backupId, "operator", undefined, { pruneMissingFiles: true });
    expect(restore).toThrow("checksum mismatch for file last");
    for (const { id, path } of managedFiles) expect(readFileSync(path, "utf8")).toBe("live " + id);
    expect(readdirSync(testDataDir).sort()).toEqual(["backups", "first.bin", "last.bin", "optional.bin"]);
    expect(recovery.listBackups()).toHaveLength(2);

    writeFileSync(last, Buffer.alloc(131073, 7));
    const result = restore();
    expect(result.restoredFileIds).toEqual(["first", "last"]);
    expect(result.deletedMissingFileIds).toEqual(["optional"]);
    expect(readFileSync(managedFiles[0]!.path, "utf8")).toBe("saved first");
    expect(readFileSync(managedFiles[2]!.path)).toEqual(Buffer.alloc(131073, 7));
    expect(existsSync(managedFiles[1]!.path)).toBe(false);
  });

  it("leaves the first destination intact when staging a later file is impossible", () => {
    ensureDir(testDataDir);
    const first = join(testDataDir, "first.txt");
    const last = join(testDataDir, "last.txt");
    const backupRootPath = join(testDataDir, "backups");
    const managedFiles = [{ id: "first", path: first }, { id: "last", path: last }];
    const recovery = new BackupRecoveryService({ backupRootPath, managedFiles });
    writeFileSync(first, "saved first");
    writeFileSync(last, "saved last");
    const archive = recovery.createBackup("operator");
    writeFileSync(first, "live");
    const attempt = (path: string) => new BackupRecoveryService({
      backupRootPath, managedFiles: [managedFiles[0]!, { id: "last", path }]
    }).restoreBackup(archive.backupId, "operator", undefined, { createPreRestoreSnapshot: false });

    // A regular file cannot contain the temporary copy.
    expect(() => attempt(join(last, "child.txt"))).toThrow();
    expect(readFileSync(first, "utf8")).toBe("live");
    expect(readdirSync(testDataDir).sort()).toEqual(["backups", "first.txt", "last.txt"]);
    expect(() => attempt(first)).toThrow("same restore destination");
    expect(() => attempt(testDataDir)).toThrow("directory");
    expect(readFileSync(first, "utf8")).toBe("live");
    const missing = join(testDataDir, "absent");
    const nested = new BackupRecoveryService({
      backupRootPath, managedFiles: [{ id: "first", path: missing }, { id: "last", path: join(missing, "child.txt") }]
    });
    expect(() => nested.restoreBackup(archive.backupId, "operator")).toThrow("cannot contain");
    expect(existsSync(missing)).toBe(false);
    expect(nested.listBackups()).toHaveLength(1);
  });

  it("restores exact artifact bytes to the current configured paths", () => {
    ensureDir(testDataDir);
    const backupRootPath = join(testDataDir, "backups");
    const donor = join(testDataDir, "original metadata.bin");
    const destination = join(testDataDir, "rehearsal metadata.bin");
    const donorNotes = join(testDataDir, "original notes.txt");
    const destinationNotes = join(testDataDir, "rehearsal notes.txt");
    const sampleBytes = Buffer.from([0x42, 0x4d, 0x01, 0x02, 0x00, 0xc8, 0xfa]);
    writeFileSync(donor, sampleBytes);
    const source = new BackupRecoveryService({
      backupRootPath, managedFiles: [
        { id: "metadata", path: donor, required: true }, { id: "notes", path: donorNotes }
      ]
    });
    const archive = source.createBackup("fixture_operator");
    expect(archive.files[0]).toMatchObject({
      sizeBytes: sampleBytes.length,
      sha256: createHash("sha256").update(sampleBytes).digest("hex")
    });

    writeFileSync(donor, "Donor advanced after the checkpoint");
    writeFileSync(destination, "Rehearsal target before restore");
    writeFileSync(donorNotes, "Donor added notes after the checkpoint");
    writeFileSync(destinationNotes, "Rehearsal notes marked for pruning");
    const rehearsal = new BackupRecoveryService({
      backupRootPath, managedFiles: [
        { id: "metadata", path: destination, required: true }, { id: "notes", path: destinationNotes }
      ]
    });
    const result = rehearsal.restoreBackup(archive.backupId, "fixture_operator", undefined, { pruneMissingFiles: true });
    expect(result.restoredFileIds).toEqual(["metadata"]);
    expect(result.deletedMissingFileIds).toEqual(["notes"]);
    expect(readFileSync(destination)).toEqual(sampleBytes);
    expect(readFileSync(donor, "utf8")).toBe("Donor advanced after the checkpoint");
    expect(existsSync(destinationNotes)).toBe(false);
    expect(readFileSync(donorNotes, "utf8")).toBe("Donor added notes after the checkpoint");
  });

  it("preserves all active files when a later archive artifact is missing", () => {
    ensureDir(testDataDir);
    const backupRootPath = join(testDataDir, "backups");
    const state = join(testDataDir, "state.json");
    const summary = join(testDataDir, "summary.json");
    writeFileSync(state, '{"version":1}');
    writeFileSync(summary, '{"entries":1}');
    const recovery = new BackupRecoveryService({
      backupRootPath,
      managedFiles: [{ id: "state", path: state }, { id: "summary", path: summary }]
    });
    const backup = recovery.createBackup("fixture_operator");
    const summaryArtifact = backup.files.find((entry) => entry.id === "summary")?.relativePath;
    expect(summaryArtifact).toBeTruthy();
    rmSync(join(backupRootPath, backup.backupId, summaryArtifact!));

    writeFileSync(state, '{"version":2}');
    writeFileSync(summary, '{"entries":2}');
    expect(() => recovery.restoreBackup(backup.backupId, "fixture_operator"))
      .toThrow("Backup artifact missing or unreadable for file summary");
    expect(readFileSync(state, "utf8")).toBe('{"version":2}');
    expect(readFileSync(summary, "utf8")).toBe('{"entries":2}');
    expect(recovery.listBackups()).toHaveLength(1);
  });

  it("restores the file queue and distinguishes empty and legacy inventories", async () => {
    ensureDir(testDataDir);
    const backupRootPath = join(testDataDir, "backups");
    const donorState = join(testDataDir, "donor-state.json");
    const donorQueue = join(testDataDir, "donor-jobs.json");
    const targetState = join(testDataDir, "target-state.json");
    const targetQueue = join(testDataDir, "target-jobs.json");
    const donorSnapshot = '{"actions":[]}';
    const targetSnapshot = '{"policies":[]}';
    function context(state: string, queue: string, mode: "inline" | "queue") {
      vi.stubEnv("OARS_BACKPLANE_MODE", mode);
      vi.stubEnv("OARS_BACKPLANE_DRIVER", "file");
      vi.stubEnv("OARS_BACKPLANE_FILE_PATH", queue);
      return createPlatformContext({
        storeMode: "file",
        dataFilePath: state,
        backupRootPath,
        keyFilePath: join(testDataDir, "fixture-keys.json"),
        ledgerFilePath: join(testDataDir, "fixture-ledger.ndjson"),
        vaultFilePath: join(testDataDir, "fixture-vault.json"),
        siemOptions: { autoStartRetry: false, queueFilePath: join(testDataDir, "fixture-siem.json") }
      });
    }

    try {
      writeFileSync(donorState, donorSnapshot);
      writeFileSync(targetState, targetSnapshot);
      const legacy = context(donorState, donorQueue, "inline").backupRecoveryService.createBackup("fixture");
      const donor = context(donorState, donorQueue, "queue");
      const empty = donor.backupRecoveryService.createBackup("fixture");
      expect(empty.files.find((file) => file.id === "execution_queue")).toMatchObject({ exists: false });
      expect(empty.missingRequiredFileIds).toEqual([]);

      const originalJob = await donor.executionBackplane!.enqueue({ tenantId: "fixture", actionId: "original", requestId: "original" });
      const originalQueue = readFileSync(donorQueue);
      const archived = donor.backupRecoveryService.createBackup("fixture");
      expect(archived.files.find((file) => file.id === "execution_queue")).toMatchObject({ sourcePath: donorQueue, exists: true });

      const target = context(targetState, targetQueue, "queue");
      await target.executionBackplane!.enqueue({ tenantId: "fixture", actionId: "later", requestId: "later" });
      const targetQueueBefore = readFileSync(targetQueue);
      expect(() => target.backupRecoveryService.restoreBackup(legacy.backupId, "fixture"))
        .toThrow(/inventory entry.*execution_queue/);
      expect(() => target.backupRecoveryService.restoreBackup(empty.backupId, "fixture"))
        .toThrow(/empty.*execution_queue.*pruneMissingFiles/);
      expect(readFileSync(targetState, "utf8")).toBe(targetSnapshot);
      expect(readFileSync(targetQueue)).toEqual(targetQueueBefore);

      expect(target.backupRecoveryService.restoreBackup(archived.backupId, "fixture").restoredFileIds)
        .toContain("execution_queue");
      expect(readFileSync(targetState, "utf8")).toBe(donorSnapshot);
      expect(readFileSync(targetQueue)).toEqual(originalQueue);
      const restarted = context(targetState, targetQueue, "queue");
      const jobs = await restarted.executionBackplane!.claim("fixture-worker", 5);
      expect(jobs).toHaveLength(1);
      expect(jobs[0]).toMatchObject({ id: originalJob.id, tenantId: "fixture", actionId: "original" });
      expect(readFileSync(donorQueue)).toEqual(originalQueue);

      const pruned = restarted.backupRecoveryService.restoreBackup(empty.backupId, "fixture", undefined, { pruneMissingFiles: true });
      expect(pruned.deletedMissingFileIds).toContain("execution_queue");
      const cleared = context(targetState, targetQueue, "queue");
      expect(await cleared.executionBackplane!.claim("fixture-worker", 5)).toEqual([]);
      expect(cleared.backupRecoveryService.restoreBackup(empty.backupId, "fixture").skippedMissingFileIds)
        .toContain("execution_queue");
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

describe("LedgerGovernanceService", () => {
  afterEach(() => {
    cleanDir(testDataDir);
  });

  it("returns default retention policy for unknown tenant", async () => {
    ensureDir(testDataDir);
    const suffix = createId("lg");
    const ctx = createPlatformContext({
      dataFilePath: join(testDataDir, `${suffix}-state.json`),
      keyFilePath: join(testDataDir, `${suffix}-keys.json`),
      ledgerFilePath: join(testDataDir, `${suffix}-ledger.ndjson`),
      vaultFilePath: join(testDataDir, `${suffix}-vault.json`)
    });

    const policy = await ctx.ledgerGovernanceService.getPolicy("tenant_alpha");
    expect(policy.retentionDays).toBe(365);
    expect(policy.legalHold).toBe(false);
  });
});

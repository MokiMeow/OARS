import { describe, expect, it, afterEach } from "vitest";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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

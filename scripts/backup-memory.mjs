// Run with node scripts/backup-memory.mjs after npm run build.
// Use a fresh Node process so maxRSS includes only this recovery exercise.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createReadStream, mkdtempSync, rmSync, statSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { BackupRecoveryService } from "../dist/core/services/backup-recovery-service.js";

const directory = mkdtempSync(join(tmpdir(), "oars-memory-"));
try {
  const path = join(directory, "sample.bin");
  // Include a short final chunk to catch padding and truncation errors.
  const sizeBytes = 64 * 1024 * 1024 + 17;
  writeFileSync(path, "sample");
  truncateSync(path, sizeBytes);
  const service = new BackupRecoveryService({
    managedFiles: [{ id: "sample", path }],
    backupRootPath: join(directory, "backups")
  });
  const backup = service.createBackup("fixture");
  writeFileSync(path, "changed");
  service.restoreBackup(backup.backupId, "fixture", undefined, { createPreRestoreSnapshot: false });
  const peakKiB = process.resourceUsage().maxRSS;

  // Verify the final destination independently, outside the memory measurement.
  assert.equal(statSync(path).size, sizeBytes);
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  const sha256 = hash.digest("hex");
  assert.equal(sha256, backup.files[0].sha256);
  assert.equal(sha256, "79941aa9f704a693944696d9196ccf5d3689a14d6cfd7dd8ba3aa6d7fdad5803");
  console.log(JSON.stringify({ sizeBytes, peakKiB, sha256, node: process.version, platform: process.platform }));
} finally {
  rmSync(directory, { recursive: true, force: true });
}

# Runbook: Backup Restore Validation

## Purpose

Validate backup integrity, restore readiness, and disaster recovery drill evidence for OARS control-plane artifacts.

These steps cover the file-backed platform. First check
`GET /v1/admin/backups/status` for `fileOperationsAvailable: true`.
When the platform store or execution queue uses PostgreSQL, the file
backup, restore and drill commands refuse the operation. Catalog and
historical report reads remain available. Use the deployment's database
backup procedure together with its separate local control-plane artifacts.
Rehearse recovery in a disposable environment before applying it to live data.

From the repo root, run the offline file recovery regression with Node.js 24
and npm 11.16.0. It uses a disposable fixture to exercise relocated restore,
missing archive artifacts, legacy queue inventory and restoration of queued work.

```powershell
npm ci
npm test -- tests/backup-ledger.test.ts --maxWorkers=1
```

[PostgreSQL backup and restore](https://www.postgresql.org/docs/17/backup.html)

### File backup publication and memory

OARS stages each backup under a temporary directory inside the backup root.
The catalog sees it only after the artifacts and manifest have been written
and the directory has been renamed. A failed copy removes the staging
directory. An interrupted process can leave a hidden `.pending-*` directory.
Check that no backup is running before cleaning up an abandoned directory.

Checksum and restore passes read 128 KiB at a time. Restore checks the entire
inventory first, then checks each file again while writing a temporary copy.
Every replacement is written and synced beside its destination before the
first rename. If the last file changes after preflight or staging runs out
of disk space, existing files and pending deletions stay untouched. OARS
attempts to remove all staged files and reports cleanup failures. A snapshot
created before the failure remains available. New parent directories may remain.

Budget disk space for the complete set of replacement files on each target
volume, plus the pre-restore snapshot. Use distinct file paths. Duplicate
or nested destination paths are rejected during planning. Stop writers and
retain the snapshot through verification. Each rename is atomic individually.
A failed rename, a failed deletion or an interruption during publication can
leave a mixed inventory. In that case, keep writers paused and recover from
the snapshot before resuming service.

### Measure backup and restore memory

Run `npm run build` and then `node scripts/backup-memory.mjs` in a fresh
process for each sample. The script creates a 64 MiB + 17 byte fixture,
backs it up, changes it, restores without a pre-restore snapshot and records
peak process memory in KiB. It checks the restored file against a known
SHA-256 digest before reporting and removes the temporary directory.
Allow space for the fixture and its backup. Compare medians on the same
machine and Node version. Filesystem caching and Node overhead vary by host.

### PostgreSQL rehearsal

Select a disposable source and a new empty rehearsal database through your
normal PostgreSQL client connection settings. Use a fresh archive path in a
private directory. The following PowerShell commands show a schema and data
rehearsal. Role ownership and privileges need their own deployment procedure.

```powershell
pg_dump --format=custom --file $ArchivePath --dbname $SourceDatabase
createdb $RehearsalDatabase
pg_restore --exit-on-error --single-transaction --no-owner --no-privileges --dbname $RehearsalDatabase $ArchivePath
```

Before restart, compare the expected policy, action, receipt, and security-event
row counts in the source and rehearsal databases. Start a separate OARS
process against the restored database with the corresponding local artifacts.
Read a known action and policy by ID, verify its receipt through
`POST /v1/receipts/verify`, and check the expected ledger head through
`GET /v1/admin/ledger/verify`. The database archive contains schema and rows.
The deployment's separate artifact recovery procedure covers the local signing
and ledger files.

## Triggers

- Quarterly disaster recovery drill schedule.
- Any incident suggesting state corruption, ledger integrity risk, or recovery readiness gap.

## Preconditions

- Admin operator with access to backup APIs and scripts.
- Current production snapshot and immutable evidence retention policy reviewed.
- Maintenance window approved for restore rehearsal.
- Stop the API and worker writers before taking or restoring a file backup
  that must contain a consistent snapshot of both the platform and queue.
  Run the backup and restore scripts during that maintenance window.

## Steps

1. Create a checkpoint backup.
- API: `POST /v1/admin/backups`
- Script: `npm run backup:create -- --reason="quarterly_drill"`
- Expected output: backup manifest with `backupId`, file checksums, and missing-required file report.

2. Validate backup catalog and storage status.
- API: `GET /v1/admin/backups?limit=10`
- API: `GET /v1/admin/backups/status`
- Expected output: latest backup visible, managed file inventory populated, backup count incremented.

3. Execute DR drill and capture evidence.
- API: `POST /v1/admin/backups/drills`
- Script: `npm run backup:drill -- --reason="quarterly_drill"`
- Expected output: drill report with `status: passed`, checksum validation checks, ledger integrity check, and report path.

4. If performing a restore rehearsal, restore from selected backup.
- API: `POST /v1/admin/backups/restore`
- Script: `npm run backup:restore -- --backupId=<id> --reason="restore_rehearsal"`
- Expected output: restored file list and `restartRequired: true`.
- Important: restart control-plane services before resuming writes after restore.
- Restore checks all recorded artifacts before changing configured files.
  The current configuration maps each artifact ID to its destination.
  Keep the selected archive and destination directory stable during the
  maintenance window. File replacement is atomic per destination.
- A file-queue backup records `execution_queue` at the configured queue path.
  A backup created without that inventory entry cannot restore into a file
  queue deployment. If the backup records an empty queue and the target has
  a queue file, create and inspect a checkpoint of the current state before
  setting `pruneMissingFiles` to restore the recorded absence.

## Verification

- Drill report is persisted in drill report storage (`data/dr-drill-reports` by default).
- `GET /v1/admin/backups/drills?limit=10` returns the latest report.
- Immutable ledger verification remains valid after service restart (`GET /v1/admin/ledger/verify`).

## Escalation

- Owner team: SRE + platform engineering.
- Escalate to platform security if ledger integrity or key artifact validation fails.
- Treat drill failure as `SEV2` until corrective action owner and ETA are assigned.

## Post-Incident Actions

- Open corrective action tickets for each failed drill check.
- Update this runbook and related automation scripts within 5 business days.
- Attach drill report JSON and remediation evidence to quarterly resilience review.

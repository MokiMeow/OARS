# Evidence Operations

## Purpose

Define how OARS continuously produces high-quality, audit-ready evidence.

## Evidence Pipeline

1. Ingest signed receipts and policy lifecycle events.
2. Normalize artifacts into evidence graph records.
3. Map graph records to framework controls.
4. Validate control coverage and identify gaps.
5. Generate signed evidence bundles.

## Evidence Graph Entities

- `Action`
- `Receipt`
- `PolicyVersion`
- `ApprovalDecision`
- `Actor`
- `ControlMapping`
- `EvidenceBundle`

## Bundle Types

- Periodic audit bundle (`monthly`, `quarterly`)
- Incident-specific evidence bundle
- Tenant on-demand export bundle

## Bundle Metadata

- bundle ID and timestamp
- tenant and scope
- framework and control list
- source artifact hash list
- bundle signature and verification payload

## Evidence Quality Gates

- Signature validity check
- Receipt chain continuity check
- Control coverage threshold check
- Duplicate and stale artifact detection

## Local ledger publication and recovery

Give API and worker processes the same ledger path on one host. The ledger uses
an exclusive writer directory and atomically replaces a flushed NDJSON
snapshot. Readers can validate the last published file while another process
stages an update. Keep the ledger on a local filesystem and coordinate upgrades
so every writer uses the lock.
Append cost grows with the size of the active file, which is copied on each
publication. Repeated writes can reuse validated entries when the current file
bytes match the prior snapshot. Retention moves older entries to a separate archive.

Retention publishes the archive before replacing the live ledger. A retry
recognizes records already archived when the first publication completed.
If a writer stops abruptly, quiesce all ledger writers, verify the published
ledger and archive, and preserve any adjacent temporary file for local review.
Once the stopped writer is confirmed, clear its empty `<ledger>.lock` directory
and retry. Standalone archive file hashes can be recorded independently when
an audit needs to verify the exact archived bytes.

## Operational Cadence

- Daily: evidence completeness scan
- Weekly: control drift report
- Monthly: signed baseline export
- Quarterly: audit rehearsal drill

## Roles And Responsibilities

- GRC team: owns control mapping and reporting requirements
- Platform team: owns pipeline reliability and exports
- Security team: validates integrity and incident evidence quality

## Key Metrics

- control coverage percentage
- evidence generation lead time
- failed verification count
- manual evidence requests per audit cycle


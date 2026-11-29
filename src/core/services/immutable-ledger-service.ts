import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { withFileWriteLock, writeFileAtomically } from "../../lib/atomic-file.js";
import { canonicalStringify } from "../../lib/canonical-json.js";
import { sha256Hex } from "../../lib/hash.js";
import { createId } from "../../lib/id.js";
import { nowIso } from "../../lib/time.js";
import type { ActionReceipt, SecurityEventRecord } from "../types/domain.js";

type LedgerEntityType = "receipt" | "security_event";

interface ImmutableLedgerEntry {
  entryId: string;
  sequence: number;
  tenantId: string;
  entityType: LedgerEntityType;
  entityId: string;
  occurredAt: string;
  appendedAt: string;
  prevEntryHash: string | null;
  payloadHash: string;
  entryHash: string;
  payload: Record<string, unknown>;
}

interface LedgerSnapshot {
  contents: Buffer;
  entries: ImmutableLedgerEntry[];
}

type HashedEntryFields = Pick<ImmutableLedgerEntry,
  "sequence" | "tenantId" | "entityType" | "entityId" | "occurredAt" | "appendedAt" | "prevEntryHash" | "payloadHash">;

function normalizeRecord(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return {};
  }
  return value as Record<string, unknown>;
}

const newline = Buffer.from("\n");
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function serializeEntries(entries: ImmutableLedgerEntry[]): Buffer {
  return Buffer.from(entries.map((entry) => `${JSON.stringify(entry)}\n`).join(""));
}

function hashEntry(entry: HashedEntryFields): string {
  return sha256Hex(canonicalStringify({
    sequence: entry.sequence, tenantId: entry.tenantId, entityType: entry.entityType, entityId: entry.entityId,
    occurredAt: entry.occurredAt, appendedAt: entry.appendedAt, prevEntryHash: entry.prevEntryHash, payloadHash: entry.payloadHash
  }));
}

function archiveIdentity(entry: ImmutableLedgerEntry): string {
  // Retention can rebase sequence and link hashes. The original event stays
  // identifiable across an interrupted prune and a later successful prune.
  return JSON.stringify([
    entry.entryId, entry.tenantId, entry.entityType, entry.entityId, entry.occurredAt, entry.appendedAt, entry.payloadHash
  ]);
}

function extendSnapshot(previous: Buffer, next: ImmutableLedgerEntry[]): Buffer {
  const extra = serializeEntries(next);
  return previous.length > 0 && previous.at(-1) !== newline[0]
    ? Buffer.concat([previous, newline, extra]) : Buffer.concat([previous, extra]);
}

function publishSnapshot(path: string, contents: Buffer): void {
  writeFileAtomically(path, (fd) => writeFileSync(fd, contents));
}

export class ImmutableLedgerService {
  private readonly storagePath: string;
  private verifiedSnapshot: LedgerSnapshot | undefined;

  constructor(private readonly filePath = process.env.OARS_IMMUTABLE_LEDGER_PATH ?? "data/immutable-ledger.ndjson") {
    try {
      this.storagePath = realpathSync(filePath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      this.storagePath = resolve(filePath);
    }
    const startupVerification = this.verifyIntegrity();
    if (!startupVerification.isValid) {
      throw new Error(
        `Immutable ledger verification failed on startup: ${startupVerification.errors.join("; ")}`
      );
    }
  }

  appendReceipt(receipt: ActionReceipt): ImmutableLedgerEntry {
    return this.append(
      "receipt",
      receipt.tenantId,
      receipt.receiptId,
      receipt.timestamp,
      normalizeRecord(receipt as unknown)
    );
  }

  appendSecurityEvent(event: SecurityEventRecord): ImmutableLedgerEntry {
    return this.append(
      "security_event",
      event.tenantId,
      event.id,
      event.occurredAt,
      normalizeRecord(event as unknown)
    );
  }

  listEntriesByTenant(
    tenantId: string,
    limit = 100,
    beforeSequence?: number
  ): { items: ImmutableLedgerEntry[]; total: number } {
    const filtered = this.readVerified().entries
      .filter((entry) => entry.tenantId === tenantId)
      .filter((entry) => (beforeSequence ? entry.sequence < beforeSequence : true))
      .sort((a, b) => b.sequence - a.sequence);
    const safeLimit = Math.min(500, Math.max(1, limit));
    return {
      items: structuredClone(filtered.slice(0, safeLimit)),
      total: filtered.length
    };
  }

  status(): {
    path: string;
    totalEntries: number;
    lastSequence: number;
    lastEntryHash: string | null;
  } {
    const { entries } = this.readVerified();
    const last = entries.at(-1);
    return {
      path: this.filePath,
      totalEntries: entries.length,
      lastSequence: last?.sequence ?? 0,
      lastEntryHash: last?.entryHash ?? null
    };
  }

  verifyIntegrity(): {
    isValid: boolean;
    checkedEntries: number;
    lastSequence: number;
    lastEntryHash: string | null;
    errors: string[];
  } {
    try {
      const snapshot = this.parseSnapshot(this.readContents(this.storagePath));
      const { entries } = snapshot;
      const validation = this.validateEntries(entries);
      if (validation.isValid) this.verifiedSnapshot = snapshot;
      return {
        isValid: validation.isValid,
        checkedEntries: entries.length,
        lastSequence: entries.at(-1)?.sequence ?? 0,
        lastEntryHash: entries.at(-1)?.entryHash ?? null,
        errors: validation.errors
      };
    } catch {
      return {
        isValid: false, checkedEntries: 0, lastSequence: 0, lastEntryHash: null,
        errors: ["Immutable ledger could not be read or parsed."]
      };
    }
  }

  pruneTenantEntries(
    tenantId: string,
    retentionDays: number,
    now = nowIso()
  ): {
    tenantId: string;
    cutoffTime: string;
    prunedCount: number;
    remainingCount: number;
    archivePath: string;
  } {
    const nowMs = Date.parse(now);
    if (Number.isNaN(nowMs)) {
      throw new Error("Invalid retention timestamp.");
    }
    const safeRetentionDays = Math.max(1, retentionDays);
    const cutoffMs = nowMs - safeRetentionDays * 24 * 60 * 60 * 1000;
    const cutoffTime = new Date(cutoffMs).toISOString();
    return withFileWriteLock(this.storagePath, "Immutable ledger", () => this.pruneBefore(tenantId, cutoffTime, cutoffMs));
  }

  private pruneBefore(tenantId: string, cutoffTime: string, cutoffMs: number) {
    const prune: ImmutableLedgerEntry[] = [];
    const keep: ImmutableLedgerEntry[] = [];
    for (const entry of this.readVerified().entries) {
      const occurredMs = Date.parse(entry.occurredAt);
      const shouldPrune =
        entry.tenantId === tenantId && !Number.isNaN(occurredMs) && occurredMs < cutoffMs;
      if (shouldPrune) {
        prune.push(entry);
      } else {
        keep.push(entry);
      }
    }

    const archivePath = `${this.storagePath}.archive.ndjson`;
    if (prune.length > 0) {
      // Publish the archive first. If the second publication is interrupted,
      // retry can recognize the same entries while the live chain is intact.
      const archive = this.parseSnapshot(this.readContents(archivePath));
      if (archive.entries.some((entry) => hashEntry(entry) !== entry.entryHash ||
          sha256Hex(canonicalStringify(entry.payload)) !== entry.payloadHash)) {
        throw new Error("Immutable ledger archive verification failed.");
      }
      const archived = new Set(archive.entries.map(archiveIdentity));
      const missing = prune.filter((entry) => !archived.has(archiveIdentity(entry)));
      if (missing.length > 0) publishSnapshot(archivePath, extendSnapshot(archive.contents, missing));
      const rebuilt = this.rebuildEntries(keep);
      const contents = serializeEntries(rebuilt);
      publishSnapshot(this.storagePath, contents);
      this.verifiedSnapshot = { contents, entries: rebuilt };
    }

    return {
      tenantId,
      cutoffTime,
      prunedCount: prune.length,
      remainingCount: keep.filter((entry) => entry.tenantId === tenantId).length,
      archivePath
    };
  }

  private append(
    entityType: LedgerEntityType,
    tenantId: string,
    entityId: string,
    occurredAt: string,
    payload: Record<string, unknown>
  ): ImmutableLedgerEntry {
    return withFileWriteLock(this.storagePath, "Immutable ledger", () =>
      this.appendLocked(entityType, tenantId, entityId, occurredAt, payload));
  }

  private appendLocked(
    entityType: LedgerEntityType,
    tenantId: string,
    entityId: string,
    occurredAt: string,
    payload: Record<string, unknown>
  ): ImmutableLedgerEntry {
    const snapshot = this.readVerified();
    const previous = snapshot.entries.at(-1);
    const sequence = (previous?.sequence ?? 0) + 1;
    const appendedAt = nowIso();
    const prevEntryHash = previous?.entryHash ?? null;
    // Hash the same representation that will survive the JSON write.
    const persistedPayload = normalizeRecord(JSON.parse(JSON.stringify(payload)));
    const payloadHash = sha256Hex(canonicalStringify(persistedPayload));
    const entryHash = hashEntry({ sequence, tenantId, entityType, entityId, occurredAt, appendedAt, prevEntryHash, payloadHash });

    const entry: ImmutableLedgerEntry = {
      entryId: createId("ldg"),
      sequence,
      tenantId,
      entityType,
      entityId,
      occurredAt,
      appendedAt,
      prevEntryHash,
      payloadHash,
      entryHash,
      payload: persistedPayload
    };

    const contents = extendSnapshot(snapshot.contents, [entry]);
    publishSnapshot(this.storagePath, contents);
    this.verifiedSnapshot = { contents, entries: [...snapshot.entries, entry] };
    return structuredClone(entry);
  }

  private readVerified(): LedgerSnapshot {
    const contents = this.readContents(this.storagePath);
    // There is no metadata or in-memory shortcut for another writer's change.
    if (this.verifiedSnapshot?.contents.equals(contents)) return this.verifiedSnapshot;
    const snapshot = this.parseSnapshot(contents);
    const validation = this.validateEntries(snapshot.entries);
    if (!validation.isValid) {
      throw new Error(`Immutable ledger integrity check failed: ${validation.errors.join("; ")}`);
    }
    this.verifiedSnapshot = snapshot;
    return snapshot;
  }

  private readContents(path: string): Buffer {
    try {
      return readFileSync(path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return Buffer.alloc(0);
      throw error;
    }
  }

  private parseSnapshot(contents: Buffer): LedgerSnapshot {
    const entries: ImmutableLedgerEntry[] = [];
    try {
      for (const line of utf8.decode(contents).split("\n").filter((value) => value.trim())) {
        entries.push(this.parseEntry(line));
      }
    } catch {
      throw new Error("Immutable ledger contains an invalid record.");
    }
    entries.sort((a, b) => a.sequence - b.sequence);
    return { contents, entries };
  }

  private parseEntry(line: string): ImmutableLedgerEntry {
    const parsed = JSON.parse(line) as Partial<ImmutableLedgerEntry>;
    return {
      entryId: parsed.entryId ?? createId("ldg_unknown"),
      sequence: parsed.sequence ?? 0,
      tenantId: parsed.tenantId ?? "",
      entityType: parsed.entityType === "security_event" ? "security_event" : "receipt",
      entityId: parsed.entityId ?? "",
      occurredAt: parsed.occurredAt ?? "",
      appendedAt: parsed.appendedAt ?? "",
      prevEntryHash: parsed.prevEntryHash ?? null,
      payloadHash: parsed.payloadHash ?? "",
      entryHash: parsed.entryHash ?? "",
      payload: normalizeRecord(parsed.payload)
    };
  }

  private validateEntries(entries: ImmutableLedgerEntry[]): { isValid: boolean; errors: string[] } {
    const errors: string[] = [];
    for (let index = 0; index < entries.length; index += 1) {
      const current = entries[index];
      if (!current) {
        continue;
      }
      const expectedSequence = index + 1;
      if (current.sequence !== expectedSequence) {
        errors.push(`Invalid sequence at index ${index}: expected ${expectedSequence} got ${current.sequence}.`);
      }

      const recomputedPayloadHash = sha256Hex(canonicalStringify(current.payload));
      if (recomputedPayloadHash !== current.payloadHash) {
        errors.push(`Payload hash mismatch at sequence ${current.sequence}.`);
      }

      const previous = entries[index - 1];
      if (!previous) {
        if (current.prevEntryHash !== null) {
          errors.push("First ledger entry has non-null prevEntryHash.");
        }
      } else if (current.prevEntryHash !== previous.entryHash) {
        errors.push(`Broken entry chain at sequence ${current.sequence}.`);
      }

      const recomputedEntryHash = hashEntry(current);
      if (recomputedEntryHash !== current.entryHash) {
        errors.push(`Entry hash mismatch at sequence ${current.sequence}.`);
      }
    }

    return {
      isValid: errors.length === 0,
      errors
    };
  }

  private rebuildEntries(entries: ImmutableLedgerEntry[]): ImmutableLedgerEntry[] {
    const rebuilt: ImmutableLedgerEntry[] = [];
    for (let index = 0; index < entries.length; index += 1) {
      const source = entries[index];
      if (!source) {
        continue;
      }
      const sequence = index + 1;
      const prevEntryHash = rebuilt[index - 1]?.entryHash ?? null;
      const payloadHash = sha256Hex(canonicalStringify(source.payload));
      const entryHash = hashEntry({ ...source, sequence, prevEntryHash, payloadHash });
      rebuilt.push({
        ...source,
        sequence,
        prevEntryHash,
        payloadHash,
        entryHash
      });
    }
    return rebuilt;
  }
}

import { mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ImmutableLedgerService } from "../src/core/services/immutable-ledger-service.js";
import type { SecurityEventRecord } from "../src/core/types/domain.js";

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, renameSync: vi.fn(actual.renameSync) };
});

const roots: string[] = [];
function fixture() {
  const root = mkdtempSync(join(tmpdir(), "oars-ledger-atomic-"));
  roots.push(root);
  const path = join(root, "ledger.ndjson");
  return { root, path, ledger: new ImmutableLedgerService(path) };
}

function event(id: string, tenantId = "tenant_alpha", occurredAt = "2026-10-01T00:00:00.000Z"): SecurityEventRecord {
  return { id, tenantId, source: "receipt", eventType: "fixture", occurredAt, payload: { id } };
}

afterEach(() => {
  vi.mocked(renameSync).mockReset();
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("shared immutable ledger", () => {
  it("picks up prior commits and never rewrites a malformed live ledger", () => {
    const { path, ledger } = fixture();
    const other = new ImmutableLedgerService(path);
    const first = ledger.appendSecurityEvent(event("fixture-1"));
    const next = other.appendSecurityEvent(event("fixture-2", "tenant_beta"));
    expect(next).toMatchObject({ sequence: 2, prevEntryHash: first.entryHash });
    expect(ledger.status().lastEntryHash).toBe(next.entryHash);
    expect(ledger.listEntriesByTenant("tenant_beta").items).toEqual([next]);
    expect(other.verifyIntegrity()).toMatchObject({ isValid: true, checkedEntries: 2 });

    writeFileSync(path, "{incomplete fixture\n", "utf8");
    expect(other.verifyIntegrity()).toMatchObject({ isValid: false });
    expect(() => ledger.appendSecurityEvent(event("fixture-3"))).toThrow("invalid record");
    expect(readFileSync(path, "utf8")).toBe("{incomplete fixture\n");
  });

  it("keeps the last published bytes when staging fails", () => {
    const { root, path, ledger } = fixture();
    ledger.appendSecurityEvent(event("fixture-1"));
    const committed = readFileSync(path, "utf8");
    vi.mocked(renameSync).mockImplementationOnce(() => { throw new Error("fixture replacement failed"); });
    expect(() => ledger.appendSecurityEvent(event("fixture-2"))).toThrow("fixture replacement failed");
    expect(readFileSync(path, "utf8")).toBe(committed);
    expect(readdirSync(root)).toEqual(["ledger.ndjson"]);
    expect(ledger.verifyIntegrity()).toMatchObject({ isValid: true, checkedEntries: 1 });
  });

  it("reconciles an interruption after the archive commit and preserves a later append", async () => {
    const { path, ledger } = fixture();
    const other = new ImmutableLedgerService(path);
    other.appendSecurityEvent(event("fixture-rebase", "tenant_beta"));
    ledger.appendSecurityEvent(event("fixture-prune"));
    const cutoff = "2026-11-29T00:00:00.000Z";
    const committed = readFileSync(path, "utf8");
    const actual = await vi.importActual<typeof import("node:fs")>("node:fs");
    vi.mocked(renameSync).mockImplementationOnce(actual.renameSync).mockImplementationOnce(() => {
      throw new Error("fixture interruption after archive");
    });
    expect(() => ledger.pruneTenantEntries("tenant_alpha", 1, cutoff)).toThrow("fixture interruption after archive");
    expect(readFileSync(path, "utf8")).toBe(committed);
    const archive = `${path}.archive.ndjson`;
    const archived = readFileSync(archive, "utf8");

    expect(other.pruneTenantEntries("tenant_beta", 1, cutoff).prunedCount).toBe(1);
    const afterRebase = readFileSync(archive, "utf8");
    expect(afterRebase.startsWith(archived)).toBe(true);
    expect(afterRebase.trim().split("\n")).toHaveLength(2);
    other.appendSecurityEvent(event("fixture-keep", "tenant_beta", cutoff));
    expect(ledger.pruneTenantEntries("tenant_alpha", 1, cutoff)).toMatchObject({ prunedCount: 1, remainingCount: 0 });
    expect(readFileSync(archive, "utf8")).toBe(afterRebase);
    expect(other.verifyIntegrity()).toMatchObject({ isValid: true, checkedEntries: 1 });
    expect(other.listEntriesByTenant("tenant_beta").items[0]?.entityId).toBe("fixture-keep");
  });
});

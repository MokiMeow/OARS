import { mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { FilePlatformStore } from "../src/core/store/platform-store.js";
import type { TenantRecord } from "../src/core/types/domain.js";

it("retains the last published file state after a failed replacement", async () => {
  const directory = mkdtempSync(join(tmpdir(), "oars-file-state-"));
  const path = join(directory, "state.json");
  const previousPath = join(directory, "last-published.json");
  const original: TenantRecord = {
    id: "tenant_record",
    tenantId: "tenant_fixture",
    displayName: "Original",
    status: "active",
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
    createdBy: "fixture"
  };
  const updated = { ...original, displayName: "Updated" };
  try {
    const store = new FilePlatformStore(path);
    await store.saveTenant(original);
    const previousBytes = readFileSync(path);

    renameSync(path, previousPath);
    mkdirSync(path);
    try {
      await expect(store.saveTenant(updated)).rejects.toThrow();
      expect(readdirSync(directory).sort()).toEqual(["last-published.json", "state.json"]);
    } finally {
      rmdirSync(path);
      renameSync(previousPath, path);
    }

    expect(readFileSync(path)).toEqual(previousBytes);
    await expect(store.getTenant(original.tenantId)).resolves.toEqual(original);
    await store.saveTenant(updated);
    await expect(new FilePlatformStore(path).getTenant(original.tenantId)).resolves.toEqual(updated);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

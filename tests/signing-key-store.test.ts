import { execFile } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { afterEach, describe, expect, it } from "vitest";
import { SigningKeyService } from "../src/core/services/signing-key-service.js";

const run = promisify(execFile);
const roots: string[] = [];

function fixture(): { root: string; file: string } {
  const root = mkdtempSync(join(tmpdir(), "oars-signing-store-"));
  roots.push(root);
  return { root, file: join(root, "fixture.json") };
}

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("file-backed signing key history", () => {
  it("refreshes already open services and retains old tenant keys after rotation", () => {
    const { file } = fixture();
    const first = new SigningKeyService(file);
    const second = new SigningKeyService(file);
    const original = first.sign("tenant-a", "original");
    const independent = second.sign("tenant-b", "independent");
    expect(second.rotateTenantKey("tenant-a").previousActiveKeyId).toBe(original.keyId);
    const current = first.sign("tenant-a", "current");
    expect(current.keyId).not.toBe(original.keyId);
    expect(first.listTenantPublicKeys("tenant-a")).toEqual(expect.arrayContaining([
      expect.objectContaining({ keyId: current.keyId, status: "active" }),
      expect.objectContaining({ keyId: original.keyId, status: "retiring" })
    ]));
    const restarted = new SigningKeyService(file);
    expect(restarted.verify("original", original.signature, original.keyId, "tenant-a")).toBe(true);
    expect(restarted.verify("original", original.signature, original.keyId, "tenant-b")).toBe(false);
    expect(restarted.verify("independent", independent.signature, independent.keyId, "tenant-b")).toBe(true);
    expect(restarted.verify("current", current.signature, current.keyId, "tenant-a")).toBe(true);
  });

  it("converges on one active key across independent processes", async () => {
    const { root, file } = fixture();
    const child = `
      import { SigningKeyService } from './src/core/services/signing-key-service.ts';
      const service = new SigningKeyService(process.argv[1]);
      console.log(JSON.stringify(service.sign('tenant-a', process.argv[2])));
    `;
    const messages = ["first", "second", "third"];
    const signed = await Promise.all(messages.map(async (message) => {
      const { stdout } = await run(process.execPath, ["--import", "tsx", "--input-type=module", "-e", child, file, message], { timeout: 5000 });
      return JSON.parse(stdout) as { keyId: string; signature: string };
    }));
    expect(new Set(signed.map(({ keyId }) => keyId)).size).toBe(1);
    const restarted = new SigningKeyService(file);
    for (const [index, { keyId, signature }] of signed.entries()) {
      expect(restarted.verify(messages[index]!, signature, keyId, "tenant-a")).toBe(true);
    }
    expect(readdirSync(root)).toEqual(["fixture.json"]);
  });

  it("fails closed for new writes while another owner holds the key store lock", () => {
    const { file } = fixture();
    const store = new SigningKeyService(file);
    const prior = store.sign("tenant-a", "fixture");
    mkdirSync(`${file}.lock`);
    expect(() => store.rotateTenantKey("tenant-a")).toThrow("Signing key store is locked.");
    expect(() => store.sign("tenant-new", "fixture")).toThrow("Signing key store is locked.");
    expect(store.sign("tenant-a", "fixture")).toEqual(prior);
    expect(store.listTenantKeys("tenant-a")).toHaveLength(1);
  });
});

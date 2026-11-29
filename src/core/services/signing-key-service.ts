import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, realpathSync, renameSync, rmdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { createId } from "../../lib/id.js";
import { nowIso } from "../../lib/time.js";

interface TenantKeyMaterial {
  tenantId: string;
  keyId: string;
  privateKeyPem: string;
  publicKeyPem: string;
  status: "active" | "retiring" | "retired";
  createdAt: string;
  rotatedAt: string | null;
}

interface KeyState {
  keys: TenantKeyMaterial[];
}

const waitBuffer = new Int32Array(new SharedArrayBuffer(4));

export class SigningKeyService {
  private readonly filePath: string;

  constructor(filePath: string) {
    try {
      this.filePath = realpathSync(filePath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      this.filePath = filePath;
    }
    this.load();
  }

  private load(): KeyState {
    let raw: string;
    try {
      raw = readFileSync(this.filePath, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return { keys: [] };
      throw error;
    }
    const parsed = JSON.parse(raw) as Partial<KeyState>;
    const loaded = parsed.keys ?? [];
    const byTenant = new Map<string, TenantKeyMaterial[]>();
    for (const raw of loaded) {
      const normalized: TenantKeyMaterial = {
        tenantId: raw.tenantId ?? "",
        keyId: raw.keyId ?? createId("key"),
        privateKeyPem: raw.privateKeyPem ?? "",
        publicKeyPem: raw.publicKeyPem ?? "",
        status: raw.status ?? "active",
        createdAt: raw.createdAt ?? nowIso(),
        rotatedAt: raw.rotatedAt ?? null
      };
      if (!byTenant.has(normalized.tenantId)) {
        byTenant.set(normalized.tenantId, []);
      }
      byTenant.get(normalized.tenantId)?.push(normalized);
    }

    const normalizedKeys: TenantKeyMaterial[] = [];
    for (const keys of byTenant.values()) {
      keys.sort((a, b) => a.createdAt.localeCompare(b.createdAt));
      const active = keys.filter((key) => key.status === "active");
      if (active.length > 1) {
        const newestActive = active.at(-1)?.keyId;
        for (const key of keys) {
          if (key.status === "active" && key.keyId !== newestActive) {
            key.status = "retiring";
            key.rotatedAt = key.rotatedAt ?? nowIso();
          }
        }
      }
      normalizedKeys.push(...keys);
    }

    return {
      keys: normalizedKeys
    };
  }

  private persist(state: KeyState): void {
    const temporaryPath = `${this.filePath}.${createId("tmp")}`;
    const fd = openSync(temporaryPath, "wx", 0o600);
    try {
      try {
        writeFileSync(fd, JSON.stringify(state, null, 2), "utf8");
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      for (let delay = 4; ; delay *= 2) {
        try {
          renameSync(temporaryPath, this.filePath);
          return;
        } catch (error) {
          const code = (error as NodeJS.ErrnoException).code;
          if (process.platform !== "win32" || delay > 32 ||
              (code !== "EPERM" && code !== "EACCES" && code !== "EBUSY")) throw error;
          Atomics.wait(waitBuffer, 0, 0, delay);
        }
      }
    } finally {
      rmSync(temporaryPath, { force: true });
    }
  }

  private withWriteLock<T>(mutate: (state: KeyState) => T): T {
    mkdirSync(dirname(this.filePath), { recursive: true });
    const lockPath = `${this.filePath}.lock`;
    // Exclusive creation fences writers. A retained lock requires operator
    // review, since a paused writer could still publish after a time-based steal.
    for (let delay = 4; ; delay *= 2) {
      try {
        mkdirSync(lockPath, { mode: 0o700 });
        break;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
        if (delay > 64) throw new Error("Signing key store is locked.");
        Atomics.wait(waitBuffer, 0, 0, delay);
      }
    }
    try {
      return mutate(this.load());
    } finally {
      rmdirSync(lockPath);
    }
  }

  getOrCreateTenantKey(tenantId: string): TenantKeyMaterial {
    const existing = this.load().keys.find((key) => key.tenantId === tenantId && key.status === "active");
    if (existing) return existing;
    return this.withWriteLock((state) => {
      const active = state.keys.find((key) => key.tenantId === tenantId && key.status === "active");
      if (active) return active;
      const key = this.generateKey(tenantId, nowIso());
      state.keys.push(key);
      this.persist(state);
      return key;
    });
  }

  getPublicKey(keyId: string, tenantId?: string): string | null {
    const key = this.load().keys.find((entry) => entry.keyId === keyId && (tenantId === undefined || entry.tenantId === tenantId));
    return key?.publicKeyPem ?? null;
  }

  sign(tenantId: string, data: string): { signature: string; keyId: string } {
    const key = this.getOrCreateTenantKey(tenantId);
    const privateKey = createPrivateKey(key.privateKeyPem);
    // Ed25519 signs the message directly and ignores hash algorithm selection.
    const signature = sign(null, Buffer.from(data), privateKey);
    return {
      signature: signature.toString("base64"),
      keyId: key.keyId
    };
  }

  verify(data: string, signatureBase64: string, keyId: string, tenantId?: string): boolean {
    const publicKeyPem = this.getPublicKey(keyId, tenantId);
    if (!publicKeyPem) {
      return false;
    }

    const publicKey = createPublicKey(publicKeyPem);
    const signature = Buffer.from(signatureBase64, "base64");
    return verify(null, Buffer.from(data), publicKey, signature);
  }

  rotateTenantKey(tenantId: string): {
    newKeyId: string;
    previousActiveKeyId: string | null;
    rotatedAt: string;
  } {
    return this.withWriteLock((state) => {
      const rotatedAt = nowIso();
      const existingActive = state.keys.find((key) => key.tenantId === tenantId && key.status === "active");
      if (existingActive) {
        existingActive.status = "retiring";
        existingActive.rotatedAt = rotatedAt;
      }
      const next = this.generateKey(tenantId, rotatedAt);
      state.keys.push(next);
      this.persist(state);
      return { newKeyId: next.keyId, previousActiveKeyId: existingActive?.keyId ?? null, rotatedAt };
    });
  }

  private generateKey(tenantId: string, createdAt: string): TenantKeyMaterial {
    const generated = generateKeyPairSync("ed25519");
    return {
      tenantId,
      keyId: createId("key"),
      privateKeyPem: generated.privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
      publicKeyPem: generated.publicKey.export({ format: "pem", type: "spki" }).toString(),
      status: "active",
      createdAt,
      rotatedAt: null
    };
  }

  listTenantKeys(tenantId: string): Array<{
    keyId: string;
    tenantId: string;
    status: "active" | "retiring" | "retired";
    createdAt: string;
    rotatedAt: string | null;
  }> {
    return this.load().keys
      .filter((key) => key.tenantId === tenantId)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((key) => ({
        keyId: key.keyId,
        tenantId: key.tenantId,
        status: key.status,
        createdAt: key.createdAt,
        rotatedAt: key.rotatedAt
      }));
  }

  listTenantPublicKeys(tenantId: string): Array<{
    keyId: string;
    tenantId: string;
    status: "active" | "retiring" | "retired";
    createdAt: string;
    rotatedAt: string | null;
    publicKeyPem: string;
  }> {
    return this.load().keys
      .filter((key) => key.tenantId === tenantId)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((key) => ({
        keyId: key.keyId,
        tenantId: key.tenantId,
        status: key.status,
        createdAt: key.createdAt,
        rotatedAt: key.rotatedAt,
        publicKeyPem: key.publicKeyPem
      }));
  }
}

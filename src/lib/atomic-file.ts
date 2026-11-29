import { closeSync, fsyncSync, mkdirSync, openSync, renameSync, rmdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { createId } from "./id.js";

const waitBuffer = new Int32Array(new SharedArrayBuffer(4));

export function writeJsonAtomically(path: string, data: unknown): void {
  writeFileAtomically(path, (fd) => writeFileSync(fd, JSON.stringify(data, null, 2), "utf8"));
}

export function writeFileAtomically(path: string, write: (fd: number) => void): void {
  const temporaryPath = `${path}.${createId("tmp")}`;
  const fd = openSync(temporaryPath, "wx", 0o600);
  try {
    try {
      write(fd);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    for (let delay = 4; ; delay *= 2) {
      try {
        renameSync(temporaryPath, path);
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

/** Holds an exclusive local lock for the synchronous mutation. */
export function withFileWriteLock<T>(path: string, storeName: string, write: () => T): T {
  mkdirSync(dirname(path), { recursive: true });
  const lock = `${path}.lock`;
  // A retained lock requires operator review. A paused writer could still
  // publish after a time-based lock steal.
  for (let delay = 4; ; delay *= 2) {
    try {
      mkdirSync(lock, { mode: 0o700 });
      break;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      if (delay > 64) throw new Error(`${storeName} is locked.`);
      Atomics.wait(waitBuffer, 0, 0, delay);
    }
  }
  try {
    return write();
  } finally {
    rmdirSync(lock);
  }
}

import { expect, it, vi } from "vitest";
import { parseLocalPostgresUrl, startDockerPostgres } from "./postgres-fixture.js";

const container = "d".repeat(64);

it("uses a loopback port, checks database readiness and stops exactly its own container", async () => {
  const calls: string[][] = [];
  let password: string | undefined;
  const docker = async (args: string[], env?: NodeJS.ProcessEnv) => {
    calls.push(args);
    if (args[0] === "run") {
      password = env?.POSTGRES_PASSWORD;
      expect(args).toContain("127.0.0.1::5432");
      expect(args).toContain("--rm");
      expect(args).toContain("--init");
      expect(args).toContain("POSTGRES_PASSWORD");
      expect(args).toContain("POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256");
      return container;
    }
    return args[0] === "port" ? "127.0.0.1:49173" : container;
  };
  const ready = vi.fn(async () => {});
  const fixture = await startDockerPostgres(docker, ready);
  const connection = new URL(fixture.url);
  expect(connection.host).toBe("127.0.0.1:49173");
  expect(connection.password).toBe(password);
  expect(connection.password).toHaveLength(36);
  expect(ready).toHaveBeenCalledWith(fixture.url);
  await Promise.all([fixture.stop(), fixture.stop()]);
  expect(calls.slice(1)).toEqual([["port", container, "5432/tcp"], ["stop", "--timeout", "5", container]]);
});

it.each(["0.0.0.0:5432", "127.0.0.1:70000", ""])('stops a fixture with an invalid published port', async (port) => {
  const docker = vi.fn(async (args: string[]) => args[0] === "port" ? port : container);
  await expect(startDockerPostgres(docker)).rejects.toThrow("loopback Docker fixture port");
  expect(docker).toHaveBeenLastCalledWith(["stop", "--timeout", "5", container]);
});

it("releases the exact container when an authenticated SQL probe fails", async () => {
  const docker = vi.fn(async (args: string[]) => args[0] === "port" ? "127.0.0.1:48123" : container);
  const unavailable = async () => { throw new Error("fixture unavailable"); };
  await expect(startDockerPostgres(docker, unavailable)).rejects.toThrow("fixture unavailable");
  expect(docker).toHaveBeenLastCalledWith(["stop", "--timeout", "5", container]);
});

it("retries an interrupted stop", async () => {
  let stops = 0;
  const docker = async ([command]: string[]) => {
    if (command === "port") return "127.0.0.1:49173";
    if (command === "stop" && ++stops === 1) throw new Error("stop interrupted");
    return container;
  };
  const fixture = await startDockerPostgres(docker, async () => {});
  await expect(fixture.stop()).rejects.toThrow("stop interrupted");
  await fixture.stop();
  expect(stops).toBe(2);
});

it.each([
  "postgres://fixture@127.0.0.1:55432/postgres",
  "postgresql://fixture@[::1]:55432/postgres"
])("accepts an explicit local maintenance URL", (url) => {
  expect(parseLocalPostgresUrl(url).href).toBe(url);
});

it.each([
  "",
  "https://fixture@127.0.0.1:55432/postgres",
  "postgres://fixture@localhost:55432/postgres",
  "postgres://fixture@192.0.2.10:55432/postgres",
  "postgres://fixture@127.0.0.1/postgres",
  "postgres://fixture@127.0.0.1:0/postgres",
  "postgres://127.0.0.1:55432/postgres",
  "postgres://fixture@127.0.0.1:55432/application",
  "postgres://fixture@127.0.0.1:55432/postgres?host=192.0.2.10",
  "postgres://fixture@127.0.0.1:55432/postgres#fragment"
])("rejects unsafe or ambiguous fixture configuration", (url) => {
  expect(() => parseLocalPostgresUrl(url)).toThrow("OARS_TEST_POSTGRES_URL");
});

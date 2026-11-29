import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { Client } from "pg";
import { describe } from "vitest";

const useDocker = process.env.OARS_DOCKER_TESTS === "1";
const localUrl = process.env.OARS_TEST_POSTGRES_URL;

export const describePostgres = useDocker || localUrl !== undefined ? describe : describe.skip;

export function parseLocalPostgresUrl(input: string): URL {
  const url = URL.parse(input);
  if (!url ||
      !["postgres:", "postgresql:"].includes(url.protocol) ||
      !["127.0.0.1", "[::1]"].includes(url.hostname) ||
      !Number(url.port) || !url.username || url.pathname !== "/postgres" ||
      input.includes("?") || input.includes("#")) {
    throw new Error("OARS_TEST_POSTGRES_URL must specify a loopback PostgreSQL fixture role, port and /postgres database without URL options");
  }
  return url;
}

async function fixtureStatement(connectionString: string, sql: string): Promise<void> {
  const client = new Client({ connectionString, connectionTimeoutMillis: 5_000, statement_timeout: 15_000 });
  try {
    await client.connect();
    await client.query(sql);
  } finally {
    await client.end();
  }
}

const exec = promisify(execFile);

async function dockerCli(args: string[], env: NodeJS.ProcessEnv = process.env): Promise<string> {
  const result = await exec("docker", args, {
    env, windowsHide: true, timeout: args[0] === "run" ? 80_000 : 10_000,
    maxBuffer: 2 * 1024 * 1024
  });
  return result.stdout.trim();
}

async function waitForPostgres(url: string): Promise<void> {
  const deadline = Date.now() + 25_000;
  for (;;) {
    try {
      await fixtureStatement(url, "SELECT 1");
      return;
    } catch (cause) {
      if (Date.now() >= deadline) {
        throw new Error("Disposable PostgreSQL did not become ready", { cause });
      }
      await delay(200);
    }
  }
}

export async function startDockerPostgres(docker = dockerCli, ready = waitForPostgres) {
  const password = randomUUID();
  const id = await docker([
    "run", "--detach", "--init", "--rm", "--publish", "127.0.0.1::5432",
    "--label", "oars.fixture=postgres",
    "--env", "POSTGRES_PASSWORD", "--env", "POSTGRES_DB=oars",
    "--env", "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256",
    // Bound the lifetime even if the test process disappears before its finally block runs.
    "postgres:16-alpine", "timeout", "-k", "5", "600", "docker-entrypoint.sh", "postgres"
  ], { ...process.env, POSTGRES_PASSWORD: password });
  if (!/^[a-f0-9]{64}$/.test(id)) {
    throw new Error("Docker did not return a fixture container ID");
  }
  let stopping: Promise<void> | undefined;
  function stop(): Promise<void> {
    stopping ??= docker(["stop", "--timeout", "5", id]).then(() => {}).catch((error: unknown) => {
      stopping = undefined;
      throw error;
    });
    return stopping;
  }
  try {
    const published = await docker(["port", id, "5432/tcp"]);
    const match = /^127\.0\.0\.1:([0-9]+)$/.exec(published);
    const port = Number(match?.[1]);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("Expected a loopback Docker fixture port");
    }
    const url = `postgres://postgres:${password}@127.0.0.1:${port}/oars`;
    await ready(url);
    return { url, stop };
  } catch (error) {
    try {
      await stop();
    } catch (cleanup) {
      throw new AggregateError([error, cleanup], "Failed to start and stop the PostgreSQL fixture");
    }
    throw error;
  }
}

export async function startPostgresFixture(): Promise<{ url: string; stop: () => Promise<void> }> {
  if (useDocker) {
    return startDockerPostgres();
  }

  const url = parseLocalPostgresUrl(localUrl ?? "");
  const maintenanceUrl = url.href;
  const database = `oars_test_${randomUUID().replaceAll("-", "")}`;
  await fixtureStatement(maintenanceUrl, `CREATE DATABASE ${database} TEMPLATE template0`);

  url.pathname = `/${database}`;
  return {
    url: url.href,
    stop: () => fixtureStatement(maintenanceUrl, `DROP DATABASE ${database}`)
  };
}

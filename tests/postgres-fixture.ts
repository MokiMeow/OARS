import { randomUUID } from "node:crypto";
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

export async function startPostgresFixture(): Promise<{ url: string; stop: () => Promise<void> }> {
  if (useDocker) {
    const { GenericContainer, Wait } = await import("testcontainers");
    const postgres = await new GenericContainer("postgres:16-alpine")
      .withExposedPorts(5432)
      .withEnvironment({
        POSTGRES_PASSWORD: "postgres",
        POSTGRES_USER: "postgres",
        POSTGRES_DB: "oars"
      })
      .withWaitStrategy(Wait.forListeningPorts())
      .start();
    return {
      url: `postgres://postgres:postgres@${postgres.getHost()}:${postgres.getMappedPort(5432)}/oars`,
      stop: async () => { await postgres.stop(); }
    };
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

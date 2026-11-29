import { expect, it } from "vitest";
import { parseLocalPostgresUrl } from "./postgres-fixture.js";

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

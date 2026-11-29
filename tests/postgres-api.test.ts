import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { expect, it } from "vitest";
import { describePostgres, startPostgresFixture } from "./postgres-fixture.js";
import { buildServer } from "../src/api/server.js";
import { createPlatformContext } from "../src/core/services/platform-context.js";
import { createId } from "../src/lib/id.js";
import type { PlatformContextOptions } from "../src/core/services/platform-context.js";

const adminAuthHeader = {
  authorization: "Bearer dev_admin_token"
};

function cleanup(paths: string[]): void {
  for (const path of paths) {
    if (existsSync(path)) {
      rmSync(path, { force: true, recursive: true });
    }
  }
}

function createTestServer(options?: PlatformContextOptions) {
  const suffix = createId("test");
  const baseDir = mkdtempSync(join(tmpdir(), `oars-${suffix}-`));
  const keyFilePath = join(baseDir, `${suffix}-keys.json`);
  const ledgerFilePath = join(baseDir, `${suffix}-ledger.ndjson`);
  const vaultFilePath = join(baseDir, `${suffix}-vault.json`);
  const backupRootPath = options?.backupRootPath ?? join(baseDir, `${suffix}-backups`);
  const drillReportsPath = options?.drillReportsPath ?? join(baseDir, `${suffix}-drill-reports`);
  const drillWorkspacePath = options?.drillWorkspacePath ?? join(baseDir, `${suffix}-drill-workspace`);
  const context = createPlatformContext({
    dataFilePath: join(baseDir, "state.json"),
    keyFilePath,
    ledgerFilePath,
    vaultFilePath,
    backupRootPath,
    drillReportsPath,
    drillWorkspacePath,
    ...options
  });
  const app = buildServer(context);
  return {
    app,
    baseDir
  };
}

describePostgres("OARS API (Postgres store)", () => {
  it("executes action flow and verifies receipts end-to-end", async ({ onTestFinished }) => {
    const postgres = await startPostgresFixture();
    onTestFinished(postgres.stop);
    const options: PlatformContextOptions = {
      storeMode: "postgres",
      postgresUrl: postgres.url
    };
    const { app, baseDir } = createTestServer(options);
    const replica = createTestServer(options);

    try {
      const startup = await Promise.all([app, replica.app].map((server) => server.inject({
        method: "GET", url: "/v1/policies?tenantId=tenant_alpha", headers: adminAuthHeader
      })));
      expect(startup.map((response) => response.statusCode)).toEqual([200, 200]);

      const requestPolicy = (method: "GET" | "POST", url: string, payload?: { tenantId: string; version: string; rules: unknown[] }) =>
        app.inject({ method, url, headers: adminAuthHeader, ...(payload ? { payload } : {}) });
      const versions = [];
      for (const version of ["v1", "v2", "v3"]) {
        const created = await requestPolicy("POST", "/v1/policies", {
          tenantId: "tenant_alpha",
          version,
          rules: [{ id: "approve-high", description: "Require approval for high risk", priority: 1, match: { riskTiers: ["high"] }, decision: "approve" }]
        });
        expect(created.statusCode).toBe(201);
        versions.push(created.json<{ id: string }>().id);
      }
      const [first, second, third] = versions;
      const published = await requestPolicy("POST", `/v1/policies/${first}/publish`);
      expect(published.statusCode).toBe(200);
      const rollbacks = await Promise.all([second, third].map(async (id) => {
        const reply = await requestPolicy("POST", `/v1/policies/${id}/rollback`);
        expect(reply.statusCode).toBe(200);
        return reply.json<{ policy: { id: string }; previousPublishedPolicyId: string }>();
      }));
      const policies = await requestPolicy("GET", "/v1/policies?tenantId=tenant_alpha");
      const active = policies.json<{ items: Array<{ id: string; status: string }> }>().items.filter((policy) => policy.status === "published");
      expect(active).toHaveLength(1);
      const final = rollbacks.find((rollback) => rollback.policy.id === active[0]?.id);
      const preceding = rollbacks.find((rollback) => rollback !== final);
      expect(final?.previousPublishedPolicyId).toBe(preceding?.policy.id);
      expect(preceding?.previousPublishedPolicyId).toBe(first);

      const actionResponse = await app.inject({
        method: "POST",
        url: "/v1/actions",
        headers: {
          ...adminAuthHeader,
          "Idempotency-Key": "idem_pg_1"
        },
        payload: {
          tenantId: "tenant_alpha",
          agentId: "agent_pg",
          userContext: { userId: "user_pg" },
          resource: {
            toolId: "jira",
            operation: "create_ticket",
            target: "project:SEC"
          },
          input: {
            summary: "Postgres store action"
          }
        }
      });

      expect(actionResponse.statusCode).toBe(202);
      const actionBody = actionResponse.json() as { actionId: string; state: string; receiptId: string };
      expect(actionBody.actionId).toMatch(/^act_/);
      expect(actionBody.receiptId).toMatch(/^rcpt_/);
      expect(actionBody.state).toBe("executed");

      const actionRead = await app.inject({
        method: "GET",
        url: `/v1/actions/${actionBody.actionId}`,
        headers: adminAuthHeader
      });
      expect(actionRead.statusCode).toBe(200);
      const actionReadBody = actionRead.json() as { receipts: { id: string }[] };
      expect(actionReadBody.receipts.length).toBeGreaterThanOrEqual(2);

      const verify = await app.inject({
        method: "POST",
        url: "/v1/receipts/verify",
        headers: adminAuthHeader,
        payload: {
          receiptId: actionBody.receiptId
        }
      });
      expect(verify.statusCode).toBe(200);
      const verifyBody = verify.json() as { isSignatureValid: boolean; isChainValid: boolean; isSchemaValid: boolean };
      expect(verifyBody.isSignatureValid).toBe(true);
      expect(verifyBody.isChainValid).toBe(true);
      expect(verifyBody.isSchemaValid).toBe(true);

      const replay = await app.inject({
        method: "POST",
        url: "/v1/actions",
        headers: {
          ...adminAuthHeader,
          "Idempotency-Key": "idem_pg_1"
        },
        payload: {
          tenantId: "tenant_alpha",
          agentId: "agent_pg",
          userContext: { userId: "user_pg" },
          resource: {
            toolId: "jira",
            operation: "create_ticket",
            target: "project:SEC"
          },
          input: {
            summary: "Postgres store action"
          }
        }
      });
      expect(replay.statusCode).toBe(202);
      const replayBody = replay.json() as { actionId: string };
      expect(replayBody.actionId).toBe(actionBody.actionId);

      // A leftover local state file cannot make a file-only backup look
      // complete when the active action and policy data live in PostgreSQL.
      const stalePath = join(baseDir, "state.json");
      const staleState = '{"actions":[]}';
      writeFileSync(stalePath, staleState, "utf8");
      const backupStatus = await app.inject({
        method: "GET", url: "/v1/admin/backups/status", headers: adminAuthHeader
      });
      expect(backupStatus.json()).toMatchObject({
        fileOperationsAvailable: false,
        unavailableReason: expect.stringContaining("PostgreSQL"),
        backupCount: 0
      });
      for (const [url, payload] of [
        ["/v1/admin/backups", {}],
        ["/v1/admin/backups/restore", { backupId: "bkp_fixture" }],
        ["/v1/admin/backups/drills", {}]
      ] as const) {
        const response = await app.inject({ method: "POST", url, headers: adminAuthHeader, payload });
        expect(response.statusCode).toBe(409);
        expect(response.json()).toMatchObject({ error: { message: expect.stringContaining("PostgreSQL") } });
      }
      expect(readFileSync(stalePath, "utf8")).toBe(staleState);
      const history = await app.inject({
        method: "GET", url: "/v1/admin/backups", headers: adminAuthHeader
      });
      expect(history.statusCode).toBe(200);
      expect(history.json()).toEqual({ items: [] });

      const missing = new URL(postgres.url);
      missing.pathname += "_missing";
      const failed = createTestServer({ ...options, postgresUrl: missing.href });
      try {
        await expect(failed.app.listen({ host: "127.0.0.1", port: 0 })).rejects.toMatchObject({ code: "3D000" });
        expect(failed.app.server.listening).toBe(false);
      } finally {
        try {
          await failed.app.close();
        } finally {
          cleanup([failed.baseDir]);
        }
      }
    } finally {
      try {
        await Promise.all([app.close(), replica.app.close()]);
      } finally {
        cleanup([baseDir, replica.baseDir]);
      }
    }
  }, 120_000);
});

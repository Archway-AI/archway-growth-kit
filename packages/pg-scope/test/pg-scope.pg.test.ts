import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  ARCHWAY_ORG_GUC,
  ARCHWAY_SYSTEM_SCOPE_GUC,
  ARCHWAY_WORKSPACE_GUC,
  buildLeastPrivilegeRoleSql,
  buildScopeHelperFunctionSql,
  buildSystemScopeFunctionSql,
  buildTenantRlsPolicySql,
  createPgScope,
  isPgContractGateError,
  isPgScopeNestingError,
  normalizePg18SchemaDump,
  PG_ERROR_CODES,
  runDetachedFromScope,
  verifyPgContractGate,
  type PgClientLike,
} from "../src/index.ts";

const TEST_DATABASE_URL = process.env.PG_SCOPE_TEST_DATABASE_URL ?? process.env.DATABASE_URL;

const WS_A = "11111111-1111-4111-8111-111111111111";
const WS_B = "22222222-2222-4222-8222-222222222222";
const ORG_A = "org_alpha_01";
const ORG_B = "org_beta_02";

function withRoleCredentials(baseUrl: string, role: string, password: string): string {
  const parsed = new URL(baseUrl);
  parsed.username = role;
  parsed.password = password;
  return parsed.toString();
}

function findPgDump18Binary(): string | null {
  const candidates = [
    process.env.PG_DUMP_BIN,
    "pg_dump",
    "/opt/homebrew/opt/postgresql@18/bin/pg_dump",
    "/opt/homebrew/bin/pg_dump",
    "/usr/lib/postgresql/18/bin/pg_dump",
  ].filter((c): c is string => typeof c === "string" && c.length > 0);

  for (const bin of candidates) {
    try {
      const out = execFileSync(bin, ["--version"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
      });
      if (/pg_dump \(PostgreSQL\) 18\./.test(out)) {
        return bin;
      }
    } catch {
      // Try next candidate
    }
  }
  return null;
}

describe.runIf(Boolean(TEST_DATABASE_URL))(
  "@archwayai/pg-scope live PostgreSQL 18 behavioral & catalog conformance",
  () => {
    const suffix = randomBytes(4).toString("hex");
    const schema = `scope_it_${suffix}`;
    const badSchema = `scope_bad_${suffix}`;
    const appRole = `scope_app_${suffix}`;
    const workerRole = `scope_wrk_${suffix}`;
    const backupRole = `scope_bak_${suffix}`;
    const rolePassword = `pw_${randomBytes(12).toString("hex")}`;

    let adminPool!: Pool;
    let appSinglePool!: Pool;
    let appMultiPool!: Pool;
    let workerPool!: Pool;
    let backupPool!: Pool;

    beforeAll(async () => {
      const baseUrl = TEST_DATABASE_URL as string;
      adminPool = new Pool({ connectionString: baseUrl, max: 4 });

      await adminPool.query(`CREATE SCHEMA "${schema}"`);

      // Tenant UUID table (dual-GUC transition: app.workspace_id + archway.workspace_id)
      await adminPool.query(`
        CREATE TABLE "${schema}"."tenant_items" (
          id uuid PRIMARY KEY DEFAULT uuidv7(),
          workspace_id uuid NOT NULL,
          label text NOT NULL,
          created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX "tenant_items_ws_label_idx"
          ON "${schema}"."tenant_items" (workspace_id, label);
        COMMENT ON TABLE "${schema}"."tenant_items"
          IS 'Tenant-scoped UUID items protected by forced RLS';
      `);

      // Text org_id table (single-GUC canonical app.org_id)
      await adminPool.query(`
        CREATE TABLE "${schema}"."org_events" (
          id uuid PRIMARY KEY DEFAULT uuidv7(),
          org_id text NOT NULL,
          label text NOT NULL,
          created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX "org_events_org_label_idx"
          ON "${schema}"."org_events" (org_id, label);
        COMMENT ON TABLE "${schema}"."org_events"
          IS 'Text org-scoped events protected by forced RLS';
      `);

      // Explicit non-tenant metadata table
      await adminPool.query(`
        CREATE TABLE "${schema}"."migration_ledger" (
          version text PRIMARY KEY,
          applied_at timestamptz NOT NULL DEFAULT now()
        );
        COMMENT ON TABLE "${schema}"."migration_ledger"
          IS 'Global schema migration ledger (non-tenant)';
      `);

      // Install generated PG18 scope helper functions
      await adminPool.query(
        buildScopeHelperFunctionSql({
          schema,
          functionName: "archway_workspace_id",
          guc: ARCHWAY_WORKSPACE_GUC,
          legacyGuc: "archway.workspace_id",
          returnType: "uuid",
          comment: "Canonical + legacy dual-GUC workspace UUID helper",
        }),
      );
      await adminPool.query(
        buildScopeHelperFunctionSql({
          schema,
          functionName: "archway_org_id",
          guc: ARCHWAY_ORG_GUC,
          returnType: "text",
          comment: "Canonical text org scope helper",
        }),
      );
      await adminPool.query(
        buildSystemScopeFunctionSql({
          schema,
          functionName: "archway_is_system_scope",
          workerRole,
          guc: ARCHWAY_SYSTEM_SCOPE_GUC,
          legacyGuc: "archway.system_scope",
          comment: "DB-role-authorized cross-tenant worker system scope helper",
        }),
      );

      // Provision least-privilege NOSUPERUSER NOBYPASSRLS roles & explicit grants
      await adminPool.query(
        buildLeastPrivilegeRoleSql({
          schema,
          appRole,
          workerRole,
          backupRole,
          scopeFunctions: [
            { schema, name: "archway_workspace_id" },
            { schema, name: "archway_org_id" },
          ],
          workerOnlyFunctions: [{ schema, name: "archway_is_system_scope" }],
          tables: [
            {
              schema,
              name: "tenant_items",
              appPrivileges: ["SELECT", "INSERT", "UPDATE", "DELETE"],
              workerPrivileges: ["SELECT", "INSERT", "UPDATE", "DELETE"],
              backupSelect: true,
            },
            {
              schema,
              name: "org_events",
              appPrivileges: ["SELECT", "INSERT", "UPDATE", "DELETE"],
              workerPrivileges: ["SELECT"],
              backupSelect: true,
            },
          ],
        }),
      );

      // Install forced RLS policies targeting appRole + separate workerRole policy
      await adminPool.query(
        buildTenantRlsPolicySql({
          schema,
          table: "tenant_items",
          tenantColumn: "workspace_id",
          helperSchema: schema,
          helperFunction: "archway_workspace_id",
          tenantRoles: [appRole, workerRole],
          workerPolicy: {
            role: workerRole,
            helperSchema: schema,
            helperFunction: "archway_is_system_scope",
          },
        }),
      );
      await adminPool.query(
        buildTenantRlsPolicySql({
          schema,
          table: "org_events",
          tenantColumn: "org_id",
          helperSchema: schema,
          helperFunction: "archway_org_id",
          tenantRoles: [appRole],
        }),
      );

      // Assign random passwords for login pools
      for (const role of [appRole, workerRole, backupRole]) {
        await adminPool.query(`ALTER ROLE "${role}" WITH LOGIN PASSWORD '${rolePassword}'`);
      }

      appSinglePool = new Pool({
        connectionString: withRoleCredentials(baseUrl, appRole, rolePassword),
        max: 1,
      });
      appMultiPool = new Pool({
        connectionString: withRoleCredentials(baseUrl, appRole, rolePassword),
        max: 3,
      });
      workerPool = new Pool({
        connectionString: withRoleCredentials(baseUrl, workerRole, rolePassword),
        max: 1,
      });
      backupPool = new Pool({
        connectionString: withRoleCredentials(baseUrl, backupRole, rolePassword),
        max: 1,
      });
    });

    afterAll(async () => {
      await Promise.all([
        appSinglePool?.end().catch(() => undefined),
        appMultiPool?.end().catch(() => undefined),
        workerPool?.end().catch(() => undefined),
        backupPool?.end().catch(() => undefined),
      ]);
      if (adminPool) {
        await adminPool
          .query(`DROP SCHEMA IF EXISTS "${badSchema}" CASCADE`)
          .catch(() => undefined);
        await adminPool.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`).catch(() => undefined);
        for (const role of [appRole, workerRole, backupRole]) {
          await adminPool.query(`DROP OWNED BY "${role}" CASCADE`).catch(() => undefined);
          await adminPool.query(`DROP ROLE IF EXISTS "${role}"`).catch(() => undefined);
        }
        await adminPool.end().catch(() => undefined);
      }
    });

    it("passes all 14 catalog + behavioral checks in verifyPgContractGate for dual-GUC UUID tenancy under real PG18 least-privilege roles", async () => {
      const report = await verifyPgContractGate({
        appPool: appSinglePool,
        singleBackendPool: appSinglePool,
        workerPool,
        schemas: [schema],
        guc: ARCHWAY_WORKSPACE_GUC,
        legacyGuc: "archway.workspace_id",
        idKind: "uuid",
        systemScopeGuc: ARCHWAY_SYSTEM_SCOPE_GUC,
        legacySystemScopeGuc: "archway.system_scope",
        scopeHelper: { schema, name: "archway_workspace_id" },
        systemScopeHelper: { schema, name: "archway_is_system_scope" },
        workerRole,
        nonTenantTables: [`${schema}.migration_ledger`],
        requireNonOwner: true,
        requireSingleBackendReuse: true,
        probe: {
          schema,
          table: "tenant_items",
          tenantA: WS_A,
          tenantB: WS_B,
          insertRow: async (client: PgClientLike, tenantId: string, label: string) => {
            await client.query(
              `INSERT INTO "${schema}"."tenant_items" (workspace_id, label) VALUES ($1, $2)`,
              [tenantId, label],
            );
          },
          countVisibleRows: async (client: PgClientLike, labelPrefix: string) => {
            const res = await client.query<{ c: number }>(
              `SELECT count(*)::int AS c FROM "${schema}"."tenant_items" WHERE label LIKE $1`,
              [`${labelPrefix}%`],
            );
            return Number(res.rows[0]?.c ?? 0);
          },
          cleanup: async (labelPrefix: string) => {
            await adminPool.query(`DELETE FROM "${schema}"."tenant_items" WHERE label LIKE $1`, [
              `${labelPrefix}%`,
            ]);
          },
        },
      });

      expect(report.passed).toBe(true);
      expect(report.runtimeRole).toBe(appRole);
      expect(report.pgServerVersionNum).toBeGreaterThanOrEqual(180000);
      expect(report.results).toHaveLength(14);
      expect(report.results.every((entry) => entry.ok && entry.skipped !== true)).toBe(true);
    });

    it("passes verifyPgContractGate for canonical text org_id tenancy", async () => {
      const report = await verifyPgContractGate({
        appPool: appSinglePool,
        singleBackendPool: appSinglePool,
        schemas: [schema],
        guc: ARCHWAY_ORG_GUC,
        idKind: "text",
        scopeHelper: { schema, name: "archway_org_id" },
        nonTenantTables: [`${schema}.migration_ledger`],
        requireNonOwner: true,
        requireSingleBackendReuse: true,
        probe: {
          schema,
          table: "org_events",
          tenantA: ORG_A,
          tenantB: ORG_B,
          insertRow: async (client: PgClientLike, tenantId: string, label: string) => {
            await client.query(
              `INSERT INTO "${schema}"."org_events" (org_id, label) VALUES ($1, $2)`,
              [tenantId, label],
            );
          },
          countVisibleRows: async (client: PgClientLike, labelPrefix: string) => {
            const res = await client.query<{ c: number }>(
              `SELECT count(*)::int AS c FROM "${schema}"."org_events" WHERE label LIKE $1`,
              [`${labelPrefix}%`],
            );
            return Number(res.rows[0]?.c ?? 0);
          },
          cleanup: async (labelPrefix: string) => {
            await adminPool.query(`DELETE FROM "${schema}"."org_events" WHERE label LIKE $1`, [
              `${labelPrefix}%`,
            ]);
          },
        },
      });

      expect(report.passed).toBe(true);
      expect(report.results.every((entry) => entry.ok)).toBe(true);
    });

    it("enforces live nesting rules, isolated cross-scope checkout, worker dual-system-scope 22023 conflict, and detached hooks on PG18", async () => {
      const scope = createPgScope({
        pool: appMultiPool,
        guc: ARCHWAY_WORKSPACE_GUC,
        legacyGuc: "archway.workspace_id",
        idKind: "uuid",
      });

      await scope.withScope(WS_A, async ({ client }) => {
        // Cross-tenant nesting fails closed
        await expect(scope.withScope(WS_B, async () => "nope")).rejects.toSatisfy(
          (err: unknown) => isPgScopeNestingError(err) && err.code === "CROSS_SCOPE_NESTING",
        );

        // Explicit { isolated: true } executes in an independent PG18 transaction
        const otherVal = await scope.withScope(
          WS_B,
          async ({ client: isoClient }) => {
            const res = await isoClient.query<{ ws: string }>(
              `SELECT "${schema}"."archway_workspace_id"()::text AS ws`,
            );
            return res.rows[0]?.ws;
          },
          { isolated: true, readOnly: true },
        );
        expect(otherVal).toBe(WS_B);

        // Outer transaction still bound to WS_A
        const outerRes = await client.query<{ ws: string }>(
          `SELECT "${schema}"."archway_workspace_id"()::text AS ws`,
        );
        expect(outerRes.rows[0]?.ws).toBe(WS_A);

        // Detached callback can open a clean separate scope
        const detachedVal = await runDetachedFromScope(() =>
          scope.withScope(
            WS_B,
            async ({ client: detClient }) => {
              const res = await detClient.query<{ ws: string }>(
                `SELECT "${schema}"."archway_workspace_id"()::text AS ws`,
              );
              return res.rows[0]?.ws;
            },
            { readOnly: true },
          ),
        );
        expect(detachedVal).toBe(WS_B);
      });

      // Worker role rejects conflicting canonical vs legacy system_scope GUCs with SQLSTATE 22023
      const workerClient = await workerPool.connect();
      try {
        await workerClient.query("BEGIN");
        await workerClient.query(
          `SELECT pg_catalog.set_config($1, '1', true), pg_catalog.set_config($2, '0', true)`,
          [ARCHWAY_SYSTEM_SCOPE_GUC, "archway.system_scope"],
        );
        await expect(
          workerClient.query(`SELECT "${schema}"."archway_is_system_scope"()`),
        ).rejects.toMatchObject({ code: PG_ERROR_CODES.INVALID_PARAMETER_VALUE });
        await workerClient.query("ROLLBACK");
      } finally {
        workerClient.release();
      }
    });

    it("fails loudly in verifyPgContractGate when catalog, role posture, dual-GUC, or system-scope invariants are broken", async () => {
      await adminPool.query(`CREATE SCHEMA "${badSchema}"`);
      // Broken table: no FORCE RLS, naive timestamp, missing table comment, raw current_setting policy
      await adminPool.query(`
        CREATE TABLE "${badSchema}"."broken_items" (
          id uuid PRIMARY KEY DEFAULT uuidv7(),
          workspace_id uuid NOT NULL,
          label text NOT NULL,
          naive_ts timestamp without time zone NOT NULL DEFAULT now()
        );
        ALTER TABLE "${badSchema}"."broken_items" ENABLE ROW LEVEL SECURITY;
        CREATE POLICY raw_policy ON "${badSchema}"."broken_items"
          FOR ALL TO "${appRole}"
          USING (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid)
          WITH CHECK (workspace_id = NULLIF(current_setting('app.workspace_id', true), '')::uuid);
      `);
      // Create a genuine INVALID index (indisvalid = false) via failing UNIQUE INDEX CONCURRENTLY
      await adminPool.query(
        `INSERT INTO "${badSchema}"."broken_items" (workspace_id, label) VALUES ($1, 'dup'), ($1, 'dup')`,
        [WS_A],
      );
      await adminPool
        .query(
          `CREATE UNIQUE INDEX CONCURRENTLY "broken_items_dup_ux" ON "${badSchema}"."broken_items" (label)`,
        )
        .catch(() => undefined);
      await adminPool.query(`DELETE FROM "${badSchema}"."broken_items" WHERE label = 'dup'`);
      // Broken helper: VOLATILE + SECURITY DEFINER + no search_path + unsafe COALESCE dual-GUC
      await adminPool.query(`
        CREATE OR REPLACE FUNCTION "${badSchema}"."archway_workspace_id"()
        RETURNS uuid
        LANGUAGE sql
        VOLATILE
        SECURITY DEFINER
        AS $$
          SELECT COALESCE(
            NULLIF(pg_catalog.current_setting('app.workspace_id', true), '')::uuid,
            NULLIF(pg_catalog.current_setting('archway.workspace_id', true), '')::uuid
          );
        $$;
      `);
      // Broken system scope helper: lacks pg_has_role check!
      await adminPool.query(`
        CREATE OR REPLACE FUNCTION "${badSchema}"."archway_is_system_scope"()
        RETURNS boolean
        LANGUAGE sql
        STABLE
        SECURITY INVOKER
        PARALLEL RESTRICTED
        SET search_path = pg_catalog
        AS $$
          SELECT COALESCE(pg_catalog.current_setting('app.system_scope', true), '') = '1';
        $$;
      `);
      await adminPool.query(`
        GRANT USAGE ON SCHEMA "${badSchema}" TO "${appRole}";
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "${badSchema}"."broken_items" TO "${appRole}";
        GRANT EXECUTE ON FUNCTION "${badSchema}"."archway_workspace_id"() TO "${appRole}";
        GRANT EXECUTE ON FUNCTION "${badSchema}"."archway_is_system_scope"() TO "${appRole}";
      `);

      const brokenReport = await verifyPgContractGate({
        appPool: appSinglePool,
        schemas: [badSchema],
        guc: ARCHWAY_WORKSPACE_GUC,
        legacyGuc: "archway.workspace_id",
        scopeHelper: { schema: badSchema, name: "archway_workspace_id" },
        systemScopeHelper: { schema: badSchema, name: "archway_is_system_scope" },
        workerRole,
        throwOnFailure: false,
        probe: {
          schema: badSchema,
          table: "broken_items",
          tenantA: WS_A,
          tenantB: WS_B,
          insertRow: async (client: PgClientLike, tenantId: string, label: string) => {
            await client.query(
              `INSERT INTO "${badSchema}"."broken_items" (workspace_id, label) VALUES ($1, $2)`,
              [tenantId, label],
            );
          },
          countVisibleRows: async (client: PgClientLike, labelPrefix: string) => {
            const res = await client.query<{ c: number }>(
              `SELECT count(*)::int AS c FROM "${badSchema}"."broken_items" WHERE label LIKE $1`,
              [`${labelPrefix}%`],
            );
            return Number(res.rows[0]?.c ?? 0);
          },
        },
      });

      expect(brokenReport.passed).toBe(false);
      const failedIds = new Set(brokenReport.results.filter((r) => !r.ok).map((r) => r.id));
      expect(failedIds.has("catalog-forced-rls")).toBe(true);
      expect(failedIds.has("catalog-no-naive-timestamps")).toBe(true);
      expect(failedIds.has("catalog-valid-indexes")).toBe(true);
      expect(failedIds.has("catalog-table-comments")).toBe(true);
      expect(failedIds.has("catalog-helper-functions")).toBe(true);
      expect(failedIds.has("catalog-no-raw-current-setting-policies")).toBe(true);
      expect(failedIds.has("behavior-dual-guc-conflict-rejection")).toBe(true);
      expect(failedIds.has("behavior-wrong-role-system-scope-denial")).toBe(true);

      // Running with a superuser adminPool MUST fail catalog-runtime-role-posture and throw PgContractGateError
      await expect(
        verifyPgContractGate({
          appPool: adminPool,
          schemas: [schema],
          guc: ARCHWAY_WORKSPACE_GUC,
          scopeHelper: { schema, name: "archway_workspace_id" },
          nonTenantTables: [`${schema}.migration_ledger`],
          requireSingleBackendReuse: false,
          probe: {
            schema,
            table: "tenant_items",
            tenantA: WS_A,
            tenantB: WS_B,
            insertRow: async (client: PgClientLike, tenantId: string, label: string) => {
              await client.query(
                `INSERT INTO "${schema}"."tenant_items" (workspace_id, label) VALUES ($1, $2)`,
                [tenantId, label],
              );
            },
            countVisibleRows: async (client: PgClientLike, labelPrefix: string) => {
              const res = await client.query<{ c: number }>(
                `SELECT count(*)::int AS c FROM "${schema}"."tenant_items" WHERE label LIKE $1`,
                [`${labelPrefix}%`],
              );
              return Number(res.rows[0]?.c ?? 0);
            },
            cleanup: async (labelPrefix: string) => {
              await adminPool.query(`DELETE FROM "${schema}"."tenant_items" WHERE label LIKE $1`, [
                `${labelPrefix}%`,
              ]);
            },
          },
        }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          isPgContractGateError(err) &&
          err.report.results.some((r) => r.id === "catalog-runtime-role-posture" && !r.ok),
      );
    });

    it("normalizes two real PostgreSQL 18 pg_dump --schema-only runs into identical snapshots when pg_dump 18 is available", () => {
      const pgDump18 = findPgDump18Binary();
      if (!pgDump18) {
        return;
      }
      const baseUrl = TEST_DATABASE_URL as string;
      const args = ["--schema-only", "--no-owner", "--no-privileges", "-n", schema, baseUrl];
      const dump1 = execFileSync(pgDump18, args, { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 });
      const dump2 = execFileSync(pgDump18, args, { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 });

      // PG18 emits a fresh random \restrict token on every pg_dump invocation
      expect(dump1).toMatch(/^\\restrict\s+\S+/m);
      expect(dump1).not.toBe(dump2);
      expect(normalizePg18SchemaDump(dump1)).toBe(normalizePg18SchemaDump(dump2));
    });
  },
);

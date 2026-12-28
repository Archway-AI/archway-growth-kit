import { randomBytes } from "node:crypto";
import { Pool, type PoolClient } from "pg";
import { describe, expect, it } from "vitest";
import {
  assertPrivilegePosture,
  capturePrivilegeManifest,
  PgPrivilegePostureError,
  type PgAclFact,
  type PgPrivilegeManifest,
  type PgPrivilegeRequirements,
  type PgQueryClient,
} from "../src/privileges.ts";

const databaseUrl = process.env.PG_SCOPE_TEST_DATABASE_URL ?? process.env.DATABASE_URL;
type Filter = (
  sql: string,
  rows: readonly Record<string, unknown>[],
) => readonly Record<string, unknown>[];

interface Fixture {
  admin: Pool;
  pool: Pool;
  database: string;
  app: string;
  group: string;
  owner: string;
  requirements: PgPrivilegeRequirements;
  capture(filter?: Filter): Promise<PgPrivilegeManifest>;
}

function violation(
  manifest: PgPrivilegeManifest,
  requirements: PgPrivilegeRequirements,
  code: string,
  identity: readonly string[],
) {
  try {
    assertPrivilegePosture(manifest, requirements);
    throw new Error("expected posture failure");
  } catch (error) {
    expect(error).toBeInstanceOf(PgPrivilegePostureError);
    expect((error as PgPrivilegePostureError).violations).toContainEqual({ code, identity });
  }
}

async function withFixture(run: (fixture: Fixture) => Promise<void>): Promise<void> {
  const suffix = randomBytes(8).toString("hex");
  const database = `coverage_db_${suffix}`;
  const app = `coverage_app_${suffix}`;
  const group = `coverage_group_${suffix}`;
  const admin = new Pool({ connectionString: databaseUrl, max: 1 });
  const createdRoles: string[] = [];
  let createdDatabase = false;
  let pool: Pool | undefined;
  try {
    const server = await admin.query<{ version: number; owner: string }>(
      "SELECT current_setting('server_version_num')::int AS version, current_user AS owner",
    );
    expect(server.rows[0]!.version).toBeGreaterThanOrEqual(180000);
    expect(server.rows[0]!.version).toBeLessThan(190000);
    const owner = server.rows[0]!.owner;
    for (const role of [app, group]) {
      await admin.query(`CREATE ROLE "${role}" NOLOGIN NOSUPERUSER NOBYPASSRLS`);
      createdRoles.push(role);
    }
    await admin.query(`CREATE DATABASE "${database}"`);
    createdDatabase = true;
    const url = new URL(databaseUrl as string);
    url.pathname = `/${database}`;
    pool = new Pool({ connectionString: url.toString(), max: 1 });
    await pool.query(`
      REVOKE ALL ON DATABASE "${database}" FROM PUBLIC;
      CREATE SCHEMA audit;
      CREATE TABLE audit.items (id integer);
      ALTER TABLE audit.items ENABLE ROW LEVEL SECURITY;
      ALTER TABLE audit.items FORCE ROW LEVEL SECURITY;
      CREATE POLICY tenant ON audit.items TO "${app}" USING (true) WITH CHECK (true);
      GRANT USAGE ON SCHEMA audit TO "${app}";
      GRANT SELECT ON audit.items TO "${app}";
    `);
    const fixturePool = pool;
    const grants = (pairs: readonly (readonly [string, readonly string[]])[]): PgAclFact[] =>
      pairs.flatMap(([name, privileges]) =>
        privileges.map((privilege) => ({
          grantor: owner,
          grantee: { kind: "role" as const, name },
          privilege,
          grantable: false,
        })),
      );
    const requirements: PgPrivilegeRequirements = {
      database: {
        identity: ["current_database"],
        owner,
        acl: grants([[owner, ["CREATE", "CONNECT", "TEMPORARY"]]]),
      },
      schemas: [
        {
          identity: ["audit"],
          owner,
          acl: grants([
            [owner, ["CREATE", "USAGE"]],
            [app, ["USAGE"]],
          ]),
        },
      ],
      relations: [
        {
          identity: ["audit", "items"],
          owner,
          acl: grants([
            [
              owner,
              [
                "SELECT",
                "INSERT",
                "UPDATE",
                "DELETE",
                "TRUNCATE",
                "REFERENCES",
                "TRIGGER",
                "MAINTAIN",
              ],
            ],
            [app, ["SELECT"]],
          ]),
          columns: [{ name: "id", acl: [] }],
        },
      ],
      policies: [
        {
          identity: ["audit", "items", "tenant"],
          command: "*",
          permissive: true,
          roles: [{ kind: "role", name: app }],
          using: "true",
          check: "true",
        },
      ],
      routines: [],
      nonTenantTables: [],
      reviewedExtensionObjects: [],
      reviewedViews: [],
      allowedMemberships: [],
      allowedMembershipAdmins: [],
    };
    const capture = async (filter?: Filter) => {
      const client: PoolClient = await fixturePool.connect();
      try {
        await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
        await client.query("SET LOCAL search_path = pg_catalog, pg_temp");
        await client.query("SET LOCAL quote_all_identifiers = off");
        await client.query("SET LOCAL standard_conforming_strings = on");
        await client.query("SET LOCAL DateStyle = 'ISO, YMD'");
        await client.query("SET LOCAL IntervalStyle = postgres");
        await client.query("SET LOCAL TimeZone = 'UTC'");
        const proxy = {
          query: async (sql: string, values?: unknown[]) => {
            const result = await client.query(sql, values);
            return { rows: filter ? filter(sql, result.rows) : result.rows };
          },
        } as PgQueryClient;
        const manifest = await capturePrivilegeManifest(proxy, {
          schemas: ["audit"],
          roles: [app],
          runtimeRole: app,
        });
        await client.query("COMMIT");
        return manifest;
      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally {
        client.release();
      }
    };
    await run({ admin, pool: fixturePool, database, app, group, owner, requirements, capture });
  } finally {
    await pool?.end();
    try {
      if (createdDatabase) await admin.query(`DROP DATABASE "${database}"`);
      for (const role of createdRoles.reverse()) await admin.query(`DROP ROLE "${role}"`);
    } finally {
      await admin.end();
    }
  }
}

describe.runIf(Boolean(databaseUrl))("privilege capture coverage on PostgreSQL 18", () => {
  it("records the implicit database-owner role and fails ownership control", async () => {
    await withFixture(async ({ admin, database, app, owner, requirements, capture }) => {
      const baseline = await capture();
      expect(() => assertPrivilegePosture(baseline, requirements)).not.toThrow();
      await admin.query(`ALTER DATABASE "${database}" OWNER TO "${app}"`);
      const changed = await capture();
      expect(changed.implicitMemberships).toContainEqual({
        member: app,
        role: "pg_database_owner",
      });
      violation(changed, requirements, "RUNTIME_OWNER_CONTROL", ["current_database"]);
      await admin.query(`ALTER DATABASE "${database}" OWNER TO "${owner}"`);
      assertPrivilegePosture(await capture(), requirements);
    });
  });

  it("requires explicit review of extension-owned relations", async () => {
    await withFixture(async ({ pool, requirements, capture }) => {
      const baseline = await capture();
      expect(() => assertPrivilegePosture(baseline, requirements)).not.toThrow();
      await pool.query(
        "CREATE EXTENSION hstore WITH SCHEMA public; ALTER EXTENSION hstore ADD TABLE audit.items",
      );
      const changed = await capture();
      expect(changed.relations.find((r) => r.identity[1] === "items")?.extension).toBe("hstore");
      violation(changed, requirements, "UNREVIEWED_EXTENSION_OBJECT", ["audit", "items"]);
      expect(() =>
        assertPrivilegePosture(changed, {
          ...requirements,
          reviewedExtensionObjects: [{ kind: "relation", identity: ["audit", "items"] }],
        }),
      ).not.toThrow();
      await pool.query("ALTER EXTENSION hstore DROP TABLE audit.items; DROP EXTENSION hstore");
      assertPrivilegePosture(await capture(), requirements);
    });
  });

  it("rejects inconsistent role-graph and ACL reads", async () => {
    await withFixture(async ({ app, requirements, capture }) => {
      assertPrivilegePosture(await capture(), requirements);
      await expect(
        capture((sql, rows) =>
          sql.includes("WITH RECURSIVE reachable") ? rows.filter((r) => r.name !== app) : rows,
        ),
      ).rejects.toThrow("Incomplete privilege role graph");
      await expect(
        capture((sql, rows) =>
          sql.startsWith("SELECT grantor.rolname") && sql.includes("pg_catalog.pg_class o")
            ? []
            : rows,
        ),
      ).rejects.toThrow("Incomplete privilege ACL");
      assertPrivilegePosture(await capture(), requirements);
    });
  });

  it("rejects schema CREATE through a SET-switchable role", async () => {
    await withFixture(async ({ pool, app, group, requirements, capture }) => {
      assertPrivilegePosture(await capture(), requirements);
      await pool.query(
        `GRANT "${group}" TO "${app}" WITH INHERIT FALSE, SET TRUE; GRANT CREATE ON SCHEMA audit TO "${group}"`,
      );
      const changed = await capture();
      expect(changed.roleChecks.find((r) => r.subject === app && r.target === group)).toMatchObject(
        { member: true, usage: false, set: true },
      );
      violation(changed, { ...requirements, allowedMemberships: [[app, group]] }, "SCHEMA_CREATE", [
        "audit",
      ]);
      await pool.query(
        `REVOKE CREATE ON SCHEMA audit FROM "${group}"; REVOKE "${group}" FROM "${app}"`,
      );
      assertPrivilegePosture(await capture(), requirements);
    });
  });
});

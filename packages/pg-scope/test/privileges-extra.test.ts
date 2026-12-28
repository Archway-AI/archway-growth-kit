import { randomBytes } from "node:crypto";
import { Pool } from "pg";
import { describe, expect, it } from "vitest";
import {
  assertPrivilegePosture,
  capturePrivilegeManifest,
  diffPrivilegeManifests,
  PgPrivilegePostureError,
  type PgPrivilegeManifest,
  type PgPrivilegeRequirements,
  type PgQueryClient,
} from "../src/privileges.ts";

const url = process.env.PG_SCOPE_TEST_DATABASE_URL ?? process.env.DATABASE_URL;
const subject = { kind: "role", name: "app" } as const;
const routineId = ["audit", "read", "pg_catalog.int4"];
const policy = {
  identity: ["audit", "item", "tenant"],
  command: "*",
  permissive: true,
  roles: [subject],
  using: "true",
  check: null,
} as const;
const base: PgPrivilegeManifest = {
  version: 1,
  serverMajor: 18,
  scope: { schemas: ["audit"], roles: ["app"], runtimeRole: "app", workerRole: null },
  database: {
    identity: ["current_database"],
    owner: "owner",
    aclDefault: false,
    acl: [],
    access: [],
  },
  schemas: [{ identity: ["audit"], owner: "owner", aclDefault: false, acl: [], access: [] }],
  roles: [
    {
      name: "app",
      superuser: false,
      bypassRls: false,
      canLogin: false,
      inherit: true,
      createDb: false,
      createRole: false,
      replication: false,
    },
    {
      name: "owner",
      superuser: false,
      bypassRls: false,
      canLogin: false,
      inherit: true,
      createDb: false,
      createRole: false,
      replication: false,
    },
  ],
  memberships: [],
  implicitMemberships: [],
  roleChecks: [],
  relations: [
    {
      identity: ["audit", "item"],
      owner: "owner",
      aclDefault: false,
      acl: [],
      access: [],
      kind: "r",
      partition: false,
      parents: [],
      outOfScopeChildren: [],
      pendingDetach: false,
      extension: null,
      rowSecurity: true,
      forceRowSecurity: true,
      securityInvoker: false,
      columns: [],
    },
  ],
  policies: [policy],
  routines: [
    {
      identity: routineId,
      owner: "owner",
      aclDefault: false,
      acl: [],
      access: [],
      kind: "f",
      extension: null,
      searchPath: ["pg_catalog, pg_temp"],
    },
  ],
};
const expectations: PgPrivilegeRequirements = {
  database: { identity: ["current_database"], owner: "owner", acl: [] },
  schemas: [{ identity: ["audit"], owner: "owner", acl: [] }],
  relations: [{ identity: ["audit", "item"], owner: "owner", acl: [], columns: [] }],
  policies: [policy],
  routines: [
    { identity: routineId, owner: "owner", acl: [], callers: ["app"], grantOptionCallers: [] },
  ],
  nonTenantTables: [],
  reviewedViews: [],
  allowedMemberships: [],
  allowedMembershipAdmins: [],
  reviewedExtensionObjects: [],
};

function violation(manifest: PgPrivilegeManifest, code: string, identity: readonly string[]): void {
  try {
    assertPrivilegePosture(manifest, expectations);
    throw new Error("posture unexpectedly passed");
  } catch (error) {
    expect(error).toBeInstanceOf(PgPrivilegePostureError);
    expect((error as PgPrivilegePostureError).violations).toContainEqual({ code, identity });
  }
}

describe("posture expectations independent of capture", () => {
  it("accepts the independently declared baseline", () => {
    expect(() => assertPrivilegePosture(base, expectations)).not.toThrow();
  });

  it.each([
    null,
    [],
    [""],
    ["pg_catalog"],
    ["pg_temp, pg_catalog"],
    ["pg_catalog, public"],
    ['pg_catalog, "$user"'],
    ['"pg_catalog, pg_temp"'],
    ["pg_catalog, pg_temp, public"],
    ["pg_catalog, pg_temp", "pg_catalog, pg_temp"],
  ])("rejects unsafe definer search_path %j and clears on restore", (path) => {
    const changed = { ...base, routines: [{ ...base.routines[0]!, searchPath: path }] };
    violation(changed, "UNSAFE_SEARCH_PATH", routineId);
    expect(diffPrivilegeManifests(base, changed).changes).not.toEqual([]);
    expect(() => assertPrivilegePosture(base, expectations)).not.toThrow();
  });

  it.each([
    { command: "r" },
    { permissive: false },
    { roles: [{ kind: "public" } as const] },
    { using: "label = 'a  b'" },
    { check: "false" },
  ])("detects independent policy changes %j", (change) => {
    const changed = { ...base, policies: [{ ...policy, ...change }] };
    violation(changed, "POLICY_MISMATCH", policy.identity);
    const diff = diffPrivilegeManifests(base, changed);
    expect(diff.changes).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ kind: "policies", identity: policy.identity }),
      ]),
    );
    expect(() => assertPrivilegePosture(base, expectations)).not.toThrow();
  });

  it("rejects an unexpected routine and a missing expected routine", () => {
    violation({ ...base, routines: [] }, "MISSING_ROUTINE", routineId);
    const extraId = ["audit", "read", "pg_catalog.text"];
    violation(
      { ...base, routines: [...base.routines, { ...base.routines[0]!, identity: extraId }] },
      "UNEXPECTED_ROUTINE",
      extraId,
    );
  });
});

describe("query-only client failures", () => {
  const options = { schemas: ["audit"], roles: ["app"], runtimeRole: "app" };
  const settings = {
    version: 180001,
    isolation: "repeatable read",
    read_only: "on",
    search_path: "pg_catalog, pg_temp",
    quote_all: "off",
    strings: "on",
    date_style: "ISO, YMD",
    interval_style: "postgres",
    timezone: "UTC",
  };
  it.each([
    { ...settings, version: 170000 },
    { ...settings, version: 190000 },
    { ...settings, read_only: "off" },
    { ...settings, isolation: "read committed" },
    { ...settings, search_path: "public" },
    { ...settings, timezone: "Europe/Paris" },
  ])("rejects invalid capture settings %j", async (row) => {
    const client = { query: async () => ({ rows: [row] }) } as unknown as PgQueryClient;
    await expect(capturePrivilegeManifest(client, options)).rejects.toThrow();
  });
  it.each([
    ["missing transaction row", 1, [], "Incomplete privilege capture"],
    ["missing schema", 2, [], "Missing configured schema"],
    ["missing role", 3, [], "Missing configured role"],
    ["missing graph subject", 4, [], "Incomplete privilege role graph"],
    [
      "malformed role flag",
      4,
      [
        {
          oid: "10",
          name: "app",
          superuser: null,
          bypassRls: false,
          canLogin: false,
          inherit: true,
          createDb: false,
          createRole: false,
          replication: false,
        },
      ],
      "Incomplete privilege capture",
    ],
    ["missing membership row", 7, [{ count: 1 }], "Incomplete privilege membership edges"],
    ["missing role check", 8, [], "Incomplete privilege role checks"],
    [
      "malformed role check",
      8,
      [{ subject: "app", target: "app", member: null, usage: true, set: true, admin: false }],
      "Incomplete privilege capture",
    ],
  ])("rejects %s", async (_label, badIndex, badRows, message) => {
    const responses: unknown[][] = [
      [settings],
      [{ pid: 100, started: "fixed" }],
      [{ name: "audit" }],
      [{ name: "app" }],
      [
        {
          oid: "10",
          name: "app",
          superuser: false,
          bypassRls: false,
          canLogin: false,
          inherit: true,
          createDb: false,
          createRole: false,
          replication: false,
        },
      ],
      [],
      [],
      [{ count: 0 }],
      [{ subject: "app", target: "app", member: true, usage: true, set: true, admin: false }],
    ];
    responses[badIndex] = badRows;
    let calls = 0;
    const client = {
      query: async () => {
        if (calls >= responses.length) throw new Error("unexpected query");
        return { rows: responses[calls++] };
      },
    } as unknown as PgQueryClient;
    await expect(capturePrivilegeManifest(client, options)).rejects.toThrow(message);
    expect(calls).toBe(badIndex + 1);
  });

  it("rejects malformed later reads and redacts raw driver errors", async () => {
    let calls = 0;
    const client = {
      query: async () => ({ rows: ++calls === 1 ? [settings] : [{}] }),
    } as unknown as PgQueryClient;
    await expect(capturePrivilegeManifest(client, options)).rejects.toThrow(
      "Incomplete privilege capture",
    );
    const failing = {
      query: async () => {
        throw new Error("sensitive driver detail");
      },
    } as unknown as PgQueryClient;
    await expect(capturePrivilegeManifest(failing, options)).rejects.toThrow(
      "Privilege catalog query failed",
    );
  });
});

describe.runIf(Boolean(url))("security definer settings on PostgreSQL 18", () => {
  it("captures unsafe paths separately and restores the baseline", async () => {
    const suffix = randomBytes(8).toString("hex");
    const db = `extra_${suffix}`;
    const app = `extra_app_${suffix}`;
    const admin = new Pool({ connectionString: url, max: 1 });
    let databaseCreated = false;
    let roleCreated = false;
    let pool: Pool | undefined;
    try {
      await admin.query(`CREATE ROLE "${app}" NOLOGIN NOSUPERUSER NOBYPASSRLS`);
      roleCreated = true;
      await admin.query(`CREATE DATABASE "${db}"`);
      databaseCreated = true;
      const databaseUrl = new URL(url as string);
      databaseUrl.pathname = `/${db}`;
      pool = new Pool({ connectionString: databaseUrl.toString(), max: 1 });
      await pool.query(
        "CREATE SCHEMA audit; CREATE FUNCTION audit.f(integer) RETURNS integer LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS 'SELECT $1'",
      );
      const capture = async (): Promise<PgPrivilegeManifest> => {
        const client = await pool!.connect();
        try {
          await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
          await client.query("SET LOCAL search_path = pg_catalog, pg_temp");
          await client.query("SET LOCAL quote_all_identifiers = off");
          await client.query("SET LOCAL standard_conforming_strings = on");
          await client.query("SET LOCAL DateStyle = 'ISO, YMD'");
          await client.query("SET LOCAL IntervalStyle = postgres");
          await client.query("SET LOCAL TimeZone = 'UTC'");
          const manifest = await capturePrivilegeManifest(client as unknown as PgQueryClient, {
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
      const initial = await capture();
      expect(initial.routines[0]?.searchPath).toEqual(["pg_catalog, pg_temp"]);
      for (const setting of [
        "pg_catalog",
        "pg_temp, pg_catalog",
        "pg_catalog, public",
        'pg_catalog, "$user"',
        "pg_catalog, pg_temp, public",
      ]) {
        await pool.query(`ALTER FUNCTION audit.f(integer) SET search_path = ${setting}`);
        const changed = await capture();
        expect(diffPrivilegeManifests(initial, changed).changes).toEqual(
          expect.arrayContaining([
            expect.objectContaining({
              kind: "routines",
              identity: ["audit", "f", "pg_catalog.int4"],
            }),
          ]),
        );
        await pool.query("ALTER FUNCTION audit.f(integer) SET search_path = pg_catalog, pg_temp");
        expect(diffPrivilegeManifests(initial, await capture()).changes).toEqual([]);
      }
      await pool.query("ALTER FUNCTION audit.f(integer) RESET search_path");
      expect((await capture()).routines[0]?.searchPath).toBeNull();
    } finally {
      await pool?.end();
      try {
        if (databaseCreated) await admin.query(`DROP DATABASE "${db}"`);
        if (roleCreated) await admin.query(`DROP ROLE "${app}"`);
      } finally {
        await admin.end();
      }
    }
  });
});

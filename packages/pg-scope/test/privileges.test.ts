import { randomBytes } from "node:crypto";
import { Pool, type PoolClient } from "pg";
import { describe, expect, it } from "vitest";
import {
  assertPrivilegePosture,
  capturePrivilegeManifest,
  diffPrivilegeManifests,
  formatPrivilegeManifest,
  PgPrivilegePostureError,
  type PgPrivilegeManifest,
  type PgPrivilegeRequirements,
  type PgQueryClient,
} from "../src/privileges.ts";

const databaseUrl = process.env.PG_SCOPE_TEST_DATABASE_URL ?? process.env.DATABASE_URL;

const sampleManifest: PgPrivilegeManifest = {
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
  ],
  memberships: [],
  implicitMemberships: [],
  roleChecks: [],
  relations: [
    {
      identity: ["audit", "items"],
      owner: "owner",
      aclDefault: false,
      acl: [],
      access: [],
      kind: "r",
      partition: false,
      parents: [],
      outOfScopeChildren: [],
      pendingDetach: false,
      rowSecurity: true,
      forceRowSecurity: true,
      securityInvoker: false,
      extension: null,
      columns: [],
    },
  ],
  policies: [
    {
      identity: ["audit", "items", "tenant"],
      command: "*",
      permissive: true,
      roles: [{ kind: "role", name: "app" }],
      using: "true",
      check: null,
    },
  ],
  routines: [],
};
const sampleRequirements: PgPrivilegeRequirements = {
  database: { identity: ["current_database"], owner: "owner", acl: [] },
  schemas: [{ identity: ["audit"], owner: "owner", acl: [] }],
  relations: [{ identity: ["audit", "items"], owner: "owner", acl: [], columns: [] }],
  policies: [
    {
      identity: ["audit", "items", "tenant"],
      command: "*",
      permissive: true,
      roles: [{ kind: "role", name: "app" }],
      using: "true",
      check: null,
    },
  ],
  routines: [],
  nonTenantTables: [],
  reviewedViews: [],
  reviewedExtensionObjects: [],
  allowedMemberships: [],
  allowedMembershipAdmins: [],
};

describe("privilege manifest operations", () => {
  it("rejects malformed, ambiguous and unsafe synthetic routine paths", () => {
    const routine = {
      identity: ["audit", "lookup"],
      owner: "owner",
      aclDefault: false,
      acl: [],
      access: [],
      kind: "f",
      searchPath: ["pg_catalog, pg_temp"],
      extension: null,
    };
    const role = {
      name: "owner",
      superuser: false,
      bypassRls: false,
      canLogin: false,
      inherit: true,
      createDb: false,
      createRole: false,
      replication: false,
    };
    const manifest: PgPrivilegeManifest = {
      ...sampleManifest,
      roles: [...sampleManifest.roles, role],
      routines: [routine],
    };
    const requirements: PgPrivilegeRequirements = {
      ...sampleRequirements,
      routines: [
        {
          identity: routine.identity,
          owner: "owner",
          acl: [],
          callers: [],
          grantOptionCallers: [],
        },
      ],
    };
    expect(() => assertPrivilegePosture(manifest, requirements)).not.toThrow();
    for (const searchPath of [
      null,
      [],
      [""],
      ["pg_catalog"],
      ["public"],
      ['"$user", pg_catalog'],
      ["pg_temp, pg_catalog"],
      ["pg_catalog, pg_temp, public"],
      ['"pg_catalog, pg_temp"'],
      ["pg_catalog, pg_temp", "pg_catalog, pg_temp"],
    ]) {
      const unsafe: PgPrivilegeManifest = { ...manifest, routines: [{ ...routine, searchPath }] };
      expectViolation(unsafe, requirements, "UNSAFE_SEARCH_PATH", routine.identity);
      expect(() => assertPrivilegePosture(manifest, requirements)).not.toThrow();
    }
  });

  it("rejects invalid configuration, malformed rows and query failures", async () => {
    let calls = 0;
    const malformed = {
      query: async () => {
        calls++;
        return { rows: [{}] };
      },
    } as unknown as PgQueryClient;
    await expect(
      capturePrivilegeManifest(malformed, { schemas: [], roles: ["app"], runtimeRole: "app" }),
    ).rejects.toThrow();
    expect(calls).toBe(0);
    await expect(
      capturePrivilegeManifest(malformed, {
        schemas: ["audit"],
        roles: ["public"],
        runtimeRole: "public",
      }),
    ).rejects.toThrow();
    await expect(
      capturePrivilegeManifest(malformed, {
        schemas: ["audit"],
        roles: ["app"],
        runtimeRole: "app",
      }),
    ).rejects.toThrow();
    const failed = {
      query: async () => {
        throw new Error("database failure");
      },
    } as unknown as PgQueryClient;
    await expect(
      capturePrivilegeManifest(failed, { schemas: ["audit"], roles: ["app"], runtimeRole: "app" }),
    ).rejects.toThrow();
  });

  it("rejects other PostgreSQL major versions before catalog reads", async () => {
    for (const version of [170000, 190000]) {
      let calls = 0;
      const client = {
        query: async () => {
          calls++;
          return { rows: [{ version }] };
        },
      } as unknown as PgQueryClient;
      await expect(
        capturePrivilegeManifest(client, {
          schemas: ["audit"],
          roles: ["app"],
          runtimeRole: "app",
        }),
      ).rejects.toThrow();
      expect(calls).toBe(1);
    }
  });

  it("rejects wholly exempt tenant coverage", () => {
    expectViolation(
      sampleManifest,
      { ...sampleRequirements, nonTenantTables: [["audit", "items"]] },
      "NO_TENANT_COVERAGE",
      ["audit"],
    );
  });

  it("formats without mutation and rejects incompatible versions", () => {
    const before = structuredClone(sampleManifest);
    const formatted = formatPrivilegeManifest(sampleManifest);
    expect(formatted.endsWith("\n")).toBe(true);
    expect(JSON.parse(formatted)).toEqual(before);
    expect(sampleManifest).toEqual(before);
    expect(() =>
      formatPrivilegeManifest({ ...sampleManifest, version: 2 } as unknown as PgPrivilegeManifest),
    ).toThrow();
  });

  it("reports structured additions, changes, removals and scope changes", () => {
    const changed: PgPrivilegeManifest = {
      ...sampleManifest,
      scope: { ...sampleManifest.scope, schemas: ["audit", "extra"] },
      schemas: [
        { ...sampleManifest.schemas[0]!, owner: "new_owner" },
        { identity: ["extra"], owner: "owner", aclDefault: false, acl: [], access: [] },
      ],
      relations: [],
    };
    const diff = diffPrivilegeManifests(sampleManifest, changed);
    expect(diff.scopeChanged).toBe(true);
    expect(diff.additions.map((x) => x.identity)).toContainEqual(["extra"]);
    expect(diff.removals.map((x) => x.identity)).toContainEqual(["audit", "items"]);
    expect(diff.changes.find((x) => x.identity[0] === "audit")?.fields).toContainEqual({
      name: "owner",
      before: "owner",
      after: "new_owner",
    });
    expect(diffPrivilegeManifests(sampleManifest, sampleManifest)).toEqual({
      additions: [],
      removals: [],
      changes: [],
      scopeChanged: false,
    });
    expect(() =>
      diffPrivilegeManifests(sampleManifest, {
        ...sampleManifest,
        version: 2,
      } as unknown as PgPrivilegeManifest),
    ).toThrow();
  });

  it("checks posture even when an unsafe baseline has no diff", () => {
    expect(() => assertPrivilegePosture(sampleManifest, sampleRequirements)).not.toThrow();
    const unsafe: PgPrivilegeManifest = {
      ...sampleManifest,
      roles: [{ ...sampleManifest.roles[0]!, bypassRls: true }],
    };
    expect(diffPrivilegeManifests(unsafe, unsafe).changes).toEqual([]);
    try {
      assertPrivilegePosture(unsafe, sampleRequirements);
      throw new Error("expected posture failure");
    } catch (error) {
      expect(error).toBeInstanceOf(PgPrivilegePostureError);
      expect((error as PgPrivilegePostureError).violations).toContainEqual({
        code: "BYPASSRLS",
        identity: ["app"],
      });
    }
  });

  it.each([
    ["RLS_DISABLED", { rowSecurity: false }],
    ["RLS_NOT_FORCED", { forceRowSecurity: false }],
  ] as const)("reports %s for the affected relation", (code, change) => {
    const unsafe: PgPrivilegeManifest = {
      ...sampleManifest,
      relations: [{ ...sampleManifest.relations[0]!, ...change }],
    };
    try {
      assertPrivilegePosture(unsafe, sampleRequirements);
      throw new Error("expected posture failure");
    } catch (error) {
      expect(error).toBeInstanceOf(PgPrivilegePostureError);
      expect((error as PgPrivilegePostureError).violations).toContainEqual({
        code,
        identity: ["audit", "items"],
      });
    }
    expect(() => assertPrivilegePosture(sampleManifest, sampleRequirements)).not.toThrow();
  });

  it("rejects zero tenant coverage and an unexpected public policy", () => {
    const empty: PgPrivilegeManifest = { ...sampleManifest, relations: [], policies: [] };
    const publicPolicy: PgPrivilegeManifest = {
      ...sampleManifest,
      policies: [{ ...sampleManifest.policies[0]!, roles: [{ kind: "public" }] }],
    };
    for (const [manifest, code, identity] of [
      [empty, "NO_TENANT_COVERAGE", ["audit"]],
      [publicPolicy, "PUBLIC_POLICY", ["audit", "items", "tenant"]],
    ] as const) {
      try {
        assertPrivilegePosture(manifest, sampleRequirements);
        throw new Error("expected posture failure");
      } catch (error) {
        expect(error).toBeInstanceOf(PgPrivilegePostureError);
        expect((error as PgPrivilegePostureError).violations).toContainEqual({ code, identity });
      }
    }
  });
});

interface Fixture {
  pool: Pool;
  app: string;
  worker: string;
  owner: string;
  group: string;
  bridge: string;
  capture(
    role?: string,
    otherPool?: Pool,
    reverseRoles?: boolean,
  ): ReturnType<typeof capturePrivilegeManifest>;
}

function fixtureRequirements(
  admin: string,
  app: string,
  worker: string,
  owner: string,
): PgPrivilegeRequirements {
  const grants = (items: [string, string, string[]][]) =>
    items
      .flatMap(([grantor, grantee, privileges]) =>
        privileges.map((privilege) => ({
          grantor,
          grantee: { kind: "role" as const, name: grantee },
          privilege,
          grantable: false,
        })),
      )
      .sort((a, b) =>
        JSON.stringify(a) < JSON.stringify(b) ? -1 : JSON.stringify(a) > JSON.stringify(b) ? 1 : 0,
      );
  return {
    database: {
      identity: ["current_database"],
      owner: admin,
      acl: grants([[admin, admin, ["CONNECT", "CREATE", "TEMPORARY"]]]),
    },
    schemas: [
      {
        identity: ["audit"],
        owner: admin,
        acl: grants([
          [admin, admin, ["USAGE", "CREATE"]],
          [admin, app, ["USAGE"]],
          [admin, worker, ["USAGE"]],
        ]),
      },
    ],
    relations: [
      {
        identity: ["audit", "items"],
        owner: admin,
        acl: grants([
          [
            admin,
            admin,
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
          [admin, app, ["SELECT"]],
        ]),
        columns: [
          { name: "id", acl: [] },
          { name: "label", acl: [] },
        ],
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
    routines: [
      {
        identity: ["audit", "lookup", "pg_catalog.int4"],
        owner,
        acl: grants([
          [owner, owner, ["EXECUTE"]],
          [owner, app, ["EXECUTE"]],
        ]),
        callers: [app, owner],
        grantOptionCallers: [owner],
      },
    ],
    nonTenantTables: [],
    reviewedViews: [],
    reviewedExtensionObjects: [],
    allowedMemberships: [],
    allowedMembershipAdmins: [],
  };
}

function expectViolation(
  manifest: PgPrivilegeManifest,
  requirements: PgPrivilegeRequirements,
  code: string,
  identity: readonly string[],
): void {
  try {
    assertPrivilegePosture(manifest, requirements);
    throw new Error("expected posture failure");
  } catch (error) {
    expect(error).toBeInstanceOf(PgPrivilegePostureError);
    expect((error as PgPrivilegePostureError).violations).toContainEqual({ code, identity });
  }
}

// All interpolated identifiers are generated locally from hexadecimal bytes.
async function withFixture(run: (fixture: Fixture) => Promise<void>): Promise<void> {
  const suffix = randomBytes(8).toString("hex");
  const database = `priv_test_${suffix}`;
  const app = `priv_app_${suffix}`;
  const worker = `priv_worker_${suffix}`;
  const owner = `priv_owner_${suffix}`;
  const group = `priv_group_${suffix}`;
  const bridge = `priv_bridge_${suffix}`;
  const roles = [app, worker, owner, group, bridge];
  const admin = new Pool({ connectionString: databaseUrl, max: 1 });
  let pool: Pool | undefined;
  let createdDatabase = false;
  const createdRoles: string[] = [];
  try {
    const version = await admin.query<{ version: number }>(
      "SELECT current_setting('server_version_num')::int AS version",
    );
    expect(version.rows[0]?.version).toBeGreaterThanOrEqual(180000);
    expect(version.rows[0]?.version).toBeLessThan(190000);
    for (const role of roles) {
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
      CREATE TABLE audit.items (id integer, label text);
      ALTER TABLE audit.items ENABLE ROW LEVEL SECURITY;
      ALTER TABLE audit.items FORCE ROW LEVEL SECURITY;
      CREATE POLICY tenant ON audit.items TO "${app}" USING (true) WITH CHECK (true);
      GRANT USAGE ON SCHEMA audit TO "${app}", "${worker}";
      GRANT SELECT ON audit.items TO "${app}";
      CREATE FUNCTION audit.lookup(integer) RETURNS integer LANGUAGE sql SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp AS 'SELECT $1';
      ALTER FUNCTION audit.lookup(integer) OWNER TO "${owner}";
      REVOKE ALL ON FUNCTION audit.lookup(integer) FROM PUBLIC;
      GRANT EXECUTE ON FUNCTION audit.lookup(integer) TO "${app}";
    `);
    const fixturePool = pool;
    const capture = async (role?: string, otherPool?: Pool, reverseRoles = false) => {
      const client: PoolClient = await (otherPool ?? fixturePool).connect();
      try {
        await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
        if (role) await client.query(`SET LOCAL ROLE "${role}"`);
        await client.query("SET LOCAL search_path = pg_catalog, pg_temp");
        await client.query("SET LOCAL quote_all_identifiers = off");
        await client.query("SET LOCAL standard_conforming_strings = on");
        await client.query("SET LOCAL DateStyle = 'ISO, YMD'");
        await client.query("SET LOCAL IntervalStyle = postgres");
        await client.query("SET LOCAL TimeZone = 'UTC'");
        const result = await capturePrivilegeManifest(client as unknown as PgQueryClient, {
          schemas: ["audit"],
          roles: reverseRoles ? [worker, app] : [app, worker],
          runtimeRole: app,
          workerRole: worker,
        });
        const stillUsable = await client.query<{ value: number }>("SELECT 1 AS value");
        expect(stillUsable.rows[0]?.value).toBe(1);
        await client.query("COMMIT");
        return result;
      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally {
        client.release();
      }
    };
    await run({ pool: fixturePool, app, worker, owner, group, bridge, capture });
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

describe.runIf(Boolean(databaseUrl))("privilege manifest on PostgreSQL 18", () => {
  it("checks security definer procedure posture by signature", async () => {
    await withFixture(async ({ pool, app, worker, owner, capture }) => {
      const admin = (await pool.query<{ name: string }>("SELECT current_user AS name")).rows[0]!
        .name;
      const base = fixtureRequirements(admin, app, worker, owner);
      await pool.query(
        `CREATE PROCEDURE audit.do_work(integer) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS 'SELECT $1'; ALTER PROCEDURE audit.do_work(integer) OWNER TO "${owner}"; REVOKE ALL ON PROCEDURE audit.do_work(integer) FROM PUBLIC; GRANT EXECUTE ON PROCEDURE audit.do_work(integer) TO "${app}"`,
      );
      const identity = ["audit", "do_work", "pg_catalog.int4"];
      const requirements: PgPrivilegeRequirements = {
        ...base,
        routines: [...base.routines, { ...base.routines[0]!, identity }],
      };
      const baseline = await capture();
      expect(baseline.routines.find((x) => x.identity.join(".") === identity.join("."))?.kind).toBe(
        "p",
      );
      expect(() => assertPrivilegePosture(baseline, requirements)).not.toThrow();
      await pool.query("ALTER PROCEDURE audit.do_work(integer) SET search_path = pg_catalog");
      expectViolation(await capture(), requirements, "UNSAFE_SEARCH_PATH", identity);
      await pool.query(
        "ALTER PROCEDURE audit.do_work(integer) SET search_path = pg_catalog, pg_temp",
      );
      await pool.query(`GRANT EXECUTE ON PROCEDURE audit.do_work(integer) TO "${worker}"`);
      expectViolation(await capture(), requirements, "UNAUTHORIZED_EXECUTE", identity);
      await pool.query(`REVOKE EXECUTE ON PROCEDURE audit.do_work(integer) FROM "${worker}"`);
      const restored = await capture();
      expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
    });
  });

  it("distinguishes inheritance, role switching and membership for a benign group", async () => {
    await withFixture(async ({ pool, app, worker, owner, group, capture }) => {
      const admin = (await pool.query<{ name: string }>("SELECT current_user AS name")).rows[0]!
        .name;
      const requirements = {
        ...fixtureRequirements(admin, app, worker, owner),
        allowedMemberships: [[app, group] as const],
      };
      for (const [inherit, set] of [
        [true, false],
        [false, true],
        [false, false],
        [true, true],
      ] as const) {
        await pool.query(`GRANT "${group}" TO "${app}" WITH INHERIT ${inherit}, SET ${set}`);
        const changed = await capture();
        expect(
          changed.roleChecks.find((x) => x.subject === app && x.target === group),
        ).toMatchObject({ member: true, usage: inherit, set, admin: false });
        expect(() => assertPrivilegePosture(changed, requirements)).not.toThrow();
        await pool.query(`REVOKE "${group}" FROM "${app}"`);
        const restored = await capture();
        expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
      }
    });
  });

  it("detects table, column and grant-option drift and restores each", async () => {
    await withFixture(async ({ pool, app, worker, owner, capture }) => {
      const admin = (await pool.query<{ name: string }>("SELECT current_user AS name")).rows[0]!
        .name;
      const requirements = fixtureRequirements(admin, app, worker, owner);
      const cases = [
        [
          `GRANT TRUNCATE ON audit.items TO "${app}"`,
          `REVOKE TRUNCATE ON audit.items FROM "${app}"`,
          "ACL_MISMATCH",
          ["audit", "items"],
        ],
        [
          `GRANT SELECT ON audit.items TO "${app}" WITH GRANT OPTION`,
          `REVOKE GRANT OPTION FOR SELECT ON audit.items FROM "${app}"`,
          "ACL_MISMATCH",
          ["audit", "items"],
        ],
        [
          "GRANT UPDATE (label) ON audit.items TO PUBLIC",
          "REVOKE UPDATE (label) ON audit.items FROM PUBLIC",
          "COLUMN_ACL_MISMATCH",
          ["audit", "items", "label"],
        ],
      ] as const;
      for (const [change, restore, code, identity] of cases) {
        const baseline = await capture();
        await pool.query(change);
        const changed = await capture();
        expectViolation(changed, requirements, code, identity);
        expect(diffPrivilegeManifests(baseline, changed).changes.length).toBeGreaterThan(0);
        await pool.query(restore);
        const restored = await capture();
        expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
      }
    });
  });

  it("canonicalizes policy target role ordering", async () => {
    await withFixture(async ({ pool, app, worker, capture }) => {
      await pool.query(`ALTER POLICY tenant ON audit.items TO "${app}", "${worker}"`);
      const before = await capture();
      await pool.query(`ALTER POLICY tenant ON audit.items TO "${worker}", "${app}"`);
      expect(formatPrivilegeManifest(await capture())).toBe(formatPrivilegeManifest(before));
      await pool.query(`ALTER POLICY tenant ON audit.items TO "${app}"`);
      expect((await capture()).policies[0]?.roles).toEqual([{ kind: "role", name: app }]);
    });
  });

  it("reports execution and path changes against the correct overload", async () => {
    await withFixture(async ({ pool, app, worker, owner, group, capture }) => {
      const admin = (await pool.query<{ name: string }>("SELECT current_user AS name")).rows[0]!
        .name;
      const baseRequirements = fixtureRequirements(admin, app, worker, owner);
      await pool.query(
        `CREATE FUNCTION audit.lookup(text) RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS 'SELECT $1'; ALTER FUNCTION audit.lookup(text) OWNER TO "${owner}"; REVOKE ALL ON FUNCTION audit.lookup(text) FROM PUBLIC; GRANT EXECUTE ON FUNCTION audit.lookup(text) TO "${app}"`,
      );
      const requirements: PgPrivilegeRequirements = {
        ...baseRequirements,
        routines: [
          ...baseRequirements.routines,
          { ...baseRequirements.routines[0]!, identity: ["audit", "lookup", "pg_catalog.text"] },
        ],
      };
      const baseline = await capture();
      expect(() => assertPrivilegePosture(baseline, requirements)).not.toThrow();
      const identity = ["audit", "lookup", "pg_catalog.text"];
      await pool.query("ALTER FUNCTION audit.lookup(text) SET search_path = pg_catalog");
      expectViolation(await capture(), requirements, "UNSAFE_SEARCH_PATH", identity);
      await pool.query("ALTER FUNCTION audit.lookup(text) SET search_path = pg_catalog, pg_temp");
      await pool.query(`GRANT EXECUTE ON FUNCTION audit.lookup(text) TO "${worker}"`);
      expectViolation(await capture(), requirements, "UNAUTHORIZED_EXECUTE", identity);
      await pool.query(`REVOKE EXECUTE ON FUNCTION audit.lookup(text) FROM "${worker}"`);
      let restored = await capture();
      expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
      await pool.query(`ALTER FUNCTION audit.lookup(text) OWNER TO "${group}"`);
      expectViolation(await capture(), requirements, "OWNER_MISMATCH", identity);
      await pool.query(`ALTER FUNCTION audit.lookup(text) OWNER TO "${owner}"`);
      restored = await capture();
      expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
    });
  });

  it("records the built-in public database TEMPORARY default, revocation and regrant", async () => {
    await withFixture(async ({ app, worker, capture }) => {
      const database = `priv_default_${randomBytes(8).toString("hex")}`;
      const admin = new Pool({ connectionString: databaseUrl, max: 1 });
      let other: Pool | undefined;
      let created = false;
      try {
        await admin.query(`CREATE DATABASE "${database}"`);
        created = true;
        const url = new URL(databaseUrl as string);
        url.pathname = `/${database}`;
        other = new Pool({ connectionString: url.toString(), max: 1 });
        await other.query(
          `CREATE SCHEMA audit; GRANT USAGE ON SCHEMA audit TO "${app}", "${worker}"`,
        );
        const initial = await capture(undefined, other);
        expect(initial.database.aclDefault).toBe(true);
        expect(initial.database.acl).toContainEqual(
          expect.objectContaining({ grantee: { kind: "public" }, privilege: "TEMPORARY" }),
        );
        await other.query(`REVOKE TEMPORARY ON DATABASE "${database}" FROM PUBLIC`);
        const revoked = await capture(undefined, other);
        expect(
          revoked.database.acl.some(
            (x) => x.grantee.kind === "public" && x.privilege === "TEMPORARY",
          ),
        ).toBe(false);
        expect(JSON.stringify(diffPrivilegeManifests(initial, revoked))).toContain("TEMPORARY");
        await other.query(`GRANT TEMPORARY ON DATABASE "${database}" TO PUBLIC`);
        const restored = await capture(undefined, other);
        expect(restored.database.acl).toContainEqual(
          expect.objectContaining({ grantee: { kind: "public" }, privilege: "TEMPORARY" }),
        );
      } finally {
        await other?.end();
        try {
          if (created) await admin.query(`DROP DATABASE "${database}"`);
        } finally {
          await admin.end();
        }
      }
    });
  });

  it("records an empty ACL and restores the exact table grants", async () => {
    await withFixture(async ({ pool, app, worker, owner, capture }) => {
      const admin = (await pool.query<{ name: string }>("SELECT current_user AS name")).rows[0]!
        .name;
      const requirements = fixtureRequirements(admin, app, worker, owner);
      const baseline = await capture();
      await pool.query(`REVOKE ALL ON audit.items FROM "${app}", "${admin}"`);
      const empty = await capture();
      const relation = empty.relations.find((x) => x.identity.join(".") === "audit.items")!;
      expect(relation.aclDefault).toBe(false);
      expect(relation.acl).toEqual([]);
      expectViolation(empty, requirements, "ACL_MISMATCH", ["audit", "items"]);
      await pool.query(
        `GRANT ALL ON audit.items TO "${admin}"; GRANT SELECT ON audit.items TO "${app}"`,
      );
      const restored = await capture();
      expect(formatPrivilegeManifest(restored)).toBe(formatPrivilegeManifest(baseline));
      expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
    });
  });

  it("checks a SET switch followed by inherited table access", async () => {
    await withFixture(async ({ pool, app, worker, owner, bridge, group, capture }) => {
      const admin = (await pool.query<{ name: string }>("SELECT current_user AS name")).rows[0]!
        .name;
      const requirements = fixtureRequirements(admin, app, worker, owner);
      await pool.query(
        `GRANT "${bridge}" TO "${app}" WITH INHERIT FALSE, SET TRUE; GRANT "${group}" TO "${bridge}" WITH INHERIT TRUE, SET FALSE; GRANT UPDATE ON audit.items TO "${group}"`,
      );
      const changed = await capture();
      expect(
        changed.roleChecks.find((x) => x.subject === app && x.target === bridge),
      ).toMatchObject({ member: true, usage: false, set: true });
      expect(changed.roleChecks.find((x) => x.subject === app && x.target === group)).toMatchObject(
        { member: true, usage: false, set: false },
      );
      expect(
        changed.roleChecks.find((x) => x.subject === bridge && x.target === group),
      ).toMatchObject({ member: true, usage: true, set: false });
      const relation = changed.relations.find((x) => x.identity.join(".") === "audit.items")!;
      expect(
        relation.access.find(
          (x) =>
            x.principal.kind === "role" && x.principal.name === bridge && x.privilege === "UPDATE",
        )?.allowed,
      ).toBe(true);
      expectViolation(changed, requirements, "ACL_MISMATCH", ["audit", "items"]);
      await pool.query(
        `REVOKE UPDATE ON audit.items FROM "${group}"; REVOKE "${group}" FROM "${bridge}"; REVOKE "${bridge}" FROM "${app}"`,
      );
      const restored = await capture();
      expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
    });
  });

  it("matches lowercase public privilege overloads for database, table and function", async () => {
    await withFixture(async ({ pool, capture }) => {
      const database = await pool.query<{ name: string }>("SELECT current_database() AS name");
      await pool.query(
        `GRANT CREATE ON DATABASE "${database.rows[0]!.name}" TO PUBLIC; GRANT SELECT ON audit.items TO PUBLIC; GRANT EXECUTE ON FUNCTION audit.lookup(integer) TO PUBLIC`,
      );
      const snapshot = await capture();
      const checks = await pool.query<{ database: boolean; relation: boolean; routine: boolean }>(
        "SELECT pg_catalog.has_database_privilege('public'::name, current_database(), 'CREATE') AS database, pg_catalog.has_table_privilege('public'::name, 'audit.items', 'SELECT') AS relation, pg_catalog.has_function_privilege('public'::name, 'audit.lookup(integer)', 'EXECUTE') AS routine",
      );
      const publicAccess = (access: PgPrivilegeManifest["database"]["access"], privilege: string) =>
        access.find((x) => x.principal.kind === "public" && x.privilege === privilege)?.allowed;
      expect(publicAccess(snapshot.database.access, "CREATE")).toBe(checks.rows[0]?.database);
      expect(
        publicAccess(snapshot.relations.find((x) => x.identity[1] === "items")!.access, "SELECT"),
      ).toBe(checks.rows[0]?.relation);
      expect(
        publicAccess(snapshot.routines.find((x) => x.identity[1] === "lookup")!.access, "EXECUTE"),
      ).toBe(checks.rows[0]?.routine);
      expect(checks.rows[0]).toEqual({ database: true, relation: true, routine: true });
    });
  });

  it("detects each RLS control independently and clears the violation on restoration", async () => {
    await withFixture(async ({ pool, app, worker, owner, capture }) => {
      const admin = await pool.query<{ name: string }>("SELECT current_user AS name");
      const requirements = fixtureRequirements(admin.rows[0]!.name, app, worker, owner);
      for (const [change, restore, code] of [
        [
          "ALTER TABLE audit.items DISABLE ROW LEVEL SECURITY",
          "ALTER TABLE audit.items ENABLE ROW LEVEL SECURITY",
          "RLS_DISABLED",
        ],
        [
          "ALTER TABLE audit.items NO FORCE ROW LEVEL SECURITY",
          "ALTER TABLE audit.items FORCE ROW LEVEL SECURITY",
          "RLS_NOT_FORCED",
        ],
        [
          "DROP POLICY tenant ON audit.items",
          `CREATE POLICY tenant ON audit.items TO "${app}" USING (true) WITH CHECK (true)`,
          "MISSING_POLICY",
        ],
      ]) {
        await pool.query(change!);
        expectViolation(await capture(), requirements, code!, ["audit", "items"]);
        await pool.query(restore!);
        const restored = await capture();
        expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
      }
    });
  });

  it("enforces parent and direct partition-child RLS separately", async () => {
    await withFixture(async ({ pool, app, capture }) => {
      await pool.query(`
        CREATE TABLE audit.parent (id integer) PARTITION BY RANGE (id);
        CREATE TABLE audit.child PARTITION OF audit.parent FOR VALUES FROM (0) TO (10);
        INSERT INTO audit.parent VALUES (1), (2);
        ALTER TABLE audit.parent ENABLE ROW LEVEL SECURITY; ALTER TABLE audit.parent FORCE ROW LEVEL SECURITY;
        ALTER TABLE audit.child ENABLE ROW LEVEL SECURITY; ALTER TABLE audit.child FORCE ROW LEVEL SECURITY;
        CREATE POLICY parent_policy ON audit.parent TO "${app}" USING (id = 1);
        CREATE POLICY child_policy ON audit.child TO "${app}" USING (id = 2);
        GRANT SELECT ON audit.parent, audit.child TO "${app}";
      `);
      const snapshot = await capture();
      expect(
        snapshot.relations.find((x) => x.identity.join(".") === "audit.child")?.partition,
      ).toBe(true);
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        await client.query(`SET LOCAL ROLE "${app}"`);
        const parent = await client.query<{ id: number }>("SELECT id FROM audit.parent");
        const child = await client.query<{ id: number }>("SELECT id FROM audit.child");
        expect(parent.rows).toEqual([{ id: 1 }]);
        expect(child.rows).toEqual([{ id: 2 }]);
        await client.query("ROLLBACK");
      } finally {
        client.release();
      }
    });
  });

  it("is reproducible after recreation with new OIDs, a different database and reordered setup", async () => {
    await withFixture(async ({ app, worker, owner, capture }) => {
      const database = `priv_copy_${randomBytes(8).toString("hex")}`;
      const admin = new Pool({ connectionString: databaseUrl, max: 1 });
      let other: Pool | undefined;
      let created = false;
      try {
        await admin.query(`CREATE DATABASE "${database}"`);
        created = true;
        const url = new URL(databaseUrl as string);
        url.pathname = `/${database}`;
        other = new Pool({ connectionString: url.toString(), max: 1 });
        await other.query(`
          REVOKE ALL ON DATABASE "${database}" FROM PUBLIC;
          CREATE SCHEMA unrelated;
          CREATE TABLE unrelated.extra (value integer);
          CREATE SCHEMA audit;
          CREATE FUNCTION audit.lookup(integer) RETURNS integer LANGUAGE sql SECURITY DEFINER
            SET search_path = pg_catalog, pg_temp AS 'SELECT $1';
          ALTER FUNCTION audit.lookup(integer) OWNER TO "${owner}";
          REVOKE ALL ON FUNCTION audit.lookup(integer) FROM PUBLIC;
          GRANT EXECUTE ON FUNCTION audit.lookup(integer) TO "${app}";
          CREATE TABLE audit.items (id integer, label text);
          ALTER TABLE audit.items ENABLE ROW LEVEL SECURITY;
          ALTER TABLE audit.items FORCE ROW LEVEL SECURITY;
          CREATE POLICY tenant ON audit.items TO "${app}" USING (true) WITH CHECK (true);
          GRANT USAGE ON SCHEMA audit TO "${worker}", "${app}";
          GRANT SELECT ON audit.items TO "${app}";
        `);
        const original = await capture();
        const recreated = await capture(undefined, other, true);
        expect(formatPrivilegeManifest(recreated)).toBe(formatPrivilegeManifest(original));
        expect(diffPrivilegeManifests(original, recreated)).toEqual({
          additions: [],
          removals: [],
          changes: [],
          scopeChanged: false,
        });
      } finally {
        await other?.end();
        try {
          if (created) await admin.query(`DROP DATABASE "${database}"`);
        } finally {
          await admin.end();
        }
      }
    });
  });

  it("rejects privileged role paths with independent MEMBER and SET results", async () => {
    await withFixture(async ({ pool, app, worker, owner, bridge, group, capture }) => {
      const admin = await pool.query<{ name: string }>("SELECT current_user AS name");
      const requirements = fixtureRequirements(admin.rows[0]!.name, app, worker, owner);
      for (const attribute of ["SUPERUSER", "BYPASSRLS"]) {
        await pool.query(
          `ALTER ROLE "${group}" ${attribute}; GRANT "${bridge}" TO "${app}" WITH INHERIT FALSE, SET TRUE; GRANT "${group}" TO "${bridge}" WITH INHERIT TRUE, SET FALSE`,
        );
        let changed = await capture();
        expectViolation(changed, requirements, "PROHIBITED_MEMBERSHIP", [app, group]);
        const checks = changed.roleChecks.find((x) => x.subject === app && x.target === group);
        expect(checks).toMatchObject({ member: true, usage: false, set: false });
        await pool.query(`GRANT "${group}" TO "${bridge}" WITH INHERIT TRUE, SET TRUE`);
        changed = await capture();
        expectViolation(changed, requirements, "PRIVILEGED_SET_ROLE", [app, group]);
        expect(changed.roleChecks.find((x) => x.subject === app && x.target === group)?.set).toBe(
          true,
        );
        await pool.query(
          `REVOKE "${group}" FROM "${bridge}"; REVOKE "${bridge}" FROM "${app}"; ALTER ROLE "${group}" NO${attribute}`,
        );
        const restored = await capture();
        expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
      }
    });
  });

  it("rejects delegation even when the membership itself is approved", async () => {
    await withFixture(async ({ pool, app, worker, owner, group, capture }) => {
      const admin = await pool.query<{ name: string }>("SELECT current_user AS name");
      const requirements = {
        ...fixtureRequirements(admin.rows[0]!.name, app, worker, owner),
        allowedMemberships: [[app, group] as const],
      };
      await pool.query(`GRANT "${group}" TO "${app}" WITH ADMIN TRUE, INHERIT FALSE, SET FALSE`);
      expectViolation(await capture(), requirements, "MEMBERSHIP_ADMIN", [app, group]);
      await pool.query(`REVOKE ADMIN OPTION FOR "${group}" FROM "${app}"`);
      const restored = await capture();
      expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
    });
  });

  it("reports out-of-scope partition children and clears coverage after removal", async () => {
    await withFixture(async ({ pool, app, worker, owner, capture }) => {
      const admin = await pool.query<{ name: string }>("SELECT current_user AS name");
      const requirements = fixtureRequirements(admin.rows[0]!.name, app, worker, owner);
      await pool.query(
        "CREATE SCHEMA outside_audit; CREATE TABLE audit.parent (id integer) PARTITION BY RANGE (id); CREATE TABLE outside_audit.child PARTITION OF audit.parent FOR VALUES FROM (0) TO (10)",
      );
      expectViolation(await capture(), requirements, "PARTITION_COVERAGE", ["audit", "parent"]);
      await pool.query(
        "DROP TABLE outside_audit.child; DROP TABLE audit.parent; DROP SCHEMA outside_audit",
      );
      const restored = await capture();
      expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
    });
  });

  it("returns the same facts to an administrator and an audited least-privilege reader", async () => {
    await withFixture(async ({ app, capture }) => {
      const administrator = await capture();
      const reader = await capture(app);
      expect(formatPrivilegeManifest(reader)).toBe(formatPrivilegeManifest(administrator));
      expect(diffPrivilegeManifests(administrator, reader)).toEqual({
        additions: [],
        removals: [],
        changes: [],
        scopeChanged: false,
      });
    });
  });

  it("rejects unsafe definer paths and execution grants, then clears each violation", async () => {
    await withFixture(async ({ pool, app, worker, owner, capture }) => {
      const admin = await pool.query<{ name: string }>("SELECT current_user AS name");
      const requirements = fixtureRequirements(admin.rows[0]!.name, app, worker, owner);
      const baseline = await capture();
      const identity = ["audit", "lookup", "pg_catalog.int4"];
      expect(() => assertPrivilegePosture(baseline, requirements)).not.toThrow();
      for (const path of [
        "pg_catalog",
        "public",
        "pg_temp, pg_catalog",
        "pg_catalog, pg_temp, public",
        '"$user", pg_catalog, pg_temp',
      ]) {
        await pool.query(`ALTER FUNCTION audit.lookup(integer) SET search_path = ${path}`);
        expectViolation(await capture(), requirements, "UNSAFE_SEARCH_PATH", identity);
        await pool.query(
          "ALTER FUNCTION audit.lookup(integer) SET search_path = pg_catalog, pg_temp",
        );
        const restored = await capture();
        expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
      }
      await pool.query("ALTER FUNCTION audit.lookup(integer) RESET search_path");
      expectViolation(await capture(), requirements, "UNSAFE_SEARCH_PATH", identity);
      await pool.query(
        "ALTER FUNCTION audit.lookup(integer) SET search_path = pg_catalog, pg_temp",
      );
      for (const grantee of ["PUBLIC", `"${worker}"`]) {
        await pool.query(`GRANT EXECUTE ON FUNCTION audit.lookup(integer) TO ${grantee}`);
        expectViolation(await capture(), requirements, "UNAUTHORIZED_EXECUTE", identity);
        await pool.query(`REVOKE EXECUTE ON FUNCTION audit.lookup(integer) FROM ${grantee}`);
        const restored = await capture();
        expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
      }
      await pool.query(
        `GRANT EXECUTE ON FUNCTION audit.lookup(integer) TO "${app}" WITH GRANT OPTION`,
      );
      expectViolation(await capture(), requirements, "UNAUTHORIZED_GRANT_OPTION", identity);
      await pool.query(
        `REVOKE GRANT OPTION FOR EXECUTE ON FUNCTION audit.lookup(integer) FROM "${app}"`,
      );
      const restored = await capture();
      expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
    });
  });

  it("rejects subject attributes and worker membership, then clears each violation", async () => {
    await withFixture(async ({ pool, app, worker, owner, bridge, capture }) => {
      const baseline = await capture();
      const current = await pool.query<{ name: string }>("SELECT current_user AS name");
      const requirements = fixtureRequirements(current.rows[0]!.name, app, worker, owner);
      expect(() => assertPrivilegePosture(baseline, requirements)).not.toThrow();
      for (const [attribute, code] of [
        ["SUPERUSER", "SUPERUSER"],
        ["BYPASSRLS", "BYPASSRLS"],
      ] as const) {
        for (const subject of [app, worker]) {
          await pool.query(`ALTER ROLE "${subject}" ${attribute}`);
          expectViolation(await capture(), requirements, code, [subject]);
          await pool.query(`ALTER ROLE "${subject}" NO${attribute}`);
          const restored = await capture();
          expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
        }
      }
      await pool.query(
        `GRANT "${bridge}" TO "${app}" WITH INHERIT FALSE, SET FALSE; GRANT "${worker}" TO "${bridge}" WITH INHERIT FALSE, SET FALSE`,
      );
      expectViolation(await capture(), requirements, "WORKER_MEMBERSHIP", [app, worker]);
      await pool.query(`REVOKE "${worker}" FROM "${bridge}"; REVOKE "${bridge}" FROM "${app}"`);
      const restored = await capture();
      expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
    });
  });

  it("captures a stable snapshot and detects direct grants even when access is inherited", async () => {
    await withFixture(async ({ pool, app, group, capture }) => {
      await pool.query(`GRANT "${group}" TO "${app}" WITH INHERIT TRUE, SET FALSE`);
      await pool.query(`GRANT SELECT ON audit.items TO "${group}"`);
      const before = await capture();
      expect(formatPrivilegeManifest(await capture())).toBe(formatPrivilegeManifest(before));
      expect(diffPrivilegeManifests(before, before)).toEqual(
        diffPrivilegeManifests(before, await capture()),
      );
      await pool.query(`REVOKE SELECT ON audit.items FROM "${app}"`);
      const after = await capture();
      expect(formatPrivilegeManifest(after)).not.toBe(formatPrivilegeManifest(before));
      expect(JSON.stringify(diffPrivilegeManifests(before, after))).toContain("items");
      const effective = await pool.query<{ allowed: boolean }>(
        "SELECT pg_catalog.has_table_privilege($1, 'audit.items', 'SELECT') AS allowed",
        [app],
      );
      expect(effective.rows[0]?.allowed).toBe(true);
    });
  });

  it("records public policy and column grants, policy text, and partition children", async () => {
    await withFixture(async ({ pool, app, capture }) => {
      const before = await capture();
      await pool.query(`
        CREATE TABLE audit.parts (id integer) PARTITION BY RANGE (id);
        CREATE TABLE audit.part_child PARTITION OF audit.parts FOR VALUES FROM (0) TO (10);
        ALTER TABLE audit.parts ENABLE ROW LEVEL SECURITY;
        ALTER TABLE audit.parts FORCE ROW LEVEL SECURITY;
        ALTER TABLE audit.part_child ENABLE ROW LEVEL SECURITY;
        ALTER TABLE audit.part_child FORCE ROW LEVEL SECURITY;
        CREATE POLICY parent_policy ON audit.parts TO PUBLIC USING (true);
        CREATE POLICY child_policy ON audit.part_child TO "${app}" USING (true);
        GRANT UPDATE (label) ON audit.items TO PUBLIC;
        ALTER POLICY tenant ON audit.items USING (label = 'a  b');
      `);
      const after = await capture();
      const encoded = formatPrivilegeManifest(after);
      expect(encoded).toContain("part_child");
      expect(encoded).toContain("parent_policy");
      expect(encoded).toContain("a  b");
      expect(encoded).toContain('"public"');
      expect(JSON.stringify(diffPrivilegeManifests(before, after))).toContain("items");
    });
  });

  it("ignores sequence activity and future default grants", async () => {
    await withFixture(async ({ pool, app, capture }) => {
      await pool.query("CREATE SEQUENCE audit.counter");
      const before = await capture();
      await pool.query(
        `SELECT nextval('audit.counter'); ALTER DEFAULT PRIVILEGES IN SCHEMA audit GRANT SELECT ON TABLES TO "${app}"`,
      );
      expect(formatPrivilegeManifest(await capture())).toBe(formatPrivilegeManifest(before));
    });
  });

  it("captures the default public database grant and explicit revocation or regrant", async () => {
    await withFixture(async ({ pool, capture }) => {
      const revoked = await capture();
      const database = await pool.query<{ name: string }>("SELECT current_database() AS name");
      await pool.query(`GRANT TEMPORARY ON DATABASE "${database.rows[0]?.name}" TO PUBLIC`);
      const granted = await capture();
      expect(JSON.stringify(diffPrivilegeManifests(revoked, granted))).toContain("TEMPORARY");
      const result = await pool.query<{ allowed: boolean }>(
        "SELECT pg_catalog.has_database_privilege('public'::name, current_database(), 'TEMPORARY') AS allowed",
      );
      expect(result.rows[0]?.allowed).toBe(true);
    });
  });

  it("distinguishes overloads and procedure changes, path changes, and public execute", async () => {
    await withFixture(async ({ pool, capture }) => {
      await pool.query(`
        CREATE FUNCTION audit.lookup(text) RETURNS text LANGUAGE sql SECURITY DEFINER
          SET search_path = pg_catalog, pg_temp AS 'SELECT $1';
        CREATE PROCEDURE audit.do_work(integer) LANGUAGE sql SECURITY DEFINER
          SET search_path = pg_catalog, pg_temp AS 'SELECT $1';
      `);
      const before = await capture();
      const serialized = formatPrivilegeManifest(before);
      expect(serialized).toContain("do_work");
      expect(serialized).toContain("lookup");
      expect(serialized).toContain("int4");
      expect(serialized).toContain("text");
      const privilege = await pool.query<{ allowed: boolean }>(
        "SELECT pg_catalog.has_function_privilege('public'::name, 'audit.lookup(text)', 'EXECUTE') AS allowed",
      );
      expect(privilege.rows[0]?.allowed).toBe(true);
      await pool.query("ALTER FUNCTION audit.lookup(text) SET search_path = pg_catalog");
      const after = await capture();
      expect(JSON.stringify(diffPrivilegeManifests(before, after))).toContain("lookup");
      expect(formatPrivilegeManifest(after)).not.toBe(serialized);
    });
  });

  it("detects role membership and grant-option changes", async () => {
    await withFixture(async ({ pool, app, worker, group, bridge, capture }) => {
      const initial = await capture();
      await pool.query(`
        GRANT "${bridge}" TO "${app}" WITH INHERIT FALSE, SET FALSE;
        GRANT "${worker}" TO "${bridge}" WITH INHERIT FALSE, SET FALSE;
        GRANT SELECT ON audit.items TO "${group}" WITH GRANT OPTION;
      `);
      const changed = await capture();
      expect(JSON.stringify(diffPrivilegeManifests(initial, changed))).toContain(bridge);
      const predicates = await pool.query<{ member: boolean; usage: boolean; can_set: boolean }>(
        "SELECT pg_catalog.pg_has_role($1, $2, 'MEMBER') AS member, pg_catalog.pg_has_role($1, $2, 'USAGE') AS usage, pg_catalog.pg_has_role($1, $2, 'SET') AS can_set",
        [app, worker],
      );
      expect(predicates.rows[0]).toEqual({ member: true, usage: false, can_set: false });
      await pool.query(`REVOKE GRANT OPTION FOR SELECT ON audit.items FROM "${group}"`);
      expect(JSON.stringify(diffPrivilegeManifests(changed, await capture()))).toContain("items");
    });
  });

  it("shows removal of the last table and rejects missing configured scope", async () => {
    await withFixture(async ({ pool, app, worker, capture }) => {
      const before = await capture();
      await pool.query("DROP TABLE audit.items");
      const after = await capture();
      expect(JSON.stringify(diffPrivilegeManifests(before, after))).toContain("items");
      const client = await pool.connect();
      try {
        await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
        await client.query("SET LOCAL search_path = pg_catalog, pg_temp");
        await client.query("SET LOCAL quote_all_identifiers = off");
        await client.query("SET LOCAL standard_conforming_strings = on");
        await client.query("SET LOCAL DateStyle = 'ISO, YMD'");
        await client.query("SET LOCAL IntervalStyle = postgres");
        await client.query("SET LOCAL TimeZone = 'UTC'");
        await expect(
          capturePrivilegeManifest(client as unknown as PgQueryClient, {
            schemas: ["missing_schema"],
            roles: [app, worker],
            runtimeRole: app,
            workerRole: worker,
          }),
        ).rejects.toThrow();
      } finally {
        await client.query("ROLLBACK");
        client.release();
      }
    });
  });

  it("tracks policy command, roles, permissiveness and both expressions separately", async () => {
    await withFixture(async ({ pool, app, worker, owner, capture }) => {
      const admin = (await pool.query<{ name: string }>("SELECT current_user AS name")).rows[0]!
        .name;
      const requirements = fixtureRequirements(admin, app, worker, owner);
      const baseline = await capture();
      const mutations = [
        `CREATE POLICY tenant ON audit.items FOR SELECT TO "${app}" USING (true)`,
        `CREATE POLICY tenant ON audit.items TO "${worker}" USING (true) WITH CHECK (true)`,
        `CREATE POLICY tenant ON audit.items AS RESTRICTIVE TO "${app}" USING (true) WITH CHECK (true)`,
        `CREATE POLICY tenant ON audit.items TO "${app}" USING (label = 'a  b') WITH CHECK (true)`,
        `CREATE POLICY tenant ON audit.items TO "${app}" USING (true) WITH CHECK (false)`,
      ];
      for (const mutation of mutations) {
        await pool.query(`DROP POLICY tenant ON audit.items; ${mutation}`);
        const changed = await capture();
        expect(JSON.stringify(diffPrivilegeManifests(baseline, changed))).toContain("tenant");
        expectViolation(changed, requirements, "POLICY_MISMATCH", ["audit", "items", "tenant"]);
        await pool.query(
          `DROP POLICY tenant ON audit.items; CREATE POLICY tenant ON audit.items TO "${app}" USING (true) WITH CHECK (true)`,
        );
        const restored = await capture();
        expect(formatPrivilegeManifest(restored)).toBe(formatPrivilegeManifest(baseline));
        expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
      }
    });
  });

  it("distinguishes invoker views and owner-only changes", async () => {
    await withFixture(async ({ pool, app, owner, capture }) => {
      await pool.query(
        `CREATE VIEW audit.visible AS SELECT * FROM audit.items; GRANT SELECT ON audit.visible TO "${app}"`,
      );
      const baseline = await capture();
      await pool.query("ALTER VIEW audit.visible SET (security_invoker = true)");
      const invoker = await capture();
      expect(JSON.stringify(diffPrivilegeManifests(baseline, invoker))).toContain("visible");
      await pool.query("ALTER VIEW audit.visible RESET (security_invoker)");
      expect(formatPrivilegeManifest(await capture())).toBe(formatPrivilegeManifest(baseline));
      await pool.query(`ALTER TABLE audit.items OWNER TO "${owner}"`);
      expect(JSON.stringify(diffPrivilegeManifests(baseline, await capture()))).toContain(owner);
    });
  });
});

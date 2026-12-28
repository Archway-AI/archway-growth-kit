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
  type PgPrivilegeObject,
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
        expect((error as PgPrivilegePostureError).violations).toContainEqual(
          expect.objectContaining({ code, identity }),
        );
      }
    }
  });
});

interface Fixture {
  database: string;
  requirements: PgPrivilegeRequirements;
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
    .toSorted((a, b) =>
      JSON.stringify(a) < JSON.stringify(b) ? -1 : JSON.stringify(a) > JSON.stringify(b) ? 1 : 0,
    );

function fixtureRequirements(
  admin: string,
  app: string,
  worker: string,
  owner: string,
): PgPrivilegeRequirements {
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

function expectField(
  before: PgPrivilegeManifest,
  after: PgPrivilegeManifest,
  kind: string,
  identity: readonly string[],
  name: string,
  oldValue: unknown,
  newValue: unknown,
) {
  expect(diffPrivilegeManifests(before, after).changes).toContainEqual(
    expect.objectContaining({
      kind,
      identity,
      fields: expect.arrayContaining([{ name, before: oldValue, after: newValue }]),
    }),
  );
}

function expectDatabaseGrantDiff(before: PgPrivilegeManifest, after: PgPrivilegeManifest) {
  const diff = diffPrivilegeManifests(before, after);
  expect(diff.changes).toMatchObject([
    {
      kind: "database",
      identity: ["current_database"],
      fields: (["access", "acl"] as const).map((name) => ({
        name,
        before: expect.arrayContaining([...before.database[name]]),
        after: expect.arrayContaining([...after.database[name]]),
      })),
    },
  ]);
}

function expectViolation(
  manifest: PgPrivilegeManifest,
  requirements: PgPrivilegeRequirements,
  code: string,
  identity: readonly string[],
  detail: object = {},
): void {
  try {
    assertPrivilegePosture(manifest, requirements);
    throw new Error("expected posture failure");
  } catch (error) {
    expect(error).toBeInstanceOf(PgPrivilegePostureError);
    expect((error as PgPrivilegePostureError).violations).toContainEqual(
      expect.objectContaining({ code, identity, ...detail }),
    );
  }
}

function access(object: PgPrivilegeObject, role: string | null, privilege: string) {
  return object.access.find(
    (fact) =>
      fact.privilege === privilege &&
      (fact.principal.kind === "public" ? role === null : fact.principal.name === role),
  );
}

function expectRolePath(
  manifest: PgPrivilegeManifest,
  subject: string,
  target: string,
  predicates: Omit<PgPrivilegeManifest["roleChecks"][number], "subject" | "target">,
) {
  expect(manifest.roleChecks).toContainEqual({ subject, target, ...predicates });
}

async function expectMembership(
  pool: Pool,
  manifest: PgPrivilegeManifest,
  member: string,
  role: string,
  options: Omit<PgPrivilegeManifest["memberships"][number], "member" | "role" | "grantor">,
) {
  const { rows } = await pool.query<{ grantor: string }>(
    `SELECT pg_catalog.pg_get_userbyid(grantor) AS grantor
     FROM pg_catalog.pg_auth_members
     WHERE member = $1::regrole AND roleid = $2::regrole`,
    [member, role],
  );
  expect(rows).toHaveLength(1);
  const grantor = rows[0]!.grantor;
  expect(manifest.memberships).toContainEqual({ member, role, grantor, ...options });
  return [member, role, grantor];
}

// All interpolated identifiers are generated locally from hexadecimal bytes.
async function withFixture(
  run: (fixture: Fixture) => Promise<void>,
  { separateAdmin = false } = {},
): Promise<void> {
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
    const fixtureAdmin = `priv_admin_${suffix}`;
    if (separateAdmin) {
      await admin.query(`CREATE ROLE "${fixtureAdmin}" NOLOGIN SUPERUSER`);
      createdRoles.push(fixtureAdmin);
      await admin.query(`SET ROLE "${fixtureAdmin}"`);
    }
    await admin.query(`CREATE DATABASE "${database}"`);
    createdDatabase = true;
    if (separateAdmin) await admin.query("RESET ROLE");
    const url = new URL(databaseUrl as string);
    url.pathname = `/${database}`;
    if (separateAdmin) url.searchParams.set("options", `-c role=${fixtureAdmin}`);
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
        const result = await capturePrivilegeManifest(client, {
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
    const current = await pool.query<{ name: string }>("SELECT CURRENT_USER AS name");
    const requirements = fixtureRequirements(current.rows[0]!.name, app, worker, owner);
    await run({
      database,
      requirements,
      pool: fixturePool,
      app,
      worker,
      owner,
      group,
      bridge,
      capture,
    });
  } finally {
    await pool?.end();
    try {
      if (createdDatabase) await admin.query(`DROP DATABASE "${database}"`);
      for (const role of createdRoles.toReversed()) await admin.query(`DROP ROLE "${role}"`);
    } finally {
      await admin.end();
    }
  }
}

describe.runIf(Boolean(databaseUrl))("privilege manifest on PostgreSQL 18", () => {
  it("checks security definer procedure posture by signature", async () => {
    await withFixture(async ({ pool, app, worker, owner, group, capture, requirements: base }) => {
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
      expectViolation(await capture(), requirements, "UNAUTHORIZED_EXECUTE", identity, {
        kind: "ROUTINE",
        caller: { kind: "role", name: worker },
      });
      await pool.query(`REVOKE EXECUTE ON PROCEDURE audit.do_work(integer) FROM "${worker}"`);
      await pool.query(`ALTER PROCEDURE audit.do_work(integer) OWNER TO "${group}"`);
      const changed = await capture();
      expectField(baseline, changed, "routines", identity, "owner", owner, group);
      expectViolation(changed, requirements, "OWNER_MISMATCH", identity);
      await pool.query(`ALTER PROCEDURE audit.do_work(integer) OWNER TO "${owner}"`);
      const restored = await capture();
      expect(restored).toEqual(baseline);
      assertPrivilegePosture(restored, requirements);
    });
  });

  it("resolves membership grants independently of a non-bootstrap fixture administrator", async () => {
    await withFixture(
      async ({ pool, app, group, capture, requirements }) => {
        await pool.query(`GRANT "${group}" TO "${app}" WITH INHERIT TRUE, SET FALSE`);
        const manifest = await capture();
        expect(manifest.database.owner).toBe(requirements.database.owner);
        const [, , grantor] = await expectMembership(pool, manifest, app, group, {
          inherit: true,
          set: false,
          admin: false,
        });
        expect(grantor).not.toBe(manifest.database.owner);
      },
      { separateAdmin: true },
    );
  });

  it("distinguishes inheritance, role switching and membership for a benign group", async () => {
    await withFixture(async ({ pool, app, group, capture, requirements: base }) => {
      const requirements = {
        ...base,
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
        expectRolePath(changed, app, group, { member: true, usage: inherit, set, admin: false });
        await expectMembership(pool, changed, app, group, { inherit, set, admin: false });
        expect(() => assertPrivilegePosture(changed, requirements)).not.toThrow();
        await pool.query(`REVOKE "${group}" FROM "${app}"`);
        const restored = await capture();
        expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
      }
    });
  });

  it("detects table, column and grant-option drift and restores each", async () => {
    await withFixture(async ({ pool, app, capture, requirements }) => {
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
    await withFixture(
      async ({ pool, app, worker, owner, group, capture, requirements: baseRequirements }) => {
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
        expectViolation(await capture(), requirements, "UNAUTHORIZED_EXECUTE", identity, {
          kind: "ROUTINE",
          caller: { kind: "role", name: worker },
        });
        await pool.query(`REVOKE EXECUTE ON FUNCTION audit.lookup(text) FROM "${worker}"`);
        let restored = await capture();
        expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
        await pool.query(`ALTER FUNCTION audit.lookup(text) OWNER TO "${group}"`);
        expectViolation(await capture(), requirements, "OWNER_MISMATCH", identity);
        await pool.query(`ALTER FUNCTION audit.lookup(text) OWNER TO "${owner}"`);
        restored = await capture();
        expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
      },
    );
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
        expectField(initial, revoked, "database", ["current_database"], "aclDefault", true, false);
        expect(access(initial.database, null, "TEMPORARY")?.allowed).toBe(true);
        expect(access(revoked.database, null, "TEMPORARY")?.allowed).toBe(false);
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

  it("denies database TEMPORARY and CREATE independently for direct and inherited grants", async () => {
    await withFixture(async ({ pool, database, app, group, capture, requirements: base }) => {
      await pool.query(`GRANT "${group}" TO "${app}" WITH INHERIT TRUE, SET FALSE`);
      const requirements = { ...base, allowedMemberships: [[app, group] as const] };
      const baseline = await capture();
      assertPrivilegePosture(baseline, requirements);
      for (const privilege of ["TEMPORARY", "CREATE"]) {
        expect(access(baseline.database, app, privilege)?.allowed).toBe(false);
        for (const grantee of [app, group]) {
          await pool.query(`GRANT ${privilege} ON DATABASE "${database}" TO "${grantee}"`);
          const changed = await capture();
          const acl = [
            ...baseline.database.acl,
            ...grants([[base.database.owner, grantee, [privilege]]]),
          ];
          expectDatabaseGrantDiff(baseline, changed);
          expect(changed.database.acl).toHaveLength(acl.length);
          expect(changed.database.acl).toEqual(expect.arrayContaining(acl));
          expect(access(changed.database, app, privilege)?.allowed).toBe(true);
          expectViolation(
            changed,
            { ...requirements, database: { ...base.database, acl } },
            "DATABASE_PRIVILEGE",
            [app, privilege],
          );
          await pool.query(`REVOKE ${privilege} ON DATABASE "${database}" FROM "${grantee}"`);
          const restored = await capture();
          expect(restored).toEqual(baseline);
          assertPrivilegePosture(restored, requirements);
        }
      }
    });
  });

  it("records an empty ACL and restores the exact table grants", async () => {
    await withFixture(async ({ pool, app, capture, requirements }) => {
      const baseline = await capture();
      await pool.query(`REVOKE ALL ON audit.items FROM "${app}", CURRENT_USER`);
      const empty = await capture();
      const relation = empty.relations.find((x) => x.identity.join(".") === "audit.items")!;
      expect(relation.aclDefault).toBe(false);
      expect(relation.acl).toEqual([]);
      expectViolation(empty, requirements, "ACL_MISMATCH", ["audit", "items"]);
      await pool.query(
        `GRANT ALL ON audit.items TO CURRENT_USER; GRANT SELECT ON audit.items TO "${app}"`,
      );
      const restored = await capture();
      expect(formatPrivilegeManifest(restored)).toBe(formatPrivilegeManifest(baseline));
      expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
    });
  });

  it("denies inherited database creation after a role switch", async () => {
    await withFixture(
      async ({ pool, database, app, bridge, group, capture, requirements: base }) => {
        await pool.query(`
        GRANT "${bridge}" TO "${app}" WITH INHERIT FALSE, SET TRUE;
        GRANT "${group}" TO "${bridge}" WITH INHERIT TRUE, SET FALSE;
      `);
        const requirements: PgPrivilegeRequirements = {
          ...base,
          allowedMemberships: [
            [app, bridge],
            [bridge, group],
          ],
        };
        const baseline = await capture();
        assertPrivilegePosture(baseline, requirements);
        expectRolePath(baseline, app, bridge, {
          member: true,
          usage: false,
          set: true,
          admin: false,
        });
        expectRolePath(baseline, app, group, {
          member: true,
          usage: false,
          set: false,
          admin: false,
        });
        expectRolePath(baseline, bridge, group, {
          member: true,
          usage: true,
          set: false,
          admin: false,
        });
        await expectMembership(pool, baseline, app, bridge, {
          inherit: false,
          set: true,
          admin: false,
        });
        await expectMembership(pool, baseline, bridge, group, {
          inherit: true,
          set: false,
          admin: false,
        });
        await pool.query(`GRANT CREATE ON DATABASE "${database}" TO "${group}"`);
        const changed = await capture();
        expect(access(changed.database, app, "CREATE")?.allowed).toBe(false);
        expectDatabaseGrantDiff(baseline, changed);
        expect(access(changed.database, bridge, "CREATE")?.allowed).toBe(true);
        const acl = [...base.database.acl, ...grants([[base.database.owner, group, ["CREATE"]]])];
        expectViolation(
          changed,
          { ...requirements, database: { ...base.database, acl } },
          "DATABASE_PRIVILEGE",
          [bridge, "CREATE"],
        );
        await pool.query(`REVOKE CREATE ON DATABASE "${database}" FROM "${group}"`);
        const restored = await capture();
        expect(restored).toEqual(baseline);
        assertPrivilegePosture(restored, requirements);
      },
    );
  });

  it("matches lowercase public privilege overloads for database, table and function", async () => {
    await withFixture(async ({ pool, database, capture }) => {
      await pool.query(
        `GRANT CREATE ON DATABASE "${database}" TO PUBLIC; GRANT SELECT ON audit.items TO PUBLIC; GRANT EXECUTE ON FUNCTION audit.lookup(integer) TO PUBLIC`,
      );
      const snapshot = await capture();
      const checks = await pool.query<{ database: boolean; relation: boolean; routine: boolean }>(
        "SELECT pg_catalog.has_database_privilege('public'::name, current_database(), 'CREATE') AS database, pg_catalog.has_table_privilege('public'::name, 'audit.items', 'SELECT') AS relation, pg_catalog.has_function_privilege('public'::name, 'audit.lookup(integer)', 'EXECUTE') AS routine",
      );
      expect(access(snapshot.database, null, "CREATE")?.allowed).toBe(checks.rows[0]?.database);
      expect(access(snapshot.relations[0]!, null, "SELECT")?.allowed).toBe(
        checks.rows[0]?.relation,
      );
      expect(access(snapshot.routines[0]!, null, "EXECUTE")?.allowed).toBe(checks.rows[0]?.routine);
      expect(checks.rows[0]).toEqual({ database: true, relation: true, routine: true });
    });
  });

  it("detects each RLS control independently and clears the violation on restoration", async () => {
    await withFixture(async ({ pool, app, capture, requirements }) => {
      const baseline = await capture();
      assertPrivilegePosture(baseline, requirements);
      const identity = ["audit", "items"];
      for (const [change, restore, code, field] of [
        [
          "ALTER TABLE audit.items DISABLE ROW LEVEL SECURITY",
          "ALTER TABLE audit.items ENABLE ROW LEVEL SECURITY",
          "RLS_DISABLED",
          "rowSecurity",
        ],
        [
          "ALTER TABLE audit.items NO FORCE ROW LEVEL SECURITY",
          "ALTER TABLE audit.items FORCE ROW LEVEL SECURITY",
          "RLS_NOT_FORCED",
          "forceRowSecurity",
        ],
        [
          "DROP POLICY tenant ON audit.items",
          `CREATE POLICY tenant ON audit.items TO "${app}" USING (true) WITH CHECK (true)`,
          "MISSING_POLICY",
          null,
        ],
      ] as const) {
        await pool.query(change);
        const changed = await capture();
        if (field) expectField(baseline, changed, "relations", identity, field, true, false);
        else
          expect(diffPrivilegeManifests(baseline, changed).removals).toMatchObject([
            { kind: "policies", identity: [...identity, "tenant"] },
          ]);
        expectViolation(changed, requirements, code, identity);
        await pool.query(restore);
        const restored = await capture();
        expect(restored).toEqual(baseline);
        assertPrivilegePosture(restored, requirements);
      }
    });
  });

  it("enforces parent and direct partition-child RLS separately", async () => {
    await withFixture(async ({ pool, app, capture, requirements: base }) => {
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
      const table = base.relations[0]!;
      const requirements: PgPrivilegeRequirements = {
        ...base,
        relations: [
          ...base.relations,
          ...["parent", "child"].map((name) => ({
            ...table,
            identity: ["audit", name],
            columns: [{ name: "id", acl: [] }],
          })),
        ],
        policies: [
          ...base.policies,
          ...["parent", "child"].map((name, index) => ({
            ...base.policies[0]!,
            identity: ["audit", name, name + "_policy"],
            using: `(id = ${index + 1})`,
            check: null,
          })),
        ],
      };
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
      assertPrivilegePosture(snapshot, requirements);
      for (const [name, expectedId] of [
        ["parent", 1],
        ["child", 2],
      ] as const) {
        const tableName = `audit.${name}`;
        const identity = ["audit", name];
        for (const [change, restore, code, field] of [
          [
            `ALTER TABLE ${tableName} DISABLE ROW LEVEL SECURITY`,
            `ALTER TABLE ${tableName} ENABLE ROW LEVEL SECURITY`,
            "RLS_DISABLED",
            "rowSecurity",
          ],
          [
            `ALTER TABLE ${tableName} NO FORCE ROW LEVEL SECURITY`,
            `ALTER TABLE ${tableName} FORCE ROW LEVEL SECURITY`,
            "RLS_NOT_FORCED",
            "forceRowSecurity",
          ],
          [
            `DROP POLICY ${name}_policy ON ${tableName}`,
            `CREATE POLICY ${name}_policy ON ${tableName} TO "${app}" USING (id = ${expectedId})`,
            "MISSING_POLICY",
            null,
          ],
        ] as const) {
          await pool.query(change);
          const changed = await capture();
          if (field) expectField(snapshot, changed, "relations", identity, field, true, false);
          else
            expect(diffPrivilegeManifests(snapshot, changed).removals).toMatchObject([
              { kind: "policies", identity: [...identity, name + "_policy"] },
            ]);
          expectViolation(changed, requirements, code, identity);
          await pool.query(restore);
          const restored = await capture();
          expect(restored).toEqual(snapshot);
          assertPrivilegePosture(restored, requirements);
        }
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

  it("distinguishes prohibited privileged membership from a two-hop role switch", async () => {
    await withFixture(async ({ pool, app, bridge, group, capture, requirements: base }) => {
      await pool.query(`
        GRANT "${bridge}" TO "${app}" WITH INHERIT FALSE, SET TRUE;
        GRANT "${group}" TO "${bridge}" WITH INHERIT TRUE, SET FALSE;
      `);
      const requirements: PgPrivilegeRequirements = {
        ...base,
        allowedMemberships: [
          [app, bridge],
          [bridge, group],
        ],
      };
      const baseline = await capture();
      assertPrivilegePosture(baseline, requirements);
      for (const [attribute, field] of [
        ["SUPERUSER", "superuser"],
        ["BYPASSRLS", "bypassRls"],
      ] as const) {
        await pool.query(`ALTER ROLE "${group}" ${attribute}`);
        const changed = await capture();
        expectField(baseline, changed, "roles", [group], field, false, true);
        expectViolation(changed, requirements, "PROHIBITED_MEMBERSHIP", [app, group]);
        expectRolePath(changed, app, group, {
          member: true,
          usage: false,
          set: false,
          admin: false,
        });
        expectRolePath(changed, bridge, group, {
          member: true,
          usage: true,
          set: false,
          admin: false,
        });
        await expectMembership(pool, changed, app, bridge, {
          inherit: false,
          set: true,
          admin: false,
        });
        const identity = await expectMembership(pool, changed, bridge, group, {
          inherit: true,
          set: false,
          admin: false,
        });
        await pool.query(`GRANT "${group}" TO "${bridge}" WITH INHERIT TRUE, SET TRUE`);
        const switchable = await capture();
        expectField(changed, switchable, "memberships", identity, "set", false, true);
        expectViolation(switchable, requirements, "PRIVILEGED_SET_ROLE", [app, group]);
        expectRolePath(switchable, app, group, {
          member: true,
          usage: false,
          set: true,
          admin: false,
        });
        expectRolePath(switchable, bridge, group, {
          member: true,
          usage: true,
          set: true,
          admin: false,
        });
        await expectMembership(pool, switchable, bridge, group, {
          inherit: true,
          set: true,
          admin: false,
        });
        await pool.query(`GRANT "${group}" TO "${bridge}" WITH SET FALSE`);
        expect(await capture()).toEqual(changed);
        await pool.query(`ALTER ROLE "${group}" NO${attribute}`);
        const restored = await capture();
        expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
      }
    });
  });

  it("rejects delegation even when the membership itself is approved", async () => {
    await withFixture(async ({ pool, app, group, capture, requirements: base }) => {
      const requirements = {
        ...base,
        allowedMemberships: [[app, group] as const],
      };
      await pool.query(`GRANT "${group}" TO "${app}" WITH ADMIN FALSE, INHERIT FALSE, SET FALSE`);
      const baseline = await capture();
      assertPrivilegePosture(baseline, requirements);
      await pool.query(`GRANT "${group}" TO "${app}" WITH ADMIN TRUE`);
      const delegated = await capture();
      expectField(
        baseline,
        delegated,
        "memberships",
        await expectMembership(pool, delegated, app, group, {
          inherit: false,
          set: false,
          admin: true,
        }),
        "admin",
        false,
        true,
      );
      expectRolePath(delegated, app, group, {
        member: true,
        usage: false,
        set: false,
        admin: true,
      });
      expectViolation(delegated, requirements, "MEMBERSHIP_ADMIN", [app, group]);
      await pool.query(`REVOKE ADMIN OPTION FOR "${group}" FROM "${app}"`);
      const restored = await capture();
      expect(restored).toEqual(baseline);
      expectRolePath(restored, app, group, {
        member: true,
        usage: false,
        set: false,
        admin: false,
      });
      await expectMembership(pool, restored, app, group, {
        inherit: false,
        set: false,
        admin: false,
      });
      expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
    });
  });

  it("reports out-of-scope partition children and clears coverage after removal", async () => {
    await withFixture(async ({ pool, capture, requirements }) => {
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
    await withFixture(async ({ pool, app, worker, capture, requirements }) => {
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
        expectViolation(await capture(), requirements, "UNAUTHORIZED_EXECUTE", identity, {
          kind: "ROUTINE",
          caller: grantee === "PUBLIC" ? { kind: "public" } : { kind: "role", name: worker },
        });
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
    await withFixture(async ({ pool, app, worker, bridge, capture, requirements }) => {
      const baseline = await capture();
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
      await pool.query(`GRANT "${bridge}" TO "${app}" WITH INHERIT FALSE, SET FALSE`);
      const approved: PgPrivilegeRequirements = {
        ...requirements,
        allowedMemberships: [
          [app, bridge],
          [bridge, worker],
        ],
      };
      const indirect = await capture();
      assertPrivilegePosture(indirect, approved);
      await pool.query(`GRANT "${worker}" TO "${bridge}" WITH INHERIT FALSE, SET FALSE`);
      const linked = await capture();
      expectRolePath(linked, app, worker, { member: true, usage: false, set: false, admin: false });
      await expectMembership(pool, linked, app, bridge, {
        inherit: false,
        set: false,
        admin: false,
      });
      const identity = await expectMembership(pool, linked, bridge, worker, {
        inherit: false,
        set: false,
        admin: false,
      });
      const predicates = await pool.query<{ member: boolean; usage: boolean; can_set: boolean }>(
        "SELECT pg_catalog.pg_has_role($1, $2, 'MEMBER') AS member, pg_catalog.pg_has_role($1, $2, 'USAGE') AS usage, pg_catalog.pg_has_role($1, $2, 'SET') AS can_set",
        [app, worker],
      );
      expect(predicates.rows[0]).toEqual({ member: true, usage: false, can_set: false });
      expect(diffPrivilegeManifests(indirect, linked).additions).toContainEqual(
        expect.objectContaining({
          kind: "memberships",
          identity,
        }),
      );
      expectViolation(linked, approved, "WORKER_MEMBERSHIP", [app, worker]);
      await pool.query(`REVOKE "${worker}" FROM "${bridge}"; REVOKE "${bridge}" FROM "${app}"`);
      const restored = await capture();
      expectRolePath(restored, app, worker, {
        member: false,
        usage: false,
        set: false,
        admin: false,
      });
      expect(() => assertPrivilegePosture(restored, requirements)).not.toThrow();
    });
  });

  it("reports only the direct SELECT revocation while inherited SELECT remains effective", async () => {
    await withFixture(async ({ pool, app, group, capture, requirements: base }) => {
      const grantor = base.database.owner;
      const table = base.relations[0]!;
      const groupGrant = grants([[grantor, group, ["SELECT"]]]);
      const requirements: PgPrivilegeRequirements = {
        ...base,
        allowedMemberships: [[app, group]],
        relations: [{ ...table, acl: [...table.acl, ...groupGrant] }],
      };
      await pool.query(`GRANT "${group}" TO "${app}" WITH INHERIT TRUE, SET FALSE`);
      await pool.query(`GRANT SELECT ON audit.items TO "${group}"`);
      const before = await capture();
      assertPrivilegePosture(before, requirements);
      expect(formatPrivilegeManifest(await capture())).toBe(formatPrivilegeManifest(before));
      await pool.query(`REVOKE SELECT ON audit.items FROM "${app}"`);
      const after = await capture();
      const original = before.relations[0]!;
      const direct = grants([[grantor, app, ["SELECT"]]])[0]!;
      expect(original.acl).toContainEqual(direct);
      const remaining = original.acl.filter(
        (x) => x.grantee.kind !== "role" || x.grantee.name !== app,
      );
      const diff = diffPrivilegeManifests(before, after);
      expect(diff.changes).toMatchObject([
        {
          kind: "relations",
          identity: table.identity,
          fields: [{ name: "acl", before: original.acl, after: remaining }],
        },
      ]);
      expect(access(original, app, "SELECT")?.allowed).toBe(true);
      expect(access(after.relations[0]!, app, "SELECT")?.allowed).toBe(true);
      expectViolation(after, requirements, "ACL_MISMATCH", table.identity, {
        kind: "RELATION",
        direction: "missing",
        grant: direct,
      });
      await pool.query(`GRANT SELECT ON audit.items TO "${app}"`);
      expect(await capture()).toEqual(before);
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
      expect(after.policies).toContainEqual({
        identity: ["audit", "parts", "parent_policy"],
        command: "*",
        permissive: true,
        roles: [{ kind: "public" }],
        using: "true",
        check: null,
      });
      expect(after.policies).toContainEqual({
        identity: ["audit", "part_child", "child_policy"],
        command: "*",
        permissive: true,
        roles: [{ kind: "role", name: app }],
        using: "true",
        check: null,
      });
      const label = after.relations
        .find((x) => x.identity[1] === "items")!
        .columns.find((x) => x.name === "label")!;
      expect(label.acl).toEqual([
        {
          grantor: before.database.owner,
          grantee: { kind: "public" },
          privilege: "UPDATE",
          grantable: false,
        },
      ]);
      expectField(
        before,
        after,
        "policies",
        ["audit", "items", "tenant"],
        "using",
        "true",
        "(label = 'a  b'::text)",
      );
    });
  });

  it("ignores sequence activity and future default grants", async () => {
    await withFixture(async ({ pool, app, capture }) => {
      await pool.query("CREATE SEQUENCE audit.counter");
      const before = await capture();
      await pool.query(
        `SELECT nextval('audit.counter'); ALTER DEFAULT PRIVILEGES IN SCHEMA audit GRANT SELECT ON TABLES TO "${app}"`,
      );
      expect(diffPrivilegeManifests(before, await capture())).toEqual({
        additions: [],
        removals: [],
        changes: [],
        scopeChanged: false,
      });
    });
  });

  it("rejects an explicit PUBLIC database grant even when approved in the ACL", async () => {
    await withFixture(async ({ pool, database, capture, requirements }) => {
      const revoked = await capture();
      assertPrivilegePosture(revoked, requirements);
      await pool.query(`GRANT TEMPORARY ON DATABASE "${database}" TO PUBLIC`);
      const granted = await capture();
      const acl = [
        ...requirements.database.acl,
        {
          grantor: requirements.database.owner,
          grantee: { kind: "public" as const },
          privilege: "TEMPORARY",
          grantable: false,
        },
      ];
      expectDatabaseGrantDiff(revoked, granted);
      expect(access(granted.database, null, "TEMPORARY")?.allowed).toBe(true);
      expectViolation(
        granted,
        { ...requirements, database: { ...requirements.database, acl } },
        "DATABASE_PRIVILEGE",
        ["PUBLIC", "TEMPORARY"],
      );
      await pool.query(`REVOKE TEMPORARY ON DATABASE "${database}" FROM PUBLIC`);
      const restored = await capture();
      expect(restored).toEqual(revoked);
      assertPrivilegePosture(restored, requirements);
    });
  });

  it("tracks default, revoked and explicit PUBLIC EXECUTE on the text overload", async () => {
    await withFixture(async ({ pool, app, requirements, capture }) => {
      const identity = ["audit", "lookup", "pg_catalog.text"];
      const grant = {
        grantor: requirements.database.owner,
        grantee: { kind: "public" },
        privilege: "EXECUTE",
        grantable: false,
      };
      await pool.query(`CREATE FUNCTION audit.lookup(text) RETURNS text LANGUAGE sql SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp AS 'SELECT $1'`);
      for (const [sql, aclDefault, allowed] of [
        [null, true, true],
        ["REVOKE EXECUTE ON FUNCTION audit.lookup(text) FROM PUBLIC", false, false],
        ["GRANT EXECUTE ON FUNCTION audit.lookup(text) TO PUBLIC", false, true],
      ] as const) {
        if (sql) await pool.query(sql);
        const snapshot = await capture();
        const routine = snapshot.routines.find((x) => x.identity[2] === "pg_catalog.text")!;
        expect(routine).toMatchObject({ identity, aclDefault });
        expect(routine.acl.filter((x) => x.grantee.kind === "public")).toEqual(
          allowed ? [grant] : [],
        );
        expect(access(routine, null, "EXECUTE")?.allowed).toBe(allowed);
        expect(access(routine, app, "EXECUTE")?.allowed).toBe(allowed);
        const privilege = await pool.query<{ allowed: boolean }>(
          "SELECT pg_catalog.has_function_privilege('public'::name, 'audit.lookup(text)', 'EXECUTE') AS allowed",
        );
        expect(privilege.rows[0]?.allowed).toBe(allowed);
      }
    });
  });

  it("identifies an inherited, unapproved caller of a zero-input function and tracks invoker conversion", async () => {
    await withFixture(async ({ pool, worker, group, owner, capture, requirements: base }) => {
      await pool.query(`
        CREATE FUNCTION audit.lookup() RETURNS integer LANGUAGE sql SECURITY DEFINER
          SET search_path = pg_catalog, pg_temp AS 'SELECT 1';
        ALTER FUNCTION audit.lookup() OWNER TO "${owner}";
        REVOKE EXECUTE ON FUNCTION audit.lookup() FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION audit.lookup() TO "${group}";
        GRANT "${group}" TO "${worker}" WITH INHERIT FALSE, SET FALSE;
      `);
      const identity = ["audit", "lookup"];
      const requirements: PgPrivilegeRequirements = {
        ...base,
        allowedMemberships: [[worker, group]],
        routines: [
          ...base.routines,
          {
            identity,
            owner,
            acl: grants([
              [owner, owner, ["EXECUTE"]],
              [owner, group, ["EXECUTE"]],
            ]),
            callers: [owner, group],
            grantOptionCallers: [owner],
          },
        ],
      };
      const baseline = await capture();
      assertPrivilegePosture(baseline, requirements);
      await pool.query(`GRANT "${group}" TO "${worker}" WITH INHERIT TRUE`);
      const changed = await capture();
      expectField(
        baseline,
        changed,
        "memberships",
        await expectMembership(pool, changed, worker, group, {
          inherit: true,
          set: false,
          admin: false,
        }),
        "inherit",
        false,
        true,
      );
      expectRolePath(changed, worker, group, {
        member: true,
        usage: true,
        set: false,
        admin: false,
      });
      expectViolation(changed, requirements, "UNAUTHORIZED_EXECUTE", identity, {
        kind: "ROUTINE",
        caller: { kind: "role", name: worker },
      });
      await pool.query(`GRANT "${group}" TO "${worker}" WITH INHERIT FALSE`);
      const restored = await capture();
      expect(restored).toEqual(baseline);
      assertPrivilegePosture(restored, requirements);
      await pool.query("ALTER FUNCTION audit.lookup() SECURITY INVOKER");
      const invoker = await capture();
      expect(diffPrivilegeManifests(baseline, invoker).removals).toMatchObject([
        { kind: "routines", identity },
      ]);
      expectViolation(invoker, requirements, "MISSING_ROUTINE", identity);
      await pool.query("ALTER FUNCTION audit.lookup() SECURITY DEFINER");
      expect(await capture()).toEqual(baseline);
    });
  });

  it("records the exact grant option without losing SELECT after revocation", async () => {
    await withFixture(async ({ pool, group, capture, requirements: base }) => {
      const table = base.relations[0]!;
      const grant = grants([[table.owner, group, ["SELECT"]]])[0]!;
      const requirements = { ...base, relations: [{ ...table, acl: [...table.acl, grant] }] };
      await pool.query(`GRANT SELECT ON audit.items TO "${group}"`);
      const baseline = await capture();
      assertPrivilegePosture(baseline, requirements);
      await pool.query(`GRANT SELECT ON audit.items TO "${group}" WITH GRANT OPTION`);
      const delegated = await capture();
      expect(delegated.relations[0]!.acl).toContainEqual({ ...grant, grantable: true });
      expectViolation(delegated, requirements, "ACL_MISMATCH", table.identity, {
        kind: "RELATION",
        direction: "excess",
        grant: { ...grant, grantable: true },
      });
      await pool.query(`REVOKE GRANT OPTION FOR SELECT ON audit.items FROM "${group}"`);
      const restored = await capture();
      expect(restored).toEqual(baseline);
      assertPrivilegePosture(restored, requirements);
    });
  });

  it("shows removal of the last table and rejects missing configured scope", async () => {
    await withFixture(async ({ pool, app, worker, capture, requirements }) => {
      const before = await capture();
      assertPrivilegePosture(before, requirements);
      expectViolation(
        before,
        { ...requirements, nonTenantTables: [["audit", "items"]] },
        "NO_TENANT_COVERAGE",
        ["audit"],
      );
      await pool.query("DROP TABLE audit.items");
      const after = await capture();
      expect(diffPrivilegeManifests(before, after).removals).toMatchObject([
        { kind: "policies", identity: ["audit", "items", "tenant"], after: null },
        { kind: "relations", identity: ["audit", "items"], after: null },
      ]);
      expectViolation(after, requirements, "NO_TENANT_COVERAGE", ["audit"]);
      await pool.query(`
        CREATE TABLE audit.items (id integer, label text);
        ALTER TABLE audit.items ENABLE ROW LEVEL SECURITY;
        ALTER TABLE audit.items FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant ON audit.items TO "${app}" USING (true) WITH CHECK (true);
        GRANT SELECT ON audit.items TO "${app}";
      `);
      expect(await capture()).toEqual(before);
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
          capturePrivilegeManifest(client, {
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
    await withFixture(async ({ pool, app, worker, capture, requirements: base }) => {
      const policy = { ...base.policies[0]!, check: null };
      const requirements = { ...base, policies: [policy] };
      const restore = `DROP POLICY tenant ON audit.items; CREATE POLICY tenant ON audit.items TO "${app}" USING (true)`;
      await pool.query(restore);
      const baseline = await capture();
      assertPrivilegePosture(baseline, requirements);
      for (const [definition, name, after] of [
        [`FOR SELECT TO "${app}" USING (true)`, "command", "r"],
        [`TO "${worker}" USING (true)`, "roles", [{ kind: "role", name: worker }]],
        [`AS RESTRICTIVE TO "${app}" USING (true)`, "permissive", false],
        [`TO "${app}" USING (label = 'a  b')`, "using", "(label = 'a  b'::text)"],
        [`TO "${app}" USING (true) WITH CHECK (false)`, "check", "false"],
      ] as const) {
        await pool.query(
          `DROP POLICY tenant ON audit.items; CREATE POLICY tenant ON audit.items ${definition}`,
        );
        const changed = await capture();
        expect(changed.policies).toEqual([{ ...policy, [name]: after }]);
        expect(diffPrivilegeManifests(baseline, changed).changes).toMatchObject([
          {
            kind: "policies",
            identity: policy.identity,
            fields: [{ name, before: policy[name], after }],
          },
        ]);
        expectViolation(changed, requirements, "POLICY_MISMATCH", policy.identity);
        await pool.query(restore);
        const restored = await capture();
        expect(restored).toEqual(baseline);
        assertPrivilegePosture(restored, requirements);
      }
    });
  });

  it("denies default views, permits invoker views and identifies table owner drift", async () => {
    await withFixture(async ({ pool, app, owner, capture, requirements: base }) => {
      const identity = ["audit", "visible"];
      const requirements = {
        ...base,
        relations: [...base.relations, { ...base.relations[0]!, identity }],
      };
      await pool.query(`
        CREATE VIEW audit.visible WITH (security_invoker=true) AS SELECT * FROM audit.items;
        GRANT SELECT ON audit.visible TO "${app}"`);
      const invoker = await capture();
      assertPrivilegePosture(invoker, requirements);
      await pool.query("ALTER VIEW audit.visible RESET (security_invoker)");
      const unsafe = await capture();
      expectField(invoker, unsafe, "relations", identity, "securityInvoker", true, false);
      expectViolation(unsafe, requirements, "VIEW_NOT_INVOKER", identity);
      await pool.query("ALTER VIEW audit.visible SET (security_invoker=true)");
      const restored = await capture();
      expect(restored).toEqual(invoker);
      assertPrivilegePosture(restored, requirements);
      await pool.query(`ALTER TABLE audit.items OWNER TO "${owner}"`);
      const changed = await capture();
      const table = base.relations[0]!;
      expectField(invoker, changed, "relations", table.identity, "owner", table.owner, owner);
      expectViolation(changed, requirements, "OWNER_MISMATCH", table.identity);
      await pool.query("ALTER TABLE audit.items OWNER TO CURRENT_USER");
      expect(await capture()).toEqual(invoker);
    });
  });
});

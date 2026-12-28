import { randomBytes } from "node:crypto";
import { Pool } from "pg";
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

const roundTrip = (manifest: PgPrivilegeManifest): PgPrivilegeManifest =>
  JSON.parse(formatPrivilegeManifest(manifest));

function violation(manifest: PgPrivilegeManifest, code: string, identity: readonly string[]): void {
  try {
    assertPrivilegePosture(manifest, expectations);
    throw new Error("posture unexpectedly passed");
  } catch (error) {
    expect(error).toBeInstanceOf(PgPrivilegePostureError);
    expect((error as PgPrivilegePostureError).violations).toContainEqual(
      expect.objectContaining({ code, identity }),
    );
  }
}

describe("posture expectations independent of capture", () => {
  it("accepts the independently declared baseline", () => {
    expect(() => assertPrivilegePosture(base, expectations)).not.toThrow();
  });

  it("accepts quoted aliases and preserves distinct rejected paths", () => {
    const routine = base.routines[0]!;
    const path = (value: string) => ({
      ...base,
      routines: [{ ...routine, searchPath: [value] }],
    });
    assertPrivilegePosture(path(' \t"pg_catalog" , "pg_temp"\r\n'), expectations);
    const before = "pg_catalog,\u00a0pg_temp";
    const after = "pg_catalog, pg_temp\u00a0";
    for (const value of [before, after]) violation(path(value), "UNSAFE_SEARCH_PATH", routineId);
    expect(diffPrivilegeManifests(path(before), path(after)).changes.map((c) => c.fields)).toEqual([
      [{ name: "searchPath", before: [before], after: [after] }],
    ]);
  });

  it("reports only changed fields across permutations and canonical round trips", () => {
    const acl = ["USAGE", "CREATE"].map((privilege) => ({
      privilege,
      grantee: subject,
      grantable: false,
      grantor: "owner",
    }));
    const schema = { ...base.schemas[0]!, acl };
    const schemas = (names: string[]) => names.map((name) => ({ ...schema, identity: [name] }));
    const before = { ...base, schemas: [schema, ...schemas(["z", "b"])] };
    const after = {
      ...base,
      schemas: [...schemas(["y", "a"]), { ...schema, acl: acl.toReversed(), owner: "new" }],
    };
    const snapshot = structuredClone([before, after]);
    const diff = diffPrivilegeManifests(before, after);
    expect(diff).toEqual(diffPrivilegeManifests(roundTrip(before), roundTrip(after)));
    expect(diff.changes).toEqual([
      {
        kind: "schemas",
        identity: ["audit"],
        before: roundTrip(before).schemas.find((x) => x.identity[0] === "audit"),
        after: roundTrip(after).schemas.find((x) => x.identity[0] === "audit"),
        fields: [{ name: "owner", before: "owner", after: "new" }],
      },
    ]);
    expect(diff.additions.map((x) => x.identity)).toEqual([["a"], ["y"]]);
    expect(diff.removals.map((x) => x.identity)).toEqual([["b"], ["z"]]);
    expect([before, after]).toEqual(snapshot);
  });

  it("distinguishes grants and callers on a relation and zero-input function sharing a name", () => {
    const identity = ["audit", "item"];
    const select = { grantor: "owner", grantee: subject, privilege: "SELECT", grantable: false };
    const execute = { ...select, privilege: "EXECUTE" };
    const caller = { kind: "role", name: "other" } as const;
    const manifest = {
      ...base,
      relations: [{ ...base.relations[0]!, acl: [select] }],
      routines: [
        {
          ...base.routines[0]!,
          identity,
          access: [{ principal: caller, privilege: "EXECUTE", allowed: true, grantable: false }],
        },
      ],
    };
    const required = {
      ...expectations,
      routines: [{ ...expectations.routines[0]!, identity, acl: [execute] }],
    };
    try {
      assertPrivilegePosture(manifest, required);
      throw new Error("expected grant failures");
    } catch (error) {
      expect(error).toBeInstanceOf(PgPrivilegePostureError);
      expect((error as PgPrivilegePostureError).violations).toEqual([
        { code: "ACL_MISMATCH", kind: "RELATION", identity, direction: "excess", grant: select },
        { code: "ACL_MISMATCH", kind: "ROUTINE", identity, direction: "missing", grant: execute },
        { code: "UNAUTHORIZED_EXECUTE", kind: "ROUTINE", identity, caller },
      ]);
    }
  });

  it("reports owner control and extension review for both objects sharing a name", () => {
    const identity = ["audit", "item"];
    const shared = { identity, owner: "app", extension: "ext" };
    const manifest = {
      ...base,
      relations: [{ ...base.relations[0]!, ...shared }],
      routines: [{ ...base.routines[0]!, ...shared }],
    };
    const required = {
      ...expectations,
      relations: [{ ...expectations.relations[0]!, owner: "app" }],
      routines: [{ ...expectations.routines[0]!, identity, owner: "app" }],
    };
    try {
      assertPrivilegePosture(manifest, required);
      throw new Error("expected owner and extension failures");
    } catch (error) {
      expect(error).toBeInstanceOf(PgPrivilegePostureError);
      expect((error as PgPrivilegePostureError).violations).toEqual([
        { code: "RUNTIME_OWNER_CONTROL", kind: "RELATION", identity },
        { code: "RUNTIME_OWNER_CONTROL", kind: "ROUTINE", identity },
        { code: "UNREVIEWED_EXTENSION_OBJECT", kind: "RELATION", identity },
        { code: "UNREVIEWED_EXTENSION_OBJECT", kind: "ROUTINE", identity },
      ]);
    }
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
  function graphClient(
    names: readonly string[],
    roles: string[],
    implicit: { member: string }[] = [],
  ) {
    const transaction = [{ pid: 100, started: "fixed" }];
    const object = { owner: "admin", acl_default: false, oid: "1" };
    const responses = [
      [settings],
      transaction,
      [{ name: "audit" }],
      roles.map((name) => ({ name })),
      names.map((name, i) => ({ ...base.roles[0]!, name, oid: String(10 + i) })),
      implicit,
      [],
      [{ count: 0 }],
      names.flatMap((actor) =>
        names.map((target) => ({
          subject: actor,
          target,
          member: actor === target,
          usage: actor === target,
          set: actor === target,
          admin: false,
        })),
      ),
      [object],
      [{ ...object, name: "audit" }],
      [{ relations: [], policies: [], routines: ["3"] }],
      [],
      [],
      [
        {
          ...object,
          oid: "3",
          schema: "audit",
          name: "f",
          owner: "owner",
          args: [],
          kind: "f",
          search_path: [],
          extension: null,
        },
      ],
      transaction,
    ];
    const client = {
      query: async (sql: string) => {
        if (sql.includes("aclexplode"))
          return { rows: sql.startsWith("SELECT count") ? [{ count: 0 }] : [] };
        if (sql.startsWith("SELECT pg_catalog.has_"))
          return { rows: [{ allowed: false, grantable: false }] };
        return { rows: responses.shift() };
      },
    } as unknown as PgQueryClient;
    return client;
  }

  it.each([
    ["missing definer-only owner", ["app"]],
    ["unreachable extra role", ["app", "owner", "other"]],
  ] as const)("rejects a graph with a %s", async (_, names) => {
    const client = graphClient(names, options.roles);
    await expect(capturePrivilegeManifest(client, options)).rejects.toThrow(
      "Incomplete privilege role graph",
    );
  });

  it("requires exactly the implicit membership of a captured database owner", async () => {
    const roles = ["app", "pg_database_owner"];
    const names = [...roles, "owner"];
    const scope = { ...options, roles };
    const outside = await capturePrivilegeManifest(graphClient(names, roles), scope);
    expect(outside.implicitMemberships).toEqual([]);
    const unknown = graphClient(names, roles, [{ member: "other" }]);
    await expect(capturePrivilegeManifest(unknown, scope)).rejects.toThrow(
      "Incomplete implicit database-owner membership",
    );

    const insideRoles = [...roles, "admin"];
    const inside = graphClient([...names, "admin"], insideRoles, [{ member: "admin" }]);
    const captured = await capturePrivilegeManifest(inside, { ...scope, roles: insideRoles });
    expect(captured.implicitMemberships).toEqual([{ member: "admin", role: "pg_database_owner" }]);
  });

  it.each([
    { ...settings, version: Number.NaN },
    { ...settings, version: 180001.5 },
    { ...settings, version: 170000 },
    { ...settings, version: 190000 },
    { ...settings, read_only: "off" },
    { ...settings, isolation: "read committed" },
    { ...settings, search_path: "public" },
    { ...settings, timezone: "Europe/Paris" },
  ])("rejects invalid capture settings %j", async (row) => {
    const queries: string[] = [];
    const client = {
      query: async (sql: string) => {
        queries.push(sql);
        return { rows: [row] };
      },
    } as unknown as PgQueryClient;
    await expect(capturePrivilegeManifest(client, options)).rejects.toThrow();
    expect(queries).toHaveLength(1);
    expect(queries[0]).toContain("pg_catalog.current_setting");
    expect(queries[0]).not.toMatch(/(?<!pg_catalog\.)current_setting\(/);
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
          const manifest = await capturePrivilegeManifest(client, {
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

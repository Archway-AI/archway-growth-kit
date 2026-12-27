import { describe, expect, it } from "vitest";
import {
  ARCHWAY_ORG_GUC,
  ARCHWAY_WORKSPACE_GUC,
  buildLeastPrivilegeRoleSql,
  buildScopeHelperFunctionSql,
  buildSystemScopeFunctionSql,
  buildTenantRlsPolicySql,
  normalizePg18SchemaDump,
} from "../src/index.ts";

describe("PostgreSQL 18 SQL builders", () => {
  it("generates single-GUC STABLE SECURITY INVOKER PARALLEL RESTRICTED helper functions", () => {
    const wsSql = buildScopeHelperFunctionSql({
      schema: "public",
      guc: ARCHWAY_WORKSPACE_GUC,
      returnType: "uuid",
      comment: "Active workspace scope UUID",
    });
    expect(wsSql).toContain('CREATE OR REPLACE FUNCTION "public"."archway_workspace_id"()');
    expect(wsSql).toContain("RETURNS uuid");
    expect(wsSql).toContain("STABLE");
    expect(wsSql).toContain("SECURITY INVOKER");
    expect(wsSql).toContain("PARALLEL RESTRICTED");
    expect(wsSql).toContain("SET search_path = pg_catalog");
    expect(wsSql).toContain(
      "NULLIF(pg_catalog.current_setting('app.workspace_id', true), '')::uuid",
    );
    expect(wsSql).toContain("COMMENT ON FUNCTION");

    const orgSql = buildScopeHelperFunctionSql({
      schema: "base",
      guc: ARCHWAY_ORG_GUC,
      returnType: "text",
    });
    expect(orgSql).toContain('CREATE OR REPLACE FUNCTION "base"."archway_org_id"()');
    expect(orgSql).toContain("RETURNS text");
    expect(orgSql).toContain("ERRCODE = '22023'");
  });

  it("generates conflict-rejecting dual-GUC helper validating BOTH values without COALESCE short-circuit", () => {
    const sql = buildScopeHelperFunctionSql({
      schema: "public",
      functionName: "archway_workspace_id",
      guc: "app.workspace_id",
      legacyGuc: "archway.workspace_id",
      returnType: "uuid",
    });
    expect(sql).toContain("LANGUAGE plpgsql");
    expect(sql).toContain("STABLE");
    expect(sql).toContain("SECURITY INVOKER");
    expect(sql).toContain("PARALLEL RESTRICTED");
    expect(sql).toContain("SET search_path = pg_catalog");
    expect(sql).toContain("v_canonical := v_canonical_raw::uuid;");
    expect(sql).toContain("v_legacy := v_legacy_raw::uuid;");
    expect(sql).toContain("v_canonical <> v_legacy");
    expect(sql).toContain("ERRCODE = '22023'");
    expect(sql).toContain("RETURN COALESCE(v_canonical, v_legacy);");

    expect(() =>
      buildScopeHelperFunctionSql({
        guc: "app.workspace_id",
        legacyGuc: "app.workspace_id",
      }),
    ).toThrow(/must differ/);
  });

  it("generates DB-role-authorized archway_is_system_scope() with pg_has_role MEMBER check", () => {
    const singleSql = buildSystemScopeFunctionSql({
      schema: "public",
      workerRole: "archway_worker",
    });
    expect(singleSql).toContain('CREATE OR REPLACE FUNCTION "public"."archway_is_system_scope"()');
    expect(singleSql).toContain("RETURNS boolean");
    expect(singleSql).toContain("STABLE");
    expect(singleSql).toContain("SECURITY INVOKER");
    expect(singleSql).toContain("PARALLEL RESTRICTED");
    expect(singleSql).toContain("SET search_path = pg_catalog");
    expect(singleSql).toContain("pg_catalog.pg_has_role(current_user, 'archway_worker', 'MEMBER')");

    const dualSql = buildSystemScopeFunctionSql({
      schema: "public",
      workerRole: "archway_worker",
      legacyGuc: "archway.system_scope",
    });
    expect(dualSql).toContain(
      "IF NOT pg_catalog.pg_has_role(current_user, 'archway_worker', 'MEMBER') THEN",
    );
    expect(dualSql).toContain("ERRCODE = '22023'");
  });

  it("generates least-privilege NOSUPERUSER NOBYPASSRLS role setup and forced RLS policies without injection", () => {
    const roleSql = buildLeastPrivilegeRoleSql({
      schema: "app",
      appRole: "svc_app",
      workerRole: "svc_worker",
      backupRole: "svc_backup",
      databaseName: "app_prod",
      scopeFunctions: [{ name: "archway_workspace_id" }],
      workerOnlyFunctions: [{ name: "archway_is_system_scope" }],
      tables: [
        {
          name: "orders",
          appPrivileges: ["SELECT", "INSERT", "UPDATE"],
          workerPrivileges: ["SELECT", "UPDATE"],
          backupSelect: true,
        },
      ],
    });
    expect(roleSql).toContain("NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT");
    expect(roleSql).toContain('REVOKE "svc_worker" FROM "svc_app";');
    expect(roleSql).toContain('REVOKE ALL ON DATABASE "app_prod" FROM PUBLIC;');
    expect(roleSql).toContain('REVOKE ALL ON SCHEMA "app" FROM PUBLIC;');
    expect(roleSql).toContain(
      'GRANT EXECUTE ON FUNCTION "app"."archway_workspace_id"() TO "svc_app", "svc_worker";',
    );
    expect(roleSql).toContain(
      'REVOKE EXECUTE ON FUNCTION "app"."archway_is_system_scope"() FROM "svc_app";',
    );
    expect(roleSql).toContain(
      'GRANT EXECUTE ON FUNCTION "app"."archway_is_system_scope"() TO "svc_worker";',
    );
    expect(roleSql).toContain('GRANT SELECT, INSERT, UPDATE ON TABLE "app"."orders" TO "svc_app";');
    expect(roleSql).toContain('GRANT SELECT ON TABLE "app"."orders" TO "svc_backup";');
    expect(roleSql).not.toContain("GRANT ALL ON ALL TABLES");

    const rlsSql = buildTenantRlsPolicySql({
      schema: "app",
      table: "orders",
      tenantColumn: "workspace_id",
      helperSchema: "app",
      helperFunction: "archway_workspace_id",
      tenantRoles: ["svc_app"],
      workerPolicy: { role: "svc_worker" },
    });
    expect(rlsSql).toContain('ALTER TABLE "app"."orders" ENABLE ROW LEVEL SECURITY;');
    expect(rlsSql).toContain('ALTER TABLE "app"."orders" FORCE ROW LEVEL SECURITY;');
    expect(rlsSql).toContain('USING ("workspace_id" = (SELECT "app"."archway_workspace_id"()))');
    expect(rlsSql).toContain('TO "svc_worker"');
    expect(rlsSql).toContain('USING ((SELECT "app"."archway_is_system_scope"()))');

    // SQL injection attempts fail closed
    expect(() => buildSystemScopeFunctionSql({ workerRole: "worker'; DROP TABLE x;--" })).toThrow();
    expect(() =>
      buildTenantRlsPolicySql({ table: "orders; DROP TABLE x", tenantColumn: "workspace_id" }),
    ).toThrow();
  });
});

describe("normalizePg18SchemaDump", () => {
  it("strips volatile banners, PG18 restrict/unrestrict tokens, and PG18.4-vs-18.7 pg_attver lines deterministically", () => {
    const dumpFrom184 = [
      "--",
      "-- PostgreSQL database dump",
      "--",
      "",
      "\\restrict AbCdEf0123456789randomTokenA",
      "",
      "-- Dumped from database version 18.7 (Debian 18.7-1.pgdg12+1)",
      "-- Dumped by pg_dump version 18.4 (Homebrew)",
      "-- Started on 2026-12-27 12:00:00 UTC",
      "",
      "SET statement_timeout = 0;",
      "SET lock_timeout = 0;",
      "",
      "CREATE TABLE public.orders (",
      "    id uuid NOT NULL,",
      "    workspace_id uuid NOT NULL",
      ");",
      "",
      "ALTER TABLE ONLY public.orders ALTER COLUMN id SET (pg_attver=1);",
      "ALTER TABLE public.orders ALTER COLUMN workspace_id SET (n_distinct=-0.5, pg_attver=2);",
      "",
      "\\unrestrict AbCdEf0123456789randomTokenA",
      "",
      "-- Completed on 2026-12-27 12:00:01 UTC",
      "--",
      "-- PostgreSQL database dump complete",
      "--",
      "",
    ].join("\r\n");

    const dumpFrom187 = [
      "--",
      "-- PostgreSQL database dump",
      "--",
      "",
      "\\restrict ZzYyXx9876543210differentTokenB",
      "",
      "-- Dumped from database version 18.7 (Debian 18.7-1.pgdg12+1)",
      "-- Dumped by pg_dump version 18.7 (Debian 18.7-1.pgdg12+1)",
      "",
      "SET statement_timeout = 0;",
      "SET lock_timeout = 0;",
      "",
      "CREATE TABLE public.orders (",
      "    id uuid NOT NULL,",
      "    workspace_id uuid NOT NULL",
      ");",
      "",
      "ALTER TABLE public.orders ALTER COLUMN workspace_id SET (n_distinct=-0.5);",
      "",
      "\\unrestrict ZzYyXx9876543210differentTokenB",
      "",
      "--",
      "-- PostgreSQL database dump complete",
      "--",
    ].join("\n");

    const normalized184 = normalizePg18SchemaDump(dumpFrom184);
    const normalized187 = normalizePg18SchemaDump(dumpFrom187);

    expect(normalized184).toBe(normalized187);
    expect(normalized184).not.toContain("\\restrict");
    expect(normalized184).not.toContain("\\unrestrict");
    expect(normalized184).not.toContain("Dumped from database version");
    expect(normalized184).not.toContain("Dumped by pg_dump version");
    expect(normalized184).not.toContain("pg_attver");
    expect(normalized184).toContain("CREATE TABLE public.orders");
    expect(normalized184).toContain(
      "ALTER TABLE public.orders ALTER COLUMN workspace_id SET (n_distinct=-0.5);",
    );

    // Strictly idempotent (with and without header)
    expect(normalizePg18SchemaDump(normalized184)).toBe(normalized184);
    const header = "-- Generated deterministic schema snapshot.";
    const withHeader = normalizePg18SchemaDump(dumpFrom184, { header });
    expect(withHeader.startsWith(`${header}\n\n`)).toBe(true);
    expect(normalizePg18SchemaDump(withHeader, { header })).toBe(withHeader);
  });
});

import {
  ARCHWAY_ORG_GUC,
  ARCHWAY_SYSTEM_SCOPE_ENABLED_VALUE,
  ARCHWAY_SYSTEM_SCOPE_GUC,
  ARCHWAY_WORKSPACE_GUC,
  DEFAULT_ORG_HELPER_NAME,
  DEFAULT_ROLE_NAMES,
  DEFAULT_SYSTEM_SCOPE_HELPER_NAME,
  DEFAULT_WORKSPACE_HELPER_NAME,
  PG_ERROR_CODES,
  type ScopeIdKind,
} from "./constants.ts";
import {
  PgScopeValidationError,
  quotePgIdentifier,
  quotePgLiteral,
  validateGucName,
  validatePgIdentifier,
  validateTextScopeRegexPattern,
} from "./validate.ts";

export interface BuildScopeHelperFunctionSqlOptions {
  /** Schema where the helper function is created (default: `"public"`). */
  readonly schema?: string;
  /**
   * Function name (default: `"archway_org_id"` when `guc === "app.org_id"`,
   * otherwise `"archway_workspace_id"`).
   */
  readonly functionName?: string;
  /** Canonical GUC name (default: `"app.workspace_id"`). */
  readonly guc?: string;
  /**
   * Optional transitional legacy GUC. When specified, generates a conflict-rejecting dual-GUC
   * helper that validates both settings and raises SQLSTATE `22023` on disagreement (never
   * short-circuiting malformed legacy values via `COALESCE`).
   */
  readonly legacyGuc?: string;
  /** Return type of the scope helper (default: `"uuid"`). */
  readonly returnType?: ScopeIdKind;
  /**
   * Regular expression enforced when `returnType === "text"` (default: `^[A-Za-z0-9_-]{1,128}$`).
   */
  readonly textPattern?: string;
  /** Optional `COMMENT ON FUNCTION` description. */
  readonly comment?: string;
}

export interface BuildSystemScopeFunctionSqlOptions {
  /** Schema where the helper function is created (default: `"public"`). */
  readonly schema?: string;
  /** Function name (default: `"archway_is_system_scope"`). */
  readonly functionName?: string;
  /**
   * Required PostgreSQL role authorized for cross-tenant system scope.
   * Ordinary app roles are explicitly denied even if they execute `SET LOCAL app.system_scope = '1'`.
   */
  readonly workerRole: string;
  /** Canonical system scope GUC (default: `"app.system_scope"`). */
  readonly guc?: string;
  /** Optional transitional legacy system scope GUC with strict `22023` conflict rejection. */
  readonly legacyGuc?: string;
  /** Optional `COMMENT ON FUNCTION` description. */
  readonly comment?: string;
}

export interface BuildTenantRlsPolicySqlOptions {
  /** Schema containing the table (default: `"public"`). */
  readonly schema?: string;
  /** Table name to enable + force RLS on. */
  readonly table: string;
  /** Tenant scope column on the table (e.g. `"workspace_id"` or `"org_id"`). */
  readonly tenantColumn: string;
  /** Schema of the scope helper function (default: `"public"`). */
  readonly helperSchema?: string;
  /** Name of the scope helper function (default: `"archway_workspace_id"`). */
  readonly helperFunction?: string;
  /** Tenant policy name (default: `"tenant_isolation"`). */
  readonly policyName?: string;
  /** Roles targeted by the tenant policy (default: `["archway_app"]`; empty array targets `PUBLIC`). */
  readonly tenantRoles?: readonly string[];
  /** Optional privileged worker role + system scope helper to install a separate worker policy. */
  readonly workerPolicy?: {
    readonly role: string;
    readonly policyName?: string;
    readonly helperSchema?: string;
    readonly helperFunction?: string;
  };
}

export type PgTablePrivilege = "SELECT" | "INSERT" | "UPDATE" | "DELETE";

export interface LeastPrivilegeFunctionGrant {
  readonly schema?: string;
  readonly name: string;
}

export interface LeastPrivilegeTableGrant {
  readonly schema?: string;
  readonly name: string;
  readonly appPrivileges?: readonly PgTablePrivilege[];
  readonly workerPrivileges?: readonly PgTablePrivilege[];
  readonly backupSelect?: boolean;
}

export interface BuildLeastPrivilegeRoleSqlOptions {
  /** Primary schema where objects live (default: `"public"`). */
  readonly schema?: string;
  /** Ordinary tenant-scoped application role (default: `"archway_app"`). */
  readonly appRole?: string;
  /** Privileged worker role authorized for explicit opt-in system scope (default: `"archway_worker"`). */
  readonly workerRole?: string;
  /** Optional read-only backup role (default: omitted unless set). */
  readonly backupRole?: string;
  /**
   * Whether the backup role receives `BYPASSRLS` (default: `false`).
   * Keep `false` unless logical dumps explicitly require un-scoped read access.
   */
  readonly backupBypassRls?: boolean;
  /** Whether roles are created with `LOGIN` (default: `true`). */
  readonly login?: boolean;
  /** Optional database name to lock down `PUBLIC` and grant `CONNECT`. */
  readonly databaseName?: string;
  /** Scope helper functions granted `EXECUTE` to both `appRole` and `workerRole` (revoked from `PUBLIC`). */
  readonly scopeFunctions?: readonly LeastPrivilegeFunctionGrant[];
  /** Privileged functions granted `EXECUTE` ONLY to `workerRole` (revoked from `PUBLIC` and `appRole`). */
  readonly workerOnlyFunctions?: readonly LeastPrivilegeFunctionGrant[];
  /** Optional explicit per-table grants (never uses blanket `GRANT ALL ON ALL TABLES`). */
  readonly tables?: readonly LeastPrivilegeTableGrant[];
}

const DEFAULT_TEXT_SCOPE_PATTERN = "^[A-Za-z0-9_-]{1,128}$";
const ALLOWED_TABLE_PRIVILEGES = new Set<PgTablePrivilege>([
  "SELECT",
  "INSERT",
  "UPDATE",
  "DELETE",
]);

function qualifiedName(schema: string, name: string, fieldPrefix: string): string {
  return `${quotePgIdentifier(schema, `${fieldPrefix}.schema`)}.${quotePgIdentifier(name, `${fieldPrefix}.name`)}`;
}

/**
 * Generates a PostgreSQL 18 fail-closed tenant scope helper function with
 * `STABLE SECURITY INVOKER PARALLEL RESTRICTED SET search_path = pg_catalog`.
 *
 * When `legacyGuc` is configured, implements the strict conflict-rejecting dual-GUC truth table:
 * - Both missing or empty -> `NULL` (fail-closed deny)
 * - Canonical or legacy malformed -> `22P02` (uuid) / `22023` (text), even if the other is valid
 * - Canonical <> legacy -> `22023` (`invalid_parameter_value`)
 */
export function buildScopeHelperFunctionSql(
  options: BuildScopeHelperFunctionSqlOptions = {},
): string {
  const schema = validatePgIdentifier(options.schema ?? "public", "schema");
  const guc = validateGucName(options.guc ?? ARCHWAY_WORKSPACE_GUC, "guc");
  const legacyGuc =
    options.legacyGuc !== undefined ? validateGucName(options.legacyGuc, "legacyGuc") : null;
  if (legacyGuc !== null && legacyGuc === guc) {
    throw new PgScopeValidationError(
      "INVALID_GUC_NAME",
      "legacyGuc",
      `legacyGuc ("${legacyGuc}") must differ from canonical guc ("${guc}").`,
    );
  }

  const defaultFnName =
    guc === ARCHWAY_ORG_GUC ? DEFAULT_ORG_HELPER_NAME : DEFAULT_WORKSPACE_HELPER_NAME;
  const functionName = validatePgIdentifier(options.functionName ?? defaultFnName, "functionName");
  const returnType: ScopeIdKind = options.returnType ?? "uuid";
  const textPattern =
    returnType === "text"
      ? validateTextScopeRegexPattern(
          options.textPattern ?? DEFAULT_TEXT_SCOPE_PATTERN,
          "textPattern",
        )
      : null;

  const fnIdent = qualifiedName(schema, functionName, "function");
  const gucLit = quotePgLiteral(guc);
  const statements: string[] = [];

  if (legacyGuc === null && returnType === "uuid") {
    statements.push(
      [
        `CREATE OR REPLACE FUNCTION ${fnIdent}()`,
        "RETURNS uuid",
        "LANGUAGE sql",
        "STABLE",
        "SECURITY INVOKER",
        "PARALLEL RESTRICTED",
        "SET search_path = pg_catalog",
        "AS $fn$",
        `  SELECT NULLIF(pg_catalog.current_setting(${gucLit}, true), '')::uuid;`,
        "$fn$;",
      ].join("\n"),
    );
  } else if (legacyGuc === null && returnType === "text") {
    const patternLit = quotePgLiteral(textPattern ?? DEFAULT_TEXT_SCOPE_PATTERN);
    statements.push(
      [
        `CREATE OR REPLACE FUNCTION ${fnIdent}()`,
        "RETURNS text",
        "LANGUAGE plpgsql",
        "STABLE",
        "SECURITY INVOKER",
        "PARALLEL RESTRICTED",
        "SET search_path = pg_catalog",
        "AS $fn$",
        "DECLARE",
        `  v_canonical text := NULLIF(pg_catalog.current_setting(${gucLit}, true), '');`,
        "BEGIN",
        "  IF v_canonical IS NULL THEN",
        "    RETURN NULL;",
        "  END IF;",
        `  IF v_canonical !~ ${patternLit} THEN`,
        "    RAISE EXCEPTION USING",
        `      ERRCODE = ${quotePgLiteral(PG_ERROR_CODES.INVALID_PARAMETER_VALUE)},`,
        `      MESSAGE = ${quotePgLiteral(`Invalid text scope value for ${guc}`)};`,
        "  END IF;",
        "  RETURN v_canonical;",
        "END;",
        "$fn$;",
      ].join("\n"),
    );
  } else if (legacyGuc !== null && returnType === "uuid") {
    const legacyLit = quotePgLiteral(legacyGuc);
    statements.push(
      [
        `CREATE OR REPLACE FUNCTION ${fnIdent}()`,
        "RETURNS uuid",
        "LANGUAGE plpgsql",
        "STABLE",
        "SECURITY INVOKER",
        "PARALLEL RESTRICTED",
        "SET search_path = pg_catalog",
        "AS $fn$",
        "DECLARE",
        `  v_canonical_raw text := NULLIF(pg_catalog.current_setting(${gucLit}, true), '');`,
        `  v_legacy_raw text := NULLIF(pg_catalog.current_setting(${legacyLit}, true), '');`,
        "  v_canonical uuid;",
        "  v_legacy uuid;",
        "BEGIN",
        "  IF v_canonical_raw IS NOT NULL THEN",
        "    v_canonical := v_canonical_raw::uuid;",
        "  END IF;",
        "  IF v_legacy_raw IS NOT NULL THEN",
        "    v_legacy := v_legacy_raw::uuid;",
        "  END IF;",
        "  IF v_canonical IS NOT NULL AND v_legacy IS NOT NULL AND v_canonical <> v_legacy THEN",
        "    RAISE EXCEPTION USING",
        `      ERRCODE = ${quotePgLiteral(PG_ERROR_CODES.INVALID_PARAMETER_VALUE)},`,
        `      MESSAGE = ${quotePgLiteral(`Conflicting scope GUCs: ${guc} and ${legacyGuc} differ`)};`,
        "  END IF;",
        "  RETURN COALESCE(v_canonical, v_legacy);",
        "END;",
        "$fn$;",
      ].join("\n"),
    );
  } else {
    const legacyLit = quotePgLiteral(legacyGuc as string);
    const patternLit = quotePgLiteral(textPattern ?? DEFAULT_TEXT_SCOPE_PATTERN);
    statements.push(
      [
        `CREATE OR REPLACE FUNCTION ${fnIdent}()`,
        "RETURNS text",
        "LANGUAGE plpgsql",
        "STABLE",
        "SECURITY INVOKER",
        "PARALLEL RESTRICTED",
        "SET search_path = pg_catalog",
        "AS $fn$",
        "DECLARE",
        `  v_canonical text := NULLIF(pg_catalog.current_setting(${gucLit}, true), '');`,
        `  v_legacy text := NULLIF(pg_catalog.current_setting(${legacyLit}, true), '');`,
        "BEGIN",
        `  IF v_canonical IS NOT NULL AND v_canonical !~ ${patternLit} THEN`,
        "    RAISE EXCEPTION USING",
        `      ERRCODE = ${quotePgLiteral(PG_ERROR_CODES.INVALID_PARAMETER_VALUE)},`,
        `      MESSAGE = ${quotePgLiteral(`Invalid text scope value for ${guc}`)};`,
        "  END IF;",
        `  IF v_legacy IS NOT NULL AND v_legacy !~ ${patternLit} THEN`,
        "    RAISE EXCEPTION USING",
        `      ERRCODE = ${quotePgLiteral(PG_ERROR_CODES.INVALID_PARAMETER_VALUE)},`,
        `      MESSAGE = ${quotePgLiteral(`Invalid text scope value for ${legacyGuc}`)};`,
        "  END IF;",
        "  IF v_canonical IS NOT NULL AND v_legacy IS NOT NULL AND v_canonical <> v_legacy THEN",
        "    RAISE EXCEPTION USING",
        `      ERRCODE = ${quotePgLiteral(PG_ERROR_CODES.INVALID_PARAMETER_VALUE)},`,
        `      MESSAGE = ${quotePgLiteral(`Conflicting scope GUCs: ${guc} and ${legacyGuc} differ`)};`,
        "  END IF;",
        "  RETURN COALESCE(v_canonical, v_legacy);",
        "END;",
        "$fn$;",
      ].join("\n"),
    );
  }

  if (options.comment !== undefined && options.comment.trim().length > 0) {
    statements.push(`COMMENT ON FUNCTION ${fnIdent}() IS ${quotePgLiteral(options.comment)};`);
  }

  return `${statements.join("\n\n")}\n`;
}

/**
 * Generates a database-role-authorized `archway_is_system_scope()` helper checking
 * `pg_catalog.pg_has_role(current_user, <workerRole>, 'MEMBER')` so ordinary application roles
 * are strictly denied even if they execute `SET LOCAL app.system_scope = '1'`.
 */
export function buildSystemScopeFunctionSql(options: BuildSystemScopeFunctionSqlOptions): string {
  const schema = validatePgIdentifier(options.schema ?? "public", "schema");
  const functionName = validatePgIdentifier(
    options.functionName ?? DEFAULT_SYSTEM_SCOPE_HELPER_NAME,
    "functionName",
  );
  const workerRole = validatePgIdentifier(options.workerRole, "workerRole");
  const guc = validateGucName(options.guc ?? ARCHWAY_SYSTEM_SCOPE_GUC, "guc");
  const legacyGuc =
    options.legacyGuc !== undefined ? validateGucName(options.legacyGuc, "legacyGuc") : null;

  if (legacyGuc !== null && legacyGuc === guc) {
    throw new PgScopeValidationError(
      "INVALID_GUC_NAME",
      "legacyGuc",
      `legacyGuc ("${legacyGuc}") must differ from canonical guc ("${guc}").`,
    );
  }

  const fnIdent = qualifiedName(schema, functionName, "function");
  const workerRoleLit = quotePgLiteral(workerRole);
  const gucLit = quotePgLiteral(guc);
  const enabledLit = quotePgLiteral(ARCHWAY_SYSTEM_SCOPE_ENABLED_VALUE);
  const statements: string[] = [];

  if (legacyGuc === null) {
    statements.push(
      [
        `CREATE OR REPLACE FUNCTION ${fnIdent}()`,
        "RETURNS boolean",
        "LANGUAGE sql",
        "STABLE",
        "SECURITY INVOKER",
        "PARALLEL RESTRICTED",
        "SET search_path = pg_catalog",
        "AS $fn$",
        "  SELECT",
        `    pg_catalog.pg_has_role(current_user, ${workerRoleLit}, 'MEMBER')`,
        `    AND COALESCE(pg_catalog.current_setting(${gucLit}, true), '') = ${enabledLit};`,
        "$fn$;",
      ].join("\n"),
    );
  } else {
    const legacyLit = quotePgLiteral(legacyGuc);
    statements.push(
      [
        `CREATE OR REPLACE FUNCTION ${fnIdent}()`,
        "RETURNS boolean",
        "LANGUAGE plpgsql",
        "STABLE",
        "SECURITY INVOKER",
        "PARALLEL RESTRICTED",
        "SET search_path = pg_catalog",
        "AS $fn$",
        "DECLARE",
        `  v_canonical text := NULLIF(pg_catalog.current_setting(${gucLit}, true), '');`,
        `  v_legacy text := NULLIF(pg_catalog.current_setting(${legacyLit}, true), '');`,
        "BEGIN",
        `  IF NOT pg_catalog.pg_has_role(current_user, ${workerRoleLit}, 'MEMBER') THEN`,
        "    RETURN false;",
        "  END IF;",
        "  IF v_canonical IS NOT NULL AND v_legacy IS NOT NULL AND v_canonical <> v_legacy THEN",
        "    RAISE EXCEPTION USING",
        `      ERRCODE = ${quotePgLiteral(PG_ERROR_CODES.INVALID_PARAMETER_VALUE)},`,
        `      MESSAGE = ${quotePgLiteral(`Conflicting system scope GUCs: ${guc} and ${legacyGuc} differ`)};`,
        "  END IF;",
        `  RETURN COALESCE(v_canonical, v_legacy, '') = ${enabledLit};`,
        "END;",
        "$fn$;",
      ].join("\n"),
    );
  }

  if (options.comment !== undefined && options.comment.trim().length > 0) {
    statements.push(`COMMENT ON FUNCTION ${fnIdent}() IS ${quotePgLiteral(options.comment)};`);
  }

  return `${statements.join("\n\n")}\n`;
}

/**
 * Generates PostgreSQL 18 `ENABLE` + `FORCE ROW LEVEL SECURITY` DDL and scalar-subquery InitPlan
 * policies (`(SELECT <helper>())`), with an optional separate worker policy scoped to `workerPolicy.role`.
 */
export function buildTenantRlsPolicySql(options: BuildTenantRlsPolicySqlOptions): string {
  const schema = validatePgIdentifier(options.schema ?? "public", "schema");
  const table = validatePgIdentifier(options.table, "table");
  const tenantColumn = validatePgIdentifier(options.tenantColumn, "tenantColumn");
  const helperSchema = validatePgIdentifier(options.helperSchema ?? "public", "helperSchema");
  const helperFunction = validatePgIdentifier(
    options.helperFunction ?? DEFAULT_WORKSPACE_HELPER_NAME,
    "helperFunction",
  );
  const policyName = validatePgIdentifier(options.policyName ?? "tenant_isolation", "policyName");
  const tenantRoles = (options.tenantRoles ?? [DEFAULT_ROLE_NAMES.app]).map((role, index) =>
    quotePgIdentifier(role, `tenantRoles[${index}]`),
  );

  const tableIdent = qualifiedName(schema, table, "table");
  const helperIdent = qualifiedName(helperSchema, helperFunction, "helper");
  const colIdent = quotePgIdentifier(tenantColumn, "tenantColumn");
  const toClause = tenantRoles.length > 0 ? `TO ${tenantRoles.join(", ")}` : "TO PUBLIC";

  const statements: string[] = [
    `ALTER TABLE ${tableIdent} ENABLE ROW LEVEL SECURITY;`,
    `ALTER TABLE ${tableIdent} FORCE ROW LEVEL SECURITY;`,
    `DROP POLICY IF EXISTS ${quotePgIdentifier(policyName, "policyName")} ON ${tableIdent};`,
    [
      `CREATE POLICY ${quotePgIdentifier(policyName, "policyName")} ON ${tableIdent}`,
      "  AS PERMISSIVE",
      "  FOR ALL",
      `  ${toClause}`,
      `  USING (${colIdent} = (SELECT ${helperIdent}()))`,
      `  WITH CHECK (${colIdent} = (SELECT ${helperIdent}()));`,
    ].join("\n"),
  ];

  if (options.workerPolicy) {
    const workerRole = quotePgIdentifier(options.workerPolicy.role, "workerPolicy.role");
    const workerPolicyName = quotePgIdentifier(
      options.workerPolicy.policyName ?? "worker_system_scope",
      "workerPolicy.policyName",
    );
    const workerHelperSchema = validatePgIdentifier(
      options.workerPolicy.helperSchema ?? helperSchema,
      "workerPolicy.helperSchema",
    );
    const workerHelperFn = validatePgIdentifier(
      options.workerPolicy.helperFunction ?? DEFAULT_SYSTEM_SCOPE_HELPER_NAME,
      "workerPolicy.helperFunction",
    );
    const workerHelperIdent = qualifiedName(workerHelperSchema, workerHelperFn, "workerHelper");

    statements.push(
      `DROP POLICY IF EXISTS ${workerPolicyName} ON ${tableIdent};`,
      [
        `CREATE POLICY ${workerPolicyName} ON ${tableIdent}`,
        "  AS PERMISSIVE",
        "  FOR ALL",
        `  TO ${workerRole}`,
        `  USING ((SELECT ${workerHelperIdent}()))`,
        `  WITH CHECK ((SELECT ${workerHelperIdent}()));`,
      ].join("\n"),
    );
  }

  return `${statements.join("\n\n")}\n`;
}

function buildRoleEnsureBlock(roleName: string, attrs: string): string {
  const ident = quotePgIdentifier(roleName, "role");
  const lit = quotePgLiteral(roleName);
  return [
    "DO $role$",
    "BEGIN",
    `  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = ${lit}) THEN`,
    `    CREATE ROLE ${ident} ${attrs};`,
    "  ELSE",
    `    ALTER ROLE ${ident} ${attrs};`,
    "  END IF;",
    "END",
    "$role$;",
  ].join("\n");
}

function formatTablePrivileges(
  privileges: readonly PgTablePrivilege[],
  field: string,
): string | null {
  if (privileges.length === 0) return null;
  const deduped: PgTablePrivilege[] = [];
  for (const priv of privileges) {
    if (!ALLOWED_TABLE_PRIVILEGES.has(priv)) {
      throw new PgScopeValidationError(
        "INVALID_PG_IDENTIFIER",
        field,
        `${field} contains unsupported table privilege "${String(priv)}".`,
      );
    }
    if (!deduped.includes(priv)) {
      deduped.push(priv);
    }
  }
  return deduped.join(", ");
}

/**
 * Generates idempotent `NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE` least-privilege setup SQL
 * for application, worker, and optional read-only backup roles, revoking `PUBLIC` privileges and
 * issuing explicit function `EXECUTE` and per-table grants.
 */
export function buildLeastPrivilegeRoleSql(
  options: BuildLeastPrivilegeRoleSqlOptions = {},
): string {
  const schema = validatePgIdentifier(options.schema ?? "public", "schema");
  const appRole = validatePgIdentifier(options.appRole ?? DEFAULT_ROLE_NAMES.app, "appRole");
  const workerRole = validatePgIdentifier(
    options.workerRole ?? DEFAULT_ROLE_NAMES.worker,
    "workerRole",
  );
  const backupRole =
    options.backupRole !== undefined
      ? validatePgIdentifier(options.backupRole, "backupRole")
      : null;

  if (appRole === workerRole) {
    throw new PgScopeValidationError(
      "INVALID_PG_IDENTIFIER",
      "workerRole",
      `workerRole ("${workerRole}") must be distinct from appRole ("${appRole}").`,
    );
  }
  if (backupRole !== null && (backupRole === appRole || backupRole === workerRole)) {
    throw new PgScopeValidationError(
      "INVALID_PG_IDENTIFIER",
      "backupRole",
      `backupRole ("${backupRole}") must be distinct from appRole and workerRole.`,
    );
  }

  const loginClause = options.login === false ? "NOLOGIN" : "LOGIN";
  const baseAttrs = `${loginClause} NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT`;
  const appIdent = quotePgIdentifier(appRole, "appRole");
  const workerIdent = quotePgIdentifier(workerRole, "workerRole");
  const schemaIdent = quotePgIdentifier(schema, "schema");

  const statements: string[] = [
    buildRoleEnsureBlock(appRole, baseAttrs),
    buildRoleEnsureBlock(workerRole, baseAttrs),
    // Explicitly sever any accidental membership of appRole in workerRole.
    `REVOKE ${workerIdent} FROM ${appIdent};`,
  ];

  const allRoleIdents: string[] = [appIdent, workerIdent];

  if (backupRole !== null) {
    const backupIdent = quotePgIdentifier(backupRole, "backupRole");
    const backupBypass = options.backupBypassRls === true ? "BYPASSRLS" : "NOBYPASSRLS";
    const backupAttrs = `${loginClause} NOSUPERUSER ${backupBypass} NOCREATEDB NOCREATEROLE NOINHERIT`;
    statements.push(
      buildRoleEnsureBlock(backupRole, backupAttrs),
      `REVOKE ${workerIdent} FROM ${backupIdent};`,
      `REVOKE ${backupIdent} FROM ${appIdent};`,
    );
    allRoleIdents.push(backupIdent);
  }

  if (options.databaseName !== undefined) {
    const dbIdent = quotePgIdentifier(options.databaseName, "databaseName");
    statements.push(
      `REVOKE ALL ON DATABASE ${dbIdent} FROM PUBLIC;`,
      `GRANT CONNECT ON DATABASE ${dbIdent} TO ${allRoleIdents.join(", ")};`,
    );
  }

  statements.push(
    `REVOKE ALL ON SCHEMA ${schemaIdent} FROM PUBLIC;`,
    `GRANT USAGE ON SCHEMA ${schemaIdent} TO ${allRoleIdents.join(", ")};`,
  );

  for (const fn of options.scopeFunctions ?? []) {
    const fnSchema = validatePgIdentifier(fn.schema ?? schema, "scopeFunctions.schema");
    const fnIdent = qualifiedName(fnSchema, fn.name, "scopeFunctions");
    statements.push(
      `REVOKE ALL ON FUNCTION ${fnIdent}() FROM PUBLIC;`,
      `GRANT EXECUTE ON FUNCTION ${fnIdent}() TO ${appIdent}, ${workerIdent};`,
    );
  }

  for (const fn of options.workerOnlyFunctions ?? []) {
    const fnSchema = validatePgIdentifier(fn.schema ?? schema, "workerOnlyFunctions.schema");
    const fnIdent = qualifiedName(fnSchema, fn.name, "workerOnlyFunctions");
    statements.push(
      `REVOKE ALL ON FUNCTION ${fnIdent}() FROM PUBLIC;`,
      `REVOKE EXECUTE ON FUNCTION ${fnIdent}() FROM ${appIdent};`,
      `GRANT EXECUTE ON FUNCTION ${fnIdent}() TO ${workerIdent};`,
    );
  }

  for (const tbl of options.tables ?? []) {
    const tblSchema = validatePgIdentifier(tbl.schema ?? schema, "tables.schema");
    const tblIdent = qualifiedName(tblSchema, tbl.name, "tables");
    statements.push(`REVOKE ALL ON TABLE ${tblIdent} FROM PUBLIC;`);

    if (tbl.appPrivileges) {
      const privs = formatTablePrivileges(tbl.appPrivileges, `tables.${tbl.name}.appPrivileges`);
      if (privs !== null) {
        statements.push(`GRANT ${privs} ON TABLE ${tblIdent} TO ${appIdent};`);
      }
    }
    if (tbl.workerPrivileges) {
      const privs = formatTablePrivileges(
        tbl.workerPrivileges,
        `tables.${tbl.name}.workerPrivileges`,
      );
      if (privs !== null) {
        statements.push(`GRANT ${privs} ON TABLE ${tblIdent} TO ${workerIdent};`);
      }
    }
    if (backupRole !== null && tbl.backupSelect === true) {
      const backupIdent = quotePgIdentifier(backupRole, "backupRole");
      statements.push(`GRANT SELECT ON TABLE ${tblIdent} TO ${backupIdent};`);
    }
  }

  return `${statements.join("\n\n")}\n`;
}

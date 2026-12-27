import { randomBytes } from "node:crypto";
import {
  ARCHWAY_SYSTEM_SCOPE_ENABLED_VALUE,
  ARCHWAY_SYSTEM_SCOPE_GUC,
  ARCHWAY_USER_GUC,
  ARCHWAY_WORKSPACE_GUC,
  DEFAULT_SYSTEM_SCOPE_HELPER_NAME,
  DEFAULT_WORKSPACE_HELPER_NAME,
  PG18_MIN_SERVER_VERSION_NUM,
  PG_ERROR_CODES,
  PG_SCOPE_CONTRACT_VERSION,
  type ScopeIdKind,
} from "./constants.ts";
import { createPgScope, type PgClientLike, type PgPoolLike } from "./scoper.ts";
import {
  quotePgIdentifier,
  validateGucName,
  validatePgIdentifier,
  validateScopeId,
} from "./validate.ts";

export const PG_CONTRACT_GATE_CHECK_IDS = [
  "catalog-runtime-role-posture",
  "catalog-forced-rls",
  "catalog-no-naive-timestamps",
  "catalog-valid-indexes",
  "catalog-table-comments",
  "catalog-helper-functions",
  "catalog-no-raw-current-setting-policies",
  "behavior-two-tenant-isolation",
  "behavior-missing-blank-whitespace-denial",
  "behavior-malformed-scope-rejection",
  "behavior-dual-guc-conflict-rejection",
  "behavior-single-backend-pool-reuse",
  "behavior-nested-savepoint-empty-guc-restoration",
  "behavior-wrong-role-system-scope-denial",
] as const;

export type PgContractGateCheckId = (typeof PG_CONTRACT_GATE_CHECK_IDS)[number];

export interface PgHelperFunctionRef {
  readonly schema?: string;
  readonly name: string;
}

export interface PgContractProbeConfig<Client extends PgClientLike = PgClientLike> {
  /** Schema containing the probe table (default: `"public"`). */
  readonly schema?: string;
  /** Table name protected by forced RLS. */
  readonly table: string;
  /** Two distinct valid tenant IDs matching `idKind`. */
  readonly tenantA: string;
  readonly tenantB: string;
  /**
   * Inserts a probe row tagged with `tenantId` and `label` using the provided checked-out client.
   * Must NOT open or commit its own transaction.
   */
  readonly insertRow: (client: Client, tenantId: string, label: string) => Promise<void>;
  /**
   * Counts visible probe rows matching `labelPrefix` using the provided checked-out client.
   * Must NOT filter by tenant ID in SQL so PostgreSQL RLS policies are what enforce isolation.
   */
  readonly countVisibleRows: (client: Client, labelPrefix: string) => Promise<number>;
  /**
   * Optional cleanup callback invoked in `finally` to delete probe rows matching `labelPrefix`.
   */
  readonly cleanup?: (labelPrefix: string) => Promise<void>;
}

export interface VerifyPgContractGateOptions<Client extends PgClientLike = PgClientLike> {
  /**
   * Least-privilege (`NOSUPERUSER NOBYPASSRLS`) runtime application pool.
   * Using `max: 1` (or providing `singleBackendPool` with `max: 1`) certifies single-backend reuse.
   */
  readonly appPool: PgPoolLike<Client>;
  /**
   * Optional dedicated `max: 1` pool on the runtime application role for the single-backend
   * commit/rollback/savepoint reuse check. Defaults to `appPool`.
   */
  readonly singleBackendPool?: PgPoolLike<Client>;
  /**
   * Optional pool used for read-only `pg_catalog` inspection. Defaults to `appPool`.
   */
  readonly catalogPool?: PgPoolLike<Client>;
  /**
   * Optional pool connected as the privileged `workerRole` (`NOSUPERUSER NOBYPASSRLS`) to verify
   * explicit opt-in system scope alongside ordinary app-role denial.
   */
  readonly workerPool?: PgPoolLike<Client>;
  /** Schemas audited by catalog invariants (default: `["public"]`). */
  readonly schemas?: readonly string[];
  /** Canonical tenant GUC name (default: `"app.workspace_id"`). */
  readonly guc?: string;
  /** Optional transitional legacy tenant GUC name for dual-GUC conflict & compatibility checks. */
  readonly legacyGuc?: string;
  /** Validation kind for tenant scope IDs (default: `"uuid"`). */
  readonly idKind?: ScopeIdKind;
  /** Optional user GUC name (default: `"app.user_id"`). */
  readonly userGuc?: string;
  /** Canonical system scope GUC name (default: `"app.system_scope"`). */
  readonly systemScopeGuc?: string;
  /** Optional transitional legacy system scope GUC name. */
  readonly legacySystemScopeGuc?: string;
  /** Scope helper function audited in `pg_proc` (default: `{ schema: "public", name: "archway_workspace_id" }`). */
  readonly scopeHelper?: PgHelperFunctionRef;
  /**
   * Optional system scope helper function audited in `pg_proc` and exercised in wrong-role
   * escalation tests. When `workerRole` is set without `systemScopeHelper`, defaults to
   * `{ schema: scopeHelper.schema ?? "public", name: "archway_is_system_scope" }`.
   */
  readonly systemScopeHelper?: PgHelperFunctionRef;
  /**
   * Optional privileged worker role name verified NOT to be granted to `appPool`'s runtime role.
   */
  readonly workerRole?: string;
  /** Tables explicitly exempted from forced-RLS enforcement (`"table"` or `"schema.table"`). */
  readonly nonTenantTables?: readonly string[];
  /** Documented civil-time columns exempted from the `timestamp without time zone` check (`"table.col"` or `"schema.table.col"`). */
  readonly allowedNaiveTimestampColumns?: readonly string[];
  /** Tables explicitly exempted from the `COMMENT ON TABLE` coverage check (`"table"` or `"schema.table"`). */
  readonly commentExcludedTables?: readonly string[];
  /** Tables explicitly exempted from the raw `current_setting(` policy check (`"table"` or `"schema.table"`). */
  readonly policyExcludedTables?: readonly string[];
  /** Require the runtime application role NOT to own any audited table (default: `false`). */
  readonly requireNonOwner?: boolean;
  /** Require all sequential pool-reuse transactions to execute on the same `pg_backend_pid()` (default: `true`). */
  readonly requireSingleBackendReuse?: boolean;
  /** Minimum PostgreSQL `server_version_num` (default: `180000`, i.e. PostgreSQL 18.0). */
  readonly minPgVersionNum?: number;
  /** Behavioral isolation probe configuration. */
  readonly probe: PgContractProbeConfig<Client>;
  /** When `false`, returns the report instead of throwing `PgContractGateError` (default: `true`). */
  readonly throwOnFailure?: boolean;
}

export interface PgContractGateCheckResult {
  readonly id: PgContractGateCheckId;
  readonly category: "catalog" | "behavior";
  readonly name: string;
  readonly ok: boolean;
  readonly skipped?: boolean;
  readonly details?: string;
  readonly error?: string;
}

export interface PgContractGateReport {
  readonly passed: boolean;
  readonly contractVersion: typeof PG_SCOPE_CONTRACT_VERSION;
  readonly runtimeRole: string;
  readonly pgServerVersionNum: number;
  readonly results: readonly PgContractGateCheckResult[];
}

export class PgContractGateError extends Error {
  readonly code = "PG_CONTRACT_GATE_FAILED" as const;
  readonly report: PgContractGateReport;

  constructor(report: PgContractGateReport) {
    const failed = report.results.filter((entry) => !entry.ok);
    const summary = failed
      .map((entry) => `- [${entry.id}] ${entry.name}: ${entry.error ?? "failed"}`)
      .join("\n");
    super(
      `PostgreSQL 18 contract gate failed (${failed.length}/${report.results.length} check(s) failed for role "${report.runtimeRole || "unknown"}"):\n${summary}`,
    );
    this.name = "PgContractGateError";
    this.report = report;
  }
}

export function isPgContractGateError(error: unknown): error is PgContractGateError {
  return error instanceof PgContractGateError;
}

const CHECK_METADATA: Readonly<
  Record<
    PgContractGateCheckId,
    { readonly category: "catalog" | "behavior"; readonly name: string }
  >
> = Object.freeze({
  "catalog-runtime-role-posture": {
    category: "catalog",
    name: "Runtime role is PG18+, NOSUPERUSER, NOBYPASSRLS, and excluded from worker role",
  },
  "catalog-forced-rls": {
    category: "catalog",
    name: "Every tenant table enables and forces row-level security with at least one policy",
  },
  "catalog-no-naive-timestamps": {
    category: "catalog",
    name: "Zero naive timestamp without time zone columns outside explicit allowlist",
  },
  "catalog-valid-indexes": {
    category: "catalog",
    name: "100% of indexes in audited schemas are valid and ready",
  },
  "catalog-table-comments": {
    category: "catalog",
    name: "Every audited table carries a non-empty COMMENT ON TABLE description",
  },
  "catalog-helper-functions": {
    category: "catalog",
    name: "Scope helper functions are STABLE, SECURITY INVOKER, PARALLEL RESTRICTED, search_path=pg_catalog",
  },
  "catalog-no-raw-current-setting-policies": {
    category: "catalog",
    name: "Zero RLS policies contain raw current_setting() regressions",
  },
  "behavior-two-tenant-isolation": {
    category: "behavior",
    name: "Two-tenant SELECT isolation and cross-tenant INSERT WITH CHECK rejection",
  },
  "behavior-missing-blank-whitespace-denial": {
    category: "behavior",
    name: "Missing, blank, and whitespace scope contexts deny SELECT and reject INSERT",
  },
  "behavior-malformed-scope-rejection": {
    category: "behavior",
    name: "Malformed scope GUC value fails closed with expected SQLSTATE",
  },
  "behavior-dual-guc-conflict-rejection": {
    category: "behavior",
    name: "Dual-GUC conflict raises 22023 and malformed legacy never short-circuits",
  },
  "behavior-single-backend-pool-reuse": {
    category: "behavior",
    name: "Single-backend pool reuse across commit, rollback, savepoint, and unscoped check",
  },
  "behavior-nested-savepoint-empty-guc-restoration": {
    category: "behavior",
    name: "Nested savepoint scope switch unconditionally restores empty outer GUCs before RELEASE",
  },
  "behavior-wrong-role-system-scope-denial": {
    category: "behavior",
    name: "Ordinary app role cannot escalate via app.system_scope='1' (DB role authorization enforced)",
  },
});

function extractPgErrorCode(error: unknown): string | undefined {
  if (typeof error !== "object" || error === null) {
    return undefined;
  }
  const code = (error as { readonly code?: unknown }).code;
  return typeof code === "string" ? code : undefined;
}

function formatError(error: unknown): string {
  if (error instanceof Error) {
    const pgCode = extractPgErrorCode(error);
    return pgCode ? `${error.message} (SQLSTATE ${pgCode})` : error.message;
  }
  return typeof error === "string" ? error : "Unknown error";
}

function matchesTableAllowlist(
  allowlist: ReadonlySet<string>,
  schema: string,
  table: string,
): boolean {
  return allowlist.has(table) || allowlist.has(`${schema}.${table}`);
}

function matchesColumnAllowlist(
  allowlist: ReadonlySet<string>,
  schema: string,
  table: string,
  column: string,
): boolean {
  return allowlist.has(`${table}.${column}`) || allowlist.has(`${schema}.${table}.${column}`);
}

function hasPgCatalogSearchPath(proconfig: unknown): boolean {
  if (!Array.isArray(proconfig)) {
    return false;
  }
  return proconfig.some(
    (entry) =>
      typeof entry === "string" && /^search_path\s*=\s*"?pg_catalog"?$/i.test(entry.trim()),
  );
}

async function withRawClient<Client extends PgClientLike, T>(
  pool: PgPoolLike<Client>,
  fn: (client: Client) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  let poisoned = false;
  let poisonErr: Error | undefined;
  try {
    return await fn(client);
  } catch (err) {
    poisoned = true;
    poisonErr = err instanceof Error ? err : new Error("Client operation failed");
    throw err;
  } finally {
    if (poisoned) {
      client.release(poisonErr);
    } else {
      client.release();
    }
  }
}

async function withRawRollbackTx<Client extends PgClientLike, T>(
  pool: PgPoolLike<Client>,
  fn: (client: Client) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  let poisonErr: Error | undefined;
  try {
    await client.query("BEGIN");
    try {
      return await fn(client);
    } finally {
      try {
        await client.query("ROLLBACK");
      } catch (rbErr) {
        poisonErr = rbErr instanceof Error ? rbErr : new Error("ROLLBACK failed");
      }
    }
  } catch (err) {
    if (!poisonErr) {
      await client.query("ROLLBACK").catch((rbErr: unknown) => {
        poisonErr = rbErr instanceof Error ? rbErr : new Error("ROLLBACK failed");
      });
    }
    throw err;
  } finally {
    if (poisonErr) {
      client.release(poisonErr);
    } else {
      client.release();
    }
  }
}

/**
 * Live PostgreSQL 18 Catalog + Behavioral Conformance Gate.
 *
 * Certifies both `pg_catalog` invariants (forced RLS, zero naive timestamps, 100% valid indexes,
 * `COMMENT ON TABLE` coverage, `STABLE SECURITY INVOKER PARALLEL RESTRICTED` scope helpers, zero
 * raw `current_setting()` policy regressions, least-privilege role posture) and real runtime
 * isolation behavior (two-tenant isolation + `WITH CHECK`, missing/blank/whitespace denial,
 * malformed scope rejection, dual-GUC `22023` conflict rejection, single-backend `max: 1` pool
 * reuse across commit/rollback/savepoint, nested savepoint empty-GUC restoration, and wrong-role
 * `system_scope` escalation denial).
 */
export async function verifyPgContractGate<Client extends PgClientLike = PgClientLike>(
  options: VerifyPgContractGateOptions<Client>,
): Promise<PgContractGateReport> {
  const schemas = (options.schemas ?? ["public"]).map((s, i) =>
    validatePgIdentifier(s, `schemas[${i}]`),
  );
  if (schemas.length === 0) {
    throw new Error("schemas must contain at least one schema name.");
  }

  const guc = validateGucName(options.guc ?? ARCHWAY_WORKSPACE_GUC, "guc");
  const legacyGuc =
    options.legacyGuc !== undefined ? validateGucName(options.legacyGuc, "legacyGuc") : null;
  const userGuc = validateGucName(options.userGuc ?? ARCHWAY_USER_GUC, "userGuc");
  const systemScopeGuc = validateGucName(
    options.systemScopeGuc ?? ARCHWAY_SYSTEM_SCOPE_GUC,
    "systemScopeGuc",
  );
  const legacySystemScopeGuc =
    options.legacySystemScopeGuc !== undefined
      ? validateGucName(options.legacySystemScopeGuc, "legacySystemScopeGuc")
      : null;

  const idKind: ScopeIdKind = options.idKind ?? "uuid";
  const tenantA = validateScopeId(idKind, options.probe.tenantA, "probe.tenantA");
  const tenantB = validateScopeId(idKind, options.probe.tenantB, "probe.tenantB");
  if (tenantA === tenantB) {
    throw new Error("probe.tenantA and probe.tenantB must be distinct valid scope IDs.");
  }

  const probeSchema = validatePgIdentifier(
    options.probe.schema ?? schemas[0] ?? "public",
    "probe.schema",
  );
  const probeTable = validatePgIdentifier(options.probe.table, "probe.table");

  const scopeHelperSchema = validatePgIdentifier(
    options.scopeHelper?.schema ?? schemas[0] ?? "public",
    "scopeHelper.schema",
  );
  const scopeHelperName = validatePgIdentifier(
    options.scopeHelper?.name ?? DEFAULT_WORKSPACE_HELPER_NAME,
    "scopeHelper.name",
  );

  const workerRole =
    options.workerRole !== undefined
      ? validatePgIdentifier(options.workerRole, "workerRole")
      : null;

  const systemScopeHelper =
    options.systemScopeHelper !== undefined
      ? {
          schema: validatePgIdentifier(
            options.systemScopeHelper.schema ?? scopeHelperSchema,
            "systemScopeHelper.schema",
          ),
          name: validatePgIdentifier(options.systemScopeHelper.name, "systemScopeHelper.name"),
        }
      : workerRole !== null
        ? { schema: scopeHelperSchema, name: DEFAULT_SYSTEM_SCOPE_HELPER_NAME }
        : null;

  const catalogPool = options.catalogPool ?? options.appPool;
  const singleBackendPool = options.singleBackendPool ?? options.appPool;
  const minPgVersionNum = options.minPgVersionNum ?? PG18_MIN_SERVER_VERSION_NUM;
  const requireNonOwner = options.requireNonOwner === true;
  const requireSingleBackendReuse = options.requireSingleBackendReuse !== false;
  const throwOnFailure = options.throwOnFailure !== false;

  const nonTenantTables = new Set(options.nonTenantTables ?? []);
  const allowedNaiveTimestampColumns = new Set(options.allowedNaiveTimestampColumns ?? []);
  const commentExcludedTables = new Set(options.commentExcludedTables ?? []);
  const policyExcludedTables = new Set(options.policyExcludedTables ?? []);

  const runLabel = `pgscope_${randomBytes(6).toString("hex")}`;
  const results: PgContractGateCheckResult[] = [];

  let runtimeRole = "";
  let pgServerVersionNum = 0;

  async function runCheck(
    id: PgContractGateCheckId,
    fn: () => Promise<string | { readonly skipped: true; readonly details: string } | void>,
  ): Promise<void> {
    const meta = CHECK_METADATA[id];
    try {
      const outcome = await fn();
      if (typeof outcome === "object" && outcome !== null && outcome.skipped) {
        results.push({
          id,
          category: meta.category,
          name: meta.name,
          ok: true,
          skipped: true,
          details: outcome.details,
        });
      } else {
        results.push({
          id,
          category: meta.category,
          name: meta.name,
          ok: true,
          ...(typeof outcome === "string" ? { details: outcome } : {}),
        });
      }
    } catch (error) {
      results.push({
        id,
        category: meta.category,
        name: meta.name,
        ok: false,
        error: formatError(error),
      });
    }
  }

  const scoper = createPgScope<Client>({
    pool: options.appPool,
    guc,
    ...(legacyGuc !== null ? { legacyGuc } : {}),
    idKind,
    userGuc,
    systemScopeGuc,
    ...(legacySystemScopeGuc !== null ? { legacySystemScopeGuc } : {}),
  });

  const singleBackendScoper = createPgScope<Client>({
    pool: singleBackendPool,
    guc,
    ...(legacyGuc !== null ? { legacyGuc } : {}),
    idKind,
    userGuc,
    systemScopeGuc,
    ...(legacySystemScopeGuc !== null ? { legacySystemScopeGuc } : {}),
    allowSavepointScopeSwitch: true,
  });

  try {
    // 1. Runtime role posture
    await runCheck("catalog-runtime-role-posture", async () => {
      await withRawClient(options.appPool, async (client) => {
        const res = await client.query<{
          runtime_role: string;
          is_superuser: boolean;
          has_bypassrls: boolean;
          server_version_num: number;
        }>(`
          SELECT
            current_user::text AS runtime_role,
            r.rolsuper AS is_superuser,
            r.rolbypassrls AS has_bypassrls,
            pg_catalog.current_setting('server_version_num')::int AS server_version_num
          FROM pg_catalog.pg_roles r
          WHERE r.rolname = current_user
        `);
        const row = res.rows[0];
        if (!row) {
          throw new Error("Could not resolve current_user in pg_catalog.pg_roles.");
        }
        runtimeRole = row.runtime_role;
        pgServerVersionNum = Number(row.server_version_num);

        const problems: string[] = [];
        if (pgServerVersionNum < minPgVersionNum) {
          problems.push(
            `server_version_num ${pgServerVersionNum} is below required ${minPgVersionNum}`,
          );
        }
        if (row.is_superuser) {
          problems.push(`runtime role "${runtimeRole}" has SUPERUSER (bypasses RLS)`);
        }
        if (row.has_bypassrls) {
          problems.push(`runtime role "${runtimeRole}" has BYPASSRLS (bypasses RLS)`);
        }

        if (workerRole !== null) {
          const memberRes = await client.query<{ is_member: boolean }>(
            `SELECT pg_catalog.pg_has_role(current_user, $1, 'MEMBER') AS is_member`,
            [workerRole],
          );
          if (memberRes.rows[0]?.is_member === true) {
            problems.push(
              `runtime role "${runtimeRole}" is a member of privileged worker role "${workerRole}"`,
            );
          }
        }

        if (requireNonOwner) {
          const ownedRes = await client.query<{ schema_name: string; table_name: string }>(
            `
              SELECT n.nspname::text AS schema_name, c.relname::text AS table_name
              FROM pg_catalog.pg_class c
              JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
              JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
              WHERE n.nspname = ANY($1::text[])
                AND c.relkind IN ('r', 'p')
                AND r.rolname = current_user
              ORDER BY n.nspname, c.relname
            `,
            [schemas],
          );
          if (ownedRes.rows.length > 0) {
            const ownedList = ownedRes.rows
              .map((r) => `${r.schema_name}.${r.table_name}`)
              .join(", ");
            problems.push(`runtime role "${runtimeRole}" owns audited table(s): ${ownedList}`);
          }
        }

        if (problems.length > 0) {
          throw new Error(problems.join("; "));
        }
      });
      return `role=${runtimeRole} pg_version=${pgServerVersionNum}`;
    });

    // 2. Forced RLS on every tenant table
    await runCheck("catalog-forced-rls", async () => {
      let checked = 0;
      await withRawClient(catalogPool, async (client) => {
        const res = await client.query<{
          schema_name: string;
          table_name: string;
          rls_enabled: boolean;
          rls_forced: boolean;
          policy_count: number;
        }>(
          `
            SELECT
              n.nspname::text AS schema_name,
              c.relname::text AS table_name,
              c.relrowsecurity AS rls_enabled,
              c.relforcerowsecurity AS rls_forced,
              (SELECT count(*)::int FROM pg_catalog.pg_policy p WHERE p.polrelid = c.oid) AS policy_count
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = ANY($1::text[])
              AND c.relkind IN ('r', 'p')
            ORDER BY n.nspname, c.relname
          `,
          [schemas],
        );

        if (res.rows.length === 0) {
          throw new Error(`No tables found in audited schema(s): ${schemas.join(", ")}`);
        }

        const gaps: string[] = [];
        for (const row of res.rows) {
          if (matchesTableAllowlist(nonTenantTables, row.schema_name, row.table_name)) {
            continue;
          }
          checked += 1;
          const fq = `${row.schema_name}.${row.table_name}`;
          if (!row.rls_enabled || !row.rls_forced) {
            gaps.push(
              `${fq} (relrowsecurity=${String(row.rls_enabled)}, relforcerowsecurity=${String(row.rls_forced)})`,
            );
          } else if (Number(row.policy_count) < 1) {
            gaps.push(`${fq} (0 RLS policies)`);
          }
        }

        if (checked === 0) {
          throw new Error(
            "All discovered tables were exempted via nonTenantTables; 0 tenant tables audited.",
          );
        }
        if (gaps.length > 0) {
          throw new Error(`Forced RLS gaps: ${gaps.join("; ")}`);
        }
      });
      return `${checked} tenant table(s) verified`;
    });

    // 3. Zero naive timestamp without time zone columns
    await runCheck("catalog-no-naive-timestamps", async () => {
      await withRawClient(catalogPool, async (client) => {
        const res = await client.query<{
          schema_name: string;
          table_name: string;
          column_name: string;
          data_type: string;
        }>(
          `
            SELECT
              n.nspname::text AS schema_name,
              c.relname::text AS table_name,
              a.attname::text AS column_name,
              pg_catalog.format_type(a.atttypid, a.atttypmod) AS data_type
            FROM pg_catalog.pg_attribute a
            JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = ANY($1::text[])
              AND c.relkind IN ('r', 'p')
              AND a.attnum > 0
              AND NOT a.attisdropped
              AND a.atttypid = 'pg_catalog.timestamp'::regtype
            ORDER BY n.nspname, c.relname, a.attnum
          `,
          [schemas],
        );

        const violations = res.rows
          .filter(
            (row) =>
              !matchesColumnAllowlist(
                allowedNaiveTimestampColumns,
                row.schema_name,
                row.table_name,
                row.column_name,
              ),
          )
          .map(
            (row) => `${row.schema_name}.${row.table_name}.${row.column_name} (${row.data_type})`,
          );

        if (violations.length > 0) {
          throw new Error(`Naive timestamp columns found: ${violations.join(", ")}`);
        }
      });
      return "0 naive timestamp columns";
    });

    // 4. 100% valid & ready indexes
    await runCheck("catalog-valid-indexes", async () => {
      let totalIndexes = 0;
      await withRawClient(catalogPool, async (client) => {
        const countRes = await client.query<{ total: number }>(
          `
            SELECT count(*)::int AS total
            FROM pg_catalog.pg_index ix
            JOIN pg_catalog.pg_class t ON t.oid = ix.indrelid
            JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
            WHERE n.nspname = ANY($1::text[])
          `,
          [schemas],
        );
        totalIndexes = Number(countRes.rows[0]?.total ?? 0);

        const invalidRes = await client.query<{
          schema_name: string;
          table_name: string;
          index_name: string;
          is_valid: boolean;
          is_ready: boolean;
        }>(
          `
            SELECT
              n.nspname::text AS schema_name,
              t.relname::text AS table_name,
              i.relname::text AS index_name,
              ix.indisvalid AS is_valid,
              ix.indisready AS is_ready
            FROM pg_catalog.pg_index ix
            JOIN pg_catalog.pg_class i ON i.oid = ix.indexrelid
            JOIN pg_catalog.pg_class t ON t.oid = ix.indrelid
            JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
            WHERE n.nspname = ANY($1::text[])
              AND (NOT ix.indisvalid OR NOT ix.indisready)
            ORDER BY n.nspname, t.relname, i.relname
          `,
          [schemas],
        );

        if (invalidRes.rows.length > 0) {
          const invalidList = invalidRes.rows
            .map(
              (r) =>
                `${r.schema_name}.${r.index_name} on ${r.table_name} (indisvalid=${String(r.is_valid)}, indisready=${String(r.is_ready)})`,
            )
            .join("; ");
          throw new Error(`Invalid index(es): ${invalidList}`);
        }
      });
      return `${totalIndexes} index(es) valid and ready`;
    });

    // 5. COMMENT ON TABLE coverage
    await runCheck("catalog-table-comments", async () => {
      let audited = 0;
      await withRawClient(catalogPool, async (client) => {
        const res = await client.query<{
          schema_name: string;
          table_name: string;
          table_comment: string | null;
        }>(
          `
            SELECT
              n.nspname::text AS schema_name,
              c.relname::text AS table_name,
              pg_catalog.obj_description(c.oid, 'pg_class') AS table_comment
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = ANY($1::text[])
              AND c.relkind IN ('r', 'p')
            ORDER BY n.nspname, c.relname
          `,
          [schemas],
        );

        const missing: string[] = [];
        for (const row of res.rows) {
          if (matchesTableAllowlist(commentExcludedTables, row.schema_name, row.table_name)) {
            continue;
          }
          audited += 1;
          if (typeof row.table_comment !== "string" || row.table_comment.trim().length === 0) {
            missing.push(`${row.schema_name}.${row.table_name}`);
          }
        }
        if (missing.length > 0) {
          throw new Error(`Missing COMMENT ON TABLE for: ${missing.join(", ")}`);
        }
      });
      return `${audited} table(s) documented`;
    });

    // 6. Helper function attributes
    await runCheck("catalog-helper-functions", async () => {
      const targets: Array<{ readonly schema: string; readonly name: string }> = [
        { schema: scopeHelperSchema, name: scopeHelperName },
      ];
      if (systemScopeHelper !== null) {
        targets.push(systemScopeHelper);
      }

      await withRawClient(catalogPool, async (client) => {
        const violations: string[] = [];
        for (const target of targets) {
          const fq = `${target.schema}.${target.name}()`;
          const res = await client.query<{
            provolatile: string;
            proparallel: string;
            prosecdef: boolean;
            proconfig: string[] | null;
          }>(
            `
              SELECT
                p.provolatile::text AS provolatile,
                p.proparallel::text AS proparallel,
                p.prosecdef AS prosecdef,
                p.proconfig AS proconfig
              FROM pg_catalog.pg_proc p
              JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
              WHERE n.nspname = $1
                AND p.proname = $2
                AND p.pronargs = 0
            `,
            [target.schema, target.name],
          );

          const row = res.rows[0];
          if (!row) {
            violations.push(`${fq} not found`);
            continue;
          }
          if (row.provolatile !== "s") {
            violations.push(`${fq} provolatile="${row.provolatile}" (expected "s" / STABLE)`);
          }
          if (row.proparallel !== "r") {
            violations.push(
              `${fq} proparallel="${row.proparallel}" (expected "r" / PARALLEL RESTRICTED)`,
            );
          }
          if (row.prosecdef !== false) {
            violations.push(`${fq} prosecdef=true (expected false / SECURITY INVOKER)`);
          }
          if (!hasPgCatalogSearchPath(row.proconfig)) {
            violations.push(
              `${fq} proconfig=${JSON.stringify(row.proconfig)} (expected SET search_path = pg_catalog)`,
            );
          }
        }
        if (violations.length > 0) {
          throw new Error(violations.join("; "));
        }
      });
      return targets.map((t) => `${t.schema}.${t.name}()`).join(", ");
    });

    // 7. Zero raw current_setting() policy regressions
    await runCheck("catalog-no-raw-current-setting-policies", async () => {
      let auditedPolicies = 0;
      await withRawClient(catalogPool, async (client) => {
        const res = await client.query<{
          schema_name: string;
          table_name: string;
          policy_name: string;
          using_expr: string | null;
          check_expr: string | null;
        }>(
          `
            SELECT
              n.nspname::text AS schema_name,
              c.relname::text AS table_name,
              p.polname::text AS policy_name,
              pg_catalog.pg_get_expr(p.polqual, p.polrelid) AS using_expr,
              pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) AS check_expr
            FROM pg_catalog.pg_policy p
            JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = ANY($1::text[])
            ORDER BY n.nspname, c.relname, p.polname
          `,
          [schemas],
        );

        const violations: string[] = [];
        let probePolicyCount = 0;
        for (const row of res.rows) {
          if (row.schema_name === probeSchema && row.table_name === probeTable) {
            probePolicyCount += 1;
          }
          if (matchesTableAllowlist(policyExcludedTables, row.schema_name, row.table_name)) {
            continue;
          }
          auditedPolicies += 1;
          const exprs = `${row.using_expr ?? ""} ${row.check_expr ?? ""}`;
          if (/\bcurrent_setting\s*\(/i.test(exprs)) {
            violations.push(
              `${row.schema_name}.${row.table_name} policy "${row.policy_name}" calls raw current_setting()`,
            );
          }
        }
        if (probePolicyCount === 0) {
          violations.push(`probe table ${probeSchema}.${probeTable} has 0 RLS policies`);
        }
        if (violations.length > 0) {
          throw new Error(violations.join("; "));
        }
      });
      return `${auditedPolicies} policy/policies audited`;
    });

    // 8. Two-tenant isolation + WITH CHECK rejection
    await runCheck("behavior-two-tenant-isolation", async () => {
      await scoper.withScope(tenantA, async ({ client }) => {
        await options.probe.insertRow(client, tenantA, `${runLabel}_a`);
      });
      await scoper.withScope(tenantB, async ({ client }) => {
        await options.probe.insertRow(client, tenantB, `${runLabel}_b`);
      });

      const countA = await scoper.withScope(
        tenantA,
        async ({ client }) => options.probe.countVisibleRows(client, runLabel),
        { readOnly: true },
      );
      if (countA !== 1) {
        throw new Error(`Expected tenant A to see exactly 1 probe row, got ${countA}.`);
      }

      const countB = await scoper.withScope(
        tenantB,
        async ({ client }) => options.probe.countVisibleRows(client, runLabel),
        { readOnly: true },
      );
      if (countB !== 1) {
        throw new Error(`Expected tenant B to see exactly 1 probe row, got ${countB}.`);
      }

      // Cross-tenant INSERT under tenant A targeting tenant B MUST fail RLS WITH CHECK (42501).
      let crossInsertCode: string | undefined;
      let crossInsertSucceeded = false;
      try {
        await scoper.withScope(tenantA, async ({ client }) => {
          await options.probe.insertRow(client, tenantB, `${runLabel}_cross`);
          crossInsertSucceeded = true;
        });
      } catch (err) {
        crossInsertCode = extractPgErrorCode(err);
      }

      if (crossInsertSucceeded) {
        throw new Error("Cross-tenant INSERT succeeded under tenant A scope (missing WITH CHECK).");
      }
      if (crossInsertCode !== PG_ERROR_CODES.INSUFFICIENT_PRIVILEGE) {
        throw new Error(
          `Cross-tenant INSERT failed with SQLSTATE ${crossInsertCode ?? "none"}, expected 42501 (RLS WITH CHECK).`,
        );
      }

      return "tenantA=1, tenantB=1, cross-tenant INSERT rejected (42501)";
    });

    // 9. Missing / blank / whitespace scope denial on SELECT & INSERT
    await runCheck("behavior-missing-blank-whitespace-denial", async () => {
      const expectedErrorCodes = new Set<string>([
        PG_ERROR_CODES.INSUFFICIENT_PRIVILEGE,
        PG_ERROR_CODES.INVALID_TEXT_REPRESENTATION,
        PG_ERROR_CODES.INVALID_PARAMETER_VALUE,
      ]);

      const cases: Array<{
        readonly label: string;
        readonly setup: (client: Client) => Promise<void>;
      }> = [
        {
          label: "missing",
          setup: async () => undefined,
        },
        {
          label: "blank",
          setup: async (client) => {
            await client.query(`SELECT pg_catalog.set_config($1, '', true)`, [guc]);
            if (legacyGuc !== null) {
              await client.query(`SELECT pg_catalog.set_config($1, '', true)`, [legacyGuc]);
            }
          },
        },
        {
          label: "whitespace",
          setup: async (client) => {
            await client.query(`SELECT pg_catalog.set_config($1, '   ', true)`, [guc]);
            if (legacyGuc !== null) {
              await client.query(`SELECT pg_catalog.set_config($1, '', true)`, [legacyGuc]);
            }
          },
        },
      ];

      for (const testCase of cases) {
        // SELECT denial
        await withRawRollbackTx(options.appPool, async (client) => {
          await testCase.setup(client);
          try {
            const visible = await options.probe.countVisibleRows(client, runLabel);
            if (visible !== 0) {
              throw new Error(
                `Expected 0 visible rows under ${testCase.label} scope, got ${visible}.`,
              );
            }
          } catch (err) {
            const code = extractPgErrorCode(err);
            if (
              code !== PG_ERROR_CODES.INVALID_TEXT_REPRESENTATION &&
              code !== PG_ERROR_CODES.INVALID_PARAMETER_VALUE
            ) {
              throw err;
            }
          }
        });

        // INSERT denial
        await withRawRollbackTx(options.appPool, async (client) => {
          await testCase.setup(client);
          let insertSucceeded = false;
          let insertCode: string | undefined;
          try {
            await options.probe.insertRow(client, tenantA, `${runLabel}_${testCase.label}_ins`);
            insertSucceeded = true;
          } catch (err) {
            insertCode = extractPgErrorCode(err);
          }
          if (insertSucceeded) {
            throw new Error(`INSERT succeeded under ${testCase.label} scope (fail-open RLS!).`);
          }
          if (!insertCode || !expectedErrorCodes.has(insertCode)) {
            throw new Error(
              `INSERT under ${testCase.label} scope failed with unexpected SQLSTATE ${insertCode ?? "none"}.`,
            );
          }
        });
      }

      return "missing, blank (''), and whitespace ('   ') denied on SELECT & INSERT";
    });

    // 10. Malformed scope rejection
    await runCheck("behavior-malformed-scope-rejection", async () => {
      const malformedValue = idKind === "uuid" ? "not-a-valid-uuid" : "bad scope; --";
      const expectedCode =
        idKind === "uuid"
          ? PG_ERROR_CODES.INVALID_TEXT_REPRESENTATION
          : PG_ERROR_CODES.INVALID_PARAMETER_VALUE;

      await withRawRollbackTx(options.appPool, async (client) => {
        await client.query(`SELECT pg_catalog.set_config($1, $2, true)`, [guc, malformedValue]);
        if (legacyGuc !== null) {
          await client.query(`SELECT pg_catalog.set_config($1, '', true)`, [legacyGuc]);
        }
        let succeeded = false;
        let errCode: string | undefined;
        try {
          await options.probe.countVisibleRows(client, runLabel);
          succeeded = true;
        } catch (err) {
          errCode = extractPgErrorCode(err);
        }
        if (succeeded) {
          throw new Error(
            `Malformed ${idKind} GUC value "${malformedValue}" did not fail closed (expected SQLSTATE ${expectedCode}).`,
          );
        }
        if (errCode !== expectedCode) {
          throw new Error(
            `Malformed ${idKind} GUC value raised SQLSTATE ${errCode ?? "none"}, expected ${expectedCode}.`,
          );
        }
      });

      return `rejected malformed ${idKind} with SQLSTATE ${expectedCode}`;
    });

    // 11. Dual-GUC conflict & no-short-circuit validation
    await runCheck("behavior-dual-guc-conflict-rejection", async () => {
      if (legacyGuc === null) {
        return { skipped: true, details: "No legacyGuc configured (single-GUC deployment)" };
      }

      // 11A: Conflicting canonical vs legacy MUST reject with 22023
      await withRawRollbackTx(options.appPool, async (client) => {
        await client.query(
          `SELECT pg_catalog.set_config($1, $2, true), pg_catalog.set_config($3, $4, true)`,
          [guc, tenantA, legacyGuc, tenantB],
        );
        let errCode: string | undefined;
        let succeeded = false;
        try {
          await options.probe.countVisibleRows(client, runLabel);
          succeeded = true;
        } catch (err) {
          errCode = extractPgErrorCode(err);
        }
        if (succeeded) {
          throw new Error("Conflicting canonical and legacy GUCs succeeded (unsafe COALESCE!).");
        }
        if (errCode !== PG_ERROR_CODES.INVALID_PARAMETER_VALUE) {
          throw new Error(
            `Conflicting dual-GUC raised SQLSTATE ${errCode ?? "none"}, expected 22023.`,
          );
        }
      });

      // 11B: Valid canonical + malformed legacy MUST NOT short-circuit via COALESCE
      const malformedLegacy = idKind === "uuid" ? "not-a-valid-uuid" : "bad legacy; --";
      const expectedMalformedCode =
        idKind === "uuid"
          ? PG_ERROR_CODES.INVALID_TEXT_REPRESENTATION
          : PG_ERROR_CODES.INVALID_PARAMETER_VALUE;

      await withRawRollbackTx(options.appPool, async (client) => {
        await client.query(
          `SELECT pg_catalog.set_config($1, $2, true), pg_catalog.set_config($3, $4, true)`,
          [guc, tenantA, legacyGuc, malformedLegacy],
        );
        let errCode: string | undefined;
        let succeeded = false;
        try {
          await options.probe.countVisibleRows(client, runLabel);
          succeeded = true;
        } catch (err) {
          errCode = extractPgErrorCode(err);
        }
        if (succeeded) {
          throw new Error(
            "Valid canonical + malformed legacy GUC succeeded (COALESCE short-circuit bug!).",
          );
        }
        if (errCode !== expectedMalformedCode) {
          throw new Error(
            `Malformed legacy GUC raised SQLSTATE ${errCode ?? "none"}, expected ${expectedMalformedCode}.`,
          );
        }
      });

      // 11C: Matching dual GUCs succeed and return tenantA's row
      await withRawRollbackTx(options.appPool, async (client) => {
        await client.query(
          `SELECT pg_catalog.set_config($1, $2, true), pg_catalog.set_config($3, $4, true)`,
          [guc, tenantA, legacyGuc, tenantA],
        );
        const visible = await options.probe.countVisibleRows(client, runLabel);
        if (visible !== 1) {
          throw new Error(`Matching dual-GUC expected 1 visible row, got ${visible}.`);
        }
      });

      // 11D: Legacy-only compatibility path succeeds and returns tenantA's row
      await withRawRollbackTx(options.appPool, async (client) => {
        await client.query(
          `SELECT pg_catalog.set_config($1, '', true), pg_catalog.set_config($2, $3, true)`,
          [guc, legacyGuc, tenantA],
        );
        const visible = await options.probe.countVisibleRows(client, runLabel);
        if (visible !== 1) {
          throw new Error(`Legacy-only dual-GUC expected 1 visible row, got ${visible}.`);
        }
      });

      return `conflict=22023, malformed-legacy=${expectedMalformedCode}, matching & legacy-only verified`;
    });

    // 12. Single-backend pool reuse across commit, rollback, nested savepoint, and unscoped check
    await runCheck("behavior-single-backend-pool-reuse", async () => {
      const pids: number[] = [];

      const recordPid = async (client: Client): Promise<number> => {
        const res = await client.query<{ pid: number }>(
          "SELECT pg_catalog.pg_backend_pid() AS pid",
        );
        const pid = Number(res.rows[0]?.pid ?? 0);
        pids.push(pid);
        return pid;
      };

      // Tx 1: Tenant A commit
      await singleBackendScoper.withScope(tenantA, async ({ client }) => {
        await recordPid(client);
        await options.probe.insertRow(client, tenantA, `${runLabel}_pool_ok`);
      });

      // Tx 2: Tenant B rollback
      await singleBackendScoper
        .withScope(tenantB, async ({ client }) => {
          await recordPid(client);
          await options.probe.insertRow(client, tenantB, `${runLabel}_pool_rb`);
          throw new Error("intentional-rollback-probe");
        })
        .catch((err: unknown) => {
          if (!(err instanceof Error) || err.message !== "intentional-rollback-probe") {
            throw err;
          }
        });

      const countBAfterRollback = await singleBackendScoper.withScope(
        tenantB,
        async ({ client }) => options.probe.countVisibleRows(client, `${runLabel}_pool_rb`),
        { readOnly: true },
      );
      if (countBAfterRollback !== 0) {
        throw new Error(`Rolled-back Tenant B probe row persisted (count=${countBAfterRollback}).`);
      }

      // Tx 3: Nested same-scope savepoint rollback inside Tenant A commit
      await singleBackendScoper.withScope(tenantA, async ({ client }) => {
        await recordPid(client);
        await options.probe.insertRow(client, tenantA, `${runLabel}_sp_keep`);
        await singleBackendScoper
          .withScope(tenantA, async ({ client: innerClient }) => {
            await options.probe.insertRow(innerClient, tenantA, `${runLabel}_sp_drop`);
            throw new Error("intentional-savepoint-rollback");
          })
          .catch((err: unknown) => {
            if (!(err instanceof Error) || err.message !== "intentional-savepoint-rollback") {
              throw err;
            }
          });
      });

      const keptCount = await singleBackendScoper.withScope(
        tenantA,
        async ({ client }) => options.probe.countVisibleRows(client, `${runLabel}_sp_keep`),
        { readOnly: true },
      );
      const droppedCount = await singleBackendScoper.withScope(
        tenantA,
        async ({ client }) => options.probe.countVisibleRows(client, `${runLabel}_sp_drop`),
        { readOnly: true },
      );
      if (keptCount !== 1 || droppedCount !== 0) {
        throw new Error(
          `Nested savepoint isolation mismatch: kept=${keptCount} (expected 1), dropped=${droppedCount} (expected 0).`,
        );
      }

      // Tx 4: Fresh unscoped check on the same backend confirms zero GUC leakage past COMMIT
      await withRawRollbackTx(singleBackendPool, async (client) => {
        await recordPid(client);
        const settingRes = await client.query<{ val: string }>(
          `SELECT COALESCE(pg_catalog.current_setting($1, true), '') AS val`,
          [guc],
        );
        const val = settingRes.rows[0]?.val ?? "";
        if (val !== "") {
          throw new Error(`GUC "${guc}" leaked across transaction boundary (value="${val}").`);
        }
        const visible = await options.probe.countVisibleRows(client, runLabel);
        if (visible !== 0) {
          throw new Error(`Unscoped post-commit query saw ${visible} row(s), expected 0.`);
        }
      });

      const uniquePids = new Set(pids);
      if (requireSingleBackendReuse && uniquePids.size !== 1) {
        throw new Error(
          `Expected single-backend pool reuse (1 unique pg_backend_pid), observed ${uniquePids.size} distinct PIDs: [${[...uniquePids].join(", ")}]. Configure singleBackendPool with max: 1.`,
        );
      }

      return `reused pid(s)=[${[...uniquePids].join(",")}] across commit/rollback/savepoint/unscoped`;
    });

    // 13. Nested savepoint empty-GUC restoration (reproduces & disproves the Connections bug)
    await runCheck("behavior-nested-savepoint-empty-guc-restoration", async () => {
      await singleBackendScoper.withUnscopedTransaction(async ({ client }) => {
        const beforeVisible = await options.probe.countVisibleRows(client, runLabel);
        if (beforeVisible !== 0) {
          throw new Error(`Expected 0 visible rows in unscoped outer tx, got ${beforeVisible}.`);
        }

        // Sub-case A: Successful RELEASE SAVEPOINT MUST still restore empty outer GUCs.
        await singleBackendScoper.withSavepointScopeSwitch(
          { mode: "tenant", scopeId: tenantA },
          async ({ client: innerClient }) => {
            const innerVisible = await options.probe.countVisibleRows(innerClient, runLabel);
            if (innerVisible < 1) {
              throw new Error(
                `Expected >= 1 visible Tenant A row inside savepoint switch, got ${innerVisible}.`,
              );
            }
          },
        );

        const afterReleaseSetting = await client.query<{ canonical: string; legacy: string }>(
          legacyGuc !== null
            ? `SELECT COALESCE(pg_catalog.current_setting($1, true), '') AS canonical, COALESCE(pg_catalog.current_setting($2, true), '') AS legacy`
            : `SELECT COALESCE(pg_catalog.current_setting($1, true), '') AS canonical, ''::text AS legacy`,
          legacyGuc !== null ? [guc, legacyGuc] : [guc],
        );
        const canonicalAfter = afterReleaseSetting.rows[0]?.canonical ?? "";
        const legacyAfter = afterReleaseSetting.rows[0]?.legacy ?? "";
        if (canonicalAfter !== "" || legacyAfter !== "") {
          throw new Error(
            `Empty outer GUC leaked past RELEASE SAVEPOINT (canonical="${canonicalAfter}", legacy="${legacyAfter}").`,
          );
        }
        const afterReleaseVisible = await options.probe.countVisibleRows(client, runLabel);
        if (afterReleaseVisible !== 0) {
          throw new Error(
            `Outer unscoped query saw ${afterReleaseVisible} row(s) after RELEASE SAVEPOINT (expected 0).`,
          );
        }

        // Sub-case B: Failed savepoint (ROLLBACK TO SAVEPOINT) also preserves empty outer GUCs.
        await singleBackendScoper
          .withSavepointScopeSwitch({ mode: "tenant", scopeId: tenantA }, async () => {
            throw new Error("intentional-switch-error");
          })
          .catch((err: unknown) => {
            if (!(err instanceof Error) || err.message !== "intentional-switch-error") {
              throw err;
            }
          });

        const afterRollbackVisible = await options.probe.countVisibleRows(client, runLabel);
        if (afterRollbackVisible !== 0) {
          throw new Error(
            `Outer unscoped query saw ${afterRollbackVisible} row(s) after ROLLBACK TO SAVEPOINT (expected 0).`,
          );
        }
      });

      return "empty outer GUCs restored after both RELEASE SAVEPOINT and ROLLBACK TO SAVEPOINT";
    });

    // 14. Wrong-role system_scope escalation denial (+ optional authorized workerPool proof)
    await runCheck("behavior-wrong-role-system-scope-denial", async () => {
      if (systemScopeHelper === null) {
        return {
          skipped: true,
          details: "No systemScopeHelper or workerRole configured",
        };
      }

      const sysFnIdent = `${quotePgIdentifier(systemScopeHelper.schema, "systemScopeHelper.schema")}.${quotePgIdentifier(systemScopeHelper.name, "systemScopeHelper.name")}`;

      // Ordinary appPool attempts SET LOCAL app.system_scope = '1' -> MUST be denied!
      await withRawRollbackTx(options.appPool, async (client) => {
        await client.query(`SELECT pg_catalog.set_config($1, '', true)`, [guc]);
        if (legacyGuc !== null) {
          await client.query(`SELECT pg_catalog.set_config($1, '', true)`, [legacyGuc]);
        }
        await client.query(`SELECT pg_catalog.set_config($1, $2, true)`, [
          systemScopeGuc,
          ARCHWAY_SYSTEM_SCOPE_ENABLED_VALUE,
        ]);
        if (legacySystemScopeGuc !== null) {
          await client.query(`SELECT pg_catalog.set_config($1, $2, true)`, [
            legacySystemScopeGuc,
            ARCHWAY_SYSTEM_SCOPE_ENABLED_VALUE,
          ]);
        }

        // Probe the helper directly inside a savepoint (42501 EXECUTE denial is even stricter than false).
        await client.query("SAVEPOINT archway_sys_probe");
        try {
          const fnRes = await client.query<{ is_sys: boolean }>(`SELECT ${sysFnIdent}() AS is_sys`);
          if (fnRes.rows[0]?.is_sys === true) {
            throw new Error(
              `Ordinary runtime role "${runtimeRole}" escalated to system scope via SET LOCAL ${systemScopeGuc}='1'!`,
            );
          }
          await client.query("RELEASE SAVEPOINT archway_sys_probe");
        } catch (err) {
          if (extractPgErrorCode(err) === PG_ERROR_CODES.INSUFFICIENT_PRIVILEGE) {
            await client.query("ROLLBACK TO SAVEPOINT archway_sys_probe");
            await client.query("RELEASE SAVEPOINT archway_sys_probe");
          } else {
            throw err;
          }
        }

        const visible = await options.probe.countVisibleRows(client, runLabel);
        if (visible !== 0) {
          throw new Error(
            `Ordinary runtime role saw ${visible} row(s) after setting ${systemScopeGuc}='1' (expected 0).`,
          );
        }
      });

      if (options.workerPool) {
        const workerScoper = createPgScope<Client>({
          pool: options.workerPool,
          guc,
          ...(legacyGuc !== null ? { legacyGuc } : {}),
          idKind,
          userGuc,
          systemScopeGuc,
          ...(legacySystemScopeGuc !== null ? { legacySystemScopeGuc } : {}),
        });

        // Verify worker role itself is NOSUPERUSER NOBYPASSRLS and denies cross-tenant access WITHOUT opt-in.
        await withRawRollbackTx(options.workerPool, async (client) => {
          const roleRes = await client.query<{
            role_name: string;
            is_super: boolean;
            has_bypassrls: boolean;
          }>(`
            SELECT current_user::text AS role_name, r.rolsuper AS is_super, r.rolbypassrls AS has_bypassrls
            FROM pg_catalog.pg_roles r
            WHERE r.rolname = current_user
          `);
          const row = roleRes.rows[0];
          if (!row || row.is_super || row.has_bypassrls) {
            throw new Error(
              `workerPool role "${row?.role_name ?? "unknown"}" must be NOSUPERUSER NOBYPASSRLS.`,
            );
          }
          const fnRes = await client.query<{ is_sys: boolean }>(`SELECT ${sysFnIdent}() AS is_sys`);
          if (fnRes.rows[0]?.is_sys !== false) {
            throw new Error(
              "workerPool returned true for system scope without explicit opt-in GUC.",
            );
          }
          const visibleWithoutOptIn = await options.probe.countVisibleRows(client, runLabel);
          if (visibleWithoutOptIn !== 0) {
            throw new Error(
              `workerPool saw ${visibleWithoutOptIn} row(s) without explicit system_scope opt-in (expected 0).`,
            );
          }
        });

        // Verify worker role WITH explicit withSystemScope sees both tenants.
        await workerScoper.withSystemScope(async ({ client }) => {
          const fnRes = await client.query<{ is_sys: boolean }>(`SELECT ${sysFnIdent}() AS is_sys`);
          if (fnRes.rows[0]?.is_sys !== true) {
            throw new Error("workerPool withSystemScope() did not authorize system scope helper.");
          }
          const visibleWithOptIn = await options.probe.countVisibleRows(client, runLabel);
          if (visibleWithOptIn < 2) {
            throw new Error(
              `workerPool withSystemScope() expected >= 2 cross-tenant rows, got ${visibleWithOptIn}.`,
            );
          }
        });
        return "app role escalation denied; authorized worker role opt-in verified";
      }

      return "app role escalation denied (0 rows, system helper false/42501)";
    });
  } finally {
    if (options.probe.cleanup) {
      await options.probe.cleanup(runLabel).catch(() => undefined);
    }
  }

  const passed = results.every((entry) => entry.ok);
  const report: PgContractGateReport = Object.freeze({
    passed,
    contractVersion: PG_SCOPE_CONTRACT_VERSION,
    runtimeRole,
    pgServerVersionNum,
    results: Object.freeze(results),
  });

  if (!passed && throwOnFailure) {
    throw new PgContractGateError(report);
  }

  return report;
}

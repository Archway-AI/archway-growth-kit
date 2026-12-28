# @archwayai/pg-scope

Zero-runtime-dependency Apache-2.0 PostgreSQL 18 multi-tenant transaction-local scoping contract, fail-closed RLS SQL builders, deterministic PG18 schema dump normalizer, live behavioral/catalog conformance gate, and a privilege and ownership manifest. Uses only Node.js built-ins (`node:async_hooks`, `node:crypto`) and a minimal checked-out-client interface (`PgPoolLike` / `PgClientLike`) with zero ORM monkey-patching.

## Parts

| Import                                  | What it holds                                                                                                                                                                                                     |
| --------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@archwayai/pg-scope`                   | Full re-export of all seven runtime modules below (`constants`, `validate`, `scoper`, `sql`, `schema-normalizer`, `conformance`, `privileges`).                                                                   |
| `@archwayai/pg-scope/constants`         | Canonical Archway GUC constants (`ARCHWAY_ORG_GUC`, `ARCHWAY_WORKSPACE_GUC`, `ARCHWAY_USER_GUC`, `ARCHWAY_SYSTEM_SCOPE_GUC`), default helper/role names, and PostgreSQL SQLSTATE error codes.                     |
| `@archwayai/pg-scope/validate`          | Strict fail-closed validators (`validateUuidScopeId`, `validateTextOrgId`, `validateGucName`, `validatePgIdentifier`, `quotePgIdentifier`, `quotePgLiteral`) and typed `PgScopeValidationError`.                  |
| `@archwayai/pg-scope/scoper`            | Transaction-local `AsyncLocalStorage` scoper (`createPgScope`, `runDetachedFromScope`, `PgScopeNestingError`) with explicit savepoint nesting, dual-GUC writing, empty-GUC restoration, and pool poisoning guard. |
| `@archwayai/pg-scope/sql`               | PostgreSQL 18 SQL builders (`buildScopeHelperFunctionSql`, `buildSystemScopeFunctionSql`, `buildTenantRlsPolicySql`, `buildLeastPrivilegeRoleSql`) enforcing `STABLE SECURITY INVOKER PARALLEL RESTRICTED`.       |
| `@archwayai/pg-scope/schema-normalizer` | Deterministic `pg_dump --schema-only` normalizer (`normalizePg18SchemaDump`) stripping volatile version banners, PG18 `\restrict`/`\unrestrict` tokens, and cross-minor `pg_attver` lines.                        |
| `@archwayai/pg-scope/conformance`       | Live PostgreSQL 18 catalog and behavioral conformance gate (`verifyPgContractGate`, `PgContractGateError`) certifying real `NOSUPERUSER NOBYPASSRLS` isolation, pooling, and role authorization.                  |
| `@archwayai/pg-scope/privileges`        | Capture, format, diff, and assert a PostgreSQL 18 privilege and ownership manifest independently of the behavioral gate.                                                                                          |

## Quick example

```ts
import { Pool } from "pg";
import {
  ARCHWAY_WORKSPACE_GUC,
  buildLeastPrivilegeRoleSql,
  buildScopeHelperFunctionSql,
  buildSystemScopeFunctionSql,
  buildTenantRlsPolicySql,
  createPgScope,
  runDetachedFromScope,
} from "@archwayai/pg-scope";

// 1. Generate fail-closed PG18 helper + role-authorized system scope SQL for migrations
const helperSql = buildScopeHelperFunctionSql({
  schema: "public",
  guc: ARCHWAY_WORKSPACE_GUC,
  returnType: "uuid",
});

const systemHelperSql = buildSystemScopeFunctionSql({
  schema: "public",
  workerRole: "archway_worker",
});

const rlsSql = buildTenantRlsPolicySql({
  schema: "public",
  table: "orders",
  tenantColumn: "workspace_id",
  tenantRoles: ["archway_app"],
  workerPolicy: { role: "archway_worker" },
});

const roleSql = buildLeastPrivilegeRoleSql({
  schema: "public",
  appRole: "archway_app",
  workerRole: "archway_worker",
  scopeFunctions: [{ name: "archway_workspace_id" }],
  workerOnlyFunctions: [{ name: "archway_is_system_scope" }],
  tables: [{ name: "orders", appPrivileges: ["SELECT", "INSERT", "UPDATE"] }],
});

// 2. Scope transactions against any pg / Neon serverless Pool
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const scope = createPgScope({ pool, guc: ARCHWAY_WORKSPACE_GUC, idKind: "uuid" });

await scope.withScope("0195c1e4-8b2a-7c3d-9e4f-123456789abc", async ({ client }) => {
  const { rows } = await client.query("SELECT id FROM orders ORDER BY id");

  // Detach background / post-commit hooks so they never inherit a closed txState
  runDetachedFromScope(() => {
    queueMicrotask(() => {
      // Runs with zero inherited transaction scope
    });
  });

  return rows;
});
```

## Live PG18 contract gate

Invoke `verifyPgContractGate` in Vitest or `node:test` against a real PostgreSQL 18 instance connected as your least-privilege `NOSUPERUSER NOBYPASSRLS` runtime role:

```ts
import { Pool } from "pg";
import { verifyPgContractGate } from "@archwayai/pg-scope/conformance";

const appPool = new Pool({ connectionString: appDatabaseUrl, max: 1 });

await verifyPgContractGate({
  appPool,
  schemas: ["public"],
  workerRole: "archway_worker",
  probe: {
    table: "orders",
    tenantA: "11111111-1111-4111-8111-111111111111",
    tenantB: "22222222-2222-4222-8222-222222222222",
    insertRow: async (client, tenantId, label) => {
      await client.query("INSERT INTO orders (workspace_id, label) VALUES ($1, $2)", [
        tenantId,
        label,
      ]);
    },
    countVisibleRows: async (client, labelPrefix) => {
      const res = await client.query<{ c: number }>(
        "SELECT count(*)::int AS c FROM orders WHERE label LIKE $1",
        [`${labelPrefix}%`],
      );
      return Number(res.rows[0]?.c ?? 0);
    },
  },
});
```

## Security & behavioral guarantees

- **Transaction-local only (`set_config(..., true)`)**: Strictly `await`s `BEGIN [READ ONLY]` and all `pg_catalog.set_config(..., true)` bindings before invoking user callbacks, making it safe under Neon and PgBouncer transaction pooling.
- **Explicit nesting semantics**: Same-scope nesting reuses the active transaction via PostgreSQL `SAVEPOINT`. Cross-tenant nesting and read-write-inside-read-only escalation fail closed with `PgScopeNestingError` unless `{ isolated: true }` is explicitly passed.
- **Safe savepoint scope switching**: Opt-in `withSavepointScopeSwitch` reads all managed prior GUC values in a separate `SELECT` statement before mutating any GUC, unconditionally restores every prior GUC value (including empty strings `''`) before `RELEASE SAVEPOINT`, rolls back the savepoint on error, and rejects concurrent sibling switches on the same connection.
- **Pool poisoning guard**: Any failure during `BEGIN`, GUC binding, `COMMIT`, `ROLLBACK`, or savepoint recovery destroys the checked-out client via `client.release(err)` so uncertain transaction state never returns to the pool.
- **Conflict-rejecting dual-GUC transitions**: Transitional dual-GUC SQL helpers validate both canonical and legacy settings independently (never short-circuiting a malformed legacy value via `COALESCE`) and raise SQLSTATE `22023` when both are populated with different values.
- **Database-role-authorized system scope**: `buildSystemScopeFunctionSql` enforces `pg_catalog.pg_has_role(current_user, <workerRole>, 'MEMBER')` so ordinary `NOSUPERUSER NOBYPASSRLS` application roles cannot escalate cross-tenant by running `SET LOCAL app.system_scope = '1'`.

## Privilege manifest capture

Capture after migrations and grants finish. Check out one client and keep it for the entire capture. A pool's query method cannot guarantee connection affinity. The caller owns the transaction, rollback or commit, and release. Start the snapshot on a clean backend and pin output settings before calling `capturePrivilegeManifest`:

```sql
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog, pg_temp;
SET LOCAL quote_all_identifiers = off;
SET LOCAL standard_conforming_strings = on;
SET LOCAL DateStyle = 'ISO, YMD';
SET LOCAL IntervalStyle = postgres;
SET LOCAL TimeZone = 'UTC';
```

A serializable read-only transaction also works. Capture takes an explicit schema list, audited roles, a runtime role, and an optional worker role. The posture requirements declare the expected inventory, owners, ACLs, policies, routine callers, and exceptions independently of the capture. Membership approval and membership delegation approval are separate.

Version 1 captures current privileges on the database, selected schemas, supported relations and their columns, and `SECURITY DEFINER` routines. It excludes sequence privileges, future grants in `pg_default_acl`, and `SECURITY INVOKER` routine grants. Changes confined to these exclusions produce no drift signal. A change from definer to invoker appears as a routine removal.

Capture includes extension members among the selected relations and definers. Posture rejects each tagged member unless you list its kind and full identity in `reviewedExtensionObjects`. Review still requires the object's grants and owner to match your requirements.

Compare formatted captures against a reviewed baseline and run `assertPrivilegePosture` even when the diff is empty. Review deletions as well as additions. Protect baseline access because policy expressions can contain literals. The manifest is separate from the behavioral conformance gate.

## Rust services

See the [Rust scoping guide](docs/rust-scoping.md) for transaction-local scoping with sqlx and tokio-postgres, cleanup, and PostgreSQL 18 verification.

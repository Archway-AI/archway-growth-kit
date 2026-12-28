# Scope PostgreSQL transactions from Rust

These examples are reference documentation. They were authored for this TypeScript repository and have not been compiled or exercised here. Adapt the error types and cancellation handling to your service, and run the verification below against PostgreSQL 18.

Connect directly to PostgreSQL 18 using a non-owner application login with `NOSUPERUSER NOBYPASSRLS`. Use a separate non-owner `NOSUPERUSER NOBYPASSRLS` worker login for system work. Derive the tenant and user from authenticated context. A custom setting does not authorize a caller to choose a tenant. Configure RLS and the role-authorized system helper before using these examples.

## Validate before checkout

Validate the original strings before acquiring a connection. A UUID parser alone is insufficient because it can normalize invalid spelling. Use the following anchored ASCII patterns, without trimming or changing case:

- UUID tenant or UUID user: `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`.
- Text organization ID and default user ID: `^[A-Za-z0-9_-]{1,128}$`.
- Every configured GUC name: `^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$`. Each part must be at most 63 ASCII bytes, and all managed names must be distinct.

Reject empty values, whitespace, uppercase UUID digits, braces, controls, and any other spelling outside these patterns. For an optional user, use `""` only when the authenticated context has no user. If you configure a UUID user, apply the UUID rule instead of the default text rule.

## Set every managed value

The examples use the canonical workspace and user names, and example legacy aliases. Configure your actual aliases consistently with your SQL helpers. For text organization scopes, use `app.org_id` as the canonical tenant setting instead of `app.workspace_id`. Omit an alias only when it is not configured.

| Mode              | `app.workspace_id` and `legacy.workspace_id` | `app.user_id`             | `app.system_scope` and `legacy.system_scope` |
| ----------------- | -------------------------------------------- | ------------------------- | -------------------------------------------- |
| Tenant            | Identical validated tenant ID                | Validated user ID or `""` | `""`                                         |
| Worker            | `""`                                         | `""`                      | `"1"`                                        |
| Explicit unscoped | `""`                                         | `""`                      | `""`                                         |

Bind each name and value to `SELECT pg_catalog.set_config($1, $2, true)` and await every call before business SQL. The third argument makes the setting transaction-local. Pass the same transaction to every query. Do not pass it to detached work or use it after commit or rollback. Start a read-only transaction when requested and never permit a nested write inside it.

## Keep the checkout until cleanup finishes

Create one pool per login at startup. The examples use one connection per pool to test reuse. Pass the same pool to each `probe` call for that login. Supply `entries` with every validated pair from the table. Bind two distinct full probe labels, one per tenant.

The guard owns the checkout as soon as acquisition completes. The transaction borrows it. If you cancel the future during begin, setup, business SQL, commit, or rollback, Rust drops the transaction before the guard. The armed guard retires the checkout on early returns and cancellation.

These probes treat a server rejection of the business query as an ordinary error. They await rollback and allow reuse only if it succeeds. Keep the guard armed after setup errors, failed savepoint recovery, transport errors, or failed commit or rollback. If rollback fails, the examples propagate the rollback error.

### Use sqlx

At startup, create a pool with `let pool = PgPoolOptions::new().max_connections(1).connect(&database_url).await?;`.

```rust
use sqlx::{Acquire, PgPool, Postgres, pool::PoolConnection, postgres::PgPoolOptions};

struct Guard {
    conn: PoolConnection<Postgres>,
    reusable: bool,
}

impl Drop for Guard {
    fn drop(&mut self) {
        if !self.reusable {
            self.conn.close_on_drop();
        }
    }
}

async fn probe(
    pool: &PgPool, entries: &[(&str, &str)], read_only: bool, a: &str, b: &str,
) -> Result<Vec<String>, sqlx::Error> {
    let mut guard = Guard { conn: pool.acquire().await?, reusable: false };
    let mut tx = (&mut *guard.conn).begin().await?;
    let setup = async {
        if read_only {
            sqlx::query("SET TRANSACTION READ ONLY").execute(&mut *tx).await?;
        }
        for &(name, value) in entries {
            sqlx::query("SELECT pg_catalog.set_config($1, $2, true)")
                .bind(name).bind(value).execute(&mut *tx).await?;
        }
        Ok::<(), sqlx::Error>(())
    }.await;
    if let Err(e) = setup {
        tx.rollback().await?;
        return Err(e);
    }

    let result = sqlx::query_scalar::<_, String>(
        "SELECT label FROM orders WHERE label IN ($1, $2)"
    ).bind(a).bind(b).fetch_all(&mut *tx).await;
    match result {
        Ok(labels) => {
            tx.commit().await?;
            guard.reusable = true;
            Ok(labels)
        }
        Err(e) => {
            tx.rollback().await?;
            guard.reusable = e.as_database_error().is_some();
            Err(e)
        }
    }
}
```

### Use tokio-postgres and deadpool-postgres

Use `deadpool-postgres` to pool the `tokio-postgres` clients. At startup, create a manager with `let manager = Manager::new(pg_config, tokio_postgres::NoTls);` for the local fixture. Build the pool once with `let pool = Pool::builder(manager).max_size(1).build()?;`.

```rust
use deadpool_postgres::{Manager, Object, Pool};

type Error = Box<dyn std::error::Error + Send + Sync>;

struct Guard(Option<Object>);

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(object) = self.0.take() {
            drop(Object::take(object));
        }
    }
}

async fn probe(
    pool: &Pool, entries: &[(&str, &str)], read_only: bool, a: &str, b: &str,
) -> Result<Vec<String>, Error> {
    let mut guard = Guard(Some(pool.get().await?));
    let tx = guard.0.as_mut().unwrap().transaction().await?;
    let setup = async {
        if read_only {
            tx.batch_execute("SET TRANSACTION READ ONLY").await?;
        }
        for &(name, value) in entries {
            tx.query_one("SELECT pg_catalog.set_config($1, $2, true)", &[&name, &value]).await?;
        }
        Ok::<(), tokio_postgres::Error>(())
    }.await;
    if let Err(e) = setup {
        tx.rollback().await?;
        return Err(e.into());
    }

    let result = async {
        let rows = tx.query("SELECT label FROM orders WHERE label IN ($1, $2)", &[&a, &b]).await?;
        rows.iter().map(|row| row.try_get(0)).collect::<Result<Vec<String>, tokio_postgres::Error>>()
    }.await;
    match result {
        Ok(labels) => {
            tx.commit().await?;
            drop(guard.0.take()); // Return the object to the pool.
            Ok(labels)
        }
        Err(e) => {
            tx.rollback().await?;
            if e.as_db_error().is_some() {
                drop(guard.0.take());
            }
            Err(e.into())
        }
    }
}
```

## Nest work and restore switches

For same-scope nesting, issue `SAVEPOINT scope_inner` on the existing transaction. On success, issue `RELEASE SAVEPOINT scope_inner`. On an inner error, await `ROLLBACK TO SAVEPOINT scope_inner`, then await `RELEASE SAVEPOINT scope_inner`. Keep the outer transaction usable only if both recovery statements succeed. Reject a different tenant or user, concurrent sibling scopes, and a write under a read-only outer scope. For isolation, acquire a separate checkout. Do not wait for a second checkout while holding the only slot of a capacity-one pool.

An explicitly enabled scope switch needs more work. Before changing anything, read every managed value in a separate statement, for example `SELECT pg_catalog.current_setting($1, true)` for each bound name. Create a savepoint, bind and await all new values, then run the inner work. On success restore every old value with bound `set_config(..., true)`, including `''`, before releasing the savepoint. On failure roll back to the savepoint, restore all old values including `''`, and release it. Treat an absent prior custom setting as empty for restoration. Retire the checkout if any recovery or restore step fails. Never evaluate the reads and writes in the same SQL statement.

## Verify both drivers on PostgreSQL 18

Run these checks for each driver against a direct connection with RLS enabled and forced on `orders`. Grant both logins table-level reads and inserts so the tests exercise policies. Require worker membership only for the worker login. Use unique labels and clean up the rows afterward.

### Prove reuse separately for each login

Record `SELECT current_user, pg_catalog.pg_backend_pid()` in every transaction, including raw probes. Require one stable PID for the app and a different stable PID for the worker. Any reconnect invalidates that login's reuse proof. Disable pool hooks that reset settings before inspection.

After **each scoped commit and rollback**, reacquire from the same pool and begin a raw transaction. Before any reset or scope setup, check every managed value with `SELECT pg_catalog.current_setting($1, true)`. Require NULL or `''`. Run the two-label query immediately and require zero visible rows. Roll back the raw probe. Check explicit unscoped mode separately.

1. Commit one row under A and one under B. Bind both full labels to `WHERE label IN ($1, $2)` with no tenant predicate. Compare the complete result in each scope. Require exactly A's label under A and exactly B's under B.
2. Commit another A row. Insert a distinct B row and roll it back. Under B, require the original B label alone when probing both B labels.
3. Keep an outer write after an inner savepoint rollback and verify the outer write commits. Switch from empty settings and verify restoration of every empty value on both success and failure.

### Check tenant denial and compatibility

Bypass client validation only in raw SQL probes. For every case, test the two-label SELECT and an INSERT for A with a fresh label. Use separate transactions for each statement. After each expected error, await rollback before continuing, or roll back to a savepoint and release it. Test truly missing settings on fresh backends before first use. A reused custom setting can persist as `''`.

| Canonical and legacy tenant values                            | SELECT result                 | INSERT result                    |
| ------------------------------------------------------------- | ----------------------------- | -------------------------------- |
| Both absent, then both empty                                  | No rows                       | `42501`                          |
| Whitespace only in one, other empty                           | No rows or `22P02` or `22023` | `42501`, `22P02`, or `22023`     |
| Malformed UUID alone, then valid A plus malformed legacy UUID | `22P02`                       | `22P02`                          |
| Malformed text alone, then valid A plus malformed legacy text | `22023`                       | `22023`                          |
| Valid A and different valid B                                 | `22023`                       | `22023`                          |
| A alone in either alias, then A in both                       | Only A's label                | A succeeds, B fails with `42501` |

Use `not-a-valid-uuid` and `bad legacy; --` as malformed values. Roll back successful probe inserts. Also check single-setting deployments with the legacy alias omitted.

### Check worker authorization

The writer sets **both** configured system flags to `'1'` for worker mode. The transitional helper checks worker membership first. It treats `''` as absent and accepts either populated alias alone if it equals `'1'`. Clear tenant and user settings for these probes.

- As the app, set both flags to `'1'`. Require a false helper result, zero visible labels and INSERT denial with `42501`.
- As the worker, leave both flags absent, then try both empty and both `'0'`. Require false, zero labels and `42501` on INSERT.
- Set only the canonical flag to `'1'`, only the legacy flag to `'1'`, then both to `'1'`. Require true and both labels in each case. Check that worker mode writes both flags and permits writes for both tenants under the fixture policy.
- Set conflicting nonempty flags `'1'` and `'0'` as the worker. Require `22023` from the helper and protected reads and writes. Recover separately after each error.

### Check checkout retirement

Use separate failure tests. Inject begin, read-only setup, setting, savepoint recovery, commit and rollback failures. Cancel the task during each stage and during business SQL. Await task termination. After each uncertain outcome, require a replacement PID and clean raw settings and visibility. A setup error must retire the connection even when rollback succeeds. Check a normal business error with confirmed rollback in the stable-PID suite.

# Scope PostgreSQL transactions from Rust

These examples are reference documentation. They were authored for this TypeScript repository and have not been compiled or exercised here. Adapt the error types and cancellation handling to your service, and run the verification below against PostgreSQL 18.

Connect directly to PostgreSQL 18 using a non-owner application login with `NOSUPERUSER NOBYPASSRLS`. Use a separate worker login for system work. Derive the tenant and user from authenticated context. A custom setting does not authorize a caller to choose a tenant. Configure RLS and the role-authorized system helper before using these examples.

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

## Use sqlx

Use a direct connection and a capacity-one pool for the reuse test. The following shows the transaction boundary and cleanup. `entries` contains every configured name and value from the table above, validated before checkout. `label` is a bound probe prefix, not a tenant filter.

```rust
use sqlx::{Acquire, postgres::PgPoolOptions};

let pool = PgPoolOptions::new().max_connections(1).connect(&database_url).await?;
let mut conn = pool.acquire().await?;
let mut tx = (&mut *conn).begin().await?;
// If requested, do this before any other query in the transaction:
// sqlx::query("SET TRANSACTION READ ONLY").execute(&mut *tx).await?;
let mut setup_error = None;
for (name, value) in &entries {
    if let Err(e) = sqlx::query("SELECT pg_catalog.set_config($1, $2, true)")
        .bind(name).bind(value).execute(&mut *tx).await {
        setup_error = Some(e);
        break;
    }
}
if let Some(e) = setup_error {
    let _ = tx.rollback().await;
    conn.close_on_drop(); // Retire even if rollback succeeded after setup failure.
    return Err(e.into());
}
let result = sqlx::query_scalar::<_, i64>(
    "SELECT count(*) FROM orders WHERE label LIKE $1"
).bind(label).fetch_one(&mut *tx).await;
match result {
    Ok(count) => match tx.commit().await {
        Ok(()) => Ok(count),
        Err(e) => { conn.close_on_drop(); Err(e.into()) }
    },
    Err(e) => {
        if tx.rollback().await.is_err() { conn.close_on_drop(); }
        Err(e.into())
    }
}
```

Treat a failure to begin or set read-only as a setup failure too. Keep the checkout handle until the transaction borrow ends. On uncertain cancellation, arrange for a cancellation guard to call `close_on_drop()` after the borrow ends. Await rollback when the task can still do so. Dropping a transaction alone does not confirm rollback. On a commit, rollback, or savepoint recovery failure, retire the checkout. `close_on_drop()` prevents the uncertain connection from returning to the pool.

## Use tokio-postgres and deadpool-postgres

`tokio-postgres` does not supply a pool. Configure `deadpool-postgres` with `max_size(1)` for the reuse test. The manager must connect directly to PostgreSQL using the appropriate app or worker login. The sketch below uses a mutable object and a transaction borrowed from its client. `entries` and `label` have the same meaning as in the sqlx example.

```rust
use deadpool_postgres::{Manager, Object, Pool};

let manager = Manager::new(pg_config, tokio_postgres::NoTls);
let pool = Pool::builder(manager).max_size(1).build()?;
let mut object = pool.get().await?;
let tx = object.transaction().await?;
// For read-only work, issue SET TRANSACTION READ ONLY before other queries.
let mut setup_error = None;
for (name, value) in &entries {
    if let Err(e) = tx.query_one(
        "SELECT pg_catalog.set_config($1, $2, true)", &[name, value]
    ).await {
        setup_error = Some(e);
        break;
    }
}
if let Some(e) = setup_error {
    let _ = tx.rollback().await;
    drop(Object::take(object)); // Remove the uncertain client from the pool.
    return Err(e.into());
}
let result = tx.query_one("SELECT count(*) FROM orders WHERE label LIKE $1", &[&label]).await;
match result {
    Ok(row) => {
        let count: i64 = row.get(0);
        match tx.commit().await {
            Ok(()) => Ok(count),
            Err(e) => { drop(Object::take(object)); Err(e.into()) }
        }
    }
    Err(e) => {
        if tx.rollback().await.is_err() { drop(Object::take(object)); }
        Err(e.into())
    }
}
```

Also retire the object on begin, read-only setup, or savepoint recovery failure. Use a cancellation guard that removes the object with `Object::take` when cancellation leaves the state uncertain. Await rollback whenever possible. Do not infer a successful rollback from dropping the transaction or object.

## Nest work and restore switches

For same-scope nesting, issue `SAVEPOINT scope_inner` on the existing transaction. On success, issue `RELEASE SAVEPOINT scope_inner`. On an inner error, await `ROLLBACK TO SAVEPOINT scope_inner`, then await `RELEASE SAVEPOINT scope_inner`. Keep the outer transaction usable only if both recovery statements succeed. Reject a different tenant or user, concurrent sibling scopes, and a write under a read-only outer scope. For isolation, acquire a separate checkout. Do not wait for a second checkout while holding the only slot of a capacity-one pool.

An explicitly enabled scope switch needs more work. Before changing anything, read every managed value in a separate statement, for example `SELECT pg_catalog.current_setting($1, true)` for each bound name. Create a savepoint, bind and await all new values, then run the inner work. On success restore every old value with bound `set_config(..., true)`, including `''`, before releasing the savepoint. On failure roll back to the savepoint, restore all old values including `''`, and release it. Treat an absent prior custom setting as empty for restoration. Retire the checkout if any recovery or restore step fails. Never evaluate the reads and writes in the same SQL statement.

## Verify both drivers on PostgreSQL 18

Run the following suite independently for sqlx and tokio-postgres with a direct capacity-one pool, real RLS policies, the non-owner app login, and the separate worker login. Use unique probe labels and remove the fixture afterward. Record `SELECT pg_catalog.pg_backend_pid()` inside every transaction and probe. Require the same PID throughout the reuse test. A reconnect or a proxy backend change invalidates the proof even if the pool has capacity one.

1. Commit one labelled row for tenant A and one for tenant B. In each tenant scope count both labels without a tenant predicate. A must see only A and B must see only B. Query by probe label, not tenant ID, so a missing RLS policy cannot be hidden by the test.
2. Commit another row for A. In a separate B transaction insert a distinct row and roll it back. Under B, verify that the rolled-back row is absent. Keep an outer write after rolling back an inner savepoint and confirm the outer write commits.
3. Test an enabled switch with previously empty settings. Verify empty values return after both a successful switch and a failed switch. Exercise savepoint recovery between expected errors.
4. After commit and after rollback, start a raw transaction before setting any GUC. Inspect every managed setting with `current_setting(name, true)` and require each value to be empty or absent. Require zero visible probe rows in explicit unscoped mode. Test missing, empty, and whitespace settings separately. Missing and empty settings must expose no tenant rows. A whitespace-only setting must expose no tenant rows or raise a validation error. Recover with a rollback or savepoint between errors.
5. Bypass client validation only for negative SQL tests. Require malformed raw UUID input to raise `22P02`; malformed text and conflicting canonical and legacy values must each raise `22023`. Require a cross-tenant write to raise `42501`. Roll back the transaction or recover a savepoint between expected SQL errors.
6. Set the system flag as the app and require denial of cross-tenant access. With the separate worker login, require access only when the worker explicitly opts in with both configured system flags. Without opt-in, require no system access.

A green Rust suite establishes behavior only for the actual driver, schema, roles, and PostgreSQL version under test. It does not replace the TypeScript live conformance gate.

# archway-growth-kit

[![CI](https://github.com/Archway-AI/archway-growth-kit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Archway-AI/archway-growth-kit/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![npm @archwayai/pg-scope](https://img.shields.io/npm/v/@archwayai/pg-scope?label=%40archwayai%2Fpg-scope)](https://www.npmjs.com/package/@archwayai/pg-scope)

Apache-2.0 TypeScript and PostgreSQL 18 libraries for multi-tenant SaaS, commerce, and growth apps. Eight of the ten release packages have zero runtime dependencies and run on Node.js 24 built-ins alone. Install any standalone package directly from npm without adopting the rest of this repository.

## Package map

```mermaid
flowchart LR
  subgraph standalone["Standalone TypeScript and PostgreSQL 18 libraries"]
    pg["@archwayai/pg-scope (PG18 tenant RLS and conformance)"]
    sender["@archwayai/sender-port (mail suppressions and circuit breaker)"]
    wf["@archwayai/workflow-kit (PG18 SKIP LOCKED workflows)"]
    mig["@archwayai/migration-kit (NDJSON backfill and watermarks)"]
    cfg["@archwayai/config-kit (config-as-code and brand stack CLI)"]
    sink["@archwayai/shadow-sink (zero-live-action capture server)"]
  end

  subgraph kits["Archway Commerce and Console kits"]
    host["@archwayai/host-kit (Shopify and Commerce OAuth and webhooks)"]
    console["@archwayai/console-kit (Console OIDC, S2S, and sign-in)"]
    ast["@archwayai/block-ast (block AST patch and lint)"]
    cli["@archwayai/app-cli (archway.app.v1 CLI)"]
  end

  standalone ~~~ kits
```

## Packages

### Standalone libraries

| Package                                                        | npm                                                               | Runtime deps          | What it does                                                                                                                                                                                                                                               |
| -------------------------------------------------------------- | ----------------------------------------------------------------- | --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`@archwayai/pg-scope`](packages/pg-scope/README.md)           | [`0.1.0`](https://www.npmjs.com/package/@archwayai/pg-scope)      | None                  | Transaction-local PostgreSQL 18 tenant scoping (`createPgScope`, `runDetachedFromScope`), strict GUC and identifier validators, fail-closed RLS and role SQL builders, deterministic `pg_dump` normalizer, live conformance gate, and privilege manifest.  |
| [`@archwayai/sender-port`](packages/sender-port/README.md)     | [`0.3.0`](https://www.npmjs.com/package/@archwayai/sender-port)   | None                  | Multi-stream mail delivery port with HMAC-SHA256 suppressions that survive PII erasure, RFC 8058 one-click unsubscribe headers, per-tenant deliverability circuit breaker, `WebhookSinkMailProvider` for shadow soaks, and Resend and SES webhook parsers. |
| [`@archwayai/workflow-kit`](packages/workflow-kit/README.md)   | [`0.1.0`](https://www.npmjs.com/package/@archwayai/workflow-kit)  | `@archwayai/host-kit` | Dual-runtime durable workflows (`PostgresWorkflowRunner` on PostgreSQL 18 `SKIP LOCKED` plus `TemporalWorkflowPort`), IDs-only PII payload guard, and non-retried interrupted side-effect safety.                                                          |
| [`@archwayai/migration-kit`](packages/migration-kit/README.md) | [`0.1.0`](https://www.npmjs.com/package/@archwayai/migration-kit) | None                  | `archway.migration.v1` backfill validator for six canonical entities, streaming UTF-8 NDJSON parser, deterministic idempotency keys, monotonic watermark conflict checks, and chunked HTTP loader CLI (`archway-migration-load`).                          |
| [`@archwayai/config-kit`](packages/config-kit/README.md)       | [`0.2.0`](https://www.npmjs.com/package/@archwayai/config-kit)    | None                  | Config-as-code v1 envelopes, RFC 8785 canonical JSON hashing, `$secretRef` guards, diff, plan, and receipt contracts, `ConfigAdapter` nine-invariant conformance suite, agent-pack verification, and multi-app stack CLI (`archway-stack`).                |
| [`@archwayai/shadow-sink`](packages/shadow-sink/README.md)     | [`0.1.0`](https://www.npmjs.com/package/@archwayai/shadow-sink)   | None                  | Shadow-soak capture server (`archway-shadow-sink`), drop-in Resend, SES, Twilio, Meta, Shopify mutation, and webhook capture endpoints, SQL store adapter (`QueryExecutor`), and escaped HTML Shadow Outbox Inspector.                                     |

### Archway Commerce and Console kits

| Package                                                    | npm                                                             | Runtime deps           | What it does                                                                                                                                                                                                                                    |
| ---------------------------------------------------------- | --------------------------------------------------------------- | ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`@archwayai/host-kit`](packages/host-kit/README.md)       | [`0.3.0`](https://www.npmjs.com/package/@archwayai/host-kit)    | `@shopify/shopify-api` | Shopify and Archway Commerce host adapters, OAuth and token custody, signed webhook verification and GDPR privacy routing, Console OIDC helpers, Shopify App Shell scope planner, and test fixtures.                                            |
| [`@archwayai/console-kit`](packages/console-kit/README.md) | [`0.2.1`](https://www.npmjs.com/package/@archwayai/console-kit) | None                   | Archway Console App Plug-In Standard (`archway.console-app.v1`): manifest validation, DNS-pinned RS256 OIDC JWKS verification, single-store tenant binding, S2S HMAC auth, frame, attention, and action contracts, and Console sign-in pages.   |
| [`@archwayai/block-ast`](packages/block-ast/README.md)     | [`0.1.0`](https://www.npmjs.com/package/@archwayai/block-ast)   | None                   | Unified Brand Kit, Component Manifest, and Page and Email Block AST schemas, lock-enforced surgical patch engine, WCAG and security preflight linter, DOM and email signifiers, Shopify OS 2.0 and App Proxy compilers, and MCP contracts.      |
| [`@archwayai/app-cli`](packages/app-cli/README.md)         | [`0.1.0`](https://www.npmjs.com/package/@archwayai/app-cli)     | None                   | CLI (`archway-app`) and TypeScript SDK for `archway.app.v1` GitHub-repo apps with starter templates in [`examples/app-starters/`](examples/app-starters/README.md), manifest and SHA-256 digest checks, install planning, and Shadow live sync. |

## Quickstarts

### Compare two snapshots without installing dependencies

Two product lists each contain two records. Would you run the same job on both? Try this with Node.js 24.11 or later from the repository root.

```sh
node packages/entity-kit/examples/compare.mjs \
  packages/entity-kit/examples/selections/saved.json \
  packages/entity-kit/examples/selections/live.json
```

The pack joined, the lamp left and the mug changed revision. Replace the sample paths with your own [selection files](packages/entity-kit/README.md#compare-your-own-files) or add `--check` before the paths to exit with code 2 when anything changes.

### See the changes in your browser

```sh
node packages/entity-kit/examples/browser/build.mjs
```

Open the printed file in a browser. Select **Headlamp drops out**. Both snapshots now contain twelve products. Find the replacement and the product whose revision changed. You can also [compare your own files](packages/entity-kit/README.md#use-the-offline-browser) without uploading them.

### Try a revision check without installing dependencies

Run this from a checkout with Node.js 24.11 or later.

```sh
node packages/entity-kit/examples/selection.mjs --summary
```

The query adds Compass overnight. The original twelve products stay in the draft. Field mug changed, so its proposed discount needs another look. Omit `--summary` to get the complete JSON result. The [entity selection experiment](packages/entity-kit/README.md) is a private workspace package. It has no npm release or service requirement.

### PostgreSQL 18 tenant scoping (`@archwayai/pg-scope`)

Generate fail-closed PostgreSQL 18 RLS SQL and run queries inside transaction-local `set_config(..., true)` scopes that stay safe under Neon and PgBouncer transaction pooling.

```bash
npm install @archwayai/pg-scope pg
```

```ts
import { Pool } from "pg";
import {
  ARCHWAY_WORKSPACE_GUC,
  buildScopeHelperFunctionSql,
  buildTenantRlsPolicySql,
  createPgScope,
} from "@archwayai/pg-scope";

// Generate migration SQL for fail-closed PG18 tenant RLS.
const helperSql = buildScopeHelperFunctionSql({
  schema: "public",
  guc: ARCHWAY_WORKSPACE_GUC,
  returnType: "uuid",
});
const rlsSql = buildTenantRlsPolicySql({
  schema: "public",
  table: "orders",
  tenantColumn: "workspace_id",
  tenantRoles: ["app_runtime"],
});

// Run queries inside a transaction-local set_config(..., true) scope.
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const scope = createPgScope({ pool, guc: ARCHWAY_WORKSPACE_GUC, idKind: "uuid" });

const orders = await scope.withScope("0195c1e4-8b2a-7c3d-9e4f-123456789abc", async ({ client }) => {
  const { rows } = await client.query<{ id: string }>("SELECT id FROM orders ORDER BY id");
  return rows;
});
```

### Email suppressions and deliverability (`@archwayai/sender-port`)

Send multi-stream email with per-workspace HMAC-SHA256 suppressions, RFC 8058 one-click unsubscribe headers, and an automatic bounce and complaint circuit breaker.

```bash
npm install @archwayai/sender-port
```

```ts
import {
  CaptureMailProvider,
  InMemorySuppressionStore,
  InMemoryTenantDeliverabilityStore,
  UnifiedSenderService,
  deriveWorkspaceEmailHmac,
  deriveWorkspaceHmacKey,
  mintUnsubscribeToken,
} from "@archwayai/sender-port";

const hmacSecret = process.env.MAIL_HMAC_SECRET ?? "dev-secret-change-me";
const workspaceId = "ws_01";
const toEmail = "alex@example.com";

const deliverability = new InMemoryTenantDeliverabilityStore();
deliverability.seed(workspaceId, {
  physicalPostalAddress: "123 Market St, San Francisco, CA 94105",
});

const sender = new UnifiedSenderService({
  hmacSecret,
  suppressions: new InMemorySuppressionStore(),
  deliverability,
  marketingProvider: new CaptureMailProvider(),
  defaultUnsubscribeBaseUrl: "https://mail.example.com",
});

const unsubscribeToken = mintUnsubscribeToken(
  {
    workspaceId,
    emailHmac: deriveWorkspaceEmailHmac(hmacSecret, workspaceId, toEmail),
  },
  deriveWorkspaceHmacKey(hmacSecret, workspaceId),
);

const result = await sender.send({
  idempotencyKey: "welcome-001",
  workspaceId,
  tenantKey: "acme.example.com",
  stream: "marketing",
  toEmail,
  fromName: "Acme",
  fromEmail: "hello@acme.example.com",
  subject: "Welcome to Acme",
  html: "<p>Welcome aboard.</p>",
  text: "Welcome aboard.",
  hasMarketingConsent: true,
  unsubscribeToken,
  metadata: { sourceApp: "campaigns", campaignId: "camp_welcome" },
});
```

### PostgreSQL 18 durable workflows (`@archwayai/workflow-kit`)

Run durable workflows on PostgreSQL 18 `FOR UPDATE SKIP LOCKED` with zero extra broker infrastructure, strict IDs-only payload validation, and non-retried interrupted side effects.

```bash
npm install @archwayai/workflow-kit pg
```

```ts
import { Pool } from "pg";
import { PostgresWorkflowRunner, WORKFLOW_KIT_MIGRATION_SQL } from "@archwayai/workflow-kit";

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
await pool.query(WORKFLOW_KIT_MIGRATION_SQL);

const runner = new PostgresWorkflowRunner({ sql: pool });

runner.register<{ orderId: string }>("post-purchase-followup", async (input, ctx) => {
  // Sleep in Postgres without holding a worker slot.
  await ctx.sleep("wait-24h", 24 * 60 * 60 * 1000);

  // Side-effect steps never auto-retry if a worker crashes mid-flight.
  await ctx.step("send-review-invite", async () => ({ sentForOrderId: input.orderId }), {
    sideEffect: true,
  });
  return { ok: true };
});

// IDs and metadata only. Raw email or PII keys throw ForbiddenPayloadError.
await runner.start({
  workspaceId: "ws_01",
  workflowName: "post-purchase-followup",
  idempotencyKey: "order:ord_123",
  input: { orderId: "ord_123" },
});

await runner.runUntilIdle("worker-1");
```

## Working here

- Node `>= 24.11.0` and `pnpm` `10.x`. Run `pnpm install --frozen-lockfile --ignore-scripts`, then `pnpm verify` (`build`, `typecheck`, `lint`, `test`, `pack:check`).
- Set `DATABASE_URL` to a PostgreSQL 18 instance to run the PostgreSQL 18 suites in `packages/workflow-kit/test/postgres-runner.pg.test.ts`, `packages/pg-scope/test/pg-scope.pg.test.ts`, `packages/pg-scope/test/privileges.test.ts`, `packages/pg-scope/test/privileges-extra.test.ts`, and `packages/pg-scope/test/privileges-coverage.test.ts` (run automatically in CI against `postgres:18`). The privilege suite also accepts `PG_SCOPE_TEST_DATABASE_URL` and creates disposable databases and roles, so the fixture administrator needs the required privileges.
- Apache-2.0. See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md), [LICENSE](LICENSE), and [NOTICE](NOTICE).

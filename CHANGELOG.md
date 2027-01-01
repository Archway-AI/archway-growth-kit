# Changelog

All notable changes to `@archwayai/host-kit`, `@archwayai/config-kit`, `@archwayai/console-kit`, `@archwayai/workflow-kit`, `@archwayai/sender-port`, `@archwayai/shadow-sink`, `@archwayai/migration-kit`, `@archwayai/block-ast`, `@archwayai/app-cli`, and `@archwayai/pg-scope` are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and all packages adhere to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- `@archwayai/app-cli`: bumped to `0.1.1` and replaced the `<shadow-org-uuid>` shell redirection placeholder in `packages/app-cli/README.md` and starter docs with valid shell syntax (`"$SHADOW_ORG_ID"`).
- `@archwayai/host-kit`: the Shopify shell no longer requests `write_discounts` when a store turns on Reviews, which cannot create discount codes. Convert still requests it, so the app manifest is unchanged.
- CI: wired a `postgres:18` service container with `DATABASE_URL` into `.github/workflows/ci.yml` so `@archwayai/workflow-kit`'s real PostgreSQL 18 `SKIP LOCKED` / `READ COMMITTED` concurrency suite (`packages/workflow-kit/test/postgres-runner.pg.test.ts`) runs on every pull request and `main` push across Node 24 and Node 26.

## [0.1.0] - 2026-12-31 (`@archwayai/app-cli`)

### Added

- Initial public Apache-2.0 release of `@archwayai/app-cli` on npm (`archway-app` CLI and `@archwayai/app-cli/{manifest,starters,dev-sync,cli}`). Includes `init`, `validate` for schema, byte cap, and SHA-256 artifact digest checks, `plan` for multi-host install planning, `dev` for live-sync to Shadow Commerce and Estate hosts behind a Shadow safety fence, and three starter repos under `examples/app-starters/` (`function`, `webhook`, and `console-studio`).

## [0.1.0] - 2026-12-31 (`@archwayai/block-ast`)

### Added

- Initial public Apache-2.0 release of `@archwayai/block-ast` on npm (`@archwayai/block-ast/{schema,patch,lint,signifiers,compilers,mcp}`). Provides Draft 2020-12 JSON Schemas and strict runtime validators for `archway-brand-kit/1`, `archway-component-manifest/1`, `archway-page-block/1`, `archway-email-block/1`, and `archway-ast-patch/1`. Includes immutable surgical AST patching with integer and opaque CAS, orthogonal lock enforcement (`locked`, `copy_only`, and `style_locked`), and anti-laundering transition validators. Also ships deterministic WCAG 2.1, `showIf`, editorial MDX, Gmail clipping, Liquid sandbox, and XSS, secret, and PII preflight linting, escaped DOM and email signifiers, Shopify OS 2.0 `type: "apps"`, App Proxy, and Brand Kit CSS compilers, and unified 7-tool MCP and skills contracts.

## [0.1.0] - 2026-12-31 (`@archwayai/pg-scope`)

### Added

- `@archwayai/pg-scope`: initial public Apache-2.0 release on npm (`@archwayai/pg-scope/{constants,validate,scoper,sql,schema-normalizer,conformance,privileges}`). Includes canonical Archway GUC constants, strict lowercase UUID, text org, GUC, and SQL identifier validators, and a transaction-local `AsyncLocalStorage` scoper (`createPgScope`, `runDetachedFromScope`) with explicit savepoint nesting rules, dual-GUC writing, unconditional empty-GUC savepoint restoration, and pool poisoning guards on a minimal `PgPoolLike` and `PgClientLike` interface. Also ships fail-closed PG18 `STABLE SECURITY INVOKER PARALLEL RESTRICTED` scope helper, DB-role-authorized `archway_is_system_scope()`, forced RLS, and least-privilege role SQL builders, a deterministic PG18 `pg_dump --schema-only` normalizer (`normalizePg18SchemaDump`) that strips volatile banners, `\restrict` and `\unrestrict` tokens, and cross-minor `pg_attver` lines, a live PG18 catalog and behavioral conformance gate (`verifyPgContractGate`), a PG18 privilege and ownership manifest (`capturePrivilegeManifest`, `formatPrivilegeManifest`, `diffPrivilegeManifests`, `assertPrivilegePosture`), and the Rust scoping guide (`docs/rust-scoping.md`).

## [0.2.1] - 2026-12-31 (`@archwayai/console-kit`)

### Changed

- `@archwayai/console-kit/sign-in`: upgraded sign-in refusal and sign-out HTML pages to native Archway New v3 light (Warm Stone `#f8f7f5`) and dark (Obsidian `#09090b`) styling with `data-ds-surface="app"`, Instrument Sans typography, the Archway emblem mark, styled action buttons, strict security headers, and full HTML escaping across titles, messages, hrefs, and link labels. Exported `renderConsoleSignInPage` (and `ConsoleSignInPageOptions`) so apps can render custom sign-in refusal pages with the same card and fail-closed link validation instead of regex-rewriting kit HTML.

## [0.2.0] - 2026-12-26 (`@archwayai/config-kit`)

### Added

- `@archwayai/config-kit`: added canonical `archway.config-adapter.v1` contract (`@archwayai/config-kit/adapter`, also re-exported from `@archwayai/config-kit`) defining `ConfigAdapter`, `TenantContext`, `ConfigPrincipal`, `ConfigPlanEnvelope`, `ApplyResult`, secret-scrubbing `ConfigAdapterError`, and pure fail-closed precondition guards (`assertPlanPreconditions`, `assertValidTenantContext`, `assertConfigSchemaAndVersion`, `assertNoAdapterSecrets`, `assertRevisionMatches`), plus a runner-agnostic conformance harness (`@archwayai/config-kit/conformance`, `runConfigAdapterConformanceSuite`) enforcing all 9 mandatory config-as-code invariants across `vitest`, `node:test`, and standalone scripts.

## [0.1.0] - 2026-12-23 (`@archwayai/migration-kit`)

### Added

- `@archwayai/migration-kit`: new zero-dependency Apache-2.0 universal Two-Speed Migration backfill kit (`archway.migration.v1`) providing strict Draft 2020-12 TypeScript types and runtime validation (`validateMigrationRecord`, `isMigrationRecordV1`) for all six canonical entities (`order`, `customer`, `event`, `subscription`, `ticket`, `review`), buffered and streaming UTF-8 NDJSON parsers (`parseMigrationNdjson`, `parseMigrationNdjsonStream`), deterministic canonical idempotency keys (`canonicalMigrationKey`, `canonicalMigrationMessageId`), UTC warehouse timestamp parsing and monotonic watermark conflict resolution (`parseMigrationTimestampMs`, `shouldApplyByWatermark`), and a fail-closed chunked NDJSON HTTP batch loader (`loadCanonicalNdjsonToEndpoint`) with the `archway-migration-load` CLI (`--dry-run`, `--token-env`, `--batch-size`, `--version --json`).

## [0.1.0] - 2026-12-23 (`@archwayai/shadow-sink`)

### Added

- `@archwayai/shadow-sink`: new zero-dependency Apache-2.0 shadow-soak capture server (`createShadowSinkServer`, `archway-shadow-sink` CLI), `MemoryShadowSinkStore`, Postgres-compatible `PostgresShadowSinkStore` (`QueryExecutor` + `sql/0001_shadow_sink_events.sql`), drop-in Resend/SES/Twilio/Meta/Shopify-mutation/webhook capture endpoints with sensitive-header scrubbing and timing-safe admin auth, and a strictly HTML-escaped Shadow Outbox Inspector (`SHADOW SOAK — ZERO LIVE ACTIONS`).

## [0.3.0] - 2026-12-23 (`@archwayai/sender-port`)

### Added

- `@archwayai/sender-port`: added production-safe `WebhookSinkMailProvider` (and `MailProvider` type alias) forwarding single and batched emails to an HTTP shadow sink with `Idempotency-Key` and zero in-memory retention.

## [0.3.0] - 2026-12-23 (`@archwayai/host-kit`)

### Added

- `@archwayai/host-kit`: added fail-closed GraphQL operation classifier (`isGraphqlMutation`, `classifyGraphqlOperation`), `resolveShadowMutationsFromEnv(env)`, and `shadowMutations` interception fencing on `createFetchRouter` and `adminGraphql` so read queries reach upstream normally while mutations, subscriptions, and ambiguous/malformed documents are intercepted and forwarded to `/shopify-mutation`.

## [0.2.0] - 2026-12-23 (`@archwayai/console-kit`)

### Added

- `@archwayai/console-kit`: added backwards-compatible optional `isShadow?: boolean` on `ConsoleFrameStore` in `archway.console-frame.v1` (`validateConsoleFrame`).

## [0.1.0] - 2026-12-23 (`@archwayai/config-kit`)

### Added

- `@archwayai/config-kit`: initial zero-dependency Estate Config-as-Code v1 primitives (`@archwayai/config-kit/{envelope,secrets,plan,agent-pack,cli}`): RFC 8785 canonical JSON hashing, portable config envelopes, `$secretRef` guards, deterministic diff/plan/receipt contracts, default-deny permission audits, checksum-pinned `archway.agent-pack.v1` verification, and agent-native CLI envelopes.
- `@archwayai/config-kit`: added zero-dependency multi-app Brand Stack orchestrator (`@archwayai/config-kit/stack`, `archway.stack.v1`) and injectable CLI (`@archwayai/config-kit/stack-cli`, `archway-stack` bin) supporting `validate`, `export`, `diff`, `drift`, `apply`, and `pack verify` across `rest_v1`, `connect_rpc_v1`, and `local_file_v1` adapters with `none`, `bearer`, `reviews_s2s_hmac`, and `connect_hmac_v1` auth signers, declarative cross-app checks (`equals`, `present`, `subset_of`, `host_consistent`), deterministic `stack_plan_hash` fencing, per-app derived idempotency keys (`<key>:<app>`), fail-stop apply with rollback snapshot collection, opt-in `compat: "estate-v1"` agent-pack manifest verification, and a 7-app clean-room example under `examples/brand-stack/`.

## [0.1.1] - 2026-12-22 (`@archwayai/console-kit`)

### Changed

- First release built and published by GitHub Actions, so npm shows its provenance. The code is the same as 0.1.0.

## [0.1.0] - 2026-12-22 (`@archwayai/console-kit`)

### Added

- `@archwayai/console-kit`: added one server-side Console sign-in (`@archwayai/console-kit/sign-in`, `createConsoleSignIn`) with authorization code and PKCE, a sealed session cookie, key rotation and same-origin sign-out, and `fetchConsoleFrame` (`@archwayai/console-kit/frame-client`) for the data behind an app's frame.
- `@archwayai/console-kit`: added the shared Console contracts (`@archwayai/console-kit/{frame,attention,agent-action}`): `validateConsoleFrame` for `archway.console-frame.v1`, `parseAttentionReport` and `summarizeAttention` for `archway.console-attention.v1`, and `validateAgentAction` for `archway.console-agent-action.v1`.
- `@archwayai/console-kit`: initial zero-dependency Archway Console App Plug-In Standard (`archway.console-app.v1`) package (`@archwayai/console-kit/{manifest,oidc,s2s,http,testing}`): static manifest validator with server-side allowlist enforcement, hardened RS256-only JWKS & OIDC JWT verifier with DNS-pinned SSRF protection and single-store tenant binding (`403 store_selection_required`), canonical S2S HMAC-SHA256 signer/verifier, HTTP cache and timeout hygiene helpers, and a reusable conformance test harness. Added `console-kit` to `.github/workflows/release.yml` and enforced workflow release coverage in `scripts/pack-check.mjs`.

## [0.2.2] - 2026-12-21 (`@archwayai/host-kit`)

### Fixed

- `@archwayai/host-kit/shopify-shell`: included `checkout_ui` in `GROWTH_KIT_SHOPIFY_MODULES.convert.requiresExtensions` to match Convert's verified Checkout UI extension in the flagship Shopify app. Convert scopes are unchanged (`read_discounts`, `write_discounts`), and `flagship_public_v1` still excludes `write_orders` and protected subscription scopes.

## [0.2.1] - 2026-12-21 (`@archwayai/host-kit`)

### Fixed

- `@archwayai/host-kit/shopify-shell`: replaced placeholder `read_metaobjects`/`write_metaobjects` scopes on `GROWTH_KIT_SHOPIFY_MODULES.reviews` with the live-verified Shopify Reviews scopes (`read_orders`, `read_customers`, `read_fulfillments`, `write_products`, `write_discounts`), marked `requiresProtectedCustomerData: true`, and included `checkout_ui` in `requiresExtensions`.

## [0.2.0] - 2026-12-20 (`@archwayai/host-kit`)

### Added

- `@archwayai/host-kit/shopify-shell`: modular Shopify App Shell primitives (`GROWTH_KIT_SHOPIFY_MODULES`, `resolveShopifyAppScopes`, `planModuleActivation`, `resolveShellNavigation`, `renderShopifyAccessScopesToml`) supporting Flagship + Wedge distribution (`flagship_public_v1`, `custom_pilot`, `subscriptions_standalone`, `helpdesk_standalone`), minimal base `scopes` vs dormant `optional_scopes` via Shopify Managed Installs (`use_legacy_install_flow = false`), App Bridge `shopify.scopes.request(...)` runtime scope planning with `AuthScopes` write-implies-read semantics, fail-closed blocking of protected subscription scopes on `flagship_public_v1`, and enabled-module App Bridge navigation filtering.
- `@archwayai/host-kit/{custody,console-oidc,console-browser,token-broker,testing}`: secret-manager token custody backends (`EncryptedFileSecretManagerBackend`, `HttpSecretManagerBackend`, `InMemorySecretManagerBackend`), `SecretManagerTokenCustody` with ETag + CAS, `CrossProcessTokenRefresher`, standalone Console OIDC JWKS verifier (`RS256`, `ES256`, `EdDSA`), browser WebCrypto `S256` PKCE client, private worker `/internal/token-broker/lease` handler, and `createLoopbackOidcIdp` testing helper.

## [0.2.0] - 2026-12-17 (`@archwayai/sender-port`)

### Added

- `@archwayai/sender-port`: backward-compatible `UnifiedSenderService.sendBatch(requests, options?)` (optional `SenderPort.sendBatch?`) returning positional `SendBatchItemOutcome`s, plus optional batch primitives `SuppressionStore.getMany?`, `TenantDeliverabilityStore.recordSentMany?`, `MailProviderDispatch.sendBatch?` (`MailProviderBatchItemResult`), the `onEventBatch` constructor option, and `SendIdempotencyStore.runBatch?` (`SendIdempotencyBatchContext`, `SendDispatchIntent`, `SendDispatchClaim`, `SendIdempotencyResultEntry`, `SendIdempotencyBookkeepingEntry`, and the optional context method `recordDispatchOutcomesBatch`). `SendDispatchIntent` carries optional `tenantKey` and `fromEmail` join keys. `sendBatch` reads each request once into a frozen copy at the start of the call, keeping declared metadata keys inherited through prototype getters plus `preferenceUrl` and `baseReceiptRef`. An item whose clock reading is out of the `Date` range fails before its claim, and a post-acceptance failure fails only its own item. With a compatible `runBatch`, events publish with one `onEventBatch` call per workspace, after that workspace's post-send suppression read; the `runOnce`-only fallback publishes each event in its own singleton call. An all-sent batch writes receipts through `recordDispatchOutcomesBatch` when the store implements it, otherwise through `recordResultBatch`. A throwing provider response slot or suppression map lookup fails only its own item, and a failed read fails only the items it covered. `providerConcurrency` is shared across providers. Overridden `checkMailability`, `InMemorySuppressionStore.get`, `InMemoryTenantDeliverabilityStore.recordSent`, and `InMemorySendIdempotencyStore.runOnce` stay authoritative on the batch path. The README documents the SQL store contract for `runBatch` and counts TypeScript method calls per batch, not SQL statements. The in-memory stores and `CaptureMailProvider` implement every batch method except the optional `recordDispatchOutcomesBatch`, which `InMemorySendIdempotencyStore` does not implement. Single-item `send()` derives the recipient hash only after the mailability check passes, and rejects a clock reading out of the `Date` range before its claim instead of after provider acceptance. Existing required methods are unchanged, and `send()` behavior is otherwise unchanged.

## [0.1.1] - 2026-12-14 (`@archwayai/sender-port`)

### Changed

- Aligned `CanonicalMessagingEvent` emissions with `archway.event.v1` consent semantics (`CanonicalConsentScope` / `CanonicalEventConsent`): marketing and review-request sends emit `consent: { scope: "marketing" }` (preserved across `reconcileUnknown(..., { action: "mark_sent" })`), transactional and support sends omit `consent` by default unless an explicit `consentScope` is supplied, and marketing-withdrawal suppressions (`unsubscribe`, `spam_complaint`, `manual_suppressed`) and spam complaints emit `consent: { scope: "analytics" }` so downstream consent gates preserve `identity.user_id` for marketing withdrawal cancellation while keeping analytics/service destinations active.
- Replaced random UUID suppression event IDs with deterministic SHA-256 digests (`msg_sup_<32hex>`) keyed on `(workspaceId, reason, source, emailHmac[, idempotencyKey])`, and exported `RecordSuppressionParams` with backward-compatible optional `profileId`, `occurredAt`, `idempotencyKey`, and `consentScope`.

### Fixed

- Hardened `erased_tombstone` handling to fail closed (`identity.user_id: null`, `consent: { scope: "denied" }`) across later suppressions, feedback webhooks, concurrent mid-flight erasure races, and pending-event retries (persisting original `recipientEmailHmac` across idempotency and reconciliation records and committing accepted deliveries before fallible post-send suppression reads).
- Added a cross-spec conformance suite against `@archwayai/connections-spec@^0.2.0` (root `devDependencies` only; `@archwayai/sender-port` remains zero-runtime-dependency pure TypeScript/ESM).

## [0.1.0] - 2026-12-13

### Added

- Initial public Apache-2.0 release of `@archwayai/host-kit@0.1.0`, `@archwayai/workflow-kit@0.1.0`, and `@archwayai/sender-port@0.1.0` on `npmjs.org`.
- `@archwayai/host-kit`: Shopify and Archway Commerce host adapters, OAuth state & refresh custody, webhook signature/replay verification, privacy & lifecycle routing, tenant key helpers, table-driven state machines, and reusable test fixtures.
- `@archwayai/workflow-kit`: Dual-runtime durable workflow orchestration (`PostgresWorkflowRunner` using Postgres 18 `SKIP LOCKED` + `TemporalWorkflowPort` config seam), IDs-only PII payload guard, and non-retried interrupted side-effect safety.
- `@archwayai/sender-port`: Zero-dependency mail delivery port, HMAC-SHA256 suppression tombstones surviving PII erasure, RFC 8058 one-click unsubscribe headers, per-shop deliverability circuit breaker, and Resend Standard Webhooks / AWS SES v2 feedback parsers.
- Compiled ESM `dist/` + `.d.ts` builds, `pack:check` verification, Node 24 LTS + Node 26 CI matrix, and OIDC-ready release workflow.

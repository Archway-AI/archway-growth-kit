# Contributing to Archway Growth Kit

This workspace holds ten Apache-2.0 release packages:

- `@archwayai/pg-scope`
- `@archwayai/sender-port`
- `@archwayai/workflow-kit`
- `@archwayai/migration-kit`
- `@archwayai/config-kit`
- `@archwayai/shadow-sink`
- `@archwayai/host-kit`
- `@archwayai/console-kit`
- `@archwayai/block-ast`
- `@archwayai/app-cli`

The [entity selection experiment](packages/entity-kit/README.md) is a separate private workspace package. It participates in build, type checking, lint and tests. It is outside the release workflow and tarball checks.

## Prerequisites

- Node.js `>= 24.11.0` (LTS)
- `pnpm` `10.x`
- PostgreSQL 18 (optional locally, required to run the real database suites in `@archwayai/workflow-kit` and `@archwayai/pg-scope`)

## Local verification

Run these commands from the repository root:

```bash
pnpm install --frozen-lockfile --ignore-scripts
pnpm verify
```

`pnpm verify` runs `build` (`dist/` and `.d.ts`), `typecheck`, `lint` (`oxlint` and `prettier --check .`), `test` (`vitest`), and `pack:check` (tarball contents, hygiene checks, executable CLI envelopes, and ESM dist smoke imports).

To run the real PostgreSQL 18 test suites locally, export `DATABASE_URL` pointing to a PostgreSQL 18 database before running `pnpm test`. The privilege manifest tests in `@archwayai/pg-scope` also accept `PG_SCOPE_TEST_DATABASE_URL` and require role and database creation privileges.

## Pull requests

- Sign commits off under the Developer Certificate of Origin (`git commit -s`).
- Keep zero-dependency packages (`@archwayai/pg-scope`, `@archwayai/sender-port`, `@archwayai/migration-kit`, `@archwayai/config-kit`, `@archwayai/shadow-sink`, `@archwayai/console-kit`, `@archwayai/block-ast`, and `@archwayai/app-cli`) free of third-party runtime dependencies.
- Keep `@archwayai/pg-scope` transaction-local scoping (`set_config(..., true)`), fail-closed nesting rules, and pool poisoning guards intact.
- Keep `@archwayai/host-kit` source boundaries intact (no environment reads, no console logging, single `web-api` runtime adapter, and no token leakage outside custody).
- Keep `@archwayai/workflow-kit` IDs-only payload guards and non-retried interrupted side-effect semantics intact.
- Keep `@archwayai/sender-port` RFC 8058 unsubscribe, deliverability circuit breaker, and HMAC suppression tombstone invariants intact.
- Keep `@archwayai/console-kit`, `@archwayai/config-kit`, `@archwayai/migration-kit`, `@archwayai/shadow-sink`, `@archwayai/block-ast`, and `@archwayai/app-cli` fail-closed validation, secret-scrubbing, and conformance suites passing.
- Keep every CLI bin built with executable permissions (`0755`) and verified by `pnpm pack:check`.
- All contributions are licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

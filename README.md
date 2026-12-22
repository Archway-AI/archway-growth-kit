# archway-growth-kit

Shared Apache-2.0 packages for commerce and growth apps running on Shopify or Archway Commerce.

| Package                                                      | What it is                                                                                                                                                                                                                                                                                                                                |
| ------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`@archwayai/host-kit`](packages/host-kit/README.md)         | Host adapters (Shopify, Archway Commerce), OAuth, webhook receiver and privacy router, tenant keys, token custody port, state machines, and test fixtures.                                                                                                                                                                                |
| [`@archwayai/config-kit`](packages/config-kit/README.md)     | Zero-dependency Estate Config-as-Code v1 primitives: canonical JSON hashing, config envelopes, `$secretRef` guards, diff/plan/receipt contracts, default-deny permission audits, checksum-pinned agent-pack verification, and agent-native CLI envelopes.                                                                                 |
| [`@archwayai/console-kit`](packages/console-kit/README.md)   | Zero-dependency Archway Console App Plug-In Standard (`archway.console-app.v1`): manifest validation, hardened RS256 OIDC JWKS verification with DNS-pinned SSRF protection, single-store tenant binding, canonical S2S HMAC auth, HTTP hygiene, and conformance harness. Also the frame data, attention item and agent action contracts. |
| [`@archwayai/workflow-kit`](packages/workflow-kit/README.md) | Dual-runtime durable workflows (`PostgresWorkflowRunner` on Postgres 18 `SKIP LOCKED` for local/OSS `docker compose up`, plus `TemporalWorkflowPort` config seam).                                                                                                                                                                        |
| [`@archwayai/sender-port`](packages/sender-port/README.md)   | Zero-dependency mail foundation (HMAC-SHA256 suppressions, RFC 8058 one-click unsubscribe, deliverability circuit breaker, and Resend/SES feedback webhook parsers).                                                                                                                                                                      |

## Working here

- Node `>= 24.11.0`, `pnpm` `10.x`. Run `pnpm install --frozen-lockfile --ignore-scripts`, then `pnpm verify` (`build`, `typecheck`, `lint`, `test`, `pack:check`).
- Apache-2.0. See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [CHANGELOG.md](CHANGELOG.md).

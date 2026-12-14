# Changelog

All notable changes to `@archwayai/host-kit`, `@archwayai/workflow-kit`, and `@archwayai/sender-port` are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and all packages adhere to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-13

### Added

- Initial public Apache-2.0 release of `@archwayai/host-kit@0.1.0`, `@archwayai/workflow-kit@0.1.0`, and `@archwayai/sender-port@0.1.0` on `npmjs.org`.
- `@archwayai/host-kit`: Shopify and Archway Commerce host adapters, OAuth state & refresh custody, webhook signature/replay verification, privacy & lifecycle routing, tenant key helpers, table-driven state machines, and reusable test fixtures.
- `@archwayai/workflow-kit`: Dual-runtime durable workflow orchestration (`PostgresWorkflowRunner` using Postgres 18 `SKIP LOCKED` + `TemporalWorkflowPort` config seam), IDs-only PII payload guard, and non-retried interrupted side-effect safety.
- `@archwayai/sender-port`: Zero-dependency mail delivery port, HMAC-SHA256 suppression tombstones surviving PII erasure, RFC 8058 one-click unsubscribe headers, per-shop deliverability circuit breaker, and Resend Standard Webhooks / AWS SES v2 feedback parsers.
- Compiled ESM `dist/` + `.d.ts` builds, `pack:check` verification, Node 24 LTS + Node 26 CI matrix, and OIDC-ready release workflow.

# Contributing to Archway Growth Kit

Thank you for your interest in contributing to `@archwayai/host-kit`, `@archwayai/workflow-kit`, and `@archwayai/sender-port`!

## Prerequisites

- Node.js `>= 24.11.0` (LTS)
- `pnpm` `10.x`

## Local Verification

```bash
pnpm install --frozen-lockfile
pnpm verify
```

`pnpm verify` runs `typecheck`, `lint` (`oxlint` + `prettier --check .`), `build` (`dist/` + `.d.ts`), `test` (`vitest`), and `pack:check` (tarball contents, hygiene, and ESM dist smoke imports).

## Pull Requests

- Sign commits off under the Developer Certificate of Origin (`git commit -s`).
- Keep `@archwayai/host-kit` source boundaries intact (no environment reads, no console logging, single `web-api` runtime adapter, no token leakage outside custody).
- Keep `@archwayai/workflow-kit` IDs-only payload guards and non-retried interrupted side-effect semantics intact.
- Keep `@archwayai/sender-port` zero runtime dependencies and RFC 8058 / HMAC suppression invariants intact.
- All contributions are licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

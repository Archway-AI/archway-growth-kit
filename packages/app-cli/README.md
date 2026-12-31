# `@archwayai/app-cli`

Zero-dependency CLI and TypeScript SDK for building, validating, planning, and live-syncing `archway.app.v1` GitHub-repo apps across Archway Commerce, Archway Console, Convert, Campaigns, and Subscriptions.

## Commands

`@archwayai/app-cli` is currently workspace-only and not yet published to npm. Install dependencies and build it once from the `archway-growth-kit` repository root (`pnpm install --frozen-lockfile --ignore-scripts` and `pnpm --filter @archwayai/app-cli... build`), then run the compiled CLI with Node. Once `@archwayai/app-cli` is published to npm, `npx @archwayai/app-cli` will work directly without cloning this repository.

```bash
# Scaffold one of 3 turnkey GitHub-repo starters (function | webhook | console-studio)
node <path-to-archway-growth-kit>/packages/app-cli/dist/cli.js init ./my-app --template function --slug my-vip-discount

# Validate archway-app.json schema, artifact byte caps, and SHA-256 digests
node <path-to-archway-growth-kit>/packages/app-cli/dist/cli.js validate ./my-app
node <path-to-archway-growth-kit>/packages/app-cli/dist/cli.js validate ./my-app --fix-hashes

# Preview multi-host install plan (standalone Commerce or Console org)
node <path-to-archway-growth-kit>/packages/app-cli/dist/cli.js plan ./my-app --hosts commerce,convert,campaigns,subscriptions --console

# Live-sync local working tree edits to a Shadow Commerce store + Estate Shadow hosts
ARCHWAY_ADMIN_TOKEN=... node <path-to-archway-growth-kit>/packages/app-cli/dist/cli.js dev ./my-app \
  --target https://commerce-stg.example.com \
  --org-id <shadow-org-uuid> \
  --convert-url https://convert-stg.example.com \
  --campaigns-url https://campaigns-stg.example.com \
  --subscriptions-url https://subscriptions-stg.example.com
```

## Shadow Safety Fence

`archway-app dev` refuses to sync against non-Shadow live stores by default. It verifies the target store's Shadow status before running `inspect-source`, `install-source`, or `upgrade-source`.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.

# VIP Tier Discount

Zero-host `archway.app.v1` GitHub-repo app for Archway Commerce (no server required).

## Included

- `archway-app.json`: SHA-pinned `archway.app.v1` manifest
- `dist/discount.wasm` + `functions/input.graphql`: WASI discount function (`cart.lines.discounts.generate.run`)
- `blocks/vip-callout.json`: Checkout callout block
- `pixels/vip-pixel.js`: Sandboxed checkout pixel
- `$app:starter-vip-discount` customer `vip_tier` metafield definition

## Local validation and Shadow sync

`@archwayai/app-cli` is workspace-only until published to npm. Build it once from the `archway-growth-kit` repository root (`pnpm --filter @archwayai/app-cli... build`), then run the compiled CLI from this directory. Once published to npm, `npx @archwayai/app-cli` will work directly.

```bash
node <path-to-archway-growth-kit>/packages/app-cli/dist/cli.js validate .
node <path-to-archway-growth-kit>/packages/app-cli/dist/cli.js dev . --target http://127.0.0.1:4318 --org-id <shadow-org-uuid>
```

## Install in Production

Push this repository to GitHub and paste `<owner>/<repo>@v1.0.0` into **Settings -> Apps -> Install from GitHub** in Archway Commerce or Archway Console.

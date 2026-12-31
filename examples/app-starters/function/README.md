# VIP Tier Discount

Zero-host `archway.app.v1` GitHub-repo app for Archway Commerce (no server required).

## Included

- `archway-app.json`, the SHA-pinned `archway.app.v1` manifest
- `dist/discount.wasm` and `functions/input.graphql`, the WASI discount function (`cart.lines.discounts.generate.run`)
- `blocks/vip-callout.json`, the checkout callout block
- `pixels/vip-pixel.js`, the sandboxed checkout pixel
- `$app:starter-vip-discount` customer `vip_tier` metafield definition

## Local validation and Shadow sync

```bash
npx @archwayai/app-cli validate .
npx @archwayai/app-cli dev . --target http://127.0.0.1:4318 --org-id <shadow-org-uuid>
```

## Install in production

Push this repository to GitHub and paste `<owner>/<repo>@v1.0.0` into **Settings**, **Apps**, **Install from GitHub** in Archway Commerce or Archway Console.

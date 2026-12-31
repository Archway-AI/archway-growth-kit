# Order Sync & Campaigns Bridge

HMAC-SHA256 verified webhook receiver + optional Convert & Campaigns extensions using `archway.app.v1`.

## Quick start

`@archwayai/app-cli` is workspace-only until published to npm. Build it once from the `archway-growth-kit` repository root (`pnpm --filter @archwayai/app-cli... build`), then run the compiled CLI from this directory. Once published to npm, `npx @archwayai/app-cli` will work directly.

```bash
node <path-to-archway-growth-kit>/packages/app-cli/dist/cli.js validate .
node <path-to-archway-growth-kit>/packages/app-cli/dist/cli.js plan . --hosts commerce,convert,campaigns --console
```

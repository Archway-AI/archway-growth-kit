# Loyalty Console Studio

Console-wide `archway.app.v1` Studio app with PKCE OIDC SSO, shared Archway Console frame (`/api/apps/v1/frame`), optional Subscriptions portal link extension, and an Agent Skill.

## Quick start

`@archwayai/app-cli` is workspace-only until published to npm. Build it once from the `archway-growth-kit` repository root (`pnpm --filter @archwayai/app-cli... build`), then run the compiled CLI from this directory. Once published to npm, `npx @archwayai/app-cli` will work directly.

```bash
node <path-to-archway-growth-kit>/packages/app-cli/dist/cli.js validate .
node <path-to-archway-growth-kit>/packages/app-cli/dist/cli.js plan . --hosts subscriptions --console
```

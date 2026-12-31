# Archway app starters (`archway.app.v1`)

Three GitHub-repo starter templates ready to push to GitHub and install from **Settings**, **Apps**, **Install from GitHub** in Archway Commerce or Archway Console with no marketplace submission.

| Starter            | Directory         | Architecture                                                                                                                                     | Estate targets                                             |
| ------------------ | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------- |
| Zero-Host Function | `function/`       | Pure GitHub repo with a WASI `.wasm` discount function, checkout callout block, custom pixel, and `$app:` metafield (no server to host)          | `extends.commerce`                                         |
| OAuth and Webhooks | `webhook/`        | HMAC-SHA256 verified webhook receiver, GDPR compliance handlers, Convert thank-you block, and Campaigns draft flow fragments                     | `extends.commerce`, `extends.convert`, `extends.campaigns` |
| Console Studio     | `console-studio/` | Console-wide Studio app with PKCE OIDC SSO, shared `/api/apps/v1/frame` shell, Subscriptions portal link extension, and Agent Skill (`SKILL.md`) | `console`, `extends.subscriptions`, `extends.agent`        |

## Scaffold and develop locally

`@archwayai/app-cli` is currently workspace-only and not yet published to npm. Build it once from the repository root and run the compiled CLI directly. Once `@archwayai/app-cli` is published to npm, `npx @archwayai/app-cli` will work without cloning this repository.

```bash
# Install dependencies and build @archwayai/app-cli from the repository root
pnpm install --frozen-lockfile --ignore-scripts
pnpm --filter @archwayai/app-cli... build

# Scaffold a starter into a new directory
node packages/app-cli/dist/cli.js init ./my-app --template function --slug my-vip-discount

# Validate manifest and artifact SHA-256 digests
node packages/app-cli/dist/cli.js validate ./my-app

# Live-sync edits to a Shadow store
ARCHWAY_ADMIN_TOKEN=... node packages/app-cli/dist/cli.js dev ./my-app \
  --target https://commerce-stg.example.com \
  --org-id <shadow-org-uuid>
```

# Archway app starters (`archway.app.v1`)

Three GitHub-repo starter templates ready to push to GitHub and install from **Settings**, **Apps**, **Install from GitHub** in Archway Commerce or Archway Console with no marketplace submission.

| Starter            | Directory         | Architecture                                                                                                                                     | Estate targets                                             |
| ------------------ | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------- |
| Zero-Host Function | `function/`       | Pure GitHub repo with a WASI `.wasm` discount function, checkout callout block, custom pixel, and `$app:` metafield (no server to host)          | `extends.commerce`                                         |
| OAuth and Webhooks | `webhook/`        | HMAC-SHA256 verified webhook receiver, GDPR compliance handlers, Convert thank-you block, and Campaigns draft flow fragments                     | `extends.commerce`, `extends.convert`, `extends.campaigns` |
| Console Studio     | `console-studio/` | Console-wide Studio app with PKCE OIDC SSO, shared `/api/apps/v1/frame` shell, Subscriptions portal link extension, and Agent Skill (`SKILL.md`) | `console`, `extends.subscriptions`, `extends.agent`        |

## Scaffold and develop locally

```bash
# Scaffold a starter into a new directory
npx @archwayai/app-cli init ./my-app --template function --slug my-vip-discount

# Validate manifest and artifact SHA-256 digests
npx @archwayai/app-cli validate ./my-app

# Live-sync edits to a Shadow store
ARCHWAY_ADMIN_TOKEN=... npx @archwayai/app-cli dev ./my-app \
  --target https://commerce-stg.example.com \
  --org-id <shadow-org-uuid>
```

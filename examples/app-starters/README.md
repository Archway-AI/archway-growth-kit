# Archway App Starters (`archway.app.v1`)

Three turnkey GitHub-repo starter templates ready to push to GitHub and install directly from **Settings -> Apps -> Install from GitHub** in Archway Commerce or Archway Console (no marketplace submission required).

| Starter                | Directory         | Architecture                                                                                                                                     | Estate Targets                                             |
| ---------------------- | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------- |
| **Zero-Host Function** | `function/`       | Pure GitHub repo — WASI `.wasm` discount function + checkout callout block + custom pixel + `$app:` metafield (zero servers to host)             | `extends.commerce`                                         |
| **OAuth & Webhooks**   | `webhook/`        | HMAC-SHA256 verified webhook receiver + GDPR compliance handlers + Convert thank-you block & Campaigns draft flow fragments                      | `extends.commerce`, `extends.convert`, `extends.campaigns` |
| **Console Studio**     | `console-studio/` | Console-wide Studio app with PKCE OIDC SSO, shared `/api/apps/v1/frame` shell, Subscriptions portal link extension, and Agent Skill (`SKILL.md`) | `console`, `extends.subscriptions`, `extends.agent`        |

## Scaffold & Develop Locally

```bash
# Scaffold any starter into a new directory
npx @archwayai/app-cli init ./my-app --template function --slug my-vip-discount

# Validate manifest + artifact SHA-256 digests
npx @archwayai/app-cli validate ./my-app

# Live-sync edits to a Shadow store
ARCHWAY_ADMIN_TOKEN=... npx @archwayai/app-cli dev ./my-app \
  --target https://commerce-stg.example.com \
  --org-id <shadow-org-uuid>
```

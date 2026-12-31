# `@archwayai/app-cli`

Zero-dependency CLI and TypeScript SDK for building, validating, planning, and live-syncing `archway.app.v1` GitHub-repo apps across Archway Commerce, Archway Console, Convert, Campaigns, and Subscriptions.

## Commands

```bash
# Scaffold one of three GitHub-repo starters (function | webhook | console-studio)
npx @archwayai/app-cli init ./my-app --template function --slug my-vip-discount

# Validate archway-app.json schema, artifact byte caps, and SHA-256 digests
npx @archwayai/app-cli validate ./my-app
npx @archwayai/app-cli validate ./my-app --fix-hashes

# Preview multi-host install plan (standalone Commerce or Console org)
npx @archwayai/app-cli plan ./my-app --hosts commerce,convert,campaigns,subscriptions --console

# Live-sync local working tree edits to a Shadow Commerce store and Estate Shadow hosts
ARCHWAY_ADMIN_TOKEN=... npx @archwayai/app-cli dev ./my-app \
  --target https://commerce-stg.example.com \
  --org-id <shadow-org-uuid> \
  --convert-url https://convert-stg.example.com \
  --campaigns-url https://campaigns-stg.example.com \
  --subscriptions-url https://subscriptions-stg.example.com
```

## Shadow safety fence

`archway-app dev` refuses to sync against non-Shadow live stores by default. It verifies the target store's Shadow status before running `inspect-source`, `install-source`, or `upgrade-source`.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.

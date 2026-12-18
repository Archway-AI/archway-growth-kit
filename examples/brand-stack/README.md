# Northwind Goods Brand Stack Example (`archway.stack.v1`)

A clean-room, multi-app brand Git repository demonstrating one declarative config repository spanning all seven shipped Archway Estate Config-as-Code v1 apps (`connect`, `pixel`, `connections`, `subscriptions`, `campaigns`, `reviews`, and `content`).

## Structure

- [`archway.stack.json`](archway.stack.json): Root brand stack manifest declaring app configs, `staging` overlays, transport adapters (`rest_v1`, `connect_rpc_v1`, `local_file_v1`), environment-referenced credentials (zero raw secrets), deterministic `apply_order`, and five cross-app consistency checks.
- `<app>/config.json`: Canonical `archway.<app>.config.v1` base config with deterministic `content_sha256`.
- `<app>/overlays/staging.json`: Minimal environment overlay merged client-side by `archway-stack` before sending to any app API.

## Commands

```bash
# Offline validation, secret scan, overlay merge, and cross-app checks
archway-stack validate examples/brand-stack/archway.stack.json --env staging --json

# Multi-app drift check (exit 0 clean, exit 2 drift)
archway-stack drift examples/brand-stack/archway.stack.json --env staging --json

# Dry-run apply preview (default)
archway-stack apply examples/brand-stack/archway.stack.json --env staging --json

# Live fail-stop multi-app apply with stack plan hash + derived per-app idempotency keys
ARCHWAY_STACK_ALLOW_MUTATIONS=1 archway-stack apply examples/brand-stack/archway.stack.json \
  --env staging --confirm --stack-plan-hash <sha256:...> --idempotency-key deploy-2026-12-18 --json
```

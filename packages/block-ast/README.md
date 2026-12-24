# @archwayai/block-ast

Zero-dependency Apache-2.0 primitives for the Unified Archway Component & Patch System across Shopify OS 2.0, Archway Commerce, and Campaigns email templates.

## Subpath exports

- **`@archwayai/block-ast`** — re-exports all public schemas, validators, patch engine, preflight linter, DOM/email signifiers, compilers, and unified MCP tool definitions.
- **`@archwayai/block-ast/schema`** — strict runtime validators and TypeScript types for `archway-brand-kit/1`, `archway-component-manifest/1` (plus starter manifests for `shopify_os2`, `archway_commerce_react`, and `campaigns_email`), `archway-page-block/1`, backward-compatible `archway-email-block/1`, `ShowIfPredicate`, `NodeLockPolicy`, `UniversalRef`, URL/hex/font/identifier guards, and secret/PII/XSS scanners.
- **`@archwayai/block-ast/patch`** — pure, immutable surgical AST patch engine (`archway-ast-patch/1`) with optimistic concurrency (`expectedRevision`), `NodeLockPolicy` enforcement (`locked`, `copy_only`, `style_locked`), prototype-pollution rejection, structured diffs, and deterministic canonical SHA-256 hashes.
- **`@archwayai/block-ast/lint`** — deterministic preflight linter (`lintPageDocument`, `lintEmailDocument`), static `showIf` contradiction detector (`predicatesContradict`), exact WCAG 2.1 relative luminance contrast checker (`contrastRatio`), manifest prop schema enforcement, accessibility checks (image `alt`, single `<h1>`), Liquid sandbox rules, Gmail 102 KiB clipping band guard, and secret/PII scanning.
- **`@archwayai/block-ast/signifiers`** — strictly escaped `data-archway-*` DOM attribute builders (`pageSectionAttributes`, `pageBlockAttributes`), safe HTML comment markers (`emailSectionComment`, `emailBlockComment`), and round-trip parser (`parseSignifierAttributes`).
- **`@archwayai/block-ast/compilers`** — zero-framework compilers for Shopify OS 2.0 JSON templates (`compileShopifyOs2Template`), zero-`write_themes` Shopify App Proxy/App Block render payloads (`compileShopifyAppProxyPayload`), and scoped Brand Kit CSS custom properties (`compileBrandKitCss`).
- **`@archwayai/block-ast/mcp`** — strict tool definitions, safety annotations, `UNTRUSTED_DATA_NOTICE`, and argument validators for the 6 unified MCP tools (`archway_manifest_get`, `archway_document_get`, `archway_document_patch_dry_run`, `archway_document_patch_apply`, `archway_document_publish`, `archway_universal_module_list`).

## Checked-in Draft 2020-12 JSON Schemas

- `contracts/archway-brand-kit-v1.schema.json`
- `contracts/archway-component-manifest-v1.schema.json`
- `contracts/archway-page-block-v1.schema.json`
- `contracts/archway-ast-patch-v1.schema.json`

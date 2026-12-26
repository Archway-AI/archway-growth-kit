# @archwayai/config-kit

Zero-runtime-dependency Apache-2.0 primitives for the Archway Estate Config-as-Code v1 and Agent Pack standard. Uses only Node.js built-ins (`node:crypto`, `node:fs`, `node:path`).

## Parts

| Import                              | What it holds                                                                                                                                                                                                                         |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@archwayai/config-kit`             | Full re-export of the eight runtime modules below (`envelope`, `secrets`, `plan`, `adapter`, `agent-pack`, `cli`, `stack`, `stack-cli`).                                                                                              |
| `@archwayai/config-kit/envelope`    | Deterministic canonical JSON (`canonicalizeJsonValue`, `canonicalJsonStringify`), SHA-256 content hashing, `buildConfigEnvelope`, `verifyConfigEnvelope`, `computePlanHash`, and prototype-safe `mergeConfigOverlay`.                 |
| `@archwayai/config-kit/secrets`     | `$secretRef` validation (`SECRET_REF_SCHEMES`, `isSecretRefObject`, `validateSecretRef`) and recursive plaintext secret scanning (`scanForRawSecrets`, `assertNoRawSecrets`).                                                         |
| `@archwayai/config-kit/plan`        | Shared diff, risk, and apply receipt contracts (`ConfigDiffOperation`, `ConfigRiskSummary`, `ConfigDiffPlan`, `ConfigApplyReceipt`), `buildConfigDiffPlan`, and `computeRequestFingerprint`.                                          |
| `@archwayai/config-kit/adapter`     | Canonical `archway.config-adapter.v1` contract (`ConfigAdapter`, `TenantContext`, `ConfigPrincipal`, `ConfigPlanEnvelope`, `ApplyResult`, `ConfigAdapterError`) and pure fail-closed precondition guards (`assertPlanPreconditions`). |
| `@archwayai/config-kit/conformance` | Runner-agnostic conformance suite (`runConfigAdapterConformanceSuite`) verifying all 9 mandatory `ConfigAdapter` invariants across `vitest`, `node:test`, or standalone scripts.                                                      |
| `@archwayai/config-kit/agent-pack`  | Mechanical default-deny `permissions.json` + `mcp.json` auditing (`auditPermissionsPolicy`), checksum-pinned pack verification (`verifyAgentPackManifest`, including `compat: "estate-v1"`), and `buildAgentPackManifest`.            |
| `@archwayai/config-kit/cli`         | Agent-native CLI exit codes (`CLI_EXIT_CODES`), version/error JSON envelopes (`formatVersionEnvelope`, `formatErrorEnvelope`), and dry-run-safe local invocation logging (`writeCliInvocationLog`).                                   |
| `@archwayai/config-kit/stack`       | Zero-coupling multi-app brand stack orchestrator (`archway.stack.v1`): `loadBrandStack`, `evaluateStackCrossChecks`, `validateBrandStack`, `exportBrandStack`, `diffBrandStack`, `applyBrandStack`, and `verifyBrandStackPacks`.      |
| `@archwayai/config-kit/stack-cli`   | Injectable `runStackCli` runner powering the `archway-stack` CLI binary (`validate`, `export`, `diff`, `drift`, `apply`, `pack verify`).                                                                                              |

## Brand stack CLI (`archway-stack`)

Manage an entire multi-app brand Git repository (`archway.stack.json`, see [`examples/brand-stack`](../../examples/brand-stack/README.md)) without coupling any app runtimes:

```bash
archway-stack validate examples/brand-stack/archway.stack.json --env staging --json
archway-stack diff examples/brand-stack/archway.stack.json --env staging --json
ARCHWAY_STACK_ALLOW_MUTATIONS=1 archway-stack apply examples/brand-stack/archway.stack.json \
  --env staging --confirm --stack-plan-hash <sha256:...> --idempotency-key deploy-2026-12-18 --json
```

## Example

```ts
import {
  assertNoRawSecrets,
  buildConfigEnvelope,
  mergeConfigOverlay,
  verifyConfigEnvelope,
} from "@archwayai/config-kit";

const base = {
  retryLimit: 3,
  webhookSecret: { $secretRef: "env:ARCHWAY_WEBHOOK_SECRET" },
};
const merged = mergeConfigOverlay(base, {
  retryLimit: 5,
  webhookSecret: { $secretRef: "custody:prod/webhook_secret" },
});

assertNoRawSecrets(merged);

const envelope = buildConfigEnvelope({
  schema: "archway.subscriptions.config.v1",
  resources: merged,
});

const verified = verifyConfigEnvelope(envelope, {
  expectedSchema: "archway.subscriptions.config.v1",
});
```

## Security guarantees

- **Zero runtime dependencies** and zero global `process.env` reads; callers inject environment maps and streams explicitly.
- **Prototype-pollution rejection**: `__proto__`, `constructor`, and `prototype` keys are rejected across canonicalization, envelope verification, overlay merging, permission auditing, and manifest verification.
- **Atomic `$secretRef` handling**: overlay merges never deep-merge into or out of `{ "$secretRef": "..." }` leaf objects, and `assertNoRawSecrets` never echoes raw secrets in error messages.
- **No symlinks or unverified files in distributed agent packs**: `verifyAgentPackManifest` uses `lstatSync`, fails immediately on any symlink or path-traversal entry, verifies exact byte length and SHA-256 checksums, and rejects undeclared files.
- **Side-effect-free CLI dry-runs**: `writeCliInvocationLog` routes dry-run invocation records strictly to `stderr` with `mutated: false` and never mutates `ARCHWAY_CLI_LOG_PATH`.

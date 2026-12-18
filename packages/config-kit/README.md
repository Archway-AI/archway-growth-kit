# @archwayai/config-kit

Zero-runtime-dependency Apache-2.0 primitives for the Archway Estate Config-as-Code v1 and Agent Pack standard. Uses only Node.js built-ins (`node:crypto`, `node:fs`, `node:path`).

## Parts

| Import                             | What it holds                                                                                                                                                                                                         |
| ---------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@archwayai/config-kit`            | Full re-export of all five modules below.                                                                                                                                                                             |
| `@archwayai/config-kit/envelope`   | Deterministic canonical JSON (`canonicalizeJsonValue`, `canonicalJsonStringify`), SHA-256 content hashing, `buildConfigEnvelope`, `verifyConfigEnvelope`, `computePlanHash`, and prototype-safe `mergeConfigOverlay`. |
| `@archwayai/config-kit/secrets`    | `$secretRef` validation (`SECRET_REF_SCHEMES`, `isSecretRefObject`, `validateSecretRef`) and recursive plaintext secret scanning (`scanForRawSecrets`, `assertNoRawSecrets`).                                         |
| `@archwayai/config-kit/plan`       | Shared diff, risk, and apply receipt contracts (`ConfigDiffOperation`, `ConfigRiskSummary`, `ConfigDiffPlan`, `ConfigApplyReceipt`), `buildConfigDiffPlan`, and `computeRequestFingerprint`.                          |
| `@archwayai/config-kit/agent-pack` | Mechanical default-deny `permissions.json` + `mcp.json` auditing (`auditPermissionsPolicy`), checksum-pinned pack verification (`verifyAgentPackManifest`), and `buildAgentPackManifest`.                             |
| `@archwayai/config-kit/cli`        | Agent-native CLI exit codes (`CLI_EXIT_CODES`), version/error JSON envelopes (`formatVersionEnvelope`, `formatErrorEnvelope`), and dry-run-safe local invocation logging (`writeCliInvocationLog`).                   |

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

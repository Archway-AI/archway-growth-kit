## Composable business capabilities

Build business operations that authorized people and agents can use from any interface. Keep product rules in the owning service. Studio, HTTP, SDKs, CLI, MCP, workflows and Pi Roam should call the same operations. Keep standalone use possible without any particular host.

- Identify records by owner, server-resolved installation binding, kind and native ID. Preserve opaque revisions. Link to other owners through scoped reads. Keep their data and writes in their custody.
- Describe supported queries, actions, results, errors, effects, permissions, events and views in versioned contracts. Reuse existing manifests and publish extensions separately. Return the minimum authorized fields with provenance and freshness. Distinguish unavailable, absent, null and zero.
- Separate reads, previews, proposals and execution. A saved query can change. An approval pins the exact operation, inputs, selection, revisions and expiry. Recheck scope, consent, policy, approval and revisions with the owner at execution.
- Keep secrets out of views, agent context and receipts. Handle concurrency, duplicate calls and interruptions. Persist intent and an idempotency key. Resolve an uncertain result with the owner before any retry. Expose receipts and verification steps.
- Test the same outcome through two clients with synthetic data. Cover the applicable cases including changed permissions, tenant boundaries, stale records, duplicate delivery, interruption and an optional service being offline.

For a meaningful feature, name the fact and its owner in the PR. Show how another client discovers it, what can be previewed, how concurrent work recovers and what still works offline. Document unsupported steps explicitly.

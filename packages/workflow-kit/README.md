# @archwayai/workflow-kit

Dual-runtime durable workflow orchestration for growth apps:

- **Default (`runtime: "postgres"`):** In-process Postgres 18 `SKIP LOCKED` durable runner (`PostgresWorkflowRunner`) with step checkpointing, lease recovery, timers, and signals — zero extra infrastructure under `docker compose up`.
- **Cloud / Production (`runtime: "temporal"`):** Switches to Temporal via config (`TemporalWorkflowPort`) without changing workflow caller code.
- **Safety invariants:**
  1. **IDs-only payload guard (`assertIdsOnlyPayload`):** Rejects PII, secrets, and raw message bodies before persisting workflow inputs or signals.
  2. **Interrupted side-effect safety (`InterruptedSideEffectError`):** A side-effect step (`sideEffect: true`) whose worker crashes mid-flight transitions to `unknown` / `unknown_interrupted` and is **never auto-retried**, preventing duplicate external emails, webhooks, or billing actions.

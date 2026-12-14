// Postgres 18 DDL for @archwayai/workflow-kit local durable runner (zero extra infrastructure under docker compose up).

export const WORKFLOW_KIT_MIGRATION_SQL = `
CREATE TABLE IF NOT EXISTS workflow_runs (
  run_id           UUID PRIMARY KEY,
  workspace_id     TEXT NOT NULL,
  workflow_name    TEXT NOT NULL,
  idempotency_key  TEXT NOT NULL,
  status           TEXT NOT NULL CHECK (status IN (
    'queued', 'running', 'sleeping', 'waiting_signal',
    'completed', 'failed', 'cancelled', 'unknown_interrupted'
  )),
  input_json       JSONB NOT NULL DEFAULT '{}'::jsonb,
  output_json      JSONB,
  error_message    TEXT,
  wake_at          TIMESTAMPTZ,
  waiting_signal   TEXT,
  signal_seq       BIGINT NOT NULL DEFAULT 0,
  lease_owner      TEXT,
  claim_token      TEXT,
  lease_expires_at TIMESTAMPTZ,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, idempotency_key)
);

ALTER TABLE workflow_runs ADD COLUMN IF NOT EXISTS signal_seq BIGINT NOT NULL DEFAULT 0;
ALTER TABLE workflow_runs ADD COLUMN IF NOT EXISTS claim_token TEXT;

CREATE INDEX IF NOT EXISTS idx_workflow_runs_claimable
  ON workflow_runs (status, wake_at, created_at)
  WHERE status IN ('queued', 'sleeping', 'waiting_signal');

CREATE INDEX IF NOT EXISTS idx_workflow_runs_claimable_workflow
  ON workflow_runs (workflow_name, status, wake_at, created_at)
  WHERE status IN ('queued', 'sleeping', 'waiting_signal');

CREATE INDEX IF NOT EXISTS idx_workflow_runs_leases
  ON workflow_runs (lease_expires_at)
  WHERE status = 'running';

CREATE TABLE IF NOT EXISTS workflow_steps (
  run_id       UUID NOT NULL REFERENCES workflow_runs(run_id) ON DELETE CASCADE,
  step_id      TEXT NOT NULL,
  side_effect  BOOLEAN NOT NULL DEFAULT false,
  status       TEXT NOT NULL CHECK (status IN ('started', 'completed', 'failed', 'unknown')),
  attempts     INTEGER NOT NULL DEFAULT 1,
  output_json  JSONB,
  error_message TEXT,
  started_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  completed_at TIMESTAMPTZ,
  PRIMARY KEY (run_id, step_id)
);

CREATE TABLE IF NOT EXISTS workflow_signals (
  signal_id    BIGSERIAL PRIMARY KEY,
  run_id       UUID NOT NULL REFERENCES workflow_runs(run_id) ON DELETE CASCADE,
  signal_name  TEXT NOT NULL,
  payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  consumed_at  TIMESTAMPTZ,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_workflow_signals_unconsumed
  ON workflow_signals (run_id, signal_name, signal_id)
  WHERE consumed_at IS NULL;
`;

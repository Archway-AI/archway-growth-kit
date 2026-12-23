-- Postgres DDL for @archwayai/shadow-sink captured events.

CREATE TABLE IF NOT EXISTS shadow_sink_events (
  id              TEXT PRIMARY KEY,
  received_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  app             TEXT NOT NULL,
  store           TEXT,
  channel         TEXT NOT NULL,
  provider        TEXT NOT NULL,
  topic           TEXT,
  recipient       TEXT,
  subject         TEXT,
  idempotency_key TEXT,
  method          TEXT NOT NULL,
  path            TEXT NOT NULL,
  headers_json    JSONB NOT NULL DEFAULT '{}'::jsonb,
  payload_json    JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_shadow_sink_events_received_at
  ON shadow_sink_events (received_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_shadow_sink_events_app_channel
  ON shadow_sink_events (app, channel, received_at DESC);

CREATE INDEX IF NOT EXISTS idx_shadow_sink_events_store
  ON shadow_sink_events (store, received_at DESC)
  WHERE store IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_shadow_sink_events_recipient
  ON shadow_sink_events (recipient, received_at DESC)
  WHERE recipient IS NOT NULL;

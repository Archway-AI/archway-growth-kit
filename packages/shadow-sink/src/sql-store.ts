// Postgres-compatible SQL store adapter for @archwayai/shadow-sink with zero native driver bloat.
// Accepts any minimal QueryExecutor (e.g. `pg.Pool`, `pg.Client`, or a test stub).
import {
  normalizeListLimit,
  type ShadowSinkChannel,
  type ShadowSinkEvent,
  type ShadowSinkEventFilter,
  type ShadowSinkStats,
  type ShadowSinkStore,
} from "./store.ts";

export interface QueryResult<Row extends Record<string, unknown> = Record<string, unknown>> {
  readonly rows: readonly Row[];
}

export interface QueryExecutor {
  query<Row extends Record<string, unknown> = Record<string, unknown>>(
    text: string,
    params?: readonly unknown[],
  ): Promise<QueryResult<Row>>;
}

export const SHADOW_SINK_MIGRATION_SQL = `-- Postgres DDL for @archwayai/shadow-sink captured events.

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
`;

interface ShadowSinkEventRow extends Record<string, unknown> {
  readonly id: string;
  readonly received_at: string | Date;
  readonly app: string;
  readonly store: string | null;
  readonly channel: ShadowSinkChannel;
  readonly provider: string;
  readonly topic: string | null;
  readonly recipient: string | null;
  readonly subject: string | null;
  readonly idempotency_key: string | null;
  readonly method: string;
  readonly path: string;
  readonly headers_json: unknown;
  readonly payload_json: unknown;
}

interface CountRow extends Record<string, unknown> {
  readonly bucket: string | null;
  readonly count: string | number;
}

interface TotalRow extends Record<string, unknown> {
  readonly total: string | number;
}

function toIsoString(value: string | Date): string {
  if (value instanceof Date) return value.toISOString();
  return value;
}

function toStringRecord(value: unknown): Readonly<Record<string, string>> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return {};
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (typeof v === "string") out[k] = v;
  }
  return out;
}

function parseJsonColumn(value: unknown): unknown {
  if (typeof value === "string") {
    try {
      return JSON.parse(value);
    } catch {
      return value;
    }
  }
  return value;
}

function rowToEvent(row: ShadowSinkEventRow): ShadowSinkEvent {
  return {
    id: row.id,
    receivedAt: toIsoString(row.received_at),
    app: row.app,
    store: row.store,
    channel: row.channel,
    provider: row.provider,
    topic: row.topic,
    recipient: row.recipient,
    subject: row.subject,
    idempotencyKey: row.idempotency_key,
    method: row.method,
    path: row.path,
    headers: toStringRecord(parseJsonColumn(row.headers_json)),
    payload: parseJsonColumn(row.payload_json),
  };
}

function toBucketRecord(rows: readonly CountRow[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const row of rows) {
    if (typeof row.bucket === "string" && row.bucket.length > 0) {
      out[row.bucket] = Number(row.count);
    }
  }
  return out;
}

export interface PostgresShadowSinkStoreOptions {
  readonly sql: QueryExecutor;
  /** Table name override (must match `[a-z_][a-z0-9_]*`). Default: `shadow_sink_events`. */
  readonly tableName?: string;
}

const SAFE_TABLE_NAME_RE = /^[a-z_][a-z0-9_]*$/;

export class PostgresShadowSinkStore implements ShadowSinkStore {
  private readonly sql: QueryExecutor;
  private readonly tableName: string;

  constructor(options: PostgresShadowSinkStoreOptions) {
    const table = options.tableName ?? "shadow_sink_events";
    if (!SAFE_TABLE_NAME_RE.test(table)) {
      throw new RangeError(`Invalid SQL table name: "${table}"`);
    }
    this.sql = options.sql;
    this.tableName = table;
  }

  async migrate(): Promise<void> {
    const ddl =
      this.tableName === "shadow_sink_events"
        ? SHADOW_SINK_MIGRATION_SQL
        : SHADOW_SINK_MIGRATION_SQL.replaceAll("shadow_sink_events", this.tableName);
    await this.sql.query(ddl);
  }

  async append(event: ShadowSinkEvent): Promise<ShadowSinkEvent> {
    const res = await this.sql.query<ShadowSinkEventRow>(
      `INSERT INTO ${this.tableName} (
         id, received_at, app, store, channel, provider, topic,
         recipient, subject, idempotency_key, method, path, headers_json, payload_json
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14::jsonb)
       RETURNING id, received_at, app, store, channel, provider, topic,
                 recipient, subject, idempotency_key, method, path, headers_json, payload_json`,
      [
        event.id,
        event.receivedAt,
        event.app,
        event.store,
        event.channel,
        event.provider,
        event.topic,
        event.recipient,
        event.subject,
        event.idempotencyKey,
        event.method,
        event.path,
        JSON.stringify(event.headers),
        JSON.stringify(event.payload ?? null),
      ],
    );
    const row = res.rows[0];
    return row ? rowToEvent(row) : event;
  }

  async getById(id: string): Promise<ShadowSinkEvent | null> {
    const res = await this.sql.query<ShadowSinkEventRow>(
      `SELECT id, received_at, app, store, channel, provider, topic,
              recipient, subject, idempotency_key, method, path, headers_json, payload_json
         FROM ${this.tableName}
        WHERE id = $1`,
      [id],
    );
    const row = res.rows[0];
    return row ? rowToEvent(row) : null;
  }

  async list(filter: ShadowSinkEventFilter = {}): Promise<readonly ShadowSinkEvent[]> {
    const limit = normalizeListLimit(filter.limit);
    const conditions: string[] = [];
    const params: unknown[] = [];

    const app = filter.app?.trim();
    if (app) {
      params.push(app);
      conditions.push(`app = $${params.length}`);
    }
    const store = filter.store?.trim();
    if (store) {
      params.push(store);
      conditions.push(`store = $${params.length}`);
    }
    const channel = filter.channel?.trim();
    if (channel) {
      params.push(channel);
      conditions.push(`channel = $${params.length}`);
    }
    const recipient = filter.recipient?.trim();
    if (recipient) {
      params.push(recipient.toLowerCase());
      conditions.push(`LOWER(recipient) = $${params.length}`);
    }

    params.push(limit);
    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
    const res = await this.sql.query<ShadowSinkEventRow>(
      `SELECT id, received_at, app, store, channel, provider, topic,
              recipient, subject, idempotency_key, method, path, headers_json, payload_json
         FROM ${this.tableName}
        ${whereClause}
        ORDER BY received_at DESC, id DESC
        LIMIT $${params.length}`,
      params,
    );
    return res.rows.map(rowToEvent);
  }

  async stats(): Promise<ShadowSinkStats> {
    const [totalRes, byAppRes, byChannelRes, byStoreRes] = await Promise.all([
      this.sql.query<TotalRow>(`SELECT COUNT(*)::bigint AS total FROM ${this.tableName}`),
      this.sql.query<CountRow>(
        `SELECT app AS bucket, COUNT(*)::bigint AS count FROM ${this.tableName} GROUP BY app`,
      ),
      this.sql.query<CountRow>(
        `SELECT channel AS bucket, COUNT(*)::bigint AS count FROM ${this.tableName} GROUP BY channel`,
      ),
      this.sql.query<CountRow>(
        `SELECT store AS bucket, COUNT(*)::bigint AS count FROM ${this.tableName} WHERE store IS NOT NULL GROUP BY store`,
      ),
    ]);
    return {
      total: Number(totalRes.rows[0]?.total ?? 0),
      byApp: toBucketRecord(byAppRes.rows),
      byChannel: toBucketRecord(byChannelRes.rows),
      byStore: toBucketRecord(byStoreRes.rows),
    };
  }
}

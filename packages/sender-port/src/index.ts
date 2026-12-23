// @archwayai/sender-port: Shared mail delivery foundation for Campaigns, Reviews, and Helpdesk.
// Implements unified HMAC-SHA256 suppressions (surviving PII erasure), RFC 8058 one-click unsubscribe,
// per-shop SES v2 tenant <0.3% complaint / >=5% bounce circuit breaker, Resend transactional isolation,
// and hardened Resend / SES feedback webhook parsers.
import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";

export * from "./webhooks.ts";

export type MailStream = "marketing" | "transactional" | "support" | "reviews_request";

export type SuppressionReason =
  | "unsubscribe"
  | "hard_bounce"
  | "soft_bounce_threshold"
  | "spam_complaint"
  | "invalid_email"
  | "manual_suppressed"
  | "erased_tombstone";

export type CanonicalConsentScope = "marketing" | "analytics" | "denied" | "unknown";

export interface CanonicalEventConsent {
  readonly scope: CanonicalConsentScope;
}

export interface SendEmailRequest {
  readonly idempotencyKey: string;
  readonly workspaceId: string;
  readonly tenantKey: string;
  readonly stream: MailStream;
  readonly recipientProfileId?: string;
  readonly toEmail: string;
  readonly fromName: string;
  readonly fromEmail: string;
  readonly replyTo?: string;
  readonly subject: string;
  readonly html: string;
  readonly text: string;
  readonly headers?: Record<string, string>;
  readonly unsubscribeToken?: string;
  readonly unsubscribeBaseUrl?: string;
  readonly preferenceUrl?: string;
  readonly baseReceiptRef?: string;
  readonly hasMarketingConsent?: boolean;
  readonly consentScope?: CanonicalConsentScope;
  readonly metadata: {
    readonly sourceApp: "campaigns" | "reviews" | "helpdesk";
    readonly campaignId?: string;
    readonly journeyRunId?: string;
    readonly templateVersionId?: string;
  };
}

export interface SendEmailResult {
  readonly ok: boolean;
  readonly deliveryId: string;
  readonly provider: "ses_tenant" | "resend" | "capture";
  readonly providerMessageId?: string;
  readonly status:
    "queued" | "sent" | "suppressed" | "paused_deliverability" | "rejected" | "unknown";
  readonly suppressReason?:
    | SuppressionReason
    | "missing_consent"
    | "frequency_cap"
    | "missing_postal_address"
    | "missing_unsubscribe_token"
    | "invalid_unsubscribe_token"
    | "missing_unsubscribe_url";
}

export interface CanonicalMessagingEvent {
  readonly protocol_version: "archway.event.v1";
  readonly event_id: string;
  readonly tenant_id: string;
  readonly type: "track";
  readonly event_name:
    | "message_sent"
    | "message_delivered"
    | "message_bounced"
    | "message_complained"
    | "message_unsubscribed";
  readonly occurred_at: string;
  readonly source: "server";
  readonly identity: {
    readonly instance_id: null;
    readonly session_id: null;
    readonly user_id: string | null;
  };
  readonly consent?: CanonicalEventConsent;
  readonly properties: Record<string, unknown>;
}

/**
 * Derives a workspace-scoped HMAC key from a master secret so email suppression hashes and
 * unsubscribe tokens cannot be correlated across tenants.
 */
export function deriveWorkspaceHmacKey(masterSecret: string, workspaceId: string): string {
  return createHmac("sha256", masterSecret)
    .update(`archway:sender-port:ws:${workspaceId}`, "utf8")
    .digest("hex");
}

/** Per-tenant salted HMAC-SHA256 of normalized email so suppression tombstones never store cleartext PII. */
export function emailHmac(workspaceSecret: string, email: string): string {
  const normalized = email.trim().toLowerCase();
  return createHmac("sha256", workspaceSecret).update(normalized, "utf8").digest("hex");
}

/** Convenience helper computing the workspace-derived email HMAC from a master secret and workspaceId. */
export function deriveWorkspaceEmailHmac(
  masterSecret: string,
  workspaceId: string,
  email: string,
): string {
  return emailHmac(deriveWorkspaceHmacKey(masterSecret, workspaceId), email);
}

const b64url = (v: string | Buffer): string => Buffer.from(v).toString("base64url");

/** Mints an RFC 8058 one-click unsubscribe token bound to `(workspaceId, emailHmac, campaignId?)`. */
export function mintUnsubscribeToken(
  params: {
    readonly workspaceId: string;
    readonly emailHmac: string;
    readonly campaignId?: string;
    readonly nowSec?: number;
    readonly ttlSec?: number;
  },
  secret: string,
): string {
  const iat = params.nowSec ?? Math.floor(Date.now() / 1000);
  const exp = iat + (params.ttlSec ?? 90 * 86_400);
  const body = b64url(
    JSON.stringify({
      w: params.workspaceId,
      h: params.emailHmac,
      c: params.campaignId ?? null,
      iat,
      exp,
    }),
  );
  const sig = createHmac("sha256", secret).update(body).digest("base64url");
  return `${body}.${sig}`;
}

export function verifyUnsubscribeToken(
  token: string,
  secret: string,
  nowSec: number = Math.floor(Date.now() / 1000),
):
  | {
      readonly ok: true;
      readonly workspaceId: string;
      readonly emailHmac: string;
      readonly campaignId: string | null;
    }
  | { readonly ok: false; readonly error: string } {
  if (!secret || secret.length === 0) return { ok: false, error: "invalid_secret" };
  const parts = token.split(".");
  if (parts.length !== 2) return { ok: false, error: "malformed_token" };
  const [body, sig] = parts;
  if (!body || !sig) return { ok: false, error: "malformed_token" };
  const expected = createHmac("sha256", secret).update(body).digest("base64url");
  const a = Buffer.from(sig, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    return { ok: false, error: "invalid_signature" };
  }
  try {
    const parsed = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as {
      w?: unknown;
      h?: unknown;
      c?: unknown;
      exp?: unknown;
    };
    if (
      typeof parsed.w !== "string" ||
      parsed.w.length === 0 ||
      typeof parsed.h !== "string" ||
      parsed.h.length === 0 ||
      typeof parsed.exp !== "number" ||
      !Number.isFinite(parsed.exp)
    ) {
      return { ok: false, error: "invalid_claims" };
    }
    if (parsed.exp <= nowSec) return { ok: false, error: "expired_token" };
    return {
      ok: true,
      workspaceId: parsed.w,
      emailHmac: parsed.h,
      campaignId: typeof parsed.c === "string" ? parsed.c : null,
    };
  } catch {
    return { ok: false, error: "invalid_json" };
  }
}

export interface DeliverabilityStats {
  readonly sent24h: number;
  readonly complaints24h: number;
  readonly hardBounces24h: number;
}

export interface DeliverabilityEvaluation {
  readonly status: "healthy" | "warn" | "paused_complaint_rate" | "paused_bounce_rate";
  readonly complaintRate: number;
  readonly hardBounceRate: number;
  readonly reason?: string;
}

/**
 * Evaluates Gmail/Yahoo & Archway deliverability thresholds:
 *   - Soft warn: complaint >= 0.1% OR hard bounce >= 2.0%
 *   - Circuit breaker trip: complaint >= 0.3% (min 500 sends OR >= 3 complaints in 24h) -> paused_complaint_rate
 *   - Circuit breaker trip: hard bounce >= 5.0% (min 200 sends) -> paused_bounce_rate
 */
export function evaluateDeliverabilityHealth(stats: DeliverabilityStats): DeliverabilityEvaluation {
  const sent = Math.max(0, stats.sent24h);
  const complaintRate = sent > 0 ? stats.complaints24h / sent : 0;
  const hardBounceRate = sent > 0 ? stats.hardBounces24h / sent : 0;

  if (complaintRate >= 0.003 && (sent >= 500 || stats.complaints24h >= 3)) {
    return {
      status: "paused_complaint_rate",
      complaintRate,
      hardBounceRate,
      reason: `Complaint rate ${(complaintRate * 100).toFixed(2)}% breached 0.30% ceiling (${stats.complaints24h}/${sent}).`,
    };
  }
  if (hardBounceRate >= 0.05 && sent >= 200) {
    return {
      status: "paused_bounce_rate",
      complaintRate,
      hardBounceRate,
      reason: `Hard bounce rate ${(hardBounceRate * 100).toFixed(2)}% breached 5.00% ceiling (${stats.hardBounces24h}/${sent}).`,
    };
  }
  if (complaintRate >= 0.001 || hardBounceRate >= 0.02) {
    return {
      status: "warn",
      complaintRate,
      hardBounceRate,
      reason: `Approaching deliverability ceiling (complaints ${(complaintRate * 100).toFixed(2)}%, bounces ${(hardBounceRate * 100).toFixed(2)}%).`,
    };
  }
  return { status: "healthy", complaintRate, hardBounceRate };
}

export interface SuppressionRecord {
  readonly workspaceId: string;
  readonly emailHmac: string;
  readonly reason: SuppressionReason;
  readonly source: string;
  readonly suppressedAt: string;
}

export interface SuppressionStore {
  get(workspaceId: string, hash: string): Promise<SuppressionRecord | null>;
  /**
   * Atomically inserts or replaces a suppression record only when `shouldReplaceSuppression(existing, record)`
   * allows it (e.g., SQL `ON CONFLICT ... DO UPDATE WHERE ...` so concurrent writes can never downgrade an
   * `erased_tombstone` or `hard_bounce`). Returns `true` if persisted, `false` if skipped.
   */
  putIfMoreSevere(record: SuppressionRecord): Promise<boolean>;
  /**
   * Optional batched lookup. Returns the records that exist, keyed by hash; hashes with no record are
   * absent from the map. When omitted, `UnifiedSenderService.sendBatch` falls back to `get` per hash.
   */
  getMany?(
    workspaceId: string,
    hashes: readonly string[],
  ): Promise<ReadonlyMap<string, SuppressionRecord>>;
}

export interface TenantDeliverabilityStore {
  getStats(
    workspaceId: string,
  ): Promise<
    DeliverabilityStats & { readonly status: string; readonly physicalPostalAddress?: string }
  >;
  recordSent(workspaceId: string, eventId?: string, occurredAtMs?: number): Promise<void>;
  /**
   * Optional batched form of `recordSent` with the same per-entry dedupe and window semantics as calling
   * `recordSent` once per entry in order. When omitted, `sendBatch` falls back to `recordSent` per entry.
   */
  recordSentMany?(
    workspaceId: string,
    entries: readonly { readonly eventId?: string; readonly occurredAtMs?: number }[],
  ): Promise<void>;
  recordComplaint(
    workspaceId: string,
    eventId?: string,
    occurredAtMs?: number,
  ): Promise<DeliverabilityEvaluation>;
  recordHardBounce(
    workspaceId: string,
    eventId?: string,
    occurredAtMs?: number,
  ): Promise<DeliverabilityEvaluation>;
}

export interface MailProviderSendPayload {
  readonly workspaceId: string;
  readonly tenantKey: string;
  readonly toEmail: string;
  readonly fromName: string;
  readonly fromEmail: string;
  readonly replyTo?: string;
  readonly subject: string;
  readonly html: string;
  readonly text: string;
  readonly headers: Record<string, string>;
  readonly idempotencyKey: string;
}

export type MailProviderBatchItemResult =
  | { readonly ok: true; readonly providerMessageId: string }
  | { readonly ok: false; readonly error: unknown };

export interface MailProviderDispatch {
  readonly provider: "ses_tenant" | "resend" | "capture";
  sendRaw(payload: MailProviderSendPayload): Promise<{ readonly providerMessageId: string }>;
  /**
   * Optional batched dispatch. Must return exactly one result per payload, in input order. If it throws or
   * returns a different number of results, `sendBatch` marks every payload in the call as `unknown`.
   */
  sendBatch?(
    payloads: readonly MailProviderSendPayload[],
  ): Promise<readonly MailProviderBatchItemResult[]>;
}

/** Alias for `MailProviderDispatch`. */
export type MailProvider = MailProviderDispatch;

/** Deterministic in-memory provider for local OSS dev & automated tests. */
export class CaptureMailProvider implements MailProviderDispatch {
  readonly provider = "capture" as const;
  readonly sent: Array<{
    workspaceId: string;
    tenantKey: string;
    toEmail: string;
    subject: string;
    headers: Record<string, string>;
    idempotencyKey: string;
    providerMessageId: string;
  }> = [];

  async sendRaw(payload: MailProviderSendPayload): Promise<{ readonly providerMessageId: string }> {
    const providerMessageId = `cap_${randomUUID()}`;
    this.sent.push({
      workspaceId: payload.workspaceId,
      tenantKey: payload.tenantKey,
      toEmail: payload.toEmail,
      subject: payload.subject,
      headers: { ...payload.headers },
      idempotencyKey: payload.idempotencyKey,
      providerMessageId,
    });
    return { providerMessageId };
  }

  async sendBatch(
    payloads: readonly MailProviderSendPayload[],
  ): Promise<readonly MailProviderBatchItemResult[]> {
    const sent = await Promise.all(payloads.map((payload) => this.sendRaw(payload)));
    return sent.map(({ providerMessageId }) => ({ ok: true, providerMessageId }));
  }
}

export interface WebhookSinkMailProviderOptions {
  /** Base URL of the shadow sink server (e.g. `http://127.0.0.1:4190`). */
  readonly sinkUrl: string;
  /** Originating app slug recorded on captured sink events (e.g. `"campaigns"`). */
  readonly app: string;
  /** Optional store identifier / shop domain recorded on captured sink events. */
  readonly store?: string;
  /** Optional bearer token sent to the shadow sink. */
  readonly authToken?: string;
  /** Target sink endpoint style: `"resend"` (`/resend/emails`, default) or `"webhook"` (`/webhook/<app>/email`). */
  readonly endpoint?: "resend" | "webhook";
  /** Optional custom fetch implementation. Default: `globalThis.fetch`. */
  readonly fetch?: typeof fetch;
  /** Request timeout in milliseconds. Default: 10,000. */
  readonly timeoutMs?: number;
}

function normalizeSinkBaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new RangeError(`WebhookSinkMailProvider requires a valid sinkUrl: "${rawUrl}"`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new RangeError(`WebhookSinkMailProvider sinkUrl must use http or https: "${rawUrl}"`);
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}`;
}

function formatSinkFromAddress(fromName: string, fromEmail: string): string {
  const cleanName = fromName.trim();
  const cleanEmail = fromEmail.trim();
  return cleanName.length > 0 ? `${cleanName} <${cleanEmail}>` : cleanEmail;
}

function extractSinkMessageId(body: unknown): string | null {
  if (typeof body !== "object" || body === null || Array.isArray(body)) return null;
  const rec = body as Record<string, unknown>;
  for (const key of ["id", "receiptId", "MessageId", "providerMessageId"]) {
    const val = rec[key];
    if (typeof val === "string" && val.trim().length > 0) return val.trim();
  }
  return null;
}

/**
 * Production-safe shadow-soak mail provider that forwards outbound emails to an HTTP shadow sink
 * with zero in-memory retention.
 */
export class WebhookSinkMailProvider implements MailProviderDispatch {
  readonly provider = "capture" as const;
  private readonly sinkUrl: string;
  private readonly app: string;
  private readonly store?: string;
  private readonly authToken?: string;
  private readonly endpoint: "resend" | "webhook";
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;

  constructor(options: WebhookSinkMailProviderOptions) {
    this.sinkUrl = normalizeSinkBaseUrl(options.sinkUrl);
    const app = options.app.trim();
    if (app.length === 0) {
      throw new RangeError("WebhookSinkMailProvider requires a non-empty app name.");
    }
    this.app = app;
    const store = options.store?.trim();
    if (store && store.length > 0) this.store = store;
    const authToken = options.authToken?.trim();
    if (authToken && authToken.length > 0) this.authToken = authToken;
    this.endpoint = options.endpoint ?? "resend";
    this.fetchImpl = options.fetch ?? globalThis.fetch;
    const timeoutMs = options.timeoutMs ?? 10_000;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new RangeError("WebhookSinkMailProvider timeoutMs must be a positive number.");
    }
    this.timeoutMs = timeoutMs;
  }

  private buildHeaders(idempotencyKey?: string): Record<string, string> {
    const headers: Record<string, string> = {
      "content-type": "application/json",
      "x-archway-app": this.app,
    };
    if (this.store) headers["x-archway-store"] = this.store;
    if (idempotencyKey) headers["idempotency-key"] = idempotencyKey;
    if (this.authToken) headers["authorization"] = `Bearer ${this.authToken}`;
    return headers;
  }

  private buildBody(payload: MailProviderSendPayload): Record<string, unknown> {
    return {
      from: formatSinkFromAddress(payload.fromName, payload.fromEmail),
      to: [payload.toEmail],
      ...(payload.replyTo ? { reply_to: payload.replyTo } : {}),
      subject: payload.subject,
      html: payload.html,
      text: payload.text,
      headers: payload.headers,
      metadata: {
        app: this.app,
        ...(this.store ? { store: this.store } : {}),
        workspaceId: payload.workspaceId,
        tenantKey: payload.tenantKey,
        idempotencyKey: payload.idempotencyKey,
      },
    };
  }

  async sendRaw(payload: MailProviderSendPayload): Promise<{ readonly providerMessageId: string }> {
    const targetUrl =
      this.endpoint === "webhook"
        ? `${this.sinkUrl}/webhook/${encodeURIComponent(this.app)}/email`
        : `${this.sinkUrl}/resend/emails`;
    const response = await this.fetchImpl(targetUrl, {
      method: "POST",
      headers: this.buildHeaders(payload.idempotencyKey),
      body: JSON.stringify(this.buildBody(payload)),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!response.ok) {
      throw new Error(
        `WebhookSinkMailProvider request failed with HTTP ${response.status} from ${targetUrl}.`,
      );
    }
    const parsed = (await response.json()) as unknown;
    const providerMessageId = extractSinkMessageId(parsed);
    if (!providerMessageId) {
      throw new Error(
        `WebhookSinkMailProvider received a response without a receipt id from ${targetUrl}.`,
      );
    }
    return { providerMessageId };
  }

  async sendBatch(
    payloads: readonly MailProviderSendPayload[],
  ): Promise<readonly MailProviderBatchItemResult[]> {
    if (payloads.length === 0) return [];
    if (this.endpoint === "webhook") {
      return Promise.all(
        payloads.map(async (payload): Promise<MailProviderBatchItemResult> => {
          try {
            const { providerMessageId } = await this.sendRaw(payload);
            return { ok: true, providerMessageId };
          } catch (error) {
            return { ok: false, error };
          }
        }),
      );
    }
    const targetUrl = `${this.sinkUrl}/resend/emails/batch`;
    const batchKey = payloads[0]?.idempotencyKey;
    const response = await this.fetchImpl(targetUrl, {
      method: "POST",
      headers: this.buildHeaders(batchKey),
      body: JSON.stringify(payloads.map((payload) => this.buildBody(payload))),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!response.ok) {
      throw new Error(
        `WebhookSinkMailProvider batch request failed with HTTP ${response.status} from ${targetUrl}.`,
      );
    }
    const parsed = (await response.json()) as { readonly data?: unknown };
    if (!parsed || !Array.isArray(parsed.data) || parsed.data.length !== payloads.length) {
      throw new Error(`WebhookSinkMailProvider batch response length mismatch from ${targetUrl}.`);
    }
    return parsed.data.map((entry): MailProviderBatchItemResult => {
      const id = extractSinkMessageId(entry);
      if (id) return { ok: true, providerMessageId: id };
      return {
        ok: false,
        error: new Error("WebhookSinkMailProvider batch entry missing receipt id."),
      };
    });
  }
}

const SUPPRESSION_SEVERITY: Readonly<Record<SuppressionReason, number>> = {
  erased_tombstone: 3,
  hard_bounce: 2,
  invalid_email: 2,
  spam_complaint: 1,
  unsubscribe: 1,
  soft_bounce_threshold: 1,
  manual_suppressed: 1,
};

/**
 * Returns true when `incoming` is allowed to replace `existing`.
 * - `erased_tombstone` is permanent and can never be overwritten.
 * - All-stream suppressions (`hard_bounce`, `invalid_email`) can never be downgraded to
 *   marketing-only reasons (`unsubscribe`, `spam_complaint`, `soft_bounce_threshold`, `manual_suppressed`).
 */
export function shouldReplaceSuppression(
  existing: SuppressionRecord | null,
  incoming: SuppressionRecord,
): boolean {
  if (!existing) return true;
  if (existing.reason === "erased_tombstone") return false;
  return SUPPRESSION_SEVERITY[incoming.reason] >= SUPPRESSION_SEVERITY[existing.reason];
}

export class InMemorySuppressionStore implements SuppressionStore {
  private readonly rows = new Map<string, SuppressionRecord>();
  async get(workspaceId: string, hash: string): Promise<SuppressionRecord | null> {
    return this.rows.get(`${workspaceId}:${hash}`) ?? null;
  }
  async putIfMoreSevere(record: SuppressionRecord): Promise<boolean> {
    const key = `${record.workspaceId}:${record.emailHmac}`;
    const existing = this.rows.get(key) ?? null;
    if (!shouldReplaceSuppression(existing, record)) {
      return false;
    }
    this.rows.set(key, record);
    return true;
  }
  /** Reads through `get`, so a subclass that overrides `get` keeps its data authoritative here too. */
  async getMany(
    workspaceId: string,
    hashes: readonly string[],
  ): Promise<ReadonlyMap<string, SuppressionRecord>> {
    const found = new Map<string, SuppressionRecord>();
    for (const hash of hashes) {
      const row = await this.get(workspaceId, hash);
      if (row) found.set(hash, row);
    }
    return found;
  }
}

const DELIVERABILITY_WINDOW_MS = 86_400_000;
const DEFAULT_DEDUPE_RETENTION_MS = 7 * 86_400_000;

interface TimestampedSample {
  readonly atMs: number;
  count: number;
}

interface TenantDeliverabilityRow {
  sentSamples: TimestampedSample[];
  complaintSamples: TimestampedSample[];
  hardBounceSamples: TimestampedSample[];
  seenSentIds: Map<string, number>;
  seenComplaintIds: Map<string, number>;
  seenHardBounceIds: Map<string, number>;
  status: string;
  physicalPostalAddress?: string;
}

function pruneSamples(samples: readonly TimestampedSample[], nowMs: number): TimestampedSample[] {
  const cutoff = nowMs - DELIVERABILITY_WINDOW_MS;
  return samples.filter((s) => s.atMs > cutoff);
}

function pruneSeenIds(
  seen: Map<string, number>,
  nowMs: number,
  retentionMs: number,
): Map<string, number> {
  const cutoff = nowMs - retentionMs;
  for (const [id, recordedAtMs] of seen) {
    if (recordedAtMs <= cutoff) {
      seen.delete(id);
    }
  }
  return seen;
}

function appendSample(
  samples: TimestampedSample[],
  atMs: number,
  count: number,
): TimestampedSample[] {
  if (count <= 0) return samples;
  const last = samples.at(-1);
  if (last && last.atMs === atMs) {
    last.count += count;
    return samples;
  }
  samples.push({ atMs, count });
  return samples;
}

function sumSamples(samples: readonly TimestampedSample[]): number {
  let total = 0;
  for (const s of samples) total += s.count;
  return total;
}

export interface InMemoryTenantDeliverabilityStoreOptions {
  readonly now?: () => number;
  /** How long deduplication IDs are retained separately from the 24h rolling stats window. Default: 7 days. */
  readonly dedupeRetentionMs?: number;
}

export class InMemoryTenantDeliverabilityStore implements TenantDeliverabilityStore {
  private readonly tenants = new Map<string, TenantDeliverabilityRow>();
  private readonly now: () => number;
  private readonly dedupeRetentionMs: number;

  constructor(options?: InMemoryTenantDeliverabilityStoreOptions | (() => number)) {
    this.now = typeof options === "function" ? options : (options?.now ?? (() => Date.now()));
    this.dedupeRetentionMs =
      typeof options === "function"
        ? DEFAULT_DEDUPE_RETENTION_MS
        : Math.max(
            DELIVERABILITY_WINDOW_MS,
            options?.dedupeRetentionMs ?? DEFAULT_DEDUPE_RETENTION_MS,
          );
  }

  private evaluateAndEscalateStatus(row: TenantDeliverabilityRow): DeliverabilityEvaluation {
    const evalRes = evaluateDeliverabilityHealth(this.toStats(row));
    if (
      row.status !== "suspended_manual" &&
      row.status !== "paused_complaint_rate" &&
      row.status !== "paused_bounce_rate"
    ) {
      if (evalRes.status === "paused_complaint_rate") {
        row.status = "paused_complaint_rate";
      } else if (evalRes.status === "paused_bounce_rate") {
        row.status = "paused_bounce_rate";
      }
    }
    return evalRes;
  }

  private getOrCreatePrunedRow(workspaceId: string, nowMs: number): TenantDeliverabilityRow {
    const existing = this.tenants.get(workspaceId);
    if (!existing) {
      return {
        sentSamples: [],
        complaintSamples: [],
        hardBounceSamples: [],
        seenSentIds: new Map(),
        seenComplaintIds: new Map(),
        seenHardBounceIds: new Map(),
        status: "active",
      };
    }
    const pruned: TenantDeliverabilityRow = {
      sentSamples: pruneSamples(existing.sentSamples, nowMs),
      complaintSamples: pruneSamples(existing.complaintSamples, nowMs),
      hardBounceSamples: pruneSamples(existing.hardBounceSamples, nowMs),
      seenSentIds: pruneSeenIds(existing.seenSentIds, nowMs, this.dedupeRetentionMs),
      seenComplaintIds: pruneSeenIds(existing.seenComplaintIds, nowMs, this.dedupeRetentionMs),
      seenHardBounceIds: pruneSeenIds(existing.seenHardBounceIds, nowMs, this.dedupeRetentionMs),
      status: existing.status,
      ...(existing.physicalPostalAddress !== undefined
        ? { physicalPostalAddress: existing.physicalPostalAddress }
        : {}),
    };
    this.evaluateAndEscalateStatus(pruned);
    this.tenants.set(workspaceId, pruned);
    return pruned;
  }

  private toStats(
    row: TenantDeliverabilityRow,
  ): DeliverabilityStats & { readonly status: string; readonly physicalPostalAddress?: string } {
    return {
      sent24h: sumSamples(row.sentSamples),
      complaints24h: sumSamples(row.complaintSamples),
      hardBounces24h: sumSamples(row.hardBounceSamples),
      status: row.status,
      ...(row.physicalPostalAddress !== undefined
        ? { physicalPostalAddress: row.physicalPostalAddress }
        : {}),
    };
  }

  seed(
    workspaceId: string,
    init: {
      status?: string;
      physicalPostalAddress?: string;
      sent24h?: number;
      complaints24h?: number;
      hardBounces24h?: number;
    },
  ): void {
    const nowMs = this.now();
    const sentCount = Math.max(0, Math.floor(init.sent24h ?? 0));
    const complaintCount = Math.max(0, Math.floor(init.complaints24h ?? 0));
    const hardBounceCount = Math.max(0, Math.floor(init.hardBounces24h ?? 0));
    const postalAddress = init.physicalPostalAddress?.trim();
    this.tenants.set(workspaceId, {
      sentSamples: sentCount > 0 ? [{ atMs: nowMs, count: sentCount }] : [],
      complaintSamples: complaintCount > 0 ? [{ atMs: nowMs, count: complaintCount }] : [],
      hardBounceSamples: hardBounceCount > 0 ? [{ atMs: nowMs, count: hardBounceCount }] : [],
      seenSentIds: new Map(),
      seenComplaintIds: new Map(),
      seenHardBounceIds: new Map(),
      status: init.status ?? "active",
      ...(postalAddress ? { physicalPostalAddress: postalAddress } : {}),
    });
  }

  async getStats(workspaceId: string) {
    const existing = this.tenants.get(workspaceId);
    if (!existing) {
      return {
        sent24h: 0,
        complaints24h: 0,
        hardBounces24h: 0,
        status: "active",
      };
    }
    const row = this.getOrCreatePrunedRow(workspaceId, this.now());
    return this.toStats(row);
  }

  async recordSent(workspaceId: string, eventId?: string, occurredAtMs?: number): Promise<void> {
    const nowMs = this.now();
    const effectiveAtMs =
      occurredAtMs !== undefined && Number.isFinite(occurredAtMs)
        ? Math.min(occurredAtMs, nowMs)
        : nowMs;
    const row = this.getOrCreatePrunedRow(workspaceId, nowMs);
    if (eventId !== undefined) {
      if (row.seenSentIds.has(eventId)) {
        this.tenants.set(workspaceId, row);
        return;
      }
      row.seenSentIds.set(eventId, nowMs);
    }
    if (effectiveAtMs > nowMs - DELIVERABILITY_WINDOW_MS) {
      appendSample(row.sentSamples, effectiveAtMs, 1);
    }
    this.evaluateAndEscalateStatus(row);
    this.tenants.set(workspaceId, row);
  }

  /** Writes through `recordSent`, so a subclass that overrides `recordSent` stays authoritative. */
  async recordSentMany(
    workspaceId: string,
    entries: readonly { readonly eventId?: string; readonly occurredAtMs?: number }[],
  ): Promise<void> {
    for (const entry of entries) {
      await this.recordSent(workspaceId, entry.eventId, entry.occurredAtMs);
    }
  }

  async recordComplaint(
    workspaceId: string,
    eventId?: string,
    occurredAtMs?: number,
  ): Promise<DeliverabilityEvaluation> {
    const nowMs = this.now();
    const effectiveAtMs =
      occurredAtMs !== undefined && Number.isFinite(occurredAtMs)
        ? Math.min(occurredAtMs, nowMs)
        : nowMs;
    const row = this.getOrCreatePrunedRow(workspaceId, nowMs);
    if (eventId !== undefined) {
      if (row.seenComplaintIds.has(eventId)) {
        const evalRes = this.evaluateAndEscalateStatus(row);
        this.tenants.set(workspaceId, row);
        return evalRes;
      }
      row.seenComplaintIds.set(eventId, nowMs);
    }
    if (effectiveAtMs > nowMs - DELIVERABILITY_WINDOW_MS) {
      appendSample(row.complaintSamples, effectiveAtMs, 1);
    }
    const evalRes = this.evaluateAndEscalateStatus(row);
    this.tenants.set(workspaceId, row);
    return evalRes;
  }

  async recordHardBounce(
    workspaceId: string,
    eventId?: string,
    occurredAtMs?: number,
  ): Promise<DeliverabilityEvaluation> {
    const nowMs = this.now();
    const effectiveAtMs =
      occurredAtMs !== undefined && Number.isFinite(occurredAtMs)
        ? Math.min(occurredAtMs, nowMs)
        : nowMs;
    const row = this.getOrCreatePrunedRow(workspaceId, nowMs);
    if (eventId !== undefined) {
      if (row.seenHardBounceIds.has(eventId)) {
        const evalRes = this.evaluateAndEscalateStatus(row);
        this.tenants.set(workspaceId, row);
        return evalRes;
      }
      row.seenHardBounceIds.set(eventId, nowMs);
    }
    if (effectiveAtMs > nowMs - DELIVERABILITY_WINDOW_MS) {
      appendSample(row.hardBounceSamples, effectiveAtMs, 1);
    }
    const evalRes = this.evaluateAndEscalateStatus(row);
    this.tenants.set(workspaceId, row);
    return evalRes;
  }
}

export class ActiveDispatchInFlightError extends Error {
  readonly scopedKey: string;

  constructor(scopedKey: string) {
    super(
      `Cannot reconcile idempotency key "${scopedKey}" while a dispatch is actively in flight.`,
    );
    this.name = "ActiveDispatchInFlightError";
    this.scopedKey = scopedKey;
  }
}

export type FeedbackProvider = MailProviderDispatch["provider"] | "ses";

export type ReputationPool = "marketing" | "transactional";

export interface MailFeedbackParams {
  readonly workspaceId: string;
  readonly email: string;
  readonly kind: "delivery" | "hard_bounce" | "soft_bounce" | "complaint";
  readonly provider: FeedbackProvider;
  readonly providerMessageId: string;
  readonly reputationPool?: ReputationPool;
  readonly profileId?: string;
  readonly campaignId?: string;
  readonly occurredAt?: string;
  readonly consentScope?: CanonicalConsentScope;
}

export type SesFeedbackParams = Omit<MailFeedbackParams, "provider"> & {
  readonly provider?: "ses" | "ses_tenant";
};

export interface RecordSuppressionParams {
  readonly workspaceId: string;
  readonly email: string;
  readonly reason: SuppressionReason;
  readonly source: string;
  readonly profileId?: string;
  readonly occurredAt?: string;
  readonly idempotencyKey?: string;
  readonly consentScope?: CanonicalConsentScope;
}

export interface PendingSentEventTemplate {
  readonly workspaceId: string;
  readonly deliveryId: string;
  readonly provider: MailProviderDispatch["provider"];
  readonly reputationPool?: ReputationPool;
  readonly occurredAtMs: number;
  readonly recipientEmailHmac?: string;
  readonly recipientProfileId?: string;
  readonly consentScope?: CanonicalConsentScope;
  readonly campaignId?: string;
  readonly journeyRunId?: string;
  readonly templateVersionId?: string;
}

function buildMessageSentEvent(
  template: PendingSentEventTemplate,
  providerMessageId: string,
): CanonicalMessagingEvent {
  return {
    protocol_version: "archway.event.v1",
    event_id: `msg_sent_${template.deliveryId}`,
    tenant_id: template.workspaceId,
    type: "track",
    event_name: "message_sent",
    occurred_at: new Date(template.occurredAtMs).toISOString(),
    source: "server",
    identity: {
      instance_id: null,
      session_id: null,
      user_id: template.recipientProfileId ?? null,
    },
    ...(template.consentScope !== undefined ? { consent: { scope: template.consentScope } } : {}),
    properties: {
      channel: "email",
      message_id: providerMessageId,
      delivery_id: template.deliveryId,
      provider: template.provider,
      ...(template.reputationPool ? { reputation_pool: template.reputationPool } : {}),
      ...(template.campaignId ? { campaign_id: template.campaignId } : {}),
      ...(template.journeyRunId ? { journey_run_id: template.journeyRunId } : {}),
      ...(template.templateVersionId ? { template_id: template.templateVersionId } : {}),
    },
  };
}

export type SendIdempotencyState = "dispatching" | "unknown" | "completed";

export interface SendIdempotencyRecord {
  readonly state: SendIdempotencyState;
  readonly workspaceId: string;
  readonly deliveryId: string;
  readonly provider: MailProviderDispatch["provider"];
  readonly occurredAtMs: number;
  readonly countsForDeliverability: boolean;
  readonly recipientEmailHmac?: string;
  readonly result: SendEmailResult;
  readonly sentRecorded: boolean;
  readonly eventPublished: boolean;
  readonly pendingEvent?: CanonicalMessagingEvent;
  readonly eventTemplate?: PendingSentEventTemplate;
}

export interface SendIdempotencyRunContext {
  readonly existing: SendIdempotencyRecord | null;
  markDispatchStarted(params: {
    readonly workspaceId: string;
    readonly deliveryId: string;
    readonly provider: MailProviderDispatch["provider"];
    readonly occurredAtMs: number;
    readonly countsForDeliverability: boolean;
    readonly eventTemplate: PendingSentEventTemplate;
  }): Promise<void> | void;
  markDispatchUnknown(): Promise<void> | void;
  recordResult(
    result: SendEmailResult,
    options?: {
      readonly workspaceId?: string;
      readonly recipientEmailHmac?: string;
      readonly occurredAtMs?: number;
      readonly countsForDeliverability?: boolean;
      readonly sentRecorded?: boolean;
      readonly eventPublished?: boolean;
      readonly pendingEvent?: CanonicalMessagingEvent;
    },
  ): Promise<void> | void;
  markSentRecorded(): Promise<void> | void;
  markEventPublished(): Promise<void> | void;
}

/**
 * Durable claim request for one fresh batch item, persisted before the provider is called. `tenantKey`
 * and `fromEmail` let a store join sender-domain readiness that varies within a workspace.
 * `UnifiedSenderService` always sets both. They are optional only so existing code that builds intents
 * keeps compiling.
 */
export interface SendDispatchIntent {
  readonly scopedKey: string;
  readonly stream: MailStream;
  readonly recipientEmailHmac: string;
  readonly workspaceId: string;
  readonly tenantKey?: string;
  readonly fromEmail?: string;
  readonly deliveryId: string;
  readonly provider: MailProviderDispatch["provider"];
  readonly occurredAtMs: number;
  readonly countsForDeliverability: boolean;
  readonly eventTemplate: PendingSentEventTemplate;
}

/**
 * Per-key outcome of `markDispatchStartedBatch`. A store may refuse a claim it cannot make atomically
 * (for example a suppression or erasure written after preflight, a tenant that became unready, or a
 * concurrent writer that already owns the key). Refused items are never passed to the provider.
 */
export type SendDispatchClaim =
  | { readonly claimed: true }
  | {
      readonly claimed: false;
      readonly blockedReason: "suppressed";
      readonly suppressReason: SuppressionReason;
    }
  | {
      readonly claimed: false;
      readonly blockedReason: "paused_deliverability" | "missing_postal_address" | "conflict";
    };

export interface SendIdempotencyResultEntry {
  readonly scopedKey: string;
  readonly result: SendEmailResult;
  readonly workspaceId: string;
  readonly countsForDeliverability: boolean;
  readonly sentRecorded: boolean;
  readonly eventPublished: boolean;
  readonly recipientEmailHmac?: string;
  readonly occurredAtMs?: number;
  readonly pendingEvent?: CanonicalMessagingEvent;
}

/** `true` marks that bookkeeping step done on a `completed` record. `false` leaves it unchanged. */
export interface SendIdempotencyBookkeepingEntry {
  readonly scopedKey: string;
  readonly sentRecorded: boolean;
  readonly eventPublished: boolean;
}

/**
 * Batch form of `SendIdempotencyRunContext`. `sendBatch` calls each method at most once per batch. A SQL
 * store may need more than one statement for a method (for example guard locks before the claim). Each
 * write MUST be durably committed before its promise resolves:
 * - `existing`: records for the keys this batch owns (absent key = no record).
 * - `busy`: keys another active `runOnce` / `runBatch` owns. The batch must not dispatch or write them.
 * - `markDispatchStartedBatch`: atomic dispatch-intent claim. A key missing from the returned map is
 *   treated as refused with `blockedReason: "conflict"`. The service sends every claimed key without a
 *   second guard, so the claim must re-check suppression, erasure, and readiness in a current view.
 * - `markDispatchUnknownBatch`: moves `dispatching` records to `unknown` (stale claims found at load, and
 *   failed or lost dispatches).
 * - `recordResultBatch`: persists accepted sends and finalizable suppressions before any bookkeeping.
 * - `recordDispatchOutcomesBatch` (optional): both of the previous two writes in one statement. When
 *   present, the service calls it once instead of the pair.
 * - `markBookkeepingBatch`: records completed deliverability counting and event publication.
 */
export interface SendIdempotencyBatchContext {
  readonly existing: ReadonlyMap<string, SendIdempotencyRecord>;
  readonly busy: ReadonlySet<string>;
  markDispatchStartedBatch(
    intents: readonly SendDispatchIntent[],
  ): Promise<ReadonlyMap<string, SendDispatchClaim>>;
  markDispatchUnknownBatch(scopedKeys: readonly string[]): Promise<void>;
  recordResultBatch(entries: readonly SendIdempotencyResultEntry[]): Promise<void>;
  recordDispatchOutcomesBatch?(params: {
    readonly unknownKeys: readonly string[];
    readonly results: readonly SendIdempotencyResultEntry[];
  }): Promise<void>;
  markBookkeepingBatch(entries: readonly SendIdempotencyBookkeepingEntry[]): Promise<void>;
}

/**
 * Durable single-flight send idempotency store.
 * Implementations exposing operator reconciliation for `"unknown"` / stale `"dispatching"` records
 * MUST reject reconciliation while an active `runOnce` or `runBatch` operation owns the same `scopedKey`,
 * and when confirming `"mark_sent"`, MUST preserve or reconstruct the `message_sent` `pendingEvent`
 * with `eventPublished: false` and preserve `countsForDeliverability` so the event sink receives
 * the confirmed delivery on retry without mis-scoping deliverability counters.
 */
export interface SendIdempotencyStore {
  runOnce(
    scopedKey: string,
    run: (ctx: SendIdempotencyRunContext) => Promise<SendEmailResult>,
  ): Promise<SendEmailResult>;
  /**
   * Optional batch single-flight. Takes ownership of every distinct key in `scopedKeys` that no other
   * operation owns, reports the rest in `ctx.busy`, and releases ownership when `run` settles.
   * A `runOnce` on a key a batch owns waits for the batch to settle, then runs against the stored record.
   *
   * Contract for a SQL store:
   * - `runOnce`, `runBatch`, and operator reconciliation share one ownership protocol that covers keys
   *   with and without a stored record, for example durable lease rows or sorted session advisory locks on
   *   a pinned connection. Ownership is released on every exit path.
   * - Never hold one SQL transaction open across provider I/O. Each context write commits before it
   *   resolves, so `markDispatchStartedBatch` has committed every `dispatching` intent before any send.
   * - The guarded claim takes locks in the same order as suppression, erasure, and readiness writers, and
   *   reads those guard tables in a snapshot taken after the locks are held. A `READ COMMITTED` anti-join
   *   in the same statement reads a snapshot from before the lock wait and can miss a committed erasure.
   * - If `runBatch` rejects after `run` resolved (an ownership-release failure), `sendBatch` still returns
   *   the outcomes `run` produced, because every item's state was already committed. Report the release
   *   failure from the store. If `runBatch` rejects before `run` resolved, `sendBatch` rejects.
   */
  runBatch?<T>(
    scopedKeys: readonly string[],
    run: (ctx: SendIdempotencyBatchContext) => Promise<T>,
  ): Promise<T>;
}

function toUnknownRecord(current: SendIdempotencyRecord): SendIdempotencyRecord {
  const recipientEmailHmac =
    current.recipientEmailHmac ?? current.eventTemplate?.recipientEmailHmac;
  return {
    state: "unknown",
    workspaceId: current.workspaceId,
    deliveryId: current.deliveryId,
    provider: current.provider,
    occurredAtMs: current.occurredAtMs,
    countsForDeliverability: current.countsForDeliverability,
    ...(recipientEmailHmac !== undefined ? { recipientEmailHmac } : {}),
    result: {
      ok: false,
      deliveryId: current.deliveryId,
      provider: current.provider,
      status: "unknown",
    },
    sentRecorded: true,
    eventPublished: true,
    ...(current.eventTemplate !== undefined ? { eventTemplate: current.eventTemplate } : {}),
  };
}

export class InMemorySendIdempotencyStore implements SendIdempotencyStore {
  private readonly records = new Map<string, SendIdempotencyRecord>();
  private readonly inFlight = new Map<string, Promise<SendEmailResult>>();
  private readonly batchOwned = new Map<string, Promise<void>>();

  reconcileUnknown(
    scopedKey: string,
    resolution:
      | { readonly action: "allow_retry" }
      | { readonly action: "mark_sent"; readonly providerMessageId: string },
  ): boolean {
    if (this.inFlight.has(scopedKey) || this.batchOwned.has(scopedKey)) {
      throw new ActiveDispatchInFlightError(scopedKey);
    }
    const current = this.records.get(scopedKey);
    if (!current || (current.state !== "unknown" && current.state !== "dispatching")) {
      return false;
    }
    if (resolution.action === "allow_retry") {
      this.records.delete(scopedKey);
      return true;
    }
    const template: PendingSentEventTemplate = current.eventTemplate ?? {
      workspaceId: current.workspaceId,
      deliveryId: current.deliveryId,
      provider: current.provider,
      reputationPool: current.countsForDeliverability ? "marketing" : "transactional",
      occurredAtMs: current.occurredAtMs,
    };
    const pendingEvent = buildMessageSentEvent(template, resolution.providerMessageId);
    const recipientEmailHmac =
      current.recipientEmailHmac ?? current.eventTemplate?.recipientEmailHmac;
    this.records.set(scopedKey, {
      state: "completed",
      workspaceId: current.workspaceId,
      deliveryId: current.deliveryId,
      provider: current.provider,
      occurredAtMs: current.occurredAtMs,
      countsForDeliverability: current.countsForDeliverability,
      ...(recipientEmailHmac !== undefined ? { recipientEmailHmac } : {}),
      result: {
        ok: true,
        deliveryId: current.deliveryId,
        provider: current.provider,
        providerMessageId: resolution.providerMessageId,
        status: "sent",
      },
      sentRecorded: !current.countsForDeliverability,
      eventPublished: false,
      pendingEvent,
    });
    return true;
  }

  private markDispatchStartedFor(
    scopedKey: string,
    params: Parameters<SendIdempotencyRunContext["markDispatchStarted"]>[0],
  ): void {
    const { workspaceId, deliveryId, provider, occurredAtMs, countsForDeliverability } = params;
    const { eventTemplate } = params;
    this.records.set(scopedKey, {
      state: "dispatching",
      workspaceId,
      deliveryId,
      provider,
      occurredAtMs,
      countsForDeliverability,
      ...(eventTemplate.recipientEmailHmac !== undefined
        ? { recipientEmailHmac: eventTemplate.recipientEmailHmac }
        : {}),
      result: {
        ok: false,
        deliveryId,
        provider,
        status: "unknown",
      },
      sentRecorded: true,
      eventPublished: true,
      eventTemplate,
    });
  }

  private markDispatchUnknownFor(scopedKey: string): void {
    const current = this.records.get(scopedKey);
    if (current && current.state === "dispatching") {
      this.records.set(scopedKey, toUnknownRecord(current));
    }
  }

  private recordResultFor(
    scopedKey: string,
    result: SendEmailResult,
    options?: Parameters<SendIdempotencyRunContext["recordResult"]>[1],
  ): void {
    const existing = this.records.get(scopedKey);
    const workspaceId = options?.workspaceId ?? existing?.workspaceId ?? "";
    const occurredAtMs = options?.occurredAtMs ?? existing?.occurredAtMs ?? Date.now();
    const countsForDeliverability =
      options?.countsForDeliverability ?? existing?.countsForDeliverability ?? false;
    const recipientEmailHmac =
      options?.recipientEmailHmac ??
      existing?.recipientEmailHmac ??
      existing?.eventTemplate?.recipientEmailHmac;
    this.records.set(scopedKey, {
      state: "completed",
      workspaceId,
      deliveryId: result.deliveryId,
      provider: result.provider,
      occurredAtMs,
      countsForDeliverability,
      ...(recipientEmailHmac !== undefined ? { recipientEmailHmac } : {}),
      result,
      sentRecorded: options?.sentRecorded ?? true,
      eventPublished: options?.eventPublished ?? true,
      ...(options?.pendingEvent !== undefined ? { pendingEvent: options.pendingEvent } : {}),
    });
  }

  private markSentRecordedFor(scopedKey: string): void {
    const current = this.records.get(scopedKey);
    if (current && current.state === "completed") {
      this.records.set(scopedKey, { ...current, sentRecorded: true });
    }
  }

  private markEventPublishedFor(scopedKey: string): void {
    const current = this.records.get(scopedKey);
    if (current && current.state === "completed") {
      this.records.set(scopedKey, {
        state: current.state,
        workspaceId: current.workspaceId,
        deliveryId: current.deliveryId,
        provider: current.provider,
        occurredAtMs: current.occurredAtMs,
        countsForDeliverability: current.countsForDeliverability,
        ...(current.recipientEmailHmac !== undefined
          ? { recipientEmailHmac: current.recipientEmailHmac }
          : {}),
        result: current.result,
        sentRecorded: current.sentRecorded,
        eventPublished: true,
      });
    }
  }

  runOnce(
    scopedKey: string,
    run: (ctx: SendIdempotencyRunContext) => Promise<SendEmailResult>,
  ): Promise<SendEmailResult> {
    const cached = this.records.get(scopedKey);
    if (cached) {
      if (cached.state === "completed" && cached.sentRecorded && cached.eventPublished) {
        return Promise.resolve(cached.result);
      }
      if (cached.state === "unknown") {
        return Promise.resolve(cached.result);
      }
    }

    const active = this.inFlight.get(scopedKey);
    if (active) return active;

    const batch = this.batchOwned.get(scopedKey);
    if (batch) return batch.then(() => this.runOnce(scopedKey, run));

    if (cached && cached.state === "dispatching") {
      const unknownRecord = toUnknownRecord(cached);
      this.records.set(scopedKey, unknownRecord);
      return Promise.resolve(unknownRecord.result);
    }

    const op = Promise.resolve()
      .then(() =>
        run({
          existing: cached ?? null,
          markDispatchStarted: (params) => this.markDispatchStartedFor(scopedKey, params),
          markDispatchUnknown: () => this.markDispatchUnknownFor(scopedKey),
          recordResult: (result, options) => this.recordResultFor(scopedKey, result, options),
          markSentRecorded: () => this.markSentRecordedFor(scopedKey),
          markEventPublished: () => this.markEventPublishedFor(scopedKey),
        }),
      )
      .finally(() => {
        this.inFlight.delete(scopedKey);
      });
    this.inFlight.set(scopedKey, op);
    return op;
  }

  runBatch<T>(
    scopedKeys: readonly string[],
    run: (ctx: SendIdempotencyBatchContext) => Promise<T>,
  ): Promise<T> {
    const owned = new Set<string>();
    const busy = new Set<string>();
    for (const key of scopedKeys) {
      if (this.inFlight.has(key) || this.batchOwned.has(key)) busy.add(key);
      else owned.add(key);
    }
    let release!: () => void;
    const settled = new Promise<void>((resolve) => {
      release = resolve;
    });
    const existing = new Map<string, SendIdempotencyRecord>();
    for (const key of owned) {
      this.batchOwned.set(key, settled);
      const record = this.records.get(key);
      if (record) existing.set(key, record);
    }
    const assertOwned = (key: string): void => {
      if (!owned.has(key)) {
        throw new Error(`runBatch context does not own idempotency key "${key}".`);
      }
    };

    return Promise.resolve()
      .then(() =>
        run({
          existing,
          busy,
          markDispatchStartedBatch: async (intents) => {
            intents.forEach((intent) => assertOwned(intent.scopedKey));
            const claims = new Map<string, SendDispatchClaim>();
            for (const intent of intents) {
              if (this.records.has(intent.scopedKey)) {
                claims.set(intent.scopedKey, { claimed: false, blockedReason: "conflict" });
                continue;
              }
              this.markDispatchStartedFor(intent.scopedKey, intent);
              claims.set(intent.scopedKey, { claimed: true });
            }
            return claims;
          },
          markDispatchUnknownBatch: async (keys) => {
            keys.forEach(assertOwned);
            keys.forEach((key) => this.markDispatchUnknownFor(key));
          },
          recordResultBatch: async (entries) => {
            entries.forEach((entry) => assertOwned(entry.scopedKey));
            for (const { scopedKey, result, ...options } of entries) {
              this.recordResultFor(scopedKey, result, options);
            }
          },
          markBookkeepingBatch: async (entries) => {
            entries.forEach((entry) => assertOwned(entry.scopedKey));
            for (const entry of entries) {
              if (entry.sentRecorded) this.markSentRecordedFor(entry.scopedKey);
              if (entry.eventPublished) this.markEventPublishedFor(entry.scopedKey);
            }
          },
        }),
      )
      .finally(() => {
        for (const key of owned) this.batchOwned.delete(key);
        release();
      });
  }
}

export interface FeedbackResult {
  readonly event: CanonicalMessagingEvent;
  readonly deliverability: DeliverabilityEvaluation;
}

export interface FeedbackDedupeRecord {
  readonly result: FeedbackResult;
  readonly eventPublished: boolean;
}

export interface FeedbackDedupeRunContext {
  readonly existing: FeedbackDedupeRecord | null;
  recordResult(
    result: FeedbackResult,
    options?: { readonly eventPublished?: boolean },
  ): Promise<void> | void;
  markEventPublished(): Promise<void> | void;
}

export interface FeedbackDedupeStore {
  runOnce(
    dedupeKey: string,
    run: (ctx: FeedbackDedupeRunContext) => Promise<FeedbackResult>,
  ): Promise<FeedbackResult>;
}

export class InMemoryFeedbackDedupeStore implements FeedbackDedupeStore {
  private readonly completed = new Map<string, FeedbackDedupeRecord>();
  private readonly inFlight = new Map<string, Promise<FeedbackResult>>();

  runOnce(
    dedupeKey: string,
    run: (ctx: FeedbackDedupeRunContext) => Promise<FeedbackResult>,
  ): Promise<FeedbackResult> {
    const cached = this.completed.get(dedupeKey);
    if (cached && cached.eventPublished) return Promise.resolve(cached.result);

    const active = this.inFlight.get(dedupeKey);
    if (active) return active;

    const op = Promise.resolve()
      .then(() =>
        run({
          existing: cached ?? null,
          recordResult: (result, options) => {
            this.completed.set(dedupeKey, {
              result,
              eventPublished: options?.eventPublished ?? true,
            });
          },
          markEventPublished: () => {
            const current = this.completed.get(dedupeKey);
            if (current) {
              this.completed.set(dedupeKey, { ...current, eventPublished: true });
            }
          },
        }),
      )
      .finally(() => {
        this.inFlight.delete(dedupeKey);
      });
    this.inFlight.set(dedupeKey, op);
    return op;
  }
}

export interface SendBatchOptions {
  /**
   * Maximum concurrent `sendRaw` (or `send`, without `runBatch`) calls for the whole `sendBatch` call,
   * shared across the marketing and transactional providers. Default: 24.
   */
  readonly providerConcurrency?: number;
}

/**
 * One outcome per `sendBatch` request, in input order. `ok: false` carries the error that `send` would
 * have thrown for that item (provider transport or bookkeeping failure). Its idempotency state is still
 * persisted, so a retry with the same key never re-sends.
 */
export type SendBatchItemOutcome =
  | { readonly ok: true; readonly result: SendEmailResult }
  | { readonly ok: false; readonly error: unknown };

export interface SenderPort {
  checkMailability(params: {
    readonly workspaceId: string;
    readonly email: string;
    readonly stream: MailStream;
    readonly hasMarketingConsent?: boolean;
    readonly consentScope?: CanonicalConsentScope;
  }): Promise<
    | { readonly mailable: true }
    | {
        readonly mailable: false;
        readonly reason:
          | SuppressionReason
          | "missing_consent"
          | "paused_deliverability"
          | "missing_postal_address";
      }
  >;
  send(req: SendEmailRequest): Promise<SendEmailResult>;
  /**
   * Optional so existing `SenderPort` implementations keep compiling. `UnifiedSenderService` always
   * implements it.
   */
  sendBatch?(
    requests: readonly SendEmailRequest[],
    options?: SendBatchOptions,
  ): Promise<readonly SendBatchItemOutcome[]>;
  recordSuppression(params: RecordSuppressionParams): Promise<CanonicalMessagingEvent>;
  handleFeedback(params: MailFeedbackParams): Promise<FeedbackResult>;
  handleSesFeedback(params: SesFeedbackParams): Promise<FeedbackResult>;
}

const isMarketingLike = (stream: MailStream): boolean =>
  stream === "marketing" || stream === "reviews_request";

function resolveSuppressionConsentScope(
  reason: SuppressionReason,
  explicitScope?: CanonicalConsentScope,
): CanonicalConsentScope | undefined {
  if (reason === "erased_tombstone") {
    return "denied";
  }
  if (reason === "unsubscribe" || reason === "spam_complaint" || reason === "manual_suppressed") {
    return explicitScope !== undefined && explicitScope !== "marketing"
      ? explicitScope
      : "analytics";
  }
  return explicitScope;
}

function redactTombstonedEvent(ev: CanonicalMessagingEvent): CanonicalMessagingEvent {
  return {
    ...ev,
    identity: {
      ...ev.identity,
      user_id: null,
    },
    consent: { scope: "denied" },
  };
}

function scopedIdempotencyKey(workspaceId: string, idempotencyKey: string): string {
  return `${encodeURIComponent(workspaceId)}:${idempotencyKey}`;
}

function normalizeFeedbackProvider(provider: FeedbackProvider): MailProviderDispatch["provider"] {
  return provider === "ses" ? "ses_tenant" : provider;
}

function feedbackProviderPrefix(provider: MailProviderDispatch["provider"]): string {
  return provider === "ses_tenant" ? "ses" : provider;
}

function scopedFeedbackKey(
  workspaceId: string,
  provider: MailProviderDispatch["provider"],
  reputationPool: ReputationPool,
  kind: "delivery" | "hard_bounce" | "soft_bounce" | "complaint",
  providerMessageId: string,
  recipientEmailHmac: string,
): string {
  return JSON.stringify([
    workspaceId,
    provider,
    reputationPool,
    kind,
    providerMessageId,
    recipientEmailHmac,
  ]);
}

function normalizeHttpsUnsubscribeBaseUrl(raw: string | undefined): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (trimmed.length === 0) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:") return null;
  if (!parsed.hostname) return null;
  const host = parsed.hostname.toLowerCase();
  if (host === "invalid" || host.endsWith(".invalid")) return null;
  if (parsed.username || parsed.password || parsed.search || parsed.hash) return null;
  const cleanPath = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${cleanPath}`;
}

type MailabilityParams = Parameters<SenderPort["checkMailability"]>[0];
type MailabilityVerdict = Awaited<ReturnType<SenderPort["checkMailability"]>>;
type UnmailableReason = Extract<MailabilityVerdict, { readonly mailable: false }>["reason"];
type TenantStats = Awaited<ReturnType<TenantDeliverabilityStore["getStats"]>>;
type SuppressionLookup = PromiseSettledResult<SuppressionRecord | null>;

function mailabilityParamsFor(req: SendEmailRequest): MailabilityParams {
  return {
    workspaceId: req.workspaceId,
    email: req.toEmail,
    stream: req.stream,
    ...(req.hasMarketingConsent !== undefined
      ? { hasMarketingConsent: req.hasMarketingConsent }
      : {}),
    ...(req.consentScope !== undefined ? { consentScope: req.consentScope } : {}),
  };
}

/** Mailability rules after the suppression lookup. Reads tenant stats only when a rule needs them. */
async function evaluateMailability(
  suppressed: SuppressionRecord | null,
  params: MailabilityParams,
  loadTenant: () => Promise<TenantStats>,
): Promise<MailabilityVerdict> {
  if (suppressed) {
    if (
      suppressed.reason === "erased_tombstone" ||
      suppressed.reason === "hard_bounce" ||
      suppressed.reason === "invalid_email" ||
      isMarketingLike(params.stream)
    ) {
      return { mailable: false, reason: suppressed.reason };
    }
  }

  if (isMarketingLike(params.stream)) {
    if (
      params.hasMarketingConsent !== true ||
      (params.consentScope !== undefined && params.consentScope !== "marketing")
    ) {
      return { mailable: false, reason: "missing_consent" };
    }
    const tenant = await loadTenant();
    if (!tenant.physicalPostalAddress || tenant.physicalPostalAddress.trim().length === 0) {
      return { mailable: false, reason: "missing_postal_address" };
    }
    if (
      tenant.status === "paused_complaint_rate" ||
      tenant.status === "paused_bounce_rate" ||
      tenant.status === "suspended_manual"
    ) {
      return { mailable: false, reason: "paused_deliverability" };
    }
  }

  return { mailable: true };
}

/**
 * Maps an unmailable reason to its send result and whether it may be finalized in the idempotency store.
 * Temporary deliverability pauses and fixable tenant configuration (missing postal address) must NOT be
 * finalized so queued logical sends can be retried under their original key once resolved.
 */
function unmailableResult(
  reason: UnmailableReason,
  deliveryId: string,
  provider: MailProviderDispatch["provider"],
): { readonly result: SendEmailResult; readonly finalize: boolean } {
  if (reason === "paused_deliverability") {
    return { finalize: false, result: { ok: false, deliveryId, provider, status: reason } };
  }
  return {
    finalize: reason !== "missing_postal_address",
    result: { ok: false, deliveryId, provider, status: "suppressed", suppressReason: reason },
  };
}

function unknownResultFor(record: SendIdempotencyRecord): SendEmailResult {
  return { ok: false, deliveryId: record.deliveryId, provider: record.provider, status: "unknown" };
}

interface DispatchPlan {
  readonly kind: "dispatch";
  readonly req: SendEmailRequest;
  readonly provider: MailProviderDispatch;
  readonly intent: SendDispatchIntent;
  readonly headers: Record<string, string>;
}

/**
 * Reads the request's payload fields. Callers run it after the dispatch claim and inside their provider
 * error boundary, so a throwing field becomes an `unknown` dispatch, as in `send` before batching.
 */
function providerPayload(plan: DispatchPlan): MailProviderSendPayload {
  const { req, headers, intent } = plan;
  return {
    workspaceId: req.workspaceId,
    tenantKey: req.tenantKey,
    toEmail: req.toEmail,
    fromName: req.fromName,
    fromEmail: req.fromEmail,
    ...(req.replyTo ? { replyTo: req.replyTo } : {}),
    subject: req.subject,
    html: req.html,
    text: req.text,
    headers,
    idempotencyKey: intent.scopedKey,
  };
}

const SNAPSHOT_FIELDS = [
  "idempotencyKey",
  "workspaceId",
  "tenantKey",
  "stream",
  "recipientProfileId",
  "toEmail",
  "fromName",
  "fromEmail",
  "replyTo",
  "subject",
  "html",
  "text",
  "headers",
  "unsubscribeToken",
  "unsubscribeBaseUrl",
  "preferenceUrl",
  "baseReceiptRef",
  "hasMarketingConsent",
  "consentScope",
  "metadata",
] as const satisfies readonly (keyof SendEmailRequest)[];

const METADATA_FIELDS = [
  "sourceApp",
  "campaignId",
  "journeyRunId",
  "templateVersionId",
] as const satisfies readonly (keyof SendEmailRequest["metadata"])[];

/** Copies own enumerable keys, then each declared key present, including inherited getters. */
function copyMetadata(value: object): Record<string, unknown> {
  const copy: Record<string, unknown> = { ...value };
  for (const key of METADATA_FIELDS) {
    if (key in value) copy[key] = (value as Record<string, unknown>)[key];
  }
  return copy;
}

/**
 * Reads each declared field of a caller's request exactly once into a frozen copy, with `headers` and
 * `metadata` shallow-copied and frozen. `metadata` also keeps declared keys inherited through a
 * prototype getter. `sendBatch` uses only the copy for preflight, the claim, the provider payload,
 * and the event, so mutating the caller's object mid-batch cannot change any of them. A field whose
 * read threw rethrows that same error wherever the batch reads it, so the failure surfaces at the same
 * step as before.
 */
function snapshotRequest(req: SendEmailRequest): SendEmailRequest {
  const copy: Record<string, unknown> = {};
  for (const field of SNAPSHOT_FIELDS) {
    try {
      const value: unknown = req[field];
      copy[field] =
        value === null || typeof value !== "object"
          ? value
          : field === "metadata"
            ? Object.freeze(copyMetadata(value))
            : field === "headers"
              ? Object.freeze({ ...value })
              : value;
    } catch (error) {
      Object.defineProperty(copy, field, {
        enumerable: true,
        get: () => {
          throw error;
        },
      });
    }
  }
  return Object.freeze(copy) as unknown as SendEmailRequest;
}

/** True when `ms` is a finite timestamp that `Date` can represent, so `toISOString` cannot throw. */
function isValidTimestamp(ms: number): boolean {
  return Number.isFinite(ms) && !Number.isNaN(new Date(ms).getTime());
}

type FreshSendPlan =
  | {
      readonly kind: "settled";
      readonly result: SendEmailResult;
      readonly finalize: boolean;
    }
  | DispatchPlan;

interface FreshBatchItem {
  readonly key: string;
  readonly req: SendEmailRequest;
  readonly hash: string;
}

/** Pending deliverability counting and event publication for one accepted or replayed item. */
interface BatchBookkeeping {
  readonly scopedKey: string;
  readonly result: SendEmailResult;
  readonly sentRecord?: {
    readonly workspaceId: string;
    readonly eventId: string;
    readonly occurredAtMs: number;
  };
  /** Present when publication is pending. `event` is absent when there is nothing to publish. */
  readonly publish?: {
    readonly workspaceId: string;
    readonly recipientHash: string;
    readonly event?: CanonicalMessagingEvent;
  };
}

const DEFAULT_BATCH_PROVIDER_CONCURRENCY = 24;
const CONFLICT_CLAIM: SendDispatchClaim = { claimed: false, blockedReason: "conflict" };

type Limiter = <R>(task: () => Promise<R>) => Promise<R>;

/** Runs tasks with at most `limit` in flight across every caller that shares the limiter, in FIFO order. */
function createLimiter(limit: number): Limiter {
  let active = 0;
  const waiting: (() => void)[] = [];
  return async (task) => {
    if (active >= limit) await new Promise<void>((resolve) => waiting.push(resolve));
    else active++;
    try {
      return await task();
    } finally {
      const next = waiting.shift();
      if (next) next();
      else active--;
    }
  };
}

/**
 * Dispatches one provider sub-batch and never rejects. A thrown or wrong-length `sendBatch` marks every
 * payload failed (fail-closed). Without `sendBatch`, each payload goes through `sendRaw` under the call's
 * shared limiter and a failure affects only its own item.
 */
async function dispatchToProvider(
  provider: MailProviderDispatch,
  payloads: readonly MailProviderSendPayload[],
  limit: Limiter,
): Promise<readonly MailProviderBatchItemResult[]> {
  if (provider.sendBatch) {
    let results: readonly MailProviderBatchItemResult[];
    try {
      results = await provider.sendBatch(payloads);
    } catch (error) {
      return payloads.map(() => ({ ok: false, error }));
    }
    if (!Array.isArray(results) || results.length !== payloads.length) {
      const error = new Error(
        `Mail provider "${provider.provider}" sendBatch returned ${Array.isArray(results) ? results.length : "a non-array"} results for ${payloads.length} payloads.`,
      );
      return payloads.map(() => ({ ok: false, error }));
    }
    // The provider accepted these payloads, so one unreadable result must fail only its own item.
    // Read slot i inside its own `try`, so a throwing index getter fails only item i.
    return payloads.map((_, i): MailProviderBatchItemResult => {
      try {
        const result = results[i];
        if (result?.ok === false) return { ok: false, error: result.error };
        const providerMessageId: unknown =
          result?.ok === true ? result.providerMessageId : undefined;
        if (typeof providerMessageId === "string") return { ok: true, providerMessageId };
        return {
          ok: false,
          error: new Error(`Mail provider "${provider.provider}" returned a malformed result.`),
        };
      } catch (error) {
        return { ok: false, error };
      }
    });
  }
  return Promise.all(
    payloads.map((payload) =>
      limit(async (): Promise<MailProviderBatchItemResult> => {
        try {
          const { providerMessageId } = await provider.sendRaw(payload);
          return { ok: true, providerMessageId };
        } catch (error) {
          return { ok: false, error };
        }
      }),
    ),
  );
}

/**
 * True when `sendBatch` may use `store.runBatch`. A subclass of `InMemorySendIdempotencyStore` that
 * overrides `runOnce` but inherits `runBatch` would get batch ownership that ignores its own `runOnce`
 * single-flight, so it takes the `send` path instead.
 */
function hasCompatibleRunBatch(
  store: SendIdempotencyStore,
): store is SendIdempotencyStore & Required<Pick<SendIdempotencyStore, "runBatch">> {
  if (typeof store.runBatch !== "function") return false;
  const base = InMemorySendIdempotencyStore.prototype;
  return !(
    store instanceof InMemorySendIdempotencyStore &&
    store.runBatch === base.runBatch &&
    store.runOnce !== base.runOnce
  );
}

export class UnifiedSenderService implements SenderPort {
  private readonly hmacSecret: string;
  private readonly suppressions: SuppressionStore;
  private readonly deliverability: TenantDeliverabilityStore;
  private readonly marketingProvider: MailProviderDispatch;
  private readonly transactionalProvider: MailProviderDispatch;
  private readonly defaultUnsubscribeBaseUrl?: string;
  private readonly idempotencyStore: SendIdempotencyStore;
  private readonly feedbackDedupeStore: FeedbackDedupeStore;
  private readonly now: () => number;
  private readonly onEvent?: (event: CanonicalMessagingEvent) => void | Promise<void>;
  private readonly onEventBatch?: (
    events: readonly CanonicalMessagingEvent[],
  ) => void | Promise<void>;

  constructor(options: {
    readonly hmacSecret: string;
    readonly suppressions: SuppressionStore;
    readonly deliverability: TenantDeliverabilityStore;
    readonly marketingProvider: MailProviderDispatch;
    readonly transactionalProvider?: MailProviderDispatch;
    readonly defaultUnsubscribeBaseUrl?: string;
    readonly idempotencyStore?: SendIdempotencyStore;
    readonly feedbackDedupeStore?: FeedbackDedupeStore;
    readonly now?: () => number;
    readonly onEvent?: (event: CanonicalMessagingEvent) => void | Promise<void>;
    /**
     * Optional batch event sink. With a compatible `idempotencyStore.runBatch`, `sendBatch` calls it
     * once per workspace in the batch, with that workspace's events, after that workspace's post-send
     * suppression read. On the `runOnce`-only fallback, each item runs through `send`, so each event
     * goes out alone. Without it, `sendBatch` calls `onEvent` per event. When `onEvent` is omitted, single-event paths call `onEventBatch` with
     * one event.
     */
    readonly onEventBatch?: (events: readonly CanonicalMessagingEvent[]) => void | Promise<void>;
  }) {
    if (!options.hmacSecret || options.hmacSecret.length === 0) {
      throw new Error("UnifiedSenderService requires a non-empty hmacSecret");
    }
    const liveProviders: string[] = [];
    if (options.marketingProvider.provider !== "capture") {
      liveProviders.push(options.marketingProvider.provider);
    }
    if (
      options.transactionalProvider &&
      options.transactionalProvider.provider !== "capture" &&
      !liveProviders.includes(options.transactionalProvider.provider)
    ) {
      liveProviders.push(options.transactionalProvider.provider);
    }
    if (liveProviders.length > 0 && !options.idempotencyStore) {
      throw new Error(
        `UnifiedSenderService requires an explicit idempotencyStore when configured with a live mail provider (${liveProviders.join(", ")}); refusing to silently fall back to process-local InMemorySendIdempotencyStore.`,
      );
    }
    this.hmacSecret = options.hmacSecret;
    this.suppressions = options.suppressions;
    this.deliverability = options.deliverability;
    this.marketingProvider = options.marketingProvider;
    this.transactionalProvider = options.transactionalProvider ?? options.marketingProvider;
    if (options.defaultUnsubscribeBaseUrl !== undefined) {
      this.defaultUnsubscribeBaseUrl = options.defaultUnsubscribeBaseUrl;
    }
    this.idempotencyStore = options.idempotencyStore ?? new InMemorySendIdempotencyStore();
    this.feedbackDedupeStore = options.feedbackDedupeStore ?? new InMemoryFeedbackDedupeStore();
    this.now = options.now ?? (() => Date.now());
    if (options.onEvent) {
      this.onEvent = options.onEvent;
    } else if (options.onEventBatch) {
      const onEventBatch = options.onEventBatch;
      this.onEvent = (event) => onEventBatch([event]);
    }
    if (options.onEventBatch) this.onEventBatch = options.onEventBatch;
  }

  private workspaceKey(workspaceId: string): string {
    return deriveWorkspaceHmacKey(this.hmacSecret, workspaceId);
  }

  private recipientEmailHmac(workspaceId: string, email: string): string {
    return emailHmac(this.workspaceKey(workspaceId), email);
  }

  private async isTombstonedRecipient(
    workspaceId: string,
    recipientHash: string,
  ): Promise<boolean> {
    return (await this.suppressions.get(workspaceId, recipientHash))?.reason === "erased_tombstone";
  }

  private async sanitizeForTombstone(
    workspaceId: string,
    recipientHash: string,
    ev: CanonicalMessagingEvent,
  ): Promise<CanonicalMessagingEvent> {
    return (await this.isTombstonedRecipient(workspaceId, recipientHash))
      ? redactTombstonedEvent(ev)
      : ev;
  }

  async checkMailability(params: MailabilityParams): Promise<MailabilityVerdict> {
    const hash = this.recipientEmailHmac(params.workspaceId, params.email);
    const suppressed = await this.suppressions.get(params.workspaceId, hash);
    return evaluateMailability(suppressed, params, () =>
      this.deliverability.getStats(params.workspaceId),
    );
  }

  /**
   * Runs every preflight rule for a request that has no idempotency record yet: suppression, consent,
   * postal address, deliverability pause, RFC 8058 token and URL checks. Shared by `send` and `sendBatch`.
   * `recipientHash` runs only on the eligible path, so a refused send reads no more request fields.
   * Throws a `RangeError` before any claim when the clock returns a timestamp `Date` cannot represent.
   */
  private planFreshSend(
    req: SendEmailRequest,
    scopedKey: string,
    recipientHash: () => string,
    check: MailabilityVerdict,
  ): FreshSendPlan {
    const deliveryId = `del_${randomUUID()}`;
    const marketingStream = isMarketingLike(req.stream);
    const provider = marketingStream ? this.marketingProvider : this.transactionalProvider;

    if (!check.mailable) {
      return { kind: "settled", ...unmailableResult(check.reason, deliveryId, provider.provider) };
    }

    const headers: Record<string, string> = {};
    if (req.headers) {
      for (const [key, value] of Object.entries(req.headers)) {
        const lower = key.toLowerCase();
        if (
          marketingStream &&
          (lower === "list-unsubscribe" || lower === "list-unsubscribe-post")
        ) {
          continue;
        }
        headers[key] = value;
      }
    }
    if (marketingStream) {
      const rejected = (
        suppressReason: NonNullable<SendEmailResult["suppressReason"]>,
      ): FreshSendPlan => ({
        kind: "settled",
        finalize: false,
        result: {
          ok: false,
          deliveryId,
          provider: provider.provider,
          status: "rejected",
          suppressReason,
        },
      });
      if (!req.unsubscribeToken) {
        return rejected("missing_unsubscribe_token");
      }
      const wsKey = this.workspaceKey(req.workspaceId);
      const expectedRecipientHash = emailHmac(wsKey, req.toEmail);
      const verified = verifyUnsubscribeToken(
        req.unsubscribeToken,
        wsKey,
        Math.floor(this.now() / 1000),
      );
      const tokenValid =
        verified.ok &&
        verified.workspaceId === req.workspaceId &&
        verified.emailHmac.length === expectedRecipientHash.length &&
        timingSafeEqual(
          Buffer.from(verified.emailHmac, "utf8"),
          Buffer.from(expectedRecipientHash, "utf8"),
        );
      if (!tokenValid) {
        return rejected("invalid_unsubscribe_token");
      }
      const unsubBaseUrl = normalizeHttpsUnsubscribeBaseUrl(
        req.unsubscribeBaseUrl ?? this.defaultUnsubscribeBaseUrl,
      );
      if (!unsubBaseUrl) {
        return rejected("missing_unsubscribe_url");
      }
      const unsubUrl = `${unsubBaseUrl}/one-click?token=${encodeURIComponent(req.unsubscribeToken)}`;
      headers["List-Unsubscribe"] = `<${unsubUrl}>`;
      headers["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click";
    }

    const occurredAtMs = this.now();
    if (!isValidTimestamp(occurredAtMs)) {
      throw new RangeError(`Sender clock returned an invalid timestamp: ${String(occurredAtMs)}`);
    }
    const recipientEmailHmac = recipientHash();
    // Scope deliverability denominator strictly to the marketing/SES reputation pool:
    // separate transactional providers (e.g. Resend) must not dilute SES bounce/complaint rates,
    // while transactional/support mail sharing the same SES provider instance DOES share its pool.
    const countsForDeliverability = provider === this.marketingProvider;
    const resolvedConsentScope: CanonicalConsentScope | undefined = marketingStream
      ? "marketing"
      : req.consentScope;
    const eventTemplate: PendingSentEventTemplate = {
      workspaceId: req.workspaceId,
      deliveryId,
      provider: provider.provider,
      reputationPool: countsForDeliverability ? "marketing" : "transactional",
      occurredAtMs,
      recipientEmailHmac,
      ...(req.recipientProfileId !== undefined
        ? { recipientProfileId: req.recipientProfileId }
        : {}),
      ...(resolvedConsentScope !== undefined ? { consentScope: resolvedConsentScope } : {}),
      ...(req.metadata.campaignId !== undefined ? { campaignId: req.metadata.campaignId } : {}),
      ...(req.metadata.journeyRunId !== undefined
        ? { journeyRunId: req.metadata.journeyRunId }
        : {}),
      ...(req.metadata.templateVersionId !== undefined
        ? { templateVersionId: req.metadata.templateVersionId }
        : {}),
    };
    return {
      kind: "dispatch",
      req,
      provider,
      intent: {
        scopedKey,
        stream: req.stream,
        recipientEmailHmac,
        workspaceId: req.workspaceId,
        deliveryId,
        provider: provider.provider,
        occurredAtMs,
        countsForDeliverability,
        eventTemplate,
      },
      headers,
    };
  }

  send(req: SendEmailRequest): Promise<SendEmailResult> {
    const scopedKey = scopedIdempotencyKey(req.workspaceId, req.idempotencyKey);
    return this.idempotencyStore.runOnce(scopedKey, async (ctx) => {
      if (ctx.existing) {
        if (ctx.existing.state === "dispatching" || ctx.existing.state === "unknown") {
          if (ctx.existing.state === "dispatching") {
            await ctx.markDispatchUnknown();
          }
          return unknownResultFor(ctx.existing);
        }
        let bookkeepingError: unknown = null;
        if (
          !ctx.existing.sentRecorded &&
          ctx.existing.countsForDeliverability &&
          ctx.existing.result.status === "sent"
        ) {
          try {
            await this.deliverability.recordSent(
              req.workspaceId,
              ctx.existing.result.deliveryId,
              ctx.existing.occurredAtMs,
            );
            await ctx.markSentRecorded();
          } catch (err) {
            bookkeepingError ??= err;
          }
        }
        if (!ctx.existing.eventPublished) {
          try {
            if (ctx.existing.pendingEvent && this.onEvent) {
              const targetWorkspaceId = ctx.existing.workspaceId || req.workspaceId;
              const originalRecipientHash =
                ctx.existing.recipientEmailHmac ??
                ctx.existing.eventTemplate?.recipientEmailHmac ??
                this.recipientEmailHmac(targetWorkspaceId, req.toEmail);
              const eventToPublish = await this.sanitizeForTombstone(
                targetWorkspaceId,
                originalRecipientHash,
                ctx.existing.pendingEvent,
              );
              await this.onEvent(eventToPublish);
            }
            await ctx.markEventPublished();
          } catch (err) {
            bookkeepingError ??= err;
          }
        }
        if (bookkeepingError !== null) {
          throw bookkeepingError;
        }
        return ctx.existing.result;
      }

      const check = await this.checkMailability(mailabilityParamsFor(req));
      const plan = this.planFreshSend(
        req,
        scopedKey,
        () => this.recipientEmailHmac(req.workspaceId, req.toEmail),
        check,
      );
      if (plan.kind === "settled") {
        if (plan.finalize) {
          await ctx.recordResult(plan.result, {
            workspaceId: req.workspaceId,
            countsForDeliverability: false,
            sentRecorded: true,
            eventPublished: true,
          });
        }
        return plan.result;
      }
      const { provider, intent } = plan;
      const { deliveryId, occurredAtMs, countsForDeliverability, eventTemplate } = intent;
      const recipientHash = intent.recipientEmailHmac;

      // Persist a dispatch-started intent BEFORE calling provider.sendRaw so lost provider
      // responses or post-send persistence failures never cause blind duplicate deliveries,
      // retaining original occurrence timestamp, deliverability scope, and canonical event template.
      await ctx.markDispatchStarted({
        workspaceId: req.workspaceId,
        deliveryId,
        provider: provider.provider,
        occurredAtMs,
        countsForDeliverability,
        eventTemplate,
      });

      let sent: { readonly providerMessageId: string };
      try {
        sent = await provider.sendRaw(providerPayload(plan));
      } catch (err) {
        try {
          await ctx.markDispatchUnknown();
        } catch {
          // Retain the persisted "dispatching" record so retries still halt as unknown.
        }
        throw err;
      }

      const result: SendEmailResult = {
        ok: true,
        deliveryId,
        provider: provider.provider,
        providerMessageId: sent.providerMessageId,
        status: "sent",
      };

      const sentEvent = buildMessageSentEvent(eventTemplate, sent.providerMessageId);

      // Persist accepted delivery BEFORE fallible bookkeeping so retries never double-send,
      // while tracking sent-count recording and event publication independently.
      const hasEventSink = this.onEvent !== undefined;
      await ctx.recordResult(result, {
        workspaceId: req.workspaceId,
        recipientEmailHmac: recipientHash,
        occurredAtMs,
        countsForDeliverability,
        sentRecorded: !countsForDeliverability,
        eventPublished: !hasEventSink,
        ...(hasEventSink ? { pendingEvent: sentEvent } : {}),
      });

      let bookkeepingError: unknown = null;
      if (countsForDeliverability) {
        try {
          await this.deliverability.recordSent(req.workspaceId, deliveryId, occurredAtMs);
          await ctx.markSentRecorded();
        } catch (err) {
          bookkeepingError ??= err;
        }
      }
      if (hasEventSink) {
        try {
          const eventToPublish = await this.sanitizeForTombstone(
            req.workspaceId,
            recipientHash,
            sentEvent,
          );
          await this.onEvent?.(eventToPublish);
          await ctx.markEventPublished();
        } catch (err) {
          bookkeepingError ??= err;
        }
      }
      if (bookkeepingError !== null) {
        throw bookkeepingError;
      }

      return result;
    });
  }

  /**
   * Sends many requests with the same per-item guarantees as `send`, returning one outcome per request
   * in input order. Requests sharing an idempotency key are dispatched at most once and share one outcome.
   * Errors after any provider dispatch are reported per item and never reject the whole call. The call
   * rejects only when a store fails before any provider dispatch, and then no item was sent.
   *
   * Each request's fields are read once, at the start of the call, into a frozen copy that every later
   * step uses. Mutating a request object after the call starts changes nothing.
   *
   * With a compatible `idempotencyStore.runBatch`, the batch makes one claim call, one result-write call
   * and one bookkeeping call, plus the optional batch methods on the other stores, the providers, and
   * `onEventBatch` (once per workspace) when present. Without it, each distinct key runs through `send`
   * with bounded concurrency. A subclass that overrides `checkMailability` keeps that override on the batch path.
   *
   * Events are published per workspace, right after that workspace's post-send suppression read. This
   * shortens the window in which an erasure can land between the read and the publish, but cannot close
   * it. A strict erase-before-publish guarantee across processes needs the erasure fence checked
   * atomically at the durable outbox or event sink.
   */
  async sendBatch(
    requests: readonly SendEmailRequest[],
    options?: SendBatchOptions,
  ): Promise<readonly SendBatchItemOutcome[]> {
    const concurrency = options?.providerConcurrency ?? DEFAULT_BATCH_PROVIDER_CONCURRENCY;
    if (!Number.isInteger(concurrency) || concurrency < 1) {
      throw new RangeError("sendBatch providerConcurrency must be a positive integer");
    }
    if (requests.length === 0) return [];
    const limit = createLimiter(concurrency);

    const keys: string[] = [];
    const firstRequestByKey = new Map<string, SendEmailRequest>();
    for (const req of requests.map(snapshotRequest)) {
      const key = scopedIdempotencyKey(req.workspaceId, req.idempotencyKey);
      keys.push(key);
      if (!firstRequestByKey.has(key)) firstRequestByKey.set(key, req);
    }

    let outcomes: ReadonlyMap<string, SendBatchItemOutcome>;
    const store = this.idempotencyStore;
    if (hasCompatibleRunBatch(store)) {
      let produced: ReadonlyMap<string, SendBatchItemOutcome> | undefined;
      try {
        outcomes = await store.runBatch([...firstRequestByKey.keys()], async (ctx) => {
          produced = await this.runSendBatch(firstRequestByKey, ctx, limit);
          return produced;
        });
      } catch (error) {
        // Ownership cleanup failed after every item's state was committed: keep the outcomes.
        if (!produced) throw error;
        outcomes = produced;
      }
    } else {
      const settled = await Promise.all(
        [...firstRequestByKey].map(([key, req]) =>
          limit(async (): Promise<readonly [string, SendBatchItemOutcome]> => {
            try {
              return [key, { ok: true, result: await this.send(req) }];
            } catch (error) {
              return [key, { ok: false, error }];
            }
          }),
        ),
      );
      outcomes = new Map(settled);
    }
    return keys.map(
      (key) =>
        outcomes.get(key) ?? {
          ok: false,
          error: new Error(`sendBatch produced no outcome for idempotency key "${key}"`),
        },
    );
  }

  private async runSendBatch(
    items: ReadonlyMap<string, SendEmailRequest>,
    ctx: SendIdempotencyBatchContext,
    limit: Limiter,
  ): Promise<ReadonlyMap<string, SendBatchItemOutcome>> {
    const outcomes = new Map<string, SendBatchItemOutcome>();
    const bookkeeping = new Map<string, BatchBookkeeping>();
    const staleKeys: string[] = [];
    const fresh: FreshBatchItem[] = [];

    for (const [key, req] of items) {
      if (ctx.busy.has(key)) {
        outcomes.set(key, { ok: false, error: new ActiveDispatchInFlightError(key) });
        continue;
      }
      const existing = ctx.existing.get(key);
      if (!existing) {
        fresh.push({ key, req, hash: this.recipientEmailHmac(req.workspaceId, req.toEmail) });
      } else if (existing.state === "completed") {
        bookkeeping.set(key, this.replayBookkeeping(key, req, existing));
      } else {
        if (existing.state === "dispatching") staleKeys.push(key);
        outcomes.set(key, { ok: true, result: unknownResultFor(existing) });
      }
    }

    const checks = await this.preflightChecks(fresh);
    const results: SendIdempotencyResultEntry[] = [];
    const finalizeSettled = (key: string, workspaceId: string, result: SendEmailResult): void => {
      results.push({
        scopedKey: key,
        result,
        workspaceId,
        countsForDeliverability: false,
        sentRecorded: true,
        eventPublished: true,
      });
    };
    const dispatches: DispatchPlan[] = [];
    fresh.forEach(({ key, req, hash }, i) => {
      const check = checks[i];
      if (!check) return;
      let plan: FreshSendPlan;
      try {
        plan = this.planFreshSend(req, key, () => hash, check);
      } catch (error) {
        // Nothing was claimed or sent for this item.
        outcomes.set(key, { ok: false, error });
        return;
      }
      if (plan.kind === "dispatch") {
        dispatches.push(plan);
        return;
      }
      outcomes.set(key, { ok: true, result: plan.result });
      if (plan.finalize) finalizeSettled(key, req.workspaceId, plan.result);
    });

    // Atomic dispatch-intent claim. Only claimed items ever reach a provider.
    const claims =
      dispatches.length > 0
        ? await ctx.markDispatchStartedBatch(
            dispatches.map(({ intent, req }) => ({
              ...intent,
              tenantKey: req.tenantKey,
              fromEmail: req.fromEmail,
            })),
          )
        : new Map<string, SendDispatchClaim>();

    // From here on nothing rejects the batch: every failure becomes a per-item outcome.
    const failedKeys: string[] = [];
    const byProvider = new Map<
      MailProviderDispatch,
      { readonly intent: SendDispatchIntent; readonly payload: MailProviderSendPayload }[]
    >();
    for (const plan of dispatches) {
      const { scopedKey, workspaceId, deliveryId } = plan.intent;
      const claim = claims.get(scopedKey) ?? CONFLICT_CLAIM;
      if (claim.claimed) {
        let payload: MailProviderSendPayload;
        try {
          payload = providerPayload(plan);
        } catch (error) {
          failedKeys.push(scopedKey);
          outcomes.set(scopedKey, { ok: false, error });
          continue;
        }
        const group = byProvider.get(plan.provider) ?? [];
        group.push({ intent: plan.intent, payload });
        byProvider.set(plan.provider, group);
      } else if (claim.blockedReason === "conflict") {
        outcomes.set(scopedKey, { ok: false, error: new ActiveDispatchInFlightError(scopedKey) });
      } else {
        const refusal = unmailableResult(
          claim.blockedReason === "suppressed" ? claim.suppressReason : claim.blockedReason,
          deliveryId,
          plan.provider.provider,
        );
        outcomes.set(scopedKey, { ok: true, result: refusal.result });
        if (refusal.finalize) finalizeSettled(scopedKey, workspaceId, refusal.result);
      }
    }

    const dispatched = await Promise.all(
      [...byProvider].map(async ([provider, group]) => ({
        group,
        accepted: await dispatchToProvider(
          provider,
          group.map(({ payload }) => payload),
          limit,
        ),
      })),
    );
    const hasEventSink = this.onEvent !== undefined;
    const sentBookkeeping: BatchBookkeeping[] = [];
    for (const { group, accepted } of dispatched) {
      group.forEach(({ intent }, i) => {
        const outcome = accepted[i];
        if (!outcome || !outcome.ok) {
          failedKeys.push(intent.scopedKey);
          outcomes.set(intent.scopedKey, { ok: false, error: outcome?.error });
          return;
        }
        let result: SendEmailResult;
        let sentEvent: CanonicalMessagingEvent;
        try {
          const providerMessageId = outcome.providerMessageId;
          result = {
            ok: true,
            deliveryId: intent.deliveryId,
            provider: intent.provider,
            providerMessageId,
            status: "sent",
          };
          sentEvent = buildMessageSentEvent(intent.eventTemplate, providerMessageId);
        } catch (error) {
          // Accepted but unrecordable: keep the claim as unknown so a retry never re-sends, and leave
          // every sibling's receipt and outcome intact.
          failedKeys.push(intent.scopedKey);
          outcomes.set(intent.scopedKey, { ok: false, error });
          return;
        }
        results.push({
          scopedKey: intent.scopedKey,
          result,
          workspaceId: intent.workspaceId,
          recipientEmailHmac: intent.recipientEmailHmac,
          occurredAtMs: intent.occurredAtMs,
          countsForDeliverability: intent.countsForDeliverability,
          sentRecorded: !intent.countsForDeliverability,
          eventPublished: !hasEventSink,
          ...(hasEventSink ? { pendingEvent: sentEvent } : {}),
        });
        sentBookkeeping.push({
          scopedKey: intent.scopedKey,
          result,
          ...(intent.countsForDeliverability
            ? {
                sentRecord: {
                  workspaceId: intent.workspaceId,
                  eventId: intent.deliveryId,
                  occurredAtMs: intent.occurredAtMs,
                },
              }
            : {}),
          ...(hasEventSink
            ? {
                publish: {
                  workspaceId: intent.workspaceId,
                  recipientHash: intent.recipientEmailHmac,
                  event: sentEvent,
                },
              }
            : {}),
        });
      });
    }

    // Persist unknown transitions, accepted deliveries, and finalizable suppressions BEFORE fallible
    // bookkeeping. A failed unknown write reports stale keys as errors, like `send`. Failed dispatches keep
    // their provider error and their "dispatching" record, so retries still halt as unknown.
    const unknownKeys = [...staleKeys, ...failedKeys];
    const failAll = (scopedKeys: readonly string[], error: unknown): void => {
      for (const key of scopedKeys) outcomes.set(key, { ok: false, error });
    };
    const resultKeys = results.map(({ scopedKey }) => scopedKey);
    let resultsPersisted = true;
    if (ctx.recordDispatchOutcomesBatch) {
      if (unknownKeys.length > 0 || results.length > 0) {
        try {
          await ctx.recordDispatchOutcomesBatch({ unknownKeys, results });
        } catch (error) {
          resultsPersisted = false;
          failAll([...staleKeys, ...resultKeys], error);
        }
      }
    } else {
      if (unknownKeys.length > 0) {
        try {
          await ctx.markDispatchUnknownBatch(unknownKeys);
        } catch (error) {
          failAll(staleKeys, error);
        }
      }
      if (results.length > 0) {
        try {
          await ctx.recordResultBatch(results);
        } catch (error) {
          resultsPersisted = false;
          failAll(resultKeys, error);
        }
      }
    }
    if (resultsPersisted) {
      for (const entry of sentBookkeeping) bookkeeping.set(entry.scopedKey, entry);
    }

    const ordered = [...items.keys()].flatMap((key) => bookkeeping.get(key) ?? []);
    await this.finishBookkeeping(ctx, ordered, outcomes);
    return outcomes;
  }

  /**
   * Mailability verdicts for fresh batch items, aligned with `fresh`. A subclass that overrides
   * `checkMailability` gets that override per item. Otherwise one suppression read per workspace and at
   * most one tenant read per workspace.
   */
  private async preflightChecks(
    fresh: readonly FreshBatchItem[],
  ): Promise<readonly MailabilityVerdict[]> {
    if (this.checkMailability !== UnifiedSenderService.prototype.checkMailability) {
      return Promise.all(fresh.map(({ req }) => this.checkMailability(mailabilityParamsFor(req))));
    }
    const tenantStats = new Map<string, Promise<TenantStats>>();
    const loadTenant = (workspaceId: string): Promise<TenantStats> => {
      let stats = tenantStats.get(workspaceId);
      if (!stats) {
        stats = this.deliverability.getStats(workspaceId);
        tenantStats.set(workspaceId, stats);
      }
      return stats;
    };
    const suppressed = await this.lookupSuppressions(
      fresh.map(({ req, hash }) => ({ workspaceId: req.workspaceId, hash })),
    );
    return Promise.all(
      fresh.map(({ req }, i) =>
        evaluateMailability(suppressed[i] ?? null, mailabilityParamsFor(req), () =>
          loadTenant(req.workspaceId),
        ),
      ),
    );
  }

  private replayBookkeeping(
    scopedKey: string,
    req: SendEmailRequest,
    existing: SendIdempotencyRecord,
  ): BatchBookkeeping {
    const needsSentRecord =
      !existing.sentRecorded &&
      existing.countsForDeliverability &&
      existing.result.status === "sent";
    const targetWorkspaceId = existing.workspaceId || req.workspaceId;
    return {
      scopedKey,
      result: existing.result,
      ...(needsSentRecord
        ? {
            sentRecord: {
              workspaceId: req.workspaceId,
              eventId: existing.result.deliveryId,
              occurredAtMs: existing.occurredAtMs,
            },
          }
        : {}),
      ...(!existing.eventPublished
        ? {
            publish: {
              workspaceId: targetWorkspaceId,
              recipientHash:
                existing.recipientEmailHmac ??
                existing.eventTemplate?.recipientEmailHmac ??
                this.recipientEmailHmac(targetWorkspaceId, req.toEmail),
              ...(existing.pendingEvent && this.onEvent ? { event: existing.pendingEvent } : {}),
            },
          }
        : {}),
    };
  }

  /**
   * Finishes deliverability counting and event publication for accepted and replayed items, then records
   * both in one `markBookkeepingBatch`. Mirrors `send`: the first bookkeeping error becomes the outcome.
   * Each workspace runs on its own, so one workspace's slow or failed store call never holds back or fails
   * another workspace's items.
   */
  private async finishBookkeeping(
    ctx: SendIdempotencyBatchContext,
    items: readonly BatchBookkeeping[],
    outcomes: Map<string, SendBatchItemOutcome>,
  ): Promise<void> {
    const errors = new Map<string, unknown>();
    const fail = (key: string, error: unknown): void => {
      if (!errors.has(key)) errors.set(key, error);
    };

    const sentRecorded = new Set<string>();
    const sentByWorkspace = new Map<string, BatchBookkeeping[]>();
    const published = new Set<string>();
    const publishByWorkspace = new Map<
      string,
      { readonly key: string; readonly hash: string; readonly event: CanonicalMessagingEvent }[]
    >();
    for (const item of items) {
      if (item.sentRecord) {
        const group = sentByWorkspace.get(item.sentRecord.workspaceId) ?? [];
        group.push(item);
        sentByWorkspace.set(item.sentRecord.workspaceId, group);
      }
      if (!item.publish) continue;
      if (item.publish.event === undefined) {
        published.add(item.scopedKey);
        continue;
      }
      const group = publishByWorkspace.get(item.publish.workspaceId) ?? [];
      group.push({
        key: item.scopedKey,
        hash: item.publish.recipientHash,
        event: item.publish.event,
      });
      publishByWorkspace.set(item.publish.workspaceId, group);
    }

    const recordSentFor = async (
      workspaceId: string,
      group: readonly BatchBookkeeping[],
    ): Promise<void> => {
      const entries = group.flatMap(({ sentRecord }) =>
        sentRecord ? [{ eventId: sentRecord.eventId, occurredAtMs: sentRecord.occurredAtMs }] : [],
      );
      if (this.deliverability.recordSentMany) {
        try {
          await this.deliverability.recordSentMany(workspaceId, entries);
          for (const item of group) sentRecorded.add(item.scopedKey);
        } catch (error) {
          for (const item of group) fail(item.scopedKey, error);
        }
        return;
      }
      await Promise.all(
        group.map(async (item, i) => {
          const entry = entries[i];
          try {
            await this.deliverability.recordSent(workspaceId, entry?.eventId, entry?.occurredAtMs);
            sentRecorded.add(item.scopedKey);
          } catch (error) {
            fail(item.scopedKey, error);
          }
        }),
      );
    };

    // Re-read suppressions AFTER provider acceptance so a recipient erased mid-flight is redacted, and
    // publish this workspace's events as soon as its own read returns.
    const publishFor = async (
      workspaceId: string,
      group: readonly {
        readonly key: string;
        readonly hash: string;
        readonly event: CanonicalMessagingEvent;
      }[],
    ): Promise<void> => {
      const live = await this.readSuppressions(
        workspaceId,
        group.map(({ hash }) => hash),
      );
      const ready: { readonly key: string; readonly event: CanonicalMessagingEvent }[] = [];
      for (const { key, hash, event } of group) {
        const lookup = live.get(hash);
        if (lookup?.status !== "fulfilled") {
          fail(key, lookup?.reason);
          continue;
        }
        const erased = lookup.value?.reason === "erased_tombstone";
        ready.push({ key, event: erased ? redactTombstonedEvent(event) : event });
      }
      if (ready.length === 0) return;
      if (this.onEventBatch) {
        try {
          await this.onEventBatch(ready.map(({ event }) => event));
          for (const { key } of ready) published.add(key);
        } catch (error) {
          for (const { key } of ready) fail(key, error);
        }
        return;
      }
      await Promise.all(
        ready.map(async ({ key, event }) => {
          try {
            await this.onEvent?.(event);
            published.add(key);
          } catch (error) {
            fail(key, error);
          }
        }),
      );
    };

    await Promise.all([
      ...[...sentByWorkspace].map(([workspaceId, group]) => recordSentFor(workspaceId, group)),
      ...[...publishByWorkspace].map(([workspaceId, group]) => publishFor(workspaceId, group)),
    ]);

    const marks: SendIdempotencyBookkeepingEntry[] = items
      .filter(({ scopedKey }) => sentRecorded.has(scopedKey) || published.has(scopedKey))
      .map(({ scopedKey }) => ({
        scopedKey,
        sentRecorded: sentRecorded.has(scopedKey),
        eventPublished: published.has(scopedKey),
      }));
    if (marks.length > 0) {
      try {
        await ctx.markBookkeepingBatch(marks);
      } catch (error) {
        for (const { scopedKey } of marks) fail(scopedKey, error);
      }
    }

    for (const item of items) {
      outcomes.set(
        item.scopedKey,
        errors.has(item.scopedKey)
          ? { ok: false, error: errors.get(item.scopedKey) }
          : { ok: true, result: item.result },
      );
    }
  }

  /**
   * Reads suppressions for one workspace's distinct hashes: one `getMany`, or `get` per hash when
   * `getMany` is absent. A failed read settles as rejected for exactly the hashes it covered, and a
   * throwing `found.get(hash)` settles only that hash as rejected.
   */
  private async readSuppressions(
    workspaceId: string,
    hashes: readonly string[],
  ): Promise<ReadonlyMap<string, SuppressionLookup>> {
    const unique = [...new Set(hashes)];
    if (this.suppressions.getMany) {
      let found: ReadonlyMap<string, SuppressionRecord>;
      try {
        found = await this.suppressions.getMany(workspaceId, unique);
      } catch (reason) {
        return new Map(unique.map((hash) => [hash, { status: "rejected", reason }]));
      }
      // A lookup that throws for one hash settles only that hash as rejected.
      return new Map(
        unique.map((hash): [string, SuppressionLookup] => {
          try {
            return [hash, { status: "fulfilled", value: found.get(hash) ?? null }];
          } catch (reason) {
            return [hash, { status: "rejected", reason }];
          }
        }),
      );
    }
    const settled = await Promise.allSettled(
      unique.map(async (hash) => this.suppressions.get(workspaceId, hash)),
    );
    return new Map(unique.map((hash, i) => [hash, settled[i] as SuppressionLookup]));
  }

  /** Preflight suppression lookup aligned with `lookups`. Any failed read rejects: nothing was sent. */
  private async lookupSuppressions(
    lookups: readonly { readonly workspaceId: string; readonly hash: string }[],
  ): Promise<readonly (SuppressionRecord | null)[]> {
    const hashesByWorkspace = new Map<string, string[]>();
    for (const { workspaceId, hash } of lookups) {
      const hashes = hashesByWorkspace.get(workspaceId) ?? [];
      hashes.push(hash);
      hashesByWorkspace.set(workspaceId, hashes);
    }
    const live = new Map(
      await Promise.all(
        [...hashesByWorkspace].map(
          async ([workspaceId, hashes]) =>
            [workspaceId, await this.readSuppressions(workspaceId, hashes)] as const,
        ),
      ),
    );
    return lookups.map(({ workspaceId, hash }) => {
      const lookup = live.get(workspaceId)?.get(hash);
      if (lookup?.status === "rejected") throw lookup.reason;
      return lookup?.value ?? null;
    });
  }

  async recordSuppression(params: RecordSuppressionParams): Promise<CanonicalMessagingEvent> {
    const hash = this.recipientEmailHmac(params.workspaceId, params.email);
    const parsedOccurredAt = params.occurredAt ? Date.parse(params.occurredAt) : Number.NaN;
    const occurredAtMs = Number.isFinite(parsedOccurredAt) ? parsedOccurredAt : this.now();
    const occurredAtIso = new Date(occurredAtMs).toISOString();
    await this.suppressions.putIfMoreSevere({
      workspaceId: params.workspaceId,
      emailHmac: hash,
      reason: params.reason,
      source: params.source,
      suppressedAt: occurredAtIso,
    });
    const isTombstoned =
      params.reason === "erased_tombstone" ||
      (await this.isTombstonedRecipient(params.workspaceId, hash));
    const eventName: CanonicalMessagingEvent["event_name"] =
      params.reason === "spam_complaint"
        ? "message_complained"
        : params.reason === "hard_bounce" || params.reason === "soft_bounce_threshold"
          ? "message_bounced"
          : "message_unsubscribed";
    const supKeyParts: readonly string[] =
      params.idempotencyKey !== undefined
        ? [params.workspaceId, params.reason, params.source, hash, params.idempotencyKey]
        : [params.workspaceId, params.reason, params.source, hash];
    const suppressionDigest = createHash("sha256")
      .update(JSON.stringify(supKeyParts), "utf8")
      .digest("hex")
      .slice(0, 32);
    const consentScope: CanonicalConsentScope | undefined = isTombstoned
      ? "denied"
      : resolveSuppressionConsentScope(params.reason, params.consentScope);
    const ev: CanonicalMessagingEvent = {
      protocol_version: "archway.event.v1",
      event_id: `msg_sup_${suppressionDigest}`,
      tenant_id: params.workspaceId,
      type: "track",
      event_name: eventName,
      occurred_at: occurredAtIso,
      source: "server",
      identity: {
        instance_id: null,
        session_id: null,
        user_id: isTombstoned ? null : (params.profileId ?? null),
      },
      ...(consentScope !== undefined ? { consent: { scope: consentScope } } : {}),
      properties: { channel: "email", reason: params.reason, source: params.source },
    };
    await this.onEvent?.(ev);
    return ev;
  }

  private resolveFeedbackPool(
    provider: MailProviderDispatch["provider"],
    explicitPool?: ReputationPool,
  ): ReputationPool {
    if (explicitPool !== undefined) {
      return explicitPool;
    }
    if (provider === this.marketingProvider.provider) {
      return "marketing";
    }
    if (
      this.transactionalProvider !== this.marketingProvider &&
      provider === this.transactionalProvider.provider
    ) {
      return "transactional";
    }
    // In local/test setups where CaptureMailProvider stands in for SES marketing,
    // SES feedback targets the marketing pool while other providers (e.g. Resend)
    // remain isolated in the transactional pool.
    if (this.marketingProvider.provider === "capture" && provider === "ses_tenant") {
      return "marketing";
    }
    return "transactional";
  }

  handleFeedback(params: MailFeedbackParams): Promise<FeedbackResult> {
    const canonicalProvider = normalizeFeedbackProvider(params.provider);
    const reputationPool = this.resolveFeedbackPool(canonicalProvider, params.reputationPool);
    const countsForDeliverability = reputationPool === "marketing";
    const providerPrefix = feedbackProviderPrefix(canonicalProvider);
    const suppressionSource = `${providerPrefix}_feedback`;
    const hash = this.recipientEmailHmac(params.workspaceId, params.email);
    const dedupeKey = scopedFeedbackKey(
      params.workspaceId,
      canonicalProvider,
      reputationPool,
      params.kind,
      params.providerMessageId,
      hash,
    );
    const feedbackDigest = createHash("sha256")
      .update(dedupeKey, "utf8")
      .digest("hex")
      .slice(0, 32);
    const feedbackEventId = `${providerPrefix}_${params.kind}_${feedbackDigest}`;

    return this.feedbackDedupeStore.runOnce(dedupeKey, async (ctx) => {
      if (ctx.existing) {
        if (!ctx.existing.eventPublished) {
          let result = ctx.existing.result;
          if (await this.isTombstonedRecipient(params.workspaceId, hash)) {
            result = {
              ...result,
              event: redactTombstonedEvent(result.event),
            };
            await ctx.recordResult(result, { eventPublished: false });
          }
          await this.onEvent?.(result.event);
          await ctx.markEventPublished();
          return result;
        }
        return ctx.existing.result;
      }

      const parsedOccurredAt = params.occurredAt ? Date.parse(params.occurredAt) : Number.NaN;
      const occurredAtMs = Number.isFinite(parsedOccurredAt) ? parsedOccurredAt : this.now();
      const nowIso = new Date(occurredAtMs).toISOString();
      let evalRes: DeliverabilityEvaluation;

      if (params.kind === "complaint") {
        await this.suppressions.putIfMoreSevere({
          workspaceId: params.workspaceId,
          emailHmac: hash,
          reason: "spam_complaint",
          source: suppressionSource,
          suppressedAt: nowIso,
        });
        evalRes = countsForDeliverability
          ? await this.deliverability.recordComplaint(
              params.workspaceId,
              feedbackEventId,
              occurredAtMs,
            )
          : evaluateDeliverabilityHealth(await this.deliverability.getStats(params.workspaceId));
      } else if (params.kind === "hard_bounce") {
        await this.suppressions.putIfMoreSevere({
          workspaceId: params.workspaceId,
          emailHmac: hash,
          reason: "hard_bounce",
          source: suppressionSource,
          suppressedAt: nowIso,
        });
        evalRes = countsForDeliverability
          ? await this.deliverability.recordHardBounce(
              params.workspaceId,
              feedbackEventId,
              occurredAtMs,
            )
          : evaluateDeliverabilityHealth(await this.deliverability.getStats(params.workspaceId));
      } else {
        evalRes = evaluateDeliverabilityHealth(
          await this.deliverability.getStats(params.workspaceId),
        );
      }

      // Resolve effective tombstone state AFTER all deliverability awaits settle so concurrent
      // erasure cannot be missed when building, caching, or publishing the feedback event.
      const isTombstoned = await this.isTombstonedRecipient(params.workspaceId, hash);

      const eventName: CanonicalMessagingEvent["event_name"] =
        params.kind === "delivery"
          ? "message_delivered"
          : params.kind === "complaint"
            ? "message_complained"
            : "message_bounced";

      const consentScope: CanonicalConsentScope | undefined = isTombstoned
        ? "denied"
        : params.kind === "complaint"
          ? params.consentScope !== undefined && params.consentScope !== "marketing"
            ? params.consentScope
            : "analytics"
          : params.consentScope;

      const ev: CanonicalMessagingEvent = {
        protocol_version: "archway.event.v1",
        event_id: feedbackEventId,
        tenant_id: params.workspaceId,
        type: "track",
        event_name: eventName,
        occurred_at: nowIso,
        source: "server",
        identity: {
          instance_id: null,
          session_id: null,
          user_id: isTombstoned ? null : (params.profileId ?? null),
        },
        ...(consentScope !== undefined ? { consent: { scope: consentScope } } : {}),
        properties: {
          channel: "email",
          message_id: params.providerMessageId,
          provider: canonicalProvider,
          reputation_pool: reputationPool,
          ...(params.campaignId ? { campaign_id: params.campaignId } : {}),
          ...(params.kind === "hard_bounce"
            ? { bounce_type: "hard" }
            : params.kind === "soft_bounce"
              ? { bounce_type: "soft" }
              : {}),
        },
      };

      let result: FeedbackResult = { event: ev, deliverability: evalRes };
      const hasEventSink = this.onEvent !== undefined;
      await ctx.recordResult(result, { eventPublished: !hasEventSink });
      if (hasEventSink) {
        if (!isTombstoned && (await this.isTombstonedRecipient(params.workspaceId, hash))) {
          result = { ...result, event: redactTombstonedEvent(result.event) };
          await ctx.recordResult(result, { eventPublished: false });
        }
        await this.onEvent?.(result.event);
        await ctx.markEventPublished();
      }
      return result;
    });
  }

  handleSesFeedback(params: SesFeedbackParams): Promise<FeedbackResult> {
    return this.handleFeedback({
      ...params,
      provider: params.provider ?? "ses_tenant",
    });
  }
}

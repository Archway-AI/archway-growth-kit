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
}

export interface TenantDeliverabilityStore {
  getStats(
    workspaceId: string,
  ): Promise<
    DeliverabilityStats & { readonly status: string; readonly physicalPostalAddress?: string }
  >;
  recordSent(workspaceId: string, eventId?: string, occurredAtMs?: number): Promise<void>;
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

export interface MailProviderDispatch {
  readonly provider: "ses_tenant" | "resend" | "capture";
  sendRaw(payload: MailProviderSendPayload): Promise<{ readonly providerMessageId: string }>;
}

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
 * Durable single-flight send idempotency store.
 * Implementations exposing operator reconciliation for `"unknown"` / stale `"dispatching"` records
 * MUST reject reconciliation while an active `runOnce` operation owns the same `scopedKey`, and
 * when confirming `"mark_sent"`, MUST preserve or reconstruct the `message_sent` `pendingEvent`
 * with `eventPublished: false` and preserve `countsForDeliverability` so the event sink receives
 * the confirmed delivery on retry without mis-scoping deliverability counters.
 */
export interface SendIdempotencyStore {
  runOnce(
    scopedKey: string,
    run: (ctx: SendIdempotencyRunContext) => Promise<SendEmailResult>,
  ): Promise<SendEmailResult>;
}

export class InMemorySendIdempotencyStore implements SendIdempotencyStore {
  private readonly records = new Map<string, SendIdempotencyRecord>();
  private readonly inFlight = new Map<string, Promise<SendEmailResult>>();

  reconcileUnknown(
    scopedKey: string,
    resolution:
      | { readonly action: "allow_retry" }
      | { readonly action: "mark_sent"; readonly providerMessageId: string },
  ): boolean {
    if (this.inFlight.has(scopedKey)) {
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

    if (cached && cached.state === "dispatching") {
      const recipientEmailHmac =
        cached.recipientEmailHmac ?? cached.eventTemplate?.recipientEmailHmac;
      const unknownRecord: SendIdempotencyRecord = {
        state: "unknown",
        workspaceId: cached.workspaceId,
        deliveryId: cached.deliveryId,
        provider: cached.provider,
        occurredAtMs: cached.occurredAtMs,
        countsForDeliverability: cached.countsForDeliverability,
        ...(recipientEmailHmac !== undefined ? { recipientEmailHmac } : {}),
        result: {
          ok: false,
          deliveryId: cached.deliveryId,
          provider: cached.provider,
          status: "unknown",
        },
        sentRecorded: true,
        eventPublished: true,
        ...(cached.eventTemplate !== undefined ? { eventTemplate: cached.eventTemplate } : {}),
      };
      this.records.set(scopedKey, unknownRecord);
      return Promise.resolve(unknownRecord.result);
    }

    const op = Promise.resolve()
      .then(() =>
        run({
          existing: cached ?? null,
          markDispatchStarted: ({
            workspaceId,
            deliveryId,
            provider,
            occurredAtMs,
            countsForDeliverability,
            eventTemplate,
          }) => {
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
          },
          markDispatchUnknown: () => {
            const current = this.records.get(scopedKey);
            if (current && current.state === "dispatching") {
              const recipientEmailHmac =
                current.recipientEmailHmac ?? current.eventTemplate?.recipientEmailHmac;
              this.records.set(scopedKey, {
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
                ...(current.eventTemplate !== undefined
                  ? { eventTemplate: current.eventTemplate }
                  : {}),
              });
            }
          },
          recordResult: (result, options) => {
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
              ...(options?.pendingEvent !== undefined
                ? { pendingEvent: options.pendingEvent }
                : {}),
            });
          },
          markSentRecorded: () => {
            const current = this.records.get(scopedKey);
            if (current && current.state === "completed") {
              this.records.set(scopedKey, { ...current, sentRecorded: true });
            }
          },
          markEventPublished: () => {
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
          },
        }),
      )
      .finally(() => {
        this.inFlight.delete(scopedKey);
      });
    this.inFlight.set(scopedKey, op);
    return op;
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
    if (options.onEvent) this.onEvent = options.onEvent;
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

  async checkMailability(params: {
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
  > {
    const hash = this.recipientEmailHmac(params.workspaceId, params.email);
    const suppressed = await this.suppressions.get(params.workspaceId, hash);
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
      const tenant = await this.deliverability.getStats(params.workspaceId);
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

  send(req: SendEmailRequest): Promise<SendEmailResult> {
    const scopedKey = scopedIdempotencyKey(req.workspaceId, req.idempotencyKey);
    return this.idempotencyStore.runOnce(scopedKey, async (ctx) => {
      if (ctx.existing) {
        if (ctx.existing.state === "dispatching" || ctx.existing.state === "unknown") {
          if (ctx.existing.state === "dispatching") {
            await ctx.markDispatchUnknown();
          }
          return {
            ok: false,
            deliveryId: ctx.existing.deliveryId,
            provider: ctx.existing.provider,
            status: "unknown",
          };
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

      const deliveryId = `del_${randomUUID()}`;
      const marketingStream = isMarketingLike(req.stream);
      const provider = marketingStream ? this.marketingProvider : this.transactionalProvider;

      const check = await this.checkMailability({
        workspaceId: req.workspaceId,
        email: req.toEmail,
        stream: req.stream,
        ...(req.hasMarketingConsent !== undefined
          ? { hasMarketingConsent: req.hasMarketingConsent }
          : {}),
        ...(req.consentScope !== undefined ? { consentScope: req.consentScope } : {}),
      });
      if (!check.mailable) {
        // Temporary deliverability pauses must NOT be finalized in the idempotency cache so
        // queued logical sends can be retried with the same key once the tenant is reactivated.
        if (check.reason === "paused_deliverability") {
          return {
            ok: false,
            deliveryId,
            provider: provider.provider,
            status: "paused_deliverability",
          };
        }
        const result: SendEmailResult = {
          ok: false,
          deliveryId,
          provider: provider.provider,
          status: "suppressed",
          suppressReason: check.reason,
        };
        // Fixable tenant configuration preflight failures must NOT be finalized in the idempotency
        // cache so queued logical sends can be retried under their original key once configured.
        if (check.reason === "missing_postal_address") {
          return result;
        }
        await ctx.recordResult(result, {
          workspaceId: req.workspaceId,
          countsForDeliverability: false,
          sentRecorded: true,
          eventPublished: true,
        });
        return result;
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
        if (!req.unsubscribeToken) {
          return {
            ok: false,
            deliveryId,
            provider: provider.provider,
            status: "rejected",
            suppressReason: "missing_unsubscribe_token",
          };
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
          return {
            ok: false,
            deliveryId,
            provider: provider.provider,
            status: "rejected",
            suppressReason: "invalid_unsubscribe_token",
          };
        }
        const unsubBaseUrl = normalizeHttpsUnsubscribeBaseUrl(
          req.unsubscribeBaseUrl ?? this.defaultUnsubscribeBaseUrl,
        );
        if (!unsubBaseUrl) {
          return {
            ok: false,
            deliveryId,
            provider: provider.provider,
            status: "rejected",
            suppressReason: "missing_unsubscribe_url",
          };
        }
        const unsubUrl = `${unsubBaseUrl}/one-click?token=${encodeURIComponent(req.unsubscribeToken)}`;
        headers["List-Unsubscribe"] = `<${unsubUrl}>`;
        headers["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click";
      }

      // Persist a dispatch-started intent BEFORE calling provider.sendRaw so lost provider
      // responses or post-send persistence failures never cause blind duplicate deliveries,
      // retaining original occurrence timestamp, deliverability scope, and canonical event template.
      const occurredAtMs = this.now();
      // Scope deliverability denominator strictly to the marketing/SES reputation pool:
      // separate transactional providers (e.g. Resend) must not dilute SES bounce/complaint rates,
      // while transactional/support mail sharing the same SES provider instance DOES share its pool.
      const countsForDeliverability = provider === this.marketingProvider;
      const recipientHash = this.recipientEmailHmac(req.workspaceId, req.toEmail);
      const resolvedConsentScope: CanonicalConsentScope | undefined = marketingStream
        ? "marketing"
        : req.consentScope;
      const eventTemplate: PendingSentEventTemplate = {
        workspaceId: req.workspaceId,
        deliveryId,
        provider: provider.provider,
        reputationPool: countsForDeliverability ? "marketing" : "transactional",
        occurredAtMs,
        recipientEmailHmac: recipientHash,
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
        sent = await provider.sendRaw({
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
          idempotencyKey: scopedKey,
        });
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
      const initialEvent = hasEventSink
        ? await this.sanitizeForTombstone(req.workspaceId, recipientHash, sentEvent)
        : sentEvent;
      await ctx.recordResult(result, {
        workspaceId: req.workspaceId,
        recipientEmailHmac: recipientHash,
        occurredAtMs,
        countsForDeliverability,
        sentRecorded: !countsForDeliverability,
        eventPublished: !hasEventSink,
        ...(hasEventSink ? { pendingEvent: initialEvent } : {}),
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
            initialEvent,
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

// Hardened webhook verification and event parsing for Resend (Standard Webhooks) and AWS SES v2 feedback.
// Enforces a 1 MiB raw byte cap before UTF-8 decode,
// Object.hasOwn property reads, constant-time HMAC-SHA256 verification, and replay-window enforcement.
import { createHmac, timingSafeEqual } from "node:crypto";

export const MAX_WEBHOOK_BODY_BYTES = 1_048_576;

export interface HeaderMap {
  get(name: string): string | null | undefined;
}

export interface ParsedMailWebhookEvent {
  readonly provider: "resend" | "ses";
  readonly deliveryId: string;
  readonly providerMessageId: string;
  readonly kind: "delivery" | "hard_bounce" | "soft_bounce" | "complaint";
  readonly recipients: readonly string[];
  readonly occurredAt: string | null;
}

const own = (obj: Record<string, unknown>, key: string): unknown =>
  Object.hasOwn(obj, key) ? obj[key] : undefined;

function decodeJsonObject(raw: Uint8Array): Record<string, unknown> | null {
  if (raw.byteLength === 0 || raw.byteLength > MAX_WEBHOOK_BODY_BYTES) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null;
  return parsed as Record<string, unknown>;
}

function decodeStandardWebhookSecret(secret: string): Buffer | null {
  const trimmed = secret.trim();
  const payload = trimmed.startsWith("whsec_") ? trimmed.slice(6).trim() : trimmed;
  if (payload.length === 0) return null;
  const decoded = Buffer.from(payload, "base64");
  return decoded.length > 0 ? decoded : null;
}

function resolveWebhookHeaders(headers: HeaderMap):
  | {
      readonly ok: true;
      readonly id: string;
      readonly timestamp: string;
      readonly signature: string;
    }
  | { readonly ok: false; readonly reason: "missing_headers" | "conflicting_headers" } {
  const stdId = headers.get("webhook-id") || undefined;
  const stdTs = headers.get("webhook-timestamp") || undefined;
  const stdSig = headers.get("webhook-signature") || undefined;
  const svixId = headers.get("svix-id") || undefined;
  const svixTs = headers.get("svix-timestamp") || undefined;
  const svixSig = headers.get("svix-signature") || undefined;

  const hasAnyStd = stdId !== undefined || stdTs !== undefined || stdSig !== undefined;
  const hasAnySvix = svixId !== undefined || svixTs !== undefined || svixSig !== undefined;

  if (hasAnyStd && hasAnySvix) {
    if (
      (stdId !== undefined && svixId !== undefined && stdId !== svixId) ||
      (stdTs !== undefined && svixTs !== undefined && stdTs !== svixTs) ||
      (stdSig !== undefined && svixSig !== undefined && stdSig !== svixSig)
    ) {
      return { ok: false, reason: "conflicting_headers" };
    }
  }

  if (stdId && stdTs && stdSig) {
    return { ok: true, id: stdId, timestamp: stdTs, signature: stdSig };
  }
  if (svixId && svixTs && svixSig) {
    return { ok: true, id: svixId, timestamp: svixTs, signature: svixSig };
  }
  return { ok: false, reason: "missing_headers" };
}

/**
 * Verifies a Standard Webhooks / Svix delivery (used by Resend, supporting both `svix-id` /
 * `svix-timestamp` / `svix-signature` and Standard Webhooks `webhook-id` / `webhook-timestamp` /
 * `webhook-signature: v1,<b64>`) and extracts normalized delivery/bounce/complaint events.
 */
export function verifyAndParseResendWebhook(params: {
  readonly rawBody: Uint8Array;
  readonly headers: HeaderMap;
  readonly secrets: readonly string[];
  readonly nowSec?: number;
  readonly toleranceSec?: number;
}):
  | { readonly ok: true; readonly event: ParsedMailWebhookEvent }
  | { readonly ok: false; readonly reason: string } {
  if (params.rawBody.byteLength > MAX_WEBHOOK_BODY_BYTES) {
    return { ok: false, reason: "body_too_large" };
  }
  const resolved = resolveWebhookHeaders(params.headers);
  if (!resolved.ok) {
    return { ok: false, reason: resolved.reason };
  }
  const { id: webhookId, timestamp: timestampRaw, signature: sigHeader } = resolved;
  if (!/^\d{1,15}$/.test(timestampRaw)) {
    return { ok: false, reason: "invalid_timestamp" };
  }
  const ts = Number(timestampRaw);
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const toleranceSec = params.toleranceSec ?? 300;
  if (Math.abs(nowSec - ts) > toleranceSec) {
    return { ok: false, reason: "timestamp_out_of_window" };
  }

  const candidateSigs: Buffer[] = [];
  for (const part of sigHeader.split(" ")) {
    if (!part.startsWith("v1,")) continue;
    const rawSig = Buffer.from(part.slice(3), "base64");
    if (rawSig.length > 0) candidateSigs.push(rawSig);
  }
  if (candidateSigs.length === 0) return { ok: false, reason: "missing_signature" };

  const validKeys: Buffer[] = [];
  for (const secret of params.secrets) {
    const key = decodeStandardWebhookSecret(secret);
    if (key && key.length > 0) {
      validKeys.push(key);
    }
  }
  if (validKeys.length === 0) {
    return { ok: false, reason: "invalid_secret" };
  }

  const prefix = Buffer.from(`${webhookId}.${timestampRaw}.`, "utf8");
  const signedPayload = Buffer.concat([prefix, Buffer.from(params.rawBody)]);
  let verified = false;
  for (const key of validKeys) {
    const expected = createHmac("sha256", key).update(signedPayload).digest();
    for (const candidate of candidateSigs) {
      if (candidate.length === expected.length && timingSafeEqual(candidate, expected)) {
        verified = true;
        break;
      }
    }
    if (verified) break;
  }
  if (!verified) return { ok: false, reason: "invalid_signature" };

  const obj = decodeJsonObject(params.rawBody);
  if (!obj) return { ok: false, reason: "invalid_json" };
  const type = own(obj, "type");
  const data = own(obj, "data");
  if (
    typeof type !== "string" ||
    typeof data !== "object" ||
    data === null ||
    Array.isArray(data)
  ) {
    return { ok: false, reason: "invalid_payload" };
  }
  const dataRec = data as Record<string, unknown>;
  const emailId = own(dataRec, "email_id");
  if (typeof emailId !== "string" || emailId.length === 0) {
    return { ok: false, reason: "missing_email_id" };
  }
  const toRaw = own(dataRec, "to");
  const recipients = Array.isArray(toRaw)
    ? toRaw.filter((x): x is string => typeof x === "string" && x.length > 0)
    : [];
  const createdAt = own(obj, "created_at");

  let kind: ParsedMailWebhookEvent["kind"];
  if (type === "email.delivered") kind = "delivery";
  else if (type === "email.complained") kind = "complaint";
  else if (type === "email.bounced") {
    const bounce = own(dataRec, "bounce");
    const bounceType =
      typeof bounce === "object" && bounce !== null && !Array.isArray(bounce)
        ? own(bounce as Record<string, unknown>, "type")
        : undefined;
    const normalizedBounceType =
      typeof bounceType === "string" ? bounceType.trim().toLowerCase() : "";
    kind =
      normalizedBounceType === "temporary" ||
      normalizedBounceType === "transient" ||
      normalizedBounceType === "soft"
        ? "soft_bounce"
        : "hard_bounce";
  } else {
    return { ok: false, reason: "unsupported_event_type" };
  }

  return {
    ok: true,
    event: {
      provider: "resend",
      deliveryId: webhookId,
      providerMessageId: emailId,
      kind,
      recipients,
      occurredAt: typeof createdAt === "string" ? createdAt : null,
    },
  };
}

/**
 * Parses a verified AWS SES v2 event notification JSON (delivered via verified SNS or EventBridge)
 * using signed-body `deliveryId` derivation and `Object.hasOwn` prototype guards.
 */
export function parseSesEventPayload(
  rawBody: Uint8Array,
):
  | { readonly ok: true; readonly event: ParsedMailWebhookEvent }
  | { readonly ok: false; readonly reason: string } {
  const obj = decodeJsonObject(rawBody);
  if (!obj) return { ok: false, reason: "invalid_json_or_too_large" };

  const eventType = own(obj, "eventType") ?? own(obj, "notificationType");
  const mail = own(obj, "mail");
  if (
    typeof eventType !== "string" ||
    typeof mail !== "object" ||
    mail === null ||
    Array.isArray(mail)
  ) {
    return { ok: false, reason: "invalid_ses_envelope" };
  }
  const mailRec = mail as Record<string, unknown>;
  const messageId = own(mailRec, "messageId");
  if (typeof messageId !== "string" || messageId.length === 0) {
    return { ok: false, reason: "missing_message_id" };
  }

  const destRaw = own(mailRec, "destination");
  const fallbackRecipients = Array.isArray(destRaw)
    ? destRaw.filter((x): x is string => typeof x === "string" && x.length > 0)
    : [];

  if (eventType === "Delivery") {
    const delivery = own(obj, "delivery");
    const delRec =
      typeof delivery === "object" && delivery !== null && !Array.isArray(delivery)
        ? (delivery as Record<string, unknown>)
        : {};
    const recRaw = own(delRec, "recipients");
    const recipients = Array.isArray(recRaw)
      ? recRaw.filter((x): x is string => typeof x === "string" && x.length > 0)
      : fallbackRecipients;
    const ts = own(delRec, "timestamp");
    return {
      ok: true,
      event: {
        provider: "ses",
        deliveryId: `ses:delivery:${messageId}`,
        providerMessageId: messageId,
        kind: "delivery",
        recipients,
        occurredAt: typeof ts === "string" ? ts : null,
      },
    };
  }

  if (eventType === "Bounce") {
    const bounce = own(obj, "bounce");
    if (typeof bounce !== "object" || bounce === null || Array.isArray(bounce)) {
      return { ok: false, reason: "missing_bounce_body" };
    }
    const bRec = bounce as Record<string, unknown>;
    const bType = own(bRec, "bounceType");
    const feedbackId = own(bRec, "feedbackId");
    const bouncedRaw = own(bRec, "bouncedRecipients");
    const recipients = Array.isArray(bouncedRaw)
      ? bouncedRaw
          .map((r) =>
            typeof r === "object" && r !== null && !Array.isArray(r)
              ? own(r as Record<string, unknown>, "emailAddress")
              : undefined,
          )
          .filter((x): x is string => typeof x === "string" && x.length > 0)
      : fallbackRecipients;
    const ts = own(bRec, "timestamp");
    const kind = bType === "Permanent" ? "hard_bounce" : "soft_bounce";
    return {
      ok: true,
      event: {
        provider: "ses",
        deliveryId:
          typeof feedbackId === "string" && feedbackId.length > 0
            ? `ses:bounce:${feedbackId}`
            : `ses:bounce:${messageId}`,
        providerMessageId: messageId,
        kind,
        recipients,
        occurredAt: typeof ts === "string" ? ts : null,
      },
    };
  }

  if (eventType === "Complaint") {
    const complaint = own(obj, "complaint");
    if (typeof complaint !== "object" || complaint === null || Array.isArray(complaint)) {
      return { ok: false, reason: "missing_complaint_body" };
    }
    const cRec = complaint as Record<string, unknown>;
    const feedbackId = own(cRec, "feedbackId");
    const compRaw = own(cRec, "complainedRecipients");
    const recipients = Array.isArray(compRaw)
      ? compRaw
          .map((r) =>
            typeof r === "object" && r !== null && !Array.isArray(r)
              ? own(r as Record<string, unknown>, "emailAddress")
              : undefined,
          )
          .filter((x): x is string => typeof x === "string" && x.length > 0)
      : fallbackRecipients;
    const ts = own(cRec, "timestamp");
    return {
      ok: true,
      event: {
        provider: "ses",
        deliveryId:
          typeof feedbackId === "string" && feedbackId.length > 0
            ? `ses:complaint:${feedbackId}`
            : `ses:complaint:${messageId}`,
        providerMessageId: messageId,
        kind: "complaint",
        recipients,
        occurredAt: typeof ts === "string" ? ts : null,
      },
    };
  }

  return { ok: false, reason: "unsupported_event_type" };
}

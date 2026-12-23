// Drop-in HTTP capture server for @archwayai/shadow-sink.
// Uses only Node 24 built-ins (`node:http`, `node:crypto`).
import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { renderShadowOutboxHtml } from "./inspector.ts";
import {
  MemoryShadowSinkStore,
  normalizeListLimit,
  type ShadowSinkChannel,
  type ShadowSinkEvent,
  type ShadowSinkEventFilter,
  type ShadowSinkStore,
} from "./store.ts";

export interface CreateShadowSinkServerOptions {
  readonly store?: ShadowSinkStore;
  readonly authToken?: string;
  /** Optional hook invoked after each captured event is persisted. */
  readonly feedbackCallback?: (event: ShadowSinkEvent) => void | Promise<void>;
  /** Maximum request body size in bytes. Default: 2 MiB. */
  readonly maxBodyBytes?: number;
  readonly now?: () => Date;
  readonly newUuid?: () => string;
}

export interface ShadowSinkListenResult {
  readonly url: string;
  readonly host: string;
  readonly port: number;
}

export interface ShadowSinkServer {
  readonly server: Server;
  readonly store: ShadowSinkStore;
  handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void>;
  listen(port?: number, host?: string): Promise<ShadowSinkListenResult>;
  close(): Promise<void>;
}

const DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024;

const PRESERVED_HEADER_NAMES = new Set(["idempotency-key", "x-idempotency-key"]);
const SENSITIVE_HEADER_RE =
  /^(authorization|proxy-authorization|cookie|set-cookie)$|auth|secret|token|password|cookie|credential|signature|key/i;

/** Copies request headers while strictly scrubbing secrets/credentials and preserving Idempotency-Key. */
export function scrubShadowSinkHeaders(
  rawHeaders: IncomingMessage["headers"],
): Readonly<Record<string, string>> {
  const safe: Record<string, string> = {};
  for (const [rawKey, rawValue] of Object.entries(rawHeaders)) {
    if (rawValue === undefined) continue;
    const key = rawKey.toLowerCase();
    if (!PRESERVED_HEADER_NAMES.has(key) && SENSITIVE_HEADER_RE.test(key)) {
      continue;
    }
    safe[key] = Array.isArray(rawValue) ? rawValue.join(", ") : rawValue;
  }
  return safe;
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const hashA = createHash("sha256").update(a, "utf8").digest();
  const hashB = createHash("sha256").update(b, "utf8").digest();
  return timingSafeEqual(hashA, hashB);
}

function firstHeader(headers: IncomingMessage["headers"], name: string): string | null {
  const value = headers[name.toLowerCase()];
  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (Array.isArray(value) && value.length > 0) {
    const trimmed = value[0]?.trim() ?? "";
    return trimmed.length > 0 ? trimmed : null;
  }
  return null;
}

function isAuthorized(req: IncomingMessage, expectedToken: string | undefined): boolean {
  if (!expectedToken || expectedToken.length === 0) return true;
  const xToken = firstHeader(req.headers, "x-shadow-sink-token");
  if (xToken !== null && timingSafeStringEqual(xToken, expectedToken)) {
    return true;
  }
  const auth = firstHeader(req.headers, "authorization");
  if (auth !== null) {
    const match = /^Bearer\s+(.+)$/i.exec(auth);
    if (match?.[1] && timingSafeStringEqual(match[1].trim(), expectedToken)) {
      return true;
    }
  }
  return false;
}

class PayloadTooLargeError extends Error {
  constructor(limit: number) {
    super(`Request body exceeded ${limit} bytes.`);
    this.name = "PayloadTooLargeError";
  }
}

async function readRawBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : (chunk as Buffer);
    total += buf.length;
    if (total > maxBytes) {
      throw new PayloadTooLargeError(maxBytes);
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

function asNonEmptyString(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function parseFormBody(text: string): Record<string, string | string[]> {
  const params = new URLSearchParams(text);
  const out: Record<string, string | string[]> = {};
  for (const [key, value] of params.entries()) {
    const existing = out[key];
    if (existing === undefined) {
      out[key] = value;
    } else if (Array.isArray(existing)) {
      existing.push(value);
    } else {
      out[key] = [existing, value];
    }
  }
  return out;
}

function parseFlexibleBody(
  raw: Buffer,
  contentType: string | null,
): { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly error: string } {
  const text = raw.toString("utf8").trim();
  if (text.length === 0) return { ok: true, value: {} };
  const lowerCt = (contentType ?? "").toLowerCase();
  if (lowerCt.includes("application/x-www-form-urlencoded")) {
    return { ok: true, value: parseFormBody(text) };
  }
  if (lowerCt.includes("json") || text.startsWith("{") || text.startsWith("[")) {
    try {
      return { ok: true, value: JSON.parse(text) as unknown };
    } catch {
      if (lowerCt.includes("json")) {
        return { ok: false, error: "Invalid JSON body." };
      }
    }
  }
  if (text.includes("=") && !text.includes("\n")) {
    return { ok: true, value: parseFormBody(text) };
  }
  return { ok: true, value: { raw: text } };
}

function parseStrictJsonBody(
  raw: Buffer,
): { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly error: string } {
  const text = raw.toString("utf8").trim();
  if (text.length === 0) return { ok: false, error: "Expected a JSON request body." };
  try {
    return { ok: true, value: JSON.parse(text) as unknown };
  } catch {
    return { ok: false, error: "Invalid JSON body." };
  }
}

function extractRecipientList(value: unknown): string | null {
  if (typeof value === "string") return asNonEmptyString(value);
  if (Array.isArray(value)) {
    const emails = value.map(asNonEmptyString).filter((v): v is string => v !== null);
    return emails.length > 0 ? emails.join(", ") : null;
  }
  return null;
}

function extractResendFields(
  body: Record<string, unknown>,
  headers: Readonly<Record<string, string>>,
): {
  readonly app: string;
  readonly store: string | null;
  readonly recipient: string | null;
  readonly subject: string | null;
  readonly idempotencyKey: string | null;
} {
  const meta = asRecord(body["metadata"]);
  const app =
    asNonEmptyString(meta?.["app"]) ??
    asNonEmptyString(body["app"]) ??
    asNonEmptyString(headers["x-archway-app"]) ??
    "resend";
  const store =
    asNonEmptyString(meta?.["store"]) ??
    asNonEmptyString(body["store"]) ??
    asNonEmptyString(meta?.["tenantKey"]) ??
    asNonEmptyString(headers["x-archway-store"]) ??
    null;
  const recipient = extractRecipientList(body["to"]);
  const subject = asNonEmptyString(body["subject"]);
  const idempotencyKey =
    asNonEmptyString(headers["idempotency-key"]) ??
    asNonEmptyString(headers["x-idempotency-key"]) ??
    asNonEmptyString(meta?.["idempotencyKey"]) ??
    null;
  return { app, store, recipient, subject, idempotencyKey };
}

function extractSesFields(
  body: Record<string, unknown>,
  headers: Readonly<Record<string, string>>,
): {
  readonly app: string;
  readonly store: string | null;
  readonly recipient: string | null;
  readonly subject: string | null;
} {
  const destination = asRecord(body["Destination"]);
  const content = asRecord(body["Content"]);
  const simple = asRecord(content?.["Simple"]);
  const simpleSubject = asRecord(simple?.["Subject"]);
  const recipient =
    extractRecipientList(destination?.["ToAddresses"]) ??
    asNonEmptyString(body["Destination.ToAddresses.member.1"]) ??
    extractRecipientList(body["to"]);
  const subject =
    asNonEmptyString(simpleSubject?.["Data"]) ??
    asNonEmptyString(body["Message.Subject.Data"]) ??
    asNonEmptyString(body["subject"]);
  const app = asNonEmptyString(body["app"]) ?? asNonEmptyString(headers["x-archway-app"]) ?? "ses";
  const store =
    asNonEmptyString(body["store"]) ?? asNonEmptyString(headers["x-archway-store"]) ?? null;
  return { app, store, recipient, subject };
}

function sendJson(
  res: ServerResponse,
  status: number,
  payload: unknown,
  extraHeaders?: Record<string, string>,
): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    ...extraHeaders,
  });
  res.end(body);
}

function sendHtml(res: ServerResponse, status: number, html: string): void {
  res.writeHead(status, {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'",
  });
  res.end(html);
}

function decodeSegment(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

function parseQueryFilter(searchParams: URLSearchParams): ShadowSinkEventFilter {
  const app = asNonEmptyString(searchParams.get("app"));
  const store = asNonEmptyString(searchParams.get("store"));
  const channel = asNonEmptyString(searchParams.get("channel"));
  const recipient = asNonEmptyString(searchParams.get("recipient"));
  const rawLimit = searchParams.get("limit");
  const parsedLimit =
    rawLimit !== null && rawLimit.trim().length > 0 ? Number(rawLimit) : undefined;
  return {
    ...(app !== null ? { app } : {}),
    ...(store !== null ? { store } : {}),
    ...(channel !== null ? { channel } : {}),
    ...(recipient !== null ? { recipient } : {}),
    limit: normalizeListLimit(parsedLimit),
  };
}

const TWILIO_MESSAGES_RE = /^\/twilio\/2010-04-01\/Accounts\/([^/]+)\/Messages\.json$/;
const META_MESSAGES_RE = /^\/meta\/([^/]+)\/([^/]+)\/messages$/;
const WEBHOOK_ROUTE_RE = /^\/webhook\/([^/]+)\/(.+)$/;
const EVENT_BY_ID_RE = /^\/v1\/events\/([^/]+)$/;

export function createShadowSinkServer(
  options: CreateShadowSinkServerOptions = {},
): ShadowSinkServer {
  const store = options.store ?? new MemoryShadowSinkStore();
  const authToken = options.authToken?.trim() || undefined;
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const now = options.now ?? (() => new Date());
  const newUuid = options.newUuid ?? (() => randomUUID());

  const persistEvent = async (event: ShadowSinkEvent): Promise<ShadowSinkEvent> => {
    const saved = await store.append(event);
    if (options.feedbackCallback) {
      try {
        await options.feedbackCallback(saved);
      } catch {
        // Feedback hooks must not fail shadow event capture.
      }
    }
    return saved;
  };

  const handleRequest = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const method = (req.method ?? "GET").toUpperCase();
    const parsedUrl = new URL(req.url ?? "/", "http://shadow-sink.local");
    const pathname = parsedUrl.pathname;

    try {
      // Health & readiness probes (always open).
      if (method === "GET" && pathname === "/health") {
        sendJson(res, 200, {
          ok: true,
          service: "archway-shadow-sink",
          mode: "shadow",
          liveActions: false,
        });
        return;
      }

      if (method === "GET" && pathname === "/ready") {
        try {
          await store.stats();
          sendJson(res, 200, { ok: true, ready: true, mode: "shadow" });
        } catch {
          sendJson(res, 503, { ok: false, ready: false, error: "store_unavailable" });
        }
        return;
      }

      // Admin / Inspector / Query endpoints (optionally protected by SHADOW_SINK_AUTH_TOKEN).
      if (method === "GET" && pathname === "/") {
        if (!isAuthorized(req, authToken)) {
          sendJson(
            res,
            401,
            { error: "unauthorized" },
            { "www-authenticate": 'Bearer realm="archway-shadow-sink"' },
          );
          return;
        }
        const filter = parseQueryFilter(parsedUrl.searchParams);
        const [events, stats] = await Promise.all([store.list(filter), store.stats()]);
        sendHtml(res, 200, renderShadowOutboxHtml({ events, stats, filter }));
        return;
      }

      if (method === "GET" && pathname === "/v1/events") {
        if (!isAuthorized(req, authToken)) {
          sendJson(
            res,
            401,
            { error: "unauthorized" },
            { "www-authenticate": 'Bearer realm="archway-shadow-sink"' },
          );
          return;
        }
        const filter = parseQueryFilter(parsedUrl.searchParams);
        const events = await store.list(filter);
        sendJson(res, 200, { events, count: events.length });
        return;
      }

      const eventByIdMatch = method === "GET" ? EVENT_BY_ID_RE.exec(pathname) : null;
      if (eventByIdMatch) {
        if (!isAuthorized(req, authToken)) {
          sendJson(
            res,
            401,
            { error: "unauthorized" },
            { "www-authenticate": 'Bearer realm="archway-shadow-sink"' },
          );
          return;
        }
        const id = decodeSegment(eventByIdMatch[1]!);
        const event = await store.getById(id);
        if (!event) {
          sendJson(res, 404, { error: "not_found" });
          return;
        }
        sendJson(res, 200, { event });
        return;
      }

      if (method === "GET" && pathname === "/v1/stats") {
        if (!isAuthorized(req, authToken)) {
          sendJson(
            res,
            401,
            { error: "unauthorized" },
            { "www-authenticate": 'Bearer realm="archway-shadow-sink"' },
          );
          return;
        }
        const stats = await store.stats();
        sendJson(res, 200, stats);
        return;
      }

      // Drop-in capture endpoints (POST).
      if (method === "POST") {
        const rawBody = await readRawBody(req, maxBodyBytes);
        const safeHeaders = scrubShadowSinkHeaders(req.headers);
        const contentType = firstHeader(req.headers, "content-type");
        const receivedAt = now().toISOString();
        const headerIdem =
          safeHeaders["idempotency-key"] ?? safeHeaders["x-idempotency-key"] ?? null;

        // Resend single email.
        if (pathname === "/resend/emails") {
          const parsed = parseStrictJsonBody(rawBody);
          const body = parsed.ok ? asRecord(parsed.value) : null;
          if (!body) {
            sendJson(res, 400, { error: parsed.ok ? "Expected a JSON object." : parsed.error });
            return;
          }
          const fields = extractResendFields(body, safeHeaders);
          const event = await persistEvent({
            id: `shdw_mail_${newUuid()}`,
            receivedAt,
            app: fields.app,
            store: fields.store,
            channel: "email",
            provider: "resend",
            topic: "email.send",
            recipient: fields.recipient,
            subject: fields.subject,
            idempotencyKey: fields.idempotencyKey,
            method,
            path: pathname,
            headers: safeHeaders,
            payload: body,
          });
          sendJson(res, 200, { id: event.id });
          return;
        }

        // Resend batch emails.
        if (pathname === "/resend/emails/batch") {
          const parsed = parseStrictJsonBody(rawBody);
          if (!parsed.ok || !Array.isArray(parsed.value)) {
            sendJson(res, 400, {
              error: parsed.ok ? "Expected a JSON array of emails." : parsed.error,
            });
            return;
          }
          const items: Record<string, unknown>[] = [];
          for (const entry of parsed.value) {
            const rec = asRecord(entry);
            if (!rec) {
              sendJson(res, 400, { error: "Each batch entry must be a JSON object." });
              return;
            }
            items.push(rec);
          }
          const data: Array<{ readonly id: string }> = [];
          for (let i = 0; i < items.length; i += 1) {
            const item = items[i]!;
            const fields = extractResendFields(item, safeHeaders);
            const itemIdem = fields.idempotencyKey ?? (headerIdem ? `${headerIdem}:${i}` : null);
            const event = await persistEvent({
              id: `shdw_mail_${newUuid()}`,
              receivedAt,
              app: fields.app,
              store: fields.store,
              channel: "email",
              provider: "resend",
              topic: "email.batch",
              recipient: fields.recipient,
              subject: fields.subject,
              idempotencyKey: itemIdem,
              method,
              path: pathname,
              headers: safeHeaders,
              payload: item,
            });
            data.push({ id: event.id });
          }
          sendJson(res, 200, { data });
          return;
        }

        // AWS SES v2 & SES fallback.
        if (pathname === "/ses/v2/email/outbound-emails" || pathname === "/ses") {
          const parsed = parseFlexibleBody(rawBody, contentType);
          if (!parsed.ok) {
            sendJson(res, 400, { error: parsed.error });
            return;
          }
          const body = asRecord(parsed.value) ?? { raw: parsed.value };
          const fields = extractSesFields(body, safeHeaders);
          const event = await persistEvent({
            id: `shdw_ses_${newUuid()}`,
            receivedAt,
            app: fields.app,
            store: fields.store,
            channel: "email",
            provider: "ses",
            topic: "email.send",
            recipient: fields.recipient,
            subject: fields.subject,
            idempotencyKey: headerIdem,
            method,
            path: pathname,
            headers: safeHeaders,
            payload: body,
          });
          sendJson(res, 200, { MessageId: event.id });
          return;
        }

        // Twilio SMS / WhatsApp Messages.
        const twilioMatch = TWILIO_MESSAGES_RE.exec(pathname);
        if (twilioMatch) {
          const accountSid = decodeSegment(twilioMatch[1]!);
          const parsed = parseFlexibleBody(rawBody, contentType);
          if (!parsed.ok) {
            sendJson(res, 400, { error: parsed.error });
            return;
          }
          const body = asRecord(parsed.value) ?? { raw: parsed.value };
          const toVal = asNonEmptyString(body["To"] ?? body["to"]);
          const fromVal = asNonEmptyString(body["From"] ?? body["from"]);
          const isWhatsApp =
            (toVal !== null && toVal.toLowerCase().startsWith("whatsapp:")) ||
            (fromVal !== null && fromVal.toLowerCase().startsWith("whatsapp:"));
          const channel: ShadowSinkChannel = isWhatsApp ? "whatsapp" : "sms";
          const app =
            asNonEmptyString(body["app"]) ??
            asNonEmptyString(safeHeaders["x-archway-app"]) ??
            "twilio";
          const storeName =
            asNonEmptyString(body["store"]) ??
            asNonEmptyString(safeHeaders["x-archway-store"]) ??
            null;
          const event = await persistEvent({
            id: `SM_shdw_${newUuid()}`,
            receivedAt,
            app,
            store: storeName,
            channel,
            provider: "twilio",
            topic: accountSid,
            recipient: toVal,
            subject: asNonEmptyString(body["Body"] ?? body["body"])?.slice(0, 120) ?? null,
            idempotencyKey: headerIdem,
            method,
            path: pathname,
            headers: safeHeaders,
            payload: { accountSid, ...body },
          });
          sendJson(res, 201, {
            sid: event.id,
            status: "queued",
            account_sid: accountSid,
            to: toVal,
            from: fromVal,
          });
          return;
        }

        // Meta Graph API social reply.
        const metaMatch = META_MESSAGES_RE.exec(pathname);
        if (metaMatch) {
          const version = decodeSegment(metaMatch[1]!);
          const targetId = decodeSegment(metaMatch[2]!);
          const parsed = parseFlexibleBody(rawBody, contentType);
          if (!parsed.ok) {
            sendJson(res, 400, { error: parsed.error });
            return;
          }
          const body = asRecord(parsed.value) ?? { raw: parsed.value };
          const recipientObj = asRecord(body["recipient"]);
          const recipientId = asNonEmptyString(recipientObj?.["id"]) ?? targetId;
          const messageObj = asRecord(body["message"]);
          const app =
            asNonEmptyString(body["app"]) ??
            asNonEmptyString(safeHeaders["x-archway-app"]) ??
            "meta";
          const storeName =
            asNonEmptyString(body["store"]) ??
            asNonEmptyString(safeHeaders["x-archway-store"]) ??
            null;
          const event = await persistEvent({
            id: `shdw_meta_${newUuid()}`,
            receivedAt,
            app,
            store: storeName,
            channel: "social",
            provider: "meta",
            topic: `${version}/${targetId}`,
            recipient: recipientId,
            subject: asNonEmptyString(messageObj?.["text"])?.slice(0, 120) ?? null,
            idempotencyKey: headerIdem,
            method,
            path: pathname,
            headers: safeHeaders,
            payload: { version, targetId, ...body },
          });
          sendJson(res, 200, {
            recipient_id: recipientId,
            message_id: event.id,
          });
          return;
        }

        // Intercepted Shopify GraphQL mutation.
        if (pathname === "/shopify-mutation") {
          const parsed = parseStrictJsonBody(rawBody);
          const body = parsed.ok ? asRecord(parsed.value) : null;
          if (!body) {
            sendJson(res, 400, { error: parsed.ok ? "Expected a JSON object." : parsed.error });
            return;
          }
          const shop = asNonEmptyString(body["shop"]);
          const operationName = asNonEmptyString(body["operationName"]);
          const app =
            asNonEmptyString(body["app"]) ??
            asNonEmptyString(safeHeaders["x-archway-app"]) ??
            "shopify";
          const storeName =
            asNonEmptyString(body["store"]) ??
            shop ??
            asNonEmptyString(safeHeaders["x-archway-store"]) ??
            null;
          const event = await persistEvent({
            id: `shdw_gql_${newUuid()}`,
            receivedAt,
            app,
            store: storeName,
            channel: "shopify_mutation",
            provider: "shopify_graphql",
            topic: operationName,
            recipient: shop,
            subject: operationName,
            idempotencyKey: headerIdem,
            method,
            path: pathname,
            headers: safeHeaders,
            payload: body,
          });
          sendJson(res, 200, {
            data: {},
            extensions: { shadowSink: true, receiptId: event.id },
          });
          return;
        }

        // Arbitrary outbound webhook / print / book / image / 3PL / billing / Flows payload.
        const webhookMatch = WEBHOOK_ROUTE_RE.exec(pathname);
        if (webhookMatch) {
          const app = decodeSegment(webhookMatch[1]!);
          const topic = decodeSegment(webhookMatch[2]!);
          const parsed = parseFlexibleBody(rawBody, contentType);
          if (!parsed.ok) {
            sendJson(res, 400, { error: parsed.error });
            return;
          }
          const bodyRec = asRecord(parsed.value);
          const metaRec = asRecord(bodyRec?.["metadata"]);
          const storeName =
            asNonEmptyString(bodyRec?.["store"]) ??
            asNonEmptyString(metaRec?.["store"]) ??
            asNonEmptyString(bodyRec?.["shop"]) ??
            asNonEmptyString(safeHeaders["x-archway-store"]) ??
            asNonEmptyString(safeHeaders["x-shopify-shop-domain"]) ??
            null;
          const recipient =
            extractRecipientList(bodyRec?.["to"]) ??
            asNonEmptyString(bodyRec?.["recipient"]) ??
            storeName;
          const subject = asNonEmptyString(bodyRec?.["subject"]) ?? topic;
          const event = await persistEvent({
            id: `shdw_evt_${newUuid()}`,
            receivedAt,
            app,
            store: storeName,
            channel: topic === "email" ? "email" : "webhook",
            provider: "webhook",
            topic,
            recipient,
            subject,
            idempotencyKey: headerIdem ?? asNonEmptyString(metaRec?.["idempotencyKey"]),
            method,
            path: pathname,
            headers: safeHeaders,
            payload: parsed.value,
          });
          sendJson(res, 200, {
            ok: true,
            shadow: true,
            receiptId: event.id,
            simulated: { status: "accepted", app, topic },
          });
          return;
        }

        // Generic events endpoint.
        if (pathname === "/events") {
          const parsed = parseFlexibleBody(rawBody, contentType);
          if (!parsed.ok) {
            sendJson(res, 400, { error: parsed.error });
            return;
          }
          const bodyRec = asRecord(parsed.value);
          const app =
            asNonEmptyString(bodyRec?.["app"]) ??
            asNonEmptyString(safeHeaders["x-archway-app"]) ??
            "events";
          const topic =
            asNonEmptyString(bodyRec?.["topic"]) ??
            asNonEmptyString(bodyRec?.["event_name"]) ??
            asNonEmptyString(bodyRec?.["type"]) ??
            asNonEmptyString(safeHeaders["x-archway-topic"]) ??
            "event";
          const storeName =
            asNonEmptyString(bodyRec?.["store"]) ??
            asNonEmptyString(bodyRec?.["shop"]) ??
            asNonEmptyString(safeHeaders["x-archway-store"]) ??
            null;
          const recipient =
            extractRecipientList(bodyRec?.["to"]) ??
            asNonEmptyString(bodyRec?.["recipient"]) ??
            storeName;
          const event = await persistEvent({
            id: `shdw_evt_${newUuid()}`,
            receivedAt,
            app,
            store: storeName,
            channel: "event",
            provider: asNonEmptyString(bodyRec?.["provider"]) ?? "events",
            topic,
            recipient,
            subject: asNonEmptyString(bodyRec?.["subject"]) ?? topic,
            idempotencyKey: headerIdem,
            method,
            path: pathname,
            headers: safeHeaders,
            payload: parsed.value,
          });
          sendJson(res, 200, {
            ok: true,
            shadow: true,
            receiptId: event.id,
            simulated: { status: "accepted", app, topic },
          });
          return;
        }
      }

      sendJson(res, 404, { error: "not_found" });
    } catch (error) {
      if (error instanceof PayloadTooLargeError) {
        sendJson(res, 413, { error: "payload_too_large" });
        return;
      }
      sendJson(res, 500, { error: "internal_error" });
    }
  };

  const server = createServer((req, res) => {
    void handleRequest(req, res);
  });

  return {
    server,
    store,
    handleRequest,
    listen(port = 0, host = "127.0.0.1"): Promise<ShadowSinkListenResult> {
      return new Promise((resolve, reject) => {
        const onError = (err: Error) => {
          server.off("listening", onListening);
          reject(err);
        };
        const onListening = () => {
          server.off("error", onError);
          const addr = server.address() as AddressInfo | null;
          if (!addr) {
            reject(new Error("Shadow sink server did not bind to an address."));
            return;
          }
          const displayHost = addr.address.includes(":") ? `[${addr.address}]` : addr.address;
          resolve({
            url: `http://${displayHost}:${addr.port}`,
            host: addr.address,
            port: addr.port,
          });
        };
        server.once("error", onError);
        server.once("listening", onListening);
        server.listen(port, host);
      });
    },
    close(): Promise<void> {
      return new Promise((resolve, reject) => {
        if (!server.listening) {
          resolve();
          return;
        }
        server.close((err) => {
          if (err) reject(err);
          else resolve();
        });
      });
    },
  };
}

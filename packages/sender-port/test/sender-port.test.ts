import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  ActiveDispatchInFlightError,
  CaptureMailProvider,
  InMemoryFeedbackDedupeStore,
  InMemorySendIdempotencyStore,
  InMemorySuppressionStore,
  InMemoryTenantDeliverabilityStore,
  UnifiedSenderService,
  deriveWorkspaceEmailHmac,
  deriveWorkspaceHmacKey,
  emailHmac,
  evaluateDeliverabilityHealth,
  mintUnsubscribeToken,
  parseSesEventPayload,
  shouldReplaceSuppression,
  verifyAndParseResendWebhook,
  verifyUnsubscribeToken,
} from "../src/index.ts";
import type {
  CanonicalMessagingEvent,
  FeedbackDedupeStore,
  MailProviderDispatch,
  SendIdempotencyStore,
  SuppressionRecord,
  SuppressionStore,
  TenantDeliverabilityStore,
} from "../src/index.ts";

describe("@archwayai/sender-port", () => {
  const secret = "workspace-hmac-secret-at-least-32-chars";
  const ws = "11111111-1111-4111-8111-111111111111";

  const mintTokenFor = (
    workspaceId: string,
    email: string,
    opts?: { campaignId?: string; nowSec?: number; ttlSec?: number },
  ): string => {
    const wsKey = deriveWorkspaceHmacKey(secret, workspaceId);
    const hash = deriveWorkspaceEmailHmac(secret, workspaceId, email);
    return mintUnsubscribeToken(
      {
        workspaceId,
        emailHmac: hash,
        ...(opts?.campaignId !== undefined ? { campaignId: opts.campaignId } : {}),
        ...(opts?.nowSec !== undefined ? { nowSec: opts.nowSec } : {}),
        ...(opts?.ttlSec !== undefined ? { ttlSec: opts.ttlSec } : {}),
      },
      wsKey,
    );
  };

  it("enforces RFC 8058 headers, shared HMAC suppression across Campaigns & Reviews, and idempotency", async () => {
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave, Austin TX",
    });
    const marketingProvider = new CaptureMailProvider();
    const transactionalProvider = new CaptureMailProvider();
    const emitted: CanonicalMessagingEvent[] = [];

    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider,
      transactionalProvider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      now: () => 1_200_000,
      onEvent: (ev) => {
        emitted.push(ev);
      },
    });

    const wsKey = deriveWorkspaceHmacKey(secret, ws);
    const hash = deriveWorkspaceEmailHmac(secret, ws, " Buyer@Example.com ");
    const unsubToken = mintUnsubscribeToken(
      { workspaceId: ws, emailHmac: hash, campaignId: "cmp_1", nowSec: 1000 },
      wsKey,
    );
    const verified = verifyUnsubscribeToken(unsubToken, wsKey, 1200);
    expect(verified.ok).toBe(true);
    if (verified.ok) expect(verified.emailHmac).toBe(hash);

    const missingToken = await sender.send({
      idempotencyKey: "camp:1:no-tok",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing",
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Hello",
      html: "<p>Hi</p>",
      text: "Hi",
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns", campaignId: "cmp_1" },
    });
    expect(missingToken.status).toBe("rejected");
    expect(missingToken.suppressReason).toBe("missing_unsubscribe_token");

    const req = {
      idempotencyKey: "camp:1:prof_1",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing" as const,
      recipientProfileId: "prof_1",
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Spring Drop",
      html: "<p>Spring Drop</p>",
      text: "Spring Drop",
      unsubscribeToken: unsubToken,
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns" as const, campaignId: "cmp_1" },
    };
    const r1 = await sender.send(req);
    const r2 = await sender.send(req);
    expect(r1.status).toBe("sent");
    expect(r2.deliveryId).toBe(r1.deliveryId);
    expect(marketingProvider.sent).toHaveLength(1);
    expect(marketingProvider.sent[0]?.headers["List-Unsubscribe"]).toBe(
      `<https://unsub.acme.example/one-click?token=${encodeURIComponent(unsubToken)}>`,
    );
    expect(marketingProvider.sent[0]?.headers["List-Unsubscribe-Post"]).toBe(
      "List-Unsubscribe=One-Click",
    );
    expect(emitted[0]?.event_name).toBe("message_sent");
    expect(emitted[0]?.properties.message_id).toBe(r1.providerMessageId);
    expect(emitted[0]?.properties.delivery_id).toBe(r1.deliveryId);

    // Unsubscribe in Campaigns immediately blocks Reviews request!
    await sender.recordSuppression({
      workspaceId: ws,
      email: "BUYER@EXAMPLE.COM",
      reason: "unsubscribe",
      source: "rfc8058_one_click",
    });
    const revAttempt = await sender.send({
      ...req,
      idempotencyKey: "rev:req_1",
      stream: "reviews_request",
      metadata: { sourceApp: "reviews" },
    });
    expect(revAttempt.status).toBe("suppressed");
    expect(revAttempt.suppressReason).toBe("unsubscribe");

    // Support replies (Helpdesk) still flow to marketing-unsubscribed buyers unless hard-bounced or erased!
    const helpdeskReply = await sender.send({
      ...req,
      idempotencyKey: "cx:reply_1",
      stream: "support",
      metadata: { sourceApp: "helpdesk" },
    });
    expect(helpdeskReply.status).toBe("sent");

    // Erased tombstone blocks EVERY stream (including transactional & support).
    await sender.recordSuppression({
      workspaceId: ws,
      email: "erased@example.com",
      reason: "erased_tombstone",
      source: "customers/redact",
    });
    const txBlocked = await sender.send({
      ...req,
      idempotencyKey: "tx:erased",
      stream: "transactional",
      toEmail: "erased@example.com",
    });
    expect(txBlocked.status).toBe("suppressed");
    expect(txBlocked.suppressReason).toBe("erased_tombstone");
  });

  it("trips the <0.3% complaint circuit breaker to pause marketing while keeping transactional & support flowing", async () => {
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
      sent24h: 1000,
      complaints24h: 2,
    });
    const marketingProvider = new CaptureMailProvider();
    const transactionalProvider = new CaptureMailProvider();
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider,
      transactionalProvider,
    });

    const fb = await sender.handleSesFeedback({
      workspaceId: ws,
      email: "angry@example.com",
      kind: "complaint",
      providerMessageId: "ses_msg_1",
      campaignId: "cmp_bfcm",
    });
    expect(fb.event.event_name).toBe("message_complained");
    expect(fb.deliverability.status).toBe("paused_complaint_rate");

    const halted = await sender.send({
      idempotencyKey: "camp:bfcm:next",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing",
      toEmail: "innocent@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Sale",
      html: "<p>Sale</p>",
      text: "Sale",
      unsubscribeToken: "tok",
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns" },
    });
    expect(halted.status).toBe("paused_deliverability");

    const tx = await sender.send({
      idempotencyKey: "tx:order_99",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "transactional",
      toEmail: "innocent@example.com",
      fromName: "Acme",
      fromEmail: "orders@acme.example",
      subject: "Order #99 confirmed",
      html: "<p>Confirmed</p>",
      text: "Confirmed",
      metadata: { sourceApp: "campaigns" },
    });
    expect(tx.status).toBe("sent");
    expect(transactionalProvider.sent).toHaveLength(1);

    expect(
      evaluateDeliverabilityHealth({ sent24h: 200, complaints24h: 0, hardBounces24h: 10 }).status,
    ).toBe("paused_bounce_rate");
    expect(
      evaluateDeliverabilityHealth({ sent24h: 1000, complaints24h: 1, hardBounces24h: 0 }).status,
    ).toBe("warn");
  });

  it("verifies Resend Standard Webhooks and parses AWS SES v2 feedback envelopes", () => {
    const rawSecret = Buffer.from("resend-webhook-signing-secret-32b").toString("base64");
    const whsec = `whsec_${rawSecret}`;
    const body = Buffer.from(
      JSON.stringify({
        type: "email.bounced",
        created_at: "2026-12-11T21:00:00Z",
        data: {
          email_id: "re_email_123",
          to: ["bounced@example.com"],
          bounce: { type: "Permanent" },
        },
      }),
      "utf8",
    );
    const id = "msg_svix_001";
    const ts = "1797022800";
    const sig = createHmac("sha256", Buffer.from(rawSecret, "base64"))
      .update(Buffer.concat([Buffer.from(`${id}.${ts}.`, "utf8"), body]))
      .digest("base64");

    const headers = new Map([
      ["webhook-id", id],
      ["webhook-timestamp", ts],
      ["webhook-signature", `v1,${sig}`],
    ]);
    const okRes = verifyAndParseResendWebhook({
      rawBody: body,
      headers,
      secrets: [whsec],
      nowSec: 1797022820,
    });
    expect(okRes.ok).toBe(true);
    if (okRes.ok) {
      expect(okRes.event.deliveryId).toBe(id);
      expect(okRes.event.kind).toBe("hard_bounce");
      expect(okRes.event.recipients).toEqual(["bounced@example.com"]);
    }

    // Tampered signature and out-of-window timestamp both fail closed.
    const badSig = verifyAndParseResendWebhook({
      rawBody: body,
      headers: new Map([
        ["webhook-id", id],
        ["webhook-timestamp", ts],
        ["webhook-signature", "v1,AAAA"],
      ]),
      secrets: [whsec],
      nowSec: 1797022820,
    });
    expect(badSig).toEqual({ ok: false, reason: "invalid_signature" });

    const stale = verifyAndParseResendWebhook({
      rawBody: body,
      headers,
      secrets: [whsec],
      nowSec: 1797024000,
    });
    expect(stale).toEqual({ ok: false, reason: "timestamp_out_of_window" });

    // AWS SES v2 permanent bounce & complaint envelopes with signed-body deliveryId derivation.
    const sesComplaint = parseSesEventPayload(
      Buffer.from(
        JSON.stringify({
          eventType: "Complaint",
          mail: { messageId: "ses-mid-99", destination: ["user@example.com"] },
          complaint: {
            feedbackId: "fb-42",
            timestamp: "2026-12-11T21:05:00Z",
            complainedRecipients: [{ emailAddress: "user@example.com" }],
          },
        }),
      ),
    );
    expect(sesComplaint.ok).toBe(true);
    if (sesComplaint.ok) {
      expect(sesComplaint.event.deliveryId).toBe("ses:complaint:fb-42");
      expect(sesComplaint.event.kind).toBe("complaint");
      expect(sesComplaint.event.recipients).toEqual(["user@example.com"]);
    }
  });

  it("preserves erasure tombstones and all-stream suppressions against lower-severity overwrites", async () => {
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave, Austin TX",
    });
    const marketingProvider = new CaptureMailProvider();
    const transactionalProvider = new CaptureMailProvider();
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider,
      transactionalProvider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
    });

    const erasedHash = deriveWorkspaceEmailHmac(secret, ws, "erased@example.com");
    expect(
      await suppressions.putIfMoreSevere({
        workspaceId: ws,
        emailHmac: erasedHash,
        reason: "erased_tombstone",
        source: "customers/redact",
        suppressedAt: "2026-12-11T00:00:00.000Z",
      }),
    ).toBe(true);

    // Nothing — neither marketing unsubscribe, spam complaint, nor hard bounce — can overwrite erased_tombstone.
    for (const reason of [
      "unsubscribe",
      "spam_complaint",
      "hard_bounce",
      "invalid_email",
      "manual_suppressed",
    ] as const) {
      expect(
        await suppressions.putIfMoreSevere({
          workspaceId: ws,
          emailHmac: erasedHash,
          reason,
          source: "later_event",
          suppressedAt: "2026-12-12T00:00:00.000Z",
        }),
      ).toBe(false);
      const rec = await suppressions.get(ws, erasedHash);
      expect(rec?.reason).toBe("erased_tombstone");
    }

    // Hard bounce and invalid_email cannot be downgraded to unsubscribe or spam_complaint.
    const bouncedHash = deriveWorkspaceEmailHmac(secret, ws, "bounced@example.com");
    expect(
      await suppressions.putIfMoreSevere({
        workspaceId: ws,
        emailHmac: bouncedHash,
        reason: "hard_bounce",
        source: "ses_feedback",
        suppressedAt: "2026-12-11T00:00:00.000Z",
      }),
    ).toBe(true);
    await sender.recordSuppression({
      workspaceId: ws,
      email: "bounced@example.com",
      reason: "unsubscribe",
      source: "rfc8058_one_click",
    });
    await sender.handleSesFeedback({
      workspaceId: ws,
      email: "bounced@example.com",
      kind: "complaint",
      providerMessageId: "ses_delayed_complaint_1",
    });
    expect((await suppressions.get(ws, bouncedHash))?.reason).toBe("hard_bounce");

    // Transactional mail MUST remain blocked for hard_bounce even after delayed unsubscribe/complaint.
    const txCheck = await sender.checkMailability({
      workspaceId: ws,
      email: "bounced@example.com",
      stream: "transactional",
    });
    expect(txCheck).toEqual({ mailable: false, reason: "hard_bounce" });

    // Upgrading hard_bounce -> erased_tombstone IS permitted.
    expect(
      await suppressions.putIfMoreSevere({
        workspaceId: ws,
        emailHmac: bouncedHash,
        reason: "erased_tombstone",
        source: "customers/redact",
        suppressedAt: "2026-12-12T01:00:00.000Z",
      }),
    ).toBe(true);
    expect((await suppressions.get(ws, bouncedHash))?.reason).toBe("erased_tombstone");

    // invalid_email also survives unsubscribe/complaint.
    const invalidHash = deriveWorkspaceEmailHmac(secret, ws, "bad@example.com");
    expect(
      await suppressions.putIfMoreSevere({
        workspaceId: ws,
        emailHmac: invalidHash,
        reason: "invalid_email",
        source: "validator",
        suppressedAt: "2026-12-11T00:00:00.000Z",
      }),
    ).toBe(true);
    expect(
      await suppressions.putIfMoreSevere({
        workspaceId: ws,
        emailHmac: invalidHash,
        reason: "unsubscribe",
        source: "rfc8058_one_click",
        suppressedAt: "2026-12-12T00:00:00.000Z",
      }),
    ).toBe(false);
    expect((await suppressions.get(ws, invalidHash))?.reason).toBe("invalid_email");
  });

  it("fails closed when marketing consent is omitted or false on marketing and reviews_request streams", async () => {
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave, Austin TX",
    });
    const provider = new CaptureMailProvider();
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: provider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
    });

    for (const stream of ["marketing", "reviews_request"] as const) {
      expect(
        await sender.checkMailability({
          workspaceId: ws,
          email: "buyer@example.com",
          stream,
        }),
      ).toEqual({ mailable: false, reason: "missing_consent" });

      const omittedRes = await sender.send({
        idempotencyKey: `omit:${stream}`,
        workspaceId: ws,
        tenantKey: "commerce:prod:shop1",
        stream,
        toEmail: "buyer@example.com",
        fromName: "Acme",
        fromEmail: "news@acme.example",
        subject: "Promo",
        html: "<p>Promo</p>",
        text: "Promo",
        unsubscribeToken: "tok_1",
        metadata: { sourceApp: stream === "marketing" ? "campaigns" : "reviews" },
      });
      expect(omittedRes.status).toBe("suppressed");
      expect(omittedRes.suppressReason).toBe("missing_consent");
    }
    expect(provider.sent).toHaveLength(0);

    // Transactional and support streams do not require marketing consent.
    expect(
      await sender.checkMailability({
        workspaceId: ws,
        email: "buyer@example.com",
        stream: "transactional",
      }),
    ).toEqual({ mailable: true });
    expect(
      await sender.checkMailability({
        workspaceId: ws,
        email: "buyer@example.com",
        stream: "support",
      }),
    ).toEqual({ mailable: true });
  });

  it("handles concurrent InMemoryTenantDeliverabilityStore updates without losing counts or circuit-breaker pauses", async () => {
    const store = new InMemoryTenantDeliverabilityStore();
    store.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
      sent24h: 980,
      complaints24h: 0,
      hardBounces24h: 0,
    });

    await Promise.all([
      ...Array.from({ length: 20 }, () => store.recordSent(ws)),
      store.recordComplaint(ws),
      store.recordComplaint(ws),
      store.recordComplaint(ws),
      store.recordHardBounce(ws),
      store.recordHardBounce(ws),
    ]);

    const stats = await store.getStats(ws);
    expect(stats.sent24h).toBe(1000);
    expect(stats.complaints24h).toBe(3);
    expect(stats.hardBounces24h).toBe(2);
    expect(stats.status).toBe("paused_complaint_rate");
  });

  it("namespaces idempotency keys by workspace, deduplicates concurrent sends, and caches before fallible recordSent", async () => {
    const ws2 = "22222222-2222-4222-8222-222222222222";
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, { status: "active", physicalPostalAddress: "100 Congress Ave" });
    deliverability.seed(ws2, { status: "active", physicalPostalAddress: "200 Market St" });

    let releaseFirstSend!: () => void;
    const sendGate = new Promise<void>((resolve) => {
      releaseFirstSend = resolve;
    });
    const dispatched: Array<{
      workspaceId: string;
      tenantKey: string;
      toEmail: string;
      idempotencyKey: string;
      providerMessageId: string;
    }> = [];
    let seq = 0;
    const slowProvider: MailProviderDispatch = {
      provider: "capture",
      async sendRaw(payload) {
        if (dispatched.length === 0) {
          await sendGate;
        }
        seq += 1;
        const providerMessageId = `slow_msg_${seq}`;
        dispatched.push({
          workspaceId: payload.workspaceId,
          tenantKey: payload.tenantKey,
          toEmail: payload.toEmail,
          idempotencyKey: payload.idempotencyKey,
          providerMessageId,
        });
        return { providerMessageId };
      },
    };

    const sharedIdempotencyStore = new InMemorySendIdempotencyStore();
    const senderA = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: slowProvider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      idempotencyStore: sharedIdempotencyStore,
    });
    const senderB = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: slowProvider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      idempotencyStore: sharedIdempotencyStore,
    });

    const baseReq = {
      idempotencyKey: "welcome:order_1",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing" as const,
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Welcome",
      html: "<p>Welcome</p>",
      text: "Welcome",
      unsubscribeToken: mintTokenFor(ws, "buyer@example.com"),
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns" as const },
    };

    // Concurrent calls on the same workspace + logical key (even across two service instances sharing the store) dispatch once.
    const concurrentPromise = Promise.all([
      senderA.send(baseReq),
      senderA.send(baseReq),
      senderB.send(baseReq),
    ]);
    releaseFirstSend();
    const [c1, c2, c3] = await concurrentPromise;
    expect(c1.status).toBe("sent");
    expect(c2).toEqual(c1);
    expect(c3).toEqual(c1);
    expect(dispatched).toHaveLength(1);
    expect(dispatched[0]?.idempotencyKey).toBe(`${ws}:welcome:order_1`);
    expect(dispatched[0]?.workspaceId).toBe(ws);
    expect(dispatched[0]?.tenantKey).toBe("commerce:prod:shop1");

    // A second workspace using the exact same logical idempotencyKey MUST dispatch independently.
    const otherShopRes = await senderA.send({
      ...baseReq,
      workspaceId: ws2,
      tenantKey: "commerce:prod:shop2",
      toEmail: "other@example.com",
      unsubscribeToken: mintTokenFor(ws2, "other@example.com"),
    });
    expect(otherShopRes.status).toBe("sent");
    expect(otherShopRes.deliveryId).not.toBe(c1.deliveryId);
    expect(otherShopRes.providerMessageId).not.toBe(c1.providerMessageId);
    expect(dispatched).toHaveLength(2);
    expect(dispatched[1]?.idempotencyKey).toBe(`${ws2}:welcome:order_1`);
    expect(dispatched[1]?.workspaceId).toBe(ws2);
    expect(dispatched[1]?.tenantKey).toBe("commerce:prod:shop2");

    // If recordSent throws after provider accepts, retries return the cached delivery WITHOUT double-sending
    // AND independently retry recordSent until it succeeds exactly once!
    const sentBeforeFlaky = (await deliverability.getStats(ws)).sent24h;
    let remainingRecordSentFailures = 2;
    let recordSentCalls = 0;
    const flakyDeliverability: TenantDeliverabilityStore = {
      getStats: (id) => deliverability.getStats(id),
      recordComplaint: (id, eventId, atMs) => deliverability.recordComplaint(id, eventId, atMs),
      recordHardBounce: (id, eventId, atMs) => deliverability.recordHardBounce(id, eventId, atMs),
      async recordSent(id, eventId, atMs) {
        recordSentCalls += 1;
        if (remainingRecordSentFailures > 0) {
          remainingRecordSentFailures -= 1;
          throw new Error("stats store transiently unavailable");
        }
        await deliverability.recordSent(id, eventId, atMs);
      },
    };
    const flakyProvider = new CaptureMailProvider();
    const flakyEvents: CanonicalMessagingEvent[] = [];
    const flakySender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability: flakyDeliverability,
      marketingProvider: flakyProvider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      onEvent: (ev) => {
        flakyEvents.push(ev);
      },
    });

    const flakyReq = { ...baseReq, idempotencyKey: "camp:flaky:1" };
    await expect(flakySender.send(flakyReq)).rejects.toThrow("stats store transiently unavailable");
    expect(flakyProvider.sent).toHaveLength(1);
    expect(flakyEvents).toHaveLength(1);
    expect((await deliverability.getStats(ws)).sent24h).toBe(sentBeforeFlaky);

    // Attempt 2 also fails in recordSent — still no duplicate send or duplicate message_sent event.
    await expect(flakySender.send(flakyReq)).rejects.toThrow("stats store transiently unavailable");
    expect(flakyProvider.sent).toHaveLength(1);
    expect(flakyEvents).toHaveLength(1);
    expect(recordSentCalls).toBe(2);

    // Attempt 3 (with concurrent caller) succeeds: recordSent runs once, count increments by 1, cached delivery returned.
    const [retryResA, retryResB] = await Promise.all([
      flakySender.send(flakyReq),
      flakySender.send(flakyReq),
    ]);
    expect(retryResA.status).toBe("sent");
    expect(retryResB).toEqual(retryResA);
    expect(retryResA.providerMessageId).toBe(flakyProvider.sent[0]?.providerMessageId);
    expect(flakyProvider.sent).toHaveLength(1);
    expect(flakyEvents).toHaveLength(1);
    expect(recordSentCalls).toBe(3);
    expect((await deliverability.getStats(ws)).sent24h).toBe(sentBeforeFlaky + 1);

    // Attempt 4 after bookkeeping succeeded fast-returns without touching provider OR recordSent.
    const postSuccessRes = await flakySender.send(flakyReq);
    expect(postSuccessRes).toEqual(retryResA);
    expect(flakyProvider.sent).toHaveLength(1);
    expect(recordSentCalls).toBe(3);
    expect((await deliverability.getStats(ws)).sent24h).toBe(sentBeforeFlaky + 1);
  });

  it("requires a valid HTTPS unsubscribeBaseUrl for marketing-like streams and never emits .invalid URLs", async () => {
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, { status: "active", physicalPostalAddress: "100 Congress Ave" });
    const provider = new CaptureMailProvider();
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: provider,
    });

    const validToken = mintTokenFor(ws, "buyer@example.com");
    const makeReq = (idempotencyKey: string, unsubscribeBaseUrl?: string) => ({
      idempotencyKey,
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing" as const,
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Drop",
      html: "<p>Drop</p>",
      text: "Drop",
      unsubscribeToken: validToken,
      hasMarketingConsent: true,
      ...(unsubscribeBaseUrl !== undefined ? { unsubscribeBaseUrl } : {}),
      metadata: { sourceApp: "campaigns" as const },
    });

    for (const badUrl of [
      undefined,
      "",
      "http://unsub.acme.example",
      "https://unsubscribe.archway.invalid",
      "not-a-url",
      "https://user:pass@unsub.acme.example",
      "https://unsub.acme.example?foo=bar",
    ]) {
      const res = await sender.send(makeReq(`bad_${String(badUrl)}`, badUrl));
      expect(res.status).toBe("rejected");
      expect(res.suppressReason).toBe("missing_unsubscribe_url");
    }
    expect(provider.sent).toHaveLength(0);

    const okRes = await sender.send(makeReq("good_url", "https://mail.acme.example/unsub///"));
    expect(okRes.status).toBe("sent");
    expect(provider.sent[0]?.headers["List-Unsubscribe"]).toBe(
      `<https://mail.acme.example/unsub/one-click?token=${encodeURIComponent(validToken)}>`,
    );
  });

  it("correlates message_sent and feedback events via providerMessageId and deduplicates replayed SES feedback atomically", async () => {
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
      sent24h: 1000,
      complaints24h: 0,
      hardBounces24h: 8,
    });
    const provider = new CaptureMailProvider();
    const emitted: CanonicalMessagingEvent[] = [];
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: provider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      onEvent: (ev) => {
        emitted.push(ev);
      },
    });

    const sent = await sender.send({
      idempotencyKey: "corr:1",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing",
      recipientProfileId: "prof_9",
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Hello",
      html: "<p>Hi</p>",
      text: "Hi",
      unsubscribeToken: mintTokenFor(ws, "buyer@example.com", { campaignId: "cmp_corr" }),
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns", campaignId: "cmp_corr" },
    });
    expect(sent.providerMessageId).toBeDefined();

    // Concurrent + sequential replays of the SAME complaint must only count once and NOT trip the 0.3% breaker.
    const complaintParams = {
      workspaceId: ws,
      email: "buyer@example.com",
      kind: "complaint" as const,
      providerMessageId: sent.providerMessageId!,
      profileId: "prof_9",
      campaignId: "cmp_corr",
    };
    const [fb1, fb2, fb3] = await Promise.all([
      sender.handleSesFeedback(complaintParams),
      sender.handleSesFeedback({ ...complaintParams, email: " BUYER@EXAMPLE.COM " }),
      sender.handleSesFeedback(complaintParams),
    ]);
    const fb4 = await sender.handleSesFeedback(complaintParams);

    expect(fb1.event.properties.message_id).toBe(sent.providerMessageId);
    expect(fb2.event).toEqual(fb1.event);
    expect(fb3.event).toEqual(fb1.event);
    expect(fb4.event).toEqual(fb1.event);
    expect(fb1.deliverability.status).toBe("healthy");
    const complaintStats = await deliverability.getStats(ws);
    expect(complaintStats.complaints24h).toBe(1);
    expect(complaintStats.status).toBe("active");

    // message_sent and message_complained correlate by identical message_id, and complaint emitted only once.
    const sentEvents = emitted.filter((e) => e.event_name === "message_sent");
    const complaintEvents = emitted.filter((e) => e.event_name === "message_complained");
    expect(sentEvents).toHaveLength(1);
    expect(complaintEvents).toHaveLength(1);
    expect(sentEvents[0]?.properties.message_id).toBe(complaintEvents[0]?.properties.message_id);
    expect(sentEvents[0]?.properties.delivery_id).toBe(sent.deliveryId);

    // Same for replayed hard bounces (8 -> 9, NOT 11 which would exceed 5% on 200 sends).
    const wsBounce = "33333333-3333-4333-8333-333333333333";
    deliverability.seed(wsBounce, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
      sent24h: 200,
      hardBounces24h: 8,
    });
    const bounceParams = {
      workspaceId: wsBounce,
      email: "hardbounce@example.com",
      kind: "hard_bounce" as const,
      providerMessageId: "ses_bounce_dup_1",
    };
    const [b1] = await Promise.all([
      sender.handleSesFeedback(bounceParams),
      sender.handleSesFeedback(bounceParams),
      sender.handleSesFeedback(bounceParams),
    ]);
    const bounceStats = await deliverability.getStats(wsBounce);
    expect(bounceStats.hardBounces24h).toBe(9);
    expect(bounceStats.status).toBe("active");

    // Distinct recipient on the same providerMessageId IS counted separately and gets a DISTINCT event_id!
    const b2 = await sender.handleSesFeedback({
      ...bounceParams,
      email: "second-recipient@example.com",
    });
    expect(b2.event.event_id).not.toBe(b1.event.event_id);
    const afterSecondRecipient = await deliverability.getStats(wsBounce);
    expect(afterSecondRecipient.hardBounces24h).toBe(10);
    expect(afterSecondRecipient.status).toBe("paused_bounce_rate");
  });

  it("rejects empty or zero-byte decoded Resend webhook secrets so empty HMAC keys can never verify forged webhooks", () => {
    const body = Buffer.from(
      JSON.stringify({
        type: "email.delivered",
        created_at: "2026-12-12T10:00:00Z",
        data: { email_id: "re_forged_1", to: ["victim@example.com"] },
      }),
      "utf8",
    );
    const id = "msg_forged_001";
    const ts = "1797022800";
    const emptyKeySig = createHmac("sha256", Buffer.alloc(0))
      .update(Buffer.concat([Buffer.from(`${id}.${ts}.`, "utf8"), body]))
      .digest("base64");
    const forgedHeaders = new Map([
      ["webhook-id", id],
      ["webhook-timestamp", ts],
      ["webhook-signature", `v1,${emptyKeySig}`],
    ]);

    for (const badSecrets of [
      [],
      [""],
      ["   "],
      ["whsec_"],
      ["whsec_   "],
      ["whsec_!!!"],
      ["whsec_===="],
      ["whsec_A"],
    ]) {
      expect(
        verifyAndParseResendWebhook({
          rawBody: body,
          headers: forgedHeaders,
          secrets: badSecrets,
          nowSec: 1797022810,
        }),
      ).toEqual({ ok: false, reason: "invalid_secret" });
    }

    // Even when a bad empty secret sits alongside a real secret during key rotation, empty-key forgeries MUST fail.
    const rawSecret = Buffer.from("real-rotation-webhook-secret-32b").toString("base64");
    const validWhsec = `whsec_${rawSecret}`;
    expect(
      verifyAndParseResendWebhook({
        rawBody: body,
        headers: forgedHeaders,
        secrets: ["", "whsec_", "whsec_!!!", validWhsec],
        nowSec: 1797022810,
      }),
    ).toEqual({ ok: false, reason: "invalid_signature" });

    // A genuinely signed request with the valid secret in the same rotation list still succeeds.
    const realSig = createHmac("sha256", Buffer.from(rawSecret, "base64"))
      .update(Buffer.concat([Buffer.from(`${id}.${ts}.`, "utf8"), body]))
      .digest("base64");
    const realRes = verifyAndParseResendWebhook({
      rawBody: body,
      headers: new Map([
        ["webhook-id", id],
        ["webhook-timestamp", ts],
        ["webhook-signature", `v1,${realSig}`],
      ]),
      secrets: ["", "whsec_", validWhsec],
      nowSec: 1797022810,
    });
    expect(realRes.ok).toBe(true);
  });

  it("expires InMemoryTenantDeliverabilityStore counter samples after 24 hours so old volume never dilutes today's rates", async () => {
    let clockMs = Date.parse("2026-12-10T00:00:00.000Z");
    const store = new InMemoryTenantDeliverabilityStore({ now: () => clockMs });

    // Day 1: 10,000 sends, 1 complaint, 1 hard bounce.
    store.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
      sent24h: 10_000,
      complaints24h: 1,
      hardBounces24h: 1,
    });

    // 1 ms before 24h boundary: Day 1 samples are still inside the 24h window.
    clockMs += 86_400_000 - 1;
    expect(await store.getStats(ws)).toEqual({
      sent24h: 10_000,
      complaints24h: 1,
      hardBounces24h: 1,
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
    });

    // At exactly 24h: Day 1 samples expire!
    clockMs += 1;
    expect(await store.getStats(ws)).toEqual({
      sent24h: 0,
      complaints24h: 0,
      hardBounces24h: 0,
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
    });

    // Day 2: 500 sends and 2 complaints = 0.4% >= 0.3% ceiling -> MUST trip paused_complaint_rate
    // (would have been diluted to 0.019% if Day 1's 10,000 sends had not expired).
    for (let i = 0; i < 500; i++) {
      await store.recordSent(ws);
    }
    const eval1 = await store.recordComplaint(ws);
    expect(eval1.status).toBe("warn");
    const eval2 = await store.recordComplaint(ws);
    expect(eval2.status).toBe("paused_complaint_rate");
    expect((await store.getStats(ws)).status).toBe("paused_complaint_rate");
  });

  it("omits physicalPostalAddress for unconfigured workspaces and fails closed on marketing streams", async () => {
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    const provider = new CaptureMailProvider();
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: provider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
    });

    const unconfiguredWs = "99999999-9999-4999-8999-999999999999";
    const stats = await deliverability.getStats(unconfiguredWs);
    expect(stats).toEqual({
      sent24h: 0,
      complaints24h: 0,
      hardBounces24h: 0,
      status: "active",
    });
    expect("physicalPostalAddress" in stats).toBe(false);

    for (const stream of ["marketing", "reviews_request"] as const) {
      expect(
        await sender.checkMailability({
          workspaceId: unconfiguredWs,
          email: "buyer@example.com",
          stream,
          hasMarketingConsent: true,
        }),
      ).toEqual({ mailable: false, reason: "missing_postal_address" });

      const sendRes = await sender.send({
        idempotencyKey: `unconfigured:${stream}`,
        workspaceId: unconfiguredWs,
        tenantKey: "commerce:prod:unconfigured",
        stream,
        toEmail: "buyer@example.com",
        fromName: "Acme",
        fromEmail: "news@acme.example",
        subject: "Promo",
        html: "<p>Promo</p>",
        text: "Promo",
        unsubscribeToken: mintTokenFor(unconfiguredWs, "buyer@example.com"),
        hasMarketingConsent: true,
        metadata: { sourceApp: stream === "marketing" ? "campaigns" : "reviews" },
      });
      expect(sendRes.status).toBe("suppressed");
      expect(sendRes.suppressReason).toBe("missing_postal_address");
    }
    expect(provider.sent).toHaveLength(0);

    // Transactional & support still work without a marketing postal address.
    expect(
      await sender.checkMailability({
        workspaceId: unconfiguredWs,
        email: "buyer@example.com",
        stream: "transactional",
      }),
    ).toEqual({ mailable: true });
  });

  it("isolates suppression hashes per workspace via workspace-derived HMAC keys", async () => {
    const wsA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const wsB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    const email = "shared-customer@example.com";

    const keyA = deriveWorkspaceHmacKey(secret, wsA);
    const keyB = deriveWorkspaceHmacKey(secret, wsB);
    expect(keyA).not.toBe(keyB);

    const hashA = deriveWorkspaceEmailHmac(secret, wsA, email);
    const hashB = deriveWorkspaceEmailHmac(secret, wsB, email);
    const rawMasterHash = emailHmac(secret, email);
    expect(hashA).not.toBe(hashB);
    expect(hashA).not.toBe(rawMasterHash);
    expect(hashB).not.toBe(rawMasterHash);

    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(wsA, { status: "active", physicalPostalAddress: "100 A St" });
    deliverability.seed(wsB, { status: "active", physicalPostalAddress: "200 B St" });
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: new CaptureMailProvider(),
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
    });

    await sender.recordSuppression({
      workspaceId: wsA,
      email,
      reason: "unsubscribe",
      source: "rfc8058_one_click",
    });

    expect((await suppressions.get(wsA, hashA))?.reason).toBe("unsubscribe");
    expect(await suppressions.get(wsA, rawMasterHash)).toBeNull();
    expect(await suppressions.get(wsB, hashB)).toBeNull();

    // Suppressed in wsA, still mailable in wsB.
    expect(
      await sender.checkMailability({
        workspaceId: wsA,
        email,
        stream: "marketing",
        hasMarketingConsent: true,
      }),
    ).toEqual({ mailable: false, reason: "unsubscribe" });
    expect(
      await sender.checkMailability({
        workspaceId: wsB,
        email,
        stream: "marketing",
        hasMarketingConsent: true,
      }),
    ).toEqual({ mailable: true });
  });

  it("verifies unsubscribe token signature, expiry, workspace binding, and recipient binding before marketing dispatch", async () => {
    const wsOther = "44444444-4444-4444-8444-444444444444";
    const nowSec = 1_800_000_000;
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, { status: "active", physicalPostalAddress: "100 Congress Ave" });
    const provider = new CaptureMailProvider();
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: provider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      now: () => nowSec * 1000,
    });

    const expiredToken = mintTokenFor(ws, "buyer@example.com", {
      nowSec: nowSec - 1000,
      ttlSec: 500,
    });
    const wrongWorkspaceToken = mintTokenFor(wsOther, "buyer@example.com", { nowSec });
    const wrongRecipientToken = mintTokenFor(ws, "someone-else@example.com", { nowSec });
    const rawSecretSignedToken = mintUnsubscribeToken(
      {
        workspaceId: ws,
        emailHmac: deriveWorkspaceEmailHmac(secret, ws, "buyer@example.com"),
        nowSec,
      },
      secret,
    );
    const validToken = mintTokenFor(ws, "buyer@example.com", { nowSec });
    const tamperedToken = `${validToken.slice(0, -1)}${validToken.endsWith("A") ? "B" : "A"}`;
    const extraSegmentToken = `${validToken}.extra`;

    for (const [label, badToken] of [
      ["opaque", "tok_abc"],
      ["expired", expiredToken],
      ["wrong_workspace", wrongWorkspaceToken],
      ["wrong_recipient", wrongRecipientToken],
      ["raw_master_key", rawSecretSignedToken],
      ["tampered", tamperedToken],
      ["extra_segment", extraSegmentToken],
    ] as const) {
      const res = await sender.send({
        idempotencyKey: `unsub_check:${label}`,
        workspaceId: ws,
        tenantKey: "commerce:prod:shop1",
        stream: "marketing",
        toEmail: "buyer@example.com",
        fromName: "Acme",
        fromEmail: "news@acme.example",
        subject: "Promo",
        html: "<p>Promo</p>",
        text: "Promo",
        unsubscribeToken: badToken,
        hasMarketingConsent: true,
        metadata: { sourceApp: "campaigns" },
      });
      expect(res.status, label).toBe("rejected");
      expect(res.suppressReason, label).toBe("invalid_unsubscribe_token");
    }
    expect(provider.sent).toHaveLength(0);

    // Valid token for the normalized email succeeds even when reusing a previously rejected key.
    const okRes = await sender.send({
      idempotencyKey: "unsub_check:opaque",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing",
      toEmail: " BUYER@EXAMPLE.COM ",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Promo",
      html: "<p>Promo</p>",
      text: "Promo",
      unsubscribeToken: validToken,
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns" },
    });
    expect(okRes.status).toBe("sent");
    expect(provider.sent).toHaveLength(1);
    expect(provider.sent[0]?.workspaceId).toBe(ws);
    expect(provider.sent[0]?.tenantKey).toBe("commerce:prod:shop1");
  });

  it("does not permanently cache paused_deliverability so retrying with the same idempotencyKey succeeds after reactivation", async () => {
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, {
      status: "paused_complaint_rate",
      physicalPostalAddress: "100 Congress Ave",
    });
    const provider = new CaptureMailProvider();
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: provider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
    });

    const req = {
      idempotencyKey: "camp:bfcm:resume_me",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing" as const,
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "BFCM",
      html: "<p>BFCM</p>",
      text: "BFCM",
      unsubscribeToken: mintTokenFor(ws, "buyer@example.com"),
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns" as const },
    };

    const paused = await sender.send(req);
    expect(paused.status).toBe("paused_deliverability");
    expect(provider.sent).toHaveLength(0);

    // Operator resolves deliverability issue and reactivates tenant.
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
    });

    // Retrying with the EXACT SAME idempotencyKey MUST check fresh and dispatch!
    const resumed = await sender.send(req);
    expect(resumed.status).toBe("sent");
    expect(provider.sent).toHaveLength(1);
    expect(provider.sent[0]?.tenantKey).toBe("commerce:prod:shop1");

    // Subsequent retry now returns the cached terminal sent result without double-sending.
    const dup = await sender.send(req);
    expect(dup).toEqual(resumed);
    expect(provider.sent).toHaveLength(1);
  });

  it("derives distinct feedback event_id values per workspace, kind, message, and recipient", async () => {
    const ws2 = "55555555-5555-4555-8555-555555555555";
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, { status: "active", physicalPostalAddress: "100 A St", sent24h: 1000 });
    deliverability.seed(ws2, {
      status: "active",
      physicalPostalAddress: "200 B St",
      sent24h: 1000,
    });
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: new CaptureMailProvider(),
    });

    const r1 = await sender.handleSesFeedback({
      workspaceId: ws,
      email: "first@example.com",
      kind: "hard_bounce",
      providerMessageId: "ses_shared_msg_1",
    });
    const r1Replay = await sender.handleSesFeedback({
      workspaceId: ws,
      email: " FIRST@EXAMPLE.COM ",
      kind: "hard_bounce",
      providerMessageId: "ses_shared_msg_1",
    });
    const r2 = await sender.handleSesFeedback({
      workspaceId: ws,
      email: "second@example.com",
      kind: "hard_bounce",
      providerMessageId: "ses_shared_msg_1",
    });
    const rSoft = await sender.handleSesFeedback({
      workspaceId: ws,
      email: "first@example.com",
      kind: "soft_bounce",
      providerMessageId: "ses_shared_msg_1",
    });
    const rOtherWs = await sender.handleSesFeedback({
      workspaceId: ws2,
      email: "first@example.com",
      kind: "hard_bounce",
      providerMessageId: "ses_shared_msg_1",
    });

    expect(r1Replay.event.event_id).toBe(r1.event.event_id);
    const uniqueIds = new Set([
      r1.event.event_id,
      r2.event.event_id,
      rSoft.event.event_id,
      rOtherWs.event.event_id,
    ]);
    expect(uniqueIds.size).toBe(4);
  });

  it("re-evaluates and escalates tenant status after pruning old sends in getStats while preserving manual and existing pauses", async () => {
    let clockMs = Date.parse("2026-12-10T00:00:00.000Z");
    const store = new InMemoryTenantDeliverabilityStore({ now: () => clockMs });
    const suppressions = new InMemorySuppressionStore();
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability: store,
      marketingProvider: new CaptureMailProvider(),
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      now: () => clockMs,
    });

    // Hour 0: 10,000 sends dilute subsequent complaints.
    store.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
      sent24h: 10_000,
    });

    // Hour 12: 500 more sends + 2 complaints -> 2/10,500 = 0.019%, still active.
    clockMs += 12 * 3_600_000;
    for (let i = 0; i < 500; i++) {
      await store.recordSent(ws, `h12_send_${i}`);
    }
    await store.recordComplaint(ws, "h12_c1");
    await store.recordComplaint(ws, "h12_c2");
    expect((await store.getStats(ws)).status).toBe("active");
    expect(
      await sender.checkMailability({
        workspaceId: ws,
        email: "buyer@example.com",
        stream: "marketing",
        hasMarketingConsent: true,
      }),
    ).toEqual({ mailable: true });

    // Hour 24: Hour 0's 10,000 sends expire -> remaining 500 sends & 2 complaints = 0.4% >= 0.3%!
    // getStats() MUST re-evaluate and escalate status to paused_complaint_rate immediately!
    clockMs += 12 * 3_600_000;
    const statsAfterPrune = await store.getStats(ws);
    expect(statsAfterPrune.sent24h).toBe(500);
    expect(statsAfterPrune.complaints24h).toBe(2);
    expect(statsAfterPrune.status).toBe("paused_complaint_rate");
    expect(
      await sender.checkMailability({
        workspaceId: ws,
        email: "buyer@example.com",
        stream: "marketing",
        hasMarketingConsent: true,
      }),
    ).toEqual({ mailable: false, reason: "paused_deliverability" });

    // Hour 48: All samples expire -> existing pause is NEVER auto-cleared without operator reactivation.
    clockMs += 24 * 3_600_000;
    const statsDay3 = await store.getStats(ws);
    expect(statsDay3.sent24h).toBe(0);
    expect(statsDay3.complaints24h).toBe(0);
    expect(statsDay3.status).toBe("paused_complaint_rate");

    // Manual suspension is also preserved across pruning even if bounce rate breaches.
    const wsManual = "66666666-6666-4666-8666-666666666666";
    store.seed(wsManual, {
      status: "suspended_manual",
      physicalPostalAddress: "100 Congress Ave",
      sent24h: 200,
      hardBounces24h: 15,
    });
    expect((await store.getStats(wsManual)).status).toBe("suspended_manual");

    // Hard-bounce escalation on pruning old sends.
    const wsBouncePrune = "77777777-7777-4777-8777-777777777777";
    store.seed(wsBouncePrune, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
      sent24h: 1000,
    });
    clockMs += 12 * 3_600_000;
    for (let i = 0; i < 200; i++) {
      await store.recordSent(wsBouncePrune, `bp_send_${i}`);
    }
    for (let i = 0; i < 10; i++) {
      await store.recordHardBounce(wsBouncePrune, `bp_hb_${i}`);
    }
    expect((await store.getStats(wsBouncePrune)).status).toBe("active");
    clockMs += 12 * 3_600_000;
    expect((await store.getStats(wsBouncePrune)).status).toBe("paused_bounce_rate");
  });

  it("scopes deliverability denominators to the SES reputation pool while isolating separate transactional providers (e.g. Resend)", async () => {
    // Part 1: Shared SES provider (transactionalProvider omitted -> shares marketingProvider pool).
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
    });
    const sharedSesProvider = new CaptureMailProvider();
    const sharedSender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: sharedSesProvider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
    });

    // Send 900 transactional/support + 100 marketing emails on the shared SES provider (1,000 total).
    for (let i = 0; i < 900; i++) {
      const res = await sharedSender.send({
        idempotencyKey: `tx:${i}`,
        workspaceId: ws,
        tenantKey: "commerce:prod:shop1",
        stream: i % 2 === 0 ? "transactional" : "support",
        toEmail: `tx${i}@example.com`,
        fromName: "Acme",
        fromEmail: "orders@acme.example",
        subject: "Receipt",
        html: "<p>Receipt</p>",
        text: "Receipt",
        metadata: { sourceApp: i % 2 === 0 ? "campaigns" : "helpdesk" },
      });
      expect(res.status).toBe("sent");
    }
    for (let i = 0; i < 100; i++) {
      const email = `mkt${i}@example.com`;
      const res = await sharedSender.send({
        idempotencyKey: `mkt:${i}`,
        workspaceId: ws,
        tenantKey: "commerce:prod:shop1",
        stream: "marketing",
        toEmail: email,
        fromName: "Acme",
        fromEmail: "news@acme.example",
        subject: "Promo",
        html: "<p>Promo</p>",
        text: "Promo",
        unsubscribeToken: mintTokenFor(ws, email),
        hasMarketingConsent: true,
        metadata: { sourceApp: "campaigns" },
      });
      expect(res.status).toBe("sent");
    }

    expect((await deliverability.getStats(ws)).sent24h).toBe(1000);

    // 2 complaints on 1,000 shared-SES sends = 0.2% (warn), NOT 2/100 = 2%.
    const fb1 = await sharedSender.handleSesFeedback({
      workspaceId: ws,
      email: "tx0@example.com",
      kind: "complaint",
      providerMessageId: "ses_tx_0",
    });
    const fb2 = await sharedSender.handleSesFeedback({
      workspaceId: ws,
      email: "tx1@example.com",
      kind: "complaint",
      providerMessageId: "ses_tx_1",
    });
    expect(fb1.deliverability.status).toBe("warn");
    expect(fb2.deliverability.status).toBe("warn");
    expect((await deliverability.getStats(ws)).status).toBe("active");

    // 3rd complaint hits 3/1000 = 0.3% and pauses marketing while transactional stays open.
    const fb3 = await sharedSender.handleSesFeedback({
      workspaceId: ws,
      email: "tx2@example.com",
      kind: "complaint",
      providerMessageId: "ses_tx_2",
    });
    expect(fb3.deliverability.status).toBe("paused_complaint_rate");
    expect((await deliverability.getStats(ws)).status).toBe("paused_complaint_rate");

    // Part 2: Isolated Resend transactional provider MUST NOT dilute AWS SES bounce/complaint rates!
    const wsIso = "88888888-8888-4888-8888-888888888888";
    deliverability.seed(wsIso, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
    });
    let sesSeq = 0;
    const sesProvider: MailProviderDispatch = {
      provider: "ses_tenant",
      async sendRaw() {
        sesSeq += 1;
        return { providerMessageId: `ses_iso_${sesSeq}` };
      },
    };
    let resendSeq = 0;
    let failNextResend = false;
    const resendProvider: MailProviderDispatch = {
      provider: "resend",
      async sendRaw() {
        resendSeq += 1;
        if (failNextResend) {
          failNextResend = false;
          throw new Error("resend_timeout");
        }
        return { providerMessageId: `re_iso_${resendSeq}` };
      },
    };
    const isoIdem = new InMemorySendIdempotencyStore();
    const isoEvents: CanonicalMessagingEvent[] = [];
    const isoSender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: sesProvider,
      transactionalProvider: resendProvider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      idempotencyStore: isoIdem,
      onEvent: (ev) => {
        isoEvents.push(ev);
      },
    });

    // 200 SES marketing sends + 1,000 Resend transactional sends.
    for (let i = 0; i < 200; i++) {
      const email = `ses${i}@example.com`;
      expect(
        (
          await isoSender.send({
            idempotencyKey: `iso_ses:${i}`,
            workspaceId: wsIso,
            tenantKey: "commerce:prod:iso",
            stream: "marketing",
            toEmail: email,
            fromName: "Acme",
            fromEmail: "news@acme.example",
            subject: "Promo",
            html: "<p>Promo</p>",
            text: "Promo",
            unsubscribeToken: mintTokenFor(wsIso, email),
            hasMarketingConsent: true,
            metadata: { sourceApp: "campaigns" },
          })
        ).status,
      ).toBe("sent");
    }
    for (let i = 0; i < 1000; i++) {
      expect(
        (
          await isoSender.send({
            idempotencyKey: `iso_re:${i}`,
            workspaceId: wsIso,
            tenantKey: "commerce:prod:iso",
            stream: "transactional",
            toEmail: `re${i}@example.com`,
            fromName: "Acme",
            fromEmail: "orders@acme.example",
            subject: "Receipt",
            html: "<p>Receipt</p>",
            text: "Receipt",
            metadata: { sourceApp: "campaigns" },
          })
        ).status,
      ).toBe("sent");
    }

    // SES denominator MUST be 200 (NOT 1,200!), so 10 SES hard bounces = 5.0% -> trips paused_bounce_rate!
    expect((await deliverability.getStats(wsIso)).sent24h).toBe(200);
    for (let i = 0; i < 10; i++) {
      await isoSender.handleSesFeedback({
        workspaceId: wsIso,
        email: `ses${i}@example.com`,
        kind: "hard_bounce",
        providerMessageId: `ses_iso_${i + 1}`,
      });
    }
    expect((await deliverability.getStats(wsIso)).status).toBe("paused_bounce_rate");

    // Reconciling an ambiguous Resend transactional send as mark_sent publishes message_sent with tenant_id
    // and preserves countsForDeliverability: false (never inflates SES sent24h!).
    failNextResend = true;
    const ambigResendReq = {
      idempotencyKey: "iso_re:ambig",
      workspaceId: wsIso,
      tenantKey: "commerce:prod:iso",
      stream: "transactional" as const,
      toEmail: "ambig-re@example.com",
      fromName: "Acme",
      fromEmail: "orders@acme.example",
      subject: "Order #42",
      html: "<p>Order</p>",
      text: "Order",
      metadata: { sourceApp: "campaigns" as const },
    };
    await expect(isoSender.send(ambigResendReq)).rejects.toThrow("resend_timeout");
    expect(
      isoIdem.reconcileUnknown(`${wsIso}:iso_re:ambig`, {
        action: "mark_sent",
        providerMessageId: "re_confirmed_42",
      }),
    ).toBe(true);
    const eventsBeforeReconcile = isoEvents.length;
    const reconciledResend = await isoSender.send(ambigResendReq);
    expect(reconciledResend.status).toBe("sent");
    expect(reconciledResend.providerMessageId).toBe("re_confirmed_42");
    expect((await deliverability.getStats(wsIso)).sent24h).toBe(200);
    expect(isoEvents).toHaveLength(eventsBeforeReconcile + 1);
    expect(isoEvents.at(-1)?.tenant_id).toBe(wsIso);
    expect(isoEvents.at(-1)?.properties.message_id).toBe("re_confirmed_42");
  });

  it("prevents duplicate sends after ambiguous provider throws or post-send persistence failures until explicitly reconciled", async () => {
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
    });

    // Sub-case A: provider.sendRaw accepts the email then loses the response (throws).
    let rawSendCalls = 0;
    const timeoutProvider: MailProviderDispatch = {
      provider: "ses_tenant",
      async sendRaw() {
        rawSendCalls += 1;
        if (rawSendCalls === 1) {
          throw new Error("ETIMEDOUT after provider accepted");
        }
        return { providerMessageId: `ses_reconciled_${rawSendCalls}` };
      },
    };
    const idempotencyStore = new InMemorySendIdempotencyStore();
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: timeoutProvider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      idempotencyStore,
    });

    const req = {
      idempotencyKey: "camp:ambig:1",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing" as const,
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Drop",
      html: "<p>Drop</p>",
      text: "Drop",
      unsubscribeToken: mintTokenFor(ws, "buyer@example.com"),
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns" as const },
    };

    await expect(sender.send(req)).rejects.toThrow("ETIMEDOUT after provider accepted");
    expect(rawSendCalls).toBe(1);

    // Retry with the same idempotencyKey MUST NOT call provider.sendRaw again; returns status: "unknown"!
    const retryUnknown = await sender.send(req);
    expect(retryUnknown.ok).toBe(false);
    expect(retryUnknown.status).toBe("unknown");
    expect(rawSendCalls).toBe(1);

    // Explicit operator reconciliation (confirmed NOT delivered) clears unknown and allows safe retry.
    expect(idempotencyStore.reconcileUnknown(`${ws}:camp:ambig:1`, { action: "allow_retry" })).toBe(
      true,
    );
    const afterReconcile = await sender.send(req);
    expect(afterReconcile.status).toBe("sent");
    expect(rawSendCalls).toBe(2);

    // Sub-case B: provider.sendRaw resolves, then recordResult throws before persisting "sent".
    let subBCalls = 0;
    const providerB: MailProviderDispatch = {
      provider: "capture",
      async sendRaw() {
        subBCalls += 1;
        return { providerMessageId: `cap_lost_${subBCalls}` };
      },
    };
    const innerStore = new InMemorySendIdempotencyStore();
    let failNextRecordResult = true;
    const flakyPersistenceStore: SendIdempotencyStore = {
      runOnce(scopedKey, run) {
        return innerStore.runOnce(scopedKey, (ctx) =>
          run({
            ...ctx,
            recordResult(result, options) {
              if (failNextRecordResult) {
                failNextRecordResult = false;
                throw new Error("idempotency store write failed after sendRaw");
              }
              return ctx.recordResult(result, options);
            },
          }),
        );
      },
    };
    const senderB = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: providerB,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      idempotencyStore: flakyPersistenceStore,
    });

    const reqB = { ...req, idempotencyKey: "camp:ambig:2" };
    await expect(senderB.send(reqB)).rejects.toThrow(
      "idempotency store write failed after sendRaw",
    );
    expect(subBCalls).toBe(1);

    // Retry sees the pre-dispatch "dispatching" record, promotes it to "unknown", and NEVER re-dispatches!
    const retryB = await senderB.send(reqB);
    expect(retryB.ok).toBe(false);
    expect(retryB.status).toBe("unknown");
    expect(subBCalls).toBe(1);

    // Reconciling as mark_sent completes sent-count bookkeeping without re-sending!
    const sentBeforeMark = (await deliverability.getStats(ws)).sent24h;
    expect(
      innerStore.reconcileUnknown(`${ws}:camp:ambig:2`, {
        action: "mark_sent",
        providerMessageId: "cap_lost_1",
      }),
    ).toBe(true);
    const reconciledB = await senderB.send(reqB);
    expect(reconciledB.status).toBe("sent");
    expect(reconciledB.providerMessageId).toBe("cap_lost_1");
    expect(subBCalls).toBe(1);
    expect((await deliverability.getStats(ws)).sent24h).toBe(sentBeforeMark + 1);
  });

  it("strips caller-supplied List-Unsubscribe headers case-insensitively before setting canonical RFC 8058 headers", async () => {
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
    });
    const provider = new CaptureMailProvider();
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: provider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
    });

    const token = mintTokenFor(ws, "buyer@example.com");
    const res = await sender.send({
      idempotencyKey: "camp:headers:case",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing",
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Promo",
      html: "<p>Promo</p>",
      text: "Promo",
      headers: {
        "list-unsubscribe": "<https://attacker.example/fake>",
        "LIST-UNSUBSCRIBE-POST": "List-Unsubscribe=Fake",
        "LiSt-UnSuBsCrIbE": "<https://attacker2.example/fake>",
        "X-Custom-Header": "preserve-me",
      },
      unsubscribeToken: token,
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns" },
    });

    expect(res.status).toBe("sent");
    const sentHeaders = provider.sent[0]?.headers ?? {};
    const unsubKeys = Object.keys(sentHeaders).filter(
      (k) => k.toLowerCase() === "list-unsubscribe",
    );
    const unsubPostKeys = Object.keys(sentHeaders).filter(
      (k) => k.toLowerCase() === "list-unsubscribe-post",
    );
    expect(unsubKeys).toEqual(["List-Unsubscribe"]);
    expect(unsubPostKeys).toEqual(["List-Unsubscribe-Post"]);
    expect(sentHeaders["List-Unsubscribe"]).toBe(
      `<https://unsub.acme.example/one-click?token=${encodeURIComponent(token)}>`,
    );
    expect(sentHeaders["List-Unsubscribe-Post"]).toBe("List-Unsubscribe=One-Click");
    expect(sentHeaders["X-Custom-Header"]).toBe("preserve-me");
  });

  it("retries onEvent publication independently for both sends and feedback without resending mail or double-counting", async () => {
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
      sent24h: 1000,
    });
    const provider = new CaptureMailProvider();
    const published: CanonicalMessagingEvent[] = [];
    let failEventCalls = 2;

    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: provider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      onEvent: (ev) => {
        if (failEventCalls > 0) {
          failEventCalls -= 1;
          throw new Error("analytics sink down");
        }
        published.push(ev);
      },
    });

    const sendReq = {
      idempotencyKey: "camp:event_retry:1",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing" as const,
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Hello",
      html: "<p>Hello</p>",
      text: "Hello",
      unsubscribeToken: mintTokenFor(ws, "buyer@example.com"),
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns" as const },
    };

    // Attempt 1 & 2: onEvent fails; mail is sent ONCE and sent24h increments ONCE.
    await expect(sender.send(sendReq)).rejects.toThrow("analytics sink down");
    expect(provider.sent).toHaveLength(1);
    expect((await deliverability.getStats(ws)).sent24h).toBe(1001);
    expect(published).toHaveLength(0);

    await expect(sender.send(sendReq)).rejects.toThrow("analytics sink down");
    expect(provider.sent).toHaveLength(1);
    expect((await deliverability.getStats(ws)).sent24h).toBe(1001);
    expect(published).toHaveLength(0);

    // Attempt 3: onEvent succeeds -> message_sent published once, no duplicate send or increment.
    const sentRes = await sender.send(sendReq);
    expect(sentRes.status).toBe("sent");
    expect(provider.sent).toHaveLength(1);
    expect((await deliverability.getStats(ws)).sent24h).toBe(1001);
    expect(published).toHaveLength(1);
    expect(published[0]?.event_name).toBe("message_sent");

    // Attempt 4: fast-returns cached result without re-emitting message_sent.
    expect(await sender.send(sendReq)).toEqual(sentRes);
    expect(published).toHaveLength(1);

    // Same independent event-publication retry for handleSesFeedback!
    failEventCalls = 2;
    const fbParams = {
      workspaceId: ws,
      email: "angry@example.com",
      kind: "complaint" as const,
      providerMessageId: "ses_fb_event_retry_1",
    };

    await expect(sender.handleSesFeedback(fbParams)).rejects.toThrow("analytics sink down");
    expect((await deliverability.getStats(ws)).complaints24h).toBe(1);
    expect(published).toHaveLength(1);

    await expect(sender.handleSesFeedback(fbParams)).rejects.toThrow("analytics sink down");
    expect((await deliverability.getStats(ws)).complaints24h).toBe(1);
    expect(published).toHaveLength(1);

    const fbOk = await sender.handleSesFeedback(fbParams);
    expect(fbOk.event.event_name).toBe("message_complained");
    expect((await deliverability.getStats(ws)).complaints24h).toBe(1);
    expect(published).toHaveLength(2);
    expect(published[1]?.event_id).toBe(fbOk.event.event_id);

    // Subsequent replay does not re-emit or double-count.
    expect(await sender.handleSesFeedback(fbParams)).toEqual(fbOk);
    expect(published).toHaveLength(2);
    expect((await deliverability.getStats(ws)).complaints24h).toBe(1);
  });

  it("deduplicates send and feedback counter updates atomically by stable event IDs even when checkpoints fail after commit", async () => {
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
      sent24h: 1000,
    });

    // Direct store-level idempotency by eventId.
    await deliverability.recordSent(ws, "del_stable_1");
    await deliverability.recordSent(ws, "del_stable_1");
    await deliverability.recordComplaint(ws, "fb_c_1");
    await deliverability.recordComplaint(ws, "fb_c_1");
    await deliverability.recordHardBounce(ws, "fb_hb_1");
    await deliverability.recordHardBounce(ws, "fb_hb_1");
    const directStats = await deliverability.getStats(ws);
    expect(directStats.sent24h).toBe(1001);
    expect(directStats.complaints24h).toBe(1);
    expect(directStats.hardBounces24h).toBe(1);

    // End-to-end send: recordSent commits to deliverability, then markSentRecorded throws -> retry does NOT double-count!
    const innerSendStore = new InMemorySendIdempotencyStore();
    let failMarkSentRecorded = true;
    const flakyMarkSendStore: SendIdempotencyStore = {
      runOnce(scopedKey, run) {
        return innerSendStore.runOnce(scopedKey, (ctx) =>
          run({
            ...ctx,
            markSentRecorded() {
              if (failMarkSentRecorded) {
                failMarkSentRecorded = false;
                throw new Error("markSentRecorded failed after recordSent committed");
              }
              return ctx.markSentRecorded();
            },
          }),
        );
      },
    };

    // End-to-end feedback: recordComplaint commits, then feedback recordResult throws -> retry does NOT double-count!
    const innerFbStore = new InMemoryFeedbackDedupeStore();
    let failFbRecordResult = true;
    const flakyFbStore: FeedbackDedupeStore = {
      runOnce(dedupeKey, run) {
        return innerFbStore.runOnce(dedupeKey, (ctx) =>
          run({
            ...ctx,
            recordResult(result, options) {
              if (failFbRecordResult) {
                failFbRecordResult = false;
                throw new Error("feedback checkpoint failed after complaint committed");
              }
              return ctx.recordResult(result, options);
            },
          }),
        );
      },
    };

    const provider = new CaptureMailProvider();
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: provider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      idempotencyStore: flakyMarkSendStore,
      feedbackDedupeStore: flakyFbStore,
    });

    const req = {
      idempotencyKey: "camp:atomic_dedupe:1",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing" as const,
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Hi",
      html: "<p>Hi</p>",
      text: "Hi",
      unsubscribeToken: mintTokenFor(ws, "buyer@example.com"),
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns" as const },
    };

    await expect(sender.send(req)).rejects.toThrow(
      "markSentRecorded failed after recordSent committed",
    );
    expect((await deliverability.getStats(ws)).sent24h).toBe(1002);

    const sendRetry = await sender.send(req);
    expect(sendRetry.status).toBe("sent");
    expect(provider.sent).toHaveLength(1);
    // STILL 1002 — deduplicated atomically by deliveryId!
    expect((await deliverability.getStats(ws)).sent24h).toBe(1002);

    const fbParams = {
      workspaceId: ws,
      email: "complainer@example.com",
      kind: "complaint" as const,
      providerMessageId: "ses_atomic_dedupe_1",
    };
    await expect(sender.handleSesFeedback(fbParams)).rejects.toThrow(
      "feedback checkpoint failed after complaint committed",
    );
    expect((await deliverability.getStats(ws)).complaints24h).toBe(2);

    const fbRetry = await sender.handleSesFeedback(fbParams);
    expect(fbRetry.event.event_name).toBe("message_complained");
    // STILL 2 — deduplicated atomically by deterministic feedbackEventId!
    expect((await deliverability.getStats(ws)).complaints24h).toBe(2);
  });

  it("verifies Resend webhooks using svix-* headers as well as webhook-* headers and rejects conflicting header sets", () => {
    const rawSecret = Buffer.from("resend-svix-signing-secret-32byt").toString("base64");
    const whsec = `whsec_${rawSecret}`;
    const body = Buffer.from(
      JSON.stringify({
        type: "email.complained",
        created_at: "2026-12-12T18:00:00Z",
        data: {
          email_id: "re_svix_99",
          to: ["complainer@example.com"],
        },
      }),
      "utf8",
    );
    const id = "msg_resend_svix_001";
    const ts = "1797098400";
    const sig = createHmac("sha256", Buffer.from(rawSecret, "base64"))
      .update(Buffer.concat([Buffer.from(`${id}.${ts}.`, "utf8"), body]))
      .digest("base64");

    // Genuine Resend headers: svix-id, svix-timestamp, svix-signature.
    const svixRes = verifyAndParseResendWebhook({
      rawBody: body,
      headers: new Map([
        ["svix-id", id],
        ["svix-timestamp", ts],
        ["svix-signature", `v1,${sig}`],
      ]),
      secrets: [whsec],
      nowSec: 1797098410,
    });
    expect(svixRes.ok).toBe(true);
    if (svixRes.ok) {
      expect(svixRes.event.provider).toBe("resend");
      expect(svixRes.event.deliveryId).toBe(id);
      expect(svixRes.event.providerMessageId).toBe("re_svix_99");
      expect(svixRes.event.kind).toBe("complaint");
      expect(svixRes.event.recipients).toEqual(["complainer@example.com"]);
    }

    // Identical dual webhook-* and svix-* headers pass cleanly.
    const dualMatchRes = verifyAndParseResendWebhook({
      rawBody: body,
      headers: new Map([
        ["webhook-id", id],
        ["webhook-timestamp", ts],
        ["webhook-signature", `v1,${sig}`],
        ["svix-id", id],
        ["svix-timestamp", ts],
        ["svix-signature", `v1,${sig}`],
      ]),
      secrets: [whsec],
      nowSec: 1797098410,
    });
    expect(dualMatchRes.ok).toBe(true);

    // Conflicting webhook-* vs svix-* headers fail closed!
    const conflictingRes = verifyAndParseResendWebhook({
      rawBody: body,
      headers: new Map([
        ["webhook-id", id],
        ["webhook-timestamp", ts],
        ["webhook-signature", `v1,${sig}`],
        ["svix-id", "msg_different_id"],
      ]),
      secrets: [whsec],
      nowSec: 1797098410,
    });
    expect(conflictingRes).toEqual({ ok: false, reason: "conflicting_headers" });

    // Partial mixed headers (neither complete webhook-* nor complete svix-*) fail closed.
    const mixedPartialRes = verifyAndParseResendWebhook({
      rawBody: body,
      headers: new Map([
        ["webhook-id", id],
        ["svix-timestamp", ts],
        ["svix-signature", `v1,${sig}`],
      ]),
      secrets: [whsec],
      nowSec: 1797098410,
    });
    expect(mixedPartialRes).toEqual({ ok: false, reason: "missing_headers" });
  });

  it("rejects reconcileUnknown while a dispatch is actively in flight and publishes message_sent after mark_sent reconciliation", async () => {
    const t0 = Date.parse("2026-12-12T12:00:00.000Z");
    let clockMs = t0;
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore({ now: () => clockMs });
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
    });

    let atSendRaw!: () => void;
    const enteredSendRaw = new Promise<void>((r) => {
      atSendRaw = r;
    });
    let releaseSendRaw!: () => void;
    const sendRawGate = new Promise<void>((r) => {
      releaseSendRaw = r;
    });

    let providerCalls = 0;
    const slowAmbigProvider: MailProviderDispatch = {
      provider: "ses_tenant",
      async sendRaw() {
        providerCalls += 1;
        atSendRaw();
        await sendRawGate;
        throw new Error("ECONNRESET after SES accepted");
      },
    };

    const published: CanonicalMessagingEvent[] = [];
    let failEventOnce = true;
    const idempotencyStore = new InMemorySendIdempotencyStore();
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: slowAmbigProvider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      idempotencyStore,
      now: () => clockMs,
      onEvent: async (ev) => {
        if (failEventOnce) {
          failEventOnce = false;
          throw new Error("event sink momentarily unavailable");
        }
        published.push(ev);
      },
    });

    const req = {
      idempotencyKey: "camp:inflight_reconcile:1",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing" as const,
      recipientProfileId: "prof_42",
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Launch",
      html: "<p>Launch</p>",
      text: "Launch",
      unsubscribeToken: mintTokenFor(ws, "buyer@example.com", {
        nowSec: Math.floor(t0 / 1000),
      }),
      hasMarketingConsent: true,
      metadata: {
        sourceApp: "campaigns" as const,
        campaignId: "cmp_launch",
        journeyRunId: "jr_1",
        templateVersionId: "tpl_v3",
      },
    };

    const inFlightPromise = sender.send(req);
    await enteredSendRaw;

    // Attempting reconciliation while provider.sendRaw is actively in flight MUST throw ActiveDispatchInFlightError!
    const scopedKey = `${ws}:camp:inflight_reconcile:1`;
    expect(() => idempotencyStore.reconcileUnknown(scopedKey, { action: "allow_retry" })).toThrow(
      ActiveDispatchInFlightError,
    );
    expect(() =>
      idempotencyStore.reconcileUnknown(scopedKey, {
        action: "mark_sent",
        providerMessageId: "ses_premature",
      }),
    ).toThrow(ActiveDispatchInFlightError);

    // Release the provider call to fail ambiguously.
    releaseSendRaw();
    await expect(inFlightPromise).rejects.toThrow("ECONNRESET after SES accepted");
    expect(providerCalls).toBe(1);

    // Advance 5 minutes; operator confirms delivery via SES logs and reconciles as mark_sent.
    clockMs += 5 * 60_000;
    expect(
      idempotencyStore.reconcileUnknown(scopedKey, {
        action: "mark_sent",
        providerMessageId: "ses_confirmed_99",
      }),
    ).toBe(true);

    // First retry records sent24h once, attempts async onEvent (which fails once), and NEVER re-calls provider!
    await expect(sender.send(req)).rejects.toThrow("event sink momentarily unavailable");
    expect(providerCalls).toBe(1);
    expect((await deliverability.getStats(ws)).sent24h).toBe(1);
    expect(published).toHaveLength(0);

    // Second retry publishes the reconstructed canonical message_sent event and does NOT double-count sent24h!
    const confirmed = await sender.send(req);
    expect(confirmed.status).toBe("sent");
    expect(confirmed.providerMessageId).toBe("ses_confirmed_99");
    expect(providerCalls).toBe(1);
    expect((await deliverability.getStats(ws)).sent24h).toBe(1);
    expect(published).toHaveLength(1);
    expect(published[0]).toMatchObject({
      tenant_id: ws,
      event_name: "message_sent",
      occurred_at: new Date(t0).toISOString(),
      identity: { user_id: "prof_42" },
      properties: {
        message_id: "ses_confirmed_99",
        delivery_id: confirmed.deliveryId,
        provider: "ses_tenant",
        campaign_id: "cmp_launch",
        journey_run_id: "jr_1",
        template_id: "tpl_v3",
      },
    });
  });

  it("awaits async onEvent callbacks across send, recordSuppression, and handleSesFeedback before marking published", async () => {
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
      sent24h: 1000,
    });
    const provider = new CaptureMailProvider();
    const published: CanonicalMessagingEvent[] = [];
    let rejectNext = true;

    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: provider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      onEvent: async (ev) => {
        await Promise.resolve();
        if (rejectNext) {
          rejectNext = false;
          throw new Error("async sink rejected");
        }
        published.push(ev);
      },
    });

    // 1. Send with async rejecting onEvent rejects and retries publication cleanly without resending.
    const req = {
      idempotencyKey: "camp:async_sink:1",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing" as const,
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Hi",
      html: "<p>Hi</p>",
      text: "Hi",
      unsubscribeToken: mintTokenFor(ws, "buyer@example.com"),
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns" as const },
    };
    await expect(sender.send(req)).rejects.toThrow("async sink rejected");
    expect(provider.sent).toHaveLength(1);
    expect(published).toHaveLength(0);

    const retrySend = await sender.send(req);
    expect(retrySend.status).toBe("sent");
    expect(provider.sent).toHaveLength(1);
    expect(published).toHaveLength(1);
    expect(published[0]?.event_name).toBe("message_sent");

    // 2. handleSesFeedback with async rejecting onEvent rejects and retries without double-counting.
    rejectNext = true;
    const fbParams = {
      workspaceId: ws,
      email: "complainer@example.com",
      kind: "complaint" as const,
      providerMessageId: "ses_async_fb_1",
    };
    await expect(sender.handleSesFeedback(fbParams)).rejects.toThrow("async sink rejected");
    expect((await deliverability.getStats(ws)).complaints24h).toBe(1);
    expect(published).toHaveLength(1);

    const retryFb = await sender.handleSesFeedback(fbParams);
    expect(retryFb.event.event_name).toBe("message_complained");
    expect((await deliverability.getStats(ws)).complaints24h).toBe(1);
    expect(published).toHaveLength(2);
    expect(published[1]?.event_id).toBe(retryFb.event.event_id);

    // 3. recordSuppression awaits async onEvent before returning.
    rejectNext = true;
    await expect(
      sender.recordSuppression({
        workspaceId: ws,
        email: "unsub@example.com",
        reason: "unsubscribe",
        source: "rfc8058_one_click",
      }),
    ).rejects.toThrow("async sink rejected");
  });

  it("uses atomic conditional putIfMoreSevere on SuppressionStore without racy get-then-put", async () => {
    let getCalls = 0;
    let preWriteGetCalls = 0;
    let conditionalCalls = 0;
    const rows = new Map<string, SuppressionRecord>();
    const atomicStore: SuppressionStore = {
      async get(workspaceId, hash) {
        getCalls += 1;
        return rows.get(`${workspaceId}:${hash}`) ?? null;
      },
      async putIfMoreSevere(record) {
        preWriteGetCalls += getCalls;
        conditionalCalls += 1;
        const key = `${record.workspaceId}:${record.emailHmac}`;
        const existing = rows.get(key) ?? null;
        if (!shouldReplaceSuppression(existing, record)) return false;
        rows.set(key, record);
        return true;
      },
    };
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, { status: "active", physicalPostalAddress: "100 Congress Ave" });
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions: atomicStore,
      deliverability,
      marketingProvider: new CaptureMailProvider(),
    });

    // Concurrent erasure + unsubscribe writes invoke putIfMoreSevere directly with ZERO pre-read get() calls.
    const [, unsubEv] = await Promise.all([
      sender.recordSuppression({
        workspaceId: ws,
        email: "race@example.com",
        reason: "erased_tombstone",
        source: "customers/redact",
      }),
      sender.recordSuppression({
        workspaceId: ws,
        email: "race@example.com",
        reason: "unsubscribe",
        source: "rfc8058_one_click",
        profileId: "prof_race_erased",
      }),
    ]);

    expect(preWriteGetCalls).toBe(0);
    expect(conditionalCalls).toBe(2);
    // When unsubscribe loses the race to erased_tombstone, its event also redacts identity + consent.
    expect(unsubEv.identity.user_id).toBeNull();
    expect(unsubEv.consent).toEqual({ scope: "denied" });

    // Erasure tombstone wins and blocks support mail.
    expect(
      await sender.checkMailability({
        workspaceId: ws,
        email: "race@example.com",
        stream: "support",
      }),
    ).toEqual({ mailable: false, reason: "erased_tombstone" });
  });

  it("separates dedupe ID retention from the 24h rolling stats window and preserves original occurrence timestamps on late retries", async () => {
    const t0 = Date.parse("2026-12-10T00:00:00.000Z");
    let clockMs = t0;
    const deliverability = new InMemoryTenantDeliverabilityStore({
      now: () => clockMs,
      dedupeRetentionMs: 7 * 86_400_000,
    });
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
    });

    // Simulate recordSent committing at t0, then markSentRecorded failing.
    const innerStore = new InMemorySendIdempotencyStore();
    let failMarkSent = true;
    const flakyStore: SendIdempotencyStore = {
      runOnce(scopedKey, run) {
        return innerStore.runOnce(scopedKey, (ctx) =>
          run({
            ...ctx,
            markSentRecorded() {
              if (failMarkSent) {
                failMarkSent = false;
                throw new Error("markSentRecorded failed at t0");
              }
              return ctx.markSentRecorded();
            },
          }),
        );
      },
    };
    const provider = new CaptureMailProvider();
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions: new InMemorySuppressionStore(),
      deliverability,
      marketingProvider: provider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      idempotencyStore: flakyStore,
      now: () => clockMs,
    });

    const req = {
      idempotencyKey: "camp:late_retry:1",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing" as const,
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Day 1",
      html: "<p>Day 1</p>",
      text: "Day 1",
      unsubscribeToken: mintTokenFor(ws, "buyer@example.com", {
        nowSec: Math.floor(t0 / 1000),
      }),
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns" as const },
    };

    await expect(sender.send(req)).rejects.toThrow("markSentRecorded failed at t0");
    expect((await deliverability.getStats(ws)).sent24h).toBe(1);

    // 25 hours later (past 24h rolling window, inside 7d dedupe window):
    // Day 1's send expired from stats, AND retrying MUST NOT count it as a new Day 2 send!
    clockMs = t0 + 25 * 3_600_000;
    expect((await deliverability.getStats(ws)).sent24h).toBe(0);

    const lateRetry = await sender.send(req);
    expect(lateRetry.status).toBe("sent");
    expect(provider.sent).toHaveLength(1);
    expect((await deliverability.getStats(ws)).sent24h).toBe(0);

    // 10 days later (past even the 7d dedupe window): recording a late event carrying original
    // occurredAtMs from t0 STILL never inflates today's 24h rolling window!
    clockMs = t0 + 10 * 86_400_000;
    await deliverability.recordSent(ws, "del_ancient_retry", t0);
    await deliverability.recordComplaint(ws, "fb_ancient_retry", t0);
    await deliverability.recordHardBounce(ws, "fb_ancient_hb", t0);
    const statsDay10 = await deliverability.getStats(ws);
    expect(statsDay10.sent24h).toBe(0);
    expect(statsDay10.complaints24h).toBe(0);
    expect(statsDay10.hardBounces24h).toBe(0);

    // Delayed retry within 24h (recorded at +2h with original occurredAtMs at Day 10 start) expires
    // relative to original occurrence time (+24h), NOT +26h!
    const day10Start = clockMs;
    clockMs = day10Start + 2 * 3_600_000;
    await deliverability.recordSent(ws, "del_delayed_2h", day10Start);
    expect((await deliverability.getStats(ws)).sent24h).toBe(1);

    clockMs = day10Start + 86_400_000; // exactly 24h after original occurrence (only 22h after recording)
    expect((await deliverability.getStats(ws)).sent24h).toBe(0);
  });

  it("stamps tenant_id (= workspaceId) on every CanonicalMessagingEvent across send, recordSuppression, and handleSesFeedback", async () => {
    const ws1 = "11111111-1111-4111-8111-111111111111";
    const ws2 = "22222222-2222-4222-8222-222222222222";
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws1, { status: "active", physicalPostalAddress: "100 First St" });
    deliverability.seed(ws2, { status: "active", physicalPostalAddress: "200 Second St" });
    const sink: CanonicalMessagingEvent[] = [];

    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: new CaptureMailProvider(),
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      onEvent: (ev) => {
        sink.push(ev);
      },
    });

    await sender.send({
      idempotencyKey: "t:1",
      workspaceId: ws1,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing",
      toEmail: "a@example.com",
      fromName: "Shop 1",
      fromEmail: "news@shop1.example",
      subject: "Hi",
      html: "<p>Hi</p>",
      text: "Hi",
      unsubscribeToken: mintTokenFor(ws1, "a@example.com"),
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns" },
    });
    const supEv = await sender.recordSuppression({
      workspaceId: ws2,
      email: "b@example.com",
      reason: "unsubscribe",
      source: "rfc8058_one_click",
    });
    const fbEv = await sender.handleSesFeedback({
      workspaceId: ws1,
      email: "a@example.com",
      kind: "hard_bounce",
      providerMessageId: "ses_tenant_ev_1",
    });

    expect(supEv.tenant_id).toBe(ws2);
    expect(fbEv.event.tenant_id).toBe(ws1);
    expect(sink.map((e) => ({ name: e.event_name, tenant_id: e.tenant_id }))).toEqual([
      { name: "message_sent", tenant_id: ws1 },
      { name: "message_unsubscribed", tenant_id: ws2 },
      { name: "message_bounced", tenant_id: ws1 },
    ]);
  });

  it("classifies Resend Temporary/Transient/Soft bounces as soft_bounce so temporary bounces never trigger permanent suppression", async () => {
    const rawSecret = Buffer.from("resend-temp-bounce-secret-32-bytes!").toString("base64");
    const whsec = `whsec_${rawSecret}`;
    const ts = "1797023000";

    const parseBounce = (bounceType: unknown, idSuffix: string) => {
      const body = Buffer.from(
        JSON.stringify({
          type: "email.bounced",
          created_at: "2026-12-13T14:00:00Z",
          data: {
            email_id: `re_bounce_${idSuffix}`,
            to: ["mailbox-full@example.com"],
            ...(bounceType !== undefined ? { bounce: { type: bounceType } } : {}),
          },
        }),
        "utf8",
      );
      const id = `msg_resend_${idSuffix}`;
      const sig = createHmac("sha256", Buffer.from(rawSecret, "base64"))
        .update(Buffer.concat([Buffer.from(`${id}.${ts}.`, "utf8"), body]))
        .digest("base64");
      return verifyAndParseResendWebhook({
        rawBody: body,
        headers: new Map([
          ["svix-id", id],
          ["svix-timestamp", ts],
          ["svix-signature", `v1,${sig}`],
        ]),
        secrets: [whsec],
        nowSec: 1797023020,
      });
    };

    for (const [idx, softType] of [
      "Temporary",
      "temporary",
      " Transient ",
      "Soft",
      "soft",
    ].entries()) {
      const parsed = parseBounce(softType, `soft_${idx}`);
      expect(parsed.ok).toBe(true);
      if (parsed.ok) {
        expect(parsed.event.kind).toBe("soft_bounce");
        expect(parsed.event.recipients).toEqual(["mailbox-full@example.com"]);
      }
    }

    for (const [idx, hardType] of ["Permanent", "permanent", "Unknown", undefined].entries()) {
      const parsed = parseBounce(hardType, `hard_${idx}`);
      expect(parsed.ok).toBe(true);
      if (parsed.ok) {
        expect(parsed.event.kind).toBe("hard_bounce");
      }
    }

    // Feeding a Resend Temporary soft bounce into feedback handling must NOT suppress or increment hardBounces24h,
    // and must preserve provider "resend" and transactional reputation pool.
    const tempParsed = parseBounce("Temporary", "e2e");
    expect(tempParsed.ok).toBe(true);
    if (!tempParsed.ok) return;

    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
      sent24h: 100,
    });
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: new CaptureMailProvider(),
    });
    const tempFb = await sender.handleFeedback({
      workspaceId: ws,
      email: tempParsed.event.recipients[0]!,
      kind: tempParsed.event.kind,
      provider: tempParsed.event.provider,
      providerMessageId: tempParsed.event.providerMessageId,
    });
    expect(tempFb.event.properties.provider).toBe("resend");
    expect(tempFb.event.properties.reputation_pool).toBe("transactional");
    expect(tempFb.event.event_id).toMatch(/^resend_soft_bounce_/);
    expect((await deliverability.getStats(ws)).hardBounces24h).toBe(0);
    expect(
      await sender.checkMailability({
        workspaceId: ws,
        email: "mailbox-full@example.com",
        stream: "transactional",
      }),
    ).toEqual({ mailable: true });
  });

  it("preserves provider and reputation pool across handleFeedback counters, deduplication keys, suppressions, and emitted events", async () => {
    const wsIso = "77777777-7777-4777-8777-777777777777";
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(wsIso, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave",
      sent24h: 200,
    });

    const sesSent: string[] = [];
    const sesProvider: MailProviderDispatch = {
      provider: "ses_tenant",
      async sendRaw(payload) {
        sesSent.push(payload.toEmail);
        return { providerMessageId: `ses_msg_${sesSent.length}` };
      },
    };
    const resendProvider: MailProviderDispatch = {
      provider: "resend",
      async sendRaw() {
        return { providerMessageId: "re_tx_1" };
      },
    };

    const emitted: CanonicalMessagingEvent[] = [];
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: sesProvider,
      transactionalProvider: resendProvider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      idempotencyStore: new InMemorySendIdempotencyStore(),
      onEvent: (ev) => {
        emitted.push(ev);
      },
    });

    // 5 Resend complaints + 15 Resend hard bounces would easily breach SES ceilings (0.3% / 5% of 200),
    // but Resend is an isolated transactional provider so SES rates MUST stay 0 and marketing MUST stay active!
    for (let i = 0; i < 5; i++) {
      const fb = await sender.handleFeedback({
        workspaceId: wsIso,
        email: `re-comp-${i}@example.com`,
        kind: "complaint",
        provider: "resend",
        providerMessageId: `re_comp_${i}`,
      });
      expect(fb.event.event_name).toBe("message_complained");
      expect(fb.event.event_id).toMatch(/^resend_complaint_/);
      expect(fb.event.properties.provider).toBe("resend");
      expect(fb.event.properties.reputation_pool).toBe("transactional");
      expect(fb.deliverability.status).toBe("healthy");
    }

    for (let i = 0; i < 15; i++) {
      const fb = await sender.handleFeedback({
        workspaceId: wsIso,
        email: `re-hb-${i}@example.com`,
        kind: "hard_bounce",
        provider: "resend",
        providerMessageId: `re_hb_${i}`,
      });
      expect(fb.event.event_name).toBe("message_bounced");
      expect(fb.event.event_id).toMatch(/^resend_hard_bounce_/);
      expect(fb.event.properties.provider).toBe("resend");
      expect(fb.event.properties.reputation_pool).toBe("transactional");
      expect(fb.event.properties.bounce_type).toBe("hard");
      expect(fb.deliverability.status).toBe("healthy");
    }

    // SES marketing counters and tenant status remain completely unaffected by Resend feedback.
    const sesStats = await deliverability.getStats(wsIso);
    expect(sesStats.sent24h).toBe(200);
    expect(sesStats.complaints24h).toBe(0);
    expect(sesStats.hardBounces24h).toBe(0);
    expect(sesStats.status).toBe("active");

    // Innocent recipient can still receive SES marketing mail (marketing NOT paused!).
    const marketingRes = await sender.send({
      idempotencyKey: "mkt:still-active:1",
      workspaceId: wsIso,
      tenantKey: "commerce:prod:iso",
      stream: "marketing",
      toEmail: "innocent@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Sale",
      html: "<p>Sale</p>",
      text: "Sale",
      unsubscribeToken: mintTokenFor(wsIso, "innocent@example.com"),
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns" },
    });
    expect(marketingRes.status).toBe("sent");
    expect(sesSent).toEqual(["innocent@example.com"]);

    // Suppressions from Resend feedback ARE still enforced with accurate source attribution!
    const compRecord = await suppressions.get(
      wsIso,
      deriveWorkspaceEmailHmac(secret, wsIso, "re-comp-0@example.com"),
    );
    expect(compRecord?.reason).toBe("spam_complaint");
    expect(compRecord?.source).toBe("resend_feedback");
    const hbRecord = await suppressions.get(
      wsIso,
      deriveWorkspaceEmailHmac(secret, wsIso, "re-hb-0@example.com"),
    );
    expect(hbRecord?.reason).toBe("hard_bounce");
    expect(hbRecord?.source).toBe("resend_feedback");
    expect(
      await sender.checkMailability({
        workspaceId: wsIso,
        email: "re-hb-0@example.com",
        stream: "transactional",
      }),
    ).toEqual({ mailable: false, reason: "hard_bounce" });

    // Deduplication keys isolate providers AND pools for identical providerMessageId values.
    const sharedMsgId = "shared_provider_msg_42";
    const resendDelivery = await sender.handleFeedback({
      workspaceId: wsIso,
      email: "same-user@example.com",
      kind: "delivery",
      provider: "resend",
      providerMessageId: sharedMsgId,
    });
    const sesDeliveryFromWebhook = await sender.handleFeedback({
      workspaceId: wsIso,
      email: "same-user@example.com",
      kind: "delivery",
      provider: "ses",
      providerMessageId: sharedMsgId,
    });
    // Calling handleSesFeedback with the same message deduplicates cleanly with provider: "ses"!
    const sesDeliveryViaAlias = await sender.handleSesFeedback({
      workspaceId: wsIso,
      email: "same-user@example.com",
      kind: "delivery",
      providerMessageId: sharedMsgId,
    });
    const sesTransactionalPool = await sender.handleFeedback({
      workspaceId: wsIso,
      email: "same-user@example.com",
      kind: "delivery",
      provider: "ses_tenant",
      reputationPool: "transactional",
      providerMessageId: sharedMsgId,
    });

    expect(resendDelivery.event.properties.provider).toBe("resend");
    expect(resendDelivery.event.properties.reputation_pool).toBe("transactional");
    expect(sesDeliveryFromWebhook.event.properties.provider).toBe("ses_tenant");
    expect(sesDeliveryFromWebhook.event.properties.reputation_pool).toBe("marketing");
    expect(sesDeliveryViaAlias.event.event_id).toBe(sesDeliveryFromWebhook.event.event_id);
    expect(sesTransactionalPool.event.properties.provider).toBe("ses_tenant");
    expect(sesTransactionalPool.event.properties.reputation_pool).toBe("transactional");
    expect(
      new Set([
        resendDelivery.event.event_id,
        sesDeliveryFromWebhook.event.event_id,
        sesTransactionalPool.event.event_id,
      ]).size,
    ).toBe(3);

    // Explicit reputationPool: "transactional" on SES feedback also avoids inflating marketing counters.
    await sender.handleFeedback({
      workspaceId: wsIso,
      email: "tx-ses-comp@example.com",
      kind: "complaint",
      provider: "ses_tenant",
      reputationPool: "transactional",
      providerMessageId: "ses_tx_pool_comp_1",
    });
    expect((await deliverability.getStats(wsIso)).complaints24h).toBe(0);

    // Meanwhile genuine SES marketing complaints STILL increment counters and pause marketing at >= 3 / 0.3%.
    for (let i = 0; i < 3; i++) {
      const fb = await sender.handleFeedback({
        workspaceId: wsIso,
        email: `ses-comp-${i}@example.com`,
        kind: "complaint",
        provider: "ses",
        providerMessageId: `ses_mkt_comp_${i}`,
      });
      expect(fb.event.properties.provider).toBe("ses_tenant");
      expect(fb.event.properties.reputation_pool).toBe("marketing");
    }
    const afterSesComplaints = await deliverability.getStats(wsIso);
    expect(afterSesComplaints.complaints24h).toBe(3);
    expect(afterSesComplaints.status).toBe("paused_complaint_rate");
    expect(emitted.some((e) => e.properties.provider === "resend")).toBe(true);
  });

  it("leaves missing_postal_address uncached so retrying the same idempotencyKey dispatches after configuring an address", async () => {
    const wsPostal = "66666666-6666-4666-8666-666666666666";
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    const provider = new CaptureMailProvider();
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: provider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
    });

    const req = {
      idempotencyKey: "camp:postal-retry:1",
      workspaceId: wsPostal,
      tenantKey: "commerce:prod:postal",
      stream: "marketing" as const,
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Launch",
      html: "<p>Launch</p>",
      text: "Launch",
      unsubscribeToken: mintTokenFor(wsPostal, "buyer@example.com"),
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns" as const },
    };

    // Attempt 1 & 2 while postal address is missing: both stay blocked without dispatching.
    const blocked1 = await sender.send(req);
    expect(blocked1.ok).toBe(false);
    expect(blocked1.status).toBe("suppressed");
    expect(blocked1.suppressReason).toBe("missing_postal_address");

    const blocked2 = await sender.send(req);
    expect(blocked2.ok).toBe(false);
    expect(blocked2.status).toBe("suppressed");
    expect(blocked2.suppressReason).toBe("missing_postal_address");
    expect(provider.sent).toHaveLength(0);

    // Once the tenant configures a physical postal address, retrying the SAME idempotencyKey MUST dispatch!
    deliverability.seed(wsPostal, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave, Austin, TX 78701",
    });
    const dispatched = await sender.send(req);
    expect(dispatched.ok).toBe(true);
    expect(dispatched.status).toBe("sent");
    expect(provider.sent).toHaveLength(1);

    // Subsequent retry returns the cached sent result without double-sending.
    const replay = await sender.send(req);
    expect(replay).toEqual(dispatched);
    expect(provider.sent).toHaveLength(1);
  });

  it("requires an explicit idempotencyStore when configured with live mail providers while allowing capture defaults", () => {
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    const liveSes: MailProviderDispatch = {
      provider: "ses_tenant",
      async sendRaw() {
        return { providerMessageId: "ses_live_1" };
      },
    };
    const liveResend: MailProviderDispatch = {
      provider: "resend",
      async sendRaw() {
        return { providerMessageId: "re_live_1" };
      },
    };

    // Live marketingProvider without idempotencyStore -> throws!
    expect(
      () =>
        new UnifiedSenderService({
          hmacSecret: secret,
          suppressions,
          deliverability,
          marketingProvider: liveSes,
        }),
    ).toThrow(/explicit idempotencyStore.*ses_tenant/);

    // Capture marketingProvider + live transactionalProvider without idempotencyStore -> throws!
    expect(
      () =>
        new UnifiedSenderService({
          hmacSecret: secret,
          suppressions,
          deliverability,
          marketingProvider: new CaptureMailProvider(),
          transactionalProvider: liveResend,
        }),
    ).toThrow(/explicit idempotencyStore.*resend/);

    // Both live providers with an explicit idempotencyStore -> succeeds!
    expect(
      () =>
        new UnifiedSenderService({
          hmacSecret: secret,
          suppressions,
          deliverability,
          marketingProvider: liveSes,
          transactionalProvider: liveResend,
          idempotencyStore: new InMemorySendIdempotencyStore(),
        }),
    ).not.toThrow();

    // Capture-only providers may omit idempotencyStore for local dev/tests.
    expect(
      () =>
        new UnifiedSenderService({
          hmacSecret: secret,
          suppressions,
          deliverability,
          marketingProvider: new CaptureMailProvider(),
          transactionalProvider: new CaptureMailProvider(),
        }),
    ).not.toThrow();
  });
});

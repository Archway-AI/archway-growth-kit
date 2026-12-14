// Cross-spec DRY conformance suite: holds @archwayai/sender-port's zero-dependency CanonicalMessagingEvent
// wire contract against published @archwayai/connections-spec (`archway.event.v1`).
// @archwayai/connections-spec stays strictly in root devDependencies so @archwayai/sender-port remains zero-runtime-dependency.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  PROTOCOL_VERSION,
  applyConsentGate,
  effectiveScope,
  hasStatedConsent,
  isKnownEvent,
  parseEvent,
  personKeys,
  satisfies,
  sourceTrust,
} from "@archwayai/connections-spec";
import {
  CaptureMailProvider,
  InMemorySendIdempotencyStore,
  InMemorySuppressionStore,
  InMemoryTenantDeliverabilityStore,
  UnifiedSenderService,
  deriveWorkspaceEmailHmac,
  deriveWorkspaceHmacKey,
  mintUnsubscribeToken,
} from "../src/index.ts";
import type {
  CanonicalConsentScope,
  CanonicalMessagingEvent,
  MailProviderDispatch,
  RecordSuppressionParams,
  SuppressionStore,
  TenantDeliverabilityStore,
} from "../src/index.ts";

const REPO_ROOT = resolve(import.meta.dirname, "../../..");

describe("@archwayai/sender-port <-> @archwayai/connections-spec conformance", () => {
  const secret = "workspace-hmac-secret-at-least-32-chars";
  const ws = "11111111-1111-4111-8111-111111111111";
  const ws2 = "22222222-2222-4222-8222-222222222222";

  const mintTokenFor = (
    workspaceId: string,
    email: string,
    opts?: { campaignId?: string; nowSec?: number },
  ): string => {
    const wsKey = deriveWorkspaceHmacKey(secret, workspaceId);
    const hash = deriveWorkspaceEmailHmac(secret, workspaceId, email);
    return mintUnsubscribeToken(
      {
        workspaceId,
        emailHmac: hash,
        ...(opts?.campaignId !== undefined ? { campaignId: opts.campaignId } : {}),
        ...(opts?.nowSec !== undefined ? { nowSec: opts.nowSec } : {}),
      },
      wsKey,
    );
  };

  it("keeps @archwayai/sender-port zero-runtime-dependency and excludes @archwayai/connections-spec and zod", () => {
    const pkg = JSON.parse(
      readFileSync(resolve(REPO_ROOT, "packages/sender-port/package.json"), "utf8"),
    ) as {
      dependencies?: Record<string, string>;
      peerDependencies?: Record<string, string>;
    };
    expect(pkg.dependencies ?? {}).toEqual({});
    const runtimeDeps = { ...pkg.dependencies, ...pkg.peerDependencies };
    expect(runtimeDeps).not.toHaveProperty("@archwayai/connections-spec");
    expect(runtimeDeps).not.toHaveProperty("zod");
  });

  it("emits explicit marketing consent on marketing/reviews sends and omits consent on transactional/support sends by default", async () => {
    const t0 = Date.parse("2026-12-14T18:00:00.000Z");
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore({ now: () => t0 });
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
      now: () => t0,
      onEvent: (ev) => {
        emitted.push(ev);
      },
    });

    const marketingToken = mintTokenFor(ws, "buyer@example.com", {
      campaignId: "cmp_1",
      nowSec: Math.floor(t0 / 1000),
    });

    // 1. Marketing stream -> explicit consent: { scope: "marketing" }.
    const mktRes = await sender.send({
      idempotencyKey: "mkt:1",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing",
      recipientProfileId: "prof_mkt",
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Drop",
      html: "<p>Drop</p>",
      text: "Drop",
      unsubscribeToken: marketingToken,
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns", campaignId: "cmp_1" },
    });
    expect(mktRes.status).toBe("sent");

    // 2. Reviews request stream -> explicit consent: { scope: "marketing" }.
    const revRes = await sender.send({
      idempotencyKey: "rev:1",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "reviews_request",
      recipientProfileId: "prof_rev",
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "reviews@acme.example",
      subject: "How was it?",
      html: "<p>Review</p>",
      text: "Review",
      unsubscribeToken: marketingToken,
      hasMarketingConsent: true,
      metadata: { sourceApp: "reviews" },
    });
    expect(revRes.status).toBe("sent");

    // 3. Conflicting non-marketing consentScope on marketing/reviews fails closed.
    for (const badScope of ["analytics", "denied", "unknown"] as CanonicalConsentScope[]) {
      expect(
        await sender.checkMailability({
          workspaceId: ws,
          email: "buyer@example.com",
          stream: "marketing",
          hasMarketingConsent: true,
          consentScope: badScope,
        }),
      ).toEqual({ mailable: false, reason: "missing_consent" });

      const blocked = await sender.send({
        idempotencyKey: `mkt:conflict:${badScope}`,
        workspaceId: ws,
        tenantKey: "commerce:prod:shop1",
        stream: "marketing",
        recipientProfileId: "prof_mkt",
        toEmail: "buyer@example.com",
        fromName: "Acme",
        fromEmail: "news@acme.example",
        subject: "Blocked",
        html: "<p>Blocked</p>",
        text: "Blocked",
        unsubscribeToken: marketingToken,
        hasMarketingConsent: true,
        consentScope: badScope,
        metadata: { sourceApp: "campaigns" },
      });
      expect(blocked.status).toBe("suppressed");
      expect(blocked.suppressReason).toBe("missing_consent");
    }

    // 4. Transactional & support sends without explicit consentScope OMIT consent (never fabricate marketing,
    //    and never trigger false consent withdrawals even if hasMarketingConsent is false or true on the request).
    const txRes = await sender.send({
      idempotencyKey: "tx:1",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "transactional",
      recipientProfileId: "prof_tx",
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "orders@acme.example",
      subject: "Order receipt",
      html: "<p>Receipt</p>",
      text: "Receipt",
      hasMarketingConsent: false,
      metadata: { sourceApp: "campaigns" },
    });
    expect(txRes.status).toBe("sent");

    const supRes = await sender.send({
      idempotencyKey: "cx:1",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "support",
      recipientProfileId: "prof_cx",
      toEmail: "buyer@example.com",
      fromName: "Acme Support",
      fromEmail: "support@acme.example",
      subject: "Ticket reply",
      html: "<p>Reply</p>",
      text: "Reply",
      hasMarketingConsent: true,
      metadata: { sourceApp: "helpdesk" },
    });
    expect(supRes.status).toBe("sent");

    // 5. Explicit consentScope on transactional send IS honored when caller explicitly asserts it.
    const txExplicitRes = await sender.send({
      idempotencyKey: "tx:explicit",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "transactional",
      recipientProfileId: "prof_tx_explicit",
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "orders@acme.example",
      subject: "Order receipt (verified marketing)",
      html: "<p>Receipt</p>",
      text: "Receipt",
      consentScope: "marketing",
      metadata: { sourceApp: "campaigns" },
    });
    expect(txExplicitRes.status).toBe("sent");

    expect(emitted).toHaveLength(5);
    const [mktEv, revEv, txEv, cxEv, txExplicitEv] = emitted as [
      CanonicalMessagingEvent,
      CanonicalMessagingEvent,
      CanonicalMessagingEvent,
      CanonicalMessagingEvent,
      CanonicalMessagingEvent,
    ];

    for (const [ev, expectedUid] of [
      [mktEv, "prof_mkt"],
      [revEv, "prof_rev"],
      [txExplicitEv, "prof_tx_explicit"],
    ] as const) {
      expect(ev.protocol_version).toBe(PROTOCOL_VERSION);
      expect(ev.consent).toEqual({ scope: "marketing" });
      expect(hasStatedConsent(ev)).toBe(true);
      const parsed = parseEvent(ev);
      expect(parsed.ok).toBe(true);
      if (!parsed.ok) continue;
      expect(isKnownEvent(parsed.event.event_name)).toBe(true);
      expect(sourceTrust(parsed.event.source)).toBe(2);
      expect(effectiveScope(parsed.event.consent)).toBe("marketing");
      const gated = applyConsentGate(parsed.event);
      expect(gated.identity.user_id).toBe(expectedUid);
      expect(personKeys(gated)).toEqual([`uid:${expectedUid}`]);
      expect(satisfies(effectiveScope(parsed.event.consent), "marketing")).toBe(true);
    }

    for (const [ev, expectedUid] of [
      [txEv, "prof_tx"],
      [cxEv, "prof_cx"],
    ] as const) {
      expect(ev.consent).toBeUndefined();
      expect("consent" in ev).toBe(false);
      expect(hasStatedConsent(ev)).toBe(false);
      const parsedWithSourceDefault = parseEvent(ev, { consent: { scope: "analytics" } });
      expect(parsedWithSourceDefault.ok).toBe(true);
      if (!parsedWithSourceDefault.ok) continue;
      expect(isKnownEvent(parsedWithSourceDefault.event.event_name)).toBe(true);
      const gated = applyConsentGate(parsedWithSourceDefault.event);
      expect(gated.identity.user_id).toBe(expectedUid);
    }
  });

  it("preserves consentScope when reconciling unknown dispatches via mark_sent", async () => {
    const t0 = Date.parse("2026-12-14T18:10:00.000Z");
    const idempotencyStore = new InMemorySendIdempotencyStore();
    const deliverability = new InMemoryTenantDeliverabilityStore({ now: () => t0 });
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave, Austin TX",
    });
    const flakyProvider: MailProviderDispatch = {
      provider: "capture",
      async sendRaw() {
        throw new Error("socket closed after accept");
      },
    };
    const emitted: CanonicalMessagingEvent[] = [];
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions: new InMemorySuppressionStore(),
      deliverability,
      marketingProvider: flakyProvider,
      transactionalProvider: flakyProvider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      idempotencyStore,
      now: () => t0,
      onEvent: (ev) => {
        emitted.push(ev);
      },
    });

    const mktReq = {
      idempotencyKey: "recon:mkt",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing" as const,
      recipientProfileId: "prof_recon_mkt",
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Hello",
      html: "<p>Hi</p>",
      text: "Hi",
      unsubscribeToken: mintTokenFor(ws, "buyer@example.com", { nowSec: Math.floor(t0 / 1000) }),
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns" as const },
    };
    await expect(sender.send(mktReq)).rejects.toThrow("socket closed after accept");
    expect(
      idempotencyStore.reconcileUnknown(`${encodeURIComponent(ws)}:recon:mkt`, {
        action: "mark_sent",
        providerMessageId: "ses_recon_1",
      }),
    ).toBe(true);
    const reconciledMkt = await sender.send(mktReq);
    expect(reconciledMkt.status).toBe("sent");

    const txReq = {
      idempotencyKey: "recon:tx",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "transactional" as const,
      recipientProfileId: "prof_recon_tx",
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "orders@acme.example",
      subject: "Receipt",
      html: "<p>Receipt</p>",
      text: "Receipt",
      metadata: { sourceApp: "campaigns" as const },
    };
    await expect(sender.send(txReq)).rejects.toThrow("socket closed after accept");
    expect(
      idempotencyStore.reconcileUnknown(`${encodeURIComponent(ws)}:recon:tx`, {
        action: "mark_sent",
        providerMessageId: "res_recon_1",
      }),
    ).toBe(true);
    const reconciledTx = await sender.send(txReq);
    expect(reconciledTx.status).toBe("sent");

    expect(emitted).toHaveLength(2);
    expect(emitted[0]?.consent).toEqual({ scope: "marketing" });
    expect(emitted[0]?.identity.user_id).toBe("prof_recon_mkt");
    expect(emitted[1]?.consent).toBeUndefined();
    expect("consent" in (emitted[1] ?? {})).toBe(false);
  });

  it("emits deterministic event_id, preserves profileId + occurredAt, and states withdrawal consent on recordSuppression", async () => {
    let clockMs = Date.parse("2026-12-14T19:00:00.000Z");
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore({ now: () => clockMs });
    const emitted: CanonicalMessagingEvent[] = [];
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: new CaptureMailProvider(),
      now: () => clockMs,
      onEvent: (ev) => {
        emitted.push(ev);
      },
    });

    // Marketing-withdrawal suppression reasons emit consent: { scope: "analytics" } so Connections
    // preserves uid:<profileId> through applyConsentGate and cancels queued marketing deliveries.
    for (const reason of ["unsubscribe", "spam_complaint", "manual_suppressed"] as const) {
      const occurredAt = "2026-12-14T18:45:12.500Z";
      const params: RecordSuppressionParams = {
        workspaceId: ws,
        email: `  ${reason}@Example.com `,
        reason,
        source: "rfc8058_one_click",
        profileId: `prof_${reason}`,
        occurredAt,
      };
      const ev1 = await sender.recordSuppression(params);
      clockMs += 60_000;
      const ev2 = await sender.recordSuppression({
        ...params,
        email: `${reason}@example.com`,
      });

      expect(ev1.event_id).toMatch(/^msg_sup_[0-9a-f]{32}$/);
      expect(ev2.event_id).toBe(ev1.event_id);
      expect(ev1.occurred_at).toBe(occurredAt);
      expect(ev1.identity.user_id).toBe(`prof_${reason}`);
      expect(ev1.consent).toEqual({ scope: "analytics" });

      const stored = await suppressions.get(
        ws,
        deriveWorkspaceEmailHmac(secret, ws, `${reason}@example.com`),
      );
      expect(stored?.suppressedAt).toBe(occurredAt);

      // Verify exact Connections spec parse + consent gate + withdrawal eligibility.
      expect(hasStatedConsent(ev1)).toBe(true);
      const parsed = parseEvent(ev1);
      expect(parsed.ok).toBe(true);
      if (!parsed.ok) continue;
      expect(isKnownEvent(parsed.event.event_name)).toBe(true);
      expect(effectiveScope(parsed.event.consent)).toBe("analytics");
      const gated = applyConsentGate(parsed.event);
      expect(gated.identity.user_id).toBe(`prof_${reason}`);
      expect(personKeys(gated)).toEqual([`uid:prof_${reason}`]);
      expect(satisfies("analytics", "marketing")).toBe(false);
      expect(satisfies("analytics", "analytics")).toBe(true);
      expect(satisfies("analytics", "service")).toBe(true);
    }

    // Distinct idempotencyKey, workspaceId, source, or reason produce distinct deterministic event_ids.
    const baseUnsub = await sender.recordSuppression({
      workspaceId: ws,
      email: "repeat@example.com",
      reason: "unsubscribe",
      source: "preference_center",
      idempotencyKey: "req_1",
    });
    const sameKeyRetry = await sender.recordSuppression({
      workspaceId: ws,
      email: "REPEAT@example.com",
      reason: "unsubscribe",
      source: "preference_center",
      idempotencyKey: "req_1",
    });
    const secondKeyUnsub = await sender.recordSuppression({
      workspaceId: ws,
      email: "repeat@example.com",
      reason: "unsubscribe",
      source: "preference_center",
      idempotencyKey: "req_2",
    });
    const otherWsUnsub = await sender.recordSuppression({
      workspaceId: ws2,
      email: "repeat@example.com",
      reason: "unsubscribe",
      source: "preference_center",
      idempotencyKey: "req_1",
    });
    expect(sameKeyRetry.event_id).toBe(baseUnsub.event_id);
    expect(secondKeyUnsub.event_id).not.toBe(baseUnsub.event_id);
    expect(otherWsUnsub.event_id).not.toBe(baseUnsub.event_id);

    // Invalid occurredAt falls back cleanly to clock now().
    const badTs = await sender.recordSuppression({
      workspaceId: ws,
      email: "badts@example.com",
      reason: "unsubscribe",
      source: "api",
      occurredAt: "not-a-timestamp",
    });
    expect(badTs.occurred_at).toBe(new Date(clockMs).toISOString());

    // erased_tombstone ALWAYS fails closed: identity.user_id = null and consent = { scope: "denied" }
    // even if a caller passes profileId or consentScope: "marketing".
    const erasedEv = await sender.recordSuppression({
      workspaceId: ws,
      email: "erased@example.com",
      reason: "erased_tombstone",
      source: "customers/redact",
      profileId: "prof_must_not_leak",
      consentScope: "marketing",
    });
    expect(erasedEv.identity.user_id).toBeNull();
    expect(erasedEv.consent).toEqual({ scope: "denied" });
    expect(hasStatedConsent(erasedEv)).toBe(true);
    const parsedErased = parseEvent(erasedEv);
    expect(parsedErased.ok).toBe(true);
    if (parsedErased.ok) {
      expect(effectiveScope(parsedErased.event.consent)).toBe("denied");
      expect(personKeys(applyConsentGate(parsedErased.event))).toEqual([]);
    }

    // Transport/deliverability suppressions omit consent by default (do not revoke marketing consent
    // across other channels) and honor explicit consentScope when supplied.
    for (const reason of ["hard_bounce", "soft_bounce_threshold", "invalid_email"] as const) {
      const transportEv = await sender.recordSuppression({
        workspaceId: ws,
        email: `${reason}@example.com`,
        reason,
        source: "validator",
        profileId: `prof_${reason}`,
      });
      expect(transportEv.consent).toBeUndefined();
      expect("consent" in transportEv).toBe(false);
      expect(transportEv.identity.user_id).toBe(`prof_${reason}`);
      expect(hasStatedConsent(transportEv)).toBe(false);
      const parsed = parseEvent(transportEv);
      expect(parsed.ok).toBe(true);
      if (parsed.ok) {
        expect(isKnownEvent(parsed.event.event_name)).toBe(true);
      }
    }

    const explicitBounceEv = await sender.recordSuppression({
      workspaceId: ws,
      email: "bounce-explicit@example.com",
      reason: "hard_bounce",
      source: "validator",
      profileId: "prof_bounce_explicit",
      consentScope: "analytics",
    });
    expect(explicitBounceEv.consent).toEqual({ scope: "analytics" });
    expect(hasStatedConsent(explicitBounceEv)).toBe(true);

    // Marketing-withdrawal suppressions never weaken to "marketing" but honor stricter "denied".
    const unsubCannotWeaken = await sender.recordSuppression({
      workspaceId: ws,
      email: "cannot-weaken@example.com",
      reason: "unsubscribe",
      source: "rfc8058_one_click",
      profileId: "prof_unsub_no_weaken",
      consentScope: "marketing",
    });
    expect(unsubCannotWeaken.consent).toEqual({ scope: "analytics" });

    const unsubStricter = await sender.recordSuppression({
      workspaceId: ws,
      email: "stricter-denied@example.com",
      reason: "unsubscribe",
      source: "privacy_portal",
      profileId: "prof_unsub_denied",
      consentScope: "denied",
    });
    expect(unsubStricter.consent).toEqual({ scope: "denied" });

    expect(emitted.length).toBeGreaterThan(0);
  });

  it("emits withdrawal consent on complaint feedback and omits consent on delivery/bounce feedback by default", async () => {
    const t0 = Date.parse("2026-12-14T20:00:00.000Z");
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore({ now: () => t0 });
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave, Austin TX",
      sent24h: 1000,
    });
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: new CaptureMailProvider(),
      now: () => t0,
    });

    const complaint = await sender.handleFeedback({
      workspaceId: ws,
      email: "buyer@example.com",
      kind: "complaint",
      provider: "ses",
      providerMessageId: "ses_c_1",
      profileId: "prof_complainer",
      occurredAt: "2026-12-14T19:55:00.000Z",
    });
    expect(complaint.event.event_name).toBe("message_complained");
    expect(complaint.event.consent).toEqual({ scope: "analytics" });
    expect(hasStatedConsent(complaint.event)).toBe(true);
    const parsedComplaint = parseEvent(complaint.event);
    expect(parsedComplaint.ok).toBe(true);
    if (parsedComplaint.ok) {
      expect(isKnownEvent(parsedComplaint.event.event_name)).toBe(true);
      expect(effectiveScope(parsedComplaint.event.consent)).toBe("analytics");
      const gated = applyConsentGate(parsedComplaint.event);
      expect(gated.identity.user_id).toBe("prof_complainer");
      expect(personKeys(gated)).toEqual(["uid:prof_complainer"]);
    }

    for (const kind of ["delivery", "hard_bounce", "soft_bounce"] as const) {
      const fb = await sender.handleFeedback({
        workspaceId: ws,
        email: `${kind}@example.com`,
        kind,
        provider: "resend",
        providerMessageId: `re_${kind}_1`,
        profileId: `prof_${kind}`,
      });
      expect(fb.event.consent).toBeUndefined();
      expect("consent" in fb.event).toBe(false);
      expect(hasStatedConsent(fb.event)).toBe(false);
      const parsed = parseEvent(fb.event);
      expect(parsed.ok).toBe(true);
      if (parsed.ok) {
        expect(isKnownEvent(parsed.event.event_name)).toBe(true);
      }
    }

    const explicitDelivery = await sender.handleFeedback({
      workspaceId: ws,
      email: "explicit-deliv@example.com",
      kind: "delivery",
      provider: "ses",
      providerMessageId: "ses_deliv_explicit",
      profileId: "prof_deliv",
      consentScope: "marketing",
    });
    expect(explicitDelivery.event.consent).toEqual({ scope: "marketing" });
    expect(hasStatedConsent(explicitDelivery.event)).toBe(true);

    // Complaint feedback refuses to weaken to "marketing" and honors stricter "denied".
    const complaintNoWeaken = await sender.handleFeedback({
      workspaceId: ws,
      email: "complaint-no-weaken@example.com",
      kind: "complaint",
      provider: "ses",
      providerMessageId: "ses_c_no_weaken",
      profileId: "prof_c_no_weaken",
      consentScope: "marketing",
    });
    expect(complaintNoWeaken.event.consent).toEqual({ scope: "analytics" });

    const complaintDenied = await sender.handleFeedback({
      workspaceId: ws,
      email: "complaint-denied@example.com",
      kind: "complaint",
      provider: "ses",
      providerMessageId: "ses_c_denied",
      profileId: "prof_c_denied",
      consentScope: "denied",
    });
    expect(complaintDenied.event.consent).toEqual({ scope: "denied" });
  });

  it("forces null user_id and denied consent when tombstoned recipients receive later suppressions, feedback, or pending-event retries", async () => {
    const t0 = Date.parse("2026-12-14T21:00:00.000Z");
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore({ now: () => t0 });
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave, Austin TX",
      sent24h: 1000,
    });
    const emitted: CanonicalMessagingEvent[] = [];
    let failNextEvent = false;
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: new CaptureMailProvider(),
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
      now: () => t0,
      onEvent: (ev) => {
        if (failNextEvent) {
          failNextEvent = false;
          throw new Error("sink transiently down");
        }
        emitted.push(ev);
      },
    });

    // 1. Tombstone recipient first, then attempt lower-severity suppressions & feedback with profileId.
    await sender.recordSuppression({
      workspaceId: ws,
      email: "erased-later@example.com",
      reason: "erased_tombstone",
      source: "customers/redact",
    });

    for (const reason of ["unsubscribe", "spam_complaint", "hard_bounce"] as const) {
      const ev = await sender.recordSuppression({
        workspaceId: ws,
        email: "erased-later@example.com",
        reason,
        source: "delayed_event",
        profileId: "prof_erased_must_not_leak",
        consentScope: "analytics",
      });
      expect(ev.identity.user_id).toBeNull();
      expect(ev.consent).toEqual({ scope: "denied" });
      const parsed = parseEvent(ev);
      expect(parsed.ok).toBe(true);
      if (parsed.ok) {
        expect(effectiveScope(parsed.event.consent)).toBe("denied");
        expect(personKeys(applyConsentGate(parsed.event))).toEqual([]);
      }
    }

    for (const kind of ["complaint", "hard_bounce", "soft_bounce", "delivery"] as const) {
      const fb = await sender.handleFeedback({
        workspaceId: ws,
        email: "erased-later@example.com",
        kind,
        provider: "ses",
        providerMessageId: `ses_post_erasure_${kind}`,
        profileId: "prof_erased_must_not_leak",
        consentScope: "marketing",
      });
      expect(fb.event.identity.user_id).toBeNull();
      expect(fb.event.consent).toEqual({ scope: "denied" });
      const parsed = parseEvent(fb.event);
      expect(parsed.ok).toBe(true);
      if (parsed.ok) {
        expect(effectiveScope(parsed.event.consent)).toBe("denied");
        expect(personKeys(applyConsentGate(parsed.event))).toEqual([]);
      }
    }

    // 2. Non-erasure higher-severity suppression (hard_bounce) still preserves profileId + analytics on unsubscribe.
    await sender.recordSuppression({
      workspaceId: ws,
      email: "hard-bounced@example.com",
      reason: "hard_bounce",
      source: "ses_feedback",
    });
    const unsubAfterBounce = await sender.recordSuppression({
      workspaceId: ws,
      email: "hard-bounced@example.com",
      reason: "unsubscribe",
      source: "rfc8058_one_click",
      profileId: "prof_bounced_not_erased",
    });
    expect(unsubAfterBounce.identity.user_id).toBe("prof_bounced_not_erased");
    expect(unsubAfterBounce.consent).toEqual({ scope: "analytics" });

    // 3. Pending-event retry after erasure on handleFeedback redacts both emitted event and cached result.
    failNextEvent = true;
    const retryFbParams = {
      workspaceId: ws,
      email: "pending-fb@example.com",
      kind: "complaint" as const,
      provider: "ses" as const,
      providerMessageId: "ses_pending_fb_1",
      profileId: "prof_pending_fb",
    };
    await expect(sender.handleFeedback(retryFbParams)).rejects.toThrow("sink transiently down");

    await sender.recordSuppression({
      workspaceId: ws,
      email: "pending-fb@example.com",
      reason: "erased_tombstone",
      source: "customers/redact",
    });

    const countBeforeFbRetry = emitted.length;
    const retriedFb = await sender.handleFeedback(retryFbParams);
    expect(retriedFb.event.identity.user_id).toBeNull();
    expect(retriedFb.event.consent).toEqual({ scope: "denied" });
    expect(emitted).toHaveLength(countBeforeFbRetry + 1);
    expect(emitted.at(-1)?.identity.user_id).toBeNull();
    expect(emitted.at(-1)?.consent).toEqual({ scope: "denied" });

    // Subsequent cached fast-return also returns the redacted event.
    const cachedFb = await sender.handleFeedback(retryFbParams);
    expect(cachedFb.event.identity.user_id).toBeNull();
    expect(cachedFb.event.consent).toEqual({ scope: "denied" });

    // 4. Pending-event retry after erasure on send() redacts the delayed message_sent publication.
    failNextEvent = true;
    const pendingSendReq = {
      idempotencyKey: "pending:send:erased",
      workspaceId: ws,
      tenantKey: "commerce:prod:shop1",
      stream: "marketing" as const,
      recipientProfileId: "prof_pending_send",
      toEmail: "pending-send@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      subject: "Hello",
      html: "<p>Hi</p>",
      text: "Hi",
      unsubscribeToken: mintTokenFor(ws, "pending-send@example.com", {
        nowSec: Math.floor(t0 / 1000),
      }),
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns" as const },
    };
    await expect(sender.send(pendingSendReq)).rejects.toThrow("sink transiently down");

    await sender.recordSuppression({
      workspaceId: ws,
      email: "pending-send@example.com",
      reason: "erased_tombstone",
      source: "customers/redact",
    });

    const countBeforeSendRetry = emitted.length;
    const retriedSend = await sender.send(pendingSendReq);
    expect(retriedSend.status).toBe("sent");
    expect(emitted).toHaveLength(countBeforeSendRetry + 1);
    expect(emitted.at(-1)?.event_name).toBe("message_sent");
    expect(emitted.at(-1)?.identity.user_id).toBeNull();
    expect(emitted.at(-1)?.consent).toEqual({ scope: "denied" });
  });

  it("redacts tombstoned recipients across mismatched-recipient retries and mid-flight erasure races", async () => {
    const t0 = Date.parse("2026-12-14T22:00:00.000Z");

    // 1. Send to A -> sink fails -> tombstone A -> retry same idempotencyKey with address B.
    //    Must look up A's original HMAC (not B's) and redact A's pending event!
    {
      const suppressions = new InMemorySuppressionStore();
      const deliverability = new InMemoryTenantDeliverabilityStore({ now: () => t0 });
      deliverability.seed(ws, {
        status: "active",
        physicalPostalAddress: "100 Congress Ave, Austin TX",
      });
      const idempotencyStore = new InMemorySendIdempotencyStore();
      const emitted: CanonicalMessagingEvent[] = [];
      let failOnce = true;
      const sender = new UnifiedSenderService({
        hmacSecret: secret,
        suppressions,
        deliverability,
        marketingProvider: new CaptureMailProvider(),
        defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
        idempotencyStore,
        now: () => t0,
        onEvent: (ev) => {
          if (failOnce) {
            failOnce = false;
            throw new Error("sink down");
          }
          emitted.push(ev);
        },
      });

      const reqA = {
        idempotencyKey: "mismatch:1",
        workspaceId: ws,
        tenantKey: "commerce:prod:shop1",
        stream: "marketing" as const,
        recipientProfileId: "prof_A",
        toEmail: "alice@example.com",
        fromName: "Acme",
        fromEmail: "news@acme.example",
        subject: "Hi",
        html: "<p>Hi</p>",
        text: "Hi",
        unsubscribeToken: mintTokenFor(ws, "alice@example.com", { nowSec: Math.floor(t0 / 1000) }),
        hasMarketingConsent: true,
        metadata: { sourceApp: "campaigns" as const },
      };
      await expect(sender.send(reqA)).rejects.toThrow("sink down");
      await sender.recordSuppression({
        workspaceId: ws,
        email: "alice@example.com",
        reason: "erased_tombstone",
        source: "customers/redact",
      });
      const countBefore = emitted.length;
      const retryWithB = await sender.send({
        ...reqA,
        toEmail: "bob@example.com",
        recipientProfileId: "prof_B",
        unsubscribeToken: mintTokenFor(ws, "bob@example.com", { nowSec: Math.floor(t0 / 1000) }),
      });
      expect(retryWithB.status).toBe("sent");
      expect(emitted).toHaveLength(countBefore + 1);
      expect(emitted.at(-1)?.identity.user_id).toBeNull();
      expect(emitted.at(-1)?.consent).toEqual({ scope: "denied" });

      // Same invariant after reconcileUnknown(..., { action: "mark_sent" }) with a mismatched retry address.
      const crashingProvider: MailProviderDispatch = {
        provider: "capture",
        async sendRaw() {
          throw new Error("timeout after accept");
        },
      };
      const reconEmitted: CanonicalMessagingEvent[] = [];
      const reconStore = new InMemorySendIdempotencyStore();
      const reconSender = new UnifiedSenderService({
        hmacSecret: secret,
        suppressions,
        deliverability,
        marketingProvider: crashingProvider,
        defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
        idempotencyStore: reconStore,
        now: () => t0,
        onEvent: (ev) => {
          reconEmitted.push(ev);
        },
      });
      const reconReq = {
        ...reqA,
        idempotencyKey: "mismatch:recon",
        toEmail: "carol@example.com",
        recipientProfileId: "prof_C",
        unsubscribeToken: mintTokenFor(ws, "carol@example.com", { nowSec: Math.floor(t0 / 1000) }),
      };
      await expect(reconSender.send(reconReq)).rejects.toThrow("timeout after accept");
      expect(
        reconStore.reconcileUnknown(`${encodeURIComponent(ws)}:mismatch:recon`, {
          action: "mark_sent",
          providerMessageId: "ses_recon_c",
        }),
      ).toBe(true);
      await reconSender.recordSuppression({
        workspaceId: ws,
        email: "carol@example.com",
        reason: "erased_tombstone",
        source: "customers/redact",
      });
      const reconCountBefore = reconEmitted.length;
      await reconSender.send({
        ...reconReq,
        toEmail: "bob@example.com",
        recipientProfileId: "prof_B",
        unsubscribeToken: mintTokenFor(ws, "bob@example.com", { nowSec: Math.floor(t0 / 1000) }),
      });
      expect(reconEmitted).toHaveLength(reconCountBefore + 1);
      expect(reconEmitted.at(-1)?.identity.user_id).toBeNull();
      expect(reconEmitted.at(-1)?.consent).toEqual({ scope: "denied" });
    }

    // 2. Erasure completes while provider.sendRaw is pending -> initial publication is redacted.
    {
      const suppressions = new InMemorySuppressionStore();
      const deliverability = new InMemoryTenantDeliverabilityStore({ now: () => t0 });
      deliverability.seed(ws, {
        status: "active",
        physicalPostalAddress: "100 Congress Ave, Austin TX",
      });
      const emitted: CanonicalMessagingEvent[] = [];
      let midSendAction: (() => Promise<void>) | undefined;
      const slowProvider: MailProviderDispatch = {
        provider: "capture",
        async sendRaw() {
          await midSendAction?.();
          return { providerMessageId: "cap_mid_erasure" };
        },
      };
      const sender = new UnifiedSenderService({
        hmacSecret: secret,
        suppressions,
        deliverability,
        marketingProvider: slowProvider,
        defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
        now: () => t0,
        onEvent: (ev) => {
          emitted.push(ev);
        },
      });
      midSendAction = async () => {
        await sender.recordSuppression({
          workspaceId: ws,
          email: "mid-send@example.com",
          reason: "erased_tombstone",
          source: "customers/redact",
        });
      };
      const res = await sender.send({
        idempotencyKey: "mid-send:1",
        workspaceId: ws,
        tenantKey: "commerce:prod:shop1",
        stream: "marketing",
        recipientProfileId: "prof_mid_send",
        toEmail: "mid-send@example.com",
        fromName: "Acme",
        fromEmail: "news@acme.example",
        subject: "Hi",
        html: "<p>Hi</p>",
        text: "Hi",
        unsubscribeToken: mintTokenFor(ws, "mid-send@example.com", {
          nowSec: Math.floor(t0 / 1000),
        }),
        hasMarketingConsent: true,
        metadata: { sourceApp: "campaigns" },
      });
      expect(res.status).toBe("sent");
      const sentEv = emitted.find((e) => e.event_name === "message_sent");
      expect(sentEv).toBeDefined();
      expect(sentEv?.identity.user_id).toBeNull();
      expect(sentEv?.consent).toEqual({ scope: "denied" });
    }

    // 3. Unsubscribe succeeds (putIfMoreSevere -> true), then concurrent erasure lands before event build.
    {
      const inner = new InMemorySuppressionStore();
      let preWriteGetCalls = 0;
      let getCalls = 0;
      const racingStore: SuppressionStore = {
        async get(workspaceId, hash) {
          getCalls += 1;
          return inner.get(workspaceId, hash);
        },
        async putIfMoreSevere(record) {
          preWriteGetCalls += getCalls;
          const ok = await inner.putIfMoreSevere(record);
          if (record.reason === "unsubscribe") {
            // Simulate concurrent erasure landing right after unsubscribe's write succeeded.
            await inner.putIfMoreSevere({
              ...record,
              reason: "erased_tombstone",
              source: "customers/redact",
            });
          }
          return ok;
        },
      };
      const sender = new UnifiedSenderService({
        hmacSecret: secret,
        suppressions: racingStore,
        deliverability: new InMemoryTenantDeliverabilityStore({ now: () => t0 }),
        marketingProvider: new CaptureMailProvider(),
        now: () => t0,
      });
      const unsubEv = await sender.recordSuppression({
        workspaceId: ws,
        email: "unsub-race@example.com",
        reason: "unsubscribe",
        source: "rfc8058_one_click",
        profileId: "prof_unsub_race",
      });
      expect(preWriteGetCalls).toBe(0);
      expect(unsubEv.identity.user_id).toBeNull();
      expect(unsubEv.consent).toEqual({ scope: "denied" });
    }

    // 4. Erasure lands while handleFeedback awaits deliverability.recordComplaint / getStats.
    {
      const suppressions = new InMemorySuppressionStore();
      const baseDeliv = new InMemoryTenantDeliverabilityStore({ now: () => t0 });
      baseDeliv.seed(ws, {
        status: "active",
        physicalPostalAddress: "100 Congress Ave, Austin TX",
        sent24h: 1000,
      });
      let onDeliverabilityWait: (() => Promise<void>) | undefined;
      const racingDeliv: TenantDeliverabilityStore = {
        async getStats(workspaceId) {
          await onDeliverabilityWait?.();
          return baseDeliv.getStats(workspaceId);
        },
        recordSent: (id, evId, atMs) => baseDeliv.recordSent(id, evId, atMs),
        async recordComplaint(workspaceId, evId, atMs) {
          await onDeliverabilityWait?.();
          return baseDeliv.recordComplaint(workspaceId, evId, atMs);
        },
        recordHardBounce: (id, evId, atMs) => baseDeliv.recordHardBounce(id, evId, atMs),
      };
      const sender = new UnifiedSenderService({
        hmacSecret: secret,
        suppressions,
        deliverability: racingDeliv,
        marketingProvider: new CaptureMailProvider(),
        now: () => t0,
      });

      onDeliverabilityWait = async () => {
        onDeliverabilityWait = undefined;
        await sender.recordSuppression({
          workspaceId: ws,
          email: "fb-complaint-race@example.com",
          reason: "erased_tombstone",
          source: "customers/redact",
        });
      };
      const complaintRes = await sender.handleFeedback({
        workspaceId: ws,
        email: "fb-complaint-race@example.com",
        kind: "complaint",
        provider: "ses",
        providerMessageId: "ses_fb_race_c",
        profileId: "prof_fb_race_c",
      });
      expect(complaintRes.event.identity.user_id).toBeNull();
      expect(complaintRes.event.consent).toEqual({ scope: "denied" });

      onDeliverabilityWait = async () => {
        onDeliverabilityWait = undefined;
        await sender.recordSuppression({
          workspaceId: ws,
          email: "fb-delivery-race@example.com",
          reason: "erased_tombstone",
          source: "customers/redact",
        });
      };
      const deliveryRes = await sender.handleFeedback({
        workspaceId: ws,
        email: "fb-delivery-race@example.com",
        kind: "delivery",
        provider: "ses",
        providerMessageId: "ses_fb_race_d",
        profileId: "prof_fb_race_d",
        consentScope: "marketing",
      });
      expect(deliveryRes.event.identity.user_id).toBeNull();
      expect(deliveryRes.event.consent).toEqual({ scope: "denied" });
    }

    // 5. Transient suppression-store read outage after sendRaw acceptance MUST NOT leave the send
    //    stuck in dispatching/unknown; recordResult commits first and retry publishes cleanly once.
    {
      const inner = new InMemorySuppressionStore();
      let getCount = 0;
      let failPostSendRead = true;
      const flakySuppressionStore: SuppressionStore = {
        async get(workspaceId, hash) {
          getCount += 1;
          // 1st get is checkMailability before sendRaw; 2nd get is the post-accept tombstone check.
          if (getCount === 2 && failPostSendRead) {
            failPostSendRead = false;
            throw new Error("suppression store transiently unavailable");
          }
          return inner.get(workspaceId, hash);
        },
        putIfMoreSevere: (record) => inner.putIfMoreSevere(record),
      };
      const deliverability = new InMemoryTenantDeliverabilityStore({ now: () => t0 });
      deliverability.seed(ws, {
        status: "active",
        physicalPostalAddress: "100 Congress Ave, Austin TX",
      });
      const provider = new CaptureMailProvider();
      const emitted: CanonicalMessagingEvent[] = [];
      const sender = new UnifiedSenderService({
        hmacSecret: secret,
        suppressions: flakySuppressionStore,
        deliverability,
        marketingProvider: provider,
        defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
        now: () => t0,
        onEvent: (ev) => {
          emitted.push(ev);
        },
      });
      const req = {
        idempotencyKey: "post-accept-flaky-read:1",
        workspaceId: ws,
        tenantKey: "commerce:prod:shop1",
        stream: "marketing" as const,
        recipientProfileId: "prof_flaky_read",
        toEmail: "flaky-read@example.com",
        fromName: "Acme",
        fromEmail: "news@acme.example",
        subject: "Hi",
        html: "<p>Hi</p>",
        text: "Hi",
        unsubscribeToken: mintTokenFor(ws, "flaky-read@example.com", {
          nowSec: Math.floor(t0 / 1000),
        }),
        hasMarketingConsent: true,
        metadata: { sourceApp: "campaigns" as const },
      };

      await expect(sender.send(req)).rejects.toThrow("suppression store transiently unavailable");
      expect(provider.sent).toHaveLength(1);
      expect(emitted).toHaveLength(0);

      // Retry MUST recover cleanly as "sent" (not "unknown"), without re-sending, and publish once.
      const recovered = await sender.send(req);
      expect(recovered.status).toBe("sent");
      expect(recovered.providerMessageId).toBe(provider.sent[0]?.providerMessageId);
      expect(provider.sent).toHaveLength(1);
      expect(emitted).toHaveLength(1);
      expect(emitted[0]?.consent).toEqual({ scope: "marketing" });
      expect((await deliverability.getStats(ws)).sent24h).toBe(1);
    }
  });
});

import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  ActiveDispatchInFlightError,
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
  CanonicalMessagingEvent,
  MailProviderBatchItemResult,
  MailProviderDispatch,
  MailProviderSendPayload,
  SendBatchItemOutcome,
  SendDispatchClaim,
  SendDispatchIntent,
  SendEmailRequest,
  SendIdempotencyBatchContext,
  SendIdempotencyResultEntry,
  SendIdempotencyStore,
  SenderPort,
  SuppressionRecord,
  SuppressionStore,
  TenantDeliverabilityStore,
} from "../src/index.ts";

const secret = "workspace-hmac-secret-at-least-32-chars";
const ws = "11111111-1111-4111-8111-111111111111";
const ws2 = "22222222-2222-4222-8222-222222222222";
const wsPaused = "33333333-3333-4333-8333-333333333333";
const wsNoAddr = "44444444-4444-4444-8444-444444444444";
const NOW_MS = 1_800_000_000_000;
const POSTAL = "100 Congress Ave, Austin TX";
const UNSUB_BASE = "https://unsub.example.test";

type Profile = "batch" | "mixed" | "legacy";

const rejection = (email: string): Error => new Error(`provider rejected ${email}`);

const payloadTo = (to: string): MailProviderSendPayload => ({
  workspaceId: ws,
  tenantKey: "tenant-a",
  toEmail: to,
  fromName: "Shop",
  fromEmail: "news@shop.example.test",
  subject: `s-${to}`,
  html: "<p/>",
  text: "",
  headers: { "X-A": to },
  idempotencyKey: `key-${to}`,
});

const tokenFor = (workspaceId: string, email: string, nowSec = NOW_MS / 1000): string =>
  mintUnsubscribeToken(
    { workspaceId, emailHmac: deriveWorkspaceEmailHmac(secret, workspaceId, email), nowSec },
    deriveWorkspaceHmacKey(secret, workspaceId),
  );

const scoped = (workspaceId: string, key: string): string =>
  `${encodeURIComponent(workspaceId)}:${key}`;

function mkt(name: string, over: Partial<SendEmailRequest> = {}): SendEmailRequest {
  const workspaceId = over.workspaceId ?? ws;
  const toEmail = over.toEmail ?? `${name}@example.test`;
  return {
    idempotencyKey: `k-${name}`,
    workspaceId,
    tenantKey: "tenant-a",
    stream: "marketing",
    recipientProfileId: `prof-${name}`,
    toEmail,
    fromName: "Shop",
    fromEmail: "news@shop.example.test",
    subject: `Hello ${name}`,
    html: "<p>hi</p>",
    text: "hi",
    hasMarketingConsent: true,
    unsubscribeToken: tokenFor(workspaceId, toEmail),
    metadata: { sourceApp: "campaigns", campaignId: "cmp-1" },
    ...over,
  };
}

function tx(name: string, over: Partial<SendEmailRequest> = {}): SendEmailRequest {
  return {
    idempotencyKey: `k-${name}`,
    workspaceId: ws,
    tenantKey: "tenant-a",
    stream: "transactional",
    recipientProfileId: `prof-${name}`,
    toEmail: `${name}@example.test`,
    fromName: "Shop",
    fromEmail: "orders@shop.example.test",
    subject: `Order ${name}`,
    html: "<p>order</p>",
    text: "order",
    metadata: { sourceApp: "campaigns" },
    ...over,
  };
}

function withoutToken(req: SendEmailRequest): SendEmailRequest {
  const copy: { -readonly [K in keyof SendEmailRequest]?: SendEmailRequest[K] } = { ...req };
  delete copy.unsubscribeToken;
  return copy as SendEmailRequest;
}

interface HarnessOptions {
  readonly profile: Profile;
  readonly failEmails?: readonly string[];
  readonly sharedProvider?: boolean;
  /** Runs inside every provider call, before the provider accepts the payloads. */
  readonly onDispatch?: (payloads: readonly MailProviderSendPayload[]) => void | Promise<void>;
  /** Replaces the provider's batch result (only for the `batch` profile). */
  readonly providerBatchOverride?: (
    payloads: readonly MailProviderSendPayload[],
  ) => Promise<readonly MailProviderBatchItemResult[]>;
  /** Wraps `markDispatchStartedBatch` to simulate a SQL store's atomic guards. */
  readonly claimHook?: (
    intents: readonly SendDispatchIntent[],
    delegate: (
      intents: readonly SendDispatchIntent[],
    ) => Promise<ReadonlyMap<string, SendDispatchClaim>>,
  ) => Promise<ReadonlyMap<string, SendDispatchClaim>>;
  readonly failEventSink?: () => boolean;
  readonly failRecordSent?: () => boolean;
  /** Wraps `getMany` (batch profile) to gate or fail one lookup. */
  readonly getManyHook?: (
    workspaceId: string,
    delegate: () => Promise<ReadonlyMap<string, SuppressionRecord>>,
  ) => Promise<ReadonlyMap<string, SuppressionRecord>>;
  /** Wraps `get` to fail one lookup. */
  readonly getHook?: (
    workspaceId: string,
    hash: string,
    delegate: () => Promise<SuppressionRecord | null>,
  ) => Promise<SuppressionRecord | null>;
  /** Adds `recordDispatchOutcomesBatch` to the batch context. */
  readonly flatOutcomes?: boolean;
}

function buildHarness(opts: HarnessOptions) {
  const batch = opts.profile === "batch";
  const batchIdempotency = opts.profile !== "legacy";
  const calls = new Map<string, number>();
  const count = (name: string): void => {
    calls.set(name, (calls.get(name) ?? 0) + 1);
  };
  const args: Record<string, unknown[][]> = {};
  const logArgs = (name: string, ...values: unknown[]): void => {
    (args[name] ??= []).push(values);
  };
  const fail = new Set(opts.failEmails ?? []);

  const suppressionsImpl = new InMemorySuppressionStore();
  const deliverabilityImpl = new InMemoryTenantDeliverabilityStore({ now: () => NOW_MS });
  deliverabilityImpl.seed(ws, { status: "active", physicalPostalAddress: POSTAL });
  deliverabilityImpl.seed(ws2, { status: "active", physicalPostalAddress: POSTAL });
  deliverabilityImpl.seed(wsPaused, {
    status: "paused_complaint_rate",
    physicalPostalAddress: POSTAL,
  });
  deliverabilityImpl.seed(wsNoAddr, { status: "active" });
  const idempotencyImpl = new InMemorySendIdempotencyStore();
  const marketingCapture = new CaptureMailProvider();
  const transactionalCapture = opts.sharedProvider ? marketingCapture : new CaptureMailProvider();

  const suppressions: SuppressionStore = {
    get: (workspaceId, hash) => {
      count("suppressions.get");
      const delegate = () => suppressionsImpl.get(workspaceId, hash);
      return opts.getHook ? opts.getHook(workspaceId, hash, delegate) : delegate();
    },
    putIfMoreSevere: (record) => suppressionsImpl.putIfMoreSevere(record),
    ...(batch
      ? {
          getMany: (workspaceId: string, hashes: readonly string[]) => {
            count("suppressions.getMany");
            logArgs("suppressions.getMany", workspaceId, hashes.length);
            const delegate = () => suppressionsImpl.getMany(workspaceId, hashes);
            return opts.getManyHook ? opts.getManyHook(workspaceId, delegate) : delegate();
          },
        }
      : {}),
  };

  const deliverability: TenantDeliverabilityStore = {
    getStats: (workspaceId) => {
      count("deliverability.getStats");
      return deliverabilityImpl.getStats(workspaceId);
    },
    recordSent: async (workspaceId, eventId, occurredAtMs) => {
      count("deliverability.recordSent");
      if (opts.failRecordSent?.()) throw new Error("recordSent unavailable");
      return deliverabilityImpl.recordSent(workspaceId, eventId, occurredAtMs);
    },
    recordComplaint: (workspaceId, eventId, occurredAtMs) =>
      deliverabilityImpl.recordComplaint(workspaceId, eventId, occurredAtMs),
    recordHardBounce: (workspaceId, eventId, occurredAtMs) =>
      deliverabilityImpl.recordHardBounce(workspaceId, eventId, occurredAtMs),
    ...(batch
      ? {
          recordSentMany: async (
            workspaceId: string,
            entries: readonly { readonly eventId?: string; readonly occurredAtMs?: number }[],
          ) => {
            count("deliverability.recordSentMany");
            logArgs("deliverability.recordSentMany", workspaceId, entries.length);
            if (opts.failRecordSent?.()) throw new Error("recordSentMany unavailable");
            return deliverabilityImpl.recordSentMany(workspaceId, entries);
          },
        }
      : {}),
  };

  const countedContext = (ctx: SendIdempotencyBatchContext): SendIdempotencyBatchContext => {
    const delegate = (forwarded: readonly SendDispatchIntent[]) =>
      ctx.markDispatchStartedBatch(forwarded);
    return {
      existing: ctx.existing,
      busy: ctx.busy,
      markDispatchStartedBatch: (intents) => {
        count("idempotency.markDispatchStartedBatch");
        return opts.claimHook ? opts.claimHook(intents, delegate) : delegate(intents);
      },
      markDispatchUnknownBatch: (keys) => {
        count("idempotency.markDispatchUnknownBatch");
        return ctx.markDispatchUnknownBatch(keys);
      },
      recordResultBatch: (entries) => {
        count("idempotency.recordResultBatch");
        return ctx.recordResultBatch(entries);
      },
      ...(opts.flatOutcomes
        ? {
            recordDispatchOutcomesBatch: async ({
              unknownKeys,
              results,
            }: {
              readonly unknownKeys: readonly string[];
              readonly results: readonly SendIdempotencyResultEntry[];
            }) => {
              count("idempotency.recordDispatchOutcomesBatch");
              logArgs(
                "idempotency.recordDispatchOutcomesBatch",
                unknownKeys,
                results.map(({ scopedKey }) => scopedKey),
              );
              await ctx.markDispatchUnknownBatch(unknownKeys);
              await ctx.recordResultBatch(results);
            },
          }
        : {}),
      markBookkeepingBatch: (entries) => {
        count("idempotency.markBookkeepingBatch");
        logArgs("idempotency.markBookkeepingBatch", entries);
        return ctx.markBookkeepingBatch(entries);
      },
    };
  };

  const idempotencyStore: SendIdempotencyStore = {
    runOnce: (scopedKey, run) => {
      count("idempotency.runOnce");
      return idempotencyImpl.runOnce(scopedKey, run);
    },
    ...(batchIdempotency
      ? {
          runBatch<T>(
            scopedKeys: readonly string[],
            run: (ctx: SendIdempotencyBatchContext) => Promise<T>,
          ): Promise<T> {
            count("idempotency.runBatch");
            return idempotencyImpl.runBatch(scopedKeys, (ctx) => run(countedContext(ctx)));
          },
        }
      : {}),
  };

  const makeProvider = (capture: CaptureMailProvider, label: string): MailProviderDispatch => ({
    provider: "capture",
    sendRaw: async (payload) => {
      count(`${label}.sendRaw`);
      await opts.onDispatch?.([payload]);
      if (fail.has(payload.toEmail)) throw rejection(payload.toEmail);
      return capture.sendRaw(payload);
    },
    ...(batch
      ? {
          sendBatch: async (payloads: readonly MailProviderSendPayload[]) => {
            count(`${label}.sendBatch`);
            logArgs(
              `${label}.sendBatch`,
              payloads.map((p) => p.toEmail),
            );
            await opts.onDispatch?.(payloads);
            if (opts.providerBatchOverride) return opts.providerBatchOverride(payloads);
            const accepted = payloads.filter((p) => !fail.has(p.toEmail));
            const receipts = await capture.sendBatch(accepted);
            let next = 0;
            return payloads.map((p): MailProviderBatchItemResult => {
              if (fail.has(p.toEmail)) return { ok: false, error: rejection(p.toEmail) };
              const receipt = receipts[next++];
              if (!receipt) throw new Error("capture receipt missing");
              return receipt;
            });
          },
        }
      : {}),
  });
  const marketingProvider = makeProvider(marketingCapture, "marketing");
  const transactionalProvider = opts.sharedProvider
    ? marketingProvider
    : makeProvider(transactionalCapture, "transactional");

  const events: CanonicalMessagingEvent[] = [];
  const sink = batch
    ? {
        onEventBatch: async (batchEvents: readonly CanonicalMessagingEvent[]) => {
          count("onEventBatch");
          logArgs("onEventBatch", batchEvents.length);
          if (opts.failEventSink?.()) throw new Error("event sink unavailable");
          events.push(...batchEvents);
        },
      }
    : {
        onEvent: async (event: CanonicalMessagingEvent) => {
          count("onEvent");
          if (opts.failEventSink?.()) throw new Error("event sink unavailable");
          events.push(event);
        },
      };

  const sender = new UnifiedSenderService({
    hmacSecret: secret,
    suppressions,
    deliverability,
    marketingProvider,
    transactionalProvider,
    defaultUnsubscribeBaseUrl: UNSUB_BASE,
    idempotencyStore,
    now: () => NOW_MS,
    ...sink,
  });

  const allSent = () =>
    opts.sharedProvider
      ? marketingCapture.sent
      : [...marketingCapture.sent, ...transactionalCapture.sent];

  return {
    sender,
    calls,
    args,
    events,
    suppressionsImpl,
    deliverabilityImpl,
    idempotencyImpl,
    marketingCapture,
    transactionalCapture,
    allSent,
    resetCalls: () => {
      calls.clear();
      for (const key of Object.keys(args)) delete args[key];
    },
    callCounts: () => Object.fromEntries([...calls].toSorted(([a], [b]) => a.localeCompare(b))),
    suppress: (
      workspaceId: string,
      email: string,
      reason: "unsubscribe" | "hard_bounce" | "erased_tombstone",
    ) => sender.recordSuppression({ workspaceId, email, reason, source: "test", profileId: "p" }),
  };
}

type Harness = ReturnType<typeof buildHarness>;

const settle = (promise: Promise<SendBatchItemOutcomeResult>): Promise<SendBatchItemOutcome> =>
  promise.then(
    (result): SendBatchItemOutcome => ({ ok: true, result }),
    (error: unknown): SendBatchItemOutcome => ({ ok: false, error }),
  );
type SendBatchItemOutcomeResult = Extract<SendBatchItemOutcome, { ok: true }>["result"];

function normalizeOutcome(outcome: SendBatchItemOutcome | undefined) {
  if (!outcome) return "missing";
  if (!outcome.ok) {
    return {
      ok: false,
      error: outcome.error instanceof Error ? outcome.error.message : outcome.error,
    };
  }
  const { deliveryId: _deliveryId, providerMessageId, ...rest } = outcome.result;
  return { ...rest, hasProviderMessageId: providerMessageId !== undefined };
}

function statusOf(outcome: SendBatchItemOutcome | undefined): string {
  if (!outcome) return "missing";
  if (!outcome.ok) return "error";
  const { status, suppressReason } = outcome.result;
  return suppressReason ? `${status}:${suppressReason}` : status;
}

function resultOf(outcome: SendBatchItemOutcome | undefined): SendBatchItemOutcomeResult {
  if (!outcome?.ok) throw new Error(`expected ok outcome, got ${JSON.stringify(outcome)}`);
  return outcome.result;
}

function normalizeEvents(events: readonly CanonicalMessagingEvent[]) {
  return events
    .map((event) => ({
      event_name: event.event_name,
      tenant_id: event.tenant_id,
      user_id: event.identity.user_id,
      consent: event.consent?.scope ?? null,
      pool: event.properties["reputation_pool"],
      campaign: event.properties["campaign_id"] ?? null,
    }))
    .toSorted((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
}

function normalizeSent(h: Harness) {
  return h
    .allSent()
    .map((s) => ({ to: s.toEmail, key: s.idempotencyKey, subject: s.subject, headers: s.headers }))
    .toSorted((a, b) => a.key.localeCompare(b.key));
}

async function sentCount(h: Harness, workspaceId: string): Promise<number> {
  return (await h.deliverabilityImpl.getStats(workspaceId)).sent24h;
}

/** Mixed batch covering every result status, both streams, two workspaces and a duplicate key. */
function parityRequests(): SendEmailRequest[] {
  return [
    mkt("a"),
    tx("b"),
    mkt("c"),
    tx("d"),
    tx("c2"),
    mkt("e", { hasMarketingConsent: false }),
    mkt("f", { workspaceId: wsPaused }),
    mkt("g", { workspaceId: wsNoAddr }),
    withoutToken(mkt("h")),
    mkt("i", { unsubscribeToken: tokenFor(ws, "someone-else@example.test") }),
    mkt("j", { unsubscribeBaseUrl: "http://insecure.example.test" }),
    mkt("fail"),
    mkt("a"),
    mkt("w2", { workspaceId: ws2 }),
    tx("s", { stream: "support" }),
    mkt("r", { stream: "reviews_request", metadata: { sourceApp: "reviews" } }),
  ];
}

const PARITY_FIRST_ROUND = [
  "sent",
  "sent",
  "suppressed:unsubscribe",
  "suppressed:hard_bounce",
  "sent",
  "suppressed:missing_consent",
  "paused_deliverability",
  "suppressed:missing_postal_address",
  "rejected:missing_unsubscribe_token",
  "rejected:invalid_unsubscribe_token",
  "rejected:missing_unsubscribe_url",
  "error",
  "sent",
  "sent",
  "sent",
  "sent",
];

const PARITY_SECOND_ROUND = PARITY_FIRST_ROUND.map((status) =>
  status === "error" ? "unknown" : status,
);

async function seedParitySuppressions(h: Harness): Promise<void> {
  await h.suppress(ws, "c@example.test", "unsubscribe");
  await h.suppress(ws, "c2@example.test", "unsubscribe");
  await h.suppress(ws, "d@example.test", "hard_bounce");
}

describe("UnifiedSenderService.sendBatch", () => {
  it("returns [] for an empty batch without touching any store, provider, or sink", async () => {
    for (const profile of ["batch", "mixed", "legacy"] as const) {
      const h = buildHarness({ profile });
      await expect(h.sender.sendBatch([])).resolves.toEqual([]);
      expect(h.callCounts()).toEqual({});
    }
  });

  it.each(["batch", "mixed", "legacy"] as const)(
    "matches concurrent send() for every result status, input order, and replay (%s capabilities)",
    async (profile) => {
      const viaSend = buildHarness({ profile, failEmails: ["fail@example.test"] });
      const viaBatch = buildHarness({ profile, failEmails: ["fail@example.test"] });
      await seedParitySuppressions(viaSend);
      await seedParitySuppressions(viaBatch);
      const requests = parityRequests();

      for (const round of [PARITY_FIRST_ROUND, PARITY_SECOND_ROUND]) {
        const sendOutcomes = await Promise.all(
          requests.map((req) => settle(viaSend.sender.send(req))),
        );
        const batchOutcomes = await viaBatch.sender.sendBatch(requests);

        expect(batchOutcomes).toHaveLength(requests.length);
        expect(batchOutcomes.map(statusOf)).toEqual(round);
        expect(sendOutcomes.map(statusOf)).toEqual(round);
        expect(batchOutcomes.map(normalizeOutcome)).toEqual(sendOutcomes.map(normalizeOutcome));
        // Duplicate key in one batch: one dispatch, one shared result.
        expect(resultOf(batchOutcomes[12])).toEqual(resultOf(batchOutcomes[0]));
      }

      expect(normalizeSent(viaBatch)).toEqual(normalizeSent(viaSend));
      expect(viaBatch.allSent()).toHaveLength(6);
      expect(normalizeEvents(viaBatch.events)).toEqual(normalizeEvents(viaSend.events));
      for (const workspaceId of [ws, ws2, wsPaused, wsNoAddr]) {
        expect(await sentCount(viaBatch, workspaceId)).toBe(await sentCount(viaSend, workspaceId));
      }
      // Marketing provider pool only: a, w2, r. Transactional (separate provider) does not count.
      expect(await sentCount(viaBatch, ws)).toBe(2);
      expect(await sentCount(viaBatch, ws2)).toBe(1);
    },
  );

  it("dispatches a duplicate idempotency key once per batch and shares the first occurrence's outcome", async () => {
    const h = buildHarness({ profile: "batch" });
    const outcomes = await h.sender.sendBatch([
      mkt("dup"),
      mkt("other"),
      mkt("dup", { subject: "second copy" }),
      mkt("dup", { subject: "third copy" }),
    ]);
    expect(outcomes.map(statusOf)).toEqual(["sent", "sent", "sent", "sent"]);
    expect(resultOf(outcomes[2])).toEqual(resultOf(outcomes[0]));
    expect(resultOf(outcomes[3])).toEqual(resultOf(outcomes[0]));
    expect(h.marketingCapture.sent.map((s) => s.subject).toSorted()).toEqual([
      "Hello dup",
      "Hello other",
    ]);
    expect(h.events).toHaveLength(2);
    expect(await sentCount(h, ws)).toBe(2);
  });

  it("isolates overlapping concurrent sendBatch calls with single-flight ownership", async () => {
    let releaseGate!: () => void;
    const gate = new Promise<void>((resolve) => {
      releaseGate = resolve;
    });
    let reachedProvider!: () => void;
    const providerReached = new Promise<void>((resolve) => {
      reachedProvider = resolve;
    });
    let firstDispatch = true;
    const h = buildHarness({
      profile: "batch",
      onDispatch: async () => {
        if (!firstDispatch) return;
        firstDispatch = false;
        reachedProvider();
        await gate;
      },
    });

    const first = h.sender.sendBatch([mkt("one"), mkt("two")]);
    await providerReached;
    const second = h.sender.sendBatch([mkt("two"), mkt("three")]);
    const joinedSend = h.sender.send(mkt("one"));
    expect(() =>
      h.idempotencyImpl.reconcileUnknown(scoped(ws, "k-one"), { action: "allow_retry" }),
    ).toThrow(ActiveDispatchInFlightError);

    const secondOutcomes = await second;
    expect(statusOf(secondOutcomes[1])).toBe("sent");
    expect(secondOutcomes[0]?.ok).toBe(false);
    expect(secondOutcomes[0]?.ok === false && secondOutcomes[0].error).toBeInstanceOf(
      ActiveDispatchInFlightError,
    );

    releaseGate();
    const firstOutcomes = await first;
    expect(firstOutcomes.map(statusOf)).toEqual(["sent", "sent"]);
    await expect(joinedSend).resolves.toEqual(resultOf(firstOutcomes[0]));

    const retry = await h.sender.sendBatch([mkt("two")]);
    expect(resultOf(retry[0])).toEqual(resultOf(firstOutcomes[1]));
    expect(h.marketingCapture.sent.map((s) => s.toEmail).toSorted()).toEqual([
      "one@example.test",
      "three@example.test",
      "two@example.test",
    ]);
  });

  it("joins overlapping keys through send() single-flight when the store lacks runBatch", async () => {
    const h = buildHarness({ profile: "legacy" });
    const [a, b] = await Promise.all([
      h.sender.sendBatch([mkt("one"), mkt("two")]),
      h.sender.sendBatch([mkt("two"), mkt("three")]),
    ]);
    expect(resultOf(a[1])).toEqual(resultOf(b[0]));
    expect(h.marketingCapture.sent).toHaveLength(3);
  });

  it("routes marketing and transactional items to their own providers and deliverability pools", async () => {
    const separate = buildHarness({ profile: "batch" });
    const outcomes = await separate.sender.sendBatch([
      mkt("m1"),
      tx("t1"),
      mkt("m2"),
      tx("t2", { stream: "support" }),
    ]);
    expect(outcomes.map(statusOf)).toEqual(["sent", "sent", "sent", "sent"]);
    expect(separate.args["marketing.sendBatch"]).toEqual([
      [["m1@example.test", "m2@example.test"]],
    ]);
    expect(separate.args["transactional.sendBatch"]).toEqual([
      [["t1@example.test", "t2@example.test"]],
    ]);
    expect(await sentCount(separate, ws)).toBe(2);
    expect(
      separate.events
        .map((e) => [e.identity.user_id, e.properties["reputation_pool"], e.consent?.scope])
        .toSorted(),
    ).toEqual([
      ["prof-m1", "marketing", "marketing"],
      ["prof-m2", "marketing", "marketing"],
      ["prof-t1", "transactional", undefined],
      ["prof-t2", "transactional", undefined],
    ]);

    const shared = buildHarness({ profile: "batch", sharedProvider: true });
    await shared.sender.sendBatch([mkt("m1"), tx("t1"), mkt("m2"), tx("t2")]);
    expect(shared.calls.get("marketing.sendBatch")).toBe(1);
    expect(await sentCount(shared, ws)).toBe(4);
    expect(new Set(shared.events.map((e) => e.properties["reputation_pool"]))).toEqual(
      new Set(["marketing"]),
    );
  });

  it("applies RFC 8058 headers and unsubscribe token checks per item without finalizing rejections", async () => {
    const h = buildHarness({ profile: "batch" });
    const expiredToken = tokenFor(ws, "expired@example.test", NOW_MS / 1000 - 100 * 86_400);
    const requests = [
      mkt("hdr", {
        headers: {
          "list-unsubscribe": "<mailto:spoof@example.test>",
          "LIST-UNSUBSCRIBE-POST": "spoof",
          "X-Campaign": "cmp-1",
        },
      }),
      tx("txh", { headers: { "List-Unsubscribe": "<mailto:keep@example.test>" } }),
      mkt("expired", { unsubscribeToken: expiredToken }),
      mkt("otherws", { unsubscribeToken: tokenFor(ws2, "otherws@example.test") }),
      mkt("badurl", { unsubscribeBaseUrl: "https://unsub.invalid" }),
      mkt("query", { unsubscribeBaseUrl: "https://unsub.example.test/u?x=1" }),
      withoutToken(mkt("notoken")),
    ];
    const outcomes = await h.sender.sendBatch(requests);
    expect(outcomes.map(statusOf)).toEqual([
      "sent",
      "sent",
      "rejected:invalid_unsubscribe_token",
      "rejected:invalid_unsubscribe_token",
      "rejected:missing_unsubscribe_url",
      "rejected:missing_unsubscribe_url",
      "rejected:missing_unsubscribe_token",
    ]);
    const hdrToken = requests[0]?.unsubscribeToken ?? "";
    expect(h.marketingCapture.sent[0]?.headers).toEqual({
      "X-Campaign": "cmp-1",
      "List-Unsubscribe": `<${UNSUB_BASE}/one-click?token=${encodeURIComponent(hdrToken)}>`,
      "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
    });
    expect(h.transactionalCapture.sent[0]?.headers).toEqual({
      "List-Unsubscribe": "<mailto:keep@example.test>",
    });

    const fixed = await h.sender.sendBatch([
      mkt("expired"),
      mkt("otherws"),
      mkt("badurl"),
      mkt("query"),
      mkt("notoken"),
    ]);
    expect(fixed.map(statusOf)).toEqual(["sent", "sent", "sent", "sent", "sent"]);
  });

  it("never finalizes paused_deliverability or missing_postal_address so the same keys send once fixed", async () => {
    const h = buildHarness({ profile: "batch" });
    const requests = [mkt("p", { workspaceId: wsPaused }), mkt("n", { workspaceId: wsNoAddr })];
    const blocked = await h.sender.sendBatch(requests);
    expect(blocked.map(statusOf)).toEqual([
      "paused_deliverability",
      "suppressed:missing_postal_address",
    ]);
    expect(h.calls.get("idempotency.recordResultBatch")).toBeUndefined();

    h.deliverabilityImpl.seed(wsPaused, { status: "active", physicalPostalAddress: POSTAL });
    h.deliverabilityImpl.seed(wsNoAddr, { status: "active", physicalPostalAddress: POSTAL });
    const retried = await h.sender.sendBatch(requests);
    expect(retried.map(statusOf)).toEqual(["sent", "sent"]);
    expect(h.marketingCapture.sent).toHaveLength(2);
  });

  it.each(["batch", "mixed"] as const)(
    "isolates a partial provider failure as unknown, keeps siblings sent, and recovers via reconcileUnknown (%s provider)",
    async (profile) => {
      const h = buildHarness({ profile, failEmails: ["r3@example.test"] });
      const requests = [mkt("r1"), mkt("r2"), mkt("r3"), mkt("r4")];
      const first = await h.sender.sendBatch(requests);
      expect(first.map(statusOf)).toEqual(["sent", "sent", "error", "sent"]);
      expect(first[2]?.ok === false && (first[2].error as Error).message).toBe(
        "provider rejected r3@example.test",
      );
      expect(await sentCount(h, ws)).toBe(3);
      expect(h.events.map((e) => e.identity.user_id).toSorted()).toEqual([
        "prof-r1",
        "prof-r2",
        "prof-r4",
      ]);
      const providerCalls = profile === "batch" ? "marketing.sendBatch" : "marketing.sendRaw";
      const callsAfterFirst = h.calls.get(providerCalls);

      const retry = await h.sender.sendBatch(requests);
      expect(retry.map(statusOf)).toEqual(["sent", "sent", "unknown", "sent"]);
      for (const i of [0, 1, 3]) expect(resultOf(retry[i])).toEqual(resultOf(first[i]));
      expect(h.calls.get(providerCalls)).toBe(callsAfterFirst);
      expect(h.marketingCapture.sent).toHaveLength(3);

      expect(
        h.idempotencyImpl.reconcileUnknown(scoped(ws, "k-r3"), {
          action: "mark_sent",
          providerMessageId: "confirmed-r3",
        }),
      ).toBe(true);
      const reconciled = await h.sender.sendBatch(requests);
      expect(resultOf(reconciled[2])).toMatchObject({
        ok: true,
        status: "sent",
        providerMessageId: "confirmed-r3",
      });
      expect(h.calls.get(providerCalls)).toBe(callsAfterFirst);
      expect(await sentCount(h, ws)).toBe(4);
      const r3Event = h.events.find((e) => e.identity.user_id === "prof-r3");
      expect(r3Event?.properties["message_id"]).toBe("confirmed-r3");
      expect(h.events).toHaveLength(4);
    },
  );

  it("marks every item unknown when provider.sendBatch throws or returns a mismatched result count", async () => {
    for (const override of [
      async (): Promise<readonly MailProviderBatchItemResult[]> => {
        throw new Error("batch transport reset");
      },
      async (
        payloads: readonly MailProviderSendPayload[],
      ): Promise<readonly MailProviderBatchItemResult[]> =>
        payloads.slice(1).map(() => ({ ok: true, providerMessageId: "lost" })),
    ]) {
      const h = buildHarness({ profile: "batch", providerBatchOverride: override });
      const requests = [mkt("x1"), mkt("x2"), mkt("x3")];
      const first = await h.sender.sendBatch(requests);
      expect(first.map(statusOf)).toEqual(["error", "error", "error"]);
      expect(h.calls.get("idempotency.markDispatchUnknownBatch")).toBe(1);
      const retry = await h.sender.sendBatch(requests);
      expect(retry.map(statusOf)).toEqual(["unknown", "unknown", "unknown"]);
      expect(h.calls.get("marketing.sendBatch")).toBe(1);
      expect(h.events).toHaveLength(0);
      expect(await sentCount(h, ws)).toBe(0);
    }
  });

  it.each(["batch", "mixed"] as const)(
    "redacts the event of a recipient tombstoned after provider acceptance (%s sink)",
    async (profile) => {
      let h: Harness | undefined;
      h = buildHarness({
        profile,
        onDispatch: async (payloads) => {
          if (payloads.some((p) => p.toEmail === "t2@example.test")) {
            await h?.suppress(ws, "t2@example.test", "erased_tombstone");
          }
        },
      });
      const outcomes = await h.sender.sendBatch([mkt("t1"), mkt("t2"), mkt("t3")]);
      expect(outcomes.map(statusOf)).toEqual(["sent", "sent", "sent"]);
      const sent = h.events.filter((e) => e.event_name === "message_sent");
      expect(sent).toHaveLength(3);
      const byDelivery = new Map(sent.map((e) => [e.properties["delivery_id"], e]));
      const t2 = byDelivery.get(resultOf(outcomes[1]).deliveryId);
      expect(t2?.identity.user_id).toBeNull();
      expect(t2?.consent).toEqual({ scope: "denied" });
      const t1 = byDelivery.get(resultOf(outcomes[0]).deliveryId);
      expect(t1?.identity.user_id).toBe("prof-t1");
      expect(t1?.consent).toEqual({ scope: "marketing" });
    },
  );

  it("replays pending event publication in one batch without re-sending or re-counting", async () => {
    let sinkFailures = 1;
    const h = buildHarness({ profile: "batch", failEventSink: () => sinkFailures-- > 0 });
    const requests = [mkt("e1"), mkt("e2"), mkt("e3")];
    const first = await h.sender.sendBatch(requests);
    expect(first.map(statusOf)).toEqual(["error", "error", "error"]);
    expect(first[0]?.ok === false && (first[0].error as Error).message).toBe(
      "event sink unavailable",
    );
    expect(h.events).toHaveLength(0);
    expect(await sentCount(h, ws)).toBe(3);
    expect(h.args["idempotency.markBookkeepingBatch"]?.[0]?.[0]).toEqual([
      { scopedKey: scoped(ws, "k-e1"), sentRecorded: true, eventPublished: false },
      { scopedKey: scoped(ws, "k-e2"), sentRecorded: true, eventPublished: false },
      { scopedKey: scoped(ws, "k-e3"), sentRecorded: true, eventPublished: false },
    ]);

    h.resetCalls();
    const replay = await h.sender.sendBatch([...requests, mkt("e4")]);
    expect(replay.map(statusOf)).toEqual(["sent", "sent", "sent", "sent"]);
    expect(h.calls.get("marketing.sendBatch")).toBe(1);
    expect(h.args["marketing.sendBatch"]).toEqual([[["e4@example.test"]]]);
    expect(h.args["onEventBatch"]).toEqual([[4]]);
    expect(h.args["deliverability.recordSentMany"]).toEqual([[ws, 1]]);
    expect(h.calls.get("idempotency.markBookkeepingBatch")).toBe(1);
    expect(await sentCount(h, ws)).toBe(4);
    expect(h.marketingCapture.sent).toHaveLength(4);

    h.resetCalls();
    const settled = await h.sender.sendBatch(requests);
    expect(settled.map(statusOf)).toEqual(["sent", "sent", "sent"]);
    expect(h.callCounts()).toEqual({ "idempotency.runBatch": 1 });
    expect(h.events).toHaveLength(4);
  });

  it("replays a failed recordSentMany once without re-publishing events or re-sending", async () => {
    let recordFailures = 1;
    const h = buildHarness({ profile: "batch", failRecordSent: () => recordFailures-- > 0 });
    const requests = [mkt("s1"), mkt("s2")];
    const first = await h.sender.sendBatch(requests);
    expect(first.map(statusOf)).toEqual(["error", "error"]);
    expect(h.events).toHaveLength(2);
    expect(await sentCount(h, ws)).toBe(0);

    const replay = await h.sender.sendBatch(requests);
    expect(replay.map(statusOf)).toEqual(["sent", "sent"]);
    expect(await sentCount(h, ws)).toBe(2);
    expect(h.calls.get("onEventBatch")).toBe(1);
    expect(h.calls.get("marketing.sendBatch")).toBe(1);

    await h.sender.sendBatch(requests);
    expect(await sentCount(h, ws)).toBe(2);
  });

  it("never dispatches an item whose atomic markDispatchStartedBatch claim is refused (suppression race)", async () => {
    let h: Harness | undefined;
    let raced = false;
    h = buildHarness({
      profile: "batch",
      // Emulates a SQL store: INSERT ... WHERE NOT EXISTS (suppression) ON CONFLICT DO NOTHING RETURNING.
      claimHook: async (intents, delegate) => {
        if (!raced) {
          raced = true;
          await h?.suppress(ws, "r5@example.test", "erased_tombstone");
        }
        const refused = new Map<string, SendDispatchClaim>();
        const allowed: SendDispatchIntent[] = [];
        for (const intent of intents) {
          const row = await h?.suppressionsImpl.get(intent.workspaceId, intent.recipientEmailHmac);
          if (row) {
            refused.set(intent.scopedKey, {
              claimed: false,
              blockedReason: "suppressed",
              suppressReason: row.reason,
            });
          } else {
            allowed.push(intent);
          }
        }
        return new Map([...(await delegate(allowed)), ...refused]);
      },
    });
    const requests = Array.from({ length: 10 }, (_, i) => mkt(`r${i + 1}`));
    const outcomes = await h.sender.sendBatch(requests);
    expect(outcomes.map(statusOf)).toEqual([
      "sent",
      "sent",
      "sent",
      "sent",
      "suppressed:erased_tombstone",
      "sent",
      "sent",
      "sent",
      "sent",
      "sent",
    ]);
    expect(h.args["marketing.sendBatch"]?.[0]?.[0]).toHaveLength(9);
    expect(h.marketingCapture.sent.map((s) => s.toEmail)).not.toContain("r5@example.test");
    expect(h.events.filter((e) => e.event_name === "message_sent")).toHaveLength(9);
    expect(await sentCount(h, ws)).toBe(9);

    const retry = await h.sender.sendBatch([mkt("r5")]);
    expect(statusOf(retry[0])).toBe("suppressed:erased_tombstone");
    expect(h.calls.get("marketing.sendBatch")).toBe(1);
  });

  it("maps paused, postal, conflict and missing claims to non-sent outcomes and keeps them retryable", async () => {
    let refuse = true;
    const h = buildHarness({
      profile: "batch",
      claimHook: async (intents, delegate) => {
        if (!refuse) return delegate(intents);
        const byKey = new Map(intents.map((i) => [i.scopedKey, i]));
        const claimed = await delegate(intents.filter((i) => i.scopedKey === scoped(ws, "k-ok")));
        const refusals: [string, SendDispatchClaim][] = [
          [scoped(ws, "k-paused"), { claimed: false, blockedReason: "paused_deliverability" }],
          [scoped(ws, "k-postal"), { claimed: false, blockedReason: "missing_postal_address" }],
          [scoped(ws, "k-conflict"), { claimed: false, blockedReason: "conflict" }],
        ];
        expect(byKey.has(scoped(ws, "k-missing"))).toBe(true);
        return new Map([...claimed, ...refusals]);
      },
    });
    const requests = [mkt("paused"), mkt("postal"), mkt("conflict"), mkt("missing"), mkt("ok")];
    const outcomes = await h.sender.sendBatch(requests);
    expect(outcomes.map(statusOf)).toEqual([
      "paused_deliverability",
      "suppressed:missing_postal_address",
      "error",
      "error",
      "sent",
    ]);
    for (const i of [2, 3]) {
      const outcome = outcomes[i];
      expect(outcome?.ok === false && outcome.error).toBeInstanceOf(ActiveDispatchInFlightError);
    }
    expect(h.marketingCapture.sent.map((s) => s.toEmail)).toEqual(["ok@example.test"]);

    refuse = false;
    const retry = await h.sender.sendBatch(requests);
    expect(retry.map(statusOf)).toEqual(["sent", "sent", "sent", "sent", "sent"]);
    expect(resultOf(retry[4])).toEqual(resultOf(outcomes[4]));
    expect(h.marketingCapture.sent).toHaveLength(5);
  });

  it("sends 240 recipients with one call per batch primitive", async () => {
    const h = buildHarness({ profile: "batch" });
    const requests = Array.from({ length: 240 }, (_, i) => mkt(`bulk${i}`));
    const outcomes = await h.sender.sendBatch(requests);

    expect(outcomes.map(statusOf)).toEqual(requests.map(() => "sent"));
    expect(h.callCounts()).toEqual({
      "deliverability.getStats": 1,
      "deliverability.recordSentMany": 1,
      "idempotency.markBookkeepingBatch": 1,
      "idempotency.markDispatchStartedBatch": 1,
      "idempotency.recordResultBatch": 1,
      "idempotency.runBatch": 1,
      "marketing.sendBatch": 1,
      onEventBatch: 1,
      "suppressions.getMany": 2,
    });
    // Absent from the exact map above, so each was called 0 times.
    for (const legacy of [
      "suppressions.get",
      "deliverability.recordSent",
      "idempotency.runOnce",
      "idempotency.markDispatchUnknownBatch",
      "marketing.sendRaw",
      "transactional.sendBatch",
      "onEvent",
    ]) {
      expect(h.calls.get(legacy)).toBeUndefined();
    }
    expect(h.args["suppressions.getMany"]).toEqual([
      [ws, 240],
      [ws, 240],
    ]);
    expect(h.args["deliverability.recordSentMany"]).toEqual([[ws, 240]]);
    expect(h.args["onEventBatch"]).toEqual([[240]]);
    expect(h.marketingCapture.sent).toHaveLength(240);
    expect(await sentCount(h, ws)).toBe(240);

    const split = buildHarness({ profile: "batch" });
    await split.sender.sendBatch(
      Array.from({ length: 240 }, (_, i) =>
        mkt(`split${i}`, { workspaceId: i % 2 === 0 ? ws : ws2 }),
      ),
    );
    expect(split.callCounts()).toEqual({
      "deliverability.getStats": 2,
      "deliverability.recordSentMany": 2,
      "idempotency.markBookkeepingBatch": 1,
      "idempotency.markDispatchStartedBatch": 1,
      "idempotency.recordResultBatch": 1,
      "idempotency.runBatch": 1,
      "marketing.sendBatch": 1,
      // One publish per workspace, right after that workspace's own post-send suppression read.
      onEventBatch: 2,
      "suppressions.getMany": 4,
    });
  });

  it("bounds sendRaw concurrency and validates providerConcurrency", async () => {
    let inFlight = 0;
    let peak = 0;
    const h = buildHarness({
      profile: "mixed",
      onDispatch: async () => {
        inFlight++;
        peak = Math.max(peak, inFlight);
        await new Promise((resolve) => setTimeout(resolve, 5));
        inFlight--;
      },
    });
    const outcomes = await h.sender.sendBatch(
      Array.from({ length: 10 }, (_, i) => mkt(`c${i}`)),
      { providerConcurrency: 3 },
    );
    expect(outcomes.map(statusOf)).toEqual(Array.from({ length: 10 }, () => "sent"));
    expect(peak).toBe(3);

    for (const providerConcurrency of [0, -1, 1.5, Number.NaN]) {
      await expect(h.sender.sendBatch([mkt("v")], { providerConcurrency })).rejects.toThrow(
        RangeError,
      );
    }
  });

  it("publishes single-item send() events through onEventBatch when onEvent is omitted", async () => {
    const batches: (readonly CanonicalMessagingEvent[])[] = [];
    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore({ now: () => NOW_MS });
    deliverability.seed(ws, { status: "active", physicalPostalAddress: POSTAL });
    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: new CaptureMailProvider(),
      defaultUnsubscribeBaseUrl: UNSUB_BASE,
      now: () => NOW_MS,
      onEventBatch: (events) => {
        batches.push(events);
      },
    });
    await sender.send(mkt("solo"));
    await sender.recordSuppression({
      workspaceId: ws,
      email: "solo@example.test",
      reason: "unsubscribe",
      source: "test",
    });
    expect(batches.map((b) => b.map((e) => e.event_name))).toEqual([
      ["message_sent"],
      ["message_unsubscribed"],
    ]);
  });

  it("keeps sendBatch optional on SenderPort so existing implementations still compile", async () => {
    const legacyPort: SenderPort = {
      checkMailability: async () => ({ mailable: true }),
      send: async () => ({ ok: true, deliveryId: "d", provider: "capture", status: "sent" }),
      recordSuppression: async () => {
        throw new Error("unused");
      },
      handleFeedback: async () => {
        throw new Error("unused");
      },
      handleSesFeedback: async () => {
        throw new Error("unused");
      },
    };
    expect(legacyPort.sendBatch).toBeUndefined();
    const port: SenderPort = buildHarness({ profile: "batch" }).sender;
    expect(typeof port.sendBatch).toBe("function");
  });
});

type SenderOptions = ConstructorParameters<typeof UnifiedSenderService>[0];

function plainOptions(over: Partial<SenderOptions> = {}): SenderOptions & {
  readonly marketingProvider: MailProviderDispatch;
} {
  const deliverability = new InMemoryTenantDeliverabilityStore({ now: () => NOW_MS });
  deliverability.seed(ws, { status: "active", physicalPostalAddress: POSTAL });
  return {
    hmacSecret: secret,
    suppressions: new InMemorySuppressionStore(),
    deliverability,
    marketingProvider: new CaptureMailProvider(),
    defaultUnsubscribeBaseUrl: UNSUB_BASE,
    now: () => NOW_MS,
    ...over,
  };
}

const erasedRow = (workspaceId: string, email: string): SuppressionRecord => ({
  workspaceId,
  emailHmac: deriveWorkspaceEmailHmac(secret, workspaceId, email),
  reason: "erased_tombstone",
  source: "authority",
  suppressedAt: new Date(NOW_MS).toISOString(),
});

const sentEvents = (h: Harness) => h.events.filter((e) => e.event_name === "message_sent");

describe("sendBatch keeps customized stores and services authoritative", () => {
  it("falls back to send() single-flight when an InMemorySendIdempotencyStore subclass overrides only runOnce", async () => {
    class AuthoritativeStore extends InMemorySendIdempotencyStore {
      readonly authority = new InMemorySendIdempotencyStore();
      override runOnce(...args: Parameters<InMemorySendIdempotencyStore["runOnce"]>) {
        return this.authority.runOnce(...args);
      }
    }
    let releaseGate!: () => void;
    const gate = new Promise<void>((resolve) => {
      releaseGate = resolve;
    });
    let reachedProvider!: () => void;
    const providerReached = new Promise<void>((resolve) => {
      reachedProvider = resolve;
    });
    const capture = new CaptureMailProvider();
    let providerCalls = 0;
    const sender = new UnifiedSenderService(
      plainOptions({
        idempotencyStore: new AuthoritativeStore(),
        marketingProvider: {
          provider: "capture",
          sendRaw: async (payload) => {
            providerCalls++;
            reachedProvider();
            await gate;
            return capture.sendRaw(payload);
          },
        },
      }),
    );

    const single = sender.send(mkt("x"));
    await providerReached;
    const batch = sender.sendBatch([mkt("x")]);
    releaseGate();
    const [result, outcomes] = await Promise.all([single, batch]);

    expect(providerCalls).toBe(1);
    expect(resultOf(outcomes[0]).deliveryId).toBe(result.deliveryId);
  });

  it("keeps an overridden checkMailability authoritative in send() and sendBatch()", async () => {
    class ErasureAwareSender extends UnifiedSenderService {
      override async checkMailability(
        params: Parameters<UnifiedSenderService["checkMailability"]>[0],
      ): ReturnType<UnifiedSenderService["checkMailability"]> {
        if (params.email === "gone@example.test") {
          return { mailable: false, reason: "erased_tombstone" };
        }
        return super.checkMailability(params);
      }
    }
    const options = plainOptions();
    const sender = new ErasureAwareSender(options);

    expect(statusOf(await settle(sender.send(mkt("gone"))))).toBe("suppressed:erased_tombstone");
    const outcomes = await sender.sendBatch([
      mkt("gone", { idempotencyKey: "k-gone-batch" }),
      mkt("kept"),
    ]);
    expect(outcomes.map(statusOf)).toEqual(["suppressed:erased_tombstone", "sent"]);
    const capture = options.marketingProvider as CaptureMailProvider;
    expect(capture.sent.map((s) => s.toEmail)).toEqual(["kept@example.test"]);
  });

  it("keeps an overridden InMemorySuppressionStore.get authoritative in send() and sendBatch()", async () => {
    class AuthoritativeSuppressions extends InMemorySuppressionStore {
      readonly authority = new Map<string, SuppressionRecord>();
      override async get(workspaceId: string, hash: string): Promise<SuppressionRecord | null> {
        return this.authority.get(`${workspaceId}:${hash}`) ?? null;
      }
    }
    const suppressions = new AuthoritativeSuppressions();
    const row = erasedRow(ws, "gone@example.test");
    suppressions.authority.set(`${ws}:${row.emailHmac}`, row);
    const options = plainOptions({ suppressions });
    const sender = new UnifiedSenderService(options);

    expect(statusOf(await settle(sender.send(mkt("gone"))))).toBe("suppressed:erased_tombstone");
    const outcomes = await sender.sendBatch([
      mkt("gone", { idempotencyKey: "k-gone-batch" }),
      mkt("kept"),
    ]);
    expect(outcomes.map(statusOf)).toEqual(["suppressed:erased_tombstone", "sent"]);
    const capture = options.marketingProvider as CaptureMailProvider;
    expect(capture.sent.map((s) => s.toEmail)).toEqual(["kept@example.test"]);
  });
});

describe("sendBatch per-workspace publication and failure isolation", () => {
  it("publishes a workspace's events after its own post-send lookup without waiting on another workspace", async () => {
    const lookups = new Map<string, number>();
    let releaseB!: () => void;
    const gateB = new Promise<void>((resolve) => {
      releaseB = resolve;
    });
    let enteredB!: () => void;
    const bEntered = new Promise<void>((resolve) => {
      enteredB = resolve;
    });
    let h: Harness | undefined;
    h = buildHarness({
      profile: "batch",
      getManyHook: async (workspaceId, delegate) => {
        const n = (lookups.get(workspaceId) ?? 0) + 1;
        lookups.set(workspaceId, n);
        if (n === 2 && workspaceId === ws) {
          // Committed after provider acceptance, before workspace A's own post-send read.
          await h?.suppress(ws, "a2@example.test", "erased_tombstone");
        }
        if (n === 2 && workspaceId === ws2) {
          enteredB();
          await gateB;
        }
        return delegate();
      },
    });
    const pending = h.sender.sendBatch([
      mkt("a1"),
      mkt("b1", { workspaceId: ws2 }),
      mkt("a2"),
      mkt("b2", { workspaceId: ws2 }),
    ]);
    await bEntered;
    await new Promise((resolve) => setTimeout(resolve, 0));

    const identities = () => sentEvents(h).map((e) => [e.tenant_id, e.identity.user_id]);
    expect(identities()).toEqual([
      [ws, "prof-a1"],
      [ws, null],
    ]);
    // Committed while workspace B's read is still pending, so B's publish reflects it.
    await h.suppress(ws2, "b2@example.test", "erased_tombstone");
    releaseB();
    const outcomes = await pending;

    expect(outcomes.map(statusOf)).toEqual(["sent", "sent", "sent", "sent"]);
    expect(identities()).toEqual([
      [ws, "prof-a1"],
      [ws, null],
      [ws2, "prof-b1"],
      [ws2, null],
    ]);
  });

  it.each(["batch", "mixed"] as const)(
    "fails closed only for the workspace or recipient whose post-send lookup fails (%s store)",
    async (profile) => {
      const boom = new Error("suppression read failed");
      const b1Hash = deriveWorkspaceEmailHmac(secret, ws2, "b1@example.test");
      const reads = new Map<string, number>();
      const nth = (key: string): number => {
        const n = (reads.get(key) ?? 0) + 1;
        reads.set(key, n);
        return n;
      };
      let failing = true;
      const h = buildHarness({
        profile,
        getManyHook: async (workspaceId, delegate) => {
          if (failing && workspaceId === ws2 && nth(workspaceId) === 2) throw boom;
          return delegate();
        },
        getHook: async (workspaceId, hash, delegate) => {
          if (failing && hash === b1Hash && nth(hash) === 2) throw boom;
          return delegate();
        },
      });
      const requests = [
        mkt("a1"),
        mkt("b1", { workspaceId: ws2 }),
        mkt("b2", { workspaceId: ws2 }),
      ];
      const first = await h.sender.sendBatch(requests);

      // getMany covers the whole workspace; get covers one recipient.
      const expected = profile === "batch" ? ["sent", "error", "error"] : ["sent", "error", "sent"];
      expect(first.map(statusOf)).toEqual(expected);
      expect(first[1]).toEqual({ ok: false, error: boom });
      expect(sentEvents(h).map((e) => e.identity.user_id)).toEqual(
        profile === "batch" ? ["prof-a1"] : ["prof-a1", "prof-b2"],
      );

      failing = false;
      const retry = await h.sender.sendBatch(requests);
      expect(retry.map(statusOf)).toEqual(["sent", "sent", "sent"]);
      expect(h.allSent()).toHaveLength(3);
      expect(
        sentEvents(h)
          .map((e) => e.identity.user_id)
          .toSorted(),
      ).toEqual(["prof-a1", "prof-b1", "prof-b2"]);
    },
  );

  it("shares providerConcurrency across marketing and transactional sendRaw dispatches", async () => {
    let inFlight = 0;
    let peak = 0;
    const h = buildHarness({
      profile: "mixed",
      onDispatch: async () => {
        inFlight++;
        peak = Math.max(peak, inFlight);
        await new Promise((resolve) => setTimeout(resolve, 5));
        inFlight--;
      },
    });
    const outcomes = await h.sender.sendBatch([mkt("m1"), tx("t1"), mkt("m2"), tx("t2")], {
      providerConcurrency: 1,
    });
    expect(outcomes.map(statusOf)).toEqual(["sent", "sent", "sent", "sent"]);
    expect(h.calls.get("marketing.sendRaw")).toBe(2);
    expect(h.calls.get("transactional.sendRaw")).toBe(2);
    expect(peak).toBe(1);
  });

  it("writes unknown and completed transitions in one recordDispatchOutcomesBatch call when the store offers it", async () => {
    const h = buildHarness({
      profile: "batch",
      flatOutcomes: true,
      failEmails: ["f2@example.test"],
    });
    const requests = [mkt("f1"), mkt("f2"), mkt("f3")];
    const first = await h.sender.sendBatch(requests);

    expect(first.map(statusOf)).toEqual(["sent", "error", "sent"]);
    expect(h.calls.get("idempotency.recordDispatchOutcomesBatch")).toBe(1);
    expect(h.calls.get("idempotency.markDispatchUnknownBatch")).toBeUndefined();
    expect(h.calls.get("idempotency.recordResultBatch")).toBeUndefined();
    expect(h.args["idempotency.recordDispatchOutcomesBatch"]).toEqual([
      [[scoped(ws, "k-f2")], [scoped(ws, "k-f1"), scoped(ws, "k-f3")]],
    ]);

    const retry = await h.sender.sendBatch(requests);
    expect(retry.map(statusOf)).toEqual(["sent", "unknown", "sent"]);
    expect(h.calls.get("marketing.sendBatch")).toBe(1);
  });
});

describe("sendBatch positional outcomes when an idempotency store throws", () => {
  it("turns a synchronous runOnce throw into that item's error and keeps sibling outcomes", async () => {
    const inner = new InMemorySendIdempotencyStore();
    const boom = new Error("runOnce exploded");
    const store: SendIdempotencyStore = {
      runOnce: (scopedKey, run) => {
        if (scopedKey === scoped(ws, "k-two")) throw boom;
        return inner.runOnce(scopedKey, run);
      },
    };
    const options = plainOptions({ idempotencyStore: store });
    const outcomes = await new UnifiedSenderService(options).sendBatch(
      [mkt("one"), mkt("two"), mkt("three")],
      { providerConcurrency: 1 },
    );
    expect(outcomes.map(statusOf)).toEqual(["sent", "error", "sent"]);
    expect(outcomes[1]).toEqual({ ok: false, error: boom });
    expect((options.marketingProvider as CaptureMailProvider).sent).toHaveLength(2);
  });

  it("keeps committed outcomes when runBatch fails releasing ownership, and rejects when it fails before the callback", async () => {
    const inner = new InMemorySendIdempotencyStore();
    let failure: "release" | "acquire" = "release";
    const store: SendIdempotencyStore = {
      runOnce: (scopedKey, run) => inner.runOnce(scopedKey, run),
      async runBatch<T>(
        scopedKeys: readonly string[],
        run: (ctx: SendIdempotencyBatchContext) => Promise<T>,
      ): Promise<T> {
        if (failure === "acquire") throw new Error("ownership acquire failed");
        await inner.runBatch(scopedKeys, run);
        throw new Error("ownership release failed");
      },
    };
    const options = plainOptions({ idempotencyStore: store });
    const sender = new UnifiedSenderService(options);
    const capture = options.marketingProvider as CaptureMailProvider;

    const first = await sender.sendBatch([mkt("one"), mkt("two")]);
    expect(first.map(statusOf)).toEqual(["sent", "sent"]);
    const retry = await sender.sendBatch([mkt("one"), mkt("two")]);
    expect(retry.map(resultOf)).toEqual(first.map(resultOf));
    expect(capture.sent).toHaveLength(2);

    failure = "acquire";
    await expect(sender.sendBatch([mkt("three")])).rejects.toThrow("ownership acquire failed");
    expect(capture.sent).toHaveLength(2);
  });
});

const withSubject = (name: string, subject: () => string): SendEmailRequest =>
  Object.defineProperty({ ...mkt(name) }, "subject", { get: subject, enumerable: true });

describe("send() payload timing", () => {
  it("reads payload fields after markDispatchStarted and turns a throwing field into unknown", async () => {
    const order: string[] = [];
    const inner = new InMemorySendIdempotencyStore();
    const store: SendIdempotencyStore = {
      runOnce: (scopedKey, run) =>
        inner.runOnce(scopedKey, (ctx) =>
          run({
            ...ctx,
            markDispatchStarted: async (params) => {
              await ctx.markDispatchStarted(params);
              order.push("claim");
            },
          }),
        ),
    };
    const options = plainOptions({ idempotencyStore: store });
    const sender = new UnifiedSenderService(options);

    await sender.send(
      withSubject("g1", () => {
        order.push("subject");
        return "Hi";
      }),
    );
    expect(order).toEqual(["claim", "subject"]);

    const boom = new Error("subject unavailable");
    const throwing = withSubject("g2", () => {
      throw boom;
    });
    await expect(sender.send(throwing)).rejects.toBe(boom);
    await expect(sender.send(throwing)).resolves.toMatchObject({ status: "unknown" });
    const capture = options.marketingProvider as CaptureMailProvider;
    expect(capture.sent.map((s) => s.toEmail)).toEqual(["g1@example.test"]);
  });

  it("isolates a throwing payload field to its own batch item as unknown", async () => {
    const options = plainOptions();
    const sender = new UnifiedSenderService(options);
    const boom = new Error("subject unavailable");
    const requests = [
      withSubject("g3", () => {
        throw boom;
      }),
      mkt("g4"),
    ];
    const first = await sender.sendBatch(requests);
    expect(first).toEqual([{ ok: false, error: boom }, expect.objectContaining({ ok: true })]);
    const retry = await sender.sendBatch(requests);
    expect(retry.map(statusOf)).toEqual(["unknown", "sent"]);
    const capture = options.marketingProvider as CaptureMailProvider;
    expect(capture.sent.map((s) => s.toEmail)).toEqual(["g4@example.test"]);
  });
});

type MutableRequest = { -readonly [K in keyof SendEmailRequest]: SendEmailRequest[K] };

/** A caller-owned request whose fields, headers, and metadata the test rewrites mid-batch. */
function mutableRequest(name: string): {
  readonly req: MutableRequest;
  readonly headers: Record<string, string>;
  readonly metadata: { sourceApp: "campaigns"; campaignId?: string };
} {
  const headers: Record<string, string> = { "X-Trace": `trace-${name}` };
  const metadata: { sourceApp: "campaigns"; campaignId?: string } = {
    sourceApp: "campaigns",
    campaignId: `cmp-${name}`,
  };
  return { req: { ...mkt(name), headers, metadata }, headers, metadata };
}

/** Rewrites every routing, guard, and payload field to point at another tenant and an erased recipient. */
function hijack(target: ReturnType<typeof mutableRequest>): void {
  const { req, headers, metadata } = target;
  req.workspaceId = ws2;
  req.tenantKey = "tenant-b";
  req.toEmail = "erased@example.test";
  req.fromName = "Other";
  req.fromEmail = "spoof@other.example.test";
  req.replyTo = "spoof@other.example.test";
  req.subject = "hijacked";
  req.html = "<p>hijacked</p>";
  req.text = "hijacked";
  req.recipientProfileId = "prof-hijacked";
  req.unsubscribeToken = tokenFor(ws, "erased@example.test");
  headers["X-Trace"] = "hijacked";
  metadata.campaignId = "cmp-hijacked";
}

function pauseGate(): {
  readonly entered: Promise<void>;
  readonly wait: () => Promise<void>;
  readonly release: () => void;
} {
  let enter!: () => void;
  let release!: () => void;
  const entered = new Promise<void>((resolve) => {
    enter = resolve;
  });
  const released = new Promise<void>((resolve) => {
    release = resolve;
  });
  return {
    entered,
    wait: () => {
      enter();
      return released;
    },
    release,
  };
}

describe("sendBatch request snapshot and post-acceptance isolation", () => {
  it("keeps the claimed recipient, tenant, and sender when the caller mutates a request during the claim", async () => {
    const claimGate = pauseGate();
    const intents: SendDispatchIntent[] = [];
    const payloads: MailProviderSendPayload[] = [];
    const h = buildHarness({
      profile: "batch",
      onDispatch: (dispatched) => {
        payloads.push(...dispatched);
      },
      claimHook: async (forwarded, delegate) => {
        intents.push(...forwarded);
        await claimGate.wait();
        return delegate(forwarded);
      },
    });
    await h.suppress(ws, "erased@example.test", "erased_tombstone");
    const target = mutableRequest("orig");

    const pending = h.sender.sendBatch([target.req, mkt("sibling")]);
    await claimGate.entered;
    hijack(target);
    claimGate.release();
    const outcomes = await pending;

    expect(outcomes.map(statusOf)).toEqual(["sent", "sent"]);
    const origHash = deriveWorkspaceEmailHmac(secret, ws, "orig@example.test");
    expect(intents[0]).toMatchObject({
      workspaceId: ws,
      tenantKey: "tenant-a",
      fromEmail: "news@shop.example.test",
      recipientEmailHmac: origHash,
    });
    const sent = payloads.find((s) => s.idempotencyKey === scoped(ws, "k-orig"));
    expect(sent).toMatchObject({
      workspaceId: ws,
      tenantKey: "tenant-a",
      toEmail: "orig@example.test",
      fromName: "Shop",
      fromEmail: "news@shop.example.test",
      subject: "Hello orig",
      html: "<p>hi</p>",
      text: "hi",
    });
    expect(sent?.replyTo).toBeUndefined();
    expect(sent?.headers["X-Trace"]).toBe("trace-orig");
    expect(payloads.map((s) => s.toEmail)).not.toContain("erased@example.test");
    const event = sentEvents(h).find((e) => e.identity.user_id !== "prof-sibling");
    expect(event).toMatchObject({
      tenant_id: ws,
      identity: { user_id: "prof-orig" },
      consent: { scope: "marketing" },
      properties: { campaign_id: "cmp-orig" },
    });
  });

  it("keeps the original request when the caller mutates it during preflight on the send() fallback", async () => {
    const lookupGate = pauseGate();
    const payloads: MailProviderSendPayload[] = [];
    const h = buildHarness({
      profile: "legacy",
      onDispatch: (dispatched) => {
        payloads.push(...dispatched);
      },
      getHook: async (_workspaceId, _hash, delegate) => {
        await lookupGate.wait();
        return delegate();
      },
    });
    await h.suppress(ws, "erased@example.test", "erased_tombstone");
    const target = mutableRequest("orig");

    const pending = h.sender.sendBatch([target.req]);
    await lookupGate.entered;
    hijack(target);
    lookupGate.release();
    const outcomes = await pending;

    expect(outcomes.map(statusOf)).toEqual(["sent"]);
    expect(payloads).toEqual([
      expect.objectContaining({
        workspaceId: ws,
        tenantKey: "tenant-a",
        toEmail: "orig@example.test",
        fromName: "Shop",
        fromEmail: "news@shop.example.test",
        subject: "Hello orig",
        headers: expect.objectContaining({ "X-Trace": "trace-orig" }),
      }),
    ]);
    expect(sentEvents(h)).toEqual([
      expect.objectContaining({
        tenant_id: ws,
        identity: expect.objectContaining({ user_id: "prof-orig" }),
      }),
    ]);
  });

  it("refuses an item whose clock is outside the Date range before dispatch and keeps its siblings", async () => {
    const clock = [NOW_MS, 8.64e15 + 1, NOW_MS];
    let reads = 0;
    const events: CanonicalMessagingEvent[] = [];
    const options = plainOptions({
      now: () => clock[reads++] ?? NOW_MS,
      onEvent: (event) => {
        events.push(event);
      },
    });
    const sender = new UnifiedSenderService(options);
    const capture = options.marketingProvider as CaptureMailProvider;
    const requests = [tx("t1"), tx("t2"), tx("t3")];

    const first = await sender.sendBatch(requests);
    expect(first.map(statusOf)).toEqual(["sent", "error", "sent"]);
    expect(first[1]).toEqual({ ok: false, error: expect.any(RangeError) });
    expect(capture.sent.map((s) => s.toEmail)).toEqual(["t1@example.test", "t3@example.test"]);
    expect(events).toHaveLength(2);

    const retry = await sender.sendBatch(requests);
    expect(retry.map(statusOf)).toEqual(["sent", "sent", "sent"]);
    expect(resultOf(retry[0])).toEqual(resultOf(first[0]));
    expect(resultOf(retry[2])).toEqual(resultOf(first[2]));
    expect(capture.sent.map((s) => s.toEmail)).toEqual([
      "t1@example.test",
      "t3@example.test",
      "t2@example.test",
    ]);

    clock.push(Number.NaN);
    reads = clock.length - 1;
    await expect(sender.send(tx("t4"))).rejects.toBeInstanceOf(RangeError);
    expect(capture.sent).toHaveLength(3);
    await expect(sender.send(tx("t4"))).resolves.toMatchObject({ status: "sent" });
  });

  it("isolates a post-acceptance construction failure to its own item and persists sibling receipts", async () => {
    const capture = new CaptureMailProvider();
    const boom = new Error("provider receipt unreadable");
    let batches = 0;
    const provider: MailProviderDispatch = {
      provider: "capture",
      sendRaw: (payload) => capture.sendRaw(payload),
      sendBatch: async (payloads) => {
        batches += 1;
        const receipts = await capture.sendBatch(payloads);
        return receipts.map((receipt, i) =>
          i === 1
            ? Object.defineProperty({ ok: true }, "providerMessageId", {
                enumerable: true,
                get: () => {
                  throw boom;
                },
              })
            : receipt,
        ) as readonly MailProviderBatchItemResult[];
      },
    };
    const events: CanonicalMessagingEvent[] = [];
    const sender = new UnifiedSenderService(
      plainOptions({
        marketingProvider: provider,
        onEventBatch: (batch) => {
          events.push(...batch);
        },
      }),
    );
    const requests = [mkt("p1"), mkt("p2"), mkt("p3")];

    const first = await sender.sendBatch(requests);
    expect(first).toEqual([
      expect.objectContaining({ ok: true }),
      { ok: false, error: boom },
      expect.objectContaining({ ok: true }),
    ]);
    expect(first.map(statusOf)).toEqual(["sent", "error", "sent"]);
    expect(events.map((e) => e.identity.user_id)).toEqual(["prof-p1", "prof-p3"]);

    const retry = await sender.sendBatch(requests);
    expect(retry.map(statusOf)).toEqual(["sent", "unknown", "sent"]);
    expect(resultOf(retry[0])).toEqual(resultOf(first[0]));
    expect(resultOf(retry[2])).toEqual(resultOf(first[2]));
    expect(batches).toBe(1);
    expect(capture.sent).toHaveLength(3);
    expect(events).toHaveLength(2);
  });
});

describe("sendBatch per-slot read isolation", () => {
  it("isolates a throwing provider response index getter to its own item", async () => {
    const capture = new CaptureMailProvider();
    const boom = new Error("provider slot unreadable");
    const provider: MailProviderDispatch = {
      provider: "capture",
      sendRaw: (payload) => capture.sendRaw(payload),
      sendBatch: async (payloads) => {
        const receipts = [...(await capture.sendBatch(payloads))];
        Object.defineProperty(receipts, 1, {
          get: () => {
            throw boom;
          },
        });
        return receipts;
      },
    };
    const events: CanonicalMessagingEvent[] = [];
    const sender = new UnifiedSenderService(
      plainOptions({ marketingProvider: provider, onEventBatch: (b) => void events.push(...b) }),
    );
    const requests = [mkt("s1"), mkt("s2"), mkt("s3")];

    const first = await sender.sendBatch(requests);
    expect(first[1]).toEqual({ ok: false, error: boom });
    expect(first.map(statusOf)).toEqual(["sent", "error", "sent"]);
    expect(events.map((e) => e.identity.user_id)).toEqual(["prof-s1", "prof-s3"]);

    const retry = await sender.sendBatch(requests);
    expect(retry.map(statusOf)).toEqual(["sent", "unknown", "sent"]);
    expect(resultOf(retry[0])).toEqual(resultOf(first[0]));
    expect(capture.sent).toHaveLength(3);
  });

  it("isolates a throwing post-send suppression map lookup to its own recipient", async () => {
    const inner = new InMemorySuppressionStore();
    const boom = new Error("suppression row unreadable");
    const badHash = deriveWorkspaceEmailHmac(secret, ws, "m2@example.test");
    let reads = 0;
    const suppressions: SuppressionStore = {
      get: (workspaceId, hash) => inner.get(workspaceId, hash),
      putIfMoreSevere: (row) => inner.putIfMoreSevere(row),
      getMany: async (workspaceId, hashes) => {
        const found = await inner.getMany(workspaceId, hashes);
        // Only the first batch's post-send read (the second read) breaks.
        if ((reads += 1) !== 2) return found;
        return {
          get: (hash: string) => {
            if (hash === badHash) throw boom;
            return found.get(hash);
          },
        } as ReadonlyMap<string, SuppressionRecord>;
      },
    };
    const events: CanonicalMessagingEvent[] = [];
    const options = plainOptions({ suppressions, onEventBatch: (b) => void events.push(...b) });
    const sender = new UnifiedSenderService(options);
    const capture = options.marketingProvider as CaptureMailProvider;
    const requests = [mkt("m1"), mkt("m2"), mkt("m3")];

    const first = await sender.sendBatch(requests);
    expect(first[1]).toEqual({ ok: false, error: boom });
    expect(first.map(statusOf)).toEqual(["sent", "error", "sent"]);
    expect(events.map((e) => e.identity.user_id)).toEqual(["prof-m1", "prof-m3"]);
    expect(capture.sent).toHaveLength(3);

    const retry = await sender.sendBatch(requests);
    expect(retry.map(statusOf)).toEqual(["sent", "sent", "sent"]);
    expect(resultOf(retry[0])).toEqual(resultOf(first[0]));
    expect(events.map((e) => e.identity.user_id)).toEqual(["prof-m1", "prof-m3", "prof-m2"]);
    expect(capture.sent).toHaveLength(3);
  });
});

describe("sendBatch snapshot keeps declared request fields", () => {
  it("forwards inherited metadata getters and preferenceUrl and baseReceiptRef", async () => {
    const received: SendEmailRequest[] = [];
    class RecordingSender extends UnifiedSenderService {
      override send(req: SendEmailRequest) {
        received.push(req);
        return super.send(req);
      }
    }
    class LegacyStore extends InMemorySendIdempotencyStore {
      override runOnce(...args: Parameters<InMemorySendIdempotencyStore["runOnce"]>) {
        return super.runOnce(...args);
      }
    }
    const metadata = Object.create(
      Object.defineProperty({}, "campaignId", { get: () => "cmp-proto" }),
      { sourceApp: { value: "campaigns", enumerable: true } },
    ) as SendEmailRequest["metadata"];
    const req = mkt("proto", {
      metadata,
      preferenceUrl: "https://prefs.example.test/p",
      baseReceiptRef: "receipt-base-1",
    });
    const batchEvents: CanonicalMessagingEvent[] = [];
    await new UnifiedSenderService(
      plainOptions({ onEventBatch: (b) => void batchEvents.push(...b) }),
    ).sendBatch([req]);
    expect(batchEvents[0]?.properties["campaign_id"]).toBe("cmp-proto");

    const sender = new RecordingSender(plainOptions({ idempotencyStore: new LegacyStore() }));
    expect((await sender.sendBatch([req])).map(statusOf)).toEqual(["sent"]);
    expect(received).toHaveLength(1);
    expect(received[0]).not.toBe(req);
    expect(received[0]).toMatchObject({
      preferenceUrl: "https://prefs.example.test/p",
      baseReceiptRef: "receipt-base-1",
      metadata: { sourceApp: "campaigns", campaignId: "cmp-proto" },
    });
  });
});

describe("send() suppression reads", () => {
  it("reads toEmail once for a suppressed single send, as before batching", async () => {
    class ErasureAwareSender extends UnifiedSenderService {
      override async checkMailability(
        params: Parameters<UnifiedSenderService["checkMailability"]>[0],
      ): ReturnType<UnifiedSenderService["checkMailability"]> {
        return params.email === "gone@example.test"
          ? { mailable: false, reason: "erased_tombstone" }
          : super.checkMailability(params);
      }
    }
    const options = plainOptions();
    const sender = new ErasureAwareSender(options);
    let reads = 0;
    const req = Object.defineProperty({ ...mkt("gone") }, "toEmail", {
      enumerable: true,
      get: () => {
        reads += 1;
        if (reads > 1) throw new Error("toEmail read twice");
        return "gone@example.test";
      },
    });

    await expect(sender.send(req)).resolves.toMatchObject({
      status: "suppressed",
      suppressReason: "erased_tombstone",
    });
    expect(reads).toBe(1);
    await expect(sender.send(req)).resolves.toMatchObject({ suppressReason: "erased_tombstone" });
    expect((options.marketingProvider as CaptureMailProvider).sent).toHaveLength(0);
  });
});

describe("batch store and provider primitives", () => {
  it("InMemorySuppressionStore.getMany returns only existing rows for the workspace", async () => {
    const store = new InMemorySuppressionStore();
    const row = {
      workspaceId: ws,
      emailHmac: "h1",
      reason: "unsubscribe" as const,
      source: "test",
      suppressedAt: new Date(NOW_MS).toISOString(),
    };
    await store.putIfMoreSevere(row);
    await store.putIfMoreSevere({ ...row, workspaceId: ws2, emailHmac: "h2" });
    const found = await store.getMany(ws, ["h1", "h2", "h3", "h1"]);
    expect([...found]).toEqual([["h1", row]]);
  });

  it("InMemoryTenantDeliverabilityStore.recordSentMany matches repeated recordSent dedupe and window semantics", async () => {
    const entries = [
      { eventId: "e1", occurredAtMs: NOW_MS - 1_000 },
      { eventId: "e1", occurredAtMs: NOW_MS - 1_000 },
      { eventId: "old", occurredAtMs: NOW_MS - 2 * 86_400_000 },
      { eventId: "future", occurredAtMs: NOW_MS + 60_000 },
      {},
      { occurredAtMs: NOW_MS - 5_000 },
    ];
    const one = new InMemoryTenantDeliverabilityStore({ now: () => NOW_MS });
    const many = new InMemoryTenantDeliverabilityStore({ now: () => NOW_MS });
    for (const entry of entries) await one.recordSent(ws, entry.eventId, entry.occurredAtMs);
    await many.recordSentMany(ws, entries);
    await many.recordSentMany(ws, [{ eventId: "e1" }, { eventId: "old" }]);
    await one.recordSent(ws, "e1");
    await one.recordSent(ws, "old");
    expect(await many.getStats(ws)).toEqual(await one.getStats(ws));
    expect((await many.getStats(ws)).sent24h).toBe(4);
  });

  it("InMemoryTenantDeliverabilityStore.recordSentMany writes through an overridden recordSent", async () => {
    const seen: (string | undefined)[] = [];
    class AuditedDeliverability extends InMemoryTenantDeliverabilityStore {
      override async recordSent(workspaceId: string, eventId?: string, occurredAtMs?: number) {
        seen.push(eventId);
        return super.recordSent(workspaceId, eventId, occurredAtMs);
      }
    }
    await new AuditedDeliverability({ now: () => NOW_MS }).recordSentMany(ws, [
      { eventId: "a" },
      { eventId: "b" },
    ]);
    expect(seen).toEqual(["a", "b"]);
  });

  it("CaptureMailProvider.sendBatch accepts payloads in input order and records them like sendRaw", async () => {
    const provider = new CaptureMailProvider();
    const results = await provider.sendBatch([payloadTo("a"), payloadTo("b"), payloadTo("c")]);
    expect(provider.sent.map((s) => s.toEmail)).toEqual(["a", "b", "c"]);
    expect(results).toEqual(
      provider.sent.map((s) => ({ ok: true, providerMessageId: s.providerMessageId })),
    );
    expect(provider.sent[1]).toMatchObject({
      idempotencyKey: "key-b",
      subject: "s-b",
      headers: { "X-A": "b" },
    });
  });

  it("InMemorySendIdempotencyStore.runBatch dedupes keys, reports busy keys, and rejects writes to unowned keys", async () => {
    const store = new InMemorySendIdempotencyStore();
    let release!: () => void;
    const held = store.runOnce(
      "busy",
      () =>
        new Promise((resolve) => {
          release = () =>
            resolve({ ok: true, deliveryId: "d", provider: "capture", status: "sent" });
        }),
    );
    await store.runBatch(["a", "a", "busy", "b"], async (ctx) => {
      expect([...ctx.busy]).toEqual(["busy"]);
      await expect(ctx.markDispatchUnknownBatch(["busy"])).rejects.toThrow(/does not own/);
      expect(() => store.reconcileUnknown("a", { action: "allow_retry" })).toThrow(
        ActiveDispatchInFlightError,
      );
      const nested = await store.runBatch(["a", "c"], async (inner) => [...inner.busy]);
      expect(nested).toEqual(["a"]);
    });
    release();
    await held;
  });
});

describe("clean-room discipline", () => {
  const packageDir = join(import.meta.dirname, "..");
  const publicFiles = [
    ...["src", "test"].flatMap((dir) =>
      readdirSync(join(packageDir, dir)).map((file) => join(packageDir, dir, file)),
    ),
    join(packageDir, "README.md"),
  ];
  // Generic shapes only, so this public file names no private system.
  const denylist: readonly RegExp[] = [
    // Absolute home or server paths.
    /(?<![\w.:/-])\/(?:srv|home|Users|root|opt)\/[\w.-]+/,
    /\b[A-Za-z]:\\Users\\/,
    // Live credential shapes.
    /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
    /\b[rs]k_live_[0-9A-Za-z]{8,}/,
    /\bAKIA[0-9A-Z]{16}\b/,
    /\bgh[opsu]_[0-9A-Za-z]{30,}/,
    /\bxox[abprs]-[0-9A-Za-z-]{10,}/,
    // Internal ticket identifiers. Standards names such as UTF-8 are allowed.
    /\b(?!(?:UTF|SHA|RFC|ISO)-)[A-Z][0-9A-Z]*-\d+[a-z]?\b/,
    // Internal hostnames.
    /\b[\w-]+\.(?:internal|corp|lan)\b/,
  ];

  it("ships no local paths, credentials, internal tickets, or internal hostnames in public files", () => {
    for (const file of publicFiles) {
      const text = readFileSync(file, "utf8");
      for (const pattern of denylist) {
        expect(text, `${file} matches ${pattern}`).not.toMatch(pattern);
      }
    }
  });

  it("detects each denied shape", () => {
    // Built from fragments so this file never contains a literal match.
    const samples = [
      ["", "srv", "x"].join("/"),
      ["C:", "Users", "x"].join("\\"),
      ["-----BEGIN RSA", "PRIVATE KEY-----"].join(" "),
      ["sk", "live", "a".repeat(8)].join("_"),
      ["AKIA", "A".repeat(16)].join(""),
      ["ghp", "a".repeat(30)].join("_"),
      ["xoxb", "0123456789"].join("-"),
      ["OPS", "1234"].join("-"),
      ["build", "internal"].join("."),
    ];
    expect(samples).toHaveLength(denylist.length);
    denylist.forEach((pattern, i) => expect(samples[i]).toMatch(pattern));
  });
});

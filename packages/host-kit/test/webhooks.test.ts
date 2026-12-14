import { randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  customersDataRequestPayload,
  customersRedactPayload,
  randomNumericId,
  randomSecret,
  shopRedactPayload,
  signedWebhook,
} from "../src/testing/fixtures.ts";
import { createFakeWorld, type FakeWorld } from "../src/testing/world.ts";
import {
  createMemoryDeliveryLog,
  createWebhookReceiver,
  type WebhookDeps,
} from "../src/webhooks/index.ts";
import { tenantKeyToString } from "../src/tenancy/index.ts";

const KINDS = ["shopify", "commerce"] as const;
/** A receiver made for one delivery. For tests that give their own deps and need no state kept between deliveries. */
const receiveOnce = (
  deps: WebhookDeps,
  input: Parameters<ReturnType<typeof createWebhookReceiver>["receive"]>[0],
) => createWebhookReceiver(deps).receive(input);
const secretOf = (world: FakeWorld, index = 0) =>
  world.fake.apps.find((a) => a.shops.includes(world.shop(index)))!.clientSecret;

function signFor(
  world: FakeWorld,
  topic: string,
  body: unknown,
  extra: { index?: number; webhookId?: string; headersShop?: string; triggeredAt?: Date } = {},
) {
  const index = extra.index ?? 0;
  return signedWebhook({
    secret: secretOf(world, index),
    topic,
    shopDomain: extra.headersShop ?? world.shop(index),
    body,
    ...(extra.webhookId ? { webhookId: extra.webhookId } : {}),
    ...(extra.triggeredAt ? { triggeredAt: extra.triggeredAt } : {}),
  });
}

function deferred() {
  const gate: { promise: Promise<void>; resolve: () => void } = {
    promise: Promise.resolve(),
    resolve: () => undefined,
  };
  gate.promise = new Promise<void>((resolve) => (gate.resolve = resolve));
  return gate;
}

const privacyShop = (world: FakeWorld, index = 0) => ({
  shopId: world.fake.shops[index]!.shopId,
  shopDomain: world.shop(index),
});

describe.each(KINDS)("%s: signature", (kind) => {
  it("accepts a delivery signed by the host, and tells the app what it was", async () => {
    const world = createFakeWorld(kind);
    const grant = await world.installShop();
    const signed = signFor(world, "products/update", { id: 1 });
    const handled: string[] = [];
    const response = await receiveOnce(
      {
        ...world.webhooks,
        topics: { "products/update": (event) => (handled.push(event.rawBody), Promise.resolve()) },
      },
      { rawBody: signed.body, headers: signed.headers },
    );
    expect(response).toMatchObject({ status: 200, outcome: "processed", topic: "products/update" });
    expect(response.delivery).toMatchObject({
      topic: "products/update",
      shop: world.shop(),
      webhookId: signed.headers["x-shopify-webhook-id"],
      eventId: signed.headers["x-shopify-event-id"],
    });
    expect(response.tenant).toEqual(grant.tenant);
    expect(handled).toEqual([signed.body]);
  });

  it("refuses a wrong signature and runs no handler", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const forged = signedWebhook({
      secret: randomSecret(),
      topic: "customers/redact",
      shopDomain: world.shop(),
      body: customersRedactPayload(privacyShop(world), randomNumericId(8)),
    });
    expect(await world.deliver(forged)).toMatchObject({
      status: 401,
      outcome: "invalid_signature",
    });
    expect(world.erasures).toEqual([]);
  });

  it("refuses a body that was changed after signing", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const signed = signFor(
      world,
      "customers/redact",
      customersRedactPayload(privacyShop(world), "111"),
    );
    const tampered = { ...signed, body: signed.body.replace("111", "222") };
    expect(await world.deliver(tampered)).toMatchObject({
      status: 401,
      outcome: "invalid_signature",
    });
    expect(world.erasures).toEqual([]);
  });

  it("checks the raw body, so a body with non-ASCII text passes and the same text re-encoded does not", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const body = JSON.stringify({ note: "café 日本語 😀", id: 1 });
    const signed = signFor(world, "products/update", body);
    expect(await world.deliver(signed)).toMatchObject({ status: 200 });
    // The same JSON with the escapes spelled out is a different byte string.
    const reescaped = {
      ...signed,
      body: JSON.stringify(JSON.parse(body)).replace(
        /[\u0080-￿]/g,
        (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`,
      ),
    };
    expect(await world.deliver(reescaped)).toMatchObject({ status: 401 });
  });

  it("takes the body as bytes as well as text", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const signed = signFor(world, "products/update", { id: 2, name: "café" });
    const response = await receiveOnce(world.webhooks, {
      rawBody: new TextEncoder().encode(signed.body),
      headers: signed.headers,
    });
    expect(response).toMatchObject({ status: 200, topic: "products/update" });
  });

  it("answers 400 to bytes that are not text, because nothing can be checked", async () => {
    const world = createFakeWorld(kind);
    const signed = signFor(world, "products/update", {});
    const response = await receiveOnce(world.webhooks, {
      rawBody: new Uint8Array([0xff, 0xfe, 0xfd]),
      headers: signed.headers,
    });
    expect(response).toMatchObject({ status: 400, outcome: "malformed" });
  });

  it("answers 400 when the signature is good and a required header is missing", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const signed = signFor(world, "products/update", { id: 1 });
    const { "x-shopify-webhook-id": _dropped, ...headers } = signed.headers;
    expect(await receiveOnce(world.webhooks, { rawBody: signed.body, headers })).toMatchObject({
      status: 400,
      outcome: "missing_headers",
    });
  });

  it("accepts a Headers object as well as a plain record", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const signed = signFor(world, "products/update", { id: 1 });
    expect(
      await receiveOnce(world.webhooks, {
        rawBody: signed.body,
        headers: new Headers(signed.headers),
      }),
    ).toMatchObject({ status: 200 });
  });
});

describe("the shop header only picks which secret to check", () => {
  it("Commerce: a delivery for a shop with no registered app is refused as a bad signature", async () => {
    const world = createFakeWorld("commerce");
    const signed = signedWebhook({
      secret: randomSecret(),
      topic: "products/update",
      shopDomain: "stranger.myshopify.com",
      body: {},
    });
    expect(await world.deliver(signed)).toMatchObject({
      status: 401,
      outcome: "invalid_signature",
    });
  });

  it("Commerce: shop B's secret does not pass for shop A's header", async () => {
    const world = createFakeWorld("commerce", { shops: 2 });
    await world.installShop(0);
    await world.installShop(1);
    const signedWithB = signedWebhook({
      secret: secretOf(world, 1),
      topic: "products/update",
      shopDomain: world.shop(0),
      body: {},
    });
    expect(await world.deliver(signedWithB)).toMatchObject({
      status: 401,
      outcome: "invalid_signature",
    });
  });

  it("a delivery for a shop the app never installed on is not run: a privacy topic is retried, any other acknowledged", async () => {
    const world = createFakeWorld("shopify");
    const signed = signFor(
      world,
      "customers/redact",
      customersRedactPayload(privacyShop(world), "5"),
    );
    // A privacy request for a shop the app cannot find is not a quiet case: an erasure may be owed, so the host retries.
    expect(await world.deliver(signed)).toMatchObject({
      status: 503,
      outcome: "privacy_unknown_tenant",
    });
    expect(world.erasures).toEqual([]);
    expect(await world.deliver(signFor(world, "products/update", { id: 1 }))).toMatchObject({
      status: 200,
      outcome: "unknown_tenant",
    });
  });
});

describe.each(KINDS)("%s: duplicates and failures", (kind) => {
  it("drops a repeat of the same webhook id, and runs the handler once", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const signed = signFor(world, "products/update", { id: 1 });
    let calls = 0;
    const deps: WebhookDeps = {
      ...world.webhooks,
      topics: { "products/update": () => (calls++, Promise.resolve()) },
    };
    expect(
      await receiveOnce(deps, { rawBody: signed.body, headers: signed.headers }),
    ).toMatchObject({ status: 200, outcome: "processed" });
    expect(
      await receiveOnce(deps, { rawBody: signed.body, headers: signed.headers }),
    ).toMatchObject({ status: 200, outcome: "duplicate" });
    expect(calls).toBe(1);
  });

  it("does not count a delivery as seen until its handler has succeeded, so the host's retry is run", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const signed = signFor(world, "products/update", { id: 1 });
    let calls = 0;
    const flaky: WebhookDeps = {
      ...world.webhooks,
      topics: {
        "products/update": () => {
          calls++;
          return calls === 1 ? Promise.reject(new Error("database is down")) : Promise.resolve();
        },
      },
    };
    expect(
      await receiveOnce(flaky, { rawBody: signed.body, headers: signed.headers }),
    ).toMatchObject({ status: 500, outcome: "handler_failed" });
    expect(
      await receiveOnce(flaky, { rawBody: signed.body, headers: signed.headers }),
    ).toMatchObject({ status: 200, outcome: "processed" });
    expect(
      await receiveOnce(flaky, { rawBody: signed.body, headers: signed.headers }),
    ).toMatchObject({ outcome: "duplicate" });
    expect(calls).toBe(2);
  });

  it("answers a repeat that arrives while the first is still running with 503, so the host tries later", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const signed = signFor(world, "products/update", { id: 1 });
    const gate = deferred();
    let calls = 0;
    const slow: WebhookDeps = {
      ...world.webhooks,
      topics: { "products/update": async () => (calls++, await gate.promise) },
    };
    const first = receiveOnce(slow, { rawBody: signed.body, headers: signed.headers });
    await new Promise((r) => setTimeout(r, 20));
    expect(
      await receiveOnce(slow, { rawBody: signed.body, headers: signed.headers }),
    ).toMatchObject({ status: 503, outcome: "in_flight" });
    gate.resolve();
    expect(await first).toMatchObject({ status: 200, outcome: "processed" });
    expect(calls).toBe(1);
  });

  it("takes an unhandled topic as done, so the host stops sending it", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    expect(await world.deliver(signFor(world, "orders/create", { id: 1 }))).toMatchObject({
      status: 200,
      outcome: "unhandled_topic",
    });
  });
});

describe("dedupe is per tenant", () => {
  it("runs the same webhook id for two shops of one app", async () => {
    const world = createFakeWorld("shopify", { shops: 2 });
    await world.installShop(0);
    await world.installShop(1);
    const id = randomUUID();
    let calls = 0;
    const deps: WebhookDeps = {
      ...world.webhooks,
      topics: { "products/update": () => (calls++, Promise.resolve()) },
    };
    for (const index of [0, 1]) {
      const signed = signFor(world, "products/update", { id: 1 }, { index, webhookId: id });
      expect(
        await receiveOnce(deps, { rawBody: signed.body, headers: signed.headers }),
      ).toMatchObject({ outcome: "processed" });
    }
    expect(calls).toBe(2);
  });
});

describe("the in-memory delivery log", () => {
  it("lets another claim in after a lease has run out, so a crashed handler does not block the retry for good", async () => {
    let now = 1_000;
    const log = createMemoryDeliveryLog({ now: () => now, leaseMs: 60_000 });
    expect(await log.claim("a")).toBe("claimed");
    expect(await log.claim("a")).toBe("in_flight");
    now += 61_000;
    expect(await log.claim("a")).toBe("claimed");
    await log.complete("a");
    expect(await log.claim("a")).toBe("processed");
  });
});

describe.each(KINDS)("%s: the three privacy topics reach one erasure handler", (kind) => {
  it("customers/data_request", async () => {
    const world = createFakeWorld(kind);
    const grant = await world.installShop();
    const signed = signFor(
      world,
      "customers/data_request",
      customersDataRequestPayload(privacyShop(world), "5551234", { email: "x@example.invalid" }),
    );
    expect(await world.deliver(signed)).toMatchObject({ status: 200, outcome: "processed" });
    expect(world.erasures).toHaveLength(1);
    expect(world.erasures[0]).toMatchObject({
      kind: "customer_data_request",
      tenant: grant.tenant,
      customerId: "5551234",
      webhookId: signed.headers["x-shopify-webhook-id"],
    });
  });

  it("customers/redact, by customer id, with no email needed", async () => {
    const world = createFakeWorld(kind);
    const grant = await world.installShop();
    const signed = signFor(
      world,
      "customers/redact",
      customersRedactPayload(privacyShop(world), "777"),
    );
    expect(await world.deliver(signed)).toMatchObject({ status: 200, outcome: "processed" });
    expect(world.erasures[0]).toMatchObject({
      kind: "customer_redact",
      tenant: grant.tenant,
      customerId: "777",
    });
  });

  it("refuses a customer topic that carries no customer id", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const body = { shop_id: 1, shop_domain: world.shop() };
    expect(await world.deliver(signFor(world, "customers/redact", body))).toMatchObject({
      status: 400,
      outcome: "malformed",
    });
    expect(world.erasures).toEqual([]);
  });

  it("refuses a body that does not fit the topic in the header (the header is not signed)", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    expect(await world.deliver(signFor(world, "customers/redact", { id: 1 }))).toMatchObject({
      status: 400,
      outcome: "malformed",
    });
    expect(world.erasures).toEqual([]);
  });
});

describe("erasure follows the verified shop, not the body", () => {
  it("refuses a delivery whose body names another shop than its header does", async () => {
    // Shopify signs the body only. A header swapped on a captured delivery must not move an erasure to another shop.
    const world = createFakeWorld("shopify", { shops: 2 });
    await world.installShop(0);
    await world.installShop(1);
    const body = customersRedactPayload(privacyShop(world, 0), "42");
    const swapped = signFor(world, "customers/redact", body, { headersShop: world.shop(1) });
    expect(await world.deliver(swapped)).toMatchObject({ status: 400, outcome: "malformed" });
    expect(world.erasures).toEqual([]);
  });

  it("files the request under the tenant of the verified header even when two shops share one app", async () => {
    const world = createFakeWorld("shopify", { shops: 2 });
    const [a, b] = [await world.installShop(0), await world.installShop(1)];
    await world.deliver(
      signFor(world, "customers/redact", customersRedactPayload(privacyShop(world, 1), "42"), {
        index: 1,
      }),
    );
    expect(world.erasures).toHaveLength(1);
    expect(tenantKeyToString(world.erasures[0]!.tenant)).toBe(tenantKeyToString(b.tenant));
    expect(tenantKeyToString(world.erasures[0]!.tenant)).not.toBe(tenantKeyToString(a.tenant));
  });
});

const bodyFor = (world: FakeWorld, topic: string) =>
  topic === "customers/data_request"
    ? customersDataRequestPayload(privacyShop(world), "909")
    : topic === "customers/redact"
      ? customersRedactPayload(privacyShop(world), "909")
      : shopRedactPayload(privacyShop(world));

describe.each(KINDS)("%s: a signed body replayed under another topic is refused", (kind) => {
  // Shopify signs the body only. The topic and shop headers are free, so a captured delivery can be sent again as another topic.
  const SWAPS = [
    ["customers/data_request", "customers/redact"],
    ["customers/redact", "customers/data_request"],
    ["shop/redact", "customers/redact"],
    ["shop/redact", "customers/data_request"],
  ] as const;
  it.each(SWAPS)("a %s body sent as %s", async (from, to) => {
    const world = createFakeWorld(kind);
    const grant = await world.installShop();
    const signed = signFor(world, from, bodyFor(world, from));
    const replayed = {
      ...signed,
      headers: { ...signed.headers, "x-shopify-topic": to, "x-shopify-webhook-id": randomUUID() },
    };
    expect(await world.deliver(replayed)).toMatchObject({ status: 400, outcome: "malformed" });
    expect(world.erasures).toEqual([]);
    expect(await world.custody.get({ tenant: grant.tenant, app: "reviews" })).toBeDefined();
  });

  it("a customer topic body with only a customer id is not enough", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    expect(
      await world.deliver(signFor(world, "customers/redact", { id: 1, customer: { id: 5 } })),
    ).toMatchObject({ status: 400 });
    expect(world.erasures).toEqual([]);
  });
});

describe("tenant lookup", () => {
  it("is told the deployment as well as the shop, so two deployments with one shop name stay apart", async () => {
    const world = createFakeWorld("commerce");
    await world.installShop();
    const seen: unknown[] = [];
    const deps: WebhookDeps = {
      ...world.webhooks,
      tenants: (lookup) => (seen.push(lookup), Promise.resolve(undefined)),
    };
    const signed = signFor(world, "products/update", {});
    await receiveOnce(deps, { rawBody: signed.body, headers: signed.headers });
    expect(seen).toEqual([
      { host: "commerce", deployment: world.host.deployment, shop: world.shop() },
    ]);
  });
});

describe("raw body bytes", () => {
  it("keeps a leading byte order mark, because the signature covers it", async () => {
    const world = createFakeWorld("shopify");
    await world.installShop();
    const signed = signFor(world, "products/update", '\ufeff{"id":1}');
    const bytes = new TextEncoder().encode(signed.body);
    expect([bytes[0], bytes[1], bytes[2]]).toEqual([0xef, 0xbb, 0xbf]);
    expect(
      await receiveOnce(world.webhooks, { rawBody: bytes, headers: signed.headers }),
    ).toMatchObject({ status: 200 });
  });
});

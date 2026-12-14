// `app/uninstalled` and `shop/redact`. The kit checks, records and passes each delivery on to the app with what the
// host says about the held token, and never ends a token or erases anything itself. A `shop/redact` body is the same
// bytes every time for a shop, and `app/uninstalled` carries the shop object other topics carry too, so a replay
// cannot be told from a real delivery. The rv9 part 2 scenarios (chain, redact-replay, toctou) are ported here.
import { randomUUID } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  customersRedactPayload,
  shopRedactPayload,
  signedWebhook,
} from "../src/testing/fixtures.ts";
import { createFakeWorld, WORLD_APP, type FakeWorld } from "../src/testing/world.ts";
import { createTokenRefresher } from "../src/oauth/index.ts";
import { releaseToken, type GrantRef, type TokenCustody } from "../src/tokens/index.ts";
import {
  checkHost,
  createWebhookReceiver,
  type ShopLifecycleEvent,
} from "../src/webhooks/index.ts";

const KINDS = ["shopify", "commerce"] as const;
const HOUR_MS = 3600 * 1000;

const secretOf = (world: FakeWorld, index = 0) =>
  world.fake.apps.find((a) => a.shops.includes(world.shop(index)))!.clientSecret;
const sign = (world: FakeWorld, topic: string, body: unknown, index = 0) =>
  signedWebhook({ secret: secretOf(world, index), topic, shopDomain: world.shop(index), body });
/** The same signed body with a new webhook id, as anyone who captured it can send it. */
const replay = (signed: ReturnType<typeof sign>) => ({
  body: signed.body,
  headers: { ...signed.headers, "x-shopify-webhook-id": randomUUID() },
});
/** The shop object, as `app/uninstalled` carries it, and `shop/update` too. */
const shopObject = (world: FakeWorld, index = 0) => ({
  id: Number(world.fake.shops[index]!.shopId),
  domain: world.shop(index),
  myshopify_domain: world.shop(index),
});
const redactBody = (world: FakeWorld, index = 0) =>
  shopRedactPayload({ shopId: world.fake.shops[index]!.shopId, shopDomain: world.shop(index) });
const BODIES = [
  ["app/uninstalled", shopObject],
  ["shop/redact", redactBody],
] as const;
const installed = async (world: FakeWorld, index = 0): Promise<GrantRef> => ({
  tenant: (await world.installShop(index)).tenant,
  app: WORLD_APP,
});
const heldGrantId = async (world: FakeWorld, grant: GrantRef) =>
  (await world.custody.get(grant))?.grantId;
const last = (world: FakeWorld): ShopLifecycleEvent => world.lifecycle.at(-1)!;

const refuse = () => Promise.reject(new Error("the kit wrote to custody"));

/** No path in the kit ends a token, erases anything or uninstalls. */
async function nothingDestroyed(world: FakeWorld, grant: GrantRef) {
  expect(await world.custody.get(grant)).toBeDefined();
  expect(world.erasures).toEqual([]);
}

afterEach(() => vi.useRealTimers());

describe.each(KINDS)("%s: app/uninstalled and shop/redact reach the app", (kind) => {
  it.each(BODIES)(
    "%s after a real uninstall: once per delivery, with the held token's grant, and the host says not live",
    async (topic, body) => {
      const world = createFakeWorld(kind);
      const grant = await installed(world);
      const grantId = await heldGrantId(world, grant);
      await world.uninstallOnHost();
      const signed = sign(world, topic, body(world));
      expect(await world.deliver(signed)).toMatchObject({
        status: 200,
        outcome: "processed",
        topic,
      });
      expect(await world.deliver(signed)).toMatchObject({ status: 200, outcome: "duplicate" });
      expect(world.lifecycle).toEqual([
        expect.objectContaining({
          tenant: grant.tenant,
          shop: world.shop(),
          topic,
          webhookId: signed.headers["x-shopify-webhook-id"],
          tokenHeld: true,
          grantId,
          hostAnswer: { status: "not_live", reason: "unauthorized" },
        }),
      ]);
      expect(last(world).firstSeenAt).toEqual(last(world).receivedAt);
      await nothingDestroyed(world, grant);
    },
  );

  it.each(BODIES)("%s on a live install: the host says live", async (topic, body) => {
    const world = createFakeWorld(kind);
    const grant = await installed(world);
    expect(await world.deliver(sign(world, topic, body(world)))).toMatchObject({ status: 200 });
    expect(last(world)).toMatchObject({
      topic,
      tokenHeld: true,
      hostAnswer: { status: "live", reason: "probe_ok" },
    });
    await nothingDestroyed(world, grant);
    expect(world.fake.isInstalled(world.shop())).toBe(true);
  });

  it.each(BODIES)("%s with no token held: tokenHeld is false", async (topic, body) => {
    const world = createFakeWorld(kind);
    const grant = await installed(world);
    await world.uninstallOnHost();
    expect(
      await releaseToken(world.custody, grant, { grantId: (await heldGrantId(world, grant))! }),
    ).toBe(true);
    expect(await world.deliver(sign(world, topic, body(world)))).toMatchObject({ status: 200 });
    expect(last(world)).toMatchObject({
      topic,
      tokenHeld: false,
      grantId: undefined,
      hostAnswer: { status: "unknown", reason: "no_token" },
    });
  });

  it.each(BODIES)(
    "%s: a callback that throws answers 500, and the host's retry reaches the app again",
    async (topic, body) => {
      const world = createFakeWorld(kind);
      await world.installShop();
      let calls = 0;
      const receiver = createWebhookReceiver({
        ...world.webhooks,
        onShopLifecycle: () =>
          ++calls === 1 ? Promise.reject(new Error("db")) : Promise.resolve(),
      });
      const signed = sign(world, topic, body(world));
      const input = { rawBody: signed.body, headers: signed.headers };
      expect(await receiver.receive(input)).toMatchObject({
        status: 500,
        outcome: "handler_failed",
      });
      expect(await receiver.receive(input)).toMatchObject({ status: 200, outcome: "processed" });
      expect(await receiver.receive(input)).toMatchObject({ outcome: "duplicate" });
      expect(calls).toBe(2);
    },
  );

  it.each(BODIES)("%s with a bad signature is refused 401", async (topic, body) => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const forged = signedWebhook({
      secret: "not-the-secret",
      topic,
      shopDomain: world.shop(),
      body: body(world),
    });
    expect(await world.deliver(forged)).toMatchObject({ status: 401 });
    expect(world.lifecycle).toEqual([]);
  });

  it.each(BODIES)(
    "%s for a shop no tenant matches answers 503, so the host retries",
    async (topic, body) => {
      const world = createFakeWorld(kind);
      await world.installShop();
      const receiver = createWebhookReceiver({
        ...world.webhooks,
        tenants: () => Promise.resolve(undefined),
      });
      const signed = sign(world, topic, body(world));
      expect(
        await receiver.receive({ rawBody: signed.body, headers: signed.headers }),
      ).toMatchObject({ status: 503 });
      expect(world.lifecycle).toEqual([]);
    },
  );

  it.each(BODIES)(
    "%s whose body names another shop is refused 400 unless the signature proves the shop",
    async (topic, body) => {
      const world = createFakeWorld(kind, { shops: 2 });
      const grant = await installed(world, 1);
      const signed = sign(world, topic, body(world, 0), 1);
      // On Commerce each shop has its own secret, so the signature proves the header's shop. The shop field of a
      // Commerce `app/uninstalled` body is not that shop's domain (the host's `myshopifyDomain` is its public host).
      const proven = kind === "commerce" && topic === "app/uninstalled";
      expect(await world.deliver(signed)).toMatchObject(
        proven ? { status: 200, outcome: "processed" } : { status: 400, outcome: "malformed" },
      );
      expect(world.lifecycle.map((e) => e.shop)).toEqual(proven ? [world.shop(1)] : []);
      await nothingDestroyed(world, grant);
    },
  );
});

describe("commerce: a shop the adapter holds no credentials for", () => {
  it.each(BODIES)("%s answers 503, so the host retries", async (topic) => {
    const world = createFakeWorld("commerce");
    await world.installShop();
    const stranger = signedWebhook({
      secret: "x",
      topic,
      shopDomain: "gone.myshopify.com",
      body: {},
    });
    expect(await world.deliver(stranger)).toMatchObject({ status: 503 });
  });
});

describe.each(KINDS)("%s: a replayed body is recorded and passed on", (kind) => {
  it.each(BODIES)(
    "%s replayed after a reinstall reaches the app with when it was first seen, and nothing is destroyed",
    async (topic, body) => {
      const world = createFakeWorld(kind);
      const first = await installed(world);
      await world.uninstallOnHost();
      const signed = sign(world, topic, body(world));
      await world.deliver(signed);
      const seen = last(world);
      const grant = await installed(world);
      expect(await world.deliver(replay(signed))).toMatchObject({
        status: 200,
        outcome: "processed",
      });
      expect(world.lifecycle).toHaveLength(2);
      expect(last(world)).toMatchObject({
        topic,
        tokenHeld: true,
        grantId: await heldGrantId(world, grant),
        firstSeenAt: seen.receivedAt,
        hostAnswer: { status: "live" },
      });
      expect(last(world).grantId).not.toBe(seen.grantId);
      await nothingDestroyed(world, first);
      expect(world.fake.isInstalled(world.shop())).toBe(true);
    },
  );
});

describe.each(KINDS)(
  "%s: rv9 part 2, ported: no path in the kit ends a token or erases",
  (kind) => {
    it("chain: a replayed shop/redact on a live shop, a re-consent, then two hours", async () => {
      const world = createFakeWorld(kind);
      const grant = await installed(world);
      const signed = sign(world, "shop/redact", redactBody(world));
      await world.deliver(signed);
      expect(last(world).hostAnswer).toEqual({ status: "live", reason: "probe_ok" });

      // The kit never blocks a sign-in: the merchant's re-consent goes through.
      const again = await world.tryInstallShop(0, { priorState: "active" });
      expect(again.ok).toBe(true);
      const grantId = await heldGrantId(world, grant);

      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(Date.now() + 2 * HOUR_MS);
      await world.deliver(replay(signed));
      // An expiring token past its hour cannot be checked without a refresh, so the answer is unknown, never not_live.
      expect(last(world)).toMatchObject({
        grantId,
        hostAnswer:
          kind === "shopify"
            ? { status: "unknown", reason: "access_token_expired" }
            : { status: "live", reason: "probe_ok" },
      });
      await nothingDestroyed(world, grant);
      expect(await heldGrantId(world, grant)).toBe(grantId);
      expect(world.fake.isInstalled(world.shop())).toBe(true);
    });

    it("redact-replay a: a replayed shop/redact during a host outage is unknown, never not_live", async () => {
      const world = createFakeWorld(kind);
      const grant = await installed(world);
      world.fake.outage(true);
      expect(await world.deliver(sign(world, "shop/redact", redactBody(world)))).toMatchObject({
        status: 200,
        outcome: "processed",
      });
      world.fake.outage(false);
      expect(last(world).hostAnswer).toEqual({ status: "unknown", reason: "unavailable" });
      await nothingDestroyed(world, grant);
      expect(world.fake.isInstalled(world.shop())).toBe(true);
    });

    it("redact-replay b: a re-consent while a replayed shop/redact is on record still signs in", async () => {
      const world = createFakeWorld(kind);
      const grant = await installed(world);
      const signed = sign(world, "shop/redact", redactBody(world));
      await world.deliver(signed);
      const again = await world.tryInstallShop(0, { priorState: "active" });
      expect(again.ok).toBe(true);
      await world.deliver(replay(signed));
      expect(last(world).hostAnswer).toEqual({ status: "live", reason: "probe_ok" });
      await nothingDestroyed(world, grant);
    });

    it("toctou: a shop/update body sent as app/uninstalled is passed on, and a release with its grant id after a reinstall refuses", async () => {
      const world = createFakeWorld(kind);
      const grant = await installed(world);
      const captured = sign(world, "shop/update", shopObject(world));
      world.fake.outage(true);
      const response = await world.deliver({
        body: captured.body,
        headers: {
          ...captured.headers,
          "x-shopify-topic": "app/uninstalled",
          "x-shopify-webhook-id": randomUUID(),
        },
      });
      world.fake.outage(false);
      // The documented limit: the shop object is the same bytes on both topics, so the kit passes it on.
      expect(response).toMatchObject({ status: 200, outcome: "processed" });
      const event = last(world);
      expect(event).toMatchObject({
        topic: "app/uninstalled",
        hostAnswer: { status: "unknown", reason: "unavailable" },
      });

      await world.installShop();
      const later = await heldGrantId(world, grant);
      expect(later).not.toBe(event.grantId);
      expect(await releaseToken(world.custody, grant, { grantId: event.grantId! })).toBe(false);
      expect(await heldGrantId(world, grant)).toBe(later);
      await nothingDestroyed(world, grant);
      expect(world.fake.isInstalled(world.shop())).toBe(true);
    });

    it("the receiver needs no way to write or delete a token", async () => {
      const world = createFakeWorld(kind);
      const grant = await installed(world);
      const readOnly: TokenCustody = {
        get: (g) => world.custody.get(g),
        put: refuse,
        delete: refuse,
      };
      const receiver = createWebhookReceiver({ ...world.webhooks, custody: readOnly });
      const deliver = (topic: string, body: unknown) => {
        const signed = sign(world, topic, body);
        return receiver.receive({ rawBody: signed.body, headers: signed.headers });
      };
      const outcomes = [];
      for (const [topic, body] of BODIES) outcomes.push((await deliver(topic, body(world))).status);
      world.fake.outage(true);
      for (const [topic, body] of BODIES) outcomes.push((await deliver(topic, body(world))).status);
      world.fake.outage(false);
      await world.uninstallOnHost();
      for (const [topic, body] of BODIES) outcomes.push((await deliver(topic, body(world))).status);
      expect(outcomes).toEqual([200, 200, 200, 200, 200, 200]);
      expect(world.lifecycle).toHaveLength(6);
      await nothingDestroyed(world, grant);
    });
  },
);

describe.each(KINDS)("%s: the host check", (kind) => {
  it("a host outage gives unknown, not not_live, even for a token the host has ended", async () => {
    const world = createFakeWorld(kind);
    const grant = await installed(world);
    await world.uninstallOnHost();
    world.fake.outage(true);
    for (const [topic, body] of BODIES) await world.deliver(sign(world, topic, body(world)));
    expect(world.lifecycle.map((e) => e.hostAnswer)).toEqual([
      { status: "unknown", reason: "unavailable" },
      { status: "unknown", reason: "unavailable" },
    ]);
    expect((await checkHost(world.webhooks, grant, world.shop())).hostAnswer).toEqual({
      status: "unknown",
      reason: "unavailable",
    });
    world.fake.outage(false);
    expect((await checkHost(world.webhooks, grant, world.shop())).hostAnswer).toEqual({
      status: "not_live",
      reason: "unauthorized",
    });
  });

  it("a 403 (a suspended, frozen or locked shop, or a missing scope) gives unknown", async () => {
    const world = createFakeWorld(kind);
    const grant = await installed(world);
    world.fake.failAdmin(403);
    await world.deliver(sign(world, "app/uninstalled", shopObject(world)));
    expect(last(world).hostAnswer).toEqual({ status: "unknown", reason: "forbidden" });
    await nothingDestroyed(world, grant);
  });

  it("the app's fresh check before a release: not live, then the release ends the token", async () => {
    const world = createFakeWorld(kind);
    const grant = await installed(world);
    expect(await checkHost(world.webhooks, grant, world.shop())).toMatchObject({
      tokenHeld: true,
      hostAnswer: { status: "live" },
    });
    await world.uninstallOnHost();
    const check = await checkHost(world.webhooks, grant, world.shop());
    expect(check).toMatchObject({ tokenHeld: true, hostAnswer: { status: "not_live" } });
    expect(await releaseToken(world.custody, grant, { grantId: check.grantId! })).toBe(true);
    expect(await world.custody.get(grant)).toBeUndefined();
  });

  it("a token issued for another shop is not sent to this one", async () => {
    const world = createFakeWorld(kind, { shops: 2 });
    const grant = await installed(world, 0);
    expect((await checkHost(world.webhooks, grant, world.shop(1))).hostAnswer).toEqual({
      status: "unknown",
      reason: "shop_mismatch",
    });
  });
});

describe("shopify: an expired access token", () => {
  it("is unknown and the host is not called: a 401 for an expired token proves nothing", async () => {
    const world = createFakeWorld("shopify");
    const grant = await installed(world);
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Date.now() + 2 * HOUR_MS);
    const calls = world.fake.requests.length;
    await world.deliver(sign(world, "shop/redact", redactBody(world)));
    expect(last(world).hostAnswer).toEqual({ status: "unknown", reason: "access_token_expired" });
    expect(world.fake.requests.length).toBe(calls);
    await nothingDestroyed(world, grant);
  });
});

describe("shopify: clock skew", () => {
  it("a 401 for a token whose record says minutes are left is unknown, so the operator flow keeps the token", async () => {
    const world = createFakeWorld("shopify");
    const grant = await installed(world);
    const record = (await world.custody.get(grant))!;
    if (record.mode !== "expiring") throw new Error("expected an expiring token");
    // Stored by an instance whose clock runs 10 minutes fast: the record ends 10 minutes after the host's token does.
    await world.custody.put(
      grant,
      { ...record, expiresAt: new Date(record.expiresAt.getTime() + 10 * 60_000) },
      record,
    );
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(record.expiresAt.getTime() + 2 * 60_000);
    await world.deliver(sign(world, "shop/redact", redactBody(world)));
    expect(last(world).hostAnswer).toEqual({ status: "unknown", reason: "access_token_expired" });
    expect((await checkHost(world.webhooks, grant, world.shop())).hostAnswer.status).toBe(
      "unknown",
    );
    expect(world.fake.isInstalled(world.shop())).toBe(true);
  });
});

describe.each(KINDS)("%s: releaseToken", (kind) => {
  it("refuses a stale grant id and keeps the later grant's token", async () => {
    const world = createFakeWorld(kind);
    const grant = await installed(world);
    const stale = (await heldGrantId(world, grant))!;
    await world.installShop();
    const current = (await heldGrantId(world, grant))!;
    expect(current).not.toBe(stale);
    expect(await releaseToken(world.custody, grant, { grantId: stale })).toBe(false);
    expect(await heldGrantId(world, grant)).toBe(current);
    expect(await releaseToken(world.custody, grant, { grantId: current })).toBe(true);
    expect(await world.custody.get(grant)).toBeUndefined();
  });
});

describe.each(KINDS)("%s: the body's topic", (kind) => {
  it("a shop/redact body sent first as customers/redact does not stop the real shop/redact later", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const signed = sign(world, "shop/redact", redactBody(world));
    const asCustomer = {
      body: signed.body,
      headers: {
        ...signed.headers,
        "x-shopify-topic": "customers/redact",
        "x-shopify-webhook-id": randomUUID(),
      },
    };
    expect(await world.deliver(asCustomer)).toMatchObject({ status: 400, outcome: "malformed" });
    expect(await world.deliver(signed)).toMatchObject({ status: 200, outcome: "processed" });
    expect(world.lifecycle.map((e) => e.topic)).toEqual(["shop/redact"]);
  });

  it.each(BODIES)("a customers/redact body sent as %s is refused 400", async (topic) => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const signed = sign(
      world,
      "customers/redact",
      customersRedactPayload(
        { shopId: world.fake.shops[0]!.shopId, shopDomain: world.shop() },
        "9",
      ),
    );
    const swapped = { ...signed, headers: { ...signed.headers, "x-shopify-topic": topic } };
    expect(await world.deliver(swapped)).toMatchObject({ status: 400, outcome: "malformed" });
    expect(world.lifecycle).toEqual([]);
    expect(world.erasures).toEqual([]);
  });
});

describe("commerce: app/uninstalled must be a shop object", () => {
  it("a body with both domains but no numeric id is refused 400", async () => {
    const world = createFakeWorld("commerce");
    await world.installShop();
    const signed = sign(world, "app/uninstalled", {
      id: "1",
      domain: world.shop(),
      myshopify_domain: world.shop(),
    });
    expect(await world.deliver(signed)).toMatchObject({ status: 400, outcome: "malformed" });
    expect(world.lifecycle).toEqual([]);
  });

  it("a products/update body sent as app/uninstalled is refused 400", async () => {
    const world = createFakeWorld("commerce");
    await world.installShop();
    const signed = sign(world, "products/update", { id: 1, title: "Hat", variants: [] });
    const swapped = {
      body: signed.body,
      headers: {
        ...signed.headers,
        "x-shopify-topic": "app/uninstalled",
        "x-shopify-webhook-id": randomUUID(),
      },
    };
    expect(await world.deliver(swapped)).toMatchObject({ status: 400, outcome: "malformed" });
    expect(world.lifecycle).toEqual([]);
  });
});

describe.each(KINDS)("%s: a reused webhook id", (kind) => {
  it.each(BODIES)("under another topic does not hide a %s delivery", async (topic, body) => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const genuine = sign(world, topic, body(world));
    const other = sign(world, "products/update", { id: 9 });
    const reused = {
      body: other.body,
      headers: {
        ...other.headers,
        "x-shopify-webhook-id": genuine.headers["x-shopify-webhook-id"]!,
      },
    };
    expect(await world.deliver(reused)).toMatchObject({ status: 200 });
    expect(await world.deliver(genuine)).toMatchObject({ status: 200, outcome: "processed" });
    expect(world.lifecycle).toHaveLength(1);
  });
});

describe("shopify: the refresher and the host check", () => {
  it("ensureFresh, then checkHost, gives a real answer for a token with 20 minutes left", async () => {
    const world = createFakeWorld("shopify");
    const grant = await installed(world);
    const record = (await world.custody.get(grant))!;
    if (record.mode !== "expiring") throw new Error("expected an expiring token");
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(record.expiresAt.getTime() - 20 * 60_000);
    const refresher = createTokenRefresher({ host: world.host, custody: world.custody });
    expect((await refresher.ensureFresh(grant, world.shop())).ok).toBe(true);
    expect((await checkHost(world.webhooks, grant, world.shop())).hostAnswer).toEqual({
      status: "live",
      reason: "probe_ok",
    });
  });

  it("after a real uninstall: not_live at once, unknown at 48 hours, and the not_live grant can still be released", async () => {
    const world = createFakeWorld("shopify");
    const grant = await installed(world);
    await world.uninstallOnHost();
    await world.deliver(sign(world, "app/uninstalled", shopObject(world)));
    const uninstalled = last(world);
    expect(uninstalled.hostAnswer.status).toBe("not_live");
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Date.now() + 48 * HOUR_MS);
    await world.deliver(sign(world, "shop/redact", redactBody(world)));
    expect(last(world).hostAnswer).toEqual({ status: "unknown", reason: "access_token_expired" });
    const refresher = createTokenRefresher({ host: world.host, custody: world.custody });
    expect(await refresher.ensureFresh(grant, world.shop())).toEqual({
      ok: false,
      error: "refresh_refused",
    });
    expect((await checkHost(world.webhooks, grant, world.shop())).hostAnswer.status).toBe(
      "unknown",
    );
    expect(await releaseToken(world.custody, grant, { grantId: uninstalled.grantId! })).toBe(true);
  });
});

describe.each(KINDS)("%s: a host that does not answer", (kind) => {
  it("is unknown after about 2 seconds, inside the host's 5-second limit", async () => {
    const world = createFakeWorld(kind);
    const grant = await installed(world);
    const silent = { ...world.host, withRoute: () => new Promise<never>(() => undefined) };
    const started = Date.now();
    const check = await checkHost({ ...world.webhooks, host: silent }, grant, world.shop());
    expect(check.hostAnswer).toEqual({ status: "unknown", reason: "unavailable" });
    expect(Date.now() - started).toBeLessThan(3_000);
  }, 6_000);

  it.each([402, 423])("a %s (a frozen or locked shop) is unknown", async (status) => {
    const world = createFakeWorld(kind);
    await world.installShop();
    world.fake.failAdmin(status);
    await world.deliver(sign(world, "shop/redact", redactBody(world)));
    expect(last(world).hostAnswer).toEqual({ status: "unknown", reason: "unavailable" });
  });
});

describe.each(KINDS)("%s: a refused lifecycle delivery is visible", (kind) => {
  it("a malformed app/uninstalled reaches the app's onLifecycleRefused, and still answers 400", async () => {
    const world = createFakeWorld(kind);
    const grant = await installed(world);
    const signed = sign(world, "app/uninstalled", { id: "not-a-number", title: "Hat" });
    expect(await world.deliver(signed)).toMatchObject({ status: 400, outcome: "malformed" });
    expect(world.refused).toEqual([
      expect.objectContaining({
        tenant: grant.tenant,
        shop: world.shop(),
        topic: "app/uninstalled",
        webhookId: signed.headers["x-shopify-webhook-id"],
        reason: kind === "commerce" ? "topic_mismatch" : "missing_shop",
      }),
    ]);
    expect(world.lifecycle).toEqual([]);
  });

  it("a hook that throws answers 500, so the host retries and the alert gets another chance", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const receiver = createWebhookReceiver({
      ...world.webhooks,
      onLifecycleRefused: () => Promise.reject(new Error("pager down")),
    });
    const signed = sign(world, "shop/redact", { shop_domain: world.shop(), customer: { id: 1 } });
    expect(await receiver.receive({ rawBody: signed.body, headers: signed.headers })).toMatchObject(
      { status: 500, outcome: "handler_failed" },
    );
  });
});

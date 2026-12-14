// Replays and the rollback in `completeOAuth`. Only the body of a webhook is signed, so anyone who holds one old signed
// body can send it again with a new webhook id and no time. `app/uninstalled` and `shop/redact` are in
// lifecycle.test.ts.
import { randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import { customersRedactPayload, signedWebhook } from "../src/testing/fixtures.ts";
import { createFakeWorld, type FakeWorld } from "../src/testing/world.ts";
import { createWebhookReceiver } from "../src/webhooks/index.ts";

const KINDS = ["shopify", "commerce"] as const;

const secretOf = (world: FakeWorld, index = 0) =>
  world.fake.apps.find((a) => a.shops.includes(world.shop(index)))!.clientSecret;
const sign = (world: FakeWorld, topic: string, body: unknown, index = 0) =>
  signedWebhook({ secret: secretOf(world, index), topic, shopDomain: world.shop(index), body });
/** The same signed body with a new webhook id, as an attacker who captured it would send it. */
const replay = (signed: ReturnType<typeof sign>) => ({
  body: signed.body,
  headers: { ...signed.headers, "x-shopify-webhook-id": randomUUID() },
});
const grantOf = async (world: FakeWorld) => {
  const grant = await world.installShop();
  return { tenant: grant.tenant, app: "reviews" };
};
/** A delivery for a shop the Commerce adapter holds no credentials for, as after they were dropped too early. */
const stranger = (topic: string) =>
  signedWebhook({ secret: "x", topic, shopDomain: "gone.myshopify.com", body: {} });
const customerBody = (world: FakeWorld, id = "4242") =>
  customersRedactPayload({ shopId: world.fake.shops[0]!.shopId, shopDomain: world.shop() }, id);

describe("a re-consent never uninstalls", () => {
  it.each(KINDS)(
    "reauth.ts (%s): a re-consent that fails to store its token uninstalls nothing, and reports the install broken",
    async (kind) => {
      const world = createFakeWorld(kind);
      const grant = await grantOf(world);
      const put = world.custody.put.bind(world.custody);
      world.custody.put = () => Promise.reject(new Error("database blip"));
      const again = await world.tryInstallShop();
      world.custody.put = put;

      expect(again).toMatchObject({
        ok: false,
        error: { code: "custody_failed", hostUninstall: "broken" },
      });
      expect(world.fake.isInstalled(world.shop())).toBe(true);
      expect(world.fake.queued()).toEqual([]);
      expect(await world.custody.get(grant)).toBeDefined();
    },
  );
});

describe("4. completeOAuth rolls back only a first grant", () => {
  it("a first grant whose check fails for a reason that may pass is not uninstalled", async () => {
    const world = createFakeWorld("shopify");
    world.fake.outage(true);
    const result = await world.tryInstallShop();
    expect(result).toMatchObject({
      ok: false,
      error: { code: "probe_failed", hostUninstall: "grant_live" },
    });
    expect(world.fake.isInstalled(world.shop())).toBe(true);
  });

  it("a re-consent that lacks a scope uninstalls nothing", async () => {
    const world = createFakeWorld("shopify", { scopes: ["write_products", "write_orders"] });
    const result = await world.tryInstallShop(0, { priorState: "scope_drift" });
    expect(result).toMatchObject({
      ok: false,
      error: { code: "scope_insufficient", hostUninstall: "kept" },
    });
    expect(world.fake.isInstalled(world.shop())).toBe(true);
  });
});

describe("6. a privacy delivery the app cannot place is retried, not dropped", () => {
  it.each(KINDS)("%s: an unknown tenant answers 503", async (kind) => {
    const world = createFakeWorld(kind);
    expect(await world.deliver(sign(world, "customers/redact", customerBody(world)))).toMatchObject(
      {
        status: 503,
        outcome: "privacy_unknown_tenant",
      },
    );
  });

  it.each(KINDS)("%s: a resolver that throws answers 503", async (kind) => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const receiver = createWebhookReceiver({
      ...world.webhooks,
      tenants: () => Promise.reject(new Error("database is down")),
    });
    for (const topic of ["customers/redact", "products/update"]) {
      const signed = sign(world, topic, topic === "customers/redact" ? customerBody(world) : {});
      expect(
        await receiver.receive({ rawBody: signed.body, headers: signed.headers }),
      ).toMatchObject({
        status: 503,
        outcome: "tenant_lookup_failed",
      });
    }
  });

  it("Commerce: a privacy delivery for a shop with no credentials answers 503, any other topic 401", async () => {
    const world = createFakeWorld("commerce");
    expect(await world.deliver(stranger("customers/redact"))).toMatchObject({
      status: 503,
      outcome: "privacy_no_credentials",
    });
    expect(await world.deliver(stranger("products/update"))).toMatchObject({
      status: 401,
      outcome: "invalid_signature",
    });
  });
});

describe("7. an app topic says what proves its tenant", () => {
  it.each([
    ["shopify", "header_only"],
    ["commerce", "signature"],
  ] as const)("%s: %s", async (kind, proof) => {
    const world = createFakeWorld(kind);
    const grant = await world.installShop();
    const seen: unknown[] = [];
    const receiver = createWebhookReceiver({
      ...world.webhooks,
      topics: { "products/update": (event) => (seen.push(event.claimed), Promise.resolve()) },
    });
    const signed = sign(world, "products/update", { id: 1 });
    await receiver.receive({ rawBody: signed.body, headers: signed.headers });
    expect(seen).toEqual([{ tenant: grant.tenant, shop: world.shop(), proof }]);
  });
});

describe("a signed body is acted on once: replays carry the identical body", () => {
  it.each(KINDS)(
    "%s: a replayed customers/redact answers stale and erases nothing more",
    async (kind) => {
      const world = createFakeWorld(kind);
      await world.installShop();
      const signed = sign(world, "customers/redact", customerBody(world));
      expect(await world.deliver(signed)).toMatchObject({ status: 200, outcome: "processed" });
      expect(await world.deliver(replay(signed))).toMatchObject({ status: 200, outcome: "stale" });
      expect(world.erasures).toHaveLength(1);
    },
  );

  it("two copies of one customers/redact body racing reach the erasure handler once", async () => {
    const world = createFakeWorld("shopify");
    await world.installShop();
    const signed = sign(world, "customers/redact", customerBody(world));
    const hold: { release?: () => void } = {};
    const gate = new Promise<void>((resolve) => (hold.release = resolve));
    const erased: unknown[] = [];
    const receiver = createWebhookReceiver({
      ...world.webhooks,
      erase: async (request) => (erased.push(request), await gate),
    });
    const first = receiver.receive({ rawBody: signed.body, headers: signed.headers });
    await new Promise((resolve) => setTimeout(resolve, 10));
    const copy = replay(signed);
    expect(await receiver.receive({ rawBody: copy.body, headers: copy.headers })).toMatchObject({
      status: 503,
      outcome: "in_flight",
    });
    hold.release?.();
    expect(await first).toMatchObject({ outcome: "processed" });
    expect(erased).toHaveLength(1);
  });

  it("a failed erasure lets the host's retry of the same body run", async () => {
    const world = createFakeWorld("shopify");
    await world.installShop();
    const signed = sign(world, "customers/redact", customerBody(world));
    let calls = 0;
    const receiver = createWebhookReceiver({
      ...world.webhooks,
      erase: () => (++calls === 1 ? Promise.reject(new Error("store is down")) : Promise.resolve()),
    });
    expect(await receiver.receive({ rawBody: signed.body, headers: signed.headers })).toMatchObject(
      {
        status: 500,
      },
    );
    expect(await receiver.receive({ rawBody: signed.body, headers: signed.headers })).toMatchObject(
      {
        outcome: "processed",
      },
    );
    expect(calls).toBe(2);
  });

  it("a replayed customers/redact is stale even after a reinstall", async () => {
    const world = createFakeWorld("commerce");
    await world.installShop();
    const signed = sign(world, "customers/redact", customerBody(world));
    await world.deliver(signed);
    await world.uninstallOnHost();
    await world.installShop();
    expect(await world.deliver(replay(signed))).toMatchObject({ outcome: "stale" });
    expect(world.erasures).toHaveLength(1);
  });

  it("a new customers/redact body for the same customer is acted on", async () => {
    const world = createFakeWorld("shopify");
    await world.installShop();
    await world.deliver(sign(world, "customers/redact", customerBody(world)));
    await world.deliver(sign(world, "customers/redact", customerBody(world)));
    expect(world.erasures).toHaveLength(2);
  });
});

describe.each(KINDS)("%s: a customer body sent first under the other customer topic", (kind) => {
  it("does not stop the genuine delivery later", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const signed = sign(world, "customers/redact", customerBody(world, "77"));
    const poisoned = {
      body: signed.body,
      headers: {
        ...signed.headers,
        "x-shopify-topic": "customers/data_request",
        "x-shopify-webhook-id": randomUUID(),
      },
    };
    expect(await world.deliver(poisoned)).toMatchObject({ status: 400, outcome: "malformed" });
    expect(await world.deliver(signed)).toMatchObject({ status: 200, outcome: "processed" });
    expect(world.erasures.map((e) => e.customerId)).toEqual(["77"]);
  });
});

describe.each(KINDS)("%s: a re-consent check that cannot read custody", (kind) => {
  it("fails as custody_failed and uninstalls nothing", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    world.custody.get = () => Promise.reject(new Error("database blip"));
    const done = await world.tryInstallShop(0, { priorState: "absent" });
    expect(done).toMatchObject({
      ok: false,
      error: { code: "custody_failed", hostUninstall: "grant_live" },
    });
    expect(world.fake.isInstalled(world.shop())).toBe(true);
  });
});

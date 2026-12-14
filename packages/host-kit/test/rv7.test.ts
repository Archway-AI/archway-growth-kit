// Regression probes for edge cases identified during security and contract reviews.
import { randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  customersDataRequestPayload,
  customersRedactPayload,
  signedWebhook,
} from "../src/testing/fixtures.ts";
import { createFakeWorld, type FakeWorld } from "../src/testing/world.ts";
import { createWebhookReceiver } from "../src/webhooks/index.ts";

const KINDS = ["shopify", "commerce"] as const;
const secretOf = (world: FakeWorld) =>
  world.fake.apps.find((a) => a.shops.includes(world.shop()))!.clientSecret;
const sign = (world: FakeWorld, topic: string, body: unknown) =>
  signedWebhook({ secret: secretOf(world), topic, shopDomain: world.shop(), body });
const replay = (signed: ReturnType<typeof sign>) => ({
  body: signed.body,
  headers: { ...signed.headers, "x-shopify-webhook-id": randomUUID() },
});
const privacyShop = (world: FakeWorld) => ({
  shopId: world.fake.shops[0]!.shopId,
  shopDomain: world.shop(),
});

describe.each(KINDS)("%s: probe 4, a wrong `absent` never uninstalls a live app", (kind) => {
  it("custody holds the grant, so a scope-short consent is a re-consent and keeps the install", async () => {
    const world = createFakeWorld(kind, {
      scopes: ["read_products", "write_products", "read_orders"],
    });
    expect(await world.tryInstallShop(0, { priorState: "active" })).toMatchObject({
      ok: false,
      error: { code: "scope_insufficient", hostUninstall: "kept" },
    });
    expect(world.custody.size()).toBe(1);
    expect(await world.tryInstallShop(0, { priorState: "absent" })).toMatchObject({
      ok: false,
      error: { code: "scope_insufficient", hostUninstall: "kept" },
    });
    expect(world.fake.isInstalled(world.shop())).toBe(true);
    expect(world.custody.size()).toBe(1);
  });
});

describe.each(KINDS)("%s: probe 2, app topics may carry identical bodies", (kind) => {
  it("the same bytes under products/create and then products/update both reach their handlers", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const ran: string[] = [];
    const receiver = createWebhookReceiver({
      ...world.webhooks,
      topics: {
        "products/create": () => (ran.push("create"), Promise.resolve()),
        "products/update": () => (ran.push("update"), Promise.resolve()),
      },
    });
    const body = { id: 1, title: "x", updated_at: "2026-12-08T00:00:00Z" };
    for (const topic of ["products/create", "products/update"]) {
      const signed = sign(world, topic, body);
      expect(
        await receiver.receive({ rawBody: signed.body, headers: signed.headers }),
      ).toMatchObject({ status: 200, outcome: "processed" });
    }
    expect(ran).toEqual(["create", "update"]);
  });

  it("a privacy body sent again under another privacy topic is refused by its shape", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const signed = sign(world, "customers/redact", customersRedactPayload(privacyShop(world), "7"));
    await world.deliver(signed);
    const swapped = {
      body: signed.body,
      headers: {
        ...signed.headers,
        "x-shopify-topic": "customers/data_request",
        "x-shopify-webhook-id": randomUUID(),
      },
    };
    expect(await world.deliver(swapped)).toMatchObject({ status: 400, outcome: "malformed" });
    expect(world.erasures).toHaveLength(1);
  });
});

describe.each(KINDS)("%s: customers/data_request is acted on once per signed body", (kind) => {
  it("a replay with a new webhook id answers stale and reaches the handler no more", async () => {
    const world = createFakeWorld(kind);
    await world.installShop();
    const signed = sign(
      world,
      "customers/data_request",
      customersDataRequestPayload(privacyShop(world), "8"),
    );
    expect(await world.deliver(signed)).toMatchObject({ status: 200, outcome: "processed" });
    expect(await world.deliver(replay(signed))).toMatchObject({
      status: 200,
      outcome: "stale",
      detail: "body_seen",
    });
    expect(world.erasures).toHaveLength(1);
  });
});

describe("handler_failed does not carry the error's message", () => {
  it("the detail is the error's class or code, so a message with customer data stays out of the log", async () => {
    const world = createFakeWorld("shopify");
    await world.installShop();
    const receiver = createWebhookReceiver({
      ...world.webhooks,
      erase: () => Promise.reject(new TypeError("customer jane@example.com not found")),
    });
    const signed = sign(world, "customers/redact", customersRedactPayload(privacyShop(world), "9"));
    const answer = await receiver.receive({ rawBody: signed.body, headers: signed.headers });
    expect(answer).toMatchObject({ status: 500, outcome: "handler_failed", detail: "TypeError" });
    const coded = createWebhookReceiver({
      ...world.webhooks,
      erase: () => Promise.reject(Object.assign(new Error("db said no"), { code: "ECONNRESET" })),
    });
    const again = sign(world, "customers/redact", customersRedactPayload(privacyShop(world), "10"));
    expect(await coded.receive({ rawBody: again.body, headers: again.headers })).toMatchObject({
      detail: "ECONNRESET",
    });
  });
});

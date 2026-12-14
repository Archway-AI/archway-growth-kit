// The two-host suite: the portability spike's seven tests as reusable checks. The same checks run on
// both hosts. What differs is stated once, in `EXPECTED`, which is the measured table of the spike
// across Shopify and Archway Commerce. A check fails with a normal assertion error, so any runner can run it.
//
//   for (const check of hostSuite("commerce")) it(check.title, check.run);
//
// One world is live at a time, because the library's fetch is process-wide: a check makes one world and uses only that one.
// The checks run against the fake host in this kit. Run them against another `FakeWorld`, for example one
// that replays recorded Commerce exchanges, by passing a different `makeWorld`.
import assert from "node:assert/strict";
import {
  adminGraphql,
  classifyMutation,
  probeInstall,
  subscribeWebhooks,
  uninstallApp,
  type TokenMode,
} from "../hosts/index.ts";
import { createTokenRefresher } from "../oauth/index.ts";
import { transitionInstall } from "../machine/install.ts";
import { tenantKeyToString, type HostId } from "../tenancy/index.ts";
import type { TokenRecord } from "../tokens/index.ts";
/** The host sends `shop/redact` 48 hours after an uninstall (SPIKE T7). */
const REDACT_DELAY_MS = 48 * 3600 * 1000;
import {
  customersDataRequestPayload,
  customersRedactPayload,
  randomNumericId,
  shopRedactPayload,
  signedWebhook,
} from "./fixtures.ts";
import {
  createFakeWorld,
  WORLD_APP,
  WORLD_APP_ORIGIN,
  type FakeWorld,
  type FakeWorldOptions,
} from "./world.ts";

export interface HostCheck {
  readonly id: string;
  readonly title: string;
  run(): Promise<void>;
}

export type MakeWorld = (kind: HostId, options?: FakeWorldOptions) => FakeWorld;

/** What differs between the hosts. Each row is a measured difference of the spike. */
const EXPECTED = {
  shopify: {
    tokenMode: "expiring",
    wrongMode: "non-expiring",
    // The token step passes, then every call answers 403 (T1).
    wrongModeFailure: "token_unusable",
    keyKind: "shop",
    // A price change of 50 percent is done at once (T4).
    bigChange: "done",
  },
  commerce: {
    tokenMode: "non-expiring",
    wrongMode: "expiring",
    // The token request is refused with HTTP 400 (T2).
    wrongModeFailure: "token_request_refused",
    keyKind: "stopgap",
    // A price change over 10 percent waits for a person (T4, item 2).
    bigChange: "waiting",
  },
} as const satisfies Record<HostId, unknown>;

const PRICE_WRITE = `mutation($productId: ID!, $variants: [ProductVariantsBulkInput!]!) {
  productVariantsBulkUpdate(productId: $productId, variants: $variants) {
    productVariants { id price }
    userErrors { field message code }
  }
}`;

const WEBHOOK_URI = `${WORLD_APP_ORIGIN}/webhooks`;

async function storedToken(world: FakeWorld, index = 0): Promise<TokenRecord> {
  const grant = await world.installShop(index);
  const record = await world.custody.get({ tenant: grant.tenant, app: WORLD_APP });
  assert.ok(record, "custody holds the token after an install");
  return record;
}

const privacyShop = (world: FakeWorld, index = 0) => ({
  shopId: world.fake.shops[index]!.shopId,
  shopDomain: world.shop(index),
});

const secretOf = (world: FakeWorld, index = 0) =>
  world.fake.apps.find((a) => a.shops.includes(world.shop(index)))!.clientSecret;

function signAsHost(world: FakeWorld, topic: string, body: unknown, index = 0) {
  return signedWebhook({
    secret: secretOf(world, index),
    topic,
    shopDomain: world.shop(index),
    body,
  });
}

export function hostSuite(kind: HostId, makeWorld: MakeWorld = createFakeWorld): HostCheck[] {
  const expected = EXPECTED[kind];

  return [
    {
      id: "T1",
      title:
        "install by code grant in the host's token mode, checked by one call, with the token in custody",
      async run() {
        const world = makeWorld(kind);
        const grant = await world.installShop();
        assert.equal(grant.tokenMode, expected.tokenMode);
        const record = await world.custody.get({ tenant: grant.tenant, app: WORLD_APP });
        assert.ok(record, "custody holds the token after an install");
        assert.equal(record.mode, expected.tokenMode);
        assert.equal((await probeInstall(world.host, world.shop(), record.accessToken)).ok, true);
      },
    },
    {
      id: "T1b",
      title: `the other host's token mode fails the install (${expected.wrongModeFailure}) and stores nothing`,
      async run() {
        const world = makeWorld(kind, { tokenMode: expected.wrongMode as TokenMode });
        const result = await world.tryInstallShop();
        assert.equal(result.ok, false);
        if (!result.ok) assert.equal(result.error.code, expected.wrongModeFailure);
        assert.equal(world.custody.size(), 0);
      },
    },
    {
      id: "T2",
      title:
        kind === "shopify"
          ? "an expiring token is refreshed before it ends"
          : "a non-expiring token needs no refresh and no call",
      async run() {
        const world = makeWorld(kind);
        const grant = await world.installShop();
        const ref = { tenant: grant.tenant, app: WORLD_APP };
        const old = (await world.custody.get(ref))!;
        const calls = () =>
          world.fake.requests.filter((r) => r.path === "/admin/oauth/access_token").length;
        const before = calls();
        const refresher = createTokenRefresher({
          host: world.host,
          custody: world.custody,
          now: () => new Date(Date.now() + 58 * 60_000),
        });
        const result = await refresher.ensureFresh(ref, world.shop());
        assert.equal(result.ok, true);
        if (!result.ok) return;
        if (kind === "shopify") {
          assert.notEqual(result.value.accessToken.reveal(), old.accessToken.reveal());
          assert.equal(calls() - before, 1);
        } else {
          assert.equal(result.value.accessToken.reveal(), old.accessToken.reveal());
          assert.equal(calls(), before);
        }
      },
    },
    {
      id: "T3",
      title: "two shops get two different tenant keys, of the host's kind",
      async run() {
        const world = makeWorld(kind, { shops: 2 });
        const [a, b] = [await world.installShop(0), await world.installShop(1)];
        assert.equal(a.tenant.kind, expected.keyKind);
        assert.equal(b.tenant.kind, expected.keyKind);
        assert.notEqual(tenantKeyToString(a.tenant), tenantKeyToString(b.tenant));
        if (kind === "commerce") {
          // Both shops answer the same Shop.id and myshopifyDomain, so neither can be the key (item 1).
          const [ta, tb] = [
            await world.custody.get({ tenant: a.tenant, app: WORLD_APP }),
            await world.custody.get({ tenant: b.tenant, app: WORLD_APP }),
          ];
          const [pa, pb] = [
            await probeInstall(world.host, a.shop, ta!.accessToken),
            await probeInstall(world.host, b.shop, tb!.accessToken),
          ];
          assert.ok(pa.ok && pb.ok);
          if (pa.ok && pb.ok) {
            assert.equal(pa.value.shopGid, pb.value.shopGid);
            assert.equal(pa.value.myshopifyDomain, pb.value.myshopifyDomain);
          }
        }
      },
    },
    {
      id: "T4",
      title: `one write: a small change is done, a large one is ${expected.bigChange}`,
      async run() {
        const world = makeWorld(kind);
        const token = await storedToken(world);
        const shop = world.shop();
        const { productId, variantId } = world.fake.shops[0]!;
        const write = async (price: number) =>
          adminGraphql(world.host, shop, token.accessToken, PRICE_WRITE, {
            productId,
            variants: [{ id: variantId, price: price.toFixed(2) }],
          });

        const start = world.fake.price(shop);
        const small = await write(start * 1.05);
        assert.ok(small.ok);
        if (small.ok)
          assert.deepEqual(classifyMutation(small.value, "productVariantsBulkUpdate"), {
            kind: "done",
          });

        const before = world.fake.price(shop);
        const big = await write(before * 1.5);
        assert.ok(big.ok);
        if (!big.ok) return;
        const outcome = classifyMutation(big.value, "productVariantsBulkUpdate");
        assert.equal(outcome.kind, expected.bigChange);
        if (outcome.kind === "waiting") {
          assert.ok(outcome.requestId, "a waiting write names its request");
          assert.equal(world.fake.price(shop), before, "waiting changed nothing");
        }
      },
    },
    {
      id: "T5",
      title: "a signed delivery is accepted, a wrong signature is refused, and a repeat is dropped",
      async run() {
        const world = makeWorld(kind);
        await world.installShop();
        const good = signAsHost(world, "products/update", { id: 1 });
        assert.equal((await world.deliver(good)).status, 200);
        assert.equal((await world.deliver(good)).outcome, "duplicate");
        const forged = {
          ...good,
          headers: {
            ...good.headers,
            "x-shopify-webhook-id": "a-new-id",
            "x-shopify-hmac-sha256": Buffer.alloc(32, 7).toString("base64"),
          },
        };
        const refused = await world.deliver(forged);
        assert.equal(refused.status, 401);
      },
    },
    {
      id: "T6",
      title:
        "the customer privacy topics reach one erasure handler, by customer id; shop/redact reaches the app and erases nothing",
      async run() {
        const world = makeWorld(kind);
        const grant = await world.installShop();
        const customer = randomNumericId(9);
        const shop = privacyShop(world);
        for (const [topic, body] of [
          ["customers/data_request", customersDataRequestPayload(shop, customer)],
          ["customers/redact", customersRedactPayload(shop, customer)],
        ] as const) {
          const response = await world.deliver(signAsHost(world, topic, body));
          assert.equal(response.status, 200, `${topic} was accepted`);
        }
        await world.uninstallOnHost();
        const redact = await world.deliver(
          signAsHost(world, "shop/redact", shopRedactPayload(shop)),
        );
        assert.deepEqual([redact.status, redact.outcome], [200, "processed"]);
        assert.deepEqual(
          world.lifecycle.map((e) => [e.topic, e.hostAnswer.status]),
          [["shop/redact", "not_live"]],
        );
        assert.deepEqual(
          world.erasures.map((e) => e.kind),
          ["customer_data_request", "customer_redact"],
        );
        for (const request of world.erasures)
          assert.equal(tenantKeyToString(request.tenant), tenantKeyToString(grant.tenant));
        assert.deepEqual(
          world.erasures.map((e) => e.customerId),
          [customer, customer],
        );
      },
    },
    {
      id: "T7",
      title:
        "the host ends the token on uninstall and queues its deliveries; the kit passes app/uninstalled on and keeps the token, and a reinstall in time takes shop/redact back",
      async run() {
        const world = makeWorld(kind);
        const grant = await world.installShop();
        const shop = world.shop();
        const ref = { tenant: grant.tenant, app: WORLD_APP };
        const token = (await world.custody.get(ref))!;

        const subscribed = await subscribeWebhooks(world.host, shop, token.accessToken, {
          uri: WEBHOOK_URI,
          topics: ["APP_UNINSTALLED"],
        });
        assert.deepEqual(subscribed, {
          ok: true,
          value: [{ topic: "APP_UNINSTALLED", status: "subscribed" }],
        });

        assert.deepEqual(await uninstallApp(world.host, shop, token.accessToken), {
          ok: true,
          value: undefined,
        });
        assert.deepEqual(await probeInstall(world.host, shop, token.accessToken), {
          ok: false,
          error: "token_unusable",
        });

        const due = world.fake.takeDeliveries();
        assert.deepEqual(
          due.map((d) => d.topic),
          ["app/uninstalled"],
        );
        for (const delivery of due) {
          const response = await world.deliver(delivery.signed);
          assert.deepEqual([response.status, response.outcome], [200, "processed"]);
        }
        assert.deepEqual(
          world.lifecycle.map((e) => [e.topic, e.tokenHeld, e.hostAnswer.status]),
          [["app/uninstalled", true, "not_live"]],
        );
        assert.ok(await world.custody.get(ref), "the kit never ends a token");

        const redact = world.fake.queued().find((d) => d.topic === "shop/redact");
        assert.ok(redact, "the host queued shop/redact");
        assert.ok(
          Math.abs(redact.dueAt - (Date.now() + REDACT_DELAY_MS)) < 60_000,
          "it is due in about 48 hours",
        );

        // The install machine: a new grant from `uninstalled` returns to `granted`.
        assert.deepEqual(transitionInstall("uninstalled", "code_exchanged", "shop_owner"), {
          ok: true,
          to: "granted",
        });
        await world.installShop();
        assert.equal(
          world.fake.queued().some((d) => d.topic === "shop/redact"),
          false,
          "a reinstall in time took shop/redact back",
        );
      },
    },
    {
      id: "T7b",
      title:
        "without a reinstall, shop/redact arrives after 48 hours and reaches the app, and the kit erases nothing and keeps the token",
      async run() {
        const world = makeWorld(kind);
        const grant = await world.installShop();
        const token = (await world.custody.get({ tenant: grant.tenant, app: WORLD_APP }))!;
        await uninstallApp(world.host, world.shop(), token.accessToken);
        assert.deepEqual(
          world.fake.takeDeliveries().map((d) => d.topic),
          [],
        );
        const later = world.fake.takeDeliveries({ now: Date.now() + REDACT_DELAY_MS + 60_000 });
        assert.deepEqual(
          later.map((d) => d.topic),
          ["shop/redact"],
        );
        for (const delivery of later) {
          const response = await world.deliver(delivery.signed);
          assert.deepEqual([response.status, response.outcome], [200, "processed"]);
        }
        assert.deepEqual(
          world.lifecycle.map((e) => e.topic),
          ["shop/redact"],
        );
        assert.deepEqual(world.erasures, []);
        assert.ok(await world.custody.get({ tenant: grant.tenant, app: WORLD_APP }));
      },
    },
    {
      id: "T8",
      title:
        "a replayed app/uninstalled or shop/redact on a live install reaches the app as live and changes nothing",
      async run() {
        const world = makeWorld(kind);
        const grant = await world.installShop();
        for (const [topic, body] of [
          ["app/uninstalled", { id: 1, domain: world.shop(), myshopify_domain: world.shop() }],
          ["shop/redact", shopRedactPayload(privacyShop(world))],
        ] as const) {
          const response = await world.deliver(signAsHost(world, topic, body));
          assert.deepEqual([response.status, response.outcome], [200, "processed"]);
        }
        assert.deepEqual(
          world.lifecycle.map((e) => e.hostAnswer.status),
          ["live", "live"],
        );
        assert.ok(await world.custody.get({ tenant: grant.tenant, app: WORLD_APP }));
        assert.ok(world.fake.isInstalled(world.shop()));
        assert.deepEqual(world.erasures, []);
      },
    },
  ];
}

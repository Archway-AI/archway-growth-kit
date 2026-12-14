import { afterEach, describe, expect, it, vi } from "vitest";
import { Secret } from "../src/secret.ts";
import {
  classifyMutation,
  commerceHost,
  createFetchRouter,
  missingScopes,
  parseShopDomain,
  probeGrant,
  probeInstall,
  scopesSatisfy,
  shopifyHost,
  subscribeWebhooks,
  uninstallApp,
  type HostAdapter,
  type ShopDomain,
} from "../src/hosts/index.ts";
import { createFakeHost, type FakeHost } from "../src/testing/fake-host.ts";

const domain = (text: string): ShopDomain => {
  const parsed = parseShopDomain(text);
  if (!parsed.ok) throw new Error(`fixture domain ${text} is invalid`);
  return parsed.value;
};

const SCOPES = ["read_products", "write_products"];
const APP_ORIGIN = "https://app.example";

function wire(kind: "shopify" | "commerce", shops = 1) {
  const fake = createFakeHost({ kind, shops });
  const router = createFetchRouter({ fetch: fake.fetch });
  router.allowShopifyShops();
  let host: HostAdapter;
  if (kind === "shopify") {
    const app = fake.apps[0]!;
    host = shopifyHost({
      clientId: app.clientId,
      clientSecret: new Secret(app.clientSecret),
      appOrigin: APP_ORIGIN,
      scopes: SCOPES,
      router,
    });
  } else {
    const credentials = new Map(fake.apps.map((a) => [a.shops[0]!, a]));
    host = commerceHost({
      deployment: new URL(fake.origin).host,
      origin: fake.origin,
      appOrigin: APP_ORIGIN,
      scopes: SCOPES,
      router,
      credentialsFor: (shop) => {
        const app = credentials.get(shop);
        return app
          ? { clientId: app.clientId, clientSecret: new Secret(app.clientSecret) }
          : undefined;
      },
    });
  }
  router.install();
  return { fake, router, host };
}

const tokenFor = async (fake: FakeHost, shop: string, expiring: boolean) => {
  const grant = await fake.directGrant(shop, expiring);
  if (!grant.accessToken) throw new Error(`no token: ${grant.status}`);
  return new Secret(grant.accessToken);
};

describe("parseShopDomain", () => {
  it("lower-cases and accepts a myshopify.com domain", () => {
    expect(parseShopDomain("Archway-Dev.myshopify.com")).toEqual({
      ok: true,
      value: "archway-dev.myshopify.com",
    });
  });

  it.each([
    "",
    "evil.com",
    "shop.myshopify.com.evil.com",
    "shop.myshopify.com/path",
    "https://shop.myshopify.com",
    " shop.myshopify.com",
    "-shop.myshopify.com",
    "shop.myshopify.org",
    "Kid.myshopify.com",
    "a b.myshopify.com",
  ])("refuses %j", (text) => {
    expect(parseShopDomain(text)).toEqual({ ok: false, error: "invalid_shop_domain" });
  });

  it("refuses a value that is not text", () => {
    expect(parseShopDomain(undefined).ok).toBe(false);
  });
});

describe("scopes", () => {
  it("lets write imply read: the measured Shopify grant satisfies the request", () => {
    // SPIKE item 5: the token response carried write_products alone, and the app asked for both.
    expect(scopesSatisfy(["write_products"], ["read_products", "write_products"])).toBe(true);
    expect(missingScopes(["write_products"], ["read_products", "write_products"])).toEqual([]);
  });

  it("does not let read imply write", () => {
    expect(scopesSatisfy(["read_products"], ["write_products"])).toBe(false);
    expect(missingScopes(["read_products"], ["read_products", "write_products"])).toEqual([
      "write_products",
    ]);
  });

  it("ignores order and repeats", () => {
    expect(
      scopesSatisfy(
        ["write_orders", "read_products", "read_products"],
        ["read_orders", "read_products"],
      ),
    ).toBe(true);
  });

  it("compares sets, never strings", () => {
    expect(
      scopesSatisfy(["read_products", "write_products"], ["write_products,read_products"]),
    ).toBe(true);
  });
});

describe("classifyMutation", () => {
  const root = "productVariantsBulkUpdate";

  it("reads a clean payload as done", () => {
    expect(
      classifyMutation(
        { data: { [root]: { productVariants: [{ id: "x" }], userErrors: [] } } },
        root,
      ),
    ).toEqual({ kind: "done" });
  });

  it("reads PENDING_APPROVAL as waiting, with the request id, never as failed", () => {
    const outcome = classifyMutation(
      {
        data: {
          [root]: {
            productVariants: [],
            userErrors: [{ message: "PENDING_APPROVAL: wait", code: "PENDING_APPROVAL" }],
          },
        },
        extensions: {
          governance: [{ action: "cm.price.set", requestId: "req-1", status: "pending_approval" }],
        },
      },
      root,
    );
    expect(outcome).toEqual({ kind: "waiting", requestId: "req-1", action: "cm.price.set" });
  });

  it("still reads waiting when the governance extension is missing", () => {
    const outcome = classifyMutation(
      {
        data: {
          [root]: { productVariants: [], userErrors: [{ message: "x", code: "PENDING_APPROVAL" }] },
        },
      },
      root,
    );
    expect(outcome).toEqual({ kind: "waiting", requestId: undefined, action: undefined });
  });

  it("reads another user error as refused, with its messages", () => {
    const outcome = classifyMutation(
      {
        data: {
          [root]: {
            productVariants: [],
            userErrors: [{ message: "Price is invalid", field: ["price"] }],
          },
        },
      },
      root,
    );
    expect(outcome).toEqual({ kind: "refused", errors: ["Price is invalid"] });
  });

  it("reads a response with no payload as refused", () => {
    expect(classifyMutation({ errors: [{ message: "Throttled" }] }, root)).toEqual({
      kind: "refused",
      errors: ["Throttled"],
    });
    expect(classifyMutation({}, root)).toEqual({
      kind: "refused",
      errors: ["no payload for productVariantsBulkUpdate"],
    });
  });
});

const commerce = (deployment: string) => ({ kind: "commerce", deployment }) as const;

describe("fetch router", () => {
  const calls: string[] = [];
  const base = ((input: string | URL | Request) => {
    calls.push(String(input instanceof Request ? input.url : input));
    return Promise.resolve(new Response("{}"));
  }) as typeof fetch;
  afterEach(() => {
    calls.length = 0;
  });
  const SHOPIFY = { kind: "shopify" } as const;

  it("sends a Commerce shop to its deployment, with the path and query intact", async () => {
    const router = createFetchRouter({ fetch: base });
    router.routeCommerceShop("a", domain("c.myshopify.com"), "https://api.commerce.example");
    await router.run(commerce("a"), () =>
      router.fetch("https://c.myshopify.com/admin/oauth/access_token?x=1"),
    );
    expect(calls).toEqual(["https://api.commerce.example/admin/oauth/access_token?x=1"]);
  });

  it("refuses a call that was not made through an adapter, so no route is guessed from the name", async () => {
    const router = createFetchRouter({ fetch: base });
    router.allowShopifyShops();
    router.routeCommerceShop("a", domain("c.myshopify.com"), "https://api.commerce.example");
    await expect(router.fetch("https://c.myshopify.com/admin/x")).rejects.toThrow(/refused/);
    await expect(router.fetch("https://s.myshopify.com/admin/x")).rejects.toThrow(/refused/);
    expect(calls).toEqual([]);
  });

  it("sends a Shopify shop to Shopify only after Shopify shops are allowed", async () => {
    const router = createFetchRouter({ fetch: base });
    await expect(
      router.run(SHOPIFY, () =>
        router.fetch("https://s.myshopify.com/admin/api/2026-10/graphql.json"),
      ),
    ).rejects.toThrow(/refused/);
    router.allowShopifyShops();
    await router.run(SHOPIFY, () =>
      router.fetch("https://s.myshopify.com/admin/api/2026-10/graphql.json"),
    );
    expect(calls).toEqual(["https://s.myshopify.com/admin/api/2026-10/graphql.json"]);
  });

  it("keys on the adapter and the shop: one name on Shopify and on Commerce goes where its adapter says", async () => {
    const router = createFetchRouter({ fetch: base });
    router.allowShopifyShops();
    router.routeCommerceShop("a", domain("same.myshopify.com"), "https://a.commerce.example");
    await router.run(SHOPIFY, () => router.fetch("https://same.myshopify.com/admin/x"));
    await router.run(commerce("a"), () => router.fetch("https://same.myshopify.com/admin/x"));
    expect(calls).toEqual([
      "https://same.myshopify.com/admin/x",
      "https://a.commerce.example/admin/x",
    ]);
  });

  it("keeps two deployments apart when they use one shop name", async () => {
    const router = createFetchRouter({ fetch: base });
    router.routeCommerceShop("a", domain("same.myshopify.com"), "https://a.commerce.example");
    router.routeCommerceShop("b", domain("same.myshopify.com"), "https://b.commerce.example");
    await router.run(commerce("b"), () => router.fetch("https://same.myshopify.com/admin/x"));
    await router.run(commerce("a"), () => router.fetch("https://same.myshopify.com/admin/x"));
    expect(calls).toEqual([
      "https://b.commerce.example/admin/x",
      "https://a.commerce.example/admin/x",
    ]);
  });

  it("refuses a Commerce adapter a shop that only another deployment registered", async () => {
    const router = createFetchRouter({ fetch: base });
    router.routeCommerceShop("a", domain("only-a.myshopify.com"), "https://a.commerce.example");
    await expect(
      router.run(commerce("b"), () => router.fetch("https://only-a.myshopify.com/admin/x")),
    ).rejects.toThrow(/not a registered shop/);
    expect(calls).toEqual([]);
  });

  it("keeps the route through awaits inside the call", async () => {
    const router = createFetchRouter({ fetch: base });
    router.routeCommerceShop("a", domain("c.myshopify.com"), "https://a.commerce.example");
    await router.run(commerce("a"), async () => {
      await new Promise((resolve) => setTimeout(resolve, 5));
      await router.fetch("https://c.myshopify.com/admin/x");
    });
    expect(calls).toEqual(["https://a.commerce.example/admin/x"]);
  });

  it.each([
    "https://evil.example/admin/x",
    "https://myshopify.com.evil.example/admin/x",
    "http://s.myshopify.com/admin/x",
    "https://s.myshopify.com/not-admin",
    "https://s.myshopify.com/admin/../secret",
  ])("refuses %s", async (url) => {
    const router = createFetchRouter({ fetch: base });
    router.allowShopifyShops();
    await expect(router.run(SHOPIFY, () => router.fetch(url))).rejects.toThrow(/refused/);
    expect(calls).toEqual([]);
  });

  it("refuses to route a shop to an origin that is not https", () => {
    const router = createFetchRouter({ fetch: base });
    expect(() =>
      router.routeCommerceShop("a", domain("c.myshopify.com"), "http://api.commerce.example"),
    ).toThrow(/https/);
  });

  it("refuses to move a shop of one deployment to another origin, and accepts the same route again", () => {
    const router = createFetchRouter({ fetch: base });
    router.routeCommerceShop("a", domain("c.myshopify.com"), "https://a.commerce.example");
    router.routeCommerceShop("a", domain("c.myshopify.com"), "https://a.commerce.example");
    expect(() =>
      router.routeCommerceShop("a", domain("c.myshopify.com"), "https://other.commerce.example"),
    ).toThrow(/already routed/);
  });

  it("allows an http origin only when the router was made to allow it, for a local engine", async () => {
    const router = createFetchRouter({ fetch: base, allowInsecureOrigins: true });
    router.routeCommerceShop("a", domain("c.myshopify.com"), "http://127.0.0.1:4371");
    await router.run(commerce("a"), () => router.fetch("https://c.myshopify.com/admin/x"));
    expect(calls).toEqual(["http://127.0.0.1:4371/admin/x"]);
  });
});

describe.each(["shopify", "commerce"] as const)(
  "%s host adapter on a router that is not installed",
  (kind) => {
    it("refuses to call when another router became the library's fetch, and works again once this one is installed", async () => {
      const { host, router, fake } = wire(kind);
      expect(router.isInstalled()).toBe(true);
      createFetchRouter({ fetch: fake.fetch }).install();
      expect(router.isInstalled()).toBe(false);
      await expect(host.withRoute(() => Promise.resolve(1))).rejects.toThrow(
        /not the library's fetch/,
      );
      const token = await tokenFor(fake, fake.shops[0]!.domain, kind === "shopify");
      const probe = await probeInstall(host, domain(fake.shops[0]!.domain), token);
      expect(probe).toEqual({ ok: false, error: "probe_failed" });
      expect(fake.requests.filter((r) => r.path.endsWith("graphql.json"))).toEqual([]);
      router.install();
      await expect(host.withRoute(() => Promise.resolve(1))).resolves.toBe(1);
    });
  },
);

describe.each(["shopify", "commerce"] as const)("%s host adapter", (kind) => {
  it("asks for the token mode that the host accepts (SPIKE item 3)", () => {
    const { host } = wire(kind);
    expect(host.tokenMode).toBe(kind === "shopify" ? "expiring" : "non-expiring");
  });

  it("probes a fresh token and reads the granted scopes", async () => {
    const { fake, host } = wire(kind);
    const shop = domain(fake.shops[0]!.domain);
    const token = await tokenFor(fake, shop, host.tokenMode === "expiring");
    const probe = await probeInstall(host, shop, token);
    if (!probe.ok) throw new Error(`probe failed: ${probe.error}`);
    expect(scopesSatisfy(probe.value.scopes, SCOPES)).toBe(true);
  });

  it("subscribes by uri, and reads 'already been taken' as success", async () => {
    const { fake, host } = wire(kind);
    const shop = domain(fake.shops[0]!.domain);
    const token = await tokenFor(fake, shop, host.tokenMode === "expiring");
    const uri = `${APP_ORIGIN}/${kind}/webhooks`;
    const first = await subscribeWebhooks(host, shop, token, {
      uri,
      topics: ["APP_UNINSTALLED", "PRODUCTS_UPDATE"],
    });
    expect(first).toEqual({
      ok: true,
      value: [
        { topic: "APP_UNINSTALLED", status: "subscribed" },
        { topic: "PRODUCTS_UPDATE", status: "subscribed" },
      ],
    });
    const again = await subscribeWebhooks(host, shop, token, { uri, topics: ["APP_UNINSTALLED"] });
    expect(again).toEqual({
      ok: true,
      value: [{ topic: "APP_UNINSTALLED", status: "already_subscribed" }],
    });
    expect(fake.subscriptions(shop).get("APP_UNINSTALLED")).toBe(uri);
  });

  it("uninstalls, and the old token is then refused", async () => {
    const { fake, host } = wire(kind);
    const shop = domain(fake.shops[0]!.domain);
    const token = await tokenFor(fake, shop, host.tokenMode === "expiring");
    expect(fake.isInstalled(shop)).toBe(true);
    expect(await uninstallApp(host, shop, token)).toEqual({ ok: true, value: undefined });
    expect(fake.isInstalled(shop)).toBe(false);
    expect(await probeInstall(host, shop, token)).toEqual({ ok: false, error: "token_unusable" });
  });

  it("answers an uninstall with a dead token as already gone", async () => {
    const { fake, host } = wire(kind);
    const shop = domain(fake.shops[0]!.domain);
    const token = await tokenFor(fake, shop, host.tokenMode === "expiring");
    await uninstallApp(host, shop, token);
    expect(await uninstallApp(host, shop, token)).toEqual({ ok: false, error: "token_unusable" });
  });
});

describe("the token step is not proof of an install (SPIKE T1, T2)", () => {
  it("Shopify issues a non-expiring token and then refuses it, so the probe says token_unusable", async () => {
    const { fake, host } = wire("shopify");
    const shop = domain(fake.shops[0]!.domain);
    const token = await tokenFor(fake, shop, false);
    expect(await probeInstall(host, shop, token)).toEqual({ ok: false, error: "token_unusable" });
  });

  it("Commerce refuses an expiring token request outright", async () => {
    const { fake } = wire("commerce");
    expect((await fake.directGrant(fake.shops[0]!.domain, true)).status).toBe(400);
  });
});

/** Spends a refresh token at the fake's token endpoint, as the library would. */
async function refreshAt(fake: FakeHost, shop: string, refreshToken: string) {
  const app = fake.apps[0]!;
  const res = await fake.fetch(`https://${shop}/admin/oauth/access_token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      client_id: app.clientId,
      client_secret: app.clientSecret,
      grant_type: "refresh_token",
      refresh_token: refreshToken,
    }),
  });
  const body = (await res.json()) as Record<string, unknown>;
  return { status: res.status, body };
}

const DAY = 24 * 3600_000;
const REFUSED = { status: 401, body: { error: "invalid_request" } };

describe("the fake host rotates tokens as Shopify documents", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("a refresh leaves the old access token valid until its own expiry", async () => {
    const { fake, host } = wire("shopify");
    const shop = domain(fake.shops[0]!.domain);
    const first = await fake.directGrant(shop, true);
    const next = await refreshAt(fake, shop, first.refreshToken!);
    expect(next.status).toBe(200);
    expect((await probeInstall(host, shop, new Secret(first.accessToken!))).ok).toBe(true);
    fake.expireAccessTokens();
    expect(await probeInstall(host, shop, new Secret(first.accessToken!))).toEqual({
      ok: false,
      error: "token_unusable",
    });
  });

  it("a presented refresh token keeps working until its successor refresh token is presented", async () => {
    const { fake, host } = wire("shopify");
    const shop = domain(fake.shops[0]!.domain);
    const first = await fake.directGrant(shop, true);
    const next = await refreshAt(fake, shop, first.refreshToken!);
    expect(next.status).toBe(200);
    // Using the new access token does not retire the old refresh token (shopify.dev, token refresh).
    await probeInstall(host, shop, new Secret(String(next.body["access_token"])));
    expect((await refreshAt(fake, shop, first.refreshToken!)).status).toBe(200);
    // Presenting the successor proves it arrived, so the one before it retires at once.
    expect((await refreshAt(fake, shop, String(next.body["refresh_token"]))).status).toBe(200);
    expect(await refreshAt(fake, shop, first.refreshToken!)).toEqual(REFUSED);
  });

  it("a refresh token stops working 30 days after its first use", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const { fake } = wire("shopify");
    const shop = domain(fake.shops[0]!.domain);
    const first = await fake.directGrant(shop, true);
    expect((await refreshAt(fake, shop, first.refreshToken!)).status).toBe(200);
    vi.setSystemTime(Date.now() + 29 * DAY);
    expect((await refreshAt(fake, shop, first.refreshToken!)).status).toBe(200);
    vi.setSystemTime(Date.now() + 2 * DAY);
    expect(await refreshAt(fake, shop, first.refreshToken!)).toEqual(REFUSED);
  });

  it("a refresh token stops working 90 days after it was issued, used or not", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const { fake } = wire("shopify");
    const shop = domain(fake.shops[0]!.domain);
    const first = await fake.directGrant(shop, true);
    vi.setSystemTime(Date.now() + 89 * DAY);
    // First used on day 89, so only its 90-day expiry can stop it two days later.
    const late = await refreshAt(fake, shop, first.refreshToken!);
    expect(late.status).toBe(200);
    vi.setSystemTime(Date.now() + 2 * DAY);
    expect(await refreshAt(fake, shop, first.refreshToken!)).toEqual(REFUSED);
    expect((await refreshAt(fake, shop, String(late.body["refresh_token"]))).status).toBe(200);
  });

  it("a new grant retires an earlier non-expiring token on Commerce only", async () => {
    for (const kind of ["shopify", "commerce"] as const) {
      const { fake, host } = wire(kind);
      const shop = domain(fake.shops[0]!.domain);
      const first = await fake.directGrant(shop, false);
      const before = await probeGrant(host, shop, new Secret(first.accessToken!));
      await fake.directGrant(shop, false);
      const after = await probeGrant(host, shop, new Secret(first.accessToken!));
      // Shopify's non-expiring token was refused (403) before and stays so; Commerce's stops (an assumption).
      expect([kind, before, after]).toEqual(
        kind === "shopify" ? [kind, "forbidden", "forbidden"] : [kind, "live", "unauthorized"],
      );
    }
  });

  it("a new grant retires the earlier refresh token at once", async () => {
    const { fake, host } = wire("shopify");
    const shop = domain(fake.shops[0]!.domain);
    const first = await fake.directGrant(shop, true);
    const second = await fake.directGrant(shop, true);
    expect((await probeInstall(host, shop, new Secret(second.accessToken!))).ok).toBe(true);
    expect(await refreshAt(fake, shop, first.refreshToken!)).toEqual({
      status: 401,
      body: { error: "invalid_request" },
    });
  });

  it("an uninstall revokes the refresh token with the same answer as any invalid one", async () => {
    const { fake, host } = wire("shopify");
    const shop = domain(fake.shops[0]!.domain);
    const first = await fake.directGrant(shop, true);
    await uninstallApp(host, shop, new Secret(first.accessToken!));
    expect(await refreshAt(fake, shop, first.refreshToken!)).toEqual({
      status: 401,
      body: { error: "invalid_request" },
    });
    expect(await refreshAt(fake, shop, "never-issued")).toEqual({
      status: 401,
      body: { error: "invalid_request" },
    });
  });
});

describe("library configuration", () => {
  it("Shopify uses one configuration for every shop", () => {
    const { fake, host } = wire("shopify", 2);
    const [a, b] = fake.shops.map((s) => host.api(domain(s.domain)));
    expect(a).toBeDefined();
    expect(a).toBe(b);
  });

  it("Commerce makes one configuration per shop, each with its own client id", () => {
    const { fake, host } = wire("commerce", 2);
    const [a, b] = fake.shops.map((s) => host.api(domain(s.domain)));
    expect(a).toBeDefined();
    expect(b).toBeDefined();
    expect(a).not.toBe(b);
    expect(a!.config.apiKey).not.toBe(b!.config.apiKey);
    expect(host.api(domain(fake.shops[0]!.domain))).toBe(a);
  });

  it("Commerce has no configuration for a shop it holds no credentials for", () => {
    const { host } = wire("commerce");
    expect(host.api(domain("stranger.myshopify.com"))).toBeUndefined();
  });

  it("sends the browser to the Commerce deployment, not to the shop domain", () => {
    const { fake, host } = wire("commerce");
    const url = `https://${fake.shops[0]!.domain}/admin/oauth/authorize?client_id=x&state=y`;
    expect(host.browserUrl(url)).toBe(`${fake.origin}/admin/oauth/authorize?client_id=x&state=y`);
  });

  it("leaves a Shopify authorize URL alone", () => {
    const { fake, host } = wire("shopify");
    const url = `https://${fake.shops[0]!.domain}/admin/oauth/authorize?client_id=x`;
    expect(host.browserUrl(url)).toBe(url);
  });
});

describe("reading the shop key", () => {
  it("on Shopify takes Shop.id, which is unique per store", async () => {
    const { fake, host } = wire("shopify", 2);
    const keys = [];
    for (const s of fake.shops) {
      const shop = domain(s.domain);
      const probe = await probeInstall(host, shop, await tokenFor(fake, shop, true));
      if (!probe.ok) throw new Error("probe failed");
      const key = host.tenantKey(shop, probe.value);
      if (!key.ok) throw new Error(`no key: ${key.error}`);
      expect(key.value).toEqual({
        kind: "shop",
        host: "shopify",
        deployment: "shopify",
        shopId: s.shopId,
      });
      keys.push(key.value);
    }
    expect(keys[0]).not.toEqual(keys[1]);
  });

  it("on Commerce never uses Shop.id or myshopifyDomain: two shops that report the same values get two keys", async () => {
    // SPIKE item 1: Shop.id is gid://shopify/Shop/1 and myshopifyDomain is the public host, for every shop.
    const { fake, host } = wire("commerce", 2);
    const probes = [];
    for (const s of fake.shops) {
      const shop = domain(s.domain);
      const probe = await probeInstall(host, shop, await tokenFor(fake, shop, false));
      if (!probe.ok) throw new Error("probe failed");
      probes.push({ shop, probe: probe.value });
    }
    expect(probes[0]!.probe.shopGid).toBe(probes[1]!.probe.shopGid);
    expect(probes[0]!.probe.myshopifyDomain).toBe(probes[1]!.probe.myshopifyDomain);
    const [a, b] = probes.map((p) => host.tenantKey(p.shop, p.probe));
    expect(a).toEqual({
      ok: true,
      value: {
        kind: "stopgap",
        host: "commerce",
        deployment: new URL(fake.origin).host,
        clientId: fake.apps[0]!.clientId,
      },
    });
    expect(b).toEqual({
      ok: true,
      value: {
        kind: "stopgap",
        host: "commerce",
        deployment: new URL(fake.origin).host,
        clientId: fake.apps[1]!.clientId,
      },
    });
  });

  it("on Shopify refuses a token whose shop is not the shop we asked for", async () => {
    const { fake, host } = wire("shopify", 2);
    const asked = domain(fake.shops[0]!.domain);
    const other = domain(fake.shops[1]!.domain);
    const probe = await probeInstall(host, other, await tokenFor(fake, other, true));
    if (!probe.ok) throw new Error("probe failed");
    expect(host.tenantKey(asked, probe.value)).toEqual({
      ok: false,
      error: "shop_domain_mismatch",
    });
  });
});

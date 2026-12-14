// A fake host modelling Shopify and Archway Commerce OAuth, Admin API, and webhook semantics.
// It is a `fetch` function, so it plugs in where the kit's fetch router calls out, with no server and no network.
// What it encodes is measured, and each rule names the line of the spike:
//   Shopify  expiring=1 gives a token that lasts one hour with a refresh token (T2). expiring=0 gives a token
//            that then answers 403 on every Admin call (T1). `Shop.id` is unique and `myshopifyDomain` is the shop.
//   Commerce expiring=1 is refused with 400 (T2). expiring=0 gives a token with no expiry. `Shop.id` is the
//            same for every shop and `myshopifyDomain` is the public host (item 1). A price change over 10 percent
//            waits for approval (item 2). One client id and secret per shop (item 6).
//   Both     The granted scope in the token response is `write_products` alone (item 5). Uninstall ends the
//            tokens, sends app/uninstalled, and queues shop/redact for 48 hours. An install inside the 48 hours
//            takes the queued shop/redact back (T7).
// It is not the hosts: anything the spike did not measure is a guess, and the PR says so.
import { randomBytes, randomUUID } from "node:crypto";
import {
  randomNumericId,
  randomSecret,
  signOAuthQuery,
  signedWebhook,
  type SignedWebhook,
} from "./fixtures.ts";

export type FakeKind = "shopify" | "commerce";

export interface FakeApp {
  readonly clientId: string;
  readonly clientSecret: string;
  readonly shops: readonly string[];
}

export interface FakeShop {
  readonly domain: string;
  readonly shopId: string;
  readonly productId: string;
  readonly variantId: string;
}

export interface QueuedDelivery {
  readonly shop: string;
  readonly topic: string;
  readonly dueAt: number;
  readonly signed: SignedWebhook;
}

export interface FakeHostOptions {
  readonly kind: FakeKind;
  /** How many shops to make. Default 1. */
  readonly shops?: number;
  /** The Commerce deployment origin. */
  readonly origin?: string;
}

export interface FakeHost {
  readonly kind: FakeKind;
  /** Where Commerce answers. Shopify answers on each shop's own domain. */
  readonly origin: string;
  readonly apps: readonly FakeApp[];
  readonly shops: readonly FakeShop[];
  readonly fetch: typeof fetch;
  /** The shop owner approves the app in a browser. Returns the callback URL the host sends the browser to. */
  consent(authorizeUrl: string): { callbackUrl: string; shop: string };
  /**
   * A token for a shop without a browser, as a test that is not about OAuth needs one. Same rules as the
   * token endpoint. A refused request comes back as `status` with no token.
   */
  directGrant(
    shop: string,
    expiring: boolean,
  ): Promise<{ status: number; accessToken?: string; refreshToken?: string }>;
  /** A signed delivery from this host for one shop, made with that shop's app secret. */
  sign(shop: string, topic: string, body: unknown): SignedWebhook;
  /** Deliveries that are due, removed from the queue. */
  takeDeliveries(options?: { now?: number }): QueuedDelivery[];
  /** Deliveries still queued, due or not. */
  queued(): readonly QueuedDelivery[];
  subscriptions(shop: string): ReadonlyMap<string, string>;
  isInstalled(shop: string): boolean;
  price(shop: string): number;
  /** Every Admin API token stops working, as after an hour. Refresh tokens still work. */
  expireAccessTokens(): void;
  /** While on, every Admin API call answers 503, as in a host outage. The token step still works. */
  outage(on: boolean): void;
  /** While set, the token endpoint answers this status (a throttle with 429, an outage with 5xx). Undefined clears it. */
  failTokenEndpoint(status: number | undefined): void;
  /** While set, every Admin API call answers this status (403 for a suspended or locked shop). Undefined clears it. */
  failAdmin(status: number | undefined): void;
  readonly requests: readonly { readonly method: string; readonly path: string }[];
}

interface TokenInfo {
  readonly shop: string;
  readonly app: FakeApp;
  readonly legacy: boolean;
  /** For an expiring token: when it stops working, retired or not. */
  readonly expiresAtMs: number | undefined;
  expired: boolean;
  /** Revoked by an uninstall, or (a Commerce non-expiring token) retired by a new grant. */
  revoked: boolean;
}

interface RefreshInfo {
  readonly shop: string;
  readonly app: FakeApp;
  /** False once retired: by a new grant, by an uninstall, or by its successor being presented. */
  valid: boolean;
  /** It stops working 90 days after it was issued. */
  readonly expiresAtMs: number;
  /** When it was first presented. It stops working 30 days after that. */
  firstUsedAtMs: number | undefined;
  /** The refresh token presented to get this one, retired when this one is presented. */
  readonly predecessor: RefreshInfo | undefined;
}

const REFRESH_AFTER_FIRST_USE_MS = 30 * 24 * 3600 * 1000;

const HOUR_S = 3600;
const GRANT_DAYS_S = 90 * 24 * HOUR_S;
const REDACT_DELAY_MS = 48 * HOUR_S * 1000;

const json = (status: number, body: unknown): Response =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

export function createFakeHost(options: FakeHostOptions): FakeHost {
  const { kind } = options;
  const origin = options.origin ?? "https://api.commerce.example";
  const count = options.shops ?? 1;

  const shops: FakeShop[] = Array.from({ length: count }, () => ({
    domain: `fake-${randomBytes(4).toString("hex")}.myshopify.com`,
    shopId: randomNumericId(11),
    productId: `gid://shopify/Product/${randomNumericId(9)}`,
    variantId: `gid://shopify/ProductVariant/${randomNumericId(9)}`,
  }));
  const apps: FakeApp[] =
    kind === "shopify"
      ? [
          {
            clientId: randomSecret(16),
            clientSecret: randomSecret(16),
            shops: shops.map((s) => s.domain),
          },
        ]
      : shops.map((s) => ({
          clientId: randomSecret(16),
          clientSecret: randomSecret(16),
          shops: [s.domain],
        }));
  const appOf = (domain: string): FakeApp => {
    const app = apps.find((a) => a.shops.includes(domain));
    if (!app) throw new Error(`fake host: no app for ${domain}`);
    return app;
  };

  const installed = new Set<string>();
  const prices = new Map<string, number>(shops.map((s) => [s.domain, 25]));
  const subscriptions = new Map<string, Map<string, string>>(
    shops.map((s) => [s.domain, new Map()]),
  );
  const codes = new Map<string, { app: FakeApp; shop: string }>();
  const tokens = new Map<string, TokenInfo>();
  const refreshTokens = new Map<string, RefreshInfo>();
  let queue: QueuedDelivery[] = [];
  const requests: { method: string; path: string }[] = [];

  const sign = (shop: string, topic: string, body: unknown): SignedWebhook =>
    signedWebhook({
      secret: appOf(shop).clientSecret,
      topic,
      shopDomain: shop,
      body,
      fractionDigits: kind === "shopify" ? 9 : 6,
    });

  /**
   * Shopify's documented rotation (shopify.dev, access tokens, token refresh). A refresh returns a new pair. The old
   * access token stays valid until its own `expires_in` (shopify.dev, token exchange). The presented
   * refresh token stays usable, so a refresh whose answer was lost can be repeated, until the earliest of: its
   * successor is presented, a new grant, 30 days after its first use, and its 90-day expiry. Any invalid or expired
   * refresh token gets one answer, 401 `invalid_request` (shopify.dev, standalone apps). On Commerce a new grant
   * retires the earlier non-expiring token at once (verify against live Commerce deployments).
   */
  function issue(app: FakeApp, shop: string, expiring: boolean, spent?: RefreshInfo): Response {
    // Commerce refuses an expiring token (SPIKE T2). Shopify issues a token either way. A non-expiring one
    // then answers 403 on every call (SPIKE T1), so the install looks done and is dead.
    if (kind === "commerce" && expiring) {
      return json(400, {
        error: "invalid_request",
        error_description: "Expiring offline access tokens are not supported by this shop",
      });
    }
    if (!spent) {
      for (const earlier of refreshTokens.values())
        if (earlier.shop === shop && earlier.app === app) earlier.valid = false;
      if (kind === "commerce")
        for (const earlier of tokens.values())
          if (earlier.shop === shop && earlier.app === app) earlier.revoked = true;
    }
    const access = randomSecret(16);
    const refresh = kind === "shopify" && expiring ? randomSecret(16) : undefined;
    tokens.set(access, {
      shop,
      app,
      legacy: kind === "shopify" && !expiring,
      expiresAtMs: refresh ? Date.now() + HOUR_S * 1000 : undefined,
      expired: false,
      revoked: false,
    });
    if (refresh)
      refreshTokens.set(refresh, {
        shop,
        app,
        valid: true,
        expiresAtMs: Date.now() + GRANT_DAYS_S * 1000,
        firstUsedAtMs: undefined,
        predecessor: spent,
      });
    if (!installed.has(shop)) {
      installed.add(shop);
      // An install inside the 48 hours takes the queued shop/redact back (SPIKE T7, reinstall).
      queue = queue.filter((d) => !(d.shop === shop && d.topic === "shop/redact"));
    }
    return json(200, {
      access_token: access,
      scope: "write_products",
      ...(expiring && kind === "shopify"
        ? { expires_in: HOUR_S, refresh_token: refresh, refresh_token_expires_in: GRANT_DAYS_S }
        : {}),
    });
  }

  function tokenEndpoint(body: Record<string, unknown>): Response {
    const app = apps.find((a) => a.clientId === body["client_id"]);
    if (!app || app.clientSecret !== body["client_secret"])
      return json(401, { error: "invalid_client" });
    if (body["grant_type"] === "refresh_token") {
      const info = refreshTokens.get(String(body["refresh_token"]));
      const now = Date.now();
      if (
        kind === "commerce" ||
        !info ||
        info.app !== app ||
        !info.valid ||
        now >= info.expiresAtMs ||
        (info.firstUsedAtMs !== undefined && now >= info.firstUsedAtMs + REFRESH_AFTER_FIRST_USE_MS)
      )
        return json(401, { error: "invalid_request" });
      info.firstUsedAtMs ??= now;
      // Presenting this token proves its answer arrived, so the token presented to get it retires.
      if (info.predecessor) info.predecessor.valid = false;
      return issue(app, info.shop, true, info);
    }
    const grant = codes.get(String(body["code"]));
    if (!grant || grant.app !== app)
      return json(400, { error: "invalid_request", error_description: "bad code" });
    codes.delete(String(body["code"]));
    return issue(
      app,
      grant.shop,
      body["expiring"] === "1" || body["expiring"] === true || body["expiring"] === 1,
    );
  }

  function authorize(headers: Headers): TokenInfo | Response {
    const info = tokens.get(headers.get("x-shopify-access-token") ?? "");
    if (
      !info ||
      info.revoked ||
      info.expired ||
      (info.expiresAtMs !== undefined && Date.now() >= info.expiresAtMs)
    )
      return json(401, { errors: "[API] Invalid API key or access token" });
    if (info.legacy) return json(403, { errors: "[API] Forbidden" });
    return info;
  }

  function graphql(info: TokenInfo, query: string, variables: Record<string, unknown>): Response {
    const shop = shops.find((s) => s.domain === info.shop);
    if (!shop) return json(500, { errors: "fake host: shop vanished" });
    if (query.includes("currentAppInstallation")) {
      return json(200, {
        data: {
          shop: {
            id: kind === "shopify" ? `gid://shopify/Shop/${shop.shopId}` : "gid://shopify/Shop/1",
            myshopifyDomain: kind === "shopify" ? shop.domain : "shop.archway.local",
          },
          currentAppInstallation: {
            accessScopes: [
              { handle: "write_products" },
              ...(kind === "shopify" ? [{ handle: "read_products" }] : []),
            ],
          },
        },
      });
    }
    if (query.includes("webhookSubscriptionCreate")) {
      const subs = subscriptions.get(shop.domain)!;
      const topic = String(variables["topic"]);
      const taken = subs.has(topic);
      if (!taken) subs.set(topic, String(variables["uri"]));
      return json(200, {
        data: {
          webhookSubscriptionCreate: {
            webhookSubscription: taken
              ? null
              : { id: `gid://shopify/WebhookSubscription/${randomNumericId(8)}`, topic },
            userErrors: taken
              ? [
                  {
                    field: ["webhookSubscription", "callbackUrl"],
                    message: "Address for this topic has already been taken",
                  },
                ]
              : [],
          },
        },
      });
    }
    if (query.includes("appUninstall")) {
      installed.delete(shop.domain);
      for (const t of tokens.values()) if (t.shop === shop.domain) t.revoked = true;
      for (const r of refreshTokens.values()) if (r.shop === shop.domain) r.valid = false;
      const now = Date.now();
      if (subscriptions.get(shop.domain)!.has("APP_UNINSTALLED")) {
        // The shop object. On Commerce `myshopify_domain` is the public host, as the probe reports it (item 1).
        const body = {
          id: Number(shop.shopId),
          domain: shop.domain,
          myshopify_domain: kind === "shopify" ? shop.domain : "shop.archway.local",
        };
        queue.push({
          shop: shop.domain,
          topic: "app/uninstalled",
          dueAt: now,
          signed: sign(shop.domain, "app/uninstalled", body),
        });
      }
      queue.push({
        shop: shop.domain,
        topic: "shop/redact",
        dueAt: now + REDACT_DELAY_MS,
        signed: sign(shop.domain, "shop/redact", {
          shop_id: Number(shop.shopId),
          shop_domain: shop.domain,
        }),
      });
      return json(200, {
        data: {
          appUninstall: { app: { id: `gid://shopify/App/${randomNumericId(8)}` }, userErrors: [] },
        },
      });
    }
    if (query.includes("productVariantsBulkUpdate")) {
      const next = Number((variables["variants"] as { price: string }[])[0]?.price);
      const before = prices.get(shop.domain)!;
      if (kind === "commerce" && Math.abs(next - before) / before > 0.1) {
        const requestId = randomUUID();
        return json(200, {
          data: {
            productVariantsBulkUpdate: {
              productVariants: [],
              userErrors: [
                {
                  field: ["variants", "0", "price"],
                  message: `PENDING_APPROVAL: cm.price.set is level 1: a person must approve it (requestId: ${requestId})`,
                  code: "PENDING_APPROVAL",
                },
              ],
            },
          },
          extensions: {
            governance: [
              {
                action: "cm.price.set",
                requestId,
                status: "pending_approval",
                code: "PENDING_APPROVAL",
                level: 1,
                reason: "cm.price.set is level 1: a person must approve it",
                approvals: `/admin/v1/orgs/${randomUUID()}/approvals/${requestId}`,
              },
            ],
          },
        });
      }
      prices.set(shop.domain, next);
      return json(200, {
        data: {
          productVariantsBulkUpdate: {
            productVariants: [{ id: shop.variantId, price: next.toFixed(2) }],
            userErrors: [],
          },
        },
      });
    }
    return json(400, { errors: "fake host: this query is not one the kit sends" });
  }

  const fakeFetch = (async (
    input: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> => {
    const url = new URL(
      typeof input === "string" ? input : input instanceof URL ? input.href : input.url,
    );
    const method = (init?.method ?? "GET").toUpperCase();
    requests.push({ method, path: url.pathname });
    const known =
      kind === "shopify"
        ? shops.some((s) => s.domain === url.hostname)
        : url.origin === new URL(origin).origin;
    if (!known) throw new Error(`fake host: unexpected host ${url.hostname}`);
    const headers = new Headers(init?.headers);
    const body =
      typeof init?.body === "string" && init.body.length > 0
        ? (JSON.parse(init.body) as Record<string, unknown>)
        : {};
    if (url.pathname === "/admin/oauth/access_token" && method === "POST")
      return tokenStatus
        ? json(tokenStatus, { errors: "fake host: token endpoint failing" })
        : tokenEndpoint(body);
    if (/^\/admin\/api\/[^/]+\/graphql\.json$/.test(url.pathname) && method === "POST") {
      if (down) return json(503, { errors: "fake host: outage" });
      if (adminStatus) return json(adminStatus, { errors: "fake host: admin failing" });
      const info = authorize(headers);
      return info instanceof Response
        ? info
        : graphql(
            info,
            String(body["query"]),
            (body["variables"] ?? {}) as Record<string, unknown>,
          );
    }
    return json(404, { errors: "fake host: not found" });
  }) as typeof fetch;

  let down = false;
  let tokenStatus: number | undefined;
  let adminStatus: number | undefined;
  return {
    kind,
    origin,
    apps,
    shops,
    fetch: fakeFetch,
    consent(authorizeUrl) {
      const url = new URL(authorizeUrl);
      if (url.pathname !== "/admin/oauth/authorize")
        throw new Error(`fake host: not an authorize URL: ${url.pathname}`);
      const app = apps.find((a) => a.clientId === url.searchParams.get("client_id"));
      if (!app) throw new Error("fake host: unknown client id");
      const shop = kind === "shopify" ? url.hostname : app.shops[0]!;
      if (!app.shops.includes(shop))
        throw new Error(`fake host: ${shop} is not a shop of this app`);
      const code = randomSecret(8);
      codes.set(code, { app, shop });
      const params: Record<string, string> = {
        code,
        host: Buffer.from(`${shop}/admin`).toString("base64"),
        shop,
        state: url.searchParams.get("state") ?? "",
        timestamp: String(Math.floor(Date.now() / 1000)),
      };
      const callback = new URL(url.searchParams.get("redirect_uri") ?? "");
      for (const [k, v] of Object.entries({
        ...params,
        hmac: signOAuthQuery(params, app.clientSecret),
      }))
        callback.searchParams.set(k, v);
      return { callbackUrl: callback.href, shop };
    },
    async directGrant(shop, expiring) {
      const app = appOf(shop);
      const res = issue(app, shop, expiring);
      const body = (await res.json()) as { access_token?: string; refresh_token?: string };
      return {
        status: res.status,
        ...(body.access_token ? { accessToken: body.access_token } : {}),
        ...(body.refresh_token ? { refreshToken: body.refresh_token } : {}),
      };
    },
    sign,
    takeDeliveries({ now = Date.now() } = {}) {
      const due = queue.filter((d) => d.dueAt <= now);
      queue = queue.filter((d) => d.dueAt > now);
      return due;
    },
    queued: () => queue,
    subscriptions: (shop) => subscriptions.get(shop) ?? new Map(),
    isInstalled: (shop) => installed.has(shop),
    price: (shop) => prices.get(shop) ?? Number.NaN,
    outage(on) {
      down = on;
    },
    failTokenEndpoint(status) {
      tokenStatus = status;
    },
    failAdmin(status) {
      adminStatus = status;
    },
    expireAccessTokens() {
      for (const t of tokens.values()) t.expired = true;
    },
    requests,
  };
}

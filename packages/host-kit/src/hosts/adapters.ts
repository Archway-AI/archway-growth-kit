import { err, ok } from "../result.ts";
import type { Secret } from "../secret.ts";
import {
  parseDeployment,
  parseTenantKey,
  shopIdFromGid,
  SHOPIFY_DEPLOYMENT,
} from "../tenancy/index.ts";
import type { FetchRouter } from "./fetch-router.ts";
import { createLibrary, type ShopifyApi } from "./library.ts";
import type { ShopDomain } from "./shop-domain.ts";
import type { HostAdapter, TokenMode } from "./types.ts";

export interface CommonHostConfig {
  readonly appOrigin: string;
  readonly scopes: readonly string[];
  readonly router: FetchRouter;
}

export interface ShopifyHostConfig extends CommonHostConfig {
  readonly clientId: string;
  readonly clientSecret: Secret;
  /** Default `expiring`, which Shopify requires of new apps. */
  readonly tokenMode?: TokenMode;
}

/** Shopify: one app registration, so one library configuration serves every shop. */
export function shopifyHost(config: ShopifyHostConfig): HostAdapter {
  const api = createLibrary(config);
  return {
    id: "shopify",
    deployment: SHOPIFY_DEPLOYMENT,
    tokenMode: config.tokenMode ?? "expiring",
    shopProof: "header_only",
    scopes: config.scopes,
    appOrigin: config.appOrigin,
    api: () => api,
    withRoute: async (fn) => {
      config.router.assertInstalled();
      return await config.router.run({ kind: "shopify" }, fn);
    },
    browserUrl: (libraryUrl) => libraryUrl,
    tenantKey(shop, probe) {
      // The shop's own domain and `Shop.id` are both permanent on Shopify. Check that the token is for the
      // shop we meant, then key on the id.
      if (probe.myshopifyDomain.toLowerCase() !== shop) return err("shop_domain_mismatch");
      const shopId = shopIdFromGid(probe.shopGid);
      if (!shopId.ok) return shopId;
      return parseTenantKey({
        kind: "shop",
        host: "shopify",
        deployment: SHOPIFY_DEPLOYMENT,
        shopId: shopId.value,
      });
    },
  };
}

export interface CommerceCredentials {
  readonly clientId: string;
  readonly clientSecret: Secret;
}

export interface CommerceHostConfig extends CommonHostConfig {
  /** The origin host of the Commerce deployment, for example `api.commerce.archwayai.com`. */
  readonly deployment: string;
  /** Where Admin and OAuth calls go: `https://` and the deployment host. */
  readonly origin: string;
  /**
   * Each Commerce shop currently uses its own client id and secret. Undefined for a shop
   * with no registered app.
   *
   * It must keep answering for a shop after the shop removed the app, until the erasure for that shop is done:
   * `shop/redact` arrives 48 hours after the uninstall, and without the secret its signature cannot be checked.
   * The receiver answers such a privacy delivery 503 (`privacy_no_credentials`) so the host tries again.
   */
  credentialsFor(shop: ShopDomain): CommerceCredentials | undefined;
  /** Default `non-expiring`. Switch to `expiring` when the Commerce deployment issues expiring tokens. */
  readonly tokenMode?: TokenMode;
}

/** Commerce: one library configuration per shop, using stopgap `(deployment, client id)` as the shop key. */
export function commerceHost(config: CommerceHostConfig): HostAdapter {
  const deployment = parseDeployment("commerce", config.deployment);
  if (!deployment.ok) throw new Error(`Not a Commerce deployment: ${config.deployment}`);
  const cache = new Map<ShopDomain, { clientId: string; secret: string; api: ShopifyApi }>();

  const api = (shop: ShopDomain): ShopifyApi | undefined => {
    const credentials = config.credentialsFor(shop);
    if (!credentials) return undefined;
    const secret = credentials.clientSecret.reveal();
    const cached = cache.get(shop);
    // A rotated secret or a new client id makes a new configuration.
    if (cached && cached.clientId === credentials.clientId && cached.secret === secret)
      return cached.api;
    const made = createLibrary({
      ...credentials,
      appOrigin: config.appOrigin,
      scopes: config.scopes,
    });
    config.router.routeCommerceShop(deployment.value, shop, config.origin);
    cache.set(shop, { clientId: credentials.clientId, secret, api: made });
    return made;
  };

  return {
    id: "commerce",
    deployment: deployment.value,
    tokenMode: config.tokenMode ?? "non-expiring",
    // Per-shop client id and secret. If a single shared secret signs every shop, this becomes `header_only`.
    shopProof: "signature",
    scopes: config.scopes,
    appOrigin: config.appOrigin,
    api,
    withRoute: async (fn) => {
      config.router.assertInstalled();
      return await config.router.run({ kind: "commerce", deployment: deployment.value }, fn);
    },
    browserUrl(libraryUrl) {
      const url = new URL(libraryUrl);
      const origin = new URL(config.origin);
      url.protocol = origin.protocol;
      url.host = origin.host;
      return url.href;
    },
    tenantKey(shop) {
      // `Shop.id` is `gid://shopify/Shop/1` for every Commerce shop and `myshopifyDomain` is the public host,
      // so neither names a shop. A per-shop client id uniquely identifies the shop.
      const credentials = config.credentialsFor(shop);
      if (!credentials) return err("invalid_client_id");
      const key = parseTenantKey({
        kind: "stopgap",
        host: "commerce",
        deployment: deployment.value,
        clientId: credentials.clientId,
      });
      return key.ok ? ok(key.value) : key;
    },
  };
}

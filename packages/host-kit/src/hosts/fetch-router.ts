// The library calls `https://<shop>/admin/...` for every call, and sets its fetch function once for the
// whole process. This router is that function. It sends a Commerce shop to its deployment, sends a Shopify
// shop to Shopify, and refuses everything else. It is shared, security-relevant code: an app that could be
// talked into calling an address of an attacker's choosing would send a token there.
//
// The route is keyed on the adapter that makes the call and the shop, never on the host name alone. A shop
// name is free text on Commerce, so the same name can be a real Shopify shop, or a shop of another Commerce
// deployment, and a token must never go to the wrong one. Each adapter wraps its library calls in `run`, and a
// call made outside any adapter is refused.
import { AsyncLocalStorage } from "node:async_hooks";
import { abstractFetch, setAbstractFetchFunc } from "@shopify/shopify-api/runtime";
import type { ShopDomain } from "./shop-domain.ts";

export class RefusedHostError extends Error {
  constructor(what: string) {
    super(`refused: ${what}`);
    this.name = "RefusedHostError";
  }
}

/** Who is calling: the Shopify adapter, or the Commerce adapter of one deployment. */
export type Route =
  { readonly kind: "shopify" } | { readonly kind: "commerce"; readonly deployment: string };

export interface FetchRouter {
  /** Lets `*.myshopify.com` names go to Shopify, for calls made by the Shopify adapter. */
  allowShopifyShops(): void;
  /** Registers a shop of one Commerce deployment. Only that deployment's adapter can reach it. */
  routeCommerceShop(deployment: string, shop: ShopDomain, origin: string): void;
  /** Runs `fn`, and every library call inside it, as `route`. Awaits inside `fn` keep the route. */
  run<T>(route: Route, fn: () => Promise<T>): Promise<T>;
  /**
   * True when this router is the library's fetch right now. If another router was installed after it, or none was,
   * a library call would skip every rule here and go where the library's own fetch sends it.
   */
  isInstalled(): boolean;
  /** Throws `RefusedHostError` unless `isInstalled()`. The adapters call it before each library call. */
  assertInstalled(): void;
  readonly fetch: typeof fetch;
  /** Makes this router the library's fetch for the whole process. The last router installed wins. */
  install(): void;
}

export interface FetchRouterOptions {
  /** The fetch that calls go through after routing. Default: the global fetch. */
  readonly fetch?: typeof fetch;
  /** Allows an `http` Commerce origin, for an engine on a developer machine. Never in production. */
  readonly allowInsecureOrigins?: boolean;
}

const SHOPIFY_SHOP = /^[a-z0-9][a-z0-9_-]*\.myshopify\.com$/;

export function createFetchRouter(options: FetchRouterOptions = {}): FetchRouter {
  const base = options.fetch ?? globalThis.fetch;
  const commerce = new Map<string, URL>();
  const caller = new AsyncLocalStorage<Route>();
  let shopify = false;

  const route = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const raw = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const url = new URL(raw);
    if (
      url.protocol !== "https:" ||
      url.port !== "" ||
      url.username !== "" ||
      url.password !== ""
    ) {
      throw new RefusedHostError(`${url.origin} is not a plain https address`);
    }
    if (!url.pathname.startsWith("/admin/"))
      throw new RefusedHostError(`${url.pathname} is not an Admin path`);

    const who = caller.getStore();
    if (!who) throw new RefusedHostError("the call was not made through a host adapter");
    const origin =
      who.kind === "commerce" ? commerce.get(`${who.deployment}|${url.hostname}`) : undefined;
    const target =
      who.kind === "commerce"
        ? origin && new URL(url.pathname + url.search, origin)
        : shopify && SHOPIFY_SHOP.test(url.hostname)
          ? url
          : undefined;
    if (!target) throw new RefusedHostError(`${url.hostname} is not a registered shop`);
    return input instanceof Request ? base(new Request(target, input)) : base(target.href, init);
  };

  const router: FetchRouter = {
    allowShopifyShops() {
      shopify = true;
    },
    run: (as, fn) => caller.run(as, fn),
    isInstalled: () => abstractFetch === (route as unknown),
    assertInstalled() {
      if (abstractFetch !== (route as unknown))
        throw new RefusedHostError(
          "this router is not the library's fetch: call router.install() last, and install one router per process",
        );
    },
    routeCommerceShop(deployment, shop, origin) {
      const parsed = new URL(origin);
      if (
        parsed.protocol !== "https:" &&
        !(options.allowInsecureOrigins && parsed.protocol === "http:")
      ) {
        throw new Error(`A Commerce origin must be https: ${parsed.origin}`);
      }
      // Last writer must not win: moving a registered shop to another origin would send its tokens there.
      const key = `${deployment}|${shop}`;
      const existing = commerce.get(key);
      if (existing && existing.origin !== parsed.origin) {
        throw new Error(`${shop} is already routed to ${existing.origin}`);
      }
      commerce.set(key, parsed);
    },
    fetch: route as typeof fetch,
    install() {
      setAbstractFetchFunc(route as never);
    },
  };
  return router;
}

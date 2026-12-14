import type { Result } from "../result.ts";
import type { Deployment, HostId, TenantKey, TenantKeyError } from "../tenancy/index.ts";
import type { ShopifyApi } from "./library.ts";
import type { ShopDomain } from "./shop-domain.ts";

/**
 * `expiring`: the token lasts an hour and comes with a refresh token. Shopify requires it of apps made on or after
 * 1 Dec 2026, and answers 403 to a non-expiring token. `non-expiring`: Commerce default. It refuses an
 * expiring request with HTTP 400. The two rules are mirror images, so no single request works on both.
 * Keep the mode per-host until the Commerce deployment supports expiring tokens.
 */
export type TokenMode = "expiring" | "non-expiring";

/** What one cheap Admin call tells the kit about a new install. */
export interface InstallProbe {
  readonly shopGid: string;
  readonly myshopifyDomain: string;
  readonly scopes: readonly string[];
}

export type HostKeyError = TenantKeyError | "shop_domain_mismatch";

/**
 * What a good webhook signature proves about the shop header. `signature`: each shop has its own secret, so only that
 * shop's deliveries pass (Commerce per-shop credentials). `header_only`: one secret signs every shop (Shopify), so the shop
 * header is the only thing that names the shop, and it is not signed.
 */
export type ShopProof = "signature" | "header_only";

export interface HostAdapter {
  readonly id: HostId;
  readonly deployment: Deployment;
  readonly tokenMode: TokenMode;
  readonly shopProof: ShopProof;
  readonly scopes: readonly string[];
  /** Where a browser reaches the app. The library builds the OAuth redirect from it. */
  readonly appOrigin: string;
  /**
   * The library configuration for one shop. One for every shop on Shopify; one per shop on Commerce
   * where each shop has its own client id and secret. Undefined for a shop
   * the adapter holds no credentials for.
   */
  api(shop: ShopDomain): ShopifyApi | undefined;
  /**
   * Runs the library calls of `fn` as this adapter, so the shared fetch router knows whose shop is called.
   * Every call that reaches the host (token step, refresh, Admin API) must be made inside it.
   */
  withRoute<T>(fn: () => Promise<T>): Promise<T>;
  /** Where to send a browser for an address the library built. Commerce serves the consent screen from its deployment. */
  browserUrl(libraryUrl: string): string;
  /** The tenant key, read the host's way: Shopify's `Shop.id`, and on Commerce the stopgap key, never `Shop.id` (SPIKE item 1). */
  tenantKey(shop: ShopDomain, probe: InstallProbe): Result<TenantKey, HostKeyError>;
}

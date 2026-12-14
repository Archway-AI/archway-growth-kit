import { HttpResponseError } from "@shopify/shopify-api";
import type { HostAdapter, ShopDomain } from "../hosts/index.ts";
import { err, ok, type Result } from "../result.ts";
import { tenantKeyToString } from "../tenancy/index.ts";
import type { GrantRef, TokenCustody, TokenRecord } from "../tokens/index.ts";
import { tokenRecordFromSession } from "./token-record.ts";

export type RefreshError =
  | "no_token"
  | "shop_mismatch"
  | "host_mismatch"
  | "refresh_token_expired"
  /**
   * The token endpoint answered 4xx (not 429). Shopify gives one answer, 401 `invalid_request`, for any invalid or
   * expired refresh token: one rotated by a refresh whose answer was lost, one retired by a new grant, and one revoked
   * by an uninstall look the same. So this says nothing about the grant.
   */
  | "refresh_refused"
  /** The token endpoint answered 429 or 5xx. Says nothing about the grant. */
  | "refresh_unavailable"
  | "unknown_shop"
  | "invalid_token_response";

export interface TokenRefresherDeps {
  readonly host: HostAdapter;
  readonly custody: TokenCustody;
  readonly now?: () => Date;
  /**
   * Refresh when less than this is left. Default 35 minutes: more than `checkHost`'s 30-minute margin, so a token from
   * `ensureFresh` can always be checked.
   */
  readonly skewMs?: number;
}

export interface TokenRefresher {
  /**
   * The token record to use now. A non-expiring token is returned as it is. An expiring token that is near
   * its end is refreshed through the library and the new record replaces the old in custody.
   * Calls for one grant share one refresh while they use the same refresher, because a refresh token is spent by its
   * first use. Make one refresher per process and pass it everywhere. Two processes still race: the custody adapter
   * must hold a cross-process lock around a refresh before the app runs on more than one instance (not in v0).
   */
  ensureFresh(grant: GrantRef, shop: ShopDomain): Promise<Result<TokenRecord, RefreshError>>;
}

export function createTokenRefresher(deps: TokenRefresherDeps): TokenRefresher {
  const now = deps.now ?? (() => new Date());
  const skewMs = deps.skewMs ?? 35 * 60_000;
  const inFlight = new Map<string, Promise<Result<TokenRecord, RefreshError>>>();

  async function refresh(
    grant: GrantRef,
    shop: ShopDomain,
  ): Promise<Result<TokenRecord, RefreshError>> {
    const record = await deps.custody.get(grant);
    if (!record) return err("no_token");
    // The grant says which shop it belongs to. A refresh token must never go to another shop's endpoint.
    if (record.shop !== shop) return err("shop_mismatch");
    // The same for the host and the deployment: Commerce shop names are free text, so a shop name alone proves nothing.
    if (record.host !== deps.host.id || record.deployment !== deps.host.deployment)
      return err("host_mismatch");
    if (record.mode === "non-expiring") return ok(record);
    if (now().getTime() + skewMs < record.expiresAt.getTime()) return ok(record);
    if (now() >= record.refreshTokenExpiresAt) return err("refresh_token_expired");

    const api = deps.host.api(shop);
    if (!api) return err("unknown_shop");
    try {
      const { session } = await deps.host.withRoute(() =>
        api.auth.refreshToken({ shop, refreshToken: record.refreshToken.reveal() }),
      );
      const next = tokenRecordFromSession(session, record, now());
      if (next?.mode !== "expiring") return err("invalid_token_response");
      // Only over the record this refresh read: a token stored meanwhile is newer than this answer, and stays.
      if (await deps.custody.put(grant, next, record)) return ok(next);
      const current = await deps.custody.get(grant);
      return current ? ok(current) : err("no_token");
    } catch (error) {
      if (error instanceof HttpResponseError) {
        const status = error.response.code;
        return err(status === 429 || status >= 500 ? "refresh_unavailable" : "refresh_refused");
      }
      throw error;
    }
  }

  return {
    ensureFresh(grant, shop) {
      const key = `${tenantKeyToString(grant.tenant)}|${grant.app}|${shop}`;
      const running = inFlight.get(key);
      if (running) return running;
      const started = refresh(grant, shop).finally(() => inFlight.delete(key));
      inFlight.set(key, started);
      return started;
    },
  };
}

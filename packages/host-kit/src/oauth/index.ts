// OAuth over the library: begin and callback. The kit adds what the library leaves to the app.
//   1. The `state` is kept against the browser session and used once. A shop domain is never a key.
//   2. The token mode comes from the host's rule (SPIKE item 3), not from a query parameter.
//   3. The token step proves nothing, so one call checks the token before the install counts (SPIKE T1).
//   4. The token goes to custody and nowhere else. The result has no token field.
// The library also ties the state to the browser by a signed cookie that lasts 60 seconds. The kit moves the
// cookie's `expires` to the state's own end (10 minutes by default), so a slow owner has the same time on both.
import { randomUUID } from "node:crypto";
import {
  BotActivityDetected,
  CookieNotFound,
  HttpResponseError,
  InvalidHmacError,
  InvalidOAuthError,
  InvalidShopError,
} from "@shopify/shopify-api";
import {
  missingScopes,
  parseShopDomain,
  probeInstall,
  uninstallApp,
  type HostAdapter,
  type ShopDomain,
  type TokenMode,
} from "../hosts/index.ts";
import { transitionInstall, type InstallState } from "../machine/install.ts";
import { err, ok, type Result } from "../result.ts";
import type { TenantKey } from "../tenancy/index.ts";
import type { GrantRef, TokenCustody, TokenRecord } from "../tokens/index.ts";
import type { OAuthStateStore } from "./state.ts";
import { tokenRecordFromSession } from "./token-record.ts";

export {
  createMemoryOAuthStateStore,
  type OAuthStateRecord,
  type OAuthStateStore,
} from "./state.ts";
export {
  createTokenRefresher,
  type RefreshError,
  type TokenRefresher,
  type TokenRefresherDeps,
} from "./refresh.ts";

export interface OAuthDeps {
  readonly host: HostAdapter;
  readonly states: OAuthStateStore;
  readonly custody: TokenCustody;
  /** The app route that receives the callback, for example `/auth/callback`. */
  readonly callbackPath: string;
  readonly now?: () => Date;
  /** How long a state lives. Default 10 minutes. */
  readonly stateTtlMs?: number;
}

export type BeginError = "invalid_shop" | "unknown_shop" | "bot_detected" | "begin_failed";

export interface BeginResult {
  /** Where to send the browser. */
  readonly redirectTo: string;
  /** `Set-Cookie` lines to send with the redirect. They hold the library's signed state cookie. */
  readonly setCookie: readonly string[];
}

/**
 * The library gives its state cookie 60 seconds, and an owner who must log in first needs longer. The library signs the
 * cookie value only, so its `expires` can be moved to the state's own end without breaking the signature.
 */
function withExpiry(line: string, expiresAt: Date): string {
  return line.startsWith("shopify_app_state")
    ? line.replace(/expires=[^;]*/i, `expires=${expiresAt.toUTCString()}`)
    : line;
}

export async function beginOAuth(
  deps: OAuthDeps,
  input: {
    readonly request: Request;
    readonly shop: unknown;
    readonly sessionId: string;
    readonly app: string;
  },
): Promise<Result<BeginResult, BeginError>> {
  const shop = parseShopDomain(input.shop);
  if (!shop.ok) return err("invalid_shop");
  const api = deps.host.api(shop.value);
  if (!api) return err("unknown_shop");

  let response: Response;
  try {
    response = await api.auth.begin({
      shop: shop.value,
      callbackPath: deps.callbackPath,
      isOnline: false,
      rawRequest: input.request,
    });
  } catch (error) {
    if (error instanceof InvalidShopError) return err("invalid_shop");
    return err("begin_failed");
  }
  if (response.status === 410) return err("bot_detected");
  const location = response.headers.get("location");
  const state = location ? new URL(location).searchParams.get("state") : null;
  if (response.status !== 302 || !location || !state) return err("begin_failed");

  const now = (deps.now ?? (() => new Date()))();
  const expiresAt = new Date(now.getTime() + (deps.stateTtlMs ?? 10 * 60_000));
  await deps.states.put({
    state,
    sessionId: input.sessionId,
    host: deps.host.id,
    deployment: deps.host.deployment,
    shop: shop.value,
    app: input.app,
    tokenMode: deps.host.tokenMode,
    expiresAt,
  });
  return ok({
    redirectTo: deps.host.browserUrl(location),
    setCookie: response.headers.getSetCookie().map((line) => withExpiry(line, expiresAt)),
  });
}

export type CallbackError =
  | "invalid_query"
  | "unknown_state"
  | "state_expired"
  | "session_mismatch"
  | "host_mismatch"
  | "shop_mismatch"
  | "unknown_shop"
  | "state_cookie_missing"
  | "invalid_callback"
  | "bot_detected"
  | "token_request_refused"
  | "token_response_invalid"
  | "token_unusable"
  | "probe_failed"
  | "scope_insufficient"
  | "tenant_key_failed"
  | "custody_failed";

export interface CallbackFailure {
  readonly code: CallbackError;
  /** The host's HTTP status, for `token_request_refused`. */
  readonly status?: number;
  readonly missingScopes?: readonly string[];
  /** For `tenant_key_failed`: why the key could not be made. */
  readonly detail?: string;
  /**
   * What the kit did about the grant the host now holds. Only a first grant (from `absent` or `uninstalled`, with no
   * token in custody) is rolled back: when the token step worked and the install still failed, the kit uninstalls the app on the host, so no host
   * grant lives without a bound workspace.
   *   done           the host removed the app.
   *   failed         the host refused the uninstall: the grant is live and the token is gone. Remove the app by hand.
   *   grant_live     the host may hold a grant the kit cannot take back: the token never worked, or the check of it
   *                  failed for a reason that may pass (an outage). The token is not kept. Remove the app by hand, or
   *                  let the owner try again.
   *   kept           a re-consent that lacks a scope: its new token is stored, so the install works with the scopes
   *                  it had. Nothing was uninstalled.
   *   broken         a re-consent whose new token could not be checked or kept. The new grant retired the earlier
   *                  refresh tokens, so on Shopify the working install stops within the hour. Ask the owner to
   *                  install again.
   *   not_attempted  the token step gave out no token.
   */
  readonly hostUninstall?: "done" | "failed" | "not_attempted" | "grant_live" | "kept" | "broken";
}

/** The result of a finished install. It has no token: the token is in custody. */
export interface InstallGrant {
  readonly tenant: TenantKey;
  readonly shop: ShopDomain;
  readonly app: string;
  readonly scopes: readonly string[];
  readonly tokenMode: TokenMode;
  readonly grantedAt: Date;
  /** `Set-Cookie` lines to send with the response. They clear the state cookie. */
  readonly setCookie: readonly string[];
}

/** Stores `record` over whatever custody holds, by compare-and-set, trying again on a miss. False if every try missed. */
async function storeNewest(
  custody: TokenCustody,
  grant: GrantRef,
  record: TokenRecord,
): Promise<boolean> {
  for (let attempt = 0; attempt < 3; attempt++) {
    const held = await custody.get(grant);
    if (await custody.put(grant, record, held ?? "none")) return true;
  }
  return false;
}

const fail = (failure: CallbackFailure) =>
  err({ hostUninstall: "not_attempted", ...failure } as CallbackFailure);

export async function completeOAuth(
  deps: OAuthDeps,
  input: {
    readonly request: Request;
    readonly sessionId: string;
    readonly app: string;
    /**
     * The install state before this consent, from the app's install store. `absent` or `uninstalled` makes this a
     * first grant, which a failure rolls back, unless custody holds a token for the tenant: then it is a re-consent
     * whatever this says. Any other state is a re-consent (for example `scope_drift`), and a failure leaves the
     * working install alone.
     */
    readonly priorState: InstallState;
  },
): Promise<Result<InstallGrant, CallbackFailure>> {
  const now = deps.now ?? (() => new Date());
  const query = new URL(input.request.url).searchParams;
  const state = query.get("state");
  const claimedShop = parseShopDomain(query.get("shop"));
  if (!state || !claimedShop.ok) return fail({ code: "invalid_query" });

  // Lookup is by state alone. Everything the callback says about itself is then checked against the record.
  const record = await deps.states.take(state);
  if (!record) return fail({ code: "unknown_state" });
  if (now() >= record.expiresAt) return fail({ code: "state_expired" });
  if (record.sessionId !== input.sessionId || record.app !== input.app)
    return fail({ code: "session_mismatch" });
  if (record.host !== deps.host.id || record.deployment !== deps.host.deployment)
    return fail({ code: "host_mismatch" });
  if (record.shop !== claimedShop.value) return fail({ code: "shop_mismatch" });

  const api = deps.host.api(record.shop);
  if (!api) return fail({ code: "unknown_shop" });

  let session;
  let headers: Headers;
  try {
    const result = await deps.host.withRoute(() =>
      api.auth.callback<Headers>({
        rawRequest: input.request,
        expiring: record.tokenMode === "expiring",
      }),
    );
    session = result.session;
    headers = result.headers;
  } catch (error) {
    if (error instanceof CookieNotFound) return fail({ code: "state_cookie_missing" });
    if (error instanceof BotActivityDetected) return fail({ code: "bot_detected" });
    if (
      error instanceof InvalidOAuthError ||
      error instanceof InvalidHmacError ||
      error instanceof InvalidShopError
    ) {
      return fail({ code: "invalid_callback" });
    }
    if (error instanceof HttpResponseError)
      return fail({ code: "token_request_refused", status: error.response.code });
    throw error;
  }

  const token = tokenRecordFromSession(
    session,
    {
      shop: record.shop,
      host: deps.host.id,
      deployment: deps.host.deployment,
      // Names this grant for good: every refresh keeps it, so a write or delete can tell one grant from a later one.
      grantId: randomUUID(),
    },
    now(),
  );
  if (!token || (record.tokenMode === "expiring" && token.mode !== "expiring"))
    return fail({ code: "token_response_invalid", hostUninstall: "grant_live" });

  const probe = await probeInstall(deps.host, record.shop, token.accessToken);
  // From here the host holds a grant. A first grant that fails before the install is bound must not leave it live,
  // so the kit uninstalls the app with the token it has. A re-consent never does: the shop already has an install,
  // and uninstalling would end it. But the new grant retired that install's refresh tokens, so a re-consent whose
  // token is not kept leaves the install `broken`. Nor is a failed check that may pass, or a dead token, undone.
  let firstGrant = transitionInstall(input.priorState, "code_exchanged", "shop_owner").ok;
  const undo = async (failure: CallbackFailure, options: { readonly keepGrant?: boolean } = {}) => {
    if (!firstGrant) return fail({ ...failure, hostUninstall: "broken" });
    // Writes kept missing: another writer is active on this grant, so its install is not taken from the host.
    if (options.keepGrant) return fail({ ...failure, hostUninstall: "grant_live" });
    if (failure.code === "token_unusable" || failure.code === "probe_failed")
      return fail({ ...failure, hostUninstall: "grant_live" });
    const gone = await uninstallApp(deps.host, record.shop, token.accessToken);
    return fail({ ...failure, hostUninstall: gone.ok ? "done" : "failed" });
  };
  if (!probe.ok) return undo({ code: probe.error });
  const tenant = deps.host.tenantKey(record.shop, probe.value);
  if (!tenant.ok) return undo({ code: "tenant_key_failed", detail: tenant.error });
  const grant = { tenant: tenant.value, app: record.app };
  // Custody holding a record means the shop has an install, whatever the install store said: a wrong `absent` or
  // `uninstalled` must never uninstall a live app. So this is a re-consent. Custody that cannot be read proves neither,
  // so nothing is uninstalled.
  if (firstGrant) {
    try {
      if (await deps.custody.get(grant)) firstGrant = false;
    } catch {
      return fail({ code: "custody_failed", hostUninstall: "grant_live" });
    }
  }

  // The host reports the grant in two places that differ (SPIKE item 5), so ask for what the app needs and compare as sets.
  const granted = [...new Set([...token.scopes, ...probe.value.scopes])];
  const missing = missingScopes(granted, deps.host.scopes);
  if (missing.length > 0 && firstGrant)
    return undo({ code: "scope_insufficient", missingScopes: missing });

  const stored = { ...token, scopes: granted };
  try {
    // A compare-and-set on the record read just before. A miss means another write landed in between, such as a
    // refresh of the earlier grant's token. The new grant is the newest token the host issued, so the
    // write is tried again over what is there now; it is never undone for a miss.
    if (!(await storeNewest(deps.custody, grant, stored)))
      return undo({ code: "custody_failed" }, { keepGrant: true });
  } catch {
    // The token could not be kept, so nobody holds it. A first grant is taken back from the host.
    return undo({ code: "custody_failed" });
  }
  if (missing.length > 0) {
    return fail({ code: "scope_insufficient", missingScopes: missing, hostUninstall: "kept" });
  }
  return ok({
    tenant: tenant.value,
    shop: record.shop,
    app: record.app,
    scopes: granted,
    tokenMode: token.mode,
    grantedAt: now(),
    // Only the state cookie is cleared. The library also offers a session cookie of its own, which the kit does not use.
    setCookie: headers.getSetCookie().filter((line) => line.startsWith("shopify_app_state")),
  });
}

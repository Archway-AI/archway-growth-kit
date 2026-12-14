// `app/uninstalled` and `shop/redact`. The receiver checks, records and passes each delivery on to the app's
// `onShopLifecycle` with what the host says about the token custody holds, and does nothing else: it never ends a
// token, erases data, blocks a sign-in or raises an alert. A `shop/redact` body is the same bytes every time for a
// shop, and `app/uninstalled` carries the shop object that other topics carry too, so a replay cannot be told from a
// real delivery. The app, with a person confirming, decides what to do.
import { probeGrant, type HostAdapter, type ShopDomain } from "../hosts/index.ts";
import type { Secret } from "../secret.ts";
import type { TenantKey } from "../tenancy/index.ts";
import type { GrantRef, TokenCustody } from "../tokens/index.ts";
import type { PrivacyPayloadError } from "./privacy.ts";

export const SHOP_LIFECYCLE_TOPICS = ["app/uninstalled", "shop/redact"] as const;
export type ShopLifecycleTopic = (typeof SHOP_LIFECYCLE_TOPICS)[number];
export const isShopLifecycleTopic = (topic: string): topic is ShopLifecycleTopic =>
  (SHOP_LIFECYCLE_TOPICS as readonly string[]).includes(topic);

/**
 * What the host says about the held token, from one read-only Admin call. `not_live`: the host refused a token that
 * still had time left (401), so the token custody holds is dead. Because a suspended shop or disabled module
 * may also return 401 and later recover, release a token only on a fresh `not_live` from `checkHost`, or after
 * a person confirmed the uninstall in the host's admin. Nor does `not_live` prove the shop removed the
 * app: a re-consent whose new token was not kept retires the old token too, and so may a rotated client secret.
 * `unknown` says nothing either way.
 */
export type HostAnswer =
  | { readonly status: "live"; readonly reason: "probe_ok" }
  | { readonly status: "not_live"; readonly reason: "unauthorized" }
  | {
      readonly status: "unknown";
      readonly reason:
        | "no_token"
        /** An expiring token with under 30 minutes left by this clock. A 401 for it would prove nothing, so the host is not asked. */
        | "access_token_expired"
        /** 403: a missing scope or a forbidden shop. */
        | "forbidden"
        /** Any other status, such as 402 (a frozen shop), 423 (a locked shop), 429 or 5xx, or no answer within 2 seconds. */
        | "unavailable"
        | "shop_mismatch"
        | "host_mismatch";
    };

export type HostCheck =
  | {
      readonly tokenHeld: false;
      readonly grantId: undefined;
      readonly hostAnswer: { readonly status: "unknown"; readonly reason: "no_token" };
    }
  | {
      readonly tokenHeld: true;
      /** The grant of the held token. `releaseToken` takes it, and refuses once a later grant was stored. */
      readonly grantId: string;
      readonly hostAnswer: HostAnswer;
    };

export type ShopLifecycleEvent = HostCheck & {
  readonly tenant: TenantKey;
  readonly shop: ShopDomain;
  readonly topic: ShopLifecycleTopic;
  readonly webhookId: string;
  readonly receivedAt: Date;
  /**
   * When the kit first saw these signed bytes for this tenant and app. Earlier than `receivedAt` means a retry, a
   * replay, or a genuine later delivery: every `shop/redact` for a shop has the same bytes. Never drop an event on it.
   */
  readonly firstSeenAt: Date;
};

/** Must finish within the host's five seconds, and give the same result when it runs twice. A throw answers 500. */
export type ShopLifecycleHandler = (event: ShopLifecycleEvent) => Promise<void>;

/**
 * A signed `app/uninstalled` or `shop/redact` whose body the kit refused (400). Verify live Commerce
 * `app/uninstalled` shapes before suppressing alerts here. A throw answers 500, so the host retries.
 */
export interface ShopLifecycleRefused {
  readonly tenant: TenantKey;
  readonly shop: ShopDomain;
  readonly topic: ShopLifecycleTopic;
  readonly webhookId: string;
  readonly receivedAt: Date;
  readonly reason: PrivacyPayloadError;
}

export interface HostCheckDeps {
  readonly host: HostAdapter;
  readonly custody: Pick<TokenCustody, "get">;
  readonly now?: () => Date;
}

/**
 * An expiring token with less than this left counts as expired. `expiresAt` was computed on whichever instance stored
 * the token, so the margin covers clocks up to 30 minutes apart: within it, a 401 is from an ended grant, not from the
 * token's own expiry.
 */
export const NOT_LIVE_MIN_LEFT_MS = 30 * 60_000;

/** The host waits five seconds for the webhook answer, so the probe gets two. */
const PROBE_TIMEOUT_MS = 2_000;

async function probeWithin(deps: HostCheckDeps, shop: ShopDomain, token: Secret) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<"unavailable">((resolve) => {
    timer = setTimeout(() => resolve("unavailable"), PROBE_TIMEOUT_MS);
  });
  try {
    return await Promise.race([probeGrant(deps.host, shop, token), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/** Reads the held token and asks the host about it, read only. The receiver runs it for each event; run it again before `releaseToken`. */
export async function checkHost(
  deps: HostCheckDeps,
  grant: GrantRef,
  shop: ShopDomain,
): Promise<HostCheck> {
  const record = await deps.custody.get(grant);
  if (!record)
    return {
      tokenHeld: false,
      grantId: undefined,
      hostAnswer: { status: "unknown", reason: "no_token" },
    };
  const held = (hostAnswer: HostAnswer): HostCheck => ({
    tokenHeld: true,
    grantId: record.grantId,
    hostAnswer,
  });
  // A token goes only to the shop, host and deployment it was issued for.
  if (record.shop !== shop) return held({ status: "unknown", reason: "shop_mismatch" });
  if (record.host !== deps.host.id || record.deployment !== deps.host.deployment)
    return held({ status: "unknown", reason: "host_mismatch" });
  const now = (deps.now ?? (() => new Date()))();
  if (
    record.mode === "expiring" &&
    now.getTime() + NOT_LIVE_MIN_LEFT_MS >= record.expiresAt.getTime()
  )
    return held({ status: "unknown", reason: "access_token_expired" });
  const answer = await probeWithin(deps, shop, record.accessToken);
  if (answer === "live") return held({ status: "live", reason: "probe_ok" });
  if (answer === "unauthorized") return held({ status: "not_live", reason: "unauthorized" });
  return held({ status: "unknown", reason: answer });
}

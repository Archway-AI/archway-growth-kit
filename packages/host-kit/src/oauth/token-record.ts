import type { Session } from "@shopify/shopify-api";
import type { ShopDomain } from "../hosts/shop-domain.ts";
import type { Deployment, HostId } from "../tenancy/index.ts";
import { Secret } from "../secret.ts";
import type { TokenRecord } from "../tokens/index.ts";

/**
 * The whole token record from a library session: the access token, its expiry, the refresh token and its
 * expiry. Undefined when the session has no access token. A token that has an expiry must also have a
 * refresh token and its expiry, else the record would be one that cannot be kept alive.
 */
export function tokenRecordFromSession(
  session: Session,
  origin: {
    readonly shop: ShopDomain;
    readonly host: HostId;
    readonly deployment: Deployment;
    readonly grantId: string;
  },
  obtainedAt: Date,
): TokenRecord | undefined {
  if (!session.accessToken) return undefined;
  const scopes = (session.scope ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  const base = {
    shop: origin.shop,
    host: origin.host,
    deployment: origin.deployment,
    grantId: origin.grantId,
    accessToken: new Secret(session.accessToken),
    scopes,
    obtainedAt,
  };
  if (session.expires && session.refreshToken && session.refreshTokenExpires) {
    return {
      ...base,
      mode: "expiring",
      expiresAt: session.expires,
      refreshToken: new Secret(session.refreshToken),
      refreshTokenExpiresAt: session.refreshTokenExpires,
    };
  }
  if (session.expires || session.refreshToken) return undefined;
  return { ...base, mode: "non-expiring" };
}

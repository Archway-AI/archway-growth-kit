// Token custody. A host token is a grant that lives for as long as the shop keeps the app, so no app
// holds one in its own table. An app reaches tokens through this port.
// The Connect adapter comes later. The in-memory adapter is for tests.
import type { ShopDomain } from "../hosts/shop-domain.ts";
import type { Secret } from "../secret.ts";
import type { Deployment, HostId, TenantKey } from "../tenancy/index.ts";
import { tenantKeyToString } from "../tenancy/index.ts";

/** One app's grant on one shop. */
export interface GrantRef {
  readonly tenant: TenantKey;
  /** The growth app that holds the grant, for example `reviews`. */
  readonly app: string;
}

interface TokenRecordBase {
  /** The shop this token was issued for. A caller that holds a grant must name this shop, or it is refused. */
  readonly shop: ShopDomain;
  /** The host and deployment that issued the token. A refresh or Admin call for another host or deployment is refused. */
  readonly host: HostId;
  readonly deployment: Deployment;
  readonly accessToken: Secret;
  /** The scopes the host says were granted. Compare with `scopesSatisfy`, never as strings. */
  readonly scopes: readonly string[];
  /** When this token was obtained: at install, or at the last refresh. A webhook triggered before it is about an earlier grant. */
  readonly obtainedAt: Date;
  /**
   * Names the grant this token came from: set once by `completeOAuth`, never repeated, and kept by every refresh. A
   * delete that names it never ends a token from a later grant.
   */
  readonly grantId: string;
}

/** Non-expiring token (Commerce default). The token has no expiry and no refresh token. */
export interface NonExpiringToken extends TokenRecordBase {
  readonly mode: "non-expiring";
}

/** What Shopify requires for apps made on or after 1 Dec 2026. An expiring token always has a refresh token. */
export interface ExpiringToken extends TokenRecordBase {
  readonly mode: "expiring";
  readonly expiresAt: Date;
  readonly refreshToken: Secret;
  readonly refreshTokenExpiresAt: Date;
}

export type TokenRecord = NonExpiringToken | ExpiringToken;

/**
 * What a conditional write expects custody to hold for the grant: the record the writer read (compared by access
 * token), or `"none"`. A write whose expectation fails changes nothing, because someone else wrote in between.
 */
export type CustodyExpectation = TokenRecord | "none";

export interface TokenCustody {
  /**
   * Stores the record. With `expect`, only while custody still holds what the caller read: a refresh writes this way,
   * so its answer never replaces a token a reinstall or a second instance stored meanwhile. Without it, the record
   * replaces any earlier one. True when it was written. A durable adapter does this in one statement
   * (`UPDATE ... WHERE access_token_hash = $expected`).
   */
  put(grant: GrantRef, record: TokenRecord, expect?: CustodyExpectation): Promise<boolean>;
  get(grant: GrantRef): Promise<TokenRecord | undefined>;
  /**
   * Revokes the grant locally. True when a record was there and, with `expect`, came from that grant (`grantId`): a
   * token from a later grant is never deleted for an earlier one. Custody must hold a record for every grant the host
   * still has. The kit never deletes: the app calls `releaseToken`. A suspend or a module switch-off must keep the record.
   */
  delete(grant: GrantRef, expect?: { readonly grantId: string }): Promise<boolean>;
}

/**
 * Ends the token custody holds for a grant, only while it is still the token of `grantId`: a token from a later grant,
 * such as a reinstall's, stays. True when it was released. Nothing changes on the host. The kit never calls this. It
 * is the app's operator step: after a person confirmed, run `checkHost` again, and release with its `grantId` only when
 * it says `not_live`.
 */
export const releaseToken = (
  custody: Pick<TokenCustody, "delete">,
  grant: GrantRef,
  expect: { readonly grantId: string },
): Promise<boolean> => custody.delete(grant, expect);

const sameToken = (held: TokenRecord | undefined, expect: CustodyExpectation | undefined) =>
  expect === undefined ||
  (expect === "none"
    ? held === undefined
    : held !== undefined && held.accessToken.reveal() === expect.accessToken.reveal());

const keyOf = (grant: GrantRef): string =>
  `${tenantKeyToString(grant.tenant)}|${encodeURIComponent(grant.app)}`;

export interface MemoryTokenCustody extends TokenCustody {
  /** How many records are held. For a test that checks nothing was stored. */
  size(): number;
}

export function createMemoryTokenCustody(): MemoryTokenCustody {
  const records = new Map<string, TokenRecord>();
  return {
    put: (grant, record, expect) => {
      if (!sameToken(records.get(keyOf(grant)), expect)) return Promise.resolve(false);
      records.set(keyOf(grant), record);
      return Promise.resolve(true);
    },
    get: (grant) => Promise.resolve(records.get(keyOf(grant))),
    delete: (grant, expect) => {
      const held = records.get(keyOf(grant));
      if (!held || (expect && held.grantId !== expect.grantId)) return Promise.resolve(false);
      return Promise.resolve(records.delete(keyOf(grant)));
    },
    size: () => records.size,
  };
}

export interface TokenSummary {
  readonly mode: TokenRecord["mode"];
  readonly scopes: readonly string[];
  readonly expiresAt: string | null;
  readonly hasRefreshToken: boolean;
}

/** A summary that is safe to log. It holds no secret value. */
export function describeToken(record: TokenRecord): TokenSummary {
  return {
    mode: record.mode,
    scopes: record.scopes,
    expiresAt: record.mode === "expiring" ? record.expiresAt.toISOString() : null,
    hasRefreshToken: record.mode === "expiring",
  };
}

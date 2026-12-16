import { createHash, timingSafeEqual } from "node:crypto";
import { parseShopDomain } from "../hosts/shop-domain.ts";
import type { RefreshError, TokenRefresher } from "../oauth/refresh.ts";
import type { Secret } from "../secret.ts";
import { tenantKeyFromString, type HostId } from "../tenancy/index.ts";
import type { TokenCustody } from "../tokens/index.ts";

export const INTERNAL_TOKEN_BROKER_BASE_PATH = "/internal/token-broker";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DEFAULT_ACTIVE_STATES: ReadonlySet<string> = new Set([
  "installed",
  "subscribed",
  "loading",
  "active",
]);
const DEFAULT_LEASE_TTL_MS = 5 * 60_000;
const NO_STORE_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "Cache-Control": "no-store",
  Pragma: "no-cache",
});

const REFRESH_ERROR_STATUS = {
  no_token: 404,
  shop_mismatch: 403,
  host_mismatch: 403,
  refresh_token_expired: 403,
  refresh_refused: 403,
  refresh_unavailable: 503,
  unknown_shop: 403,
  invalid_token_response: 503,
} as const satisfies Record<RefreshError, 403 | 404 | 503>;

/** Broker shared secrets must contain at least 32 visible ASCII header characters. */
export function isBrokerSecret(value: string): boolean {
  return /^[!-~]{32,}$/.test(value);
}

export interface TokenBrokerTenantRecord {
  readonly id: string;
  readonly hostKind: HostId;
  readonly installState: string;
  readonly shopDomain: string;
  readonly deployment: string;
  readonly tenantKey: string;
}

export interface TokenBrokerDeps {
  readonly appName: string;
  readonly getTenantById: (tenantId: string) => Promise<TokenBrokerTenantRecord | null>;
  readonly custody: Pick<TokenCustody, "get">;
  readonly secret: Secret;
  readonly refresher?: TokenRefresher | undefined;
  readonly now?: (() => Date) | undefined;
  readonly leaseTtlMs?: number | undefined;
  readonly activeStates?: ReadonlySet<string> | undefined;
}

export interface TokenBrokerLeaseRequest {
  readonly authorizationHeader?: string | null | undefined;
  readonly internalTokenHeader?: string | null | undefined;
  readonly body: unknown;
}

export interface TokenBrokerLeasePayload {
  readonly tenantId: string;
  readonly hostKind: HostId;
  readonly shopDomain: string;
  readonly accessToken: string;
  readonly expiresAt: string;
}

export interface TokenBrokerErrorPayload {
  readonly error: string;
}

export interface TokenBrokerLeaseResponse {
  readonly status: 200 | 400 | 401 | 403 | 404 | 503;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: TokenBrokerLeasePayload | TokenBrokerErrorPayload;
}

export interface TokenBrokerLeaseHandler {
  handleLease(request: TokenBrokerLeaseRequest): Promise<TokenBrokerLeaseResponse>;
  handleWebRequest(request: Request): Promise<Response>;
}

function sha256(value: string): Buffer {
  return createHash("sha256").update(value, "utf8").digest();
}

function parseLeaseBody(
  raw: unknown,
): { readonly tenantId: string; readonly hostKind: HostId } | null {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const tenantId = obj["tenantId"];
  const hostKind = obj["hostKind"];
  if (
    typeof tenantId !== "string" ||
    !UUID.test(tenantId) ||
    (hostKind !== "shopify" && hostKind !== "commerce")
  ) {
    return null;
  }
  return { tenantId: tenantId.toLowerCase(), hostKind };
}

function errorResponse(
  status: 400 | 401 | 403 | 404 | 503,
  error: string,
): TokenBrokerLeaseResponse {
  return { status, headers: NO_STORE_HEADERS, body: { error } };
}

/** Framework-agnostic private lease handler for worker processes calling POST /internal/token-broker/lease. */
export function createTokenBrokerLeaseHandler(deps: TokenBrokerDeps): TokenBrokerLeaseHandler {
  const secret = deps.secret.reveal();
  if (!isBrokerSecret(secret)) {
    throw new Error("Token broker secret must contain at least 32 visible ASCII characters");
  }
  const appName = deps.appName.trim();
  if (!appName) {
    throw new Error("Token broker appName is required");
  }
  const expected = sha256(secret);
  const clock = deps.now ?? (() => new Date());
  const leaseTtlMs = deps.leaseTtlMs ?? DEFAULT_LEASE_TTL_MS;
  const activeStates = deps.activeStates ?? DEFAULT_ACTIVE_STATES;

  async function handleLease(request: TokenBrokerLeaseRequest): Promise<TokenBrokerLeaseResponse> {
    const authorization = request.authorizationHeader ?? undefined;
    const credential =
      authorization === undefined
        ? (request.internalTokenHeader ?? undefined)
        : /^Bearer ([^\s]+)$/i.exec(authorization)?.[1];
    if (!timingSafeEqual(sha256(credential ?? ""), expected)) {
      return errorResponse(401, "unauthorized");
    }

    const parsed = parseLeaseBody(request.body);
    if (!parsed) return errorResponse(400, "invalid_lease_request");
    const { tenantId, hostKind } = parsed;

    try {
      const tenant = await deps.getTenantById(tenantId);
      if (!tenant) return errorResponse(404, "tenant_not_found");
      if (
        tenant.id.toLowerCase() !== tenantId ||
        tenant.hostKind !== hostKind ||
        !activeStates.has(tenant.installState)
      ) {
        return errorResponse(403, "tenant_forbidden");
      }

      const shop = parseShopDomain(tenant.shopDomain);
      const tenantKey = tenantKeyFromString(tenant.tenantKey);
      if (
        !shop.ok ||
        !tenantKey.ok ||
        tenantKey.value.host !== hostKind ||
        tenantKey.value.deployment !== tenant.deployment
      ) {
        return errorResponse(403, "grant_forbidden");
      }

      const grant = { tenant: tenantKey.value, app: appName };
      const refresh =
        hostKind === "shopify" && deps.refresher
          ? await deps.refresher.ensureFresh(grant, shop.value)
          : undefined;
      if (refresh && !refresh.ok) {
        return errorResponse(REFRESH_ERROR_STATUS[refresh.error], refresh.error);
      }

      const record = refresh?.value ?? (await deps.custody.get(grant));
      if (!record) return errorResponse(404, "grant_not_found");
      if (
        record.shop !== shop.value ||
        record.host !== hostKind ||
        record.deployment !== tenant.deployment
      ) {
        return errorResponse(403, "grant_forbidden");
      }

      const now = clock();
      const expiresAt =
        record.mode === "expiring" ? record.expiresAt : new Date(now.getTime() + leaseTtlMs);
      const accessToken = record.accessToken.reveal();
      if (!(expiresAt > now) || !/^[!-~]+$/.test(accessToken)) {
        return errorResponse(403, "grant_forbidden");
      }

      return {
        status: 200,
        headers: NO_STORE_HEADERS,
        body: {
          tenantId,
          hostKind,
          shopDomain: shop.value,
          accessToken,
          expiresAt: expiresAt.toISOString(),
        },
      };
    } catch {
      return errorResponse(503, "token_broker_unavailable");
    }
  }

  async function handleWebRequest(request: Request): Promise<Response> {
    const body: unknown = await request.json().catch(() => null);
    const result = await handleLease({
      authorizationHeader: request.headers.get("authorization"),
      internalTokenHeader: request.headers.get("x-archway-internal-token"),
      body,
    });
    return new Response(JSON.stringify(result.body), {
      status: result.status,
      headers: {
        "Content-Type": "application/json",
        ...result.headers,
      },
    });
  }

  return { handleLease, handleWebRequest };
}

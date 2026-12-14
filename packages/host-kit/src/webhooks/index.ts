// The webhook receiver. Make one per app and process with `createWebhookReceiver`, and keep it.
//
// `receive`, per delivery, in this order:
//   1. Check the signature over the raw body. The shop header only picks which secret to check against.
//   2. Find the tenant from the shop header. On Shopify that header is NOT signed (one secret signs every shop),
//      so a privacy topic and `app/uninstalled` check that the body names the same shop.
//   3. Drop a repeat of the same delivery for the same tenant: the same webhook id, topic and body. The webhook id is
//      not signed, so it alone cannot name a delivery. Mark it seen only after it succeeded.
//   4. `app/uninstalled` and `shop/redact`: check the body's shape, record when the body was first seen, check the
//      held token with the host (read only), and pass both on to `onShopLifecycle`. The kit ends no token and erases
//      nothing (lifecycle.ts).
//   5. Route: the customer privacy topics, each refused unless the body has exactly that topic's shape, then the app's
//      own topics.
// `customers/redact` and `customers/data_request` reach the erasure handler once per signed body: a replay with a new
// webhook id is `stale`.
// Storing the delivery and running its handler in one database transaction needs the app's store, which is
// out of v0. The delivery log port stands in for it.
import {
  parseShopDomain,
  type HostAdapter,
  type ShopDomain,
  type ShopProof,
} from "../hosts/index.ts";
import { tenantKeyToString, type HostId, type TenantKey } from "../tenancy/index.ts";
import type { TokenCustody } from "../tokens/index.ts";
import type { DeliveryLog } from "./deliveries.ts";
import {
  checkHost,
  isShopLifecycleTopic,
  type ShopLifecycleHandler,
  type ShopLifecycleRefused,
} from "./lifecycle.ts";
import {
  isCustomerTopic,
  isPrivacyTopic,
  parsePrivacyRequest,
  parseShopBody,
  type ErasureHandler,
} from "./privacy.ts";
import type { ReplayLedger, SignedBody } from "./replays.ts";

export {
  createMemoryDeliveryLog,
  type ClaimResult,
  type DeliveryLog,
  type MemoryDeliveryLogOptions,
} from "./deliveries.ts";
export {
  createMemoryReplayLedger,
  type BodyClaim,
  type ReplayLedger,
  type SignedBody,
} from "./replays.ts";
export {
  isPrivacyTopic,
  PRIVACY_TOPICS,
  type CustomerRequest,
  type ErasureHandler,
  type ErasureRequest,
  type PrivacyPayloadError,
  type PrivacyTopic,
} from "./privacy.ts";
export {
  checkHost,
  isShopLifecycleTopic,
  SHOP_LIFECYCLE_TOPICS,
  type HostAnswer,
  type HostCheck,
  type HostCheckDeps,
  type ShopLifecycleEvent,
  type ShopLifecycleHandler,
  type ShopLifecycleRefused,
  type ShopLifecycleTopic,
} from "./lifecycle.ts";

/**
 * Finds the tenant of a shop. It is told the deployment as well as the shop, because on Commerce two deployments can use one shop name.
 * Whatever it looks up must not be a guess from the domain alone where the host can reuse the domain (Commerce).
 *
 * A privacy delivery for a tenant it cannot find is answered 503 `privacy_unknown_tenant`, so the host tries again, and
 * a throw is answered 503 `tenant_lookup_failed`.
 */
export type TenantResolver = (lookup: {
  readonly host: HostId;
  readonly deployment: string;
  readonly shop: ShopDomain;
}) => Promise<TenantKey | undefined>;

/**
 * The tenant a delivery for one of the app's own topics is about, and what proves it. With `header_only` (Shopify)
 * the signature proves only that the host sent this body to this app, for some shop: a body captured from shop A can
 * be sent again under shop B's header. Before such a delivery changes B's data, re-read the resource it names through
 * the Admin API with B's token (`adminGraphql`) and act on what the host returns, not on the body. A resource the host
 * does not find in B is not B's. With `signature` (Commerce per-shop credentials) only B's secret passes for B's header.
 */
export interface ClaimedTenant {
  readonly tenant: TenantKey;
  readonly shop: ShopDomain;
  readonly proof: ShopProof;
}

export interface WebhookEvent {
  /** The tenant of the shop header. Read `proof` before trusting it: see `ClaimedTenant`. */
  readonly claimed: ClaimedTenant;
  /** Not signed on either host. Act on the resource read from the host, or on body fields, never on the topic alone. */
  readonly topic: string;
  readonly webhookId: string;
  readonly eventId: string | undefined;
  readonly rawBody: string;
  /** When the host says the event happened (`X-Shopify-Triggered-At`). Not signed. Undefined when missing or not a time. */
  readonly triggeredAt: Date | undefined;
  readonly receivedAt: Date;
}

export type TopicHandler = (event: WebhookEvent) => Promise<void>;

export interface WebhookDeps {
  readonly host: HostAdapter;
  /** The growth app that receives, for example `reviews`. Replays are kept per tenant and app. */
  readonly app: string;
  readonly tenants: TenantResolver;
  readonly deliveries: DeliveryLog;
  readonly replays: ReplayLedger;
  /** The one erasure handler for the customer privacy topics. It must give the same result when it runs twice. */
  readonly erase: ErasureHandler;
  /** Read only: the receiver looks up the held token for `onShopLifecycle`. It never writes or deletes one. */
  readonly custody: Pick<TokenCustody, "get">;
  /**
   * Gets each `app/uninstalled` and `shop/redact` delivery once, replays included: the kit cannot tell them apart.
   * A throw answers 500, so the host retries.
   */
  readonly onShopLifecycle: ShopLifecycleHandler;
  /** Gets each `app/uninstalled` or `shop/redact` refused for its body. Alert a person: the kit logs nothing. */
  readonly onLifecycleRefused: (refused: ShopLifecycleRefused) => Promise<void>;
  /** The app's own topics, by header form such as `products/update`. */
  readonly topics?: Readonly<Record<string, TopicHandler>>;
  readonly now?: () => Date;
}

export type WebhookOutcome =
  | "processed"
  | "duplicate"
  | "unhandled_topic"
  /** Nothing changed: a customer privacy body acted on before (`detail` is `body_seen`). */
  | "stale"
  | "unknown_tenant"
  /** A privacy, `app/uninstalled` or `shop/redact` delivery for a shop no tenant matches. 503: an erasure may be owed. Alert on it. */
  | "privacy_unknown_tenant"
  /** The same, for a Commerce shop the adapter holds no credentials for, so its signature cannot be checked. 503. */
  | "privacy_no_credentials"
  /** The tenant resolver threw. 503. */
  | "tenant_lookup_failed"
  | "invalid_signature"
  | "missing_headers"
  | "malformed"
  | "in_flight"
  | "handler_failed";

export interface WebhookResponse {
  /** The HTTP status for the route to send. 5xx makes the host try again. */
  readonly status: 200 | 400 | 401 | 500 | 503;
  readonly outcome: WebhookOutcome;
  readonly topic?: string;
  readonly tenant?: TenantKey;
  /** What to log: topic, shop header, webhook id and event id. Present once the signature has passed. */
  readonly delivery?: {
    readonly topic: string;
    readonly shop: ShopDomain;
    readonly webhookId: string;
    readonly eventId: string | undefined;
  };
  /** Why, for the log, not for the host. */
  readonly detail?: string;
}

export interface WebhookReceiver {
  receive(input: {
    readonly rawBody: string | Uint8Array;
    readonly headers: Headers | Record<string, string>;
  }): Promise<WebhookResponse>;
}

const respond = (
  status: WebhookResponse["status"],
  outcome: WebhookOutcome,
  extra: Partial<WebhookResponse> = {},
): WebhookResponse => ({ status, outcome, ...extra });

/** The header has 6 or 9 decimals, and `Date` keeps milliseconds, so the fraction is cut to 3 digits. */
function parseTriggeredAt(value: string | null): Date | undefined {
  const match = value ? /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z$/.exec(value) : null;
  if (!match) return undefined;
  const at = new Date(`${match[1]}.${(match[2] ?? "").padEnd(3, "0").slice(0, 3)}Z`);
  return Number.isNaN(at.getTime()) ? undefined : at;
}

function decodeBody(raw: string | Uint8Array): string | undefined {
  if (typeof raw === "string") return raw;
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  } catch {
    return undefined;
  }
}

function errorKind(error: unknown): string {
  const code =
    typeof error === "object" && error !== null ? (error as { code?: unknown }).code : undefined;
  if (typeof code === "string" && /^[A-Za-z0-9_.-]{1,64}$/.test(code)) return code;
  return error instanceof Error ? error.name : "handler_failed";
}

async function sha256(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Buffer.from(digest).toString("hex");
}

/** Topics whose delivery the app must get: one it cannot place yet is answered 503, so the host retries. */
const mustReach = (topic: string) => isPrivacyTopic(topic) || isShopLifecycleTopic(topic);

export function createWebhookReceiver(deps: WebhookDeps): WebhookReceiver {
  const clock = deps.now ?? (() => new Date());

  async function receive(input: {
    readonly rawBody: string | Uint8Array;
    readonly headers: Headers | Record<string, string>;
  }): Promise<WebhookResponse> {
    const now = clock();
    const rawBody = decodeBody(input.rawBody);
    if (rawBody === undefined) return respond(400, "malformed", { detail: "body is not UTF-8" });
    const headers = new Headers(input.headers);

    const shopHeader = headers.get("x-shopify-shop-domain");
    if (!shopHeader) return respond(400, "missing_headers");
    const shop = parseShopDomain(shopHeader);
    if (!shop.ok) return respond(401, "invalid_signature");
    const api = deps.host.api(shop.value);
    if (!api) {
      // Nothing is checked yet, so nothing is written. A privacy or lifecycle delivery gets a retry, because an erasure
      // may be owed to a shop whose credentials the adapter dropped too early (see `CommerceHostConfig.credentialsFor`).
      return mustReach((headers.get("x-shopify-topic") ?? "").toLowerCase())
        ? respond(503, "privacy_no_credentials")
        : respond(401, "invalid_signature");
    }

    const checked = await api.webhooks.validate({
      rawBody,
      rawRequest: new Request("https://webhooks.invalid/", {
        method: "POST",
        headers,
        body: rawBody,
      }),
    });
    if (!checked.valid) {
      return checked.reason === "invalid_hmac"
        ? respond(401, "invalid_signature")
        : respond(400, "missing_headers");
    }
    const topic = (headers.get("x-shopify-topic") ?? "").toLowerCase();
    const delivery = {
      topic,
      shop: shop.value,
      webhookId: checked.webhookId,
      eventId: headers.get("x-shopify-event-id") ?? undefined,
    };

    let tenant: TenantKey | undefined;
    try {
      tenant = await deps.tenants({
        host: deps.host.id,
        deployment: deps.host.deployment,
        shop: shop.value,
      });
    } catch {
      return respond(503, "tenant_lookup_failed", { topic, delivery });
    }
    if (!tenant) {
      return mustReach(topic)
        ? respond(503, "privacy_unknown_tenant", { topic, delivery })
        : respond(200, "unknown_tenant", { topic, delivery });
    }

    const digest = await sha256(rawBody);
    const key = [tenantKeyToString(tenant), checked.webhookId, topic, digest]
      .map(encodeURIComponent)
      .join("|");
    const claim = await deps.deliveries.claim(key);
    if (claim === "processed") return respond(200, "duplicate", { topic, tenant, delivery });
    if (claim === "in_flight") return respond(503, "in_flight", { topic, tenant, delivery });

    const grant = { tenant, app: deps.app };
    const done = async (
      status: WebhookResponse["status"],
      outcome: WebhookOutcome,
      extra: Partial<WebhookResponse> = {},
    ) => {
      // A 5xx lets the host's retry run the delivery again; anything else is final for this webhook id.
      if (status >= 500) await deps.deliveries.release(key);
      else await deps.deliveries.complete(key);
      return respond(status, outcome, { topic, tenant, delivery, ...extra });
    };
    /**
     * A body acted on before is a replay, whatever its webhook
     * id. The body counts as acted on only for the outcomes in `actedOn`, so a failure or an unconfirmed answer lets
     * the host's retry of it run.
     */
    const once = async (
      body: SignedBody,
      actedOn: readonly WebhookOutcome[],
      act: () => Promise<WebhookResponse>,
    ): Promise<WebhookResponse> => {
      const claimed = await deps.replays.claimBody(grant, body);
      if (claimed === "seen") return done(200, "stale", { detail: "body_seen" });
      if (claimed === "in_flight") return done(503, "in_flight", { detail: "body_in_flight" });
      let response: WebhookResponse;
      try {
        response = await act();
      } catch (error) {
        await deps.replays.settleBody(grant, body, false);
        throw error;
      }
      await deps.replays.settleBody(grant, body, actedOn.includes(response.outcome));
      return response;
    };
    const malformed = async (detail: string) => {
      await deps.deliveries.release(key);
      return respond(400, "malformed", { topic, tenant, delivery, detail });
    };
    try {
      if (isShopLifecycleTopic(topic)) {
        // On Commerce (`signature`) the shop's own secret proves the shop, and `myshopify_domain` is the public host.
        const proven = topic === "app/uninstalled" && deps.host.shopProof === "signature";
        const body = parseShopBody(topic, rawBody, proven ? undefined : shop.value);
        if (!body.ok) {
          await deps.onLifecycleRefused({
            tenant,
            shop: shop.value,
            topic,
            webhookId: checked.webhookId,
            receivedAt: now,
            reason: body.error,
          });
          return await malformed(body.error);
        }
        const firstSeenAt = await deps.replays.firstSeen(grant, digest, now);
        const check = await checkHost(
          { host: deps.host, custody: deps.custody, now: clock },
          grant,
          shop.value,
        );
        await deps.onShopLifecycle({
          ...check,
          tenant,
          shop: shop.value,
          topic,
          webhookId: checked.webhookId,
          receivedAt: now,
          firstSeenAt,
        });
        return await done(200, "processed");
      }
      if (isCustomerTopic(topic)) {
        // The two customer shapes exclude each other, so a body sent under the other customer topic is refused here.
        const request = parsePrivacyRequest(topic, rawBody, {
          tenant,
          shop: shop.value,
          webhookId: checked.webhookId,
          receivedAt: now,
        });
        if (!request.ok) return await malformed(request.error);
        const value = request.value;
        if (value.kind === "customer_redact") {
          return await once(
            { topic: "customers/redact", sha256: digest },
            ["processed"],
            async () => {
              await deps.erase(value);
              return done(200, "processed");
            },
          );
        }
        return await once(
          { topic: "customers/data_request", sha256: digest },
          ["processed"],
          async () => {
            await deps.erase(value);
            return done(200, "processed");
          },
        );
      }
      const handler = deps.topics?.[topic];
      if (!handler) return await done(200, "unhandled_topic");
      await handler({
        claimed: { tenant, shop: shop.value, proof: deps.host.shopProof },
        topic,
        webhookId: checked.webhookId,
        eventId: delivery.eventId,
        rawBody,
        triggeredAt: parseTriggeredAt(headers.get("x-shopify-triggered-at")),
        receivedAt: now,
      });
      return await done(200, "processed");
    } catch (error) {
      await deps.deliveries.release(key);
      return respond(500, "handler_failed", {
        topic,
        tenant,
        delivery,
        // The class or code only: a message can carry customer data, and this goes to the log.
        detail: errorKind(error),
      });
    }
  }

  return { receive };
}

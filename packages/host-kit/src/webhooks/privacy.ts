// The three privacy topics every app must honour, and the shape of every body that names its
// shop. The customer topics reach one injected erasure handler on receipt, which does the erasing in every store that
// holds the data. `shop/redact` and `app/uninstalled` go to the app's `onShopLifecycle` (lifecycle.ts). The kit parses
// and routes, and never erases.
//
// Rules from the spike (SPIKE item 9):
//   - Erase by customer id. On Commerce `customers/redact` carries no email or phone.
//   - Never choose what to erase from a shop value in the body. The tenant is the verified shop.
import type { ShopDomain } from "../hosts/index.ts";
import { err, ok, type Result } from "../result.ts";
import type { TenantKey } from "../tenancy/index.ts";

export const PRIVACY_TOPICS = [
  "customers/data_request",
  "customers/redact",
  "shop/redact",
] as const;
export type PrivacyTopic = (typeof PRIVACY_TOPICS)[number];

export const isPrivacyTopic = (topic: string): topic is PrivacyTopic =>
  (PRIVACY_TOPICS as readonly string[]).includes(topic);

type CustomerTopic = Exclude<PrivacyTopic, "shop/redact">;
export const isCustomerTopic = (topic: string): topic is CustomerTopic =>
  isPrivacyTopic(topic) && topic !== "shop/redact";

interface ErasureBase {
  readonly tenant: TenantKey;
  readonly webhookId: string;
  readonly receivedAt: Date;
}

export type CustomerRequest =
  | (ErasureBase & {
      readonly kind: "customer_data_request";
      readonly customerId: string;
      readonly dataRequestId: string | undefined;
      readonly ordersRequested: readonly string[];
    })
  | (ErasureBase & {
      readonly kind: "customer_redact";
      readonly customerId: string;
      readonly ordersToRedact: readonly string[];
    });

export type ErasureRequest = CustomerRequest;

/** The one handler. It must give the same result when it runs twice for the same request: the host repeats deliveries. */
export type ErasureHandler = (request: ErasureRequest) => Promise<void>;

export type PrivacyPayloadError =
  | "not_json"
  | "not_object"
  | "shop_domain_mismatch"
  | "missing_customer_id"
  | "missing_shop"
  | "topic_mismatch";

const CUSTOMER_ID = /^[A-Za-z0-9_-]{1,128}$/;
const asRecord = (value: unknown): Record<string, unknown> | undefined =>
  typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
const ids = (value: unknown): string[] =>
  Array.isArray(value)
    ? value.filter((v) => typeof v === "string" || typeof v === "number").map(String)
    : [];

type Body = Record<string, unknown>;
const noCustomerFields = (body: Body) =>
  body["customer"] === undefined &&
  body["orders_to_redact"] === undefined &&
  body["data_request"] === undefined;

/** Per topic: the field that names the shop, and whether the body has exactly the fields of that topic. */
const SHAPES: Readonly<
  Record<PrivacyTopic | "app/uninstalled", { readonly shopKey: string; fits(body: Body): boolean }>
> = {
  // The shop object: a numeric id and both domains. On Commerce the shop field is not checked against the header, so
  // this shape is what refuses another topic's body there.
  "app/uninstalled": {
    shopKey: "myshopify_domain",
    fits: (body) =>
      noCustomerFields(body) &&
      typeof body["id"] === "number" &&
      typeof body["domain"] === "string" &&
      typeof body["myshopify_domain"] === "string",
  },
  "shop/redact": { shopKey: "shop_domain", fits: noCustomerFields },
  "customers/redact": {
    shopKey: "shop_domain",
    fits: (body) => Array.isArray(body["orders_to_redact"]) && body["data_request"] === undefined,
  },
  "customers/data_request": {
    shopKey: "shop_domain",
    fits: (body) =>
      asRecord(body["data_request"]) !== undefined && body["orders_to_redact"] === undefined,
  },
};

/**
 * Only the body is signed. The topic and shop headers are free, so a captured delivery can be sent again as another
 * topic, and on Shopify (one secret for every shop) for another shop. So the body must name this shop and must have
 * exactly the shape of this topic. A body of another topic is refused, never obeyed. `shop` undefined: the signature
 * already proves the shop, so the body's shop field is not checked.
 */
export function parseShopBody(
  topic: keyof typeof SHAPES,
  rawBody: string,
  shop: ShopDomain | undefined,
): Result<Body, PrivacyPayloadError> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return err("not_json");
  }
  const body = asRecord(parsed);
  if (!body) return err("not_object");
  if (shop !== undefined) {
    const named = body[SHAPES[topic].shopKey];
    if (typeof named !== "string") return err("missing_shop");
    if (named.toLowerCase() !== shop) return err("shop_domain_mismatch");
  }
  return SHAPES[topic].fits(body) ? ok(body) : err("topic_mismatch");
}

export function parsePrivacyRequest(
  topic: CustomerTopic,
  rawBody: string,
  verified: {
    readonly tenant: TenantKey;
    readonly shop: ShopDomain;
    readonly webhookId: string;
    readonly receivedAt: Date;
  },
): Result<CustomerRequest, PrivacyPayloadError> {
  const parsed = parseShopBody(topic, rawBody, verified.shop);
  if (!parsed.ok) return parsed;
  const body = parsed.value;
  const base = {
    tenant: verified.tenant,
    webhookId: verified.webhookId,
    receivedAt: verified.receivedAt,
  };
  const customer = asRecord(body["customer"]);
  const id = customer?.["id"];
  const customerId = typeof id === "number" || typeof id === "string" ? String(id) : "";
  if (!CUSTOMER_ID.test(customerId)) return err("missing_customer_id");
  if (topic === "customers/redact") {
    return ok({
      kind: "customer_redact",
      ...base,
      customerId,
      ordersToRedact: ids(body["orders_to_redact"]),
    });
  }
  const requestId = asRecord(body["data_request"])?.["id"];
  return ok({
    kind: "customer_data_request",
    ...base,
    customerId,
    dataRequestId:
      typeof requestId === "string" || typeof requestId === "number"
        ? String(requestId)
        : undefined,
    ordersRequested: ids(body["orders_requested"]),
  });
}

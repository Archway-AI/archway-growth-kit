// Signed fixtures. Nothing here is typed by hand: each signature is computed, each id is random, each
// payload is built from the shape that the hosts documented or that the portability spike measured.
// The signer uses node:crypto only, apart from the kit's own verifier, so a test that checks one
// against the other compares two separate implementations.
import { createHmac, randomBytes, randomUUID } from "node:crypto";

/** Base64 HMAC-SHA256 of the raw body: what `X-Shopify-Hmac-Sha256` carries. */
export const signWebhookBody = (secret: string, rawBody: string | Uint8Array): string =>
  createHmac("sha256", secret).update(rawBody).digest("base64");

export interface WebhookFixtureInput {
  /** The shop's app client secret, as a string. A test generates it with `randomSecret`. */
  readonly secret: string;
  /** Header form: `customers/redact`. */
  readonly topic: string;
  readonly shopDomain: string;
  /** An object is sent as JSON. A string is sent as it is, so a test can send bytes the library never saw. */
  readonly body: unknown;
  readonly webhookId?: string;
  readonly eventId?: string;
  readonly apiVersion?: string;
  readonly triggeredAt?: Date;
  /** Shopify sends nine decimals in `X-Shopify-Triggered-At`, Commerce six (SPIKE 4, item 8). */
  readonly fractionDigits?: 6 | 9;
}

export interface SignedWebhook {
  readonly body: string;
  readonly headers: Record<string, string>;
}

export function signedWebhook(input: WebhookFixtureInput): SignedWebhook {
  const body = typeof input.body === "string" ? input.body : JSON.stringify(input.body);
  const at = (input.triggeredAt ?? new Date()).toISOString().replace("Z", "");
  const digits = input.fractionDigits ?? 9;
  const [whole = "", fraction = "000"] = at.split(".");
  return {
    body,
    headers: {
      "content-type": "application/json",
      "x-shopify-hmac-sha256": signWebhookBody(input.secret, body),
      "x-shopify-topic": input.topic,
      "x-shopify-shop-domain": input.shopDomain,
      "x-shopify-api-version": input.apiVersion ?? "2026-10",
      "x-shopify-webhook-id": input.webhookId ?? randomUUID(),
      "x-shopify-event-id": input.eventId ?? randomUUID(),
      "x-shopify-triggered-at": `${whole}.${fraction.padEnd(digits, "0")}Z`,
    },
  };
}

/** A fresh random secret, for a test client secret or token. Never a literal. */
export const randomSecret = (bytes = 16): string => randomBytes(bytes).toString("hex");

/** A random numeric id as a string. */
export const randomNumericId = (digits = 11): string =>
  String(BigInt(`0x${randomBytes(8).toString("hex")}`))
    .slice(0, digits)
    .replace(/^0+/, "1");

export interface PrivacyShop {
  readonly shopId: string;
  readonly shopDomain: string;
}

export const customersDataRequestPayload = (
  shop: PrivacyShop,
  customerId: string,
  extra: { email?: string; phone?: string } = {},
) => ({
  shop_id: Number(shop.shopId),
  shop_domain: shop.shopDomain,
  orders_requested: [Number(randomNumericId(8))],
  customer: { id: Number(customerId), ...extra },
  data_request: { id: Number(randomNumericId(6)) },
});

/** Commerce sends no email or phone in this privacy payload. */
export const customersRedactPayload = (
  shop: PrivacyShop,
  customerId: string,
  extra: { email?: string; phone?: string } = {},
) => ({
  shop_id: Number(shop.shopId),
  shop_domain: shop.shopDomain,
  customer: { id: Number(customerId), ...extra },
  orders_to_redact: [Number(randomNumericId(8))],
});

export const shopRedactPayload = (shop: PrivacyShop) => ({
  shop_id: Number(shop.shopId),
  shop_domain: shop.shopDomain,
});

/** The `hmac` of an OAuth callback query: hex HMAC-SHA256 over the sorted `key=value` pairs, `&`-joined, without `hmac`. */
export function signOAuthQuery(params: Record<string, string>, secret: string): string {
  const message = Object.entries(params)
    .filter(([key]) => key !== "hmac" && key !== "signature")
    .toSorted(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${value}`)
    .join("&");
  return createHmac("sha256", secret).update(message).digest("hex");
}

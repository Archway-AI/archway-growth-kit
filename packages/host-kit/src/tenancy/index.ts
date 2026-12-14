// The tenant key says which shop a record belongs to. Every table in every app hangs off it.
// This file holds types and validation only.
//
// Two kinds of key exist on purpose:
//   shop     (host, deployment, shop id). The canonical key.
//   stopgap  (deployment, client id). Commerce fallback where each shop has its own client id
//            rather than a distinct Shop.id.
// The two never compare equal, so a stopgap key cannot be mistaken for a shop key.
//
// No key is ever made from a shop domain. On Commerce the domain is free text.
import { err, ok, type Result } from "../result.ts";

export const HOST_IDS = ["shopify", "commerce"] as const;
export type HostId = (typeof HOST_IDS)[number];

declare const brand: unique symbol;
type Brand<T, B extends string> = T & { readonly [brand]: B };

/** `shopify` for the Shopify host, else the lower-case origin host of a Commerce deployment, with an optional port. */
export type Deployment = Brand<string, "Deployment">;
/** Digits only. */
export type ShopId = Brand<string, "ShopId">;
/** The OAuth client id of one Commerce app row. */
export type ClientId = Brand<string, "ClientId">;

export const SHOPIFY_DEPLOYMENT = "shopify" as Deployment;

export interface ShopTenantKey {
  readonly kind: "shop";
  readonly host: HostId;
  readonly deployment: Deployment;
  readonly shopId: ShopId;
}

export interface StopgapTenantKey {
  readonly kind: "stopgap";
  readonly host: "commerce";
  readonly deployment: Deployment;
  readonly clientId: ClientId;
}

export type TenantKey = ShopTenantKey | StopgapTenantKey;

export type TenantKeyError =
  | "invalid_key"
  | "invalid_host"
  | "invalid_deployment"
  | "invalid_shop_id"
  | "placeholder_shop_id"
  | "invalid_client_id";

const HOSTNAME_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const SHOP_ID = /^[0-9]{1,20}$/;
const CLIENT_ID = /^[A-Za-z0-9._-]{1,128}$/;
/** What every Commerce shop reports from `Shop.id` today (`gid://shopify/Shop/1`). It names no shop. */
const COMMERCE_PLACEHOLDER_SHOP_ID = "1";

const isHost = (value: unknown): value is HostId =>
  typeof value === "string" && (HOST_IDS as readonly string[]).includes(value);

function isCommerceDeployment(value: string): boolean {
  if (value.length === 0 || value.length > 260) return false;
  const [hostname, port, ...rest] = value.split(":");
  if (rest.length > 0 || hostname === undefined) return false;
  if (port !== undefined && !/^[0-9]{1,5}$/.test(port)) return false;
  return hostname.length <= 253 && hostname.split(".").every((label) => HOSTNAME_LABEL.test(label));
}

/** Checks the deployment part of a key for one host. Shopify has one deployment, `shopify`. */
export function parseDeployment(
  host: HostId,
  value: unknown,
): Result<Deployment, "invalid_deployment"> {
  if (typeof value !== "string") return err("invalid_deployment");
  if (host === "shopify")
    return value === SHOPIFY_DEPLOYMENT ? ok(SHOPIFY_DEPLOYMENT) : err("invalid_deployment");
  return isCommerceDeployment(value) ? ok(value as Deployment) : err("invalid_deployment");
}

/** `gid://shopify/Shop/<digits>` to the digits. Shopify's `Shop.id` is a global id. */
export function shopIdFromGid(gid: string): Result<ShopId, "invalid_shop_id"> {
  const match = /^gid:\/\/shopify\/Shop\/([0-9]{1,20})$/.exec(gid);
  return match?.[1] === undefined ? err("invalid_shop_id") : ok(match[1] as ShopId);
}

/** Checks untrusted input and returns a key with only the fields the key owns. */
export function parseTenantKey(input: unknown): Result<TenantKey, TenantKeyError> {
  if (typeof input !== "object" || input === null) return err("invalid_key");
  const record = input as Record<string, unknown>;
  if (!isHost(record["host"]))
    return err(
      record["kind"] === "shop" || record["kind"] === "stopgap" ? "invalid_host" : "invalid_key",
    );
  const host = record["host"];

  if (record["kind"] === "shop") {
    const deployment = parseDeployment(host, record["deployment"]);
    if (!deployment.ok) return deployment;
    const shopId = record["shopId"];
    if (typeof shopId !== "string" || !SHOP_ID.test(shopId)) return err("invalid_shop_id");
    if (host === "commerce" && shopId === COMMERCE_PLACEHOLDER_SHOP_ID)
      return err("placeholder_shop_id");
    return ok({ kind: "shop", host, deployment: deployment.value, shopId: shopId as ShopId });
  }

  if (record["kind"] === "stopgap") {
    if (host !== "commerce") return err("invalid_host");
    const deployment = parseDeployment(host, record["deployment"]);
    if (!deployment.ok) return deployment;
    const clientId = record["clientId"];
    if (typeof clientId !== "string" || !CLIENT_ID.test(clientId)) return err("invalid_client_id");
    return ok({
      kind: "stopgap",
      host,
      deployment: deployment.value,
      clientId: clientId as ClientId,
    });
  }

  return err("invalid_key");
}

const part = encodeURIComponent;

/** A stable text form for a table column or a map key. Each part is percent-encoded, so `:` only separates. */
export function tenantKeyToString(key: TenantKey): string {
  return key.kind === "shop"
    ? ["shop", part(key.host), part(key.deployment), part(key.shopId)].join(":")
    : ["stopgap", part(key.host), part(key.deployment), part(key.clientId)].join(":");
}

export function tenantKeyFromString(text: string): Result<TenantKey, TenantKeyError> {
  const parts = text.split(":");
  if (parts.length !== 4) return err("invalid_key");
  try {
    const [kind, host, deployment, last] = parts.map((p) => decodeURIComponent(p));
    return parseTenantKey(
      kind === "shop"
        ? { kind, host, deployment, shopId: last }
        : { kind, host, deployment, clientId: last },
    );
  } catch {
    return err("invalid_key");
  }
}

export const sameTenant = (a: TenantKey, b: TenantKey): boolean =>
  tenantKeyToString(a) === tenantKeyToString(b);

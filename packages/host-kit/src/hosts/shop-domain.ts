import { err, ok, type Result } from "../result.ts";

declare const brand: unique symbol;
/** A lower-case ASCII `*.myshopify.com` name. The library accepts no other shop name unless it is configured to. */
export type ShopDomain = string & { readonly [brand]: "ShopDomain" };

const SHOP_DOMAIN = /^[a-z0-9][a-z0-9_-]*\.myshopify\.com$/;

/**
 * The name a shop goes by in a URL. This is a routing value and never an identity: on Commerce it is free
 * text, so no record is keyed or found by it.
 */
export function parseShopDomain(input: unknown): Result<ShopDomain, "invalid_shop_domain"> {
  if (typeof input !== "string" || input.length > 255 || !/^[ -~]*$/.test(input)) {
    return err("invalid_shop_domain");
  }
  const lower = input.toLowerCase();
  return SHOP_DOMAIN.test(lower) ? ok(lower as ShopDomain) : err("invalid_shop_domain");
}

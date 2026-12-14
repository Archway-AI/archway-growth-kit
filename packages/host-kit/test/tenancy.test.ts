import { describe, expect, it } from "vitest";
import {
  parseTenantKey,
  sameTenant,
  shopIdFromGid,
  tenantKeyFromString,
  tenantKeyToString,
} from "../src/tenancy/index.ts";

const shopKey = { kind: "shop", host: "shopify", deployment: "shopify", shopId: "81346560131" };
const commerceKey = {
  kind: "shop",
  host: "commerce",
  deployment: "api.commerce.example",
  shopId: "277978062960220",
};
const stopgap = {
  kind: "stopgap",
  host: "commerce",
  deployment: "api.commerce.example",
  clientId: "app_client-01.x",
};

describe("shop id from a Shopify global id", () => {
  it("takes the number from a Shop gid", () => {
    expect(shopIdFromGid("gid://shopify/Shop/81346560131")).toEqual({
      ok: true,
      value: "81346560131",
    });
  });

  it.each([
    "gid://shopify/Product/12",
    "gid://shopify/Shop/",
    "81346560131",
    "gid://shopify/Shop/1a",
  ])("refuses %s", (gid) => {
    expect(shopIdFromGid(gid)).toEqual({ ok: false, error: "invalid_shop_id" });
  });
});

describe("tenant key validation", () => {
  it("accepts a Shopify shop, a Commerce shop and the stopgap key", () => {
    for (const input of [shopKey, commerceKey, stopgap]) {
      expect(parseTenantKey(input)).toEqual({ ok: true, value: input });
    }
  });

  it("refuses a Shopify key that names a deployment other than shopify", () => {
    expect(parseTenantKey({ ...shopKey, deployment: "api.commerce.example" })).toEqual({
      ok: false,
      error: "invalid_deployment",
    });
  });

  it.each([
    "",
    "API.commerce.example",
    "https://api.commerce.example",
    "a b",
    "-a.example",
    "a..b",
  ])("refuses the Commerce deployment %j", (deployment) => {
    expect(parseTenantKey({ ...commerceKey, deployment })).toEqual({
      ok: false,
      error: "invalid_deployment",
    });
  });

  it("accepts a Commerce deployment with a port", () => {
    expect(parseTenantKey({ ...commerceKey, deployment: "127.0.0.1:4371" }).ok).toBe(true);
  });

  it.each(["", "abc", "12 3", "-5", "1.5", "9".repeat(21)])("refuses the shop id %j", (shopId) => {
    expect(parseTenantKey({ ...shopKey, shopId })).toEqual({ ok: false, error: "invalid_shop_id" });
  });

  it("refuses the placeholder shop id 1 on Commerce, where every shop reports it", () => {
    expect(parseTenantKey({ ...commerceKey, shopId: "1" })).toEqual({
      ok: false,
      error: "placeholder_shop_id",
    });
  });

  it.each(["", "a:b", "a|b", "a b", "x".repeat(129)])(
    "refuses the stopgap client id %j",
    (clientId) => {
      expect(parseTenantKey({ ...stopgap, clientId })).toEqual({
        ok: false,
        error: "invalid_client_id",
      });
    },
  );

  it("refuses the stopgap key on a host other than Commerce", () => {
    expect(parseTenantKey({ ...stopgap, host: "shopify", deployment: "shopify" })).toEqual({
      ok: false,
      error: "invalid_host",
    });
  });

  it.each([null, "x", 7, {}, { kind: "other" }, { ...shopKey, host: "magento" }])(
    "refuses the input %j",
    (input) => {
      expect(parseTenantKey(input).ok).toBe(false);
    },
  );

  it("ignores extra fields, so a domain in the input never becomes part of the key", () => {
    const parsed = parseTenantKey({ ...commerceKey, shopDomain: "evil.myshopify.com" });
    expect(parsed).toEqual({ ok: true, value: commerceKey });
  });
});

describe("tenant key string form", () => {
  it("round-trips every kind of key", () => {
    for (const input of [
      shopKey,
      commerceKey,
      stopgap,
      { ...commerceKey, deployment: "127.0.0.1:4371" },
    ]) {
      const parsed = parseTenantKey(input);
      if (!parsed.ok) throw new Error("fixture is invalid");
      const text = tenantKeyToString(parsed.value);
      expect(tenantKeyFromString(text)).toEqual({ ok: true, value: parsed.value });
    }
  });

  it("keeps a stopgap key apart from a shop key with the same parts", () => {
    const a = parseTenantKey({ ...commerceKey, shopId: "42" });
    const b = parseTenantKey({ ...stopgap, clientId: "42" });
    if (!a.ok || !b.ok) throw new Error("fixture is invalid");
    expect(tenantKeyToString(a.value)).not.toBe(tenantKeyToString(b.value));
    expect(sameTenant(a.value, b.value)).toBe(false);
  });

  it("keeps two deployments apart for the same shop id", () => {
    const a = parseTenantKey({ ...commerceKey, deployment: "a.example" });
    const b = parseTenantKey({ ...commerceKey, deployment: "b.example" });
    if (!a.ok || !b.ok) throw new Error("fixture is invalid");
    expect(sameTenant(a.value, b.value)).toBe(false);
  });

  it.each([
    "",
    "shop",
    "shop:shopify:shopify",
    "shop:shopify:shopify:12:extra",
    "stopgap:shopify:x:y",
  ])("refuses the text %j", (text) => {
    expect(tenantKeyFromString(text).ok).toBe(false);
  });
});

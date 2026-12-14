import { randomBytes } from "node:crypto";
import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import { Secret } from "../src/secret.ts";
import {
  createMemoryTokenCustody,
  describeToken,
  type GrantRef,
  type TokenRecord,
} from "../src/tokens/index.ts";
import { parseShopDomain } from "../src/hosts/shop-domain.ts";
import { parseTenantKey, SHOPIFY_DEPLOYMENT, type TenantKey } from "../src/tenancy/index.ts";

const SHOP = (() => {
  const parsed = parseShopDomain("a.myshopify.com");
  if (!parsed.ok) throw new Error("fixture is invalid");
  return parsed.value;
})();

const key = (shopId: string): TenantKey => {
  const parsed = parseTenantKey({ kind: "shop", host: "shopify", deployment: "shopify", shopId });
  if (!parsed.ok) throw new Error("fixture is invalid");
  return parsed.value;
};
const hex = () => randomBytes(16).toString("hex");
const nonExpiring = (): TokenRecord => ({
  mode: "non-expiring",
  shop: SHOP,
  host: "shopify" as const,
  deployment: SHOPIFY_DEPLOYMENT,
  grantId: hex(),
  accessToken: new Secret(hex()),
  scopes: ["write_products"],
  obtainedAt: new Date("2026-12-07T00:00:00Z"),
});
const expiring = (): TokenRecord => ({
  mode: "expiring",
  shop: SHOP,
  host: "shopify" as const,
  deployment: SHOPIFY_DEPLOYMENT,
  grantId: hex(),
  accessToken: new Secret(hex()),
  scopes: ["write_products"],
  obtainedAt: new Date("2026-12-07T00:00:00Z"),
  expiresAt: new Date("2026-12-07T01:00:00Z"),
  refreshToken: new Secret(hex()),
  refreshTokenExpiresAt: new Date("2027-03-07T00:00:00Z"),
});

describe("Secret", () => {
  it("gives the value only through reveal", () => {
    const value = hex();
    expect(new Secret(value).reveal()).toBe(value);
  });

  it("hides the value in string, JSON and inspect output", () => {
    const value = hex();
    const secret = new Secret(value);
    expect(`${secret}`).not.toContain(value);
    expect(JSON.stringify({ secret })).not.toContain(value);
    expect(inspect({ secret }, { depth: 5 })).not.toContain(value);
    expect(inspect(secret)).toContain("redacted");
  });

  it("hides the value inside a whole token record", () => {
    const record = expiring();
    if (record.mode !== "expiring") throw new Error("fixture is wrong");
    const text = JSON.stringify(record) + inspect(record, { depth: 5 });
    expect(text).not.toContain(record.accessToken.reveal());
    expect(text).not.toContain(record.refreshToken.reveal());
  });

  it("refuses an empty value", () => {
    expect(() => new Secret("")).toThrow();
  });
});

const grant = (shopId: string, app = "reviews"): GrantRef => ({ tenant: key(shopId), app });

describe("in-memory token custody", () => {
  it("returns what was put", async () => {
    const custody = createMemoryTokenCustody();
    const record = nonExpiring();
    await custody.put(grant("1001"), record);
    expect(await custody.get(grant("1001"))).toEqual(record);
  });

  it("keeps a token per tenant and per app", async () => {
    const custody = createMemoryTokenCustody();
    const a = nonExpiring();
    const b = expiring();
    await custody.put(grant("1001", "reviews"), a);
    await custody.put(grant("1001", "inbox"), b);
    expect(await custody.get(grant("1001", "reviews"))).toEqual(a);
    expect(await custody.get(grant("1001", "inbox"))).toEqual(b);
    expect(await custody.get(grant("2002", "reviews"))).toBeUndefined();
  });

  it("replaces the record on a second put, as a refresh does", async () => {
    const custody = createMemoryTokenCustody();
    await custody.put(grant("1001"), expiring());
    const next = expiring();
    await custody.put(grant("1001"), next);
    expect(await custody.get(grant("1001"))).toEqual(next);
  });

  it("deletes a token and says whether one was there", async () => {
    const custody = createMemoryTokenCustody();
    await custody.put(grant("1001"), nonExpiring());
    expect(await custody.delete(grant("1001"))).toBe(true);
    expect(await custody.get(grant("1001"))).toBeUndefined();
    expect(await custody.delete(grant("1001"))).toBe(false);
  });
});

describe("describeToken", () => {
  it("summarises a record without any secret value", () => {
    const record = expiring();
    if (record.mode !== "expiring") throw new Error("fixture is wrong");
    const summary = describeToken(record);
    expect(summary).toEqual({
      mode: "expiring",
      scopes: ["write_products"],
      expiresAt: "2026-12-07T01:00:00.000Z",
      hasRefreshToken: true,
    });
    expect(JSON.stringify(summary)).not.toContain(record.accessToken.reveal());
  });

  it("marks a non-expiring record as having no expiry and no refresh token", () => {
    expect(describeToken(nonExpiring())).toEqual({
      mode: "non-expiring",
      scopes: ["write_products"],
      expiresAt: null,
      hasRefreshToken: false,
    });
  });
});

describe("custody writes that expect what they read", () => {
  const ref: GrantRef = { tenant: key("1"), app: "reviews" };

  it("a put that expects the record it read is refused once another record replaced it", async () => {
    const custody = createMemoryTokenCustody();
    const read = expiring();
    const newer = expiring();
    await custody.put(ref, read);
    await custody.put(ref, newer);
    expect(await custody.put(ref, expiring(), read)).toBe(false);
    expect((await custody.get(ref))?.accessToken.reveal()).toBe(newer.accessToken.reveal());
    const next = expiring();
    expect(await custody.put(ref, next, newer)).toBe(true);
    expect((await custody.get(ref))?.accessToken.reveal()).toBe(next.accessToken.reveal());
  });

  it("a put that expects no record is refused when one is held", async () => {
    const custody = createMemoryTokenCustody();
    await custody.put(ref, nonExpiring());
    expect(await custody.put(ref, nonExpiring(), "none")).toBe(false);
    expect(await custody.put({ tenant: key("2"), app: "reviews" }, nonExpiring(), "none")).toBe(
      true,
    );
  });

  it("a delete that expects a record leaves a different one alone", async () => {
    const custody = createMemoryTokenCustody();
    const probed = nonExpiring();
    const reinstalled = nonExpiring();
    await custody.put(ref, reinstalled);
    expect(await custody.delete(ref, probed)).toBe(false);
    expect(await custody.get(ref)).toBe(reinstalled);
    expect(await custody.delete(ref, reinstalled)).toBe(true);
  });
});

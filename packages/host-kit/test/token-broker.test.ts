import { describe, expect, it } from "vitest";
import { ok } from "../src/result.ts";
import { Secret } from "../src/secret.ts";
import { parseShopDomain } from "../src/hosts/shop-domain.ts";
import {
  parseDeployment,
  parseTenantKey,
  SHOPIFY_DEPLOYMENT,
  tenantKeyToString,
} from "../src/tenancy/index.ts";
import {
  createTokenBrokerLeaseHandler,
  isBrokerSecret,
  type TokenBrokerTenantRecord,
} from "../src/token-broker/index.ts";
import { createMemoryTokenCustody, type TokenRecord } from "../src/tokens/index.ts";

const BROKER_SECRET = "ArchwayInternalTokenBrokerSecret_2026_32PlusChars!";
const TENANT_SHOPIFY = "01940000-0000-7000-8000-000000000701";
const TENANT_COMMERCE = "01940000-0000-7000-8000-000000000702";

describe("@archwayai/host-kit/token-broker", () => {
  it("validates shared secrets and rejects weak secrets at construction", () => {
    expect(isBrokerSecret(BROKER_SECRET)).toBe(true);
    expect(isBrokerSecret("too-short")).toBe(false);
    expect(isBrokerSecret("contains spaces and is long enough 1234567890")).toBe(false);

    expect(() =>
      createTokenBrokerLeaseHandler({
        appName: "reviews",
        getTenantById: async () => null,
        custody: createMemoryTokenCustody(),
        secret: new Secret("short-secret"),
      }),
    ).toThrow(/32 visible ASCII/i);
  });

  it("leases refreshed Shopify and Commerce grants with no-store headers and fails closed on errors", async () => {
    const custody = createMemoryTokenCustody();
    const now = new Date("2026-12-16T12:00:00.000Z");

    const shopifyTenantKey = parseTenantKey({
      kind: "shop",
      host: "shopify",
      deployment: SHOPIFY_DEPLOYMENT,
      shopId: "701",
    });
    const shopifyShop = parseShopDomain("broker-demo.myshopify.com");
    const commerceDeployment = parseDeployment("commerce", "store.example.invalid");
    if (!shopifyTenantKey.ok || !shopifyShop.ok || !commerceDeployment.ok) {
      throw new Error("fixture error");
    }
    const commerceTenantKey = parseTenantKey({
      kind: "stopgap",
      host: "commerce",
      deployment: commerceDeployment.value,
      clientId: "client-702",
    });
    const commerceShop = parseShopDomain("commerce-demo.myshopify.com");
    if (!commerceTenantKey.ok || !commerceShop.ok) throw new Error("fixture error");

    const shopifyRecord: TokenRecord = {
      mode: "expiring",
      shop: shopifyShop.value,
      host: "shopify",
      deployment: SHOPIFY_DEPLOYMENT,
      accessToken: new Secret("refreshed_shopify_access_token"),
      refreshToken: new Secret("shopify_refresh_token"),
      scopes: ["read_products"],
      obtainedAt: now,
      expiresAt: new Date("2026-12-16T13:00:00.000Z"),
      refreshTokenExpiresAt: new Date("2027-03-16T12:00:00.000Z"),
      grantId: "g-701",
    };
    const commerceRecord: TokenRecord = {
      mode: "non-expiring",
      shop: commerceShop.value,
      host: "commerce",
      deployment: commerceDeployment.value,
      accessToken: new Secret("commerce_access_token"),
      scopes: ["read_products"],
      obtainedAt: now,
      grantId: "g-702",
    };

    await custody.put({ tenant: shopifyTenantKey.value, app: "reviews" }, shopifyRecord);
    await custody.put({ tenant: commerceTenantKey.value, app: "reviews" }, commerceRecord);

    const tenants = new Map<string, TokenBrokerTenantRecord>([
      [
        TENANT_SHOPIFY,
        {
          id: TENANT_SHOPIFY,
          hostKind: "shopify",
          installState: "active",
          shopDomain: shopifyShop.value,
          deployment: SHOPIFY_DEPLOYMENT,
          tenantKey: tenantKeyToString(shopifyTenantKey.value),
        },
      ],
      [
        TENANT_COMMERCE,
        {
          id: TENANT_COMMERCE,
          hostKind: "commerce",
          installState: "installed",
          shopDomain: commerceShop.value,
          deployment: commerceDeployment.value,
          tenantKey: tenantKeyToString(commerceTenantKey.value),
        },
      ],
    ]);

    let refreshInvocations = 0;
    const broker = createTokenBrokerLeaseHandler({
      appName: "reviews",
      getTenantById: async (id) => tenants.get(id) ?? null,
      custody,
      secret: new Secret(BROKER_SECRET),
      now: () => now,
      refresher: {
        ensureFresh: async () => {
          refreshInvocations += 1;
          return ok(shopifyRecord);
        },
      },
    });

    const unauth = await broker.handleLease({
      authorizationHeader: "Bearer wrong",
      body: { tenantId: TENANT_SHOPIFY, hostKind: "shopify" },
    });
    expect(unauth.status).toBe(401);
    expect(unauth.headers["Cache-Control"]).toBe("no-store");

    const invalid = await broker.handleLease({
      internalTokenHeader: BROKER_SECRET,
      body: { tenantId: "not-a-uuid", hostKind: "shopify" },
    });
    expect(invalid.status).toBe(400);

    const shopifyLease = await broker.handleLease({
      authorizationHeader: `Bearer ${BROKER_SECRET}`,
      body: { tenantId: TENANT_SHOPIFY, hostKind: "shopify" },
    });
    expect(shopifyLease.status).toBe(200);
    expect(refreshInvocations).toBe(1);
    expect(shopifyLease.body).toEqual({
      tenantId: TENANT_SHOPIFY,
      hostKind: "shopify",
      shopDomain: "broker-demo.myshopify.com",
      accessToken: "refreshed_shopify_access_token",
      expiresAt: "2026-12-16T13:00:00.000Z",
    });

    const webRes = await broker.handleWebRequest(
      new Request("http://internal/internal/token-broker/lease", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-archway-internal-token": BROKER_SECRET,
        },
        body: JSON.stringify({ tenantId: TENANT_COMMERCE, hostKind: "commerce" }),
      }),
    );
    expect(webRes.status).toBe(200);
    expect(webRes.headers.get("cache-control")).toBe("no-store");
    expect(await webRes.json()).toEqual({
      tenantId: TENANT_COMMERCE,
      hostKind: "commerce",
      shopDomain: "commerce-demo.myshopify.com",
      accessToken: "commerce_access_token",
      expiresAt: "2026-12-16T12:05:00.000Z",
    });

    const failingBroker = createTokenBrokerLeaseHandler({
      appName: "reviews",
      getTenantById: async () => {
        throw new Error("custody outage");
      },
      custody,
      secret: new Secret(BROKER_SECRET),
    });
    const failed = await failingBroker.handleLease({
      internalTokenHeader: BROKER_SECRET,
      body: { tenantId: TENANT_SHOPIFY, hostKind: "shopify" },
    });
    expect(failed.status).toBe(503);
    expect(failed.body).toEqual({ error: "token_broker_unavailable" });
  });
});

import { describe, expect, it } from "vitest";
import {
  GROWTH_KIT_SHOPIFY_MODULES,
  planModuleActivation,
  renderShopifyAccessScopesToml,
  resolveShellNavigation,
  resolveShopifyAppScopes,
} from "../src/shopify-shell/index.ts";

describe("modular Shopify app shell (Flagship + Wedge)", () => {
  it("defines all seven Growth Kit modules with least-privilege scope tiers", () => {
    expect(Object.keys(GROWTH_KIT_SHOPIFY_MODULES).toSorted()).toEqual([
      "analytics",
      "campaigns",
      "connections",
      "convert",
      "helpdesk",
      "reviews",
      "subscriptions",
    ]);
    expect(GROWTH_KIT_SHOPIFY_MODULES.connections.scopeTier).toBe("base");
    expect(GROWTH_KIT_SHOPIFY_MODULES.analytics.scopeTier).toBe("base");
    expect(GROWTH_KIT_SHOPIFY_MODULES.campaigns.scopeTier).toBe("optional");
    expect(GROWTH_KIT_SHOPIFY_MODULES.convert.scopeTier).toBe("optional");
    expect(GROWTH_KIT_SHOPIFY_MODULES.reviews.scopeTier).toBe("optional");
    expect(GROWTH_KIT_SHOPIFY_MODULES.helpdesk.scopeTier).toBe("optional");
    expect(GROWTH_KIT_SHOPIFY_MODULES.subscriptions.scopeTier).toBe("protected");
    expect(GROWTH_KIT_SHOPIFY_MODULES.subscriptions.protectedScopes).toContain(
      "write_own_subscription_contracts",
    );
  });

  it("partitions flagship_public_v1 into minimal base scopes and dormant optional_scopes with zero protected subscription scopes", () => {
    const res = resolveShopifyAppScopes({ profile: "flagship_public_v1" });
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    expect(res.value.requiredScopes).toEqual([
      "read_customer_events",
      "read_orders",
      "read_products",
      "write_pixels",
    ]);
    expect(res.value.optionalScopes).toContain("read_fulfillments");
    expect(res.value.optionalScopes).toContain("write_customers");
    expect(res.value.optionalScopes).toContain("write_discounts");
    expect(res.value.optionalScopes).toContain("write_products");
    expect(res.value.optionalScopes).not.toContain("write_metaobjects");
    expect(res.value.optionalScopes).not.toContain("read_orders");
    expect(res.value.optionalScopes).not.toContain("write_own_subscription_contracts");
    expect(res.value.modules.map((m) => m.slug)).toEqual([
      "connections",
      "analytics",
      "campaigns",
      "convert",
      "reviews",
    ]);
  });

  it("declares the Convert checkout UI extension without widening flagship_public_v1 scopes", () => {
    const convert = GROWTH_KIT_SHOPIFY_MODULES.convert;
    expect(convert.requiresExtensions).toEqual(["theme_app_extension", "checkout_ui"]);
    expect(convert.scopes).toEqual(["read_discounts", "write_discounts"]);
    expect(convert.protectedScopes).toEqual([]);
    expect(convert.requiresProtectedCustomerData).toBe(false);

    const res = resolveShopifyAppScopes({ profile: "flagship_public_v1" });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const allScopes = [...res.value.requiredScopes, ...res.value.optionalScopes];
    expect(res.value.optionalScopes).toContain("write_discounts");
    expect(allScopes).not.toContain("write_orders");
    for (const descriptor of Object.values(GROWTH_KIT_SHOPIFY_MODULES)) {
      for (const scope of descriptor.protectedScopes) {
        expect(allScopes).not.toContain(scope);
      }
    }
  });

  it("refuses protected subscription scopes in flagship_public_v1 so v1 App Store submission stays unblocked", () => {
    const res = resolveShopifyAppScopes({
      profile: "flagship_public_v1",
      modules: ["connections", "analytics", "subscriptions"],
    });
    expect(res.ok).toBe(false);
    if (res.ok) return;
    expect(res.error).toBe("protected_scope_forbidden_in_profile");
  });

  it("allows all modules including subscriptions in custom_pilot and standalone subscriptions_standalone profiles", () => {
    const pilot = resolveShopifyAppScopes({ profile: "custom_pilot" });
    expect(pilot.ok).toBe(true);
    if (!pilot.ok) return;
    expect(pilot.value.modules.map((m) => m.slug)).toContain("subscriptions");
    expect(pilot.value.optionalScopes).toContain("write_own_subscription_contracts");

    const standalone = resolveShopifyAppScopes({ profile: "subscriptions_standalone" });
    expect(standalone.ok).toBe(true);
    if (!standalone.ok) return;
    expect(standalone.value.modules.map((m) => m.slug)).toEqual(["subscriptions"]);
    expect(standalone.value.requiredScopes).toContain("write_own_subscription_contracts");
    expect(standalone.value.requiredScopes).toContain("read_customer_payment_methods");
  });

  it("plans runtime optional_scopes prompts via AuthScopes write-implies-read semantics", () => {
    const baseGranted = ["read_customer_events", "read_orders", "read_products", "write_pixels"];

    const analytics = planModuleActivation({
      profile: "flagship_public_v1",
      grantedScopes: baseGranted,
      enabledModules: ["connections"],
      targetModule: "analytics",
    });
    expect(analytics.ok).toBe(true);
    if (!analytics.ok) return;
    expect(analytics.value.status).toBe("ready");
    expect(analytics.value.scopesToRequest).toEqual([]);
    expect(analytics.value.nextEnabledModules).toEqual(["connections", "analytics"]);

    const convert = planModuleActivation({
      profile: "flagship_public_v1",
      grantedScopes: baseGranted,
      enabledModules: ["connections", "analytics"],
      targetModule: "convert",
    });
    expect(convert.ok).toBe(true);
    if (!convert.ok) return;
    expect(convert.value.status).toBe("scopes_required");
    expect(convert.value.scopesToRequest).toEqual(["write_discounts"]);
    expect(convert.value.nextEnabledModules).toEqual(["connections", "analytics", "convert"]);

    const convertGranted = planModuleActivation({
      profile: "flagship_public_v1",
      grantedScopes: [...baseGranted, "write_discounts"],
      enabledModules: ["connections", "analytics"],
      targetModule: "convert",
    });
    expect(convertGranted.ok).toBe(true);
    if (!convertGranted.ok) return;
    expect(convertGranted.value.status).toBe("ready");
    expect(convertGranted.value.scopesToRequest).toEqual([]);

    const blocked = planModuleActivation({
      profile: "flagship_public_v1",
      grantedScopes: baseGranted,
      enabledModules: ["connections"],
      targetModule: "subscriptions",
    });
    expect(blocked.ok).toBe(false);
    if (blocked.ok) return;
    expect(blocked.error).toBe("module_not_in_profile");
  });

  it("filters App Bridge navigation strictly to enabled modules and flags revoked scopes", () => {
    const nav = resolveShellNavigation({
      profile: "flagship_public_v1",
      enabledModules: ["connections", "analytics", "campaigns"],
      grantedScopes: ["read_customer_events", "read_orders", "read_products", "write_pixels"],
    });

    expect(nav.map((item) => item.slug)).toEqual(["connections", "analytics", "campaigns"]);
    expect(nav.find((item) => item.slug === "connections")?.ready).toBe(true);
    expect(nav.find((item) => item.slug === "analytics")?.ready).toBe(true);
    const campaigns = nav.find((item) => item.slug === "campaigns");
    expect(campaigns?.ready).toBe(false);
    expect(campaigns?.missingScopes).toEqual(["write_customers"]);
    expect(nav.some((item) => item.slug === "reviews" || item.slug === "convert")).toBe(false);
  });

  it("renders a deterministic shopify.app.toml [access_scopes] block with Managed Installs enabled", () => {
    const resolved = resolveShopifyAppScopes({ profile: "flagship_public_v1" });
    expect(resolved.ok).toBe(true);
    if (!resolved.ok) return;

    const toml = renderShopifyAccessScopesToml(resolved.value);
    expect(toml).toContain("[access_scopes]");
    expect(toml).toContain("use_legacy_install_flow = false");
    expect(toml).toContain(
      'scopes = "read_customer_events,read_orders,read_products,write_pixels"',
    );
    expect(toml).toContain("optional_scopes = [");
    expect(toml).toContain('  "read_fulfillments",');
    expect(toml).toContain('  "write_customers",');
    expect(toml).toContain('  "write_discounts",');
    expect(toml).toContain('  "write_products",');
    expect(toml).not.toContain("write_metaobjects");
    expect(toml).not.toContain("write_own_subscription_contracts");
  });

  it("handles empty module lists, standalone helpdesk TOML without optional_scopes, and idempotent re-activation", () => {
    const empty = resolveShopifyAppScopes({ profile: "flagship_public_v1", modules: [] });
    expect(empty).toEqual({ ok: false, error: "empty_modules" });

    const helpdesk = resolveShopifyAppScopes({ profile: "helpdesk_standalone" });
    expect(helpdesk.ok).toBe(true);
    if (!helpdesk.ok) return;
    expect(helpdesk.value.requiredScopes).toEqual(["write_draft_orders", "write_orders"]);
    expect(helpdesk.value.optionalScopes).toEqual([]);
    const toml = renderShopifyAccessScopesToml(helpdesk.value);
    expect(toml).not.toContain("optional_scopes");

    const reactivate = planModuleActivation({
      profile: "flagship_public_v1",
      grantedScopes: [
        "read_customer_events",
        "read_orders",
        "read_products",
        "write_pixels",
        "write_discounts",
      ],
      enabledModules: ["connections", "convert"],
      targetModule: "convert",
    });
    expect(reactivate.ok).toBe(true);
    if (!reactivate.ok) return;
    expect(reactivate.value.status).toBe("ready");
    expect(reactivate.value.nextEnabledModules).toEqual(["connections", "convert"]);

    const reviewsPlan = planModuleActivation({
      profile: "flagship_public_v1",
      grantedScopes: ["read_customer_events", "read_orders", "read_products", "write_pixels"],
      enabledModules: ["connections", "analytics"],
      targetModule: "reviews",
    });
    expect(reviewsPlan.ok).toBe(true);
    if (!reviewsPlan.ok) return;
    expect(reviewsPlan.value.status).toBe("scopes_required");
    expect(reviewsPlan.value.scopesToRequest).toEqual([
      "read_customers",
      "read_fulfillments",
      "write_discounts",
      "write_products",
    ]);
  });
});

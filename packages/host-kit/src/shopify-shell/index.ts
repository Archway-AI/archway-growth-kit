// Modular Shopify App Shell primitives ("Flagship + Wedge" distribution).
// Keeps base install scopes minimal, gates optional module scopes via Shopify Managed Installs +
// App Bridge `shopify.scopes.request(...)`, and prevents protected subscription scopes from leaking
// into the v1 flagship public App Store submission.
import { AuthScopes } from "@shopify/shopify-api";
import { missingScopes } from "../hosts/scopes.ts";
import { err, ok, type Result } from "../result.ts";

export type GrowthKitModuleSlug =
  "connections" | "analytics" | "campaigns" | "convert" | "reviews" | "helpdesk" | "subscriptions";

export type ShopifyModuleScopeTier = "base" | "optional" | "protected";

export type ShopifyExtensionSurface =
  "web_pixel" | "theme_app_extension" | "checkout_ui" | "selling_plan";

export type ShopifyDistributionProfile =
  "flagship_public_v1" | "custom_pilot" | "subscriptions_standalone" | "helpdesk_standalone";

export interface ShopifyModuleDescriptor {
  readonly slug: GrowthKitModuleSlug;
  readonly label: string;
  readonly path: string;
  readonly scopeTier: ShopifyModuleScopeTier;
  readonly scopes: readonly string[];
  readonly protectedScopes: readonly string[];
  readonly requiresProtectedCustomerData: boolean;
  readonly requiresExtensions: readonly ShopifyExtensionSurface[];
}

export const GROWTH_KIT_SHOPIFY_MODULES: Readonly<
  Record<GrowthKitModuleSlug, ShopifyModuleDescriptor>
> = Object.freeze({
  connections: Object.freeze({
    slug: "connections",
    label: "Connections",
    path: "/modules/connections",
    scopeTier: "base",
    scopes: Object.freeze(["read_customer_events", "read_orders", "read_products", "write_pixels"]),
    protectedScopes: Object.freeze([]),
    requiresProtectedCustomerData: false,
    requiresExtensions: Object.freeze(["web_pixel"] as const),
  }),
  analytics: Object.freeze({
    slug: "analytics",
    label: "Analytics",
    path: "/modules/analytics",
    scopeTier: "base",
    scopes: Object.freeze(["read_orders", "read_products"]),
    protectedScopes: Object.freeze([]),
    requiresProtectedCustomerData: false,
    requiresExtensions: Object.freeze([]),
  }),
  campaigns: Object.freeze({
    slug: "campaigns",
    label: "Campaigns",
    path: "/modules/campaigns",
    scopeTier: "optional",
    scopes: Object.freeze(["read_customers", "write_customers"]),
    protectedScopes: Object.freeze([]),
    requiresProtectedCustomerData: true,
    requiresExtensions: Object.freeze([]),
  }),
  convert: Object.freeze({
    slug: "convert",
    label: "Convert",
    path: "/modules/convert",
    scopeTier: "optional",
    scopes: Object.freeze(["read_discounts", "write_discounts"]),
    protectedScopes: Object.freeze([]),
    requiresProtectedCustomerData: false,
    requiresExtensions: Object.freeze(["theme_app_extension"] as const),
  }),
  reviews: Object.freeze({
    slug: "reviews",
    label: "Reviews",
    path: "/modules/reviews",
    scopeTier: "optional",
    scopes: Object.freeze(["read_metaobjects", "write_metaobjects"]),
    protectedScopes: Object.freeze([]),
    requiresProtectedCustomerData: false,
    requiresExtensions: Object.freeze(["theme_app_extension"] as const),
  }),
  helpdesk: Object.freeze({
    slug: "helpdesk",
    label: "Helpdesk",
    path: "/modules/helpdesk",
    scopeTier: "optional",
    scopes: Object.freeze(["read_orders", "write_orders", "write_draft_orders"]),
    protectedScopes: Object.freeze([]),
    requiresProtectedCustomerData: true,
    requiresExtensions: Object.freeze([]),
  }),
  subscriptions: Object.freeze({
    slug: "subscriptions",
    label: "Subscriptions",
    path: "/modules/subscriptions",
    scopeTier: "protected",
    scopes: Object.freeze([
      "read_own_subscription_contracts",
      "write_own_subscription_contracts",
      "read_customer_payment_methods",
    ]),
    protectedScopes: Object.freeze([
      "read_own_subscription_contracts",
      "write_own_subscription_contracts",
      "read_customer_payment_methods",
    ]),
    requiresProtectedCustomerData: true,
    requiresExtensions: Object.freeze(["selling_plan"] as const),
  }),
});

const PROFILE_DEFAULT_MODULES: Readonly<
  Record<ShopifyDistributionProfile, readonly GrowthKitModuleSlug[]>
> = Object.freeze({
  flagship_public_v1: Object.freeze([
    "connections",
    "analytics",
    "campaigns",
    "convert",
    "reviews",
  ] as const),
  custom_pilot: Object.freeze([
    "connections",
    "analytics",
    "campaigns",
    "convert",
    "reviews",
    "helpdesk",
    "subscriptions",
  ] as const),
  subscriptions_standalone: Object.freeze(["subscriptions"] as const),
  helpdesk_standalone: Object.freeze(["helpdesk"] as const),
});

const PROFILE_ALLOWS_PROTECTED: Readonly<Record<ShopifyDistributionProfile, boolean>> =
  Object.freeze({
    flagship_public_v1: false,
    custom_pilot: true,
    subscriptions_standalone: true,
    helpdesk_standalone: false,
  });

const STANDALONE_PROFILES: ReadonlySet<ShopifyDistributionProfile> = new Set([
  "subscriptions_standalone",
  "helpdesk_standalone",
]);

export type ResolveScopesError = "empty_modules" | "protected_scope_forbidden_in_profile";

export interface ResolvedShopifyAppScopes {
  readonly profile: ShopifyDistributionProfile;
  readonly modules: readonly ShopifyModuleDescriptor[];
  readonly requiredScopes: readonly string[];
  readonly optionalScopes: readonly string[];
}

function normalizeScopeList(scopes: readonly string[]): string[] {
  if (scopes.length === 0) return [];
  return new AuthScopes([...scopes]).toArray().toSorted();
}

function dedupeModules(slugs: readonly GrowthKitModuleSlug[]): ShopifyModuleDescriptor[] {
  const seen = new Set<GrowthKitModuleSlug>();
  const out: ShopifyModuleDescriptor[] = [];
  for (const slug of slugs) {
    if (seen.has(slug)) continue;
    seen.add(slug);
    out.push(GROWTH_KIT_SHOPIFY_MODULES[slug]);
  }
  return out;
}

/**
 * Resolves minimal base `scopes` and dormant `optional_scopes` for a Shopify distribution profile.
 * Fails closed when a profile forbids protected subscription contract scopes.
 */
export function resolveShopifyAppScopes(options: {
  readonly profile: ShopifyDistributionProfile;
  readonly modules?: readonly GrowthKitModuleSlug[];
}): Result<ResolvedShopifyAppScopes, ResolveScopesError> {
  const rawSlugs = options.modules ?? PROFILE_DEFAULT_MODULES[options.profile];
  const modules = dedupeModules(rawSlugs);
  if (modules.length === 0) return err("empty_modules");

  if (!PROFILE_ALLOWS_PROTECTED[options.profile]) {
    for (const mod of modules) {
      if (mod.protectedScopes.length > 0) {
        return err("protected_scope_forbidden_in_profile");
      }
    }
  }

  if (STANDALONE_PROFILES.has(options.profile)) {
    const requiredScopes = normalizeScopeList(modules.flatMap((mod) => mod.scopes));
    return ok({
      profile: options.profile,
      modules,
      requiredScopes,
      optionalScopes: [],
    });
  }

  const baseRaw = modules.filter((mod) => mod.scopeTier === "base").flatMap((mod) => mod.scopes);
  const optionalRaw = modules
    .filter((mod) => mod.scopeTier !== "base")
    .flatMap((mod) => mod.scopes);

  const requiredScopes = normalizeScopeList(baseRaw);
  const optionalScopes = missingScopes(requiredScopes, optionalRaw).toSorted();

  return ok({
    profile: options.profile,
    modules,
    requiredScopes,
    optionalScopes,
  });
}

export type PlanActivationError = "module_not_in_profile";

export interface ModuleActivationPlan {
  readonly module: ShopifyModuleDescriptor;
  readonly status: "ready" | "scopes_required";
  readonly scopesToRequest: readonly string[];
  readonly nextEnabledModules: readonly GrowthKitModuleSlug[];
}

/**
 * Computes whether a store already holds the scopes needed to enable `targetModule`, or returns the
 * exact minimal scope list to pass to App Bridge `shopify.scopes.request(...)`.
 */
export function planModuleActivation(input: {
  readonly profile: ShopifyDistributionProfile;
  readonly grantedScopes: readonly string[];
  readonly enabledModules: readonly GrowthKitModuleSlug[];
  readonly targetModule: GrowthKitModuleSlug;
  readonly allowedModules?: readonly GrowthKitModuleSlug[];
}): Result<ModuleActivationPlan, PlanActivationError> {
  const allowed = input.allowedModules ?? PROFILE_DEFAULT_MODULES[input.profile];
  if (!allowed.includes(input.targetModule)) {
    return err("module_not_in_profile");
  }
  const mod = GROWTH_KIT_SHOPIFY_MODULES[input.targetModule];
  if (!PROFILE_ALLOWS_PROTECTED[input.profile] && mod.protectedScopes.length > 0) {
    return err("module_not_in_profile");
  }

  const needed = missingScopes(input.grantedScopes, mod.scopes).toSorted();
  const nextEnabledModules = input.enabledModules.includes(input.targetModule)
    ? [...input.enabledModules]
    : [...input.enabledModules, input.targetModule];

  return ok({
    module: mod,
    status: needed.length === 0 ? "ready" : "scopes_required",
    scopesToRequest: needed,
    nextEnabledModules,
  });
}

export interface ShellNavigationItem {
  readonly slug: GrowthKitModuleSlug;
  readonly label: string;
  readonly path: string;
  readonly ready: boolean;
  readonly missingScopes: readonly string[];
}

/**
 * Returns App Bridge navigation items strictly for modules enabled on the store, flagging any
 * enabled module whose optional scopes are currently missing or revoked.
 */
export function resolveShellNavigation(input: {
  readonly profile: ShopifyDistributionProfile;
  readonly enabledModules: readonly GrowthKitModuleSlug[];
  readonly grantedScopes: readonly string[];
  readonly allowedModules?: readonly GrowthKitModuleSlug[];
}): ShellNavigationItem[] {
  const allowedSet = new Set(input.allowedModules ?? PROFILE_DEFAULT_MODULES[input.profile]);
  const seen = new Set<GrowthKitModuleSlug>();
  const items: ShellNavigationItem[] = [];

  for (const slug of input.enabledModules) {
    if (seen.has(slug) || !allowedSet.has(slug)) continue;
    const mod = GROWTH_KIT_SHOPIFY_MODULES[slug];
    if (!PROFILE_ALLOWS_PROTECTED[input.profile] && mod.protectedScopes.length > 0) continue;
    seen.add(slug);
    const missing = missingScopes(input.grantedScopes, mod.scopes).toSorted();
    items.push({
      slug: mod.slug,
      label: mod.label,
      path: mod.path,
      ready: missing.length === 0,
      missingScopes: missing,
    });
  }

  return items;
}

/**
 * Renders a deterministic `[access_scopes]` section for `shopify.app.toml` using Shopify Managed
 * Installs (`use_legacy_install_flow = false`).
 */
export function renderShopifyAccessScopesToml(
  resolved: Pick<ResolvedShopifyAppScopes, "requiredScopes" | "optionalScopes">,
): string {
  const lines: string[] = [
    "[access_scopes]",
    "use_legacy_install_flow = false",
    `scopes = "${resolved.requiredScopes.join(",")}"`,
  ];
  if (resolved.optionalScopes.length > 0) {
    lines.push("optional_scopes = [");
    for (const scope of resolved.optionalScopes) {
      lines.push(`  "${scope}",`);
    }
    lines.push("]");
  }
  return `${lines.join("\n")}\n`;
}

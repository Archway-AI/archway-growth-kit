import { describe, expect, it } from "vitest";
import {
  APP_SLUG_RE,
  CONSOLE_APP_SCHEMA_ID,
  ESTATE_ORG_APP_SLUGS,
  ESTATE_STORE_APP_SLUGS,
  buildStoreScope,
  createPinnedAppRegistry,
  parseStoreScope,
  resolveAppDeepLink,
  validateConsoleAppManifest,
} from "../src/manifest.ts";

function sampleManifest(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema: CONSOLE_APP_SCHEMA_ID,
    appSlug: "convert",
    displayName: "Convert",
    category: "growth",
    tier: 1,
    storeScope: "required",
    surfaces: {
      studioUrl: "https://convert.archwayai.com",
      apiBaseUrl: "https://api.convert.archwayai.com",
      healthPath: "/health",
      readyPath: "/ready",
      configBasePath: "/v1/config",
      mcpPath: "/mcp/manifest",
    },
    auth: {
      mode: "oidc_jwt_v1",
      actorKinds: ["person"],
      allowedRoles: ["owner", "admin"],
      roleMap: { owner: "admin", admin: "admin" },
    },
    config: {
      schema: "archway.convert.config.v1",
      supportsPlanHash: true,
      supportsDryRun: true,
    },
    pairedApps: ["content", "subscriptions"],
    ...overrides,
  };
}

describe("validateConsoleAppManifest", () => {
  it("accepts a canonical archway.console-app.v1 manifest", () => {
    const res = validateConsoleAppManifest(sampleManifest());
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.manifest.appSlug).toBe("convert");
      expect(res.manifest.surfaces.apiBaseUrl).toBe("https://api.convert.archwayai.com");
      expect(res.manifest.config?.schema).toBe("archway.convert.config.v1");
    }
  });

  it("matches every canonical Estate store and org app slug against APP_SLUG_RE", () => {
    expect(ESTATE_STORE_APP_SLUGS).toHaveLength(12);
    expect(ESTATE_ORG_APP_SLUGS).toEqual(["connect"]);
    for (const slug of [...ESTATE_STORE_APP_SLUGS, ...ESTATE_ORG_APP_SLUGS]) {
      expect(APP_SLUG_RE.test(slug)).toBe(true);
    }
  });

  it("rejects unknown fields, store-runtime leakage, non-plain objects, and prototype-pollution keys", () => {
    const leaked = sampleManifest({ hostKit: { shopify: true }, extensionSurfaces: ["checkout"] });
    expect(validateConsoleAppManifest(leaked).ok).toBe(false);
    expect(validateConsoleAppManifest(new Date()).ok).toBe(false);

    const parsedProto = JSON.parse(
      JSON.stringify(sampleManifest()).replace("{", '{"__proto__":{"polluted":true},'),
    );
    expect(validateConsoleAppManifest(parsedProto).ok).toBe(false);
  });

  it("rejects incomplete/extra roleMap, trailing route slashes, dangling configBasePath, self-pairing, and tier 2 without config", () => {
    expect(
      validateConsoleAppManifest(
        sampleManifest({
          auth: {
            mode: "oidc_jwt_v1",
            actorKinds: ["person"],
            allowedRoles: ["owner", "admin"],
            roleMap: { owner: "admin" },
          },
        }),
      ).ok,
    ).toBe(false);

    expect(
      validateConsoleAppManifest(
        sampleManifest({
          auth: {
            mode: "oidc_jwt_v1",
            actorKinds: ["person"],
            allowedRoles: ["owner"],
            roleMap: { owner: "admin", viewer: "read_only" },
          },
        }),
      ).ok,
    ).toBe(false);

    expect(
      validateConsoleAppManifest(
        sampleManifest({
          surfaces: {
            studioUrl: "https://convert.archwayai.com",
            apiBaseUrl: "https://api.convert.archwayai.com",
            healthPath: "/health/",
            readyPath: "/ready",
            configBasePath: "/v1/config",
          },
        }),
      ).ok,
    ).toBe(false);

    const danglingConfigPath = sampleManifest();
    delete danglingConfigPath["config"];
    expect(validateConsoleAppManifest(danglingConfigPath).ok).toBe(false);

    expect(validateConsoleAppManifest(sampleManifest({ pairedApps: ["convert"] })).ok).toBe(false);

    const tier2NoConfig = sampleManifest({ tier: 2 });
    delete tier2NoConfig["config"];
    expect(validateConsoleAppManifest(tier2NoConfig).ok).toBe(false);
  });
});

describe("createPinnedAppRegistry", () => {
  it("indexes validated manifests, blocks duplicate/cross-app URL collisions, and rejects multi-slash audience lookups", () => {
    const reviews = sampleManifest({
      appSlug: "reviews",
      displayName: "Reviews",
      surfaces: {
        studioUrl: "https://reviews.archwayai.com",
        apiBaseUrl: "https://api.reviews.archwayai.com",
        healthPath: "/health",
        readyPath: "/ready",
        configBasePath: "/v1/config",
      },
      config: {
        schema: "archway.reviews.config.v1",
        supportsPlanHash: true,
        supportsDryRun: true,
      },
      pairedApps: ["convert"],
    });

    const registry = createPinnedAppRegistry([sampleManifest(), reviews]);
    expect(registry.list()).toHaveLength(2);
    expect(registry.hasSlug("convert")).toBe(true);
    expect(registry.getBySlug("reviews")?.displayName).toBe("Reviews");
    expect(registry.getByAudience("https://api.convert.archwayai.com/")?.appSlug).toBe("convert");
    expect(registry.getByAudience("https://api.convert.archwayai.com///")).toBeUndefined();

    expect(() => createPinnedAppRegistry([sampleManifest(), sampleManifest()])).toThrow(
      /Duplicate console-app slug/,
    );
    expect(() =>
      createPinnedAppRegistry([
        sampleManifest(),
        sampleManifest({
          appSlug: "other",
          surfaces: {
            studioUrl: "https://other.archwayai.com",
            apiBaseUrl: "https://convert.archwayai.com",
            healthPath: "/health",
            readyPath: "/ready",
            configBasePath: "/v1/config",
          },
        }),
      ]),
    ).toThrow(/Cross-app URL collision/);
  });
});

describe("buildStoreScope / parseStoreScope", () => {
  it("canonicalizes UUID store scopes to lowercase and rejects invalid tokens", () => {
    const upper = "11111111-1111-4111-8111-ABCDEF123456";
    const lower = upper.toLowerCase();
    expect(buildStoreScope(upper)).toBe(`store:${lower}`);
    expect(parseStoreScope(`store:${upper}`)).toBe(lower);
    expect(parseStoreScope("openid")).toBeNull();
    expect(parseStoreScope("store:")).toBeNull();
    expect(parseStoreScope("store:has space")).toBeNull();
    expect(parseStoreScope(null as unknown as string)).toBeNull();
    expect(() => buildStoreScope("invalid space")).toThrow();
  });
});

describe("launcherOrder and resolveAppDeepLink", () => {
  it("sorts pinned registry apps by launcherOrder then slug and resolves validated deepLinks fail-closed", () => {
    const reviews = sampleManifest({
      appSlug: "reviews",
      displayName: "Reviews",
      launcherOrder: 10,
      surfaces: {
        studioUrl: "https://reviews.archwayai.com",
        apiBaseUrl: "https://api.reviews.archwayai.com",
        healthPath: "/health",
        readyPath: "/ready",
        configBasePath: "/v1/config",
      },
      config: {
        schema: "archway.reviews.config.v1",
        supportsPlanHash: true,
        supportsDryRun: true,
      },
      deepLinks: {
        home: "/",
        review: "/reviews/{id}",
        nested: "/stores/{storeId}/reviews/{reviewId}",
      },
      pairedApps: ["convert"],
    });
    const convert = sampleManifest({ launcherOrder: 30 });
    const registry = createPinnedAppRegistry([convert, reviews]);
    expect(registry.list().map((m) => m.appSlug)).toEqual(["reviews", "convert"]);

    const reviewsManifest = registry.getBySlug("reviews")!;
    expect(resolveAppDeepLink(reviewsManifest, "home")).toBe("https://reviews.archwayai.com");
    expect(resolveAppDeepLink(reviewsManifest, "review", { id: "rev_123" })).toBe(
      "https://reviews.archwayai.com/reviews/rev_123",
    );
    expect(
      resolveAppDeepLink(reviewsManifest, "nested", {
        storeId: "11111111-1111-4111-8111-111111111111",
        reviewId: "rev:42",
      }),
    ).toBe(
      "https://reviews.archwayai.com/stores/11111111-1111-4111-8111-111111111111/reviews/rev%3A42",
    );

    // Fail-closed on traversal, missing/extra params, unknown keys, null manifest, and loopback HTTP without opt-in
    expect(() => resolveAppDeepLink(null as unknown as typeof reviewsManifest, "home")).toThrow(
      /plain object/,
    );
    expect(() => resolveAppDeepLink(reviewsManifest, "unknown")).toThrow();
    expect(() => resolveAppDeepLink(reviewsManifest, "review", {})).toThrow();
    expect(() =>
      resolveAppDeepLink(reviewsManifest, "review", { id: "rev_1", extra: "bad" }),
    ).toThrow();
    expect(() => resolveAppDeepLink(reviewsManifest, "review", { id: ".." })).toThrow();
    expect(() => resolveAppDeepLink(reviewsManifest, "review", { id: "a/b" })).toThrow();

    const devValidated = validateConsoleAppManifest(
      sampleManifest({
        surfaces: {
          studioUrl: "http://127.0.0.1:4100",
          apiBaseUrl: "http://127.0.0.1:4200",
          healthPath: "/health",
          readyPath: "/ready",
          configBasePath: "/v1/config",
        },
        deepLinks: { item: "/items/{id}" },
      }),
      { allowLoopbackHttp: true },
    );
    expect(devValidated.ok).toBe(true);
    if (devValidated.ok) {
      expect(() => resolveAppDeepLink(devValidated.manifest, "item", { id: "1" })).toThrow(
        /Invalid studioUrl/,
      );
      expect(
        resolveAppDeepLink(devValidated.manifest, "item", { id: "1" }, { allowLoopbackHttp: true }),
      ).toBe("http://127.0.0.1:4100/items/1");
    }

    // Normalizes -0 to +0 for launcherOrder
    const zeroOrder = validateConsoleAppManifest(sampleManifest({ launcherOrder: -0 }));
    expect(zeroOrder.ok).toBe(true);
    if (zeroOrder.ok) {
      expect(Object.is(zeroOrder.manifest.launcherOrder, 0)).toBe(true);
    }

    // Manifest rejects invalid launcherOrder, reserved prototype keys/params, and malformed deepLinks
    expect(validateConsoleAppManifest(sampleManifest({ launcherOrder: -1 })).ok).toBe(false);
    expect(validateConsoleAppManifest(sampleManifest({ launcherOrder: 1000 })).ok).toBe(false);
    expect(validateConsoleAppManifest(sampleManifest({ launcherOrder: 1.5 })).ok).toBe(false);
    expect(
      validateConsoleAppManifest(sampleManifest({ deepLinks: { constructor: "/x" } })).ok,
    ).toBe(false);
    expect(validateConsoleAppManifest(sampleManifest({ deepLinks: { prototype: "/y" } })).ok).toBe(
      false,
    );
    expect(
      validateConsoleAppManifest(sampleManifest({ deepLinks: { item: "/a/{toString}" } })).ok,
    ).toBe(false);
    expect(
      validateConsoleAppManifest(sampleManifest({ deepLinks: { bad: "/../escape" } })).ok,
    ).toBe(false);
    expect(
      validateConsoleAppManifest(sampleManifest({ deepLinks: { dup: "/a/{id}/b/{id}" } })).ok,
    ).toBe(false);
    expect(validateConsoleAppManifest(sampleManifest({ deepLinks: { q: "/a?b=c" } })).ok).toBe(
      false,
    );
    expect(
      validateConsoleAppManifest(sampleManifest({ deepLinks: { trail: "/tickets/" } })).ok,
    ).toBe(false);
  });
});

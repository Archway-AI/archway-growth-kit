import { describe, expect, it } from "vitest";
import {
  APP_SLUG_RE,
  CONSOLE_APP_SCHEMA_ID,
  ESTATE_ORG_APP_SLUGS,
  ESTATE_STORE_APP_SLUGS,
  buildStoreScope,
  createPinnedAppRegistry,
  parseStoreScope,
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

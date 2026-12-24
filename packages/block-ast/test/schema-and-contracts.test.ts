import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { canonicalJsonStringify, sha256CanonicalJson } from "../src/index.ts";
import {
  BRAND_KIT_SCHEMA_VERSION,
  COMPONENT_MANIFEST_SCHEMA_VERSION,
  DEFAULT_BRAND_KIT,
  EMAIL_DOCUMENT_SCHEMA_VERSION,
  PAGE_DOCUMENT_SCHEMA_VERSION,
  brandKitCssVars,
  createArchwayCommerceStarterManifest,
  createCampaignsEmailStarterManifest,
  createShopifyOs2StarterManifest,
  isHexColor,
  isSafePublicHttpsUrl,
  isSafeUrl,
  scanForSecretsOrPii,
  validateBrandKit,
  validateComponentManifest,
  validateEmailDocument,
  validatePageDocument,
  validateShowIfPredicate,
  type ArchwayEmailDocumentV1,
  type ArchwayPageDocumentV1,
} from "../src/schema.ts";

describe("schema validators, safety guards, and Draft 2020-12 contracts", () => {
  it("validates DEFAULT_BRAND_KIT and emits canonical CSS variables", () => {
    const res = validateBrandKit(DEFAULT_BRAND_KIT);
    expect(res.ok).toBe(true);
    const vars = brandKitCssVars(DEFAULT_BRAND_KIT);
    expect(vars["--aw-bg"]).toBe("#ffffff");
    expect(vars["--aw-accent"]).toBe("#1d4ed8");
    expect(vars["--aw-radius-card"]).toBe("12px");
    expect(vars["--aw-radius-btn"]).toBe("8px");
  });

  it("rejects malformed brand kits, unsafe font stacks, and private logo URLs", () => {
    const bad = {
      ...DEFAULT_BRAND_KIT,
      colors: { ...DEFAULT_BRAND_KIT.colors, bg: "red;background:url(x)" },
      typography: {
        ...DEFAULT_BRAND_KIT.typography,
        displayFont: "Inter; @import url(https://evil.example)",
      },
      shape: { ...DEFAULT_BRAND_KIT.shape, radiusCardPx: 99 },
      assets: { logoUrl: "https://127.0.0.1/logo.png" },
    };
    const res = validateBrandKit(bad);
    expect(res.ok).toBe(false);
    if (!res.ok) {
      const paths = res.errors.map((e) => e.path);
      expect(paths).toContain("brandKit.colors.bg");
      expect(paths).toContain("brandKit.typography.displayFont");
      expect(paths).toContain("brandKit.shape.radiusCardPx");
      expect(paths).toContain("brandKit.assets.logoUrl");
    }
  });

  it("builds valid starter manifests for Shopify OS 2.0, Archway Commerce React, and Campaigns Email", () => {
    const os2 = createShopifyOs2StarterManifest({ shopId: "shop_os2", themeId: "theme_1" });
    const react = createArchwayCommerceStarterManifest({ shopId: "shop_react" });
    const email = createCampaignsEmailStarterManifest({ shopId: "shop_email" });

    expect(validateComponentManifest(os2).ok).toBe(true);
    expect(validateComponentManifest(react).ok).toBe(true);
    expect(validateComponentManifest(email).ok).toBe(true);
    expect(os2.schemaVersion).toBe(COMPONENT_MANIFEST_SCHEMA_VERSION);
    expect(os2.components.length).toBeGreaterThanOrEqual(8);
    expect(email.components.every((c) => c.rendererTarget.emailBlockType !== undefined)).toBe(true);
  });

  it("enforces URL, hex, prototype-pollution, and showIf safety invariants", () => {
    expect(isHexColor("#fff")).toBe(true);
    expect(isHexColor("#1d4ed8")).toBe(true);
    expect(isHexColor("#12345")).toBe(false);

    expect(isSafePublicHttpsUrl("https://cdn.example.com/a.png")).toBe(true);
    for (const bad of [
      "http://cdn.example.com/a.png",
      "https://localhost/a.png",
      "https://127.0.0.1/a.png",
      "https://[::1]/a.png",
      "https://user:pass@cdn.example.com/a.png",
      "https://internal.local/a.png",
      "javascript:alert(1)",
    ]) {
      expect(isSafePublicHttpsUrl(bad), bad).toBe(false);
    }
    expect(isSafeUrl("/collections/all")).toBe(true);
    expect(isSafeUrl("//evil.example/x")).toBe(false);
    expect(isSafeUrl("/a/../secret")).toBe(false);

    expect(validateShowIfPredicate({ field: "customer.tier", op: "eq", value: "vip" }).ok).toBe(
      true,
    );
    expect(validateShowIfPredicate({ field: "customer.__proto__", op: "exists" }).ok).toBe(false);
    expect(validateShowIfPredicate({ field: "cart.subtotal", op: "gt", value: "50" }).ok).toBe(
      false,
    );
    expect(validateShowIfPredicate({ field: "customer.tag", op: "exists", value: true }).ok).toBe(
      false,
    );
  });

  it("validates canonical Page and Email documents and rejects duplicate node IDs or prototype pollution", () => {
    const page: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "bfcm-landing",
      slug: "/pages/bfcm",
      pageKind: "landing_page",
      seo: { title: "BFCM Offer", description: "Limited time bundle" },
      sections: [
        {
          sectionId: "sec_hero",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          variant: "editorial",
          props: { headline: "Save 25% today", ctaLabel: "Shop", ctaHref: "/collections/sale" },
          blocks: [
            {
              blockId: "blk_cta",
              role: "cta_banner",
              componentType: "ui.button@1",
              props: { label: "Add bundle", href: "/collections/sale" },
            },
          ],
        },
      ],
    };
    expect(validatePageDocument(page).ok).toBe(true);

    const dupIdPage: ArchwayPageDocumentV1 = {
      ...page,
      sections: [page.sections[0]!, { ...page.sections[0]!, sectionId: "blk_cta", blocks: [] }],
    };
    const dupRes = validatePageDocument(dupIdPage);
    expect(dupRes.ok).toBe(false);

    const polluted = JSON.parse(
      '{"schemaVersion":"archway-page-block/1","__proto__":{"polluted":true}}',
    );
    const polRes = validatePageDocument(polluted);
    expect(polRes.ok).toBe(false);
    if (!polRes.ok) {
      expect(polRes.errors.some((e) => e.code === "forbidden_key")).toBe(true);
    }

    const email: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      isMarketing: true,
      subject: "Your VIP code is inside",
      previewText: "Take 15% off today",
      sections: [
        {
          sectionId: "sec_body",
          role: "hero",
          blocks: [
            {
              blockId: "blk_txt",
              type: "text",
              content: { text: "Welcome! {{ unsubscribe_url }}" },
            },
          ],
        },
      ],
    };
    expect(validateEmailDocument(email).ok).toBe(true);
  });

  it("detects secrets, PII, and XSS payloads while allowing $secretRef references", () => {
    const findings = scanForSecretsOrPii(
      {
        safe: { $secretRef: "doppler://prod/API_KEY" },
        leakedShopify: "shpat_1234567890abcdef1234567890",
        leakedCredUrl: "https://admin:hunter2@db.example.com/main",
        leakedSsn: "123-45-6789",
        leakedEmail: "buyer@example.com",
        leakedScript: "<script>alert(1)</script>",
        leakedHandler: '<img src="x" onerror="alert(1)">',
        leakedProto: "javascript:alert(1)",
        apiKey: "plain-secret-value",
      },
      { flagEmails: true },
    );
    const kinds = new Set(findings.map((f) => f.kind));
    expect(kinds).toEqual(new Set(["secret", "pii", "xss"]));
    expect(findings.some((f) => f.path.includes("$secretRef"))).toBe(false);
  });

  it("produces deterministic canonical JSON and SHA-256 hashes independent of key order", () => {
    const a = { b: 2, a: { y: true, x: [1, 2] } };
    const b = { a: { x: [1, 2], y: true }, b: 2 };
    expect(canonicalJsonStringify(a)).toBe(canonicalJsonStringify(b));
    expect(sha256CanonicalJson(a)).toBe(sha256CanonicalJson(b));
    expect(sha256CanonicalJson(a)).toMatch(/^[0-9a-f]{64}$/);
  });

  it("ships valid Draft 2020-12 JSON schemas in contracts/", () => {
    const contractsDir = new URL("../contracts/", import.meta.url);
    const files = [
      ["archway-brand-kit-v1.schema.json", BRAND_KIT_SCHEMA_VERSION],
      ["archway-component-manifest-v1.schema.json", COMPONENT_MANIFEST_SCHEMA_VERSION],
      ["archway-page-block-v1.schema.json", PAGE_DOCUMENT_SCHEMA_VERSION],
      ["archway-ast-patch-v1.schema.json", "archway-ast-patch/1"],
    ] as const;
    for (const [file, version] of files) {
      const schema = JSON.parse(readFileSync(new URL(file, contractsDir), "utf8")) as Record<
        string,
        unknown
      >;
      expect(schema["$schema"]).toBe("https://json-schema.org/draft/2020-12/schema");
      const props = schema["properties"] as Record<string, Record<string, unknown>>;
      expect(props["schemaVersion"]?.["const"]).toBe(version);
    }
  });
});

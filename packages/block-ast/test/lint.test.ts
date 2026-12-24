import { describe, expect, it } from "vitest";
import { sha256Text } from "../src/index.ts";
import {
  contrastRatio,
  lintEmailDocument,
  lintPageDocument,
  predicatesContradict,
  relativeLuminance,
} from "../src/lint.ts";
import {
  DEFAULT_BRAND_KIT,
  EMAIL_DOCUMENT_SCHEMA_VERSION,
  PAGE_DOCUMENT_SCHEMA_VERSION,
  createShopifyOs2StarterManifest,
  type ArchwayEmailDocumentV1,
  type ArchwayPageDocumentV1,
} from "../src/schema.ts";

describe("preflight linter: WCAG contrast, showIf contradictions, manifest conformance, a11y, security & Gmail budget", () => {
  it("computes exact WCAG 2.1 luminance and contrast ratios", () => {
    expect(relativeLuminance("#000000")).toBeCloseTo(0, 5);
    expect(relativeLuminance("#ffffff")).toBeCloseTo(1, 5);
    expect(contrastRatio("#000000", "#ffffff")).toBeCloseTo(21, 3);
    expect(contrastRatio("#ffffff", "#ffffff")).toBeCloseTo(1, 5);
    expect(contrastRatio("#111827", "#ffffff")).toBeGreaterThan(15);
    expect(contrastRatio("#9ca3af", "#ffffff")).toBeLessThan(4.5);
  });

  it("detects static showIf predicate contradictions across eq, neq, exists, not_exists, and numeric ranges", () => {
    expect(
      predicatesContradict(
        { field: "tier", op: "eq", value: "vip" },
        { field: "tier", op: "eq", value: "guest" },
      ),
    ).toBe(true);
    expect(
      predicatesContradict(
        { field: "tier", op: "eq", value: "vip" },
        { field: "tier", op: "neq", value: "vip" },
      ),
    ).toBe(true);
    expect(
      predicatesContradict({ field: "email", op: "exists" }, { field: "email", op: "not_exists" }),
    ).toBe(true);
    expect(
      predicatesContradict(
        { field: "subtotal", op: "gt", value: 100 },
        { field: "subtotal", op: "lte", value: 100 },
      ),
    ).toBe(true);
    expect(
      predicatesContradict(
        { field: "subtotal", op: "gte", value: 100 },
        { field: "subtotal", op: "lte", value: 100 },
      ),
    ).toBe(false);
    expect(
      predicatesContradict(
        { field: "country", op: "eq", value: "US" },
        { field: "currency", op: "eq", value: "CAD" },
      ),
    ).toBe(false);
  });

  it("passes a clean manifest-conformant page and catches contrast, manifest, H1, alt, showIf, offerSlotKey, and secret violations", () => {
    const manifest = createShopifyOs2StarterManifest({ shopId: "shop_1" });
    const goodPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "clean-page",
      slug: "/pages/clean",
      pageKind: "landing_page",
      seo: { title: "Clean Page" },
      sections: [
        {
          sectionId: "sec_hero",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          variant: "editorial",
          props: {
            headline: "Clean Hero",
            ctaLabel: "Shop",
            ctaHref: "/collections/all",
            imageUrl: "https://cdn.example.com/hero.jpg",
            imageAlt: "Studio bottle photo",
          },
        },
        {
          sectionId: "sec_bundle",
          role: "offer_bundle",
          slot: "main",
          componentType: "archway.offer_bundle@1",
          variant: "cards",
          props: { heading: "Starter Pack", offerSlotKey: "slot_starter" },
        },
      ],
    };

    const goodRes = lintPageDocument(goodPage, {
      manifest,
      brandKit: DEFAULT_BRAND_KIT,
      offerSlotKeys: ["slot_starter"],
    });
    expect(goodRes.ok).toBe(true);
    expect(goodRes.issues).toEqual([]);

    const badPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "bad-page",
      slug: "/pages/bad",
      pageKind: "landing_page",
      seo: { title: "Bad Page" },
      sections: [
        {
          sectionId: "sec_hero_1",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          variant: "nonexistent",
          showIf: { field: "country", op: "eq", value: "US" },
          styleOverrides: { bg: "#ffffff", fg: "#cccccc" },
          props: {
            headline: "Hero One shpat_1234567890abcdef1234567890",
            imageUrl: "https://cdn.example.com/a.jpg",
          },
          blocks: [
            {
              blockId: "blk_contradict",
              role: "cta_banner",
              componentType: "ui.button@1",
              showIf: { field: "country", op: "eq", value: "CA" },
              offerSlotKey: "undeclared_slot",
              props: { label: "Click", href: "/collections/all" },
            },
          ],
        },
        {
          sectionId: "sec_hero_2",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          props: { headline: "Second H1" },
        },
      ],
    };

    const badRes = lintPageDocument(badPage, {
      manifest,
      brandKit: DEFAULT_BRAND_KIT,
      offerSlotKeys: ["slot_starter"],
    });
    expect(badRes.ok).toBe(false);
    const codes = new Set(badRes.issues.map((i) => i.code));
    expect(codes.has("invalid_variant")).toBe(true);
    expect(codes.has("insufficient_contrast")).toBe(true);
    expect(codes.has("missing_image_alt")).toBe(true);
    expect(codes.has("contradicting_show_if")).toBe(true);
    expect(codes.has("invalid_offer_binding")).toBe(true);
    expect(codes.has("max_per_page_exceeded")).toBe(true);
    expect(codes.has("multiple_h1_headings")).toBe(true);
    expect(codes.has("secret_detected")).toBe(true);
  });

  it("lints email documents for unsubscribe tags, htmlCleanHash, image alt, Liquid safety, and Gmail 90/102 KiB clip bands", () => {
    const cleanHtml = "<p>Verified snippet</p>";
    const goodEmail: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      isMarketing: true,
      subject: "Fall Release",
      sections: [
        {
          sectionId: "sec_main",
          blocks: [
            {
              blockId: "blk_img",
              type: "image",
              content: { imageUrl: "https://cdn.example.com/f.jpg", alt: "Fall coat" },
            },
            {
              blockId: "blk_html",
              type: "html",
              htmlCleanHash: sha256Text(cleanHtml),
              content: { html: cleanHtml },
            },
            {
              blockId: "blk_foot",
              type: "text",
              content: { text: "Manage prefs: {{ unsubscribe_url }}" },
            },
          ],
        },
      ],
    };
    const okRes = lintEmailDocument(goodEmail, { brandKit: DEFAULT_BRAND_KIT });
    expect(okRes.ok).toBe(true);
    expect(okRes.stats["gmailClipBand"]).toBe("ok");

    const warnRes = lintEmailDocument(goodEmail, {
      brandKit: DEFAULT_BRAND_KIT,
      renderedHtmlBytes: 95 * 1024,
    });
    expect(warnRes.ok).toBe(true);
    expect(warnRes.stats["gmailClipBand"]).toBe("warn");
    expect(warnRes.issues.some((i) => i.code === "gmail_clip_budget_warning")).toBe(true);

    const blockRes = lintEmailDocument(goodEmail, {
      brandKit: DEFAULT_BRAND_KIT,
      renderedHtmlBytes: 103 * 1024,
    });
    expect(blockRes.ok).toBe(false);
    expect(blockRes.stats["gmailClipBand"]).toBe("block");

    const badEmail: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      isMarketing: true,
      subject: "Broken",
      documentTheme: { backgroundColor: "#ffffff", textColor: "#dddddd" },
      sections: [
        {
          sectionId: "sec_1",
          blocks: [
            {
              blockId: "blk_1",
              type: "html",
              htmlCleanHash: "wrong",
              content: { html: "<p>Raw</p>" },
            },
            { blockId: "blk_2", type: "text", content: { text: "{% include 'evil' %}" } },
          ],
        },
      ],
    };
    const badRes = lintEmailDocument(badEmail);
    expect(badRes.ok).toBe(false);
    const badCodes = new Set(badRes.issues.map((i) => i.code));
    expect(badCodes.has("insufficient_contrast")).toBe(true);
    expect(badCodes.has("uncleaned_html_block")).toBe(true);
    expect(badCodes.has("invalid_liquid_syntax")).toBe(true);
    expect(badCodes.has("missing_unsubscribe_link")).toBe(true);
  });

  it("blocks Object.prototype prop names like toString, camelCase secret keys, and accent text contrast below 4.5:1", () => {
    const manifest = createShopifyOs2StarterManifest({ shopId: "shop_2" });
    const page: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "proto-and-contrast",
      slug: "/pages/proto",
      pageKind: "landing_page",
      seo: { title: "Check" },
      sections: [
        {
          sectionId: "sec_hero",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          styleOverrides: { accent: "#60a5fa", accentFg: "#ffffff" }, // ~2.55:1 (< 4.5:1)
          props: {
            headline: "Hello",
            toString: "not-a-real-prop",
            accessToken: "plain-camel-secret",
          },
        },
      ],
    };
    const res = lintPageDocument(page, { manifest, brandKit: DEFAULT_BRAND_KIT });
    expect(res.ok).toBe(false);
    const codes = new Set(res.issues.map((i) => i.code));
    expect(codes.has("unknown_prop")).toBe(true);
    expect(codes.has("insufficient_accent_contrast")).toBe(true);
    expect(codes.has("secret_detected")).toBe(true);
  });
});

import { describe, expect, it } from "vitest";
import { sanitizeEmailDocumentHtmlBlocks, sha256Text } from "../src/index.ts";
import {
  DEFAULT_GMAIL_BLOCK_BYTES,
  DEFAULT_GMAIL_WARN_BYTES,
  contrastRatio,
  hasHtmlTagEventHandlerLinear,
  hasScriptTagLinear,
  lintEmailDocument,
  lintPageDocument,
  predicatesContradict,
  relativeLuminance,
  validateEditorialMdxRepresentability,
} from "../src/lint.ts";
import {
  DEFAULT_BRAND_KIT,
  EDITORIAL_JSX_CONTAINER_TAGS,
  EMAIL_DOCUMENT_SCHEMA_VERSION,
  PAGE_DOCUMENT_SCHEMA_VERSION,
  createContentMdxStarterManifest,
  createShopifyOs2StarterManifest,
  type ArchwayEmailDocumentV1,
  type ArchwayMdxVBlock,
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

    const syntheticShopifyToken = ["shpat", "_1234567890abcdef1234567890"].join("");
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
            headline: `Hero One ${syntheticShopifyToken}`,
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

  it("lints email documents for unsubscribe tags, htmlCleanHash, image alt, Liquid safety, and Gmail 85/95 KiB clip bands", () => {
    expect(DEFAULT_GMAIL_WARN_BYTES).toBe(85 * 1024);
    expect(DEFAULT_GMAIL_BLOCK_BYTES).toBe(95 * 1024);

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

    // measureRenderedHtml receives { emitSignifiers: false } and warns at 85 KiB.
    let sawEmitSignifiersFalse = false;
    const warnRes = lintEmailDocument(goodEmail, {
      brandKit: DEFAULT_BRAND_KIT,
      measureRenderedHtml: (_doc, opts) => {
        sawEmitSignifiersFalse = opts.emitSignifiers === false;
        return "x".repeat(86 * 1024);
      },
    });
    expect(sawEmitSignifiersFalse).toBe(true);
    expect(warnRes.ok).toBe(true);
    expect(warnRes.stats["gmailClipBand"]).toBe("warn");
    expect(warnRes.issues.some((i) => i.code === "gmail_clip_budget_warning")).toBe(true);

    // Blocks at 95 KiB.
    const blockRes = lintEmailDocument(goodEmail, {
      brandKit: DEFAULT_BRAND_KIT,
      renderedHtmlBytes: 95 * 1024,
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

  it("enforces WCAG AA 4.5:1 on surface and mutedFg, linear XSS scanners, implicit hero blocks, variant H1/alt, supportsExperiment, block maxPerPage, and finding classification", () => {
    // Linear XSS scanners complete quickly on pathological input.
    const evilRepeat = "<".repeat(50_000) + " onerror";
    const start = Date.now();
    expect(hasScriptTagLinear(evilRepeat)).toBe(false);
    expect(hasHtmlTagEventHandlerLinear(evilRepeat)).toBe(false);
    expect(Date.now() - start).toBeLessThan(2000);
    expect(hasScriptTagLinear("< / script>")).toBe(true);
    expect(hasHtmlTagEventHandlerLinear('<div onclick="x()">')).toBe(true);

    const manifest = createShopifyOs2StarterManifest({ shopId: "shop_wcag_lint" });

    // Low contrast on fg/surface, mutedFg/bg, and mutedFg/surface at Brand Kit level.
    const lowContrastBrandKit = {
      ...DEFAULT_BRAND_KIT,
      colors: {
        ...DEFAULT_BRAND_KIT.colors,
        surface: "#1f2937", // dark surface with dark fg #111827 -> low contrast
        mutedFg: "#cbd5e1", // light gray on white bg -> low contrast
      },
    };
    const simplePage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "contrast-check",
      slug: "/pages/contrast",
      pageKind: "landing_page",
      seo: { title: "Contrast" },
      sections: [
        {
          sectionId: "sec_hero",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          props: { headline: "Hello" },
        },
      ],
    };
    const contrastRes = lintPageDocument(simplePage, { manifest, brandKit: lowContrastBrandKit });
    expect(contrastRes.ok).toBe(false);
    const contrastPaths = contrastRes.issues.map((i) => i.path);
    expect(contrastPaths).toContain("page.themeOverride.surface");
    expect(contrastPaths).toContain("page.themeOverride.mutedFg");

    // Variant inheriting imageAlt from sec.props passes; variant clearing imageAlt fails;
    // variant H1 promotion + implicit hero block H1 + supportsExperiment + block-level maxPerPage.
    const variantAndBlockPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "completeness-check",
      slug: "/pages/completeness",
      pageKind: "landing_page",
      seo: { title: "Completeness" },
      sections: [
        {
          sectionId: "sec_hero",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          experimentKey: "exp_hero",
          props: {
            headline: "Main Hero",
            imageUrl: "https://cdn.example.com/a.jpg",
            imageAlt: "Base bottle photo",
          },
          variants: [
            {
              // Overrides imageUrl while inheriting imageAlt -> must NOT trigger missing_image_alt
              variantKey: "v_ok",
              propsPatch: { imageUrl: "https://cdn.example.com/b.jpg" },
            },
            {
              // Clears imageAlt -> MUST trigger missing_image_alt on merged props
              variantKey: "v_bad_alt",
              propsPatch: { imageAlt: "" },
            },
          ],
          blocks: [
            {
              // Implicit hero block H1 + duplicate hero_split@1 exceeding block-level maxPerPage: 1
              blockId: "blk_hero_dup",
              role: "hero",
              componentType: "archway.hero_split@1",
              props: { headline: "Nested Hero H1" },
            },
          ],
        },
        {
          // archway.footer_legal@1 does not support experiments -> experiment_not_supported
          sectionId: "sec_footer",
          role: "footer",
          slot: "footer",
          componentType: "archway.footer_legal@1",
          experimentKey: "exp_illegal",
          props: { copyright: "2026 Archway" },
          variants: [
            {
              variantKey: "v_h1_promo",
              propsPatch: { copyright: "2026 Archway" },
            },
          ],
        },
      ],
    };

    const compRes = lintPageDocument(variantAndBlockPage, {
      manifest,
      brandKit: DEFAULT_BRAND_KIT,
    });
    expect(compRes.ok).toBe(false);
    const compCodes = new Set(compRes.issues.map((i) => i.code));
    expect(compCodes.has("multiple_h1_headings")).toBe(true);
    expect(compCodes.has("max_per_page_exceeded")).toBe(true);
    expect(compCodes.has("experiment_not_supported")).toBe(true);
    // Only v_bad_alt triggered missing_image_alt, NOT v_ok
    const altIssues = compRes.issues.filter((i) => i.code === "missing_image_alt");
    expect(altIssues).toHaveLength(1);
    expect(altIssues[0]?.nodeIds).toContain("v_bad_alt");

    // Variant H1 promotion triggers multiple_h1_headings when another H1 exists.
    const promoPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "h1-promo",
      slug: "/pages/h1-promo",
      pageKind: "landing_page",
      seo: { title: "Promo" },
      sections: [
        {
          sectionId: "sec_1",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          props: { headline: "Primary H1" },
        },
        {
          sectionId: "sec_2",
          role: "cta_banner",
          slot: "main",
          componentType: "archway.cta_banner@1",
          props: { headline: "Secondary H2", ctaLabel: "Go", ctaHref: "/go" },
          variants: [
            {
              variantKey: "v_promotes_h1",
              propsPatch: { headingLevel: 1 },
            },
          ],
        },
      ],
    };
    const promoRes = lintPageDocument(promoPage, { brandKit: DEFAULT_BRAND_KIT });
    expect(promoRes.issues.some((i) => i.code === "multiple_h1_headings")).toBe(true);

    // Secret inside email path must classify as secret_detected, NOT pii_detected
    const syntheticToken = ["shpat", "_1234567890abcdef1234567890"].join("");
    const secretInEmail: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      isMarketing: false,
      subject: "Alert",
      sections: [
        {
          sectionId: "sec_1",
          blocks: [
            {
              blockId: "blk_1",
              type: "text",
              content: { text: `Leaked key: ${syntheticToken}` },
            },
          ],
        },
      ],
    };
    const secEmailRes = lintEmailDocument(secretInEmail, { brandKit: DEFAULT_BRAND_KIT });
    expect(secEmailRes.issues.some((i) => i.code === "secret_detected")).toBe(true);
    expect(secEmailRes.issues.some((i) => i.code === "pii_detected")).toBe(false);
  });

  it("validates editorial MDX representability, editorial URL policy, and all 6 JSX container breakout guards", () => {
    const contentManifest = createContentMdxStarterManifest({ shopId: "shop_ed" });

    // Clean editorial MDX doc with #anchor, mailto:, tel: links passes in mode: "editorial_mdx"
    const cleanEditorial: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "mdx-clean",
      slug: "/guides/clean",
      pageKind: "editorial",
      seo: { title: "Clean Guide" },
      sections: [
        {
          sectionId: "sec_body",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_p",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "JumpEmailPhone" },
              mdxBody: [
                {
                  kind: "paragraph",
                  inline: [
                    { text: "Jump", href: "#faq" },
                    { text: "Email", href: "mailto:help@example.com" },
                    { text: "Phone", href: "tel:+15550109999" },
                  ],
                },
              ],
            },
            {
              blockId: "blk_tldr",
              role: "editorial",
              componentType: "archway.mdx_raw@1",
              props: { text: "<TLDRBox>Clean summary</TLDRBox>" },
            },
          ],
        },
      ],
    };
    const cleanRes = lintPageDocument(cleanEditorial, {
      manifest: contentManifest,
      mode: "editorial_mdx",
    });
    expect(cleanRes.ok).toBe(true);

    // Unrepresentable features emit unrepresentable_in_mdx
    const unrepPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "mdx-unrep",
      slug: "/guides/unrep",
      pageKind: "editorial",
      seo: { title: "Unrepresentable" },
      themeOverride: { accent: "#1d4ed8" },
      sections: [
        {
          sectionId: "sec_1",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          styleOverrides: { bg: "#ffffff" },
          universalRef: { sharedId: "u1", versionId: "v1" },
          experimentKey: "exp_1",
          variants: [{ variantKey: "v1", propsPatch: { title: "A" } }],
          props: { offerSlotKey: "slot_x" },
          blocks: [
            {
              blockId: "blk_h",
              role: "editorial",
              componentType: "archway.mdx_heading@1",
              variant: "unsupported_var",
              offerSlotKey: "slot_blk",
              props: { text: "Title", level: 9, extraProp: "nope" },
            },
          ],
        },
        {
          sectionId: "sec_empty_extra",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
        },
      ],
    };
    const unrepIssues = validateEditorialMdxRepresentability(unrepPage, {
      manifest: contentManifest,
    });
    const unrepPaths = new Set(unrepIssues.map((i) => i.path));
    expect(unrepIssues.every((i) => i.code === "unrepresentable_in_mdx")).toBe(true);
    expect(unrepPaths.has("page.themeOverride")).toBe(true);
    expect(unrepPaths.has("page.sections[0].styleOverrides")).toBe(true);
    expect(unrepPaths.has("page.sections[0].universalRef")).toBe(true);
    expect(unrepPaths.has("page.sections[0].experimentKey")).toBe(true);
    expect(unrepPaths.has("page.sections[0].variants")).toBe(true);
    expect(unrepPaths.has("page.sections[0].props.offerSlotKey")).toBe(true);
    expect(unrepPaths.has("page.sections[0].blocks[0].offerSlotKey")).toBe(true);
    expect(unrepPaths.has("page.sections[0].blocks[0].variant")).toBe(true);
    expect(unrepPaths.has("page.sections[0].blocks[0].props.level")).toBe(true);
    expect(unrepPaths.has("page.sections[0].blocks[0].props.extraProp")).toBe(true);
    expect(unrepPaths.has("page.sections[1]")).toBe(true);

    // JSX closing-tag / multi-root breakout guard across ALL 6 editorial JSX containers
    expect(EDITORIAL_JSX_CONTAINER_TAGS).toEqual([
      "TLDRBox",
      "NumberedSteps",
      "FAQ",
      "QuickAnswer",
      "PolicySummary",
      "Diagnostic",
    ]);
    for (const tag of EDITORIAL_JSX_CONTAINER_TAGS) {
      const breakoutDoc: ArchwayPageDocumentV1 = {
        schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
        pageKey: "breakout-test",
        slug: "/guides/breakout",
        pageKind: "editorial",
        seo: { title: "Breakout" },
        sections: [
          {
            sectionId: "sec_1",
            role: "editorial",
            slot: "main",
            componentType: "archway.mdx_section@1",
            props: {},
            blocks: [
              {
                blockId: "blk_raw",
                role: "editorial",
                componentType: "archway.mdx_raw@1",
                props: { text: `<${tag}>ok</${tag}><${tag}>injected</${tag}>` },
              },
            ],
          },
        ],
      };
      const brkIssues = validateEditorialMdxRepresentability(breakoutDoc);
      expect(
        brkIssues.some((i) => i.code === "unrepresentable_in_mdx"),
        `breakout for ${tag}`,
      ).toBe(true);
    }
  });

  it("enforces fail-closed editorial MDX specs and breakout guards, contrast overrides, H1 counting, media URL policies, offer slot checks, and email byte sizes", () => {
    // Unknown component type emits unrepresentable_in_mdx.
    const unknownCompDoc: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "unknown-mdx",
      slug: "/guides/unknown",
      pageKind: "editorial",
      seo: { title: "Unknown" },
      sections: [
        {
          sectionId: "sec_1",
          role: "offer_bundle",
          slot: "main",
          componentType: "archway.offer_bundle@1",
          props: { heading: "Sneaky bundle" },
        },
      ],
    };
    const unknownIssues = validateEditorialMdxRepresentability(unknownCompDoc);
    expect(
      unknownIssues.some(
        (i) => i.code === "unrepresentable_in_mdx" && i.path === "page.sections[0].componentType",
      ),
    ).toBe(true);

    // All 6 editorial JSX containers have explicit prop specs and reject unknown/mistyped props.
    for (const compType of [
      "archway.mdx_tldr_box@1",
      "archway.mdx_numbered_steps@1",
      "archway.mdx_faq@1",
      "archway.mdx_quick_answer@1",
      "archway.mdx_policy_summary@1",
      "archway.mdx_diagnostic@1",
    ]) {
      const validContainer: ArchwayPageDocumentV1 = {
        schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
        pageKey: "ok-container",
        slug: "/guides/ok",
        pageKind: "editorial",
        seo: { title: "OK" },
        sections: [
          {
            sectionId: "sec_1",
            role: "editorial",
            slot: "main",
            componentType: "archway.mdx_section@1",
            props: {},
            blocks: [
              {
                blockId: "blk_c",
                role: "editorial",
                componentType: compType,
                props: { title: "Summary", text: "Clean copy" },
              },
            ],
          },
        ],
      };
      expect(validateEditorialMdxRepresentability(validContainer), compType).toEqual([]);

      const badContainer: ArchwayPageDocumentV1 = {
        ...validContainer,
        sections: [
          {
            ...validContainer.sections[0]!,
            blocks: [
              {
                blockId: "blk_c",
                role: "editorial",
                componentType: compType,
                props: { title: 123, unsupportedProp: "nope" },
              },
            ],
          },
        ],
      };
      const badIssues = validateEditorialMdxRepresentability(badContainer);
      expect(badIssues.some((i) => i.path === "page.sections[0].blocks[0].props.title")).toBe(true);
      expect(
        badIssues.some((i) => i.path === "page.sections[0].blocks[0].props.unsupportedProp"),
      ).toBe(true);
    }

    // Multi-root comment-quote smuggling, backslash smuggling, whitespace self-closing + second opener, and trailing openers.
    for (const payload of [
      '<FAQ a={/*"*/1}/><Evil b={/*"*/1}/>',
      '<FAQ a="\\"/><Evil a="/>',
      "<FAQ{...spread}/><Evil/>",
      "<FAQ / ><Evil/><FAQ>x</FAQ>",
      "<FAQ><Evil/><FAQ>x</FAQ>",
      "<FAQ",
      "prefix <FAQ",
    ]) {
      const smuggleDoc: ArchwayPageDocumentV1 = {
        schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
        pageKey: "smuggle",
        slug: "/guides/smuggle",
        pageKind: "editorial",
        seo: { title: "Smuggle" },
        sections: [
          {
            sectionId: "sec_1",
            role: "editorial",
            slot: "main",
            componentType: "archway.mdx_section@1",
            props: {},
            blocks: [
              {
                blockId: "blk_raw",
                role: "editorial",
                componentType: "archway.mdx_raw@1",
                props: { text: payload },
              },
            ],
          },
        ],
      };
      const res = validateEditorialMdxRepresentability(smuggleDoc);
      expect(
        res.some((i) => i.code === "unrepresentable_in_mdx"),
        payload,
      ).toBe(true);
    }

    // Split closing tag across adjacent inline spans and across separate paragraphs in archway.mdx_tldr_box@1.
    const splitCloseDoc: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "split-close",
      slug: "/guides/split",
      pageKind: "editorial",
      seo: { title: "Split" },
      sections: [
        {
          sectionId: "sec_1",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_tldr",
              role: "editorial",
              componentType: "archway.mdx_tldr_box@1",
              props: { title: "TLDR" },
              mdxBody: [
                {
                  kind: "paragraph",
                  inline: [{ text: "</TLDRBox" }, { text: ">" }],
                },
              ],
            },
          ],
        },
      ],
    };
    const splitRes = validateEditorialMdxRepresentability(splitCloseDoc);
    expect(splitRes.some((i) => i.code === "unrepresentable_in_mdx")).toBe(true);

    const paragraphSplitCloseDoc: ArchwayPageDocumentV1 = {
      ...splitCloseDoc,
      sections: [
        {
          ...splitCloseDoc.sections[0]!,
          blocks: [
            {
              blockId: "blk_tldr",
              role: "editorial",
              componentType: "archway.mdx_tldr_box@1",
              props: { title: "TLDR" },
              mdxBody: [
                { kind: "paragraph", inline: [{ text: "</TLDRBox" }] },
                { kind: "paragraph", inline: [{ text: "><Evil/><TLDRBox>" }] },
              ],
            },
          ],
        },
      ],
    };
    expect(
      validateEditorialMdxRepresentability(paragraphSplitCloseDoc).some(
        (i) => i.code === "unrepresentable_in_mdx",
      ),
    ).toBe(true);

    // rawMdx-split closing tag and trailing opener inside archway.mdx_faq@1 section.
    const rawSplitFaqDoc: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "raw-split-faq",
      slug: "/guides/raw-split-faq",
      pageKind: "editorial",
      seo: { title: "Raw Split FAQ" },
      sections: [
        {
          sectionId: "sec_faq",
          role: "faq",
          slot: "main",
          componentType: "archway.mdx_faq@1",
          props: {},
          blocks: [
            {
              blockId: "blk_raw",
              role: "editorial",
              componentType: "archway.mdx_raw@1",
              props: {},
              mdxBody: [
                { kind: "rawMdx", text: "</FAQ" },
                { kind: "rawMdx", text: "><Evil/><FAQ" },
                { kind: "rawMdx", text: ">" },
              ],
            },
          ],
        },
      ],
    };
    expect(
      validateEditorialMdxRepresentability(rawSplitFaqDoc).some(
        (i) => i.code === "unrepresentable_in_mdx",
      ),
    ).toBe(true);

    // Ordinary block props (e.g. archway.mdx_paragraph@1 props.text) are also scanned for container breakouts.
    const ordinaryPropsBreakoutDoc: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "props-breakout",
      slug: "/guides/props-breakout",
      pageKind: "editorial",
      seo: { title: "Props Breakout" },
      sections: [
        {
          sectionId: "sec_1",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_p",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "<FAQ>x</FAQ><Evil/>" },
            },
          ],
        },
      ],
    };
    expect(
      validateEditorialMdxRepresentability(ordinaryPropsBreakoutDoc).some(
        (i) => i.code === "unrepresentable_in_mdx",
      ),
    ).toBe(true);

    // Manifest minContrastRatio below 4.5 cannot weaken WCAG AA 4.5:1 floor,
    // and manifest minContrastRatio above 4.5 applies even when styleOverrides is absent.
    const baseManifest = createShopifyOs2StarterManifest({ shopId: "shop_wcag" });
    const weakManifest = {
      ...baseManifest,
      components: baseManifest.components.map((c) =>
        c.componentType === "archway.hero_split@1"
          ? { ...c, constraints: { ...c.constraints, minContrastRatio: 2.0 } }
          : c,
      ),
    };
    const lowContrastSectionPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "wcag-floor",
      slug: "/pages/wcag",
      pageKind: "landing_page",
      seo: { title: "WCAG" },
      sections: [
        {
          sectionId: "sec_hero",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          styleOverrides: { bg: "#ffffff", fg: "#94a3b8" }, // ~2.56:1 (< 4.5:1)
          props: { headline: "Low contrast" },
        },
      ],
    };
    const wcagRes = lintPageDocument(lowContrastSectionPage, {
      manifest: weakManifest,
      brandKit: DEFAULT_BRAND_KIT,
    });
    expect(wcagRes.ok).toBe(false);
    expect(wcagRes.issues.some((i) => i.code === "insufficient_contrast")).toBe(true);

    // Explicit undefined keys in themeOverride do not erase base Brand Kit colors or disable contrast checks.
    const undefinedThemeOverridePage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "undef-theme-override",
      slug: "/pages/undef-theme",
      pageKind: "landing_page",
      seo: { title: "Undefined Override" },
      themeOverride: {
        fg: "#ffffff",
        bg: undefined,
        surface: undefined,
      } as unknown as NonNullable<ArchwayPageDocumentV1["themeOverride"]>,
      sections: [
        {
          sectionId: "sec_hero",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          props: { headline: "Invisible white text" },
        },
      ],
    };
    const undefThemeRes = lintPageDocument(undefinedThemeOverridePage, {
      manifest: baseManifest,
      brandKit: DEFAULT_BRAND_KIT,
    });
    expect(undefThemeRes.ok).toBe(false);
    expect(undefThemeRes.issues.some((i) => i.code === "insufficient_contrast")).toBe(true);

    // Manifest minContrastRatio > 4.5 (e.g. AAA 7.0) is enforced on effective section colors even without styleOverrides.
    const aaaManifest = {
      ...baseManifest,
      components: baseManifest.components.map((c) =>
        c.componentType === "archway.hero_split@1"
          ? { ...c, constraints: { ...c.constraints, minContrastRatio: 7.0 } }
          : c,
      ),
    };
    const aaaBrandKit = {
      ...DEFAULT_BRAND_KIT,
      colors: {
        ...DEFAULT_BRAND_KIT.colors,
        fg: "#6b7280", // ~4.83:1 on #ffffff (passes 4.5 page check, fails 7.0 section constraint)
        mutedFg: "#595959",
      },
    };
    const aaaSectionPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "aaa-section",
      slug: "/pages/aaa",
      pageKind: "landing_page",
      seo: { title: "AAA" },
      sections: [
        {
          sectionId: "sec_hero",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          props: { headline: "Needs AAA" },
        },
      ],
    };
    const aaaRes = lintPageDocument(aaaSectionPage, {
      manifest: aaaManifest,
      brandKit: aaaBrandKit,
    });
    expect(aaaRes.ok).toBe(false);
    expect(
      aaaRes.issues.some(
        (i) => i.code === "insufficient_contrast" && i.nodeIds.includes("sec_hero"),
      ),
    ).toBe(true);

    // Variant component swaps validate inherited variant, styleOverrides, and maxPerPage in lintPageDocument.
    const swapManifest = {
      ...baseManifest,
      components: [
        ...baseManifest.components,
        {
          componentType: "acme.strict_hero@1",
          tier: 1 as const,
          roles: ["hero" as const],
          allowedSlots: ["above_fold", "main"],
          variants: ["minimal"],
          propsSchema: {
            type: "object" as const,
            additionalProperties: false as const,
            required: ["headline"],
            properties: { headline: { type: "string" as const } },
          },
          tokenOverridesAllowed: ["bg" as const],
          supportsExperiment: true,
          rendererTarget: { shopifySectionType: "acme-strict-hero" },
          constraints: { maxPerPage: 1 },
        },
      ],
    };
    const swapLintPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "lint-variant-swap",
      slug: "/pages/lint-variant-swap",
      pageKind: "landing_page",
      seo: { title: "Lint Variant Swap" },
      sections: [
        {
          sectionId: "sec_hero_1",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          variant: "bold",
          styleOverrides: { accent: "#1d4ed8", accentFg: "#ffffff" },
          experimentKey: "exp_swap",
          props: { headline: "Primary" },
          variants: [
            {
              variantKey: "v_strict",
              componentType: "acme.strict_hero@1",
              propsPatch: { headline: "Swapped" },
            },
          ],
        },
        {
          sectionId: "sec_hero_2",
          role: "hero",
          slot: "main",
          componentType: "acme.strict_hero@1",
          variant: "minimal",
          props: { headline: "Second", headingLevel: 2 },
        },
      ],
    };
    const swapLintRes = lintPageDocument(swapLintPage, {
      manifest: swapManifest,
      brandKit: DEFAULT_BRAND_KIT,
    });
    expect(swapLintRes.ok).toBe(false);
    const swapCodes = new Set(swapLintRes.issues.map((i) => i.code));
    expect(swapCodes.has("invalid_variant")).toBe(true);
    expect(swapCodes.has("disallowed_token_override")).toBe(true);
    expect(swapCodes.has("max_per_page_exceeded")).toBe(true);

    // Block-level props.offerSlotKey is checked against offerSlotKeys even without a manifest.
    const noManifestBlockOfferPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "block-offer-no-manifest",
      slug: "/pages/block-offer",
      pageKind: "landing_page",
      seo: { title: "Block Offer" },
      sections: [
        {
          sectionId: "sec_1",
          role: "custom",
          slot: "main",
          componentType: "layout.stack@1",
          props: {},
          blocks: [
            {
              blockId: "blk_btn",
              role: "cta_banner",
              componentType: "ui.button@1",
              props: { label: "Buy", href: "/buy", offerSlotKey: "undeclared_block_slot" },
            },
          ],
        },
      ],
    };
    const noManifestOfferRes = lintPageDocument(noManifestBlockOfferPage, {
      offerSlotKeys: ["slot_valid"],
    });
    expect(noManifestOfferRes.ok).toBe(false);
    expect(
      noManifestOfferRes.issues.some(
        (i) =>
          i.code === "invalid_offer_binding" &&
          i.path === "page.sections[0].blocks[0].props.offerSlotKey",
      ),
    ).toBe(true);

    // Block with props.level===1 and two H1s in mdxBody catches multiple_h1_headings,
    // a single synced archway.mdx_heading@1 H1 does not double-count,
    // and a non-heading block with headingLevel: 1 plus a distinct mdxBody H1 counts both.
    const singleSyncedH1: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "single-h1",
      slug: "/guides/h1",
      pageKind: "editorial",
      seo: { title: "Single H1" },
      sections: [
        {
          sectionId: "sec_1",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_h1",
              role: "editorial",
              componentType: "archway.mdx_heading@1",
              props: { level: 1, text: "Only H1" },
              mdxBody: [{ kind: "heading", level: 1, inline: [{ text: "Only H1" }] }],
            },
          ],
        },
      ],
    };
    const singleH1Res = lintPageDocument(singleSyncedH1);
    expect(singleH1Res.ok).toBe(true);
    expect(singleH1Res.stats["h1Count"]).toBe(1);

    const distinctPropAndMdxH1: ArchwayPageDocumentV1 = {
      ...singleSyncedH1,
      sections: [
        {
          ...singleSyncedH1.sections[0]!,
          blocks: [
            {
              blockId: "blk_rich",
              role: "editorial",
              componentType: "ui.richtext@1",
              props: { headingLevel: 1, heading: "Block Title H1" },
              mdxBody: [{ kind: "heading", level: 1, inline: [{ text: "Separate Body H1" }] }],
            },
          ],
        },
      ],
    };
    const distinctH1Res = lintPageDocument(distinctPropAndMdxH1);
    expect(distinctH1Res.ok).toBe(false);
    expect(distinctH1Res.stats["h1Count"]).toBe(2);
    expect(distinctH1Res.issues.some((i) => i.code === "multiple_h1_headings")).toBe(true);

    const doubleMdxH1: ArchwayPageDocumentV1 = {
      ...singleSyncedH1,
      sections: [
        {
          ...singleSyncedH1.sections[0]!,
          blocks: [
            {
              ...singleSyncedH1.sections[0]!.blocks![0]!,
              mdxBody: [
                { kind: "heading", level: 1, inline: [{ text: "First H1" }] },
                { kind: "heading", level: 1, inline: [{ text: "Second H1" }] },
              ],
            },
          ],
        },
      ],
    };
    const doubleH1Res = lintPageDocument(doubleMdxH1);
    expect(doubleH1Res.ok).toBe(false);
    expect(doubleH1Res.issues.some((i) => i.code === "multiple_h1_headings")).toBe(true);

    // image and heroImage props are checked against strict media URL policy.
    const badMediaKeysPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "media-keys",
      slug: "/pages/media",
      pageKind: "landing_page",
      seo: { title: "Media" },
      sections: [
        {
          sectionId: "sec_1",
          role: "custom",
          slot: "main",
          componentType: "ui.card@1",
          props: {
            image: "#not-a-media-url",
            heroImage: "https://127.0.0.1/private.png",
            alt: "Photo",
          },
        },
      ],
    };
    const mediaRes = lintPageDocument(badMediaKeysPage, { urlPolicy: "editorial" });
    expect(mediaRes.ok).toBe(false);
    const unsafePaths = new Set(
      mediaRes.issues.filter((i) => i.code === "unsafe_url").map((i) => i.path),
    );
    expect(unsafePaths.has("page.sections[0].props.image")).toBe(true);
    expect(unsafePaths.has("page.sections[0].props.heroImage")).toBe(true);

    // lintEmailDocument rejects NaN, negative, and Infinity sizes.
    const cleanEmail: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      isMarketing: false,
      subject: "Size Check",
      sections: [
        {
          sectionId: "sec_1",
          blocks: [{ blockId: "blk_1", type: "text", content: { text: "Hello" } }],
        },
      ],
    };
    for (const badSize of [Number.NaN, -10, Number.POSITIVE_INFINITY]) {
      const resDirect = lintEmailDocument(cleanEmail, { renderedHtmlBytes: badSize });
      expect(resDirect.ok).toBe(false);
      expect(resDirect.stats["gmailClipBand"]).toBe("invalid");
      expect(resDirect.issues.some((i) => i.code === "invalid_rendered_html_size")).toBe(true);

      const resHook = lintEmailDocument(cleanEmail, { measureRenderedHtml: () => badSize });
      expect(resHook.ok).toBe(false);
      expect(resHook.stats["gmailClipBand"]).toBe("invalid");
    }

    // Section text + single child block split closing tag is caught as unrepresentable_in_mdx.
    const secToChildSplitPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "sec-child-split",
      slug: "/blog/sec-child-split",
      pageKind: "editorial",
      seo: { title: "Split" },
      sections: [
        {
          sectionId: "sec_faq",
          role: "faq",
          slot: "main",
          componentType: "archway.mdx_faq@1",
          props: { text: "</" },
          blocks: [
            {
              blockId: "blk_p1",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "FAQ><Evil/><FAQ>" },
            },
          ],
        },
      ],
    };
    const splitIssues = validateEditorialMdxRepresentability(secToChildSplitPage);
    expect(splitIssues.some((i) => i.code === "unrepresentable_in_mdx")).toBe(true);

    // Unsupported calloutType or conflicting calloutType vs variant is rejected as unrepresentable_in_mdx.
    const badCalloutPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "bad-callout",
      slug: "/blog/bad-callout",
      pageKind: "editorial",
      seo: { title: "Callout" },
      sections: [
        {
          sectionId: "sec_ed",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_callout@1",
          variant: "warning",
          props: { calloutType: "rainbow", title: "Note", body: "Hi" },
        },
        {
          sectionId: "sec_ed2",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_callout@1",
          variant: "warning",
          props: { calloutType: "tip", title: "Note", body: "Hi" },
        },
      ],
    };
    const calloutIssues = validateEditorialMdxRepresentability(badCalloutPage);
    expect(
      calloutIssues.filter((i) => i.code === "unrepresentable_in_mdx").length,
    ).toBeGreaterThanOrEqual(2);

    // Email HTML block containing both html and rawHtml requires htmlCleanHash covering both.
    const mixedHtmlEmail: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      isMarketing: false,
      subject: "Mixed HTML",
      sections: [
        {
          sectionId: "sec_1",
          blocks: [
            {
              blockId: "blk_html",
              type: "html",
              htmlCleanHash: sha256Text("<p>Clean</p>"),
              content: { html: "<p>Clean</p>", rawHtml: "<script>bad()</script>" },
            },
          ],
        },
      ],
    };
    const mixedHtmlLint = lintEmailDocument(mixedHtmlEmail);
    expect(mixedHtmlLint.ok).toBe(false);
    expect(mixedHtmlLint.issues.some((i) => i.code === "uncleaned_html_block")).toBe(true);

    // Separate mdxBody stream catches split closing tags even when unrelated props appear on block 2
    const interleavedPropSplitPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "interleaved-split",
      slug: "/blog/interleaved-split",
      pageKind: "editorial",
      seo: { title: "Interleaved" },
      sections: [
        {
          sectionId: "sec_faq",
          role: "faq",
          slot: "main",
          componentType: "archway.mdx_faq@1",
          props: {},
          blocks: [
            {
              blockId: "blk_p1",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: {},
              mdxBody: [{ kind: "paragraph", inline: [{ text: "</" }] }],
            },
            {
              blockId: "blk_p2",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "unrelated prop" },
              mdxBody: [{ kind: "paragraph", inline: [{ text: "FAQ><Evil/><FAQ>" }] }],
            },
          ],
        },
      ],
    };
    expect(
      validateEditorialMdxRepresentability(interleavedPropSplitPage).some(
        (i) => i.code === "unrepresentable_in_mdx",
      ),
    ).toBe(true);

    // Block-level container text + body split closing tag is caught
    const blockTextBodySplit: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "tldr-split",
      slug: "/blog/tldr-split",
      pageKind: "editorial",
      seo: { title: "TLDR Split" },
      sections: [
        {
          sectionId: "sec_ed",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_tldr",
              role: "editorial",
              componentType: "archway.mdx_tldr_box@1",
              props: { text: "</", body: "TLDRBox><Evil/><TLDRBox>" },
            },
          ],
        },
      ],
    };
    expect(
      validateEditorialMdxRepresentability(blockTextBodySplit).some(
        (i) => i.code === "unrepresentable_in_mdx",
      ),
    ).toBe(true);

    // Non-raw component cannot smuggle rawMdx, and mismatched props vs mdxBody fails representability
    const mdxMismatchPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "mdx-mismatch",
      slug: "/blog/mdx-mismatch",
      pageKind: "editorial",
      seo: { title: "Mismatch" },
      sections: [
        {
          sectionId: "sec_ed",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_p_raw",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "Safe" },
              mdxBody: [{ kind: "rawMdx", text: "<Evil/>" }],
            },
            {
              blockId: "blk_h_drift",
              role: "editorial",
              componentType: "archway.mdx_heading@1",
              props: { text: "Heading", level: 2 },
              mdxBody: [{ kind: "heading", level: 1, inline: [{ text: "Heading" }] }],
            },
            {
              blockId: "blk_faq_title",
              role: "faq",
              componentType: "archway.mdx_faq@1",
              props: { title: 'x"/><Evil/><FAQ a="' },
            },
          ],
        },
      ],
    };
    const mismatchIssues = validateEditorialMdxRepresentability(mdxMismatchPage);
    expect(
      mismatchIssues.filter((i) => i.code === "unrepresentable_in_mdx").length,
    ).toBeGreaterThanOrEqual(3);

    // Competing content alias props are rejected (closing split-tag bypass vector).
    const competingPropsPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "competing-props",
      slug: "/blog/competing-props",
      pageKind: "editorial",
      seo: { title: "Competing Props" },
      sections: [
        {
          sectionId: "sec_faq",
          role: "faq",
          slot: "main",
          componentType: "archway.mdx_faq@1",
          props: { title: "What's included" },
          blocks: [
            {
              blockId: "blk_p1",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "</", body: "zzz" },
            },
            {
              blockId: "blk_p2",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "FAQ><Evil/><FAQ>" },
            },
            {
              blockId: "blk_img",
              role: "editorial",
              componentType: "archway.mdx_image@1",
              props: {
                src: "https://cdn.example.com/a.png",
                imageUrl: "https://cdn.example.com/b.png",
                alt: "Alt",
              },
            },
          ],
        },
      ],
    };
    const competingIssues = validateEditorialMdxRepresentability(competingPropsPage);
    expect(
      competingIssues.some(
        (i) => i.code === "unrepresentable_in_mdx" && i.path === "page.sections[0].blocks[0].props",
      ),
    ).toBe(true);
    expect(
      competingIssues.some(
        (i) => i.code === "unrepresentable_in_mdx" && i.path === "page.sections[0].blocks[2].props",
      ),
    ).toBe(true);
    // Apostrophe in container title ("What's included") is valid inside double-quoted JSX attrs.
    expect(competingIssues.some((i) => i.path === "page.sections[0].props.title")).toBe(false);

    // Variant drift, image/figure/video mdxBody drift, and scalar props with multi-item mdxBody are rejected.
    const variantAndMediaDriftPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "variant-media-drift",
      slug: "/blog/variant-media-drift",
      pageKind: "editorial",
      seo: { title: "Drift" },
      sections: [
        {
          sectionId: "sec_ed",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_callout",
              role: "editorial",
              componentType: "archway.mdx_callout@1",
              variant: "warning",
              props: {},
              mdxBody: [
                {
                  kind: "callout",
                  calloutType: "danger",
                  title: "Note",
                  inline: [{ text: "Hi" }],
                },
              ],
            },
            {
              blockId: "blk_list",
              role: "editorial",
              componentType: "archway.mdx_list@1",
              variant: "numbered",
              props: {},
              mdxBody: [{ kind: "bulletItem", inline: [{ text: "One" }] }],
            },
            {
              blockId: "blk_image",
              role: "editorial",
              componentType: "archway.mdx_image@1",
              props: { src: "https://cdn.example.com/a.png", alt: "A" },
              mdxBody: [{ kind: "image", src: "https://cdn.example.com/b.png", alt: "A" }],
            },
            {
              blockId: "blk_figure",
              role: "editorial",
              componentType: "archway.mdx_figure@1",
              props: { src: "https://cdn.example.com/a.png", alt: "A", caption: "Cap A" },
              mdxBody: [
                {
                  kind: "figure",
                  src: "https://cdn.example.com/a.png",
                  alt: "A",
                  caption: "Cap B",
                  width: "800",
                  height: "600",
                },
              ],
            },
            {
              blockId: "blk_video",
              role: "editorial",
              componentType: "archway.mdx_video@1",
              props: { url: "https://cdn.example.com/v1.mp4" },
              mdxBody: [{ kind: "video", url: "https://cdn.example.com/v2.mp4" }],
            },
            {
              blockId: "blk_multi",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "First" },
              mdxBody: [
                { kind: "paragraph", inline: [{ text: "First" }] },
                { kind: "paragraph", inline: [{ text: "Second" }] },
              ],
            },
          ],
        },
      ],
    };
    const driftIssues = validateEditorialMdxRepresentability(variantAndMediaDriftPage);
    const driftPaths = new Set(driftIssues.map((i) => i.path));
    expect(driftPaths.has("page.sections[0].blocks[0].variant")).toBe(true);
    expect(driftPaths.has("page.sections[0].blocks[1].mdxBody[0].kind")).toBe(true);
    expect(driftPaths.has("page.sections[0].blocks[2].props.src")).toBe(true);
    expect(driftPaths.has("page.sections[0].blocks[3].props.caption")).toBe(true);
    expect(driftPaths.has("page.sections[0].blocks[4].props.url")).toBe(true);
    expect(driftPaths.has("page.sections[0].blocks[5].props")).toBe(true);

    // Cross-tag nesting in raw MDX is rejected for EVERY ordered pair of the 6 container tags.
    for (const outer of EDITORIAL_JSX_CONTAINER_TAGS) {
      for (const inner of EDITORIAL_JSX_CONTAINER_TAGS) {
        const nestedRawPage: ArchwayPageDocumentV1 = {
          schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
          pageKey: "cross-tag-nest",
          slug: "/blog/cross-tag-nest",
          pageKind: "editorial",
          seo: { title: "Cross Tag" },
          sections: [
            {
              sectionId: "sec_ed",
              role: "editorial",
              slot: "main",
              componentType: "archway.mdx_section@1",
              props: {},
              blocks: [
                {
                  blockId: "blk_raw",
                  role: "editorial",
                  componentType: "archway.mdx_raw@1",
                  props: { text: `<${outer}><${inner}></${outer}>` },
                },
              ],
            },
          ],
        };
        const nestedIssues = validateEditorialMdxRepresentability(nestedRawPage);
        expect(
          nestedIssues.some((i) => i.code === "unrepresentable_in_mdx"),
          `<${outer}><${inner}></${outer}>`,
        ).toBe(true);
      }
    }

    // Raw MDX sibling comment/fence/HTML-tag/code-span/backslash/regex/ESM/JSX-expr swallowing attacks around locked blocks are rejected.
    for (const [openFrag, closeFrag] of [
      ["{/*", "*/}"],
      ["{/* }", "{*/}"],
      ["```md", "```"],
      ["<div hidden>", "</div>"],
      ["`\n\n{/*\n\n`", "`\n\n*/}\n\n`"],
      ['<div a="\\">\n\n{/* ">x</div>', '<p a="*/}\n\n</div>\n\n" />'],
      ["{/`/}\n\n{/* `}", '<p a="*/}\n\n" />'],
      ["export const x = 1 /*", "*/"],
      ["# `\n{/*`", '<p a="*/}\n\n" />'],
      ["- a\n  ```\n{/*\n  ```", '<p a="*/}\n\n" />'],
      ["a `\n```\nb `", "```"],
      ["<div hidden>\n\n\\</div>", "\\<div>\n\n</div>"],
      ["{<a>`</a>}\n\n{/*`}", '<p a="*/}\n\n" />'],
      ["<!-- hidden -->", ""],
      ["~~~\nx\n~~~\u00a0", "~~~"],
      ["~~~\n   ~~~\n{/*\n~~~", '<p a="*/}\n\n" />'],
      ["<div hidden>\n\n>~~~\n></div>", ">~~~\n><div>\n\n</div>"],
      ["- - ~~~\n{/*\n~~~", '<p a="*/}\n\n" />'],
      ["{//\u2028/*\n}", '<p a="*/}\n\n" />'],
      ["\r~~~\n{/*", '<p a="*/}\n\n" />'],
      ["<div hidden>\n\n[x](</div>)", "[x](<div>)\n\n</div>"],
      ['<div hidden>\n\n[x](/u "</div>")', "</div>"],
      ['<div hidden>\n\n[x](/u ")</div>")', '[x](/u ")<div>")\n\n</div>'],
      ["<div hidden>\n\n[x](/u ')</div>')", "[x](/u ')<div>')\n\n</div>"],
      ["<div hidden>\n\n[x]: </div>", "</div>"],
      ['<div hidden>\n\n[x]:\n/u\n"</div>"', '[x]:\n/u\n"<div>"\n\n</div>'],
      ['<div hidden>\n\n[x\ny]: /u "</div>"', '[x\ny]: /u "<div>"\n\n</div>'],
      ['<div hidden>\n\n[a\\]b]: /u "</div>"', '[a\\]b]: /u "<div>"\n\n</div>'],
      ["<div hidden>\n\n[a </div>\nb]: /u", "[a <div>\nb]: /u\n\n</div>"],
      ['<é a="', '" />'],
      ['<𐐀 a="', '" />'],
      ["<div hidden>\n\n<i\n/>[x](</div>)", "<i\n/>[x](<div>)\n\n</div>"],
      ["<div hidden>\n\n</\ndiv>", "</div>"],
      ["<\u00a0div hidden>", "<\u00a0/div>"],
      ["<\ufeffdiv hidden>", "<\ufeff/div>"],
      ["<\u00a0FAQ>hidden</\u00a0FAQ>", ""],
      ["<div hidden>\n\n[^1]: ~~~\n\n \t</div>", "[^1]: ~~~\n\n \t<div>\n\n</div>"],
      [
        "<div hidden>\n\n| ` | ` </div> ` | ` |\n|---|---|---|",
        "| ` | ` <div> ` | ` |\n|---|---|---|\n\n</div>",
      ],
      ["<div hidden>\n\nwww.example.com/` ` </div> ` `", "www.example.com/` ` <div> ` `\n\n</div>"],
      [
        "<div hidden>\n\nwww.example.com/` `\n</div>\n` `",
        "www.example.com/` `\n<div>\n` `\n\n</div>",
      ],
      ["[x](javascript&#58;alert(1))", ""],
      ["[x](javascript\\:alert(1))", ""],
      ['<a href="javascript&#58;alert(1)">click</a>', ""],
      ['<a href="javascript&#x000000000003a;alert(1)">click</a>', ""],
      ['<a href="javascript&#0000000000058;alert(1)">click</a>', ""],
      ['<a href="data&#58;text&sol;html,x">click</a>', ""],
      ["Intro\n\n[t]: https://evil.example", ""],
      ["[t]: javascript&#58;alert(1)\n\n[click][t]", ""],
      ["<div hidden>\n\nwww.example.com/\\<div></div>", "<div> www.example.com/\\</div>\n\n</div>"],
      ['www.example.com/\\<a href="javascript&#58;alert(1)">x www.example.com/\\</a>', ""],
      ["| ` | {process.env.DATABASE_URL} | ` |\n|---|---|---|", ""],
      ["www.example.com/` {process.env.DATABASE_URL} `", ""],
      ['\ufeffimport fs from "node:fs"', ""],
      ['<iframe srcDoc="&lt;script&gt;alert(document.domain)&lt;/script&gt;"></iframe>', ""],
      ['<CustomBox srcDoc="&lt;script&gt;alert(1)&lt;/script&gt;"></CustomBox>', ""],
      [
        '<svg><a><animate attributeName="href" values="#;javascript&#58;alert(1)" /><text y="20">x</text></a></svg>',
        "",
      ],
      ['<CustomAnim values="#;javascript&#58;alert(1)" />', ""],
      ["<plaintext></plaintext>", ""],
      ["<a href=javascript&#58;alert(1)>click</a>", ""],
      ["<div hidden>\n\n    </div>", "</div>"],
    ] as const) {
      const swallowPage: ArchwayPageDocumentV1 = {
        schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
        pageKey: "swallow-attack",
        slug: "/blog/swallow",
        pageKind: "editorial",
        seo: { title: "Swallow" },
        sections: [
          {
            sectionId: "sec_ed",
            role: "editorial",
            slot: "main",
            componentType: "archway.mdx_section@1",
            props: {},
            blocks: [
              {
                blockId: "blk_open",
                role: "editorial",
                componentType: "archway.mdx_raw@1",
                props: { text: openFrag },
              },
              {
                blockId: "blk_legal",
                role: "editorial",
                componentType: "archway.mdx_paragraph@1",
                lock: { mode: "locked" },
                props: { text: "Mandatory legal disclosure" },
              },
              {
                blockId: "blk_close",
                role: "editorial",
                componentType: "archway.mdx_raw@1",
                props: { text: closeFrag },
              },
            ],
          },
        ],
      };
      const swallowIssues = validateEditorialMdxRepresentability(swallowPage);
      expect(
        swallowIssues.some(
          (i) => i.code === "unrepresentable_in_mdx" && i.nodeIds.includes("blk_open"),
        ),
        `swallow pair ${openFrag} .. ${closeFrag}`,
      ).toBe(true);
    }

    // Container text comment-swallowing pairs (including code-span/backslash/regex/ESM/fence/escape/JSX-expr vectors) are rejected.
    for (const badContainerText of [
      "Hello\n\n{/*",
      "`\n\n{/*\n\n`",
      '<div a="\\">\n\n{/* ">x</div>',
      "{/`/}\n\n{/* `}",
      "Hello\n\nexport const x = 1 /*",
      "# `\n{/*`",
      "- a\n  ```\n{/*\n  ```",
      "a `\n```\nb `",
      "<div hidden>\n\n\\</div>",
      "{<a>`</a>}\n\n{/*`}",
      "<!-- hidden -->",
      "~~~\nx\n~~~\u00a0",
      "~~~\n   ~~~\n{/*\n~~~",
      "<div hidden>\n\n>~~~\n></div>",
      "{//\u2028/*\n}",
      "\r~~~\n{/*",
      "<div hidden>\n\n[x](</div>)",
      '<div hidden>\n\n[x](/u ")</div>")',
      "<div hidden>\n\n[x]: </div>",
      '<div hidden>\n\n[x]:\n/u\n"</div>"',
      '<div hidden>\n\n[x\ny]: /u "</div>"',
      '<div hidden>\n\n[a\\]b]: /u "</div>"',
      "<div hidden>\n\n[a </div>\nb]: /u",
      '<é a="',
      "<div hidden>\n\n<i\n/>[x](</div>)",
      "<\u00a0div hidden>",
      "<\ufeffdiv hidden>",
      "<div hidden>\n\n[^1]: ~~~\n\n \t</div>",
      "<div hidden>\n\n| ` | ` </div> ` | ` |\n|---|---|---|",
      "<div hidden>\n\nwww.example.com/` ` </div> ` `",
      "[x](javascript&#58;alert(1))",
      "[x](javascript\\:alert(1))",
      '<a href="javascript&#58;alert(1)">click</a>',
      '<a href="javascript&#x000000000003a;alert(1)">click</a>',
      '<a href="javascript&#0000000000058;alert(1)">click</a>',
      "Intro\n\n[t]: https://evil.example",
      "[t]: javascript&#58;alert(1)\n\n[click][t]",
      "<div hidden>\n\nwww.example.com/\\<div></div>",
      'www.example.com/\\<a href="javascript&#58;alert(1)">x www.example.com/\\</a>',
      "| ` | {process.env.DATABASE_URL} | ` |\n|---|---|---|",
      "www.example.com/` {process.env.DATABASE_URL} `",
      '\ufeffimport fs from "node:fs"',
      '<iframe srcDoc="&lt;script&gt;alert(document.domain)&lt;/script&gt;"></iframe>',
      '<svg><a><animate attributeName="href" values="#;javascript&#58;alert(1)" /><text y="20">x</text></a></svg>',
      '<CustomAnim values="#;javascript&#58;alert(1)" />',
      "<plaintext></plaintext>",
      "<a href=javascript&#58;alert(1)>click</a>",
    ]) {
      const containerVecPage: ArchwayPageDocumentV1 = {
        schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
        pageKey: "container-vec-swallow",
        slug: "/blog/container-vec-swallow",
        pageKind: "editorial",
        seo: { title: "Container Vector" },
        sections: [
          {
            sectionId: "sec_tldr_vec",
            role: "editorial",
            slot: "main",
            componentType: "archway.mdx_tldr_box@1",
            props: { title: "Summary", text: badContainerText },
          },
        ],
      };
      expect(
        validateEditorialMdxRepresentability(containerVecPage).some(
          (i) => i.code === "unrepresentable_in_mdx",
        ),
        badContainerText,
      ).toBe(true);
    }

    // Container text comment-swallowing pair around a locked block is rejected.
    const containerSwallowPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "container-swallow",
      slug: "/blog/container-swallow",
      pageKind: "editorial",
      seo: { title: "Container Swallow" },
      sections: [
        {
          sectionId: "sec_tldr_1",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_tldr_box@1",
          props: { title: "Summary", text: "Hello\n\n{/*" },
        },
        {
          sectionId: "sec_legal",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_paragraph@1",
          lock: { mode: "locked" },
          props: { text: "Required disclosure" },
        },
        {
          sectionId: "sec_tldr_2",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_tldr_box@1",
          props: { title: "Summary 2", text: "*/}\n\nWorld" },
        },
      ],
    };
    expect(
      validateEditorialMdxRepresentability(containerSwallowPage).filter(
        (i) => i.code === "unrepresentable_in_mdx",
      ).length,
    ).toBeGreaterThanOrEqual(2);

    // Section-level archway.mdx_raw@1 runs the same breakout & self-contained fragment guards.
    for (const secRawPayload of ["<FAQ/><Evil/>", "<TLDRBox>unclosed", "{/*"]) {
      const secRawPage: ArchwayPageDocumentV1 = {
        schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
        pageKey: "sec-raw",
        slug: "/blog/sec-raw",
        pageKind: "editorial",
        seo: { title: "Section Raw" },
        sections: [
          {
            sectionId: "sec_raw",
            role: "editorial",
            slot: "main",
            componentType: "archway.mdx_raw@1",
            props: { text: secRawPayload },
          },
        ],
      };
      expect(
        validateEditorialMdxRepresentability(secRawPage).some(
          (i) => i.code === "unrepresentable_in_mdx",
        ),
        secRawPayload,
      ).toBe(true);
    }

    // Valid titled container with a single callout or image child passes representability.
    const titledContainerSingleChild: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "titled-container-single",
      slug: "/blog/titled-container-single",
      pageKind: "editorial",
      seo: { title: "Titled Container" },
      sections: [
        {
          sectionId: "sec_ed",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_steps",
              role: "editorial",
              componentType: "archway.mdx_numbered_steps@1",
              props: { title: "How to install" },
              mdxBody: [
                {
                  kind: "callout",
                  calloutType: "tip",
                  title: "Pro tip",
                  inline: [{ text: "Keep backups" }],
                },
              ],
            },
            {
              blockId: "blk_tldr_img",
              role: "editorial",
              componentType: "archway.mdx_tldr_box@1",
              props: { title: "Overview" },
              mdxBody: [
                {
                  kind: "image",
                  src: "https://cdn.example.com/diagram.png",
                  alt: "Architecture diagram",
                  title: "Diagram tooltip",
                },
              ],
            },
          ],
        },
      ],
    };
    expect(validateEditorialMdxRepresentability(titledContainerSingleChild)).toEqual([]);

    // Legitimate self-contained fenced block and normal Markdown link pass representability,
    // and optional caller validateMdxFragment hook can enforce host parser rules.
    const validRawFencesAndLinks: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "valid-raw-mdx",
      slug: "/blog/valid-raw-mdx",
      pageKind: "editorial",
      seo: { title: "Valid Raw MDX" },
      sections: [
        {
          sectionId: "sec_ed",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_fence",
              role: "editorial",
              componentType: "archway.mdx_raw@1",
              props: { text: "```ts\nconst ok = { a: 1 };\n```" },
            },
            {
              blockId: "blk_link",
              role: "editorial",
              componentType: "archway.mdx_tldr_box@1",
              props: {
                title: "What's included",
                text: 'See [Archway docs](https://archwayai.com/docs "Guide") and `inline` code.\n\n> Plain blockquote text.',
              },
            },
          ],
        },
      ],
    };
    expect(validateEditorialMdxRepresentability(validRawFencesAndLinks)).toEqual([]);
    expect(
      validateEditorialMdxRepresentability(validRawFencesAndLinks, {
        validateMdxFragment: () => ({ ok: false, message: "custom parser rejected" }),
      }).some((i) => i.code === "unrepresentable_in_mdx"),
    ).toBe(true);
    expect(
      validateEditorialMdxRepresentability(validRawFencesAndLinks, {
        validateMdxFragment: () => {
          throw new SyntaxError("unexpected EOF in host MDX parser");
        },
      }).some(
        (i) =>
          i.code === "unrepresentable_in_mdx" &&
          i.message.includes("unexpected EOF in host MDX parser"),
      ),
    ).toBe(true);
    expect(
      validateEditorialMdxRepresentability(validRawFencesAndLinks, {
        validateMdxFragment: (() => undefined) as unknown as () => boolean,
      }).some((i) => i.code === "unrepresentable_in_mdx"),
    ).toBe(true);

    // Container single-item mdxBody rejects conflicting props.text / props.body across all 12 structured kinds.
    const singleContainerKinds: readonly ArchwayMdxVBlock[] = [
      { kind: "heading", level: 2, inline: [{ text: "Real heading" }] },
      { kind: "paragraph", inline: [{ text: "Real paragraph" }] },
      { kind: "bulletItem", inline: [{ text: "No refunds" }] },
      { kind: "numberedItem", inline: [{ text: "Step one" }] },
      { kind: "quote", inline: [{ text: "Quoted text" }] },
      { kind: "code", language: "ts", text: "const x = 1;" },
      { kind: "image", src: "https://cdn.example.com/a.png", alt: "Alt" },
      { kind: "divider" },
      { kind: "callout", calloutType: "info", title: "Note", inline: [{ text: "Real callout" }] },
      { kind: "pullquote", author: "Author", inline: [{ text: "Real pullquote" }] },
      {
        kind: "figure",
        src: "https://cdn.example.com/b.png",
        alt: "Fig",
        caption: "Cap",
        width: "640",
        height: "480",
      },
      { kind: "video", url: "https://cdn.example.com/demo.mp4" },
    ];
    for (const item of singleContainerKinds) {
      for (const propKey of ["text", "body"] as const) {
        const conflictPage: ArchwayPageDocumentV1 = {
          schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
          pageKey: "container-single-conflict",
          slug: "/blog/container-single-conflict",
          pageKind: "editorial",
          seo: { title: "Container Single Conflict" },
          sections: [
            {
              sectionId: "sec_ed",
              role: "editorial",
              slot: "main",
              componentType: "archway.mdx_section@1",
              props: {},
              blocks: [
                {
                  blockId: "blk_tldr_conflict",
                  role: "editorial",
                  componentType: "archway.mdx_tldr_box@1",
                  props: { [propKey]: "Conflicting summary" },
                  mdxBody: [item],
                },
              ],
            },
          ],
        };
        const conflictIssues = validateEditorialMdxRepresentability(conflictPage);
        expect(
          conflictIssues.some(
            (i) =>
              i.code === "unrepresentable_in_mdx" &&
              i.path === `page.sections[0].blocks[0].props.${propKey}`,
          ),
          `container ${item.kind} vs props.${propKey}`,
        ).toBe(true);
      }
    }

    // Section-level archway.mdx_divider@1 in a multi-section editorial document passes representability.
    const multiSecDivider: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "multi-sec-divider",
      slug: "/blog/multi-sec-divider",
      pageKind: "editorial",
      seo: { title: "Divider Doc" },
      sections: [
        {
          sectionId: "sec_1",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_p1",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "Intro" },
            },
          ],
        },
        {
          sectionId: "sec_div",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_divider@1",
          props: {},
        },
      ],
    };
    expect(validateEditorialMdxRepresentability(multiSecDivider)).toEqual([]);

    // Non-html email blocks (e.g. columns with nested cells[].html) require valid htmlCleanHash.
    const uncleanedColumnsEmail: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      isMarketing: false,
      subject: "Columns Uncleaned",
      sections: [
        {
          sectionId: "sec_cols",
          blocks: [
            {
              blockId: "blk_cols",
              type: "columns",
              content: {
                cells: [{ html: "<p>Unsanitized cell HTML</p>" }],
              },
            },
          ],
        },
      ],
    };
    const colsLint = lintEmailDocument(uncleanedColumnsEmail);
    expect(colsLint.ok).toBe(false);
    expect(
      colsLint.issues.some(
        (i) => i.code === "uncleaned_html_block" && i.nodeIds.includes("blk_cols"),
      ),
    ).toBe(true);
    const cleanedColumnsEmail = sanitizeEmailDocumentHtmlBlocks(uncleanedColumnsEmail, (raw) => ({
      cleanHtml: raw,
    }));
    expect(lintEmailDocument(cleanedColumnsEmail).ok).toBe(true);
  });
});

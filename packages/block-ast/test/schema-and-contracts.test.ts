import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { canonicalJsonStringify, sha256CanonicalJson } from "../src/index.ts";
import {
  BRAND_KIT_SCHEMA_VERSION,
  COMPONENT_MANIFEST_SCHEMA_VERSION,
  DEFAULT_BRAND_KIT,
  DEFAULT_COPY_EDITABLE_PROPS,
  DEFAULT_EMAIL_DOCUMENT_THEME,
  EMAIL_BLOCK_TYPES,
  EMAIL_DOCUMENT_SCHEMA_VERSION,
  MANIFEST_SAFE_METADATA_KEYS,
  PAGE_DOCUMENT_SCHEMA_VERSION,
  THEME_ADAPTERS,
  brandKitCssVars,
  brandKitToEmailDocumentTheme,
  buildStarterComponentManifest,
  createArchwayCommerceStarterManifest,
  createCampaignsEmailStarterManifest,
  createContentMdxStarterManifest,
  createShopifyOs2StarterManifest,
  hasHtmlTagEventHandlerLinear,
  isHexColor,
  isPreWrappedJsxTag,
  isSafeEditorialUrl,
  isSafeMailtoUrl,
  isSafePublicHttpsUrl,
  isSafeUrl,
  isVisualStylePropKey,
  scanForSecretsOrPii,
  scanStringForThreats,
  validateBrandKit,
  validateComponentManifest,
  validateEmailBlockStyle,
  validateEmailDocument,
  validateEmailSectionLayout,
  validateNodeAgainstManifestEntry,
  validatePageDocument,
  validatePropValueAgainstSchema,
  validateShowIfPredicate,
  type ArchwayEmailDocumentV1,
  type ArchwayPageDocumentV1,
  type ValidationIssue,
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
    const syntheticShopifyToken = ["shpat", "_1234567890abcdef1234567890"].join("");
    const findings = scanForSecretsOrPii(
      {
        safe: { $secretRef: "doppler://prod/API_KEY" },
        leakedShopify: syntheticShopifyToken,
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

  it("enforces copy allowlists, clean-room PEM scanning, safe metadata keys, punycode TLDs, editorial URLs, rawMdx, email extensions, and starter manifests", () => {
    // Default copy allowlist excludes commerce offerSlotKey and includes editorial author.
    expect(DEFAULT_COPY_EDITABLE_PROPS).not.toContain("offerSlotKey");
    expect(DEFAULT_COPY_EDITABLE_PROPS).toContain("author");

    // Dynamic PEM private key detection without literal PEM headers in source.
    const dynamicPem = ["-----BEG", "IN RSA PRIV", "ATE KEY-----"].join("");
    const pemFindings = scanForSecretsOrPii({ note: dynamicPem });
    expect(pemFindings.some((f) => f.kind === "secret" && f.label === "PEM private key")).toBe(
      true,
    );
    const schemaSource = readFileSync(new URL("../src/schema.ts", import.meta.url), "utf8");
    const lintSource = readFileSync(new URL("../src/lint.ts", import.meta.url), "utf8");
    const literalPemRe = new RegExp(["BEG", "IN .*PRIV", "ATE KEY"].join(""));
    expect(literalPemRe.test(schemaSource)).toBe(false);
    expect(literalPemRe.test(lintSource)).toBe(false);

    // Safe manifest metadata keys allowlist tokenOverridesAllowed in secret scans.
    expect(MANIFEST_SAFE_METADATA_KEYS).toEqual(["tokenOverridesAllowed"]);
    const os2 = createShopifyOs2StarterManifest({ shopId: "shop_meta" });
    expect(scanForSecretsOrPii(os2)).toEqual([]);

    // All 18 canonical email block types, section.layout, block.column, block.style, and extended documentTheme.
    expect(EMAIL_BLOCK_TYPES).toHaveLength(18);
    expect(EMAIL_BLOCK_TYPES).toContain("product_feed");
    expect(EMAIL_BLOCK_TYPES).toContain("dynamic_coupon");
    expect(EMAIL_BLOCK_TYPES).toContain("universal_ref");

    const bridgedTheme = brandKitToEmailDocumentTheme(DEFAULT_BRAND_KIT);
    expect(bridgedTheme.surfaceColor).toBe(DEFAULT_EMAIL_DOCUMENT_THEME.surfaceColor);
    expect(bridgedTheme.buttonRadiusPx).toBe(DEFAULT_BRAND_KIT.shape.radiusButtonPx);
    expect(bridgedTheme.headingFontFamily).toBe(DEFAULT_BRAND_KIT.typography.displayFont);
    expect(bridgedTheme.darkMode?.backgroundColor).toBe("#111827");

    const richEmail: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      isMarketing: true,
      subject: "VIP Drop",
      documentTheme: bridgedTheme,
      sections: [
        {
          sectionId: "sec_grid",
          layout: {
            columns: 2,
            columnWidths: ["50%", "50%"],
            stackOnMobile: true,
            backgroundColor: "#ffffff",
            paddingTopPx: 16,
          },
          blocks: [
            {
              blockId: "blk_feed",
              type: "product_feed",
              column: 0,
              style: { backgroundColor: "#f8fafc", padding: "12px", textAlign: "left" },
              content: { heading: "Best Sellers" },
            },
            {
              blockId: "blk_dyn",
              type: "dynamic_coupon",
              column: 1,
              content: { couponRuleId: "rule_vip", text: "{{ unsubscribe_url }}" },
            },
            {
              blockId: "blk_univ",
              type: "universal_ref",
              universalRef: { sharedId: "univ_footer", versionId: "v1" },
            },
          ],
        },
      ],
    };
    expect(validateEmailDocument(richEmail).ok).toBe(true);

    // Unsafe CSS in layout/style and out-of-range column fail closed
    const badLayoutEmail = {
      ...richEmail,
      sections: [
        {
          ...richEmail.sections[0]!,
          layout: { backgroundColor: "red;background:url(evil)" },
          blocks: [
            {
              ...richEmail.sections[0]!.blocks[0]!,
              column: 99,
              style: { background: "url(https://evil.example)" },
            },
          ],
        },
      ],
    };
    expect(validateEmailDocument(badLayoutEmail).ok).toBe(false);

    // Punycode TLDs accepted in isSafePublicHttpsUrl (including inner hyphens).
    expect(isSafePublicHttpsUrl("https://example.xn--p1ai/shop")).toBe(true);
    expect(isSafePublicHttpsUrl("https://xn--bcher-kva.xn--fiqs8s/items")).toBe(true);
    expect(isSafePublicHttpsUrl("https://example.xn--vermgensberatung-pwb/shop")).toBe(true);
    expect(isSafePublicHttpsUrl("https://example.xn--a/bad")).toBe(false);
    expect(isSafePublicHttpsUrl("https://example.xn---bad/bad")).toBe(false);
    expect(isSafePublicHttpsUrl("https://example.xn--bad-/bad")).toBe(false);

    // rawMdx VBlock and editorial URL policy (#anchor, mailto:, tel:).
    expect(isSafeEditorialUrl("#overview")).toBe(true);
    expect(isSafeEditorialUrl("mailto:editor@example.com?subject=Hello")).toBe(true);
    expect(isSafeEditorialUrl("tel:+1-555-010-9999")).toBe(true);
    expect(isSafeEditorialUrl("javascript:alert(1)")).toBe(false);
    expect(isSafeEditorialUrl("vbscript:msgbox(1)")).toBe(false);
    expect(isSafeEditorialUrl("data:text/html,<script>alert(1)</script>")).toBe(false);
    expect(isSafeEditorialUrl("https://127.0.0.1/private")).toBe(false);
    expect(isSafeEditorialUrl("mailto:admin@localhost")).toBe(false);
    expect(isSafeUrl("#overview", "strict")).toBe(false);
    expect(isSafeUrl("#overview", "editorial")).toBe(true);

    const editorialPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "buying-guide",
      slug: "/guides/buying-guide",
      pageKind: "editorial",
      seo: { title: "Buying Guide" },
      sections: [
        {
          sectionId: "sec_article",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_p",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "Jump to overview" },
              mdxBody: [
                {
                  kind: "paragraph",
                  inline: [
                    { text: "Overview", href: "#overview" },
                    { text: "Email", href: "mailto:help@example.com" },
                    { text: "Call", href: "tel:+15550109999" },
                  ],
                },
              ],
            },
            {
              blockId: "blk_raw",
              role: "editorial",
              componentType: "archway.mdx_raw@1",
              props: { text: "<TLDRBox>Fast summary</TLDRBox>" },
              mdxBody: [{ kind: "rawMdx", text: "<TLDRBox>Fast summary</TLDRBox>" }],
            },
          ],
        },
      ],
    };
    expect(validatePageDocument(editorialPage, "page", { urlPolicy: "strict" }).ok).toBe(false);
    expect(validatePageDocument(editorialPage, "page", { urlPolicy: "editorial" }).ok).toBe(true);

    // Content MDX adapter, mdxComponentName, canonical starter IDs, and Shopify block targets.
    expect(THEME_ADAPTERS).toContain("archway_content_mdx");
    const contentManifest = createContentMdxStarterManifest({ shopId: "shop_content" });
    expect(validateComponentManifest(contentManifest).ok).toBe(true);
    expect(
      contentManifest.components.every(
        (c) => typeof c.rendererTarget.mdxComponentName === "string",
      ),
    ).toBe(true);

    const commerceManifest = buildStarterComponentManifest("archway_commerce_react", {
      shopId: "shop_conv",
    });
    expect(validateComponentManifest(commerceManifest).ok).toBe(true);
    const ids = new Set(commerceManifest.components.map((c) => c.componentType));
    for (const expectedId of [
      "archway.bundle_builder@1",
      "archway.offer_bundle@1",
      "archway.footer@1",
      "archway.footer_legal@1",
      "layout.grid@1",
      "layout.split@1",
      "ui.card@1",
      "ui.badge@1",
    ]) {
      expect(ids.has(expectedId), expectedId).toBe(true);
    }

    const headEmbedManifest = {
      ...os2,
      components: [
        ...os2.components,
        {
          componentType: "archway.smart_cart@1",
          tier: 1 as const,
          roles: ["custom" as const],
          allowedSlots: ["head"],
          variants: ["default"],
          propsSchema: {
            type: "object" as const,
            additionalProperties: false as const,
            properties: {},
          },
          tokenOverridesAllowed: [] as const,
          rendererTarget: { shopifyBlockHandle: "smart_cart", shopifyBlockTarget: "head" as const },
        },
      ],
    };
    expect(validateComponentManifest(headEmbedManifest).ok).toBe(true);
  });

  it("blocks email CSS/attribute injection, hardens mailto/XSS/JSX/ReDoS/manifest schemas, and populates content starter manifest", () => {
    // Email block styles and section layouts reject key and CSS value injection.
    expect(
      validateEmailBlockStyle({
        backgroundColor: "#f8fafc",
        padding: "12px 16px",
        border: "1px solid #e5e7eb",
        boxShadow: "0 2px 8px rgba(0, 0, 0, 0.1)",
        fontFamily: "Inter, system-ui, sans-serif",
      }).ok,
    ).toBe(true);

    for (const badStyle of [
      { "color:red;background:url(//evil.example)": true },
      { "padding-top": "12px" },
      { padding: '12px" data-x="' },
      { padding: "12px' onclick='x" },
      { background: "\\75rl(//evil.example)" },
      { padding: "{{ unsubscribe_url }}" },
      { padding: "{% include 'x' %}" },
      { background: "url(https://evil.example/a.png)" },
      { width: "expression(alert(1))" },
      { color: "var(--evil)" },
      { fontFamily: 'Inter" autofocus "' },
      { margin: "12px; color: red" },
      { padding: "@import foo" },
    ]) {
      expect(validateEmailBlockStyle(badStyle).ok, JSON.stringify(badStyle)).toBe(false);
    }

    for (const badLayout of [
      { "color:red;background:url(//evil.example)": true },
      { padding: '12px" data-x="' },
      { background: "\\75rl(//evil.example)" },
      { padding: "{{ evil }}" },
      { fontFamily: 'Inter" autofocus "' },
      { columnWidths: ["50%", '50%" onclick="x'] },
    ]) {
      expect(validateEmailSectionLayout(badLayout).ok, JSON.stringify(badLayout)).toBe(false);
    }

    // Content starter manifest includes quote, image, figure, video, and divider components.
    const contentManifest = createContentMdxStarterManifest({ shopId: "shop_full_mdx" });
    expect(validateComponentManifest(contentManifest).ok).toBe(true);
    const contentTypes = new Set(contentManifest.components.map((c) => c.componentType));
    for (const expectedType of [
      "archway.mdx_quote@1",
      "archway.mdx_image@1",
      "archway.mdx_figure@1",
      "archway.mdx_video@1",
      "archway.mdx_divider@1",
    ]) {
      expect(contentTypes.has(expectedType), expectedType).toBe(true);
    }

    // validatePropValueAgainstSchema skips regex execution when maxLength fails.
    const patternErrors: ValidationIssue[] = [];
    const t0 = Date.now();
    validatePropValueAgainstSchema(
      `${"a".repeat(50)}!`,
      { type: "string", maxLength: 10, pattern: "^(a+)+$" },
      "props.code",
      patternErrors,
    );
    expect(Date.now() - t0).toBeLessThan(2000);
    expect(patternErrors.map((e) => e.code)).toEqual(["prop_max_length"]);

    // Nested object schema with additionalProperties: false and no properties rejects all keys.
    const strictEmptyObjErrors: ValidationIssue[] = [];
    validatePropValueAgainstSchema(
      { stray: 1 },
      { type: "object", additionalProperties: false },
      "props.meta",
      strictEmptyObjErrors,
    );
    expect(strictEmptyObjErrors.map((e) => e.code)).toEqual(["unknown_prop"]);

    // isVisualStylePropKey covers visual/CSS property families across camelCase, snake_case, and kebab-case
    // without falsely flagging copy, content, or commerce keys.
    for (const visualKey of [
      "ratio",
      "calloutType",
      "ordered",
      "level",
      "paddingTop",
      "marginBottom",
      "boxShadow",
      "backgroundImage",
      "borderRadius",
      "border_radius",
      "border-top-width",
      "fontSize",
      "lineHeight",
      "letterSpacing",
      "textAlign",
      "minWidth",
      "maxHeight",
      "zIndex",
      "flexDirection",
      "gridTemplateColumns",
      "columnCount",
      "opacity",
      "inlineStyle",
      "inlineCode",
      "bgOpacity",
      "cardGradient",
      "buttonVariant",
      "mobileColumns",
      "imagePosition",
      "cardLayout",
      "bodyHtml",
      "accentColor2",
      "gridCols",
      "textDirection",
      "headingScale",
      "cardDisplay",
      "headingFontFamily",
      "sectionPaddingTop",
      "sectionPaddingTopPx",
      "buttonColorHover",
      "buttonClassName",
      "wrapperClassName",
      "colors",
      "shadows",
      "fonts",
      "isBold",
      "headlineItalic",
      "objectFit",
      "bgcolor",
      "lineClamp",
    ]) {
      expect(isVisualStylePropKey(visualKey), `expected visual: ${visualKey}`).toBe(true);
    }
    for (const contentKey of [
      "headline",
      "subheadline",
      "title",
      "body",
      "text",
      "label",
      "ctaLabel",
      "ctaHref",
      "alt",
      "imageAlt",
      "caption",
      "author",
      "summary",
      "description",
      "badge",
      "eyebrow",
      "items",
      "links",
      "href",
      "url",
      "src",
      "imageUrl",
      "offerSlotKey",
      "feedKey",
      "poolId",
      "fallbackCode",
      "code",
    ]) {
      expect(isVisualStylePropKey(contentKey), `expected non-visual: ${contentKey}`).toBe(false);
    }

    // hasHtmlTagEventHandlerLinear catches quoted `>`, unclosed-quote browser payloads, and stays linear.
    expect(hasHtmlTagEventHandlerLinear('<video title=">" oncanplay="alert(1)">')).toBe(true);
    expect(hasHtmlTagEventHandlerLinear("<video title='>' oncanplay=alert(1)>")).toBe(true);
    expect(hasHtmlTagEventHandlerLinear('<img alt=">"oncanplay=1>')).toBe(true);
    for (const unclosedQuotePayload of [
      '1 < 2 ="<svg><animate onbegin=alert(1) attributeName=x dur=1s>',
      '<a ="><svg><animate onbegin=alert(1) attributeName=x dur=1s>',
    ]) {
      expect(hasHtmlTagEventHandlerLinear(unclosedQuotePayload), unclosedQuotePayload).toBe(true);
      expect(
        scanStringForThreats(unclosedQuotePayload).some((f) => f.kind === "xss"),
        unclosedQuotePayload,
      ).toBe(true);
    }
    expect(hasHtmlTagEventHandlerLinear("5 < 10 and 10 > 5, nothing to see")).toBe(false);
    expect(hasHtmlTagEventHandlerLinear("Click on=value")).toBe(false);

    // isSafeMailtoUrl validates full query string after second `?` and blocks CRLF and bcc=.
    expect(isSafeMailtoUrl("mailto:help@example.com?subject=Hello&body=Thanks")).toBe(true);
    expect(isSafeMailtoUrl("mailto:help@example.com?subject=hi?javascript:alert(1)")).toBe(false);
    expect(isSafeMailtoUrl("mailto:help@example.com?subject=hi%0d%0abcc:evil@example.com")).toBe(
      false,
    );
    expect(isSafeMailtoUrl("mailto:help@example.com?subject=hi%0aBcc:evil@example.com")).toBe(
      false,
    );
    expect(isSafeMailtoUrl("mailto:help@example.com?bcc=evil@example.com")).toBe(false);
    expect(isSafeMailtoUrl("mailto:help@example.com?%62cc=evil@example.com")).toBe(false);

    // isPreWrappedJsxTag catches JSX tags, fragments, expressions, and MDX module statements in linear time.
    expect(isPreWrappedJsxTag("<TLDRBox{...x}>")).toBe(true);
    expect(isPreWrappedJsxTag('<div className="x">hi</div>')).toBe(true);
    expect(isPreWrappedJsxTag("<>fragment</>")).toBe(true);
    const tNewlines = Date.now();
    expect(isPreWrappedJsxTag("\n".repeat(200_000))).toBe(false);
    expect(Date.now() - tNewlines).toBeLessThan(2000);
    expect(isPreWrappedJsxTag("{alert(1)}")).toBe(true);
    expect(isPreWrappedJsxTag("prefix {expr} suffix")).toBe(true);
    expect(isPreWrappedJsxTag('import x from "https://evil.example"')).toBe(true);
    expect(isPreWrappedJsxTag("export const secret = 1")).toBe(true);
    expect(isPreWrappedJsxTag("intro\n  import 'https://evil.example'")).toBe(true);
    expect(isPreWrappedJsxTag("plain editorial markdown copy")).toBe(false);
    expect(isPreWrappedJsxTag("Important note: we export goods worldwide.")).toBe(false);

    // rendererTarget JSON schema requires a concrete target (shopifyBlockTarget alone fails).
    const manifestSchema = JSON.parse(
      readFileSync(
        new URL("../contracts/archway-component-manifest-v1.schema.json", import.meta.url),
        "utf8",
      ),
    ) as {
      $defs: {
        componentManifestEntry: {
          properties: { rendererTarget: { anyOf?: Array<{ required: string[] }> } };
        };
      };
    };
    const anyOfReqs =
      manifestSchema.$defs.componentManifestEntry.properties.rendererTarget.anyOf?.flatMap(
        (x) => x.required,
      ) ?? [];
    expect(anyOfReqs).toEqual([
      "shopifySectionType",
      "shopifyBlockHandle",
      "reactExportName",
      "mdxComponentName",
      "emailBlockType",
    ]);
    expect(anyOfReqs).not.toContain("shopifyBlockTarget");

    // Patch contract schema constrains update_block.column to integer 0..11, safeKey, or null.
    const patchSchema = JSON.parse(
      readFileSync(
        new URL("../contracts/archway-ast-patch-v1.schema.json", import.meta.url),
        "utf8",
      ),
    ) as {
      $defs: {
        astPatchOp: {
          oneOf: Array<{
            properties: {
              op?: { const?: string };
              column?: { oneOf?: Array<Record<string, unknown>> };
            };
          }>;
        };
      };
    };
    const updateBlockDef = patchSchema.$defs.astPatchOp.oneOf.find(
      (d) => d.properties.op?.const === "update_block",
    );
    expect(updateBlockDef?.properties.column?.oneOf).toEqual([
      { type: "integer", minimum: 0, maximum: 11 },
      { $ref: "#/$defs/safeKey" },
      { type: "null" },
    ]);

    const os2 = createShopifyOs2StarterManifest({ shopId: "shop_rt" });
    const targetOnlyManifest = {
      ...os2,
      components: [
        {
          ...os2.components[0]!,
          rendererTarget: { shopifyBlockTarget: "section" as const },
        },
      ],
    };
    expect(validateComponentManifest(targetOnlyManifest).ok).toBe(false);

    // Starter button components enforce WCAG AA 4.5:1 contrast.
    const uiButton = os2.components.find((c) => c.componentType === "ui.button@1");
    expect(uiButton?.constraints?.minContrastRatio).toBe(4.5);
    const emailManifest = createCampaignsEmailStarterManifest({ shopId: "shop_em" });
    const emailButton = emailManifest.components.find(
      (c) => c.componentType === "email.cta_button@1",
    );
    expect(emailButton?.constraints?.minContrastRatio).toBe(4.5);

    // validateNodeAgainstManifestEntry checks experiment variants for unsafe URLs and swapped components.
    const heroEntry = os2.components.find((c) => c.componentType === "archway.hero_split@1")!;
    const unsafeVariantUrlCheck = validateNodeAgainstManifestEntry(
      {
        sectionId: "sec_hero",
        role: "hero",
        slot: "above_fold",
        componentType: "archway.hero_split@1",
        experimentKey: "exp_url",
        props: { headline: "Safe" },
        variants: [
          {
            variantKey: "v_bad_url",
            propsPatch: { ctaHref: "javascript:alert(1)" },
          },
        ],
      },
      heroEntry,
    );
    expect(unsafeVariantUrlCheck.ok).toBe(false);
    if (!unsafeVariantUrlCheck.ok) {
      expect(unsafeVariantUrlCheck.errors.some((e) => e.code === "unsafe_url")).toBe(true);
    }

    const swappedVariantCheck = validateNodeAgainstManifestEntry(
      {
        sectionId: "sec_hero",
        role: "hero",
        slot: "above_fold",
        componentType: "archway.hero_split@1",
        experimentKey: "exp_swap",
        props: { headline: "Safe" },
        variants: [
          {
            variantKey: "v_footer",
            componentType: "archway.footer_legal@1",
            propsPatch: { copyright: "2026" },
          },
        ],
      },
      heroEntry,
      { manifest: os2 },
    );
    expect(swappedVariantCheck.ok).toBe(false);
    if (!swappedVariantCheck.ok) {
      const codes = new Set(swappedVariantCheck.errors.map((e) => e.code));
      expect(codes.has("disallowed_role")).toBe(true);
      expect(codes.has("disallowed_slot")).toBe(true);
    }
  });
});

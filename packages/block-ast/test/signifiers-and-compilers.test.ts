import { describe, expect, it } from "vitest";
import {
  compileBrandKitCss,
  compileShopifyAppProxyPagePayload,
  compileShopifyAppProxyPayload,
  compileShopifyOs2Template,
  toShopifySettingKey,
  validateNodeAgainstManifestEntry,
} from "../src/compilers.ts";
import {
  DEFAULT_BRAND_KIT,
  PAGE_DOCUMENT_SCHEMA_VERSION,
  createShopifyOs2StarterManifest,
  type ArchwayEmailBlock,
  type ArchwayEmailSection,
  type ArchwayPageBlock,
  type ArchwayPageDocumentV1,
  type ArchwayPageSection,
} from "../src/schema.ts";
import {
  buildSelectModeTarget,
  emailBlockComment,
  emailBlockSignifierComment,
  emailSectionComment,
  emailSectionSignifierComment,
  pageBlockAttributes,
  pageSectionAttributes,
  parseEmailSignifierComment,
  parseSignifierAttributes,
  resolveEffectiveLock,
  sanitizeHtmlCommentToken,
} from "../src/signifiers.ts";

function samplePage(): ArchwayPageDocumentV1 {
  return {
    schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
    pageKey: "holiday-lp",
    slug: "/pages/holiday",
    pageKind: "landing_page",
    seo: { title: "Holiday Bundle", description: "Save 20%" },
    sections: [
      {
        sectionId: "sec_hero",
        role: "hero",
        slot: "above_fold",
        componentType: "archway.hero_split@1",
        variant: "bold",
        props: { headline: "Holiday Sale", ctaLabel: "Shop", ctaHref: "/collections/holiday" },
        styleOverrides: { accent: "#0f766e", accentFg: "#ffffff", radiusCardPx: 16 },
        lock: { mode: "style_locked", reason: "Brand palette pinned" },
        blocks: [
          {
            blockId: "blk_cta",
            role: "cta_banner",
            componentType: "ui.button@1",
            props: { label: "Claim bundle", href: "/collections/holiday" },
            offerSlotKey: "slot_holiday",
            lock: { mode: "copy_only", editableProps: ["label"] },
          },
        ],
      },
      {
        sectionId: "sec_footer",
        role: "footer",
        slot: "footer",
        componentType: "archway.footer_legal@1",
        props: { copyright: "2026 Archway" },
        lock: { mode: "locked", reason: "Legal" },
      },
    ],
  };
}

describe("DOM/email signifiers, Select Mode targets, and target compilers", () => {
  it("emits and round-trip parses page section & block signifier attributes safely", () => {
    const page = samplePage();
    const sec = page.sections[0]!;
    const blk = sec.blocks![0]!;

    const secAttrs = pageSectionAttributes(page, sec, 7);
    expect(secAttrs).toEqual({
      "data-archway-page": "holiday-lp",
      "data-archway-page-rev": "7",
      "data-archway-section": "sec_hero",
      "data-archway-role": "hero",
      "data-archway-component": "archway.hero_split@1",
      "data-archway-variant": "bold",
      "data-archway-lock": "style_locked",
    });
    expect(parseSignifierAttributes(secAttrs)).toEqual({
      kind: "section",
      pageKey: "holiday-lp",
      pageRevision: 7,
      sectionId: "sec_hero",
      role: "hero",
      componentType: "archway.hero_split@1",
      variant: "bold",
      lockMode: "style_locked",
    });

    const blkAttrs = pageBlockAttributes(blk);
    expect(blkAttrs["data-archway-slot"]).toBe("slot_holiday");
    expect(parseSignifierAttributes(blkAttrs)).toEqual({
      kind: "block",
      blockId: "blk_cta",
      role: "cta_banner",
      componentType: "ui.button@1",
      slot: "slot_holiday",
      lockMode: "copy_only",
    });
    expect(parseSignifierAttributes({})).toBeNull();
  });

  it("emits and round-trip parses email signifier comments, exports aliases, and prevents comment breakout and Liquid delimiter reassembly in linear time", () => {
    expect(sanitizeHtmlCommentToken("bad--> <script>")).toBe("bad-_script");
    expect(sanitizeHtmlCommentToken("a---b")).toBe("a-b");
    expect(sanitizeHtmlCommentToken("-<-")).toBe("");
    expect(sanitizeHtmlCommentToken("{<{")).toBe("");
    expect(sanitizeHtmlCommentToken("{%<secret>%}--")).toBe("secret");
    expect(sanitizeHtmlCommentToken("-{{-")).toBe("");
    expect(sanitizeHtmlCommentToken("{\x00{")).toBe("");
    for (const tricky of ["a---b", "-<-", "{<{", "}}>", "{%<%}", "-->--", "-{{-"]) {
      const clean = sanitizeHtmlCommentToken(tricky);
      expect(clean).not.toContain("--");
      expect(clean).not.toContain("<");
      expect(clean).not.toContain(">");
      expect(clean).not.toContain("{{");
      expect(clean).not.toContain("}}");
      expect(clean).not.toContain("{%");
      expect(clean).not.toContain("%}");
      expect(clean.endsWith("-")).toBe(false);
    }

    // Single-pass delimiter stripping stays linear on pathological nested brace inputs.
    const nestedBraces = "{}".repeat(25_000) + "{{" + "}{".repeat(25_000);
    const tStart = Date.now();
    expect(sanitizeHtmlCommentToken(nestedBraces)).toBe("");
    expect(Date.now() - tStart).toBeLessThan(2000);

    expect(emailSectionSignifierComment).toBe(emailSectionComment);
    expect(emailBlockSignifierComment).toBe(emailBlockComment);

    const sec: ArchwayEmailSection = {
      sectionId: "sec_hdr",
      role: "hero",
      componentType: "email.hero_editorial@1",
      lock: { mode: "copy_only" },
      blocks: [{ blockId: "blk_1", type: "split" }],
    };
    const secComment = emailSectionSignifierComment(sec);
    expect(secComment).toBe(
      "<!-- archway:section=sec_hdr role=hero component=email.hero_editorial@1 lock=copy_only -->",
    );
    expect(parseEmailSignifierComment(secComment)).toEqual({
      kind: "section",
      sectionId: "sec_hdr",
      role: "hero",
      componentType: "email.hero_editorial@1",
      lockMode: "copy_only",
    });

    const blk: ArchwayEmailBlock = {
      blockId: "blk_cta",
      type: "button",
      role: "cta_banner",
      componentType: "email.cta_button@1",
      lock: { mode: "locked" },
    };
    const blkComment = emailBlockSignifierComment(blk);
    expect(parseEmailSignifierComment(blkComment)).toEqual({
      kind: "block",
      blockId: "blk_cta",
      type: "button",
      role: "cta_banner",
      componentType: "email.cta_button@1",
      lockMode: "locked",
    });
  });

  it("builds Studio Select Mode targets with orthogonal inherited lock resolution", () => {
    const page = samplePage();
    const sec = page.sections[0]!;
    const blk = sec.blocks![0]!;

    const secTarget = buildSelectModeTarget(page, sec, undefined, 3);
    expect(secTarget).toMatchObject({
      pageKey: "holiday-lp",
      revision: 3,
      targetKind: "section",
      targetId: "sec_hero",
      blockId: null,
      lock: { mode: "style_locked" },
    });

    // style_locked parent + copy_only child keeps non-visual copy key "label"
    const blkTarget = buildSelectModeTarget(page, sec, blk, 3);
    expect(blkTarget).toMatchObject({
      targetKind: "block",
      targetId: "blk_cta",
      sectionId: "sec_hero",
      blockId: "blk_cta",
      lock: { mode: "copy_only", editableProps: ["label"] },
    });

    // style_locked parent + copy_only child listing visual keys (including calloutType, ordered, ratio) strips them orthogonally!
    const visualCopyBlk: ArchwayPageBlock = {
      ...blk,
      lock: {
        mode: "copy_only",
        editableProps: [
          "label",
          "backgroundColor",
          "style",
          "variant",
          "calloutType",
          "ordered",
          "ratio",
        ],
      },
    };
    expect(buildSelectModeTarget(page, sec, visualCopyBlk, 3).lock).toMatchObject({
      mode: "copy_only",
      editableProps: ["label"],
    });

    // Equal-rank copy_only parent + copy_only child intersects editableProps,
    // and keeps editableProps omitted when neither lock specifies an explicit allowlist.
    const intersected = resolveEffectiveLock(
      { mode: "copy_only", editableProps: ["title", "body"] },
      { mode: "copy_only", editableProps: ["body", "caption"] },
    );
    expect(intersected).toEqual({ mode: "copy_only", editableProps: ["body"] });

    const implicitMerged = resolveEffectiveLock(
      { mode: "copy_only", reason: "Section copy" },
      { mode: "copy_only", reason: "Block copy" },
    );
    expect(implicitMerged).toEqual({
      mode: "copy_only",
      reason: "Section copy; Block copy",
    });
    expect(implicitMerged.editableProps).toBeUndefined();

    // Locked parent section overrides unlocked child block.
    const lockedSec: ArchwayPageSection = { ...sec, lock: { mode: "locked", reason: "Frozen" } };
    const unlockedBlk: ArchwayPageBlock = { ...blk, lock: { mode: "unlocked" } };
    expect(buildSelectModeTarget(page, lockedSec, unlockedBlk, 3).lock.mode).toBe("locked");
    expect(
      pageBlockAttributes(
        unlockedBlk,
        undefined,
        resolveEffectiveLock(lockedSec.lock, unlockedBlk.lock),
      )["data-archway-lock"],
    ).toBe("locked");
  });

  it("compiles Brand Kit CSS and rejects unsafe CSS selectors", () => {
    const css = compileBrandKitCss(DEFAULT_BRAND_KIT, '[data-archway-page="holiday-lp"]');
    expect(css).toContain('[data-archway-page="holiday-lp"] {');
    expect(css).toContain("--aw-accent: #1d4ed8;");
    expect(css).toContain("--aw-radius-card: 12px;");
    expect(() => compileBrandKitCss(DEFAULT_BRAND_KIT, "body { color: red }")).toThrow(RangeError);
    expect(() => compileBrandKitCss(DEFAULT_BRAND_KIT, "@import url(evil)")).toThrow(RangeError);
  });

  it("compiles zero-write_themes Shopify App Proxy payloads and real OS 2.0 type:apps templates with fail-closed guards", () => {
    expect(compileShopifyAppProxyPagePayload).toBe(compileShopifyAppProxyPayload);
    expect(toShopifySettingKey("ctaHref")).toBe("cta_href");
    expect(toShopifySettingKey("radiusCardPx")).toBe("radius_card_px");

    const manifest = createShopifyOs2StarterManifest({ shopId: "shop_holiday" });
    const page = samplePage();

    // App Proxy preserves mdxBody, inherits effective parent locks onto child signifiers,
    // omits undefined themeOverride keys, and never throws on bad revision / scopeSelector.
    const lockedParentWithMdx: ArchwayPageDocumentV1 = {
      ...page,
      themeOverride: {
        accent: "#0f766e",
        bg: undefined,
      } as unknown as NonNullable<ArchwayPageDocumentV1["themeOverride"]>,
      sections: [
        {
          ...page.sections[0]!,
          lock: { mode: "locked", reason: "Frozen parent" },
          blocks: [
            {
              blockId: "blk_mdx",
              role: "editorial",
              componentType: "ui.richtext@1",
              props: { title: "Rich", body: "Copy" },
              mdxBody: [{ kind: "paragraph", inline: [{ text: "Copy" }] }],
              lock: { mode: "unlocked" },
            },
          ],
        },
        page.sections[1]!,
      ],
    };

    const proxyRes = compileShopifyAppProxyPagePayload(
      lockedParentWithMdx,
      manifest,
      DEFAULT_BRAND_KIT,
      { revision: 5 },
    );
    expect(proxyRes.ok).toBe(true);
    if (proxyRes.ok) {
      expect(proxyRes.payload.deliveryMode).toBe("app_proxy_zero_write_themes");
      expect(proxyRes.payload.revision).toBe(5);
      expect(proxyRes.payload.sections).toHaveLength(2);
      expect(proxyRes.payload.sections[0]?.rendererType).toBe("archway-hero-split");
      expect(proxyRes.payload.sections[0]?.signifiers["data-archway-page-rev"]).toBe("5");
      // Inherited parent lock applied onto unlocked child block signifier!
      expect(proxyRes.payload.sections[0]?.blocks[0]?.signifiers["data-archway-lock"]).toBe(
        "locked",
      );
      // mdxBody preserved!
      expect(proxyRes.payload.sections[0]?.blocks[0]?.mdxBody).toEqual([
        { kind: "paragraph", inline: [{ text: "Copy" }] },
      ]);
      expect(proxyRes.payload.cssVars["--aw-bg"]).toBe("#ffffff");
      expect(proxyRes.payload.cssVars["--aw-accent"]).toBe("#0f766e");
      expect(proxyRes.payload.brandKitCss).toContain('[data-archway-page="holiday-lp"]');
      expect(proxyRes.contentSha256).toMatch(/^[0-9a-f]{64}$/);
    }

    // Non-throwing on invalid revision or unsafe scopeSelector
    const badRevProxy = compileShopifyAppProxyPagePayload(page, manifest, DEFAULT_BRAND_KIT, {
      revision: -1,
    });
    expect(badRevProxy.ok).toBe(false);
    const badSelProxy = compileShopifyAppProxyPagePayload(page, manifest, DEFAULT_BRAND_KIT, {
      scopeSelector: "body { color: red }",
    });
    expect(badSelProxy.ok).toBe(false);

    // Both compilers enforce validateNodeAgainstManifestEntry (propsSchema + format: "url" + maxPerPage).
    const heroEntry = manifest.components.find((c) => c.componentType === "archway.hero_split@1")!;
    const badNodeCheck = validateNodeAgainstManifestEntry(
      {
        sectionId: "sec_bad",
        role: "hero",
        slot: "above_fold",
        componentType: "archway.hero_split@1",
        props: { headline: "Hi", ctaHref: "javascript:alert(1)" },
      },
      heroEntry,
    );
    expect(badNodeCheck.ok).toBe(false);

    const badUrlPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "bad-url-lp",
      slug: "/pages/bad-url",
      pageKind: "landing_page",
      seo: { title: "Bad URL" },
      sections: [
        {
          sectionId: "sec_hero",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          props: { headline: "Sale", ctaHref: "javascript:alert(1)" },
        },
      ],
    };
    expect(compileShopifyAppProxyPagePayload(badUrlPage, manifest).ok).toBe(false);
    expect(
      compileShopifyOs2Template(badUrlPage, manifest, {
        appHandle: "acme-store",
        extensionUid: "ext-uid-123",
      }).ok,
    ).toBe(false);

    // OS 2.0 template compiler fails closed on locked, nested, dynamic, and themeOverride pages.
    const blockedOs2 = compileShopifyOs2Template(page, manifest, {
      appHandle: "acme-store",
      extensionUid: "ext-uid-123",
    });
    expect(blockedOs2.ok).toBe(false);
    if (!blockedOs2.ok) {
      expect(blockedOs2.errors.some((e) => e.code === "unsupported_os2_feature")).toBe(true);
    }

    // Also fails closed on showIf, showOn, experimentKey, variants, universalRef, themeOverride
    const dynamicOs2Page: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "dyn-lp",
      slug: "/pages/dyn",
      pageKind: "landing_page",
      seo: { title: "Dynamic" },
      themeOverride: { accent: "#000000" },
      sections: [
        {
          sectionId: "sec_hero",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          showIf: { field: "vip", op: "eq", value: true },
          showOn: "mobile",
          experimentKey: "exp_1",
          variants: [{ variantKey: "v1", propsPatch: { headline: "V1" } }],
          universalRef: { sharedId: "u1", versionId: "v1" },
          props: { headline: "Sale" },
        },
      ],
    };
    const dynRes = compileShopifyOs2Template(dynamicOs2Page, manifest, {
      appHandle: "acme-store",
      extensionUid: "ext-uid-123",
    });
    expect(dynRes.ok).toBe(false);
    if (!dynRes.ok) {
      const paths = new Set(dynRes.errors.map((e) => e.path));
      expect(paths.has("page.themeOverride")).toBe(true);
      expect(paths.has("page.sections[0].showIf")).toBe(true);
      expect(paths.has("page.sections[0].showOn")).toBe(true);
      expect(paths.has("page.sections[0].experimentKey")).toBe(true);
      expect(paths.has("page.sections[0].variants")).toBe(true);
      expect(paths.has("page.sections[0].universalRef")).toBe(true);
    }

    // Refuses compiling shopifyBlockTarget: "head" app-embed blocks into OS 2.0 sections.
    const headManifest = {
      ...manifest,
      components: [
        ...manifest.components,
        {
          componentType: "archway.smart_cart@1",
          tier: 1 as const,
          roles: ["custom" as const],
          allowedSlots: ["main"],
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
    const headPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "head-embed-page",
      slug: "/pages/head",
      pageKind: "landing_page",
      seo: { title: "Head" },
      sections: [
        {
          sectionId: "sec_cart",
          role: "custom",
          slot: "main",
          componentType: "archway.smart_cart@1",
          props: {},
        },
      ],
    };
    const headRes = compileShopifyOs2Template(headPage, headManifest, {
      appHandle: "acme-store",
      extensionUid: "ext-uid-123",
    });
    expect(headRes.ok).toBe(false);
    if (!headRes.ok) {
      expect(headRes.errors.some((e) => e.code === "unsupported_shopify_block_target")).toBe(true);
    }

    // Fails closed with missing_shopify_block_handle when shopifyBlockHandle is absent (no fallback to shopifySectionType).
    const noHandleManifest = {
      ...manifest,
      components: [
        ...manifest.components,
        {
          componentType: "acme.section_only@1",
          tier: 1 as const,
          roles: ["custom" as const],
          allowedSlots: ["main"],
          variants: ["default"],
          propsSchema: {
            type: "object" as const,
            additionalProperties: false as const,
            properties: {},
          },
          tokenOverridesAllowed: [] as const,
          rendererTarget: { shopifySectionType: "acme-section-only" },
        },
      ],
    };
    const noHandleRes = compileShopifyOs2Template(
      {
        ...headPage,
        sections: [
          {
            sectionId: "sec_only",
            role: "custom",
            slot: "main",
            componentType: "acme.section_only@1",
            props: {},
          },
        ],
      },
      noHandleManifest,
      { appHandle: "acme-store", extensionUid: "ext-uid-123" },
    );
    expect(noHandleRes.ok).toBe(false);
    if (!noHandleRes.ok) {
      expect(noHandleRes.errors.some((e) => e.code === "missing_shopify_block_handle")).toBe(true);
    }

    // Clean flat unlocked page compiles to real Shopify OS 2.0 type: "apps" host sections with snake_case settings.
    const staticOs2Page: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "static-os2",
      slug: "/pages/static-os2",
      pageKind: "landing_page",
      seo: { title: "Static OS2" },
      sections: [
        {
          sectionId: "sec_hero",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          variant: "bold",
          props: {
            headline: "Holiday Sale",
            ctaLabel: "Shop",
            ctaHref: "/collections/holiday",
          },
          styleOverrides: { accent: "#0f766e", accentFg: "#ffffff", radiusCardPx: 16 },
        },
        {
          sectionId: "sec_footer",
          role: "footer",
          slot: "footer",
          componentType: "archway.footer@1",
          props: { copyright: "2026 Archway" },
        },
      ],
    };
    const os2Res = compileShopifyOs2Template(staticOs2Page, manifest, {
      appHandle: "acme-store",
      extensionUid: "0195a3f1-7b4c-7d2e-9f1a-0123456789ab",
    });
    expect(os2Res.ok).toBe(true);
    if (os2Res.ok) {
      expect(os2Res.template.order).toEqual(["sec_hero", "sec_footer"]);
      const heroSec = os2Res.template.sections["sec_hero"]!;
      expect(heroSec.type).toBe("apps");
      expect(heroSec.settings["include_margins"]).toBe(true);
      expect(heroSec.block_order).toEqual(["sec_hero_app"]);
      const heroBlock = heroSec.blocks["sec_hero_app"]!;
      expect(heroBlock.type).toBe(
        "shopify://apps/acme-store/blocks/hero_split/0195a3f1-7b4c-7d2e-9f1a-0123456789ab",
      );
      expect(heroBlock.settings).toEqual({
        archway_variant: "bold",
        archway_token_accent: "#0f766e",
        archway_token_accent_fg: "#ffffff",
        archway_token_radius_card_px: 16,
        headline: "Holiday Sale",
        cta_label: "Shop",
        cta_href: "/collections/holiday",
      });
      const footerBlock = os2Res.template.sections["sec_footer"]!.blocks["sec_footer_app"]!;
      expect(footerBlock.type).toBe(
        "shopify://apps/acme-store/blocks/footer/0195a3f1-7b4c-7d2e-9f1a-0123456789ab",
      );
      expect(os2Res.contentSha256).toMatch(/^[0-9a-f]{64}$/);
    }
  });

  it("keeps setting key mapping linear, inspects raw values for Liquid delimiters, and enforces full manifest and renderer checks on App Proxy variant swaps", () => {
    const manifest = createShopifyOs2StarterManifest({ shopId: "shop_sec" });

    // Linear toShopifySettingKey + compileShopifyOs2Template skips settings on nodeCheck failure.
    const longUpperKey = "A".repeat(200_000);
    const t0 = Date.now();
    expect(toShopifySettingKey(longUpperKey)).toBe("a".repeat(200_000));
    expect(toShopifySettingKey("HTMLContent")).toBe("html_content");
    expect(toShopifySettingKey("getHTTPResponseCode")).toBe("get_http_response_code");
    expect(Date.now() - t0).toBeLessThan(2000);

    const attackPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "redos-test",
      slug: "/pages/redos",
      pageKind: "landing_page",
      seo: { title: "ReDoS" },
      sections: [
        {
          sectionId: "sec_hero",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          props: { headline: "Hi", [longUpperKey]: "x" },
        },
      ],
    };
    const t1 = Date.now();
    const redosRes = compileShopifyOs2Template(attackPage, manifest, {
      appHandle: "acme-store",
      extensionUid: "ext-uid-123",
    });
    expect(Date.now() - t1).toBeLessThan(2000);
    expect(redosRes.ok).toBe(false);
    if (!redosRes.ok) {
      expect(redosRes.errors.every((e) => e.code === "unknown_prop")).toBe(true);
    }

    // Even if a manifest declares a >64-char prop key, serializeOs2SnakeCaseSettings rejects it cleanly
    const overlongPropKey = `prop${"A".repeat(65)}`;
    const longKeyManifest = {
      ...manifest,
      components: manifest.components.map((c) =>
        c.componentType === "archway.hero_split@1"
          ? {
              ...c,
              propsSchema: {
                ...c.propsSchema,
                properties: {
                  ...c.propsSchema.properties,
                  [overlongPropKey]: { type: "string" as const },
                },
              },
            }
          : c,
      ),
    };
    const overlongRes = compileShopifyOs2Template(
      {
        ...attackPage,
        sections: [
          {
            ...attackPage.sections[0]!,
            props: { headline: "Hi", [overlongPropKey]: "ok" },
          },
        ],
      },
      longKeyManifest,
      { appHandle: "acme-store", extensionUid: "ext-uid-123" },
    );
    expect(overlongRes.ok).toBe(false);
    if (!overlongRes.ok) {
      expect(overlongRes.errors.some((e) => e.code === "invalid_setting_key")).toBe(true);
    }

    // OS 2.0 string settings reject Liquid delimiters by default, allow when allowLiquidSettings: true,
    // and never falsely flag nested objects whose serialized JSON contains `}}`.
    const nestedObjManifest = {
      ...manifest,
      components: [
        ...manifest.components,
        {
          componentType: "acme.media_card@1",
          tier: 1 as const,
          roles: ["custom" as const],
          allowedSlots: ["main"],
          variants: ["default"],
          propsSchema: {
            type: "object" as const,
            additionalProperties: false as const,
            properties: {
              media: {
                type: "object" as const,
                additionalProperties: false as const,
                properties: {
                  image: {
                    type: "object" as const,
                    additionalProperties: false as const,
                    properties: {
                      src: { type: "string" as const },
                    },
                  },
                },
              },
            },
          },
          tokenOverridesAllowed: [] as const,
          rendererTarget: { shopifyBlockHandle: "media_card" },
        },
      ],
    };
    const nestedCleanRes = compileShopifyOs2Template(
      {
        schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
        pageKey: "nested-json-os2",
        slug: "/pages/nested-json",
        pageKind: "landing_page",
        seo: { title: "Nested JSON" },
        sections: [
          {
            sectionId: "sec_media",
            role: "custom",
            slot: "main",
            componentType: "acme.media_card@1",
            props: { media: { image: { src: "/a.png" } } },
          },
        ],
      },
      nestedObjManifest,
      { appHandle: "acme-store", extensionUid: "ext-uid-123" },
    );
    expect(nestedCleanRes.ok).toBe(true);
    if (nestedCleanRes.ok) {
      expect(
        nestedCleanRes.template.sections["sec_media"]?.blocks["sec_media_app"]?.settings["media"],
      ).toBe('{"image":{"src":"/a.png"}}');
    }

    const nestedLiquidRes = compileShopifyOs2Template(
      {
        schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
        pageKey: "nested-liquid-os2",
        slug: "/pages/nested-liquid",
        pageKind: "landing_page",
        seo: { title: "Nested Liquid" },
        sections: [
          {
            sectionId: "sec_media",
            role: "custom",
            slot: "main",
            componentType: "acme.media_card@1",
            props: { media: { image: { src: "{{ shop.url }}" } } },
          },
        ],
      },
      nestedObjManifest,
      { appHandle: "acme-store", extensionUid: "ext-uid-123" },
    );
    expect(nestedLiquidRes.ok).toBe(false);
    if (!nestedLiquidRes.ok) {
      expect(nestedLiquidRes.errors.some((e) => e.code === "unsafe_liquid_setting")).toBe(true);
    }

    const liquidPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "liquid-os2",
      slug: "/pages/liquid-os2",
      pageKind: "landing_page",
      seo: { title: "Liquid" },
      sections: [
        {
          sectionId: "sec_hero",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          props: { headline: "Hello {{ shop.name }}" },
        },
      ],
    };
    const liquidBlocked = compileShopifyOs2Template(liquidPage, manifest, {
      appHandle: "acme-store",
      extensionUid: "ext-uid-123",
    });
    expect(liquidBlocked.ok).toBe(false);
    if (!liquidBlocked.ok) {
      expect(liquidBlocked.errors.some((e) => e.code === "unsafe_liquid_setting")).toBe(true);
    }
    const liquidOptIn = compileShopifyOs2Template(liquidPage, manifest, {
      appHandle: "acme-store",
      extensionUid: "ext-uid-123",
      allowLiquidSettings: true,
    });
    expect(liquidOptIn.ok).toBe(true);

    // App Proxy variant validation rejects undeclared offerSlotKey, disallowed role/slot,
    // missing storefront renderer target, incompatible inherited variant, disallowed styleOverrides, and maxPerPage.
    const badVariantOfferPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "variant-offer-check",
      slug: "/pages/variant-offer",
      pageKind: "landing_page",
      seo: { title: "Variant Offer" },
      sections: [
        {
          sectionId: "sec_hero",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          experimentKey: "exp_hero",
          props: { headline: "Base" },
          variants: [
            {
              variantKey: "v_undeclared_slot",
              propsPatch: { offerSlotKey: "undeclared_slot" },
            },
          ],
        },
      ],
    };
    const badVarOfferRes = compileShopifyAppProxyPayload(
      badVariantOfferPage,
      manifest,
      DEFAULT_BRAND_KIT,
      { offerSlotKeys: ["slot_allowed"] },
    );
    expect(badVarOfferRes.ok).toBe(false);
    if (!badVarOfferRes.ok) {
      expect(badVarOfferRes.errors.some((e) => e.code === "invalid_offer_binding")).toBe(true);
    }

    const badVariantSwapRoleSlotPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "variant-swap-check",
      slug: "/pages/variant-swap",
      pageKind: "landing_page",
      seo: { title: "Variant Swap" },
      sections: [
        {
          sectionId: "sec_hero",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          experimentKey: "exp_swap",
          props: { headline: "Base" },
          variants: [
            {
              variantKey: "v_footer_in_hero",
              componentType: "archway.footer_legal@1",
              propsPatch: { copyright: "2026" },
            },
          ],
        },
      ],
    };
    const badSwapRes = compileShopifyAppProxyPayload(
      badVariantSwapRoleSlotPage,
      manifest,
      DEFAULT_BRAND_KIT,
    );
    expect(badSwapRes.ok).toBe(false);
    if (!badSwapRes.ok) {
      const codes = new Set(badSwapRes.errors.map((e) => e.code));
      expect(codes.has("disallowed_role")).toBe(true);
      expect(codes.has("disallowed_slot")).toBe(true);
    }

    // Swapping a variant to an mdxComponentName-only component fails with missing_renderer_target.
    const mixedManifest = {
      ...manifest,
      components: [
        ...manifest.components,
        {
          componentType: "acme.mdx_hero@1",
          tier: 1 as const,
          roles: ["hero" as const],
          allowedSlots: ["above_fold"],
          variants: ["bold"],
          propsSchema: {
            type: "object" as const,
            additionalProperties: false as const,
            required: ["headline"],
            properties: { headline: { type: "string" as const } },
          },
          tokenOverridesAllowed: ["bg" as const, "fg" as const],
          supportsExperiment: true,
          rendererTarget: { mdxComponentName: "MdxHero" },
        },
        {
          componentType: "acme.limited_hero@1",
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
          rendererTarget: { shopifySectionType: "acme-limited-hero" },
          constraints: { maxPerPage: 1 },
        },
      ],
    };

    const mdxSwapRes = compileShopifyAppProxyPayload(
      {
        schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
        pageKey: "variant-mdx-only",
        slug: "/pages/variant-mdx-only",
        pageKind: "landing_page",
        seo: { title: "MDX Swap" },
        sections: [
          {
            sectionId: "sec_hero",
            role: "hero",
            slot: "above_fold",
            componentType: "archway.hero_split@1",
            variant: "bold",
            experimentKey: "exp_mdx",
            props: { headline: "Base" },
            variants: [
              {
                variantKey: "v_mdx_only",
                componentType: "acme.mdx_hero@1",
                propsPatch: { headline: "MDX" },
              },
            ],
          },
        ],
      },
      mixedManifest,
      DEFAULT_BRAND_KIT,
    );
    expect(mdxSwapRes.ok).toBe(false);
    if (!mdxSwapRes.ok) {
      expect(mdxSwapRes.errors.some((e) => e.code === "missing_renderer_target")).toBe(true);
    }

    // Swapping a variant checks inherited sec.variant, sec.styleOverrides, and maxPerPage.
    const fullSwapViolationRes = compileShopifyAppProxyPayload(
      {
        schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
        pageKey: "variant-full-checks",
        slug: "/pages/variant-full",
        pageKind: "landing_page",
        seo: { title: "Variant Full Checks" },
        sections: [
          {
            sectionId: "sec_hero_1",
            role: "hero",
            slot: "above_fold",
            componentType: "archway.hero_split@1",
            variant: "bold",
            styleOverrides: { accent: "#1d4ed8", accentFg: "#ffffff" },
            experimentKey: "exp_full",
            props: { headline: "Base" },
            variants: [
              {
                variantKey: "v_limited",
                componentType: "acme.limited_hero@1",
                propsPatch: { headline: "Swapped" },
              },
            ],
          },
          {
            sectionId: "sec_hero_2",
            role: "hero",
            slot: "main",
            componentType: "acme.limited_hero@1",
            variant: "minimal",
            props: { headline: "Existing limited hero" },
          },
        ],
      },
      mixedManifest,
      DEFAULT_BRAND_KIT,
    );
    expect(fullSwapViolationRes.ok).toBe(false);
    if (!fullSwapViolationRes.ok) {
      const codes = new Set(fullSwapViolationRes.errors.map((e) => e.code));
      expect(codes.has("invalid_variant")).toBe(true);
      expect(codes.has("disallowed_token_override")).toBe(true);
      expect(codes.has("max_per_page_exceeded")).toBe(true);
    }

    // App Proxy refuses a head-target app-embed component that has only shopifyBlockHandle
    const headOnlyManifest = {
      ...mixedManifest,
      components: [
        ...mixedManifest.components,
        {
          componentType: "acme.head_embed@1",
          tier: 1 as const,
          roles: ["custom" as const],
          allowedSlots: ["main"],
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
    const headProxyRes = compileShopifyAppProxyPayload(
      {
        schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
        pageKey: "head-only",
        slug: "/pages/head-only",
        pageKind: "landing_page",
        seo: { title: "Head" },
        sections: [
          {
            sectionId: "sec_head",
            role: "custom",
            slot: "main",
            componentType: "acme.head_embed@1",
            props: {},
          },
        ],
      },
      headOnlyManifest,
      DEFAULT_BRAND_KIT,
    );
    expect(headProxyRes.ok).toBe(false);
    if (!headProxyRes.ok) {
      expect(headProxyRes.errors.some((e) => e.code === "missing_renderer_target")).toBe(true);
    }

    // resolveEffectiveLock fails closed for raw/code/JSX components unless every copy_only lock lists "text"
    expect(
      resolveEffectiveLock({ mode: "style_locked" }, { mode: "copy_only" }, "archway.mdx_raw@1"),
    ).toEqual({ mode: "locked" });
    expect(
      resolveEffectiveLock(
        { mode: "style_locked" },
        { mode: "copy_only", editableProps: ["text"] },
        "archway.mdx_raw@1",
      ),
    ).toEqual({ mode: "locked" });
    expect(
      resolveEffectiveLock(
        { mode: "copy_only", editableProps: ["text"] },
        { mode: "copy_only" },
        "archway.mdx_raw@1",
      ),
    ).toEqual({ mode: "locked" });
    expect(
      resolveEffectiveLock(
        { mode: "copy_only", editableProps: ["text"] },
        { mode: "copy_only", editableProps: ["text"] },
        "archway.mdx_raw@1",
      ),
    ).toEqual({ mode: "copy_only", editableProps: ["text"] });

    // parseEmailSignifierComment stays strictly linear on long whitespace runs
    const tComment = Date.now();
    expect(parseEmailSignifierComment(`<!--archway:block=a${" ".repeat(100_000)}x`)).toBeNull();
    expect(Date.now() - tComment).toBeLessThan(2000);
  });
});

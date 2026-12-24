import { describe, expect, it } from "vitest";
import {
  compileBrandKitCss,
  compileShopifyAppProxyPayload,
  compileShopifyOs2Template,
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
  emailSectionComment,
  pageBlockAttributes,
  pageSectionAttributes,
  parseEmailSignifierComment,
  parseSignifierAttributes,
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

  it("emits and round-trip parses email signifier comments and prevents comment breakout", () => {
    expect(sanitizeHtmlCommentToken("bad--> <script>")).toBe("bad-_script");

    const sec: ArchwayEmailSection = {
      sectionId: "sec_hdr",
      role: "hero",
      componentType: "email.hero_editorial@1",
      lock: { mode: "copy_only" },
      blocks: [{ blockId: "blk_1", type: "split" }],
    };
    const secComment = emailSectionComment(sec);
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
    const blkComment = emailBlockComment(blk);
    expect(parseEmailSignifierComment(blkComment)).toEqual({
      kind: "block",
      blockId: "blk_cta",
      type: "button",
      role: "cta_banner",
      componentType: "email.cta_button@1",
      lockMode: "locked",
    });
  });

  it("builds Studio Select Mode targets with strictest effective inherited lock policy", () => {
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

    // Block has copy_only (rank 2) > section style_locked (rank 1) -> copy_only wins.
    const blkTarget = buildSelectModeTarget(page, sec, blk, 3);
    expect(blkTarget).toMatchObject({
      targetKind: "block",
      targetId: "blk_cta",
      sectionId: "sec_hero",
      blockId: "blk_cta",
      lock: { mode: "copy_only", editableProps: ["label"] },
    });

    // Locked parent section (rank 3) overrides unlocked child block (rank 0).
    const lockedSec: ArchwayPageSection = { ...sec, lock: { mode: "locked", reason: "Frozen" } };
    const unlockedBlk: ArchwayPageBlock = { ...blk, lock: { mode: "unlocked" } };
    expect(buildSelectModeTarget(page, lockedSec, unlockedBlk, 3).lock.mode).toBe("locked");
  });

  it("compiles Brand Kit CSS and rejects unsafe CSS selectors", () => {
    const css = compileBrandKitCss(DEFAULT_BRAND_KIT, '[data-archway-page="holiday-lp"]');
    expect(css).toContain('[data-archway-page="holiday-lp"] {');
    expect(css).toContain("--aw-accent: #1d4ed8;");
    expect(css).toContain("--aw-radius-card: 12px;");
    expect(() => compileBrandKitCss(DEFAULT_BRAND_KIT, "body { color: red }")).toThrow(RangeError);
    expect(() => compileBrandKitCss(DEFAULT_BRAND_KIT, "@import url(evil)")).toThrow(RangeError);
  });

  it("compiles zero-write_themes Shopify App Proxy payload and optional OS 2.0 JSON template deterministically", () => {
    const manifest = createShopifyOs2StarterManifest({ shopId: "shop_holiday" });
    const page = samplePage();

    const proxyRes = compileShopifyAppProxyPayload(page, manifest, DEFAULT_BRAND_KIT, {
      revision: 5,
    });
    expect(proxyRes.ok).toBe(true);
    if (proxyRes.ok) {
      expect(proxyRes.payload.deliveryMode).toBe("app_proxy_zero_write_themes");
      expect(proxyRes.payload.revision).toBe(5);
      expect(proxyRes.payload.sections).toHaveLength(2);
      expect(proxyRes.payload.sections[0]?.rendererType).toBe("archway-hero-split");
      expect(proxyRes.payload.sections[0]?.signifiers["data-archway-page-rev"]).toBe("5");
      expect(proxyRes.payload.sections[0]?.blocks[0]?.signifiers["data-archway-block"]).toBe(
        "blk_cta",
      );
      expect(proxyRes.payload.brandKitCss).toContain('[data-archway-page="holiday-lp"]');
      expect(proxyRes.contentSha256).toMatch(/^[0-9a-f]{64}$/);
    }

    const os2Res = compileShopifyOs2Template(page, manifest);
    expect(os2Res.ok).toBe(true);
    if (os2Res.ok) {
      expect(os2Res.template.order).toEqual(["sec_hero", "sec_footer"]);
      expect(os2Res.template.sections["sec_hero"]?.type).toBe("archway-hero-split");
      expect(os2Res.template.sections["sec_hero"]?.settings["archway_variant"]).toBe("bold");
      expect(os2Res.template.sections["sec_hero"]?.settings["archway_token_accent"]).toBe(
        "#0f766e",
      );
      expect(os2Res.template.sections["sec_hero"]?.block_order).toEqual(["blk_cta"]);
      expect(os2Res.contentSha256).toMatch(/^[0-9a-f]{64}$/);
    }
  });
});

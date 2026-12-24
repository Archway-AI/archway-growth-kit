// Pure target compilers for Brand Kit CSS, Shopify OS 2.0 JSON templates, and zero-write_themes App Proxy payloads.
import { canonicalJsonStringify, hasControlChar, sha256CanonicalJson } from "./internal.ts";
import {
  brandKitCssVars,
  validateBrandKit,
  validateComponentManifest,
  validatePageDocument,
  type ArchwayBrandKitV1,
  type ArchwayComponentManifestV1,
  type ArchwayPageDocumentV1,
  type ComponentManifestEntry,
  type PageSectionVariant,
  type PageStyleOverrides,
  type SemanticRole,
  type ShowIfPredicate,
  type ShowOnMode,
  type UniversalRef,
} from "./schema.ts";
import {
  pageBlockAttributes,
  pageSectionAttributes,
  type PageBlockSignifierAttributes,
  type PageSectionSignifierAttributes,
} from "./signifiers.ts";

export interface CompilerError {
  readonly code: string;
  readonly nodeId?: string;
  readonly path?: string;
  readonly message: string;
}

// --- Brand Kit CSS Compiler ---

const UNSAFE_SELECTOR_RE = /[{};<>]|\/\*|\*\/|@import/i;

export function compileBrandKitCss(brandKit: ArchwayBrandKitV1, scopeSelector = ":root"): string {
  const checked = validateBrandKit(brandKit);
  if (!checked.ok) {
    throw new Error(
      `Invalid brand kit: ${checked.errors.map((e) => `${e.path}: ${e.message}`).join("; ")}`,
    );
  }
  const selector = scopeSelector.trim();
  if (
    selector.length === 0 ||
    selector.length > 128 ||
    hasControlChar(selector) ||
    UNSAFE_SELECTOR_RE.test(selector)
  ) {
    throw new RangeError("scopeSelector must be a safe non-empty CSS selector.");
  }

  const vars = brandKitCssVars(checked.value);
  const lines = Object.entries(vars).map(([k, v]) => `  ${k}: ${v};`);
  return `${selector} {\n${lines.join("\n")}\n}\n`;
}

// --- Shopify OS 2.0 JSON Template Compiler ---

export type ShopifyOs2SettingValue = string | number | boolean;

export interface ShopifyOs2Block {
  readonly type: string;
  readonly settings: Readonly<Record<string, ShopifyOs2SettingValue>>;
}

export interface ShopifyOs2Section {
  readonly type: string;
  readonly settings: Readonly<Record<string, ShopifyOs2SettingValue>>;
  readonly blocks?: Readonly<Record<string, ShopifyOs2Block>>;
  readonly block_order?: readonly string[];
}

export interface ShopifyOs2Template {
  readonly sections: Readonly<Record<string, ShopifyOs2Section>>;
  readonly order: readonly string[];
}

export type ShopifyOs2CompileResult =
  | {
      readonly ok: true;
      readonly template: ShopifyOs2Template;
      readonly contentSha256: string;
    }
  | {
      readonly ok: false;
      readonly errors: readonly CompilerError[];
    };

function serializeOs2Settings(
  props: Readonly<Record<string, unknown>>,
  variant?: string,
  styleOverrides?: PageStyleOverrides,
): Readonly<Record<string, ShopifyOs2SettingValue>> {
  const out: Record<string, ShopifyOs2SettingValue> = {};
  if (variant !== undefined) {
    out["archway_variant"] = variant;
  }
  if (styleOverrides !== undefined) {
    for (const [k, v] of Object.entries(styleOverrides)) {
      if (v !== undefined) {
        out[`archway_token_${k}`] = v as string | number;
      }
    }
  }
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null) continue;
    if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
      out[k] = v;
    } else {
      out[k] = canonicalJsonStringify(v);
    }
  }
  return out;
}

export function compileShopifyOs2Template(
  page: ArchwayPageDocumentV1,
  manifest: ArchwayComponentManifestV1,
): ShopifyOs2CompileResult {
  const errors: CompilerError[] = [];
  const pageCheck = validatePageDocument(page);
  if (!pageCheck.ok) {
    return {
      ok: false,
      errors: pageCheck.errors.map((e) => ({
        code: "invalid_page",
        path: e.path,
        message: e.message,
      })),
    };
  }
  const manifestCheck = validateComponentManifest(manifest);
  if (!manifestCheck.ok) {
    return {
      ok: false,
      errors: manifestCheck.errors.map((e) => ({
        code: "invalid_manifest",
        path: e.path,
        message: e.message,
      })),
    };
  }

  const byType = new Map<string, ComponentManifestEntry>();
  for (const entry of manifestCheck.value.components) {
    byType.set(entry.componentType, entry);
  }

  const sections: Record<string, ShopifyOs2Section> = {};
  const order: string[] = [];

  for (const sec of pageCheck.value.sections) {
    const entry = byType.get(sec.componentType);
    if (!entry) {
      errors.push({
        code: "unknown_component",
        nodeId: sec.sectionId,
        message: `Component "${sec.componentType}" is not registered in the manifest.`,
      });
      continue;
    }
    const shopifyType = entry.rendererTarget.shopifySectionType;
    if (!shopifyType) {
      errors.push({
        code: "missing_shopify_section_type",
        nodeId: sec.sectionId,
        message: `Component "${sec.componentType}" does not define rendererTarget.shopifySectionType.`,
      });
      continue;
    }

    const blocksOut: Record<string, ShopifyOs2Block> = {};
    const blockOrder: string[] = [];
    for (const blk of sec.blocks ?? []) {
      const blkEntry = byType.get(blk.componentType);
      if (!blkEntry) {
        errors.push({
          code: "unknown_component",
          nodeId: blk.blockId,
          message: `Block component "${blk.componentType}" is not registered in the manifest.`,
        });
        continue;
      }
      const blkShopifyType = blkEntry.rendererTarget.shopifySectionType;
      if (!blkShopifyType) {
        errors.push({
          code: "missing_shopify_section_type",
          nodeId: blk.blockId,
          message: `Block component "${blk.componentType}" does not define rendererTarget.shopifySectionType.`,
        });
        continue;
      }
      blocksOut[blk.blockId] = {
        type: blkShopifyType,
        settings: serializeOs2Settings(blk.props, blk.variant),
      };
      blockOrder.push(blk.blockId);
    }

    const os2Section: ShopifyOs2Section = {
      type: shopifyType,
      settings: serializeOs2Settings(sec.props, sec.variant, sec.styleOverrides),
      ...(blockOrder.length > 0 ? { blocks: blocksOut, block_order: blockOrder } : {}),
    };
    sections[sec.sectionId] = os2Section;
    order.push(sec.sectionId);
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  const template: ShopifyOs2Template = { sections, order };
  return {
    ok: true,
    template,
    contentSha256: sha256CanonicalJson(template),
  };
}

// --- Zero-write_themes Shopify App Proxy / App Block Payload Compiler ---

export interface CompiledAppProxyBlock {
  readonly blockId: string;
  readonly role: SemanticRole;
  readonly componentType: string;
  readonly rendererType: string;
  readonly variant?: string;
  readonly props: Readonly<Record<string, unknown>>;
  readonly showOn: ShowOnMode;
  readonly showIf?: ShowIfPredicate;
  readonly offerSlotKey?: string;
  readonly universalRef?: UniversalRef;
  readonly signifiers: PageBlockSignifierAttributes;
}

export interface CompiledAppProxySection {
  readonly sectionId: string;
  readonly role: SemanticRole;
  readonly slot: string;
  readonly componentType: string;
  readonly rendererType: string;
  readonly variant?: string;
  readonly props: Readonly<Record<string, unknown>>;
  readonly styleOverrides?: PageStyleOverrides;
  readonly showOn: ShowOnMode;
  readonly showIf?: ShowIfPredicate;
  readonly experimentKey?: string;
  readonly variants?: readonly PageSectionVariant[];
  readonly universalRef?: UniversalRef;
  readonly signifiers: PageSectionSignifierAttributes;
  readonly blocks: readonly CompiledAppProxyBlock[];
}

export interface ShopifyAppProxyPayload {
  readonly schemaVersion: "archway-shopify-app-proxy/1";
  readonly deliveryMode: "app_proxy_zero_write_themes";
  readonly shopId: string;
  readonly pageKey: string;
  readonly slug: string;
  readonly pageKind: ArchwayPageDocumentV1["pageKind"];
  readonly revision: number;
  readonly seo: ArchwayPageDocumentV1["seo"];
  readonly cssVars: Readonly<Record<string, string>>;
  readonly brandKitCss: string;
  readonly sections: readonly CompiledAppProxySection[];
}

export interface CompileAppProxyOptions {
  readonly revision?: number;
  readonly scopeSelector?: string;
}

export type ShopifyAppProxyCompileResult =
  | {
      readonly ok: true;
      readonly payload: ShopifyAppProxyPayload;
      readonly contentSha256: string;
    }
  | {
      readonly ok: false;
      readonly errors: readonly CompilerError[];
    };

export function compileShopifyAppProxyPayload(
  page: ArchwayPageDocumentV1,
  manifest: ArchwayComponentManifestV1,
  brandKit?: ArchwayBrandKitV1,
  options: CompileAppProxyOptions = {},
): ShopifyAppProxyCompileResult {
  const errors: CompilerError[] = [];
  const pageCheck = validatePageDocument(page);
  if (!pageCheck.ok) {
    return {
      ok: false,
      errors: pageCheck.errors.map((e) => ({
        code: "invalid_page",
        path: e.path,
        message: e.message,
      })),
    };
  }
  const manifestCheck = validateComponentManifest(manifest);
  if (!manifestCheck.ok) {
    return {
      ok: false,
      errors: manifestCheck.errors.map((e) => ({
        code: "invalid_manifest",
        path: e.path,
        message: e.message,
      })),
    };
  }

  const effectiveBrandKit = brandKit ?? manifestCheck.value.brandKit;
  const bkCheck = validateBrandKit(effectiveBrandKit);
  if (!bkCheck.ok) {
    return {
      ok: false,
      errors: bkCheck.errors.map((e) => ({
        code: "invalid_brand_kit",
        path: e.path,
        message: e.message,
      })),
    };
  }

  const mergedBrandKit: ArchwayBrandKitV1 = pageCheck.value.themeOverride
    ? {
        ...bkCheck.value,
        colors: {
          ...bkCheck.value.colors,
          ...pageCheck.value.themeOverride,
        },
      }
    : bkCheck.value;

  const byType = new Map<string, ComponentManifestEntry>();
  for (const entry of manifestCheck.value.components) {
    byType.set(entry.componentType, entry);
  }

  const revision = options.revision ?? 0;
  const scopeSelector = options.scopeSelector ?? `[data-archway-page="${pageCheck.value.pageKey}"]`;
  const compiledSections: CompiledAppProxySection[] = [];

  for (const sec of pageCheck.value.sections) {
    const entry = byType.get(sec.componentType);
    if (!entry) {
      errors.push({
        code: "unknown_component",
        nodeId: sec.sectionId,
        message: `Component "${sec.componentType}" is not registered in the manifest.`,
      });
      continue;
    }
    const rendererType =
      entry.rendererTarget.shopifySectionType ?? entry.rendererTarget.reactExportName;
    if (!rendererType) {
      errors.push({
        code: "missing_renderer_target",
        nodeId: sec.sectionId,
        message: `Component "${sec.componentType}" has no storefront renderer target.`,
      });
      continue;
    }

    const compiledBlocks: CompiledAppProxyBlock[] = [];
    for (const blk of sec.blocks ?? []) {
      const blkEntry = byType.get(blk.componentType);
      if (!blkEntry) {
        errors.push({
          code: "unknown_component",
          nodeId: blk.blockId,
          message: `Block component "${blk.componentType}" is not registered in the manifest.`,
        });
        continue;
      }
      const blkRenderer =
        blkEntry.rendererTarget.shopifySectionType ?? blkEntry.rendererTarget.reactExportName;
      if (!blkRenderer) {
        errors.push({
          code: "missing_renderer_target",
          nodeId: blk.blockId,
          message: `Block component "${blk.componentType}" has no storefront renderer target.`,
        });
        continue;
      }
      compiledBlocks.push({
        blockId: blk.blockId,
        role: blk.role,
        componentType: blk.componentType,
        rendererType: blkRenderer,
        ...(blk.variant !== undefined ? { variant: blk.variant } : {}),
        props: blk.props,
        showOn: blk.showOn ?? "all",
        ...(blk.showIf !== undefined ? { showIf: blk.showIf } : {}),
        ...(blk.offerSlotKey !== undefined ? { offerSlotKey: blk.offerSlotKey } : {}),
        ...(blk.universalRef !== undefined ? { universalRef: blk.universalRef } : {}),
        signifiers: pageBlockAttributes(blk),
      });
    }

    compiledSections.push({
      sectionId: sec.sectionId,
      role: sec.role,
      slot: sec.slot,
      componentType: sec.componentType,
      rendererType,
      ...(sec.variant !== undefined ? { variant: sec.variant } : {}),
      props: sec.props,
      ...(sec.styleOverrides !== undefined ? { styleOverrides: sec.styleOverrides } : {}),
      showOn: sec.showOn ?? "all",
      ...(sec.showIf !== undefined ? { showIf: sec.showIf } : {}),
      ...(sec.experimentKey !== undefined ? { experimentKey: sec.experimentKey } : {}),
      ...(sec.variants !== undefined ? { variants: sec.variants } : {}),
      ...(sec.universalRef !== undefined ? { universalRef: sec.universalRef } : {}),
      signifiers: pageSectionAttributes(pageCheck.value, sec, revision),
      blocks: compiledBlocks,
    });
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  const payload: ShopifyAppProxyPayload = {
    schemaVersion: "archway-shopify-app-proxy/1",
    deliveryMode: "app_proxy_zero_write_themes",
    shopId: manifestCheck.value.shopId,
    pageKey: pageCheck.value.pageKey,
    slug: pageCheck.value.slug,
    pageKind: pageCheck.value.pageKind,
    revision,
    seo: pageCheck.value.seo,
    cssVars: brandKitCssVars(mergedBrandKit),
    brandKitCss: compileBrandKitCss(mergedBrandKit, scopeSelector),
    sections: compiledSections,
  };

  return {
    ok: true,
    payload,
    contentSha256: sha256CanonicalJson(payload),
  };
}

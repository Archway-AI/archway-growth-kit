// Canonical schemas, strict runtime validators, safety guards, and starter manifests for @archwayai/block-ast.
import {
  FORBIDDEN_OBJECT_KEYS,
  hasControlChar,
  hasOwn,
  inspectObjectSafety,
  isPlainObject,
} from "./internal.ts";

export const BRAND_KIT_SCHEMA_VERSION = "archway-brand-kit/1" as const;
export const COMPONENT_MANIFEST_SCHEMA_VERSION = "archway-component-manifest/1" as const;
export const PAGE_DOCUMENT_SCHEMA_VERSION = "archway-page-block/1" as const;
export const EMAIL_DOCUMENT_SCHEMA_VERSION = "archway-email-block/1" as const;
export const AST_PATCH_SCHEMA_VERSION = "archway-ast-patch/1" as const;

export const SEMANTIC_ROLES = [
  "hero",
  "announcement",
  "navigation",
  "value_props",
  "social_proof",
  "product_showcase",
  "offer_bundle",
  "quantity_breaks",
  "comparison",
  "editorial",
  "faq",
  "lead_capture",
  "trust_bar",
  "cta_banner",
  "footer",
  "custom",
] as const;

export type SemanticRole = (typeof SEMANTIC_ROLES)[number];

export const NODE_LOCK_MODES = ["unlocked", "copy_only", "style_locked", "locked"] as const;
export type NodeLockMode = (typeof NODE_LOCK_MODES)[number];

export const SHOW_ON_MODES = ["all", "desktop", "mobile"] as const;
export type ShowOnMode = (typeof SHOW_ON_MODES)[number];

export const SHOW_IF_OPS = ["eq", "neq", "gt", "gte", "lt", "lte", "exists", "not_exists"] as const;
export type ShowIfOp = (typeof SHOW_IF_OPS)[number];

export const PAGE_KINDS = [
  "landing_page",
  "pdp_enhancement",
  "collection_landing",
  "home",
  "editorial",
] as const;
export type PageKind = (typeof PAGE_KINDS)[number];

export const THEME_ADAPTERS = [
  "shopify_os2",
  "archway_commerce_react",
  "campaigns_email",
  "archway_content_mdx",
] as const;
export type ThemeAdapter = (typeof THEME_ADAPTERS)[number];

export const SHOPIFY_BLOCK_TARGETS = ["section", "head"] as const;
export type ShopifyBlockTarget = (typeof SHOPIFY_BLOCK_TARGETS)[number];

/**
 * Manifest schema metadata keys whose names contain substrings (e.g. "token") that may trigger
 * heuristic secret-key scanners. Downstream scanners can allowlist these keys programmatically.
 */
export const MANIFEST_SAFE_METADATA_KEYS = ["tokenOverridesAllowed"] as const;
export type ManifestSafeMetadataKey = (typeof MANIFEST_SAFE_METADATA_KEYS)[number];

export const EDITORIAL_JSX_CONTAINER_TAGS = [
  "TLDRBox",
  "NumberedSteps",
  "FAQ",
  "QuickAnswer",
  "PolicySummary",
  "Diagnostic",
] as const;
export type EditorialJsxContainerTag = (typeof EDITORIAL_JSX_CONTAINER_TAGS)[number];

export const EDITORIAL_JSX_CONTAINER_COMPONENT_TYPES = [
  "archway.mdx_tldr_box@1",
  "archway.mdx_numbered_steps@1",
  "archway.mdx_faq@1",
  "archway.mdx_quick_answer@1",
  "archway.mdx_policy_summary@1",
  "archway.mdx_diagnostic@1",
] as const;

export const RAW_OR_CODE_COMPONENT_TYPES = ["archway.mdx_raw@1", "archway.mdx_code@1"] as const;

export const BRAND_TYPOGRAPHY_SCALES = ["compact", "balanced", "editorial"] as const;
export type BrandTypographyScale = (typeof BRAND_TYPOGRAPHY_SCALES)[number];

export const BRAND_SHAPE_DENSITIES = ["tight", "normal", "airy"] as const;
export type BrandShapeDensity = (typeof BRAND_SHAPE_DENSITIES)[number];

export const TOKEN_OVERRIDE_KEYS = [
  "bg",
  "surface",
  "fg",
  "accent",
  "accentFg",
  "radiusCardPx",
] as const;
export type TokenOverrideKey = (typeof TOKEN_OVERRIDE_KEYS)[number];

export const EMAIL_BLOCK_TYPES = [
  "text",
  "image",
  "split",
  "button",
  "header_link_bar",
  "divider",
  "spacer",
  "columns",
  "social",
  "product",
  "product_feed",
  "coupon",
  "dynamic_coupon",
  "review_quote",
  "video_thumbnail",
  "table",
  "html",
  "universal_ref",
] as const;
export type EmailBlockType = (typeof EMAIL_BLOCK_TYPES)[number];

export const DEFAULT_COPY_EDITABLE_PROPS = [
  "title",
  "headline",
  "subheadline",
  "heading",
  "subheading",
  "body",
  "text",
  "label",
  "ctaLabel",
  "badge",
  "alt",
  "caption",
  "author",
] as const;

// --- Types ---

export interface ValidationIssue {
  readonly path: string;
  readonly code: string;
  readonly message: string;
}

export type ValidationResult<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly errors: readonly ValidationIssue[] };

export interface ShowIfPredicate {
  readonly field: string;
  readonly op: ShowIfOp;
  readonly value?: string | number | boolean | null;
}

export interface NodeLockPolicy {
  readonly mode: NodeLockMode;
  readonly editableProps?: readonly string[];
  readonly reason?: string;
}

export interface UniversalRef {
  readonly sharedId: string;
  readonly versionId: string;
}

export interface ArchwayBrandKitColors {
  readonly bg: string;
  readonly surface: string;
  readonly fg: string;
  readonly mutedFg: string;
  readonly accent: string;
  readonly accentFg: string;
  readonly border: string;
}

export interface ArchwayBrandKitV1 {
  readonly schemaVersion: typeof BRAND_KIT_SCHEMA_VERSION;
  readonly colors: ArchwayBrandKitColors;
  readonly typography: {
    readonly displayFont: string;
    readonly bodyFont: string;
    readonly scale: BrandTypographyScale;
  };
  readonly shape: {
    readonly radiusCardPx: number;
    readonly radiusButtonPx: number;
    readonly density: BrandShapeDensity;
  };
  readonly assets?: {
    readonly logoUrl?: string;
    readonly logoDarkUrl?: string;
  };
}

export interface JsonSchemaProperty {
  readonly type: "string" | "number" | "integer" | "boolean" | "array" | "object";
  readonly description?: string;
  readonly enum?: readonly (string | number | boolean)[];
  readonly minLength?: number;
  readonly maxLength?: number;
  readonly pattern?: string;
  readonly format?: "url" | "public_https_url" | "hex_color";
  readonly minimum?: number;
  readonly maximum?: number;
  readonly minItems?: number;
  readonly maxItems?: number;
  readonly items?: JsonSchemaProperty;
  readonly properties?: Readonly<Record<string, JsonSchemaProperty>>;
  readonly required?: readonly string[];
  readonly additionalProperties?: boolean;
  readonly default?: unknown;
}

export interface PropsJsonSchemaObject {
  readonly type: "object";
  readonly properties: Readonly<Record<string, JsonSchemaProperty>>;
  readonly required?: readonly string[];
  readonly additionalProperties: false;
}

export interface ComponentManifestEntry {
  readonly componentType: string;
  readonly tier: 1 | 2 | 3;
  readonly roles: readonly SemanticRole[];
  readonly allowedSlots: readonly string[];
  readonly variants: readonly string[];
  readonly propsSchema: PropsJsonSchemaObject;
  readonly tokenOverridesAllowed: readonly TokenOverrideKey[];
  readonly supportsOfferBinding?: boolean;
  readonly supportsExperiment?: boolean;
  readonly rendererTarget: {
    readonly shopifySectionType?: string;
    readonly shopifyBlockHandle?: string;
    readonly shopifyBlockTarget?: ShopifyBlockTarget;
    readonly reactExportName?: string;
    readonly emailBlockType?: EmailBlockType;
    readonly mdxComponentName?: string;
  };
  readonly constraints?: {
    readonly maxPerPage?: number;
    readonly maxInlineJsBytes?: number;
    readonly minContrastRatio?: number;
  };
}

export interface ArchwayComponentManifestV1 {
  readonly schemaVersion: typeof COMPONENT_MANIFEST_SCHEMA_VERSION;
  readonly shopId: string;
  readonly themeAdapter: ThemeAdapter;
  readonly themeId?: string;
  readonly brandKit: ArchwayBrandKitV1;
  readonly components: readonly ComponentManifestEntry[];
}

export interface ArchwayMdxInline {
  readonly text: string;
  readonly bold?: boolean;
  readonly italic?: boolean;
  readonly code?: boolean;
  readonly href?: string;
}

export type ArchwayMdxVBlock =
  | {
      readonly kind: "heading";
      readonly level: 1 | 2 | 3 | 4 | 5 | 6;
      readonly inline: readonly ArchwayMdxInline[];
    }
  | {
      readonly kind: "paragraph" | "bulletItem" | "numberedItem" | "quote";
      readonly inline: readonly ArchwayMdxInline[];
    }
  | { readonly kind: "code"; readonly language: string; readonly text: string }
  | {
      readonly kind: "image";
      readonly src: string;
      readonly alt: string;
      readonly title?: string;
      readonly href?: string;
    }
  | { readonly kind: "divider" }
  | {
      readonly kind: "callout";
      readonly calloutType: string;
      readonly title: string;
      readonly inline: readonly ArchwayMdxInline[];
    }
  | {
      readonly kind: "pullquote";
      readonly author: string;
      readonly inline: readonly ArchwayMdxInline[];
    }
  | {
      readonly kind: "figure";
      readonly src: string;
      readonly alt: string;
      readonly caption: string;
      readonly width: string;
      readonly height: string;
    }
  | { readonly kind: "video"; readonly url: string }
  | { readonly kind: "rawMdx"; readonly text: string };

export interface PageStyleOverrides {
  readonly bg?: string;
  readonly surface?: string;
  readonly fg?: string;
  readonly accent?: string;
  readonly accentFg?: string;
  readonly radiusCardPx?: number;
}

export interface PageSectionVariant {
  readonly variantKey: string;
  readonly showIf?: ShowIfPredicate;
  readonly componentType?: string;
  readonly propsPatch: Readonly<Record<string, unknown>>;
}

export interface ArchwayPageBlock {
  readonly blockId: string;
  readonly role: SemanticRole;
  readonly componentType: string;
  readonly variant?: string;
  readonly props: Readonly<Record<string, unknown>>;
  readonly showOn?: ShowOnMode;
  readonly showIf?: ShowIfPredicate;
  readonly offerSlotKey?: string;
  readonly mdxBody?: readonly ArchwayMdxVBlock[];
  readonly universalRef?: UniversalRef;
  readonly lock?: NodeLockPolicy;
}

export interface ArchwayPageSection {
  readonly sectionId: string;
  readonly role: SemanticRole;
  readonly slot: string;
  readonly componentType: string;
  readonly variant?: string;
  readonly props: Readonly<Record<string, unknown>>;
  readonly styleOverrides?: PageStyleOverrides;
  readonly showOn?: ShowOnMode;
  readonly showIf?: ShowIfPredicate;
  readonly experimentKey?: string;
  readonly variants?: readonly PageSectionVariant[];
  readonly universalRef?: UniversalRef;
  readonly blocks?: readonly ArchwayPageBlock[];
  readonly lock?: NodeLockPolicy;
}

export interface ArchwayPageSeo {
  readonly title: string;
  readonly description?: string;
  readonly ogImageUrl?: string;
  readonly noIndex?: boolean;
}

export interface ArchwayPageDocumentV1 {
  readonly schemaVersion: typeof PAGE_DOCUMENT_SCHEMA_VERSION;
  readonly pageKey: string;
  readonly slug: string;
  readonly pageKind: PageKind;
  readonly seo: ArchwayPageSeo;
  readonly themeOverride?: Partial<ArchwayBrandKitColors>;
  readonly sections: readonly ArchwayPageSection[];
}

export interface EmailContentRepeat {
  readonly repeatFor: string;
  readonly itemAlias: string;
  readonly emptyFallback?: string;
}

export interface EmailBlockVariant {
  readonly variantId: string;
  readonly showIf: ShowIfPredicate;
  readonly content: Readonly<Record<string, unknown>>;
}

export interface EmailDocumentThemeDarkMode {
  readonly backgroundColor: string;
  readonly surfaceColor: string;
  readonly textColor: string;
}

export interface EmailDocumentTheme {
  readonly backgroundColor: string;
  readonly surfaceColor?: string;
  readonly textColor: string;
  readonly accentColor: string;
  readonly fontFamily: string;
  readonly headingFontFamily?: string;
  readonly buttonRadiusPx?: number;
  readonly darkMode?: Partial<EmailDocumentThemeDarkMode>;
}

export type EmailSectionLayout = Readonly<Record<string, unknown>>;
export type EmailBlockStyle = Readonly<Record<string, string | number | boolean>>;

export interface ArchwayEmailBlock {
  readonly blockId: string;
  readonly type: EmailBlockType;
  readonly role?: SemanticRole;
  readonly componentType?: string;
  readonly variant?: string;
  readonly column?: number | string;
  readonly style?: EmailBlockStyle;
  readonly showOn?: ShowOnMode;
  readonly showIf?: ShowIfPredicate;
  readonly variants?: readonly EmailBlockVariant[];
  readonly contentRepeat?: EmailContentRepeat;
  readonly universalRef?: UniversalRef;
  readonly htmlCleanHash?: string;
  readonly content?: Readonly<Record<string, unknown>>;
  readonly lock?: NodeLockPolicy;
}

export interface ArchwayEmailSection {
  readonly sectionId: string;
  readonly role?: SemanticRole;
  readonly componentType?: string;
  readonly variant?: string;
  readonly layout?: EmailSectionLayout;
  readonly showOn?: ShowOnMode;
  readonly showIf?: ShowIfPredicate;
  readonly universalRef?: UniversalRef;
  readonly lock?: NodeLockPolicy;
  readonly blocks: readonly ArchwayEmailBlock[];
}

export interface ArchwayEmailDocumentV1 {
  readonly schemaVersion: typeof EMAIL_DOCUMENT_SCHEMA_VERSION;
  readonly isMarketing?: boolean;
  readonly subject: string;
  readonly previewText?: string;
  readonly brandKitRef?: string;
  readonly documentTheme?: Partial<EmailDocumentTheme>;
  readonly sections: readonly ArchwayEmailSection[];
}

export type ArchwayDocumentV1 = ArchwayPageDocumentV1 | ArchwayEmailDocumentV1;

// --- Identifiers & Safety Guards ---

export const NODE_ID_PATTERN = /^[a-z][a-z0-9_-]{1,63}$/;
export const EMAIL_NODE_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/;
export const KEY_SLUG_PATTERN = /^[a-z][a-z0-9_-]{0,63}$/;
export const COMPONENT_TYPE_PATTERN = /^[a-z0-9_-]+\.[a-z0-9_-]+@[1-9]\d*$/;
export const PAGE_SLUG_PATTERN =
  /^\/?(?:[a-z0-9]+(?:-[a-z0-9]+)*(?:\/[a-z0-9]+(?:-[a-z0-9]+)*)*)?$/;
export const FIELD_PATH_PATTERN = /^[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)*$/;
export const REF_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/;
export const ITEM_ALIAS_PATTERN = /^[a-z_][a-z0-9_]{0,63}$/;
export const HEX_COLOR_PATTERN = /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/;
const EMAIL_CSS_COLOR_PATTERN =
  /^(?:#[0-9a-fA-F]{3,8}|(?:rgb|rgba|hsl|hsla)\(\s*[0-9.,%\s]+\s*\)|[a-zA-Z]{3,20})$/;
const SAFE_FONT_STACK_PATTERN = /^[a-zA-Z0-9,'"\s_-]{1,160}$/;
const UNSAFE_FONT_TOKEN_RE = /\b(?:url|expression|import|javascript|vbscript)\b/i;

const SEMANTIC_ROLE_SET: ReadonlySet<string> = new Set(SEMANTIC_ROLES);
const NODE_LOCK_MODE_SET: ReadonlySet<string> = new Set(NODE_LOCK_MODES);
const SHOW_ON_SET: ReadonlySet<string> = new Set(SHOW_ON_MODES);
const SHOW_IF_OP_SET: ReadonlySet<string> = new Set(SHOW_IF_OPS);
const PAGE_KIND_SET: ReadonlySet<string> = new Set(PAGE_KINDS);
const THEME_ADAPTER_SET: ReadonlySet<string> = new Set(THEME_ADAPTERS);
const SCALE_SET: ReadonlySet<string> = new Set(BRAND_TYPOGRAPHY_SCALES);
const DENSITY_SET: ReadonlySet<string> = new Set(BRAND_SHAPE_DENSITIES);
const TOKEN_OVERRIDE_SET: ReadonlySet<string> = new Set(TOKEN_OVERRIDE_KEYS);
const EMAIL_BLOCK_TYPE_SET: ReadonlySet<string> = new Set(EMAIL_BLOCK_TYPES);

export function isSafeNodeId(value: unknown): value is string {
  return typeof value === "string" && NODE_ID_PATTERN.test(value);
}

export function isSafeEmailNodeId(value: unknown): value is string {
  return typeof value === "string" && EMAIL_NODE_ID_PATTERN.test(value);
}

export function isSafeKeySlug(value: unknown): value is string {
  return typeof value === "string" && KEY_SLUG_PATTERN.test(value);
}

export function isSafeComponentType(value: unknown): value is string {
  return typeof value === "string" && value.length <= 128 && COMPONENT_TYPE_PATTERN.test(value);
}

export function isSafePageSlug(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length >= 1 &&
    value.length <= 128 &&
    !hasControlChar(value) &&
    !value.includes("..") &&
    PAGE_SLUG_PATTERN.test(value)
  );
}

export function isSafeFieldPath(value: unknown): value is string {
  if (typeof value !== "string" || value.length < 1 || value.length > 128) {
    return false;
  }
  if (!FIELD_PATH_PATTERN.test(value)) {
    return false;
  }
  return !value.split(".").some((segment) => FORBIDDEN_OBJECT_KEYS.has(segment));
}

export function isSafeRefId(value: unknown): value is string {
  return typeof value === "string" && REF_ID_PATTERN.test(value);
}

export function isHexColor(value: unknown): value is string {
  return typeof value === "string" && HEX_COLOR_PATTERN.test(value);
}

export function isSafeEmailCssColor(value: unknown): value is string {
  return typeof value === "string" && EMAIL_CSS_COLOR_PATTERN.test(value.trim());
}

export function isSafeFontStack(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const trimmed = value.trim();
  if (trimmed.length < 1 || trimmed.length > 160) return false;
  if (hasControlChar(trimmed) || !SAFE_FONT_STACK_PATTERN.test(trimmed)) return false;
  if (UNSAFE_FONT_TOKEN_RE.test(trimmed)) return false;
  let singleQuotes = 0;
  let doubleQuotes = 0;
  for (let i = 0; i < trimmed.length; i += 1) {
    if (trimmed[i] === "'") singleQuotes += 1;
    if (trimmed[i] === '"') doubleQuotes += 1;
  }
  return singleQuotes % 2 === 0 && doubleQuotes % 2 === 0;
}

const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const PUBLIC_TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9][a-z0-9-]{0,57}[a-z0-9])$/i;
const ANCHOR_URL_RE = /^#[a-zA-Z0-9][a-zA-Z0-9._:-]{0,254}$/;
const TEL_URL_BODY_RE = /^\+?[0-9][0-9().\-\s]{2,30}$/;
const SAFE_SHOPIFY_BLOCK_HANDLE_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const SHOPIFY_BLOCK_TARGET_SET: ReadonlySet<string> = new Set(SHOPIFY_BLOCK_TARGETS);

export type UrlValidationPolicy = "strict" | "editorial";

const VISUAL_STYLE_EXACT_NORMALIZED: ReadonlySet<string> = new Set([
  "style",
  "styles",
  "style_overrides",
  "class_name",
  "class",
  "css",
  "theme",
  "variant",
  "layout",
  "columns",
  "column",
  "column_count",
  "column_widths",
  "alignment",
  "align",
  "text_align",
  "justify",
  "direction",
  "orientation",
  "density",
  "spacing",
  "gap",
  "padding",
  "margin",
  "border",
  "outline",
  "radius",
  "shadow",
  "elevation",
  "opacity",
  "z_index",
  "display",
  "position",
  "overflow",
  "visibility",
  "width",
  "height",
  "min_width",
  "max_width",
  "min_height",
  "max_height",
  "aspect_ratio",
  "ratio",
  "size",
  "scale",
  "level",
  "heading_level",
  "heading_tag",
  "callout_type",
  "ordered",
  "font",
  "line_height",
  "letter_spacing",
  "text_transform",
  "text_decoration",
  "white_space",
  "word_break",
  "color",
  "colour",
  "bg",
  "fg",
  "surface",
  "muted_fg",
  "accent",
  "accent_fg",
  "background",
  "fill",
  "stroke",
  "tint",
  "gradient",
  "bold",
  "italic",
  "underline",
  "strikethrough",
  "render_mode",
  "html",
  "raw_html",
  "inline_style",
  "inline_code",
  "object_fit",
  "bgcolor",
  "line_clamp",
]);

const VISUAL_STYLE_PREFIX_TOKENS: ReadonlySet<string> = new Set([
  "padding",
  "margin",
  "border",
  "outline",
  "background",
  "bg",
  "font",
  "flex",
  "grid",
  "align",
  "justify",
  "layout",
  "theme",
  "style",
  "css",
  "gap",
  "spacing",
  "radius",
  "shadow",
  "gradient",
  "width",
  "height",
  "column",
  "columns",
  "color",
  "colour",
  "inset",
  "transform",
  "transition",
  "animation",
]);

const VISUAL_STYLE_SUFFIX_TOKENS: ReadonlySet<string> = new Set([
  "color",
  "colour",
  "bg",
  "fg",
  "shadow",
  "gradient",
  "font",
  "size",
  "weight",
  "radius",
  "padding",
  "margin",
  "border",
  "align",
  "alignment",
  "spacing",
  "gap",
  "width",
  "height",
  "opacity",
  "theme",
  "style",
  "styles",
  "class",
  "classes",
  "css",
  "variant",
  "layout",
  "column",
  "columns",
  "cols",
  "position",
  "ratio",
  "direction",
  "orientation",
  "display",
  "level",
  "scale",
  "html",
  "family",
]);

const VISUAL_STYLE_ANYWHERE_TOKENS: ReadonlySet<string> = new Set([
  "font",
  "fonts",
  "padding",
  "margin",
  "color",
  "colors",
  "colour",
  "colours",
  "bg",
  "background",
  "backgrounds",
  "border",
  "borders",
  "radius",
  "shadow",
  "shadows",
  "align",
  "alignment",
  "width",
  "height",
  "spacing",
  "gap",
  "opacity",
  "gradient",
  "gradients",
  "theme",
  "style",
  "styles",
  "css",
  "layout",
  "column",
  "columns",
  "class",
  "classes",
  "bold",
  "italic",
  "underline",
  "strikethrough",
  "sizes",
]);

const VISUAL_STYLE_UNIT_SUFFIXES: ReadonlySet<string> = new Set(["px", "em", "rem", "pct"]);

function tokenizePropKey(key: string): string[] {
  const tokens: string[] = [];
  let start = -1;
  const len = key.length;
  for (let i = 0; i < len; i += 1) {
    const code = key.charCodeAt(i);
    const isSep = code === 95 || code === 45 || code === 32; // '_', '-', ' '
    if (isSep) {
      if (start !== -1) {
        tokens.push(key.slice(start, i).toLowerCase());
        start = -1;
      }
      continue;
    }
    const isUpper = code >= 65 && code <= 90;
    if (start === -1) {
      start = i;
      continue;
    }
    if (isUpper) {
      const prevCode = key.charCodeAt(i - 1);
      const prevIsLowerOrDigit =
        (prevCode >= 97 && prevCode <= 122) || (prevCode >= 48 && prevCode <= 57);
      const nextIsLower =
        i + 1 < len && key.charCodeAt(i + 1) >= 97 && key.charCodeAt(i + 1) <= 122;
      if (prevIsLowerOrDigit || (prevCode >= 65 && prevCode <= 90 && nextIsLower)) {
        tokens.push(key.slice(start, i).toLowerCase());
        start = i;
      }
    }
  }
  if (start !== -1) {
    tokens.push(key.slice(start).toLowerCase());
  }
  return tokens;
}

export function isVisualStylePropKey(key: string): boolean {
  const rawTokens = tokenizePropKey(key);
  if (rawTokens.length === 0) return false;
  const tokens = rawTokens.map((t) => {
    const stripped = t.replace(/\d+$/, "");
    return stripped.length > 0 ? stripped : t;
  });
  const normalized = tokens.join("_");
  if (VISUAL_STYLE_EXACT_NORMALIZED.has(normalized)) return true;

  const first = tokens[0]!;
  if (VISUAL_STYLE_PREFIX_TOKENS.has(first)) return true;
  if (
    tokens.length >= 2 &&
    (first === "min" || first === "max") &&
    (tokens[1] === "width" || tokens[1] === "height")
  ) {
    return true;
  }

  for (const token of tokens) {
    if (VISUAL_STYLE_ANYWHERE_TOKENS.has(token)) return true;
  }

  const trimmedTokens =
    tokens.length >= 2 &&
    (tokens[tokens.length - 1] === "mobile" ||
      tokens[tokens.length - 1] === "tablet" ||
      tokens[tokens.length - 1] === "desktop")
      ? tokens.slice(0, -1)
      : tokens;
  const last = trimmedTokens[trimmedTokens.length - 1]!;
  if (VISUAL_STYLE_SUFFIX_TOKENS.has(last)) return true;
  if (trimmedTokens.length >= 2 && VISUAL_STYLE_UNIT_SUFFIXES.has(last)) {
    const beforeUnit = trimmedTokens[trimmedTokens.length - 2]!;
    if (VISUAL_STYLE_SUFFIX_TOKENS.has(beforeUnit)) return true;
  }
  return false;
}

const PRE_WRAPPED_JSX_TAG_RE = /<(?:\/\s*)?(?:[A-Za-z_$][A-Za-z0-9_$:.-]*(?:[\s/>{]|$)|>)/;
const STARTS_WITH_JSX_OR_EXPR_RE = /^\s*[<{]/;
const MDX_MODULE_STATEMENT_RE = /(?:^|[\r\n])[^\S\r\n]*(?:import|export)(?:\s|[*{"'])/;

function hasMdxExpressionLinear(value: string): boolean {
  const open = value.indexOf("{");
  return open !== -1 && value.indexOf("}", open + 1) !== -1;
}

export function isPreWrappedJsxTag(value: unknown): boolean {
  return (
    typeof value === "string" &&
    (STARTS_WITH_JSX_OR_EXPR_RE.test(value) ||
      PRE_WRAPPED_JSX_TAG_RE.test(value) ||
      MDX_MODULE_STATEMENT_RE.test(value) ||
      hasMdxExpressionLinear(value))
  );
}

function isPrivateOrDisallowedHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/\.$/, "");
  if (
    lower.length === 0 ||
    lower === "localhost" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".local") ||
    lower.endsWith(".internal") ||
    lower.endsWith(".arpa")
  ) {
    return true;
  }
  // Reject IPv6 brackets and bare IPv4 literals.
  if (lower.startsWith("[") || lower.includes(":") || /^\d+(?:\.\d+)*$/.test(lower)) {
    return true;
  }
  const labels = lower.split(".");
  if (labels.length < 2) {
    return true;
  }
  for (const label of labels) {
    if (!DNS_LABEL_RE.test(label)) {
      return true;
    }
  }
  const tld = labels.at(-1) ?? "";
  return !PUBLIC_TLD_RE.test(tld);
}

export function isSafePublicHttpsUrl(value: unknown): value is string {
  if (typeof value !== "string" || value.length < 10 || value.length > 2048) {
    return false;
  }
  if (hasControlChar(value) || /\s/.test(value)) {
    return false;
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:") return false;
  if (parsed.username !== "" || parsed.password !== "") return false;
  if (isPrivateOrDisallowedHostname(parsed.hostname)) return false;
  return true;
}

export function isSafeRelativePath(value: unknown): value is string {
  if (typeof value !== "string" || value.length < 1 || value.length > 2048) {
    return false;
  }
  if (!value.startsWith("/") || value.startsWith("//")) return false;
  if (hasControlChar(value) || /\s/.test(value) || value.includes("\\")) return false;
  const pathOnly = value.split(/[?#]/, 1)[0] ?? "";
  const segments = pathOnly.split("/");
  for (const seg of segments) {
    if (seg === "..") return false;
  }
  return true;
}

export function isSafeAnchorUrl(value: unknown): value is string {
  if (typeof value !== "string" || value.length < 2 || value.length > 256) {
    return false;
  }
  if (hasControlChar(value) || /\s/.test(value)) return false;
  return ANCHOR_URL_RE.test(value);
}

const MAILTO_PARAM_NAME_RE = /^[a-zA-Z][a-zA-Z0-9-]{0,31}$/;
const ENCODED_CRLF_RE = /%0[ad]/i;

export function isSafeMailtoUrl(value: unknown): value is string {
  if (typeof value !== "string" || value.length < 10 || value.length > 512) {
    return false;
  }
  if (hasControlChar(value) || /[<>'"\s]/.test(value) || ENCODED_CRLF_RE.test(value)) {
    return false;
  }
  if (!/^mailto:/i.test(value)) return false;
  const rest = value.slice(7);
  const queryIdx = rest.indexOf("?");
  const recipientsPart = queryIdx === -1 ? rest : rest.slice(0, queryIdx);
  const queryPart = queryIdx === -1 ? undefined : rest.slice(queryIdx + 1);
  if (recipientsPart.length === 0) return false;
  if (queryPart !== undefined) {
    if (DANGEROUS_URI_SCHEME_RE.test(queryPart)) return false;
    let decodedQuery = queryPart;
    try {
      decodedQuery = decodeURIComponent(queryPart);
    } catch {
      return false;
    }
    if (DANGEROUS_URI_SCHEME_RE.test(decodedQuery) || hasControlChar(decodedQuery)) {
      return false;
    }
    if (queryPart.length > 0) {
      for (const pair of queryPart.split("&")) {
        if (pair.length === 0) return false;
        const eq = pair.indexOf("=");
        const rawName = eq === -1 ? pair : pair.slice(0, eq);
        if (!MAILTO_PARAM_NAME_RE.test(rawName)) return false;
        if (rawName.toLowerCase() === "bcc") return false;
      }
    }
  }
  const recipients = recipientsPart.split(",");
  if (recipients.length === 0 || recipients.length > 10) return false;
  for (const addr of recipients) {
    const at = addr.indexOf("@");
    if (at <= 0 || at !== addr.lastIndexOf("@") || at >= addr.length - 3) {
      return false;
    }
    const local = addr.slice(0, at);
    const domain = addr.slice(at + 1);
    for (let i = 0; i < local.length; i += 1) {
      if (!isEmailLocalChar(local.charCodeAt(i))) return false;
    }
    if (isPrivateOrDisallowedHostname(domain)) return false;
  }
  return true;
}

export function isSafeTelUrl(value: unknown): value is string {
  if (typeof value !== "string" || value.length < 7 || value.length > 64) {
    return false;
  }
  if (hasControlChar(value)) return false;
  if (!/^tel:/i.test(value)) return false;
  const body = value.slice(4);
  if (!TEL_URL_BODY_RE.test(body)) return false;
  let digits = 0;
  for (let i = 0; i < body.length; i += 1) {
    if (isAsciiDigit(body.charCodeAt(i))) digits += 1;
  }
  return digits >= 3;
}

export function isSafeEditorialUrl(value: unknown): value is string {
  return (
    isSafeRelativePath(value) ||
    isSafePublicHttpsUrl(value) ||
    isSafeAnchorUrl(value) ||
    isSafeMailtoUrl(value) ||
    isSafeTelUrl(value)
  );
}

export function isSafeUrl(value: unknown, policy: UrlValidationPolicy = "strict"): value is string {
  return policy === "editorial"
    ? isSafeEditorialUrl(value)
    : isSafeRelativePath(value) || isSafePublicHttpsUrl(value);
}

// --- Secret / PII / XSS Scanners ---

export interface SecurityFinding {
  readonly kind: "secret" | "pii" | "xss";
  readonly path: string;
  readonly label: string;
}

export interface ScanForSecretsOptions {
  readonly basePath?: string;
  readonly flagEmails?: boolean;
  readonly maxDepth?: number;
}

const ALLOWED_SECRET_REF_KEYS: ReadonlySet<string> = new Set([
  "$secretRef",
  "secretSlotRef",
  "secretKeyRef",
  "webhookSecretSlotRef",
  "hasSecret",
  ...MANIFEST_SAFE_METADATA_KEYS,
]);

const FORBIDDEN_SECRET_KEY_RE =
  /(?:^|_|[a-z])(?:Secret|Token|Password|Passwd|ApiKey|PrivateKey|Credential)(?:$|_)|(?:^|_)(?:secret|token|password|passwd|apikey|api_key|privatekey|private_key|authorization|credential)(?:$|_)/;

const PEM_PRIVATE_KEY_RE = new RegExp(
  [`${"-".repeat(5)}BEG`, "IN [A-Z ]*PRIV", `ATE KEY${"-".repeat(5)}`].join(""),
);

const SECRET_VALUE_PATTERNS: ReadonlyArray<{ readonly label: string; readonly regex: RegExp }> = [
  { label: "Shopify Admin token", regex: /\bshp(?:at|ca|pa|ss|ua)_[A-Za-z0-9_-]{16,}\b/ },
  { label: "Stripe API or webhook secret", regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/ },
  { label: "Webhook signing secret", regex: /\bwhsec_[A-Za-z0-9]{16,}\b/ },
  { label: "Doppler service or API token", regex: /\bdp\.(?:st|sa|pt|ct)\.[A-Za-z0-9._-]{16,}\b/ },
  { label: "AWS access key", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  {
    label: "GitHub token",
    regex: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  },
  { label: "Authorization header token", regex: /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{16,}\b/i },
  { label: "PEM private key", regex: PEM_PRIVATE_KEY_RE },
];

const PROVIDER_KEY_PREFIXES = [
  "sk-ant-",
  "sk-proj-",
  "xoxb-",
  "xoxa-",
  "xoxp-",
  "xoxr-",
  "xoxs-",
] as const;

const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/;
const DANGEROUS_URI_SCHEME_RE = /\b(?:javascript|vbscript)\s*:|\bdata\s*:\s*text\/html\b/i;
const STANDALONE_EVENT_HANDLER_RE =
  /\bon(?:abort|animationend|animationstart|auxclick|beforeinput|beforetoggle|blur|canplay|canplaythrough|change|click|compositionend|compositionstart|contextmenu|copy|cut|dblclick|drag|dragend|dragenter|dragleave|dragover|dragstart|drop|durationchange|emptied|ended|error|focus|focusin|focusout|hashchange|input|invalid|keydown|keypress|keyup|load|loadeddata|loadedmetadata|loadstart|message|mousedown|mouseenter|mouseleave|mousemove|mouseout|mouseover|mouseup|pageshow|paste|pause|play|playing|pointerdown|pointerenter|pointerleave|pointermove|pointerup|popstate|progress|ratechange|reset|resize|scroll|seeked|seeking|select|stalled|submit|suspend|timeupdate|toggle|touchcancel|touchend|touchmove|touchstart|transitionend|unload|volumechange|waiting|wheel)\s*=/i;

function isAsciiWhitespace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d || code === 0x0c;
}

/**
 * Linear O(n) scanner for `<script` / `</script` tags with zero regex backtracking.
 */
export function hasScriptTagLinear(text: string): boolean {
  const len = text.length;
  for (let i = 0; i < len; i += 1) {
    if (text.charCodeAt(i) !== 60) continue; // '<'
    let j = i + 1;
    while (j < len && isAsciiWhitespace(text.charCodeAt(j))) j += 1;
    if (j < len && text.charCodeAt(j) === 47) {
      j += 1;
      while (j < len && isAsciiWhitespace(text.charCodeAt(j))) j += 1;
    }
    if (j + 6 <= len) {
      const slice = text.slice(j, j + 6).toLowerCase();
      if (slice === "script") {
        const after = j + 6;
        if (after === len || !isWordChar(text.charCodeAt(after))) {
          return true;
        }
      }
    }
  }
  return false;
}

/**
 * Linear O(n) scanner for inline HTML tag event handlers (`<... on<event>=`) with zero backtracking.
 * After the first `<` anywhere in `text`, scans linearly for any word-boundary `on[a-z]{2,}\s*=`
 * regardless of quote or tag state so browser-parsed payloads with unclosed quotes cannot hide handlers.
 */
export function hasHtmlTagEventHandlerLinear(text: string): boolean {
  const firstLt = text.indexOf("<");
  if (firstLt === -1) return false;
  const len = text.length;
  let i = firstLt + 1;
  while (i < len) {
    const code = text.charCodeAt(i);
    if (
      (code === 111 || code === 79) && // 'o' | 'O'
      i + 1 < len &&
      (text.charCodeAt(i + 1) === 110 || text.charCodeAt(i + 1) === 78) && // 'n' | 'N'
      (i === 0 || !isWordChar(text.charCodeAt(i - 1)))
    ) {
      let k = i + 2;
      while (k < len && isAsciiLetter(text.charCodeAt(k))) {
        k += 1;
      }
      const attrLen = k - (i + 2);
      if (attrLen >= 2) {
        let eq = k;
        while (eq < len && isAsciiWhitespace(text.charCodeAt(eq))) {
          eq += 1;
        }
        if (eq < len && text.charCodeAt(eq) === 61) {
          return true;
        }
      }
      i = k;
      continue;
    }
    i += 1;
  }
  return false;
}

function isAsciiLetter(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isAsciiDigit(code: number): boolean {
  return code >= 48 && code <= 57;
}

function isWordChar(code: number): boolean {
  return isAsciiLetter(code) || isAsciiDigit(code) || code === 95;
}

function isBase64UrlChar(code: number): boolean {
  return isWordChar(code) || code === 45;
}

function isEmailLocalChar(code: number): boolean {
  return (
    isAsciiLetter(code) ||
    isAsciiDigit(code) ||
    code === 46 ||
    code === 95 ||
    code === 37 ||
    code === 43 ||
    code === 45
  );
}

function isEmailDomainChar(code: number): boolean {
  return isAsciiLetter(code) || isAsciiDigit(code) || code === 46 || code === 45;
}

function isUrlSchemeChar(code: number): boolean {
  return isAsciiLetter(code) || isAsciiDigit(code) || code === 43 || code === 46 || code === 45;
}

export function hasEmailPii(text: string): boolean {
  let at = text.indexOf("@");
  while (at !== -1) {
    if (at > 0 && isEmailLocalChar(text.charCodeAt(at - 1))) {
      let end = at + 1;
      while (end < text.length && isEmailDomainChar(text.charCodeAt(end))) {
        end += 1;
      }
      for (let dot = at + 2; dot + 2 < end; dot += 1) {
        if (
          text.charCodeAt(dot) === 46 &&
          isAsciiLetter(text.charCodeAt(dot + 1)) &&
          isAsciiLetter(text.charCodeAt(dot + 2))
        ) {
          return true;
        }
      }
    }
    at = text.indexOf("@", at + 1);
  }
  return false;
}

export function hasUrlCredentials(text: string): boolean {
  let pos = text.indexOf("://");
  while (pos !== -1) {
    const floor = Math.max(0, pos - 32);
    let start = pos;
    while (start > floor && isUrlSchemeChar(text.charCodeAt(start - 1))) {
      start -= 1;
    }
    let hasScheme = false;
    for (let p = start; p < pos; p += 1) {
      if (isAsciiLetter(text.charCodeAt(p)) && (p === 0 || !isWordChar(text.charCodeAt(p - 1)))) {
        hasScheme = true;
        break;
      }
    }
    if (hasScheme) {
      const authorityStart = pos + 3;
      let authorityEnd = authorityStart;
      while (authorityEnd < text.length) {
        const code = text.charCodeAt(authorityEnd);
        if (code === 47 || code === 63 || code === 35 || /\s/.test(String.fromCharCode(code))) {
          break;
        }
        authorityEnd += 1;
      }
      const authority = text.slice(authorityStart, authorityEnd);
      const colon = authority.indexOf(":");
      if (colon > 0 && !authority.slice(0, colon).includes("@")) {
        const at = authority.indexOf("@", colon + 1);
        if (at > colon + 1 && at < authority.length - 1) {
          return true;
        }
      }
    }
    pos = text.indexOf("://", pos + 3);
  }
  return false;
}

function hasProviderApiKey(text: string): boolean {
  let i = 0;
  while (i < text.length) {
    if (!isBase64UrlChar(text.charCodeAt(i))) {
      i += 1;
      continue;
    }
    let end = i;
    while (end < text.length && isBase64UrlChar(text.charCodeAt(end))) {
      end += 1;
    }
    let lastEnd = -1;
    for (let e = end - 1; e >= i; e -= 1) {
      if (!isWordChar(text.charCodeAt(e))) continue;
      if (e + 1 === end || !isWordChar(text.charCodeAt(e + 1))) {
        lastEnd = e;
        break;
      }
    }
    if (lastEnd >= 0) {
      for (let j = i; j < end; j += 1) {
        if (j > i && text.charCodeAt(j - 1) !== 45) continue;
        for (const prefix of PROVIDER_KEY_PREFIXES) {
          if (text.startsWith(prefix, j) && lastEnd >= j + prefix.length + 15) {
            return true;
          }
        }
      }
    }
    i = end;
  }
  return false;
}

export function scanStringForThreats(
  text: string,
  path = "$",
  options: { readonly flagEmails?: boolean } = {},
): readonly SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  for (const rule of SECRET_VALUE_PATTERNS) {
    if (rule.regex.test(text)) {
      findings.push({ kind: "secret", path, label: rule.label });
    }
  }
  if (hasProviderApiKey(text)) {
    findings.push({ kind: "secret", path, label: "Provider API token" });
  }
  if (hasUrlCredentials(text)) {
    findings.push({ kind: "secret", path, label: "Embedded URL credentials" });
  }
  if (SSN_RE.test(text)) {
    findings.push({ kind: "pii", path, label: "US SSN PII" });
  }
  if (options.flagEmails === true && hasEmailPii(text)) {
    findings.push({ kind: "pii", path, label: "Email address PII" });
  }
  if (hasScriptTagLinear(text)) {
    findings.push({ kind: "xss", path, label: "Raw <script> tag" });
  }
  if (DANGEROUS_URI_SCHEME_RE.test(text)) {
    findings.push({ kind: "xss", path, label: "Unsafe URI scheme" });
  }
  if (hasHtmlTagEventHandlerLinear(text) || STANDALONE_EVENT_HANDLER_RE.test(text)) {
    findings.push({ kind: "xss", path, label: "Inline HTML event handler" });
  }

  return findings;
}

export function scanForSecretsOrPii(
  value: unknown,
  options: ScanForSecretsOptions = {},
): readonly SecurityFinding[] {
  const maxDepth = options.maxDepth ?? 32;
  const findings: SecurityFinding[] = [];
  const seen = new Set<object>();

  const walk = (node: unknown, path: string, depth: number): void => {
    if (depth > maxDepth || node === null || node === undefined) return;
    if (typeof node === "string") {
      for (const hit of scanStringForThreats(
        node,
        path,
        options.flagEmails !== undefined ? { flagEmails: options.flagEmails } : {},
      )) {
        findings.push(hit);
      }
      return;
    }
    if (typeof node !== "object") return;
    if (seen.has(node)) return;
    seen.add(node);

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        walk(node[i], `${path}[${i}]`, depth + 1);
      }
      return;
    }

    for (const [key, child] of Object.entries(node as Record<string, unknown>)) {
      const nextPath = path === "$" ? key : `${path}.${key}`;
      if (
        !ALLOWED_SECRET_REF_KEYS.has(key) &&
        FORBIDDEN_SECRET_KEY_RE.test(key) &&
        typeof child === "string" &&
        child.trim().length > 0
      ) {
        findings.push({ kind: "secret", path: nextPath, label: "Suspicious secret property name" });
      }
      walk(child, nextPath, depth + 1);
    }
  };

  walk(value, options.basePath ?? "$", 0);
  return findings;
}

// --- Validation Helpers ---

function pushUnexpectedKeys(
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  path: string,
  errors: ValidationIssue[],
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      errors.push({
        path: path ? `${path}.${key}` : key,
        code: "unexpected_property",
        message: `Unexpected property "${key}" is not allowed.`,
      });
    }
  }
}

function checkSafety(input: unknown, basePath: string, errors: ValidationIssue[]): boolean {
  const failure = inspectObjectSafety(input, basePath);
  if (failure !== null) {
    errors.push({
      path: failure.path,
      code: failure.kind,
      message: `Unsafe input structure (${failure.kind}) at "${failure.path}".`,
    });
    return false;
  }
  return true;
}

// --- ShowIfPredicate Validator ---

const SHOW_IF_KEYS: ReadonlySet<string> = new Set(["field", "op", "value"]);

export function validateShowIfPredicate(
  input: unknown,
  path = "showIf",
): ValidationResult<ShowIfPredicate> {
  const errors: ValidationIssue[] = [];
  if (!checkSafety(input, path, errors)) return { ok: false, errors };
  if (!isPlainObject(input)) {
    return {
      ok: false,
      errors: [{ path, code: "invalid_type", message: "showIf predicate must be a plain object." }],
    };
  }

  pushUnexpectedKeys(input, SHOW_IF_KEYS, path, errors);

  const field = input["field"];
  if (!isSafeFieldPath(field)) {
    errors.push({
      path: `${path}.field`,
      code: "invalid_field_path",
      message:
        "showIf.field must be a dot-separated identifier path with no prototype pollution segments.",
    });
  }

  const op = input["op"];
  if (typeof op !== "string" || !SHOW_IF_OP_SET.has(op)) {
    errors.push({
      path: `${path}.op`,
      code: "invalid_enum",
      message: `showIf.op must be one of: ${SHOW_IF_OPS.join(", ")}.`,
    });
  }

  const hasValue = hasOwn(input, "value") && input["value"] !== undefined;
  const rawValue = input["value"];

  if (op === "exists" || op === "not_exists") {
    if (hasValue) {
      errors.push({
        path: `${path}.value`,
        code: "unexpected_value",
        message: `showIf.value must be omitted when op is "${op}".`,
      });
    }
  } else if (op === "gt" || op === "gte" || op === "lt" || op === "lte") {
    if (typeof rawValue !== "number" || !Number.isFinite(rawValue)) {
      errors.push({
        path: `${path}.value`,
        code: "invalid_type",
        message: `showIf.value must be a finite number when op is "${op}".`,
      });
    }
  } else if (op === "eq" || op === "neq") {
    const validScalar =
      rawValue === null ||
      typeof rawValue === "string" ||
      typeof rawValue === "boolean" ||
      (typeof rawValue === "number" && Number.isFinite(rawValue));
    if (!hasValue || !validScalar) {
      errors.push({
        path: `${path}.value`,
        code: "invalid_type",
        message: `showIf.value must be a string, finite number, boolean, or null when op is "${op}".`,
      });
    }
  }

  if (errors.length > 0) return { ok: false, errors };

  const out: ShowIfPredicate = {
    field: field as string,
    op: op as ShowIfOp,
    ...(hasValue ? { value: rawValue as string | number | boolean | null } : {}),
  };
  return { ok: true, value: out };
}

// --- NodeLockPolicy Validator ---

const LOCK_KEYS: ReadonlySet<string> = new Set(["mode", "editableProps", "reason"]);

export function validateNodeLockPolicy(
  input: unknown,
  path = "lock",
): ValidationResult<NodeLockPolicy> {
  const errors: ValidationIssue[] = [];
  if (!checkSafety(input, path, errors)) return { ok: false, errors };
  if (!isPlainObject(input)) {
    return {
      ok: false,
      errors: [{ path, code: "invalid_type", message: "lock policy must be a plain object." }],
    };
  }

  pushUnexpectedKeys(input, LOCK_KEYS, path, errors);

  const mode = input["mode"];
  if (typeof mode !== "string" || !NODE_LOCK_MODE_SET.has(mode)) {
    errors.push({
      path: `${path}.mode`,
      code: "invalid_enum",
      message: `lock.mode must be one of: ${NODE_LOCK_MODES.join(", ")}.`,
    });
  }

  let editableProps: string[] | undefined;
  if (hasOwn(input, "editableProps") && input["editableProps"] !== undefined) {
    const raw = input["editableProps"];
    if (!Array.isArray(raw) || raw.length > 64) {
      errors.push({
        path: `${path}.editableProps`,
        code: "invalid_type",
        message: "lock.editableProps must be an array of at most 64 prop keys.",
      });
    } else {
      editableProps = [];
      for (let i = 0; i < raw.length; i += 1) {
        const key = raw[i];
        if (
          typeof key !== "string" ||
          key.length < 1 ||
          key.length > 64 ||
          hasControlChar(key) ||
          FORBIDDEN_OBJECT_KEYS.has(key)
        ) {
          errors.push({
            path: `${path}.editableProps[${i}]`,
            code: "invalid_identifier",
            message: "editableProps entries must be safe non-empty strings.",
          });
        } else {
          editableProps.push(key);
        }
      }
    }
  }

  let reason: string | undefined;
  if (hasOwn(input, "reason") && input["reason"] !== undefined) {
    const rawReason = input["reason"];
    if (
      typeof rawReason !== "string" ||
      rawReason.length > 512 ||
      hasControlChar(rawReason, true)
    ) {
      errors.push({
        path: `${path}.reason`,
        code: "invalid_type",
        message: "lock.reason must be a string up to 512 characters.",
      });
    } else {
      reason = rawReason;
    }
  }

  if (errors.length > 0) return { ok: false, errors };

  return {
    ok: true,
    value: {
      mode: mode as NodeLockMode,
      ...(editableProps !== undefined ? { editableProps } : {}),
      ...(reason !== undefined ? { reason } : {}),
    },
  };
}

// --- UniversalRef Validator ---

const UNIVERSAL_REF_KEYS: ReadonlySet<string> = new Set(["sharedId", "versionId"]);

export function validateUniversalRef(
  input: unknown,
  path = "universalRef",
): ValidationResult<UniversalRef> {
  const errors: ValidationIssue[] = [];
  if (!checkSafety(input, path, errors)) return { ok: false, errors };
  if (!isPlainObject(input)) {
    return {
      ok: false,
      errors: [{ path, code: "invalid_type", message: "universalRef must be a plain object." }],
    };
  }

  pushUnexpectedKeys(input, UNIVERSAL_REF_KEYS, path, errors);

  const sharedId = input["sharedId"];
  const versionId = input["versionId"];
  if (!isSafeRefId(sharedId)) {
    errors.push({
      path: `${path}.sharedId`,
      code: "invalid_identifier",
      message: "universalRef.sharedId must be a safe non-empty identifier.",
    });
  }
  if (!isSafeRefId(versionId)) {
    errors.push({
      path: `${path}.versionId`,
      code: "invalid_identifier",
      message: "universalRef.versionId must be a safe non-empty identifier.",
    });
  }

  if (errors.length > 0) return { ok: false, errors };
  return {
    ok: true,
    value: { sharedId: sharedId as string, versionId: versionId as string },
  };
}

// --- Brand Kit (`archway-brand-kit/1`) ---

const BRAND_KIT_TOP_KEYS: ReadonlySet<string> = new Set([
  "schemaVersion",
  "colors",
  "typography",
  "shape",
  "assets",
]);
const BRAND_COLORS_KEYS = [
  "bg",
  "surface",
  "fg",
  "mutedFg",
  "accent",
  "accentFg",
  "border",
] as const;
const BRAND_COLORS_KEY_SET: ReadonlySet<string> = new Set(BRAND_COLORS_KEYS);
const BRAND_TYPO_KEYS: ReadonlySet<string> = new Set(["displayFont", "bodyFont", "scale"]);
const BRAND_SHAPE_KEYS: ReadonlySet<string> = new Set([
  "radiusCardPx",
  "radiusButtonPx",
  "density",
]);
const BRAND_ASSETS_KEYS: ReadonlySet<string> = new Set(["logoUrl", "logoDarkUrl"]);

export function validateBrandKit(
  input: unknown,
  path = "brandKit",
): ValidationResult<ArchwayBrandKitV1> {
  const errors: ValidationIssue[] = [];
  if (!checkSafety(input, path, errors)) return { ok: false, errors };
  if (!isPlainObject(input)) {
    return {
      ok: false,
      errors: [{ path, code: "invalid_type", message: "Brand kit must be a plain object." }],
    };
  }

  pushUnexpectedKeys(input, BRAND_KIT_TOP_KEYS, path, errors);

  if (input["schemaVersion"] !== BRAND_KIT_SCHEMA_VERSION) {
    errors.push({
      path: `${path}.schemaVersion`,
      code: "invalid_schema_version",
      message: `schemaVersion must equal "${BRAND_KIT_SCHEMA_VERSION}".`,
    });
  }

  const colorsRaw = input["colors"];
  const colorsOut: Record<string, string> = {};
  if (!isPlainObject(colorsRaw)) {
    errors.push({
      path: `${path}.colors`,
      code: "invalid_type",
      message: "colors must be an object.",
    });
  } else {
    pushUnexpectedKeys(colorsRaw, BRAND_COLORS_KEY_SET, `${path}.colors`, errors);
    for (const key of BRAND_COLORS_KEYS) {
      const c = colorsRaw[key];
      if (!isHexColor(c)) {
        errors.push({
          path: `${path}.colors.${key}`,
          code: "invalid_hex_color",
          message: `colors.${key} must be a #RGB or #RRGGBB hex color.`,
        });
      } else {
        colorsOut[key] = c;
      }
    }
  }

  const typoRaw = input["typography"];
  let displayFont = "";
  let bodyFont = "";
  let scale: BrandTypographyScale = "balanced";
  if (!isPlainObject(typoRaw)) {
    errors.push({
      path: `${path}.typography`,
      code: "invalid_type",
      message: "typography must be an object.",
    });
  } else {
    pushUnexpectedKeys(typoRaw, BRAND_TYPO_KEYS, `${path}.typography`, errors);
    if (!isSafeFontStack(typoRaw["displayFont"])) {
      errors.push({
        path: `${path}.typography.displayFont`,
        code: "invalid_font_stack",
        message: "typography.displayFont must be a safe CSS font stack.",
      });
    } else {
      displayFont = typoRaw["displayFont"].trim();
    }
    if (!isSafeFontStack(typoRaw["bodyFont"])) {
      errors.push({
        path: `${path}.typography.bodyFont`,
        code: "invalid_font_stack",
        message: "typography.bodyFont must be a safe CSS font stack.",
      });
    } else {
      bodyFont = typoRaw["bodyFont"].trim();
    }
    const rawScale = typoRaw["scale"];
    if (typeof rawScale !== "string" || !SCALE_SET.has(rawScale)) {
      errors.push({
        path: `${path}.typography.scale`,
        code: "invalid_enum",
        message: `typography.scale must be one of: ${BRAND_TYPOGRAPHY_SCALES.join(", ")}.`,
      });
    } else {
      scale = rawScale as BrandTypographyScale;
    }
  }

  const shapeRaw = input["shape"];
  let radiusCardPx = 0;
  let radiusButtonPx = 0;
  let density: BrandShapeDensity = "normal";
  if (!isPlainObject(shapeRaw)) {
    errors.push({
      path: `${path}.shape`,
      code: "invalid_type",
      message: "shape must be an object.",
    });
  } else {
    pushUnexpectedKeys(shapeRaw, BRAND_SHAPE_KEYS, `${path}.shape`, errors);
    const rc = shapeRaw["radiusCardPx"];
    if (typeof rc !== "number" || !Number.isFinite(rc) || rc < 0 || rc > 32) {
      errors.push({
        path: `${path}.shape.radiusCardPx`,
        code: "out_of_range",
        message: "shape.radiusCardPx must be a number between 0 and 32.",
      });
    } else {
      radiusCardPx = rc;
    }
    const rb = shapeRaw["radiusButtonPx"];
    if (typeof rb !== "number" || !Number.isFinite(rb) || rb < 0 || rb > 999) {
      errors.push({
        path: `${path}.shape.radiusButtonPx`,
        code: "out_of_range",
        message: "shape.radiusButtonPx must be a number between 0 and 999.",
      });
    } else {
      radiusButtonPx = rb;
    }
    const rawDensity = shapeRaw["density"];
    if (typeof rawDensity !== "string" || !DENSITY_SET.has(rawDensity)) {
      errors.push({
        path: `${path}.shape.density`,
        code: "invalid_enum",
        message: `shape.density must be one of: ${BRAND_SHAPE_DENSITIES.join(", ")}.`,
      });
    } else {
      density = rawDensity as BrandShapeDensity;
    }
  }

  let assets: { readonly logoUrl?: string; readonly logoDarkUrl?: string } | undefined;
  if (hasOwn(input, "assets") && input["assets"] !== undefined) {
    const assetsRaw = input["assets"];
    if (!isPlainObject(assetsRaw)) {
      errors.push({
        path: `${path}.assets`,
        code: "invalid_type",
        message: "assets must be an object.",
      });
    } else {
      pushUnexpectedKeys(assetsRaw, BRAND_ASSETS_KEYS, `${path}.assets`, errors);
      let logoUrl: string | undefined;
      let logoDarkUrl: string | undefined;
      if (hasOwn(assetsRaw, "logoUrl") && assetsRaw["logoUrl"] !== undefined) {
        if (!isSafePublicHttpsUrl(assetsRaw["logoUrl"])) {
          errors.push({
            path: `${path}.assets.logoUrl`,
            code: "unsafe_url",
            message: "assets.logoUrl must be a public https:// URL.",
          });
        } else {
          logoUrl = assetsRaw["logoUrl"];
        }
      }
      if (hasOwn(assetsRaw, "logoDarkUrl") && assetsRaw["logoDarkUrl"] !== undefined) {
        if (!isSafePublicHttpsUrl(assetsRaw["logoDarkUrl"])) {
          errors.push({
            path: `${path}.assets.logoDarkUrl`,
            code: "unsafe_url",
            message: "assets.logoDarkUrl must be a public https:// URL.",
          });
        } else {
          logoDarkUrl = assetsRaw["logoDarkUrl"];
        }
      }
      assets = {
        ...(logoUrl !== undefined ? { logoUrl } : {}),
        ...(logoDarkUrl !== undefined ? { logoDarkUrl } : {}),
      };
    }
  }

  if (errors.length > 0) return { ok: false, errors };

  return {
    ok: true,
    value: {
      schemaVersion: BRAND_KIT_SCHEMA_VERSION,
      colors: colorsOut as unknown as ArchwayBrandKitColors,
      typography: { displayFont, bodyFont, scale },
      shape: { radiusCardPx, radiusButtonPx, density },
      ...(assets !== undefined ? { assets } : {}),
    },
  };
}

export function brandKitCssVars(brandKit: ArchwayBrandKitV1): Readonly<Record<string, string>> {
  const checked = validateBrandKit(brandKit);
  if (!checked.ok) {
    throw new Error(
      `Invalid brand kit: ${checked.errors.map((e) => `${e.path}: ${e.message}`).join("; ")}`,
    );
  }
  const bk = checked.value;
  return {
    "--aw-bg": bk.colors.bg,
    "--aw-surface": bk.colors.surface,
    "--aw-fg": bk.colors.fg,
    "--aw-muted-fg": bk.colors.mutedFg,
    "--aw-accent": bk.colors.accent,
    "--aw-accent-fg": bk.colors.accentFg,
    "--aw-border": bk.colors.border,
    "--aw-font-display": bk.typography.displayFont,
    "--aw-font-body": bk.typography.bodyFont,
    "--aw-radius-card": `${bk.shape.radiusCardPx}px`,
    "--aw-radius-btn": `${bk.shape.radiusButtonPx}px`,
  };
}

export const DEFAULT_BRAND_KIT: ArchwayBrandKitV1 = {
  schemaVersion: BRAND_KIT_SCHEMA_VERSION,
  colors: {
    bg: "#ffffff",
    surface: "#f8fafc",
    fg: "#111827",
    mutedFg: "#4b5563",
    accent: "#1d4ed8",
    accentFg: "#ffffff",
    border: "#e5e7eb",
  },
  typography: {
    displayFont: "Inter, system-ui, sans-serif",
    bodyFont: "Inter, system-ui, sans-serif",
    scale: "balanced",
  },
  shape: {
    radiusCardPx: 12,
    radiusButtonPx: 8,
    density: "normal",
  },
};

export const DEFAULT_EMAIL_DOCUMENT_THEME: Required<Omit<EmailDocumentTheme, "darkMode">> & {
  readonly darkMode: EmailDocumentThemeDarkMode;
} = {
  backgroundColor: DEFAULT_BRAND_KIT.colors.bg,
  surfaceColor: DEFAULT_BRAND_KIT.colors.surface,
  textColor: DEFAULT_BRAND_KIT.colors.fg,
  accentColor: DEFAULT_BRAND_KIT.colors.accent,
  fontFamily: DEFAULT_BRAND_KIT.typography.bodyFont,
  headingFontFamily: DEFAULT_BRAND_KIT.typography.displayFont,
  buttonRadiusPx: DEFAULT_BRAND_KIT.shape.radiusButtonPx,
  darkMode: {
    backgroundColor: "#111827",
    surfaceColor: "#1f2937",
    textColor: "#f9fafb",
  },
};

export function brandKitToEmailDocumentTheme(
  brandKit: ArchwayBrandKitV1,
  darkMode?: Partial<EmailDocumentThemeDarkMode>,
): EmailDocumentTheme {
  const checked = validateBrandKit(brandKit);
  if (!checked.ok) {
    throw new Error(
      `Invalid brand kit: ${checked.errors.map((e) => `${e.path}: ${e.message}`).join("; ")}`,
    );
  }
  const bk = checked.value;
  return {
    backgroundColor: bk.colors.bg,
    surfaceColor: bk.colors.surface,
    textColor: bk.colors.fg,
    accentColor: bk.colors.accent,
    fontFamily: bk.typography.bodyFont,
    headingFontFamily: bk.typography.displayFont,
    buttonRadiusPx: bk.shape.radiusButtonPx,
    darkMode: {
      backgroundColor:
        darkMode?.backgroundColor ?? DEFAULT_EMAIL_DOCUMENT_THEME.darkMode.backgroundColor,
      surfaceColor: darkMode?.surfaceColor ?? DEFAULT_EMAIL_DOCUMENT_THEME.darkMode.surfaceColor,
      textColor: darkMode?.textColor ?? DEFAULT_EMAIL_DOCUMENT_THEME.darkMode.textColor,
    },
  };
}

// --- Component Manifest (`archway-component-manifest/1`) ---

const JSON_SCHEMA_PROP_TYPES: ReadonlySet<string> = new Set([
  "string",
  "number",
  "integer",
  "boolean",
  "array",
  "object",
]);
const JSON_SCHEMA_FORMATS: ReadonlySet<string> = new Set(["url", "public_https_url", "hex_color"]);
const JSON_SCHEMA_PROP_KEYS: ReadonlySet<string> = new Set([
  "type",
  "description",
  "enum",
  "minLength",
  "maxLength",
  "pattern",
  "format",
  "minimum",
  "maximum",
  "minItems",
  "maxItems",
  "items",
  "properties",
  "required",
  "additionalProperties",
  "default",
]);
const PROPS_SCHEMA_OBJECT_KEYS: ReadonlySet<string> = new Set([
  "type",
  "properties",
  "required",
  "additionalProperties",
]);

function validateJsonSchemaProperty(
  input: unknown,
  path: string,
  errors: ValidationIssue[],
  depth = 0,
): JsonSchemaProperty | null {
  if (depth > 8) {
    errors.push({ path, code: "max_depth", message: "propsSchema nesting exceeds depth limit." });
    return null;
  }
  if (!isPlainObject(input)) {
    errors.push({ path, code: "invalid_type", message: "Property schema must be a plain object." });
    return null;
  }
  pushUnexpectedKeys(input, JSON_SCHEMA_PROP_KEYS, path, errors);

  const type = input["type"];
  if (typeof type !== "string" || !JSON_SCHEMA_PROP_TYPES.has(type)) {
    errors.push({
      path: `${path}.type`,
      code: "invalid_enum",
      message: "Property schema type must be string, number, integer, boolean, array, or object.",
    });
    return null;
  }

  if (hasOwn(input, "description") && input["description"] !== undefined) {
    if (typeof input["description"] !== "string" || input["description"].length > 512) {
      errors.push({
        path: `${path}.description`,
        code: "invalid_type",
        message: "description must be a string up to 512 chars.",
      });
    }
  }
  if (hasOwn(input, "enum") && input["enum"] !== undefined) {
    const en = input["enum"];
    if (
      !Array.isArray(en) ||
      en.length === 0 ||
      !en.every((v) => typeof v === "string" || typeof v === "number" || typeof v === "boolean")
    ) {
      errors.push({
        path: `${path}.enum`,
        code: "invalid_type",
        message: "enum must be a non-empty array of string, number, or boolean literals.",
      });
    }
  }
  for (const intKey of ["minLength", "maxLength", "minItems", "maxItems"] as const) {
    if (hasOwn(input, intKey) && input[intKey] !== undefined) {
      const v = input[intKey];
      if (typeof v !== "number" || !Number.isInteger(v) || v < 0) {
        errors.push({
          path: `${path}.${intKey}`,
          code: "invalid_type",
          message: `${intKey} must be a non-negative integer.`,
        });
      }
    }
  }
  for (const numKey of ["minimum", "maximum"] as const) {
    if (hasOwn(input, numKey) && input[numKey] !== undefined) {
      const v = input[numKey];
      if (typeof v !== "number" || !Number.isFinite(v)) {
        errors.push({
          path: `${path}.${numKey}`,
          code: "invalid_type",
          message: `${numKey} must be a finite number.`,
        });
      }
    }
  }
  if (hasOwn(input, "pattern") && input["pattern"] !== undefined) {
    const p = input["pattern"];
    if (typeof p !== "string" || p.length > 256) {
      errors.push({
        path: `${path}.pattern`,
        code: "invalid_type",
        message: "pattern must be a string up to 256 chars.",
      });
    } else {
      try {
        RegExp(p);
      } catch {
        errors.push({
          path: `${path}.pattern`,
          code: "invalid_regex",
          message: "pattern is not a valid regular expression.",
        });
      }
    }
  }
  if (hasOwn(input, "format") && input["format"] !== undefined) {
    if (typeof input["format"] !== "string" || !JSON_SCHEMA_FORMATS.has(input["format"])) {
      errors.push({
        path: `${path}.format`,
        code: "invalid_enum",
        message: "format must be url, public_https_url, or hex_color.",
      });
    }
  }
  if (hasOwn(input, "items") && input["items"] !== undefined) {
    validateJsonSchemaProperty(input["items"], `${path}.items`, errors, depth + 1);
  }
  if (hasOwn(input, "properties") && input["properties"] !== undefined) {
    const props = input["properties"];
    if (!isPlainObject(props)) {
      errors.push({
        path: `${path}.properties`,
        code: "invalid_type",
        message: "properties must be an object.",
      });
    } else {
      for (const [k, v] of Object.entries(props)) {
        validateJsonSchemaProperty(v, `${path}.properties.${k}`, errors, depth + 1);
      }
    }
  }
  if (hasOwn(input, "required") && input["required"] !== undefined) {
    const req = input["required"];
    if (!Array.isArray(req) || !req.every((r) => typeof r === "string" && r.length > 0)) {
      errors.push({
        path: `${path}.required`,
        code: "invalid_type",
        message: "required must be an array of non-empty strings.",
      });
    }
  }
  if (hasOwn(input, "additionalProperties") && input["additionalProperties"] !== undefined) {
    if (typeof input["additionalProperties"] !== "boolean") {
      errors.push({
        path: `${path}.additionalProperties`,
        code: "invalid_type",
        message: "additionalProperties must be a boolean.",
      });
    }
  }

  return input as unknown as JsonSchemaProperty;
}

function validatePropsSchemaObject(
  input: unknown,
  path: string,
  errors: ValidationIssue[],
): PropsJsonSchemaObject | null {
  if (!isPlainObject(input)) {
    errors.push({ path, code: "invalid_type", message: "propsSchema must be a plain object." });
    return null;
  }
  pushUnexpectedKeys(input, PROPS_SCHEMA_OBJECT_KEYS, path, errors);

  if (input["type"] !== "object") {
    errors.push({
      path: `${path}.type`,
      code: "invalid_const",
      message: 'propsSchema.type must be "object".',
    });
  }
  if (input["additionalProperties"] !== false) {
    errors.push({
      path: `${path}.additionalProperties`,
      code: "invalid_const",
      message: "propsSchema.additionalProperties must be false.",
    });
  }
  const propsRaw = input["properties"];
  if (!isPlainObject(propsRaw)) {
    errors.push({
      path: `${path}.properties`,
      code: "invalid_type",
      message: "propsSchema.properties must be an object.",
    });
  } else {
    for (const [key, schema] of Object.entries(propsRaw)) {
      validateJsonSchemaProperty(schema, `${path}.properties.${key}`, errors, 0);
    }
  }
  if (hasOwn(input, "required") && input["required"] !== undefined) {
    const req = input["required"];
    if (!Array.isArray(req) || !req.every((r) => typeof r === "string" && r.length > 0)) {
      errors.push({
        path: `${path}.required`,
        code: "invalid_type",
        message: "propsSchema.required must be an array of non-empty strings.",
      });
    } else if (isPlainObject(propsRaw)) {
      for (const r of req) {
        if (!hasOwn(propsRaw, r)) {
          errors.push({
            path: `${path}.required`,
            code: "unknown_required_prop",
            message: `propsSchema.required references undeclared property "${r}".`,
          });
        }
      }
    }
  }

  return input as unknown as PropsJsonSchemaObject;
}

const MANIFEST_TOP_KEYS: ReadonlySet<string> = new Set([
  "schemaVersion",
  "shopId",
  "themeAdapter",
  "themeId",
  "brandKit",
  "components",
]);
const MANIFEST_ENTRY_KEYS: ReadonlySet<string> = new Set([
  "componentType",
  "tier",
  "roles",
  "allowedSlots",
  "variants",
  "propsSchema",
  "tokenOverridesAllowed",
  "supportsOfferBinding",
  "supportsExperiment",
  "rendererTarget",
  "constraints",
]);
const RENDERER_TARGET_KEYS: ReadonlySet<string> = new Set([
  "shopifySectionType",
  "shopifyBlockHandle",
  "shopifyBlockTarget",
  "reactExportName",
  "emailBlockType",
  "mdxComponentName",
]);
const CONSTRAINTS_KEYS: ReadonlySet<string> = new Set([
  "maxPerPage",
  "maxInlineJsBytes",
  "minContrastRatio",
]);

function validateManifestEntry(
  input: unknown,
  path: string,
  errors: ValidationIssue[],
): ComponentManifestEntry | null {
  if (!isPlainObject(input)) {
    errors.push({
      path,
      code: "invalid_type",
      message: "Manifest component entry must be an object.",
    });
    return null;
  }
  pushUnexpectedKeys(input, MANIFEST_ENTRY_KEYS, path, errors);

  if (!isSafeComponentType(input["componentType"])) {
    errors.push({
      path: `${path}.componentType`,
      code: "invalid_component_type",
      message: "componentType must match <namespace>.<name>@<major>.",
    });
  }
  const tier = input["tier"];
  if (tier !== 1 && tier !== 2 && tier !== 3) {
    errors.push({
      path: `${path}.tier`,
      code: "invalid_enum",
      message: "tier must be 1, 2, or 3.",
    });
  }

  const roles = input["roles"];
  if (!Array.isArray(roles) || roles.length === 0) {
    errors.push({
      path: `${path}.roles`,
      code: "invalid_type",
      message: "roles must be a non-empty array.",
    });
  } else {
    const seen = new Set<string>();
    for (let i = 0; i < roles.length; i += 1) {
      const r = roles[i];
      if (typeof r !== "string" || !SEMANTIC_ROLE_SET.has(r)) {
        errors.push({
          path: `${path}.roles[${i}]`,
          code: "invalid_enum",
          message: "Invalid semantic role.",
        });
      } else if (seen.has(r)) {
        errors.push({
          path: `${path}.roles[${i}]`,
          code: "duplicate_value",
          message: `Duplicate semantic role "${r}".`,
        });
      } else {
        seen.add(r);
      }
    }
  }

  for (const listKey of ["allowedSlots", "variants"] as const) {
    const arr = input[listKey];
    if (!Array.isArray(arr) || arr.length === 0) {
      errors.push({
        path: `${path}.${listKey}`,
        code: "invalid_type",
        message: `${listKey} must be a non-empty array.`,
      });
    } else {
      const seen = new Set<string>();
      for (let i = 0; i < arr.length; i += 1) {
        const val = arr[i];
        if (!isSafeKeySlug(val)) {
          errors.push({
            path: `${path}.${listKey}[${i}]`,
            code: "invalid_identifier",
            message: `${listKey} items must be lowercase slug keys.`,
          });
        } else if (seen.has(val)) {
          errors.push({
            path: `${path}.${listKey}[${i}]`,
            code: "duplicate_value",
            message: `Duplicate ${listKey} entry "${val}".`,
          });
        } else {
          seen.add(val);
        }
      }
    }
  }

  validatePropsSchemaObject(input["propsSchema"], `${path}.propsSchema`, errors);

  const tokens = input["tokenOverridesAllowed"];
  if (!Array.isArray(tokens)) {
    errors.push({
      path: `${path}.tokenOverridesAllowed`,
      code: "invalid_type",
      message: "tokenOverridesAllowed must be an array.",
    });
  } else {
    const seen = new Set<string>();
    for (let i = 0; i < tokens.length; i += 1) {
      const t = tokens[i];
      if (typeof t !== "string" || !TOKEN_OVERRIDE_SET.has(t)) {
        errors.push({
          path: `${path}.tokenOverridesAllowed[${i}]`,
          code: "invalid_enum",
          message: `Invalid token override key.`,
        });
      } else if (seen.has(t)) {
        errors.push({
          path: `${path}.tokenOverridesAllowed[${i}]`,
          code: "duplicate_value",
          message: `Duplicate token override key "${t}".`,
        });
      } else {
        seen.add(t);
      }
    }
  }

  if (
    hasOwn(input, "supportsOfferBinding") &&
    input["supportsOfferBinding"] !== undefined &&
    typeof input["supportsOfferBinding"] !== "boolean"
  ) {
    errors.push({
      path: `${path}.supportsOfferBinding`,
      code: "invalid_type",
      message: "supportsOfferBinding must be a boolean.",
    });
  }
  if (
    hasOwn(input, "supportsExperiment") &&
    input["supportsExperiment"] !== undefined &&
    typeof input["supportsExperiment"] !== "boolean"
  ) {
    errors.push({
      path: `${path}.supportsExperiment`,
      code: "invalid_type",
      message: "supportsExperiment must be a boolean.",
    });
  }

  const target = input["rendererTarget"];
  if (!isPlainObject(target)) {
    errors.push({
      path: `${path}.rendererTarget`,
      code: "invalid_type",
      message: "rendererTarget must be an object.",
    });
  } else {
    pushUnexpectedKeys(target, RENDERER_TARGET_KEYS, `${path}.rendererTarget`, errors);
    let targetCount = 0;
    if (hasOwn(target, "shopifySectionType") && target["shopifySectionType"] !== undefined) {
      const v = target["shopifySectionType"];
      if (typeof v !== "string" || v.length < 1 || v.length > 128 || hasControlChar(v)) {
        errors.push({
          path: `${path}.rendererTarget.shopifySectionType`,
          code: "invalid_identifier",
          message: "shopifySectionType must be a non-empty safe string.",
        });
      } else {
        targetCount += 1;
      }
    }
    if (hasOwn(target, "shopifyBlockHandle") && target["shopifyBlockHandle"] !== undefined) {
      const v = target["shopifyBlockHandle"];
      if (typeof v !== "string" || !SAFE_SHOPIFY_BLOCK_HANDLE_RE.test(v)) {
        errors.push({
          path: `${path}.rendererTarget.shopifyBlockHandle`,
          code: "invalid_identifier",
          message: "shopifyBlockHandle must match ^[a-z0-9][a-z0-9_-]{0,63}$.",
        });
      } else {
        targetCount += 1;
      }
    }
    if (hasOwn(target, "shopifyBlockTarget") && target["shopifyBlockTarget"] !== undefined) {
      const v = target["shopifyBlockTarget"];
      if (typeof v !== "string" || !SHOPIFY_BLOCK_TARGET_SET.has(v)) {
        errors.push({
          path: `${path}.rendererTarget.shopifyBlockTarget`,
          code: "invalid_enum",
          message: 'shopifyBlockTarget must be "section" or "head".',
        });
      }
    }
    if (hasOwn(target, "reactExportName") && target["reactExportName"] !== undefined) {
      const v = target["reactExportName"];
      if (typeof v !== "string" || v.length < 1 || v.length > 128 || hasControlChar(v)) {
        errors.push({
          path: `${path}.rendererTarget.reactExportName`,
          code: "invalid_identifier",
          message: "reactExportName must be a non-empty safe string.",
        });
      } else {
        targetCount += 1;
      }
    }
    if (hasOwn(target, "emailBlockType") && target["emailBlockType"] !== undefined) {
      const v = target["emailBlockType"];
      if (typeof v !== "string" || !EMAIL_BLOCK_TYPE_SET.has(v)) {
        errors.push({
          path: `${path}.rendererTarget.emailBlockType`,
          code: "invalid_enum",
          message: "emailBlockType must be a valid canonical email block type.",
        });
      } else {
        targetCount += 1;
      }
    }
    if (hasOwn(target, "mdxComponentName") && target["mdxComponentName"] !== undefined) {
      const v = target["mdxComponentName"];
      if (
        typeof v !== "string" ||
        v.length < 1 ||
        v.length > 128 ||
        !/^[A-Z][A-Za-z0-9]*(?:\.[A-Z][A-Za-z0-9]*)*$/.test(v)
      ) {
        errors.push({
          path: `${path}.rendererTarget.mdxComponentName`,
          code: "invalid_identifier",
          message:
            "mdxComponentName must be a safe PascalCase JSX identifier (e.g. Callout or Cards.Grid).",
        });
      } else {
        targetCount += 1;
      }
    }
    if (targetCount === 0) {
      errors.push({
        path: `${path}.rendererTarget`,
        code: "empty_renderer_target",
        message: "rendererTarget must declare at least one target renderer.",
      });
    }
  }

  if (hasOwn(input, "constraints") && input["constraints"] !== undefined) {
    const c = input["constraints"];
    if (!isPlainObject(c)) {
      errors.push({
        path: `${path}.constraints`,
        code: "invalid_type",
        message: "constraints must be an object.",
      });
    } else {
      pushUnexpectedKeys(c, CONSTRAINTS_KEYS, `${path}.constraints`, errors);
      if (hasOwn(c, "maxPerPage") && c["maxPerPage"] !== undefined) {
        if (
          typeof c["maxPerPage"] !== "number" ||
          !Number.isInteger(c["maxPerPage"]) ||
          c["maxPerPage"] < 1
        ) {
          errors.push({
            path: `${path}.constraints.maxPerPage`,
            code: "out_of_range",
            message: "constraints.maxPerPage must be an integer >= 1.",
          });
        }
      }
      if (hasOwn(c, "maxInlineJsBytes") && c["maxInlineJsBytes"] !== undefined) {
        if (
          typeof c["maxInlineJsBytes"] !== "number" ||
          !Number.isInteger(c["maxInlineJsBytes"]) ||
          c["maxInlineJsBytes"] < 0
        ) {
          errors.push({
            path: `${path}.constraints.maxInlineJsBytes`,
            code: "out_of_range",
            message: "constraints.maxInlineJsBytes must be a non-negative integer.",
          });
        }
      }
      if (hasOwn(c, "minContrastRatio") && c["minContrastRatio"] !== undefined) {
        if (
          typeof c["minContrastRatio"] !== "number" ||
          !Number.isFinite(c["minContrastRatio"]) ||
          c["minContrastRatio"] < 1 ||
          c["minContrastRatio"] > 21
        ) {
          errors.push({
            path: `${path}.constraints.minContrastRatio`,
            code: "out_of_range",
            message: "constraints.minContrastRatio must be between 1 and 21.",
          });
        }
      }
    }
  }

  return input as unknown as ComponentManifestEntry;
}

export function validateComponentManifest(
  input: unknown,
  path = "manifest",
): ValidationResult<ArchwayComponentManifestV1> {
  const errors: ValidationIssue[] = [];
  if (!checkSafety(input, path, errors)) return { ok: false, errors };
  if (!isPlainObject(input)) {
    return {
      ok: false,
      errors: [
        { path, code: "invalid_type", message: "Component manifest must be a plain object." },
      ],
    };
  }

  pushUnexpectedKeys(input, MANIFEST_TOP_KEYS, path, errors);

  if (input["schemaVersion"] !== COMPONENT_MANIFEST_SCHEMA_VERSION) {
    errors.push({
      path: `${path}.schemaVersion`,
      code: "invalid_schema_version",
      message: `schemaVersion must equal "${COMPONENT_MANIFEST_SCHEMA_VERSION}".`,
    });
  }

  const shopId = input["shopId"];
  if (
    typeof shopId !== "string" ||
    shopId.trim().length === 0 ||
    shopId.length > 128 ||
    hasControlChar(shopId)
  ) {
    errors.push({
      path: `${path}.shopId`,
      code: "invalid_identifier",
      message: "shopId must be a non-empty safe string up to 128 characters.",
    });
  }

  const themeAdapter = input["themeAdapter"];
  if (typeof themeAdapter !== "string" || !THEME_ADAPTER_SET.has(themeAdapter)) {
    errors.push({
      path: `${path}.themeAdapter`,
      code: "invalid_enum",
      message: `themeAdapter must be one of: ${THEME_ADAPTERS.join(", ")}.`,
    });
  }

  if (hasOwn(input, "themeId") && input["themeId"] !== undefined) {
    const themeId = input["themeId"];
    if (
      typeof themeId !== "string" ||
      themeId.trim().length === 0 ||
      themeId.length > 128 ||
      hasControlChar(themeId)
    ) {
      errors.push({
        path: `${path}.themeId`,
        code: "invalid_identifier",
        message: "themeId must be a non-empty safe string up to 128 characters.",
      });
    }
  }

  const bkRes = validateBrandKit(input["brandKit"], `${path}.brandKit`);
  if (!bkRes.ok) {
    errors.push(...bkRes.errors);
  }

  const componentsRaw = input["components"];
  if (!Array.isArray(componentsRaw) || componentsRaw.length === 0) {
    errors.push({
      path: `${path}.components`,
      code: "invalid_type",
      message: "components must be a non-empty array.",
    });
  } else {
    const seenTypes = new Set<string>();
    for (let i = 0; i < componentsRaw.length; i += 1) {
      const entry = validateManifestEntry(componentsRaw[i], `${path}.components[${i}]`, errors);
      if (entry && typeof entry.componentType === "string") {
        if (seenTypes.has(entry.componentType)) {
          errors.push({
            path: `${path}.components[${i}].componentType`,
            code: "duplicate_component_type",
            message: `Duplicate componentType "${entry.componentType}" in manifest.`,
          });
        } else {
          seenTypes.add(entry.componentType);
        }
      }
    }
  }

  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, value: input as unknown as ArchwayComponentManifestV1 };
}

// --- Starter Manifest Helpers ---

export interface StarterManifestOptions {
  readonly shopId?: string;
  readonly themeId?: string;
  readonly brandKit?: ArchwayBrandKitV1;
}

function buildWebStarterComponents(
  adapter: "shopify_os2" | "archway_commerce_react",
): readonly ComponentManifestEntry[] {
  const target = (
    shopifySectionType: string,
    reactExportName: string,
    shopifyBlockHandle: string,
    shopifyBlockTarget: ShopifyBlockTarget = "section",
  ) =>
    adapter === "shopify_os2"
      ? { shopifySectionType, shopifyBlockHandle, shopifyBlockTarget, reactExportName }
      : { reactExportName, shopifySectionType, shopifyBlockHandle, shopifyBlockTarget };

  return [
    {
      componentType: "archway.hero_split@1",
      tier: 1,
      roles: ["hero"],
      allowedSlots: ["above_fold", "main"],
      variants: ["minimal", "editorial", "bold"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["headline"],
        properties: {
          headline: { type: "string", minLength: 1, maxLength: 160 },
          subheadline: { type: "string", maxLength: 320 },
          badge: { type: "string", maxLength: 64 },
          ctaLabel: { type: "string", maxLength: 64 },
          ctaHref: { type: "string", format: "url", maxLength: 512 },
          imageUrl: { type: "string", format: "url", maxLength: 2048 },
          imageAlt: { type: "string", maxLength: 240 },
          headingLevel: { type: "integer", minimum: 1, maximum: 6 },
          offerSlotKey: { type: "string", maxLength: 64 },
        },
      },
      tokenOverridesAllowed: ["bg", "surface", "fg", "accent", "accentFg", "radiusCardPx"],
      supportsOfferBinding: true,
      supportsExperiment: true,
      rendererTarget: target("archway-hero-split", "ArchwayHeroSplit", "hero_split"),
      constraints: { maxPerPage: 1, maxInlineJsBytes: 2048, minContrastRatio: 4.5 },
    },
    {
      componentType: "archway.value_props@1",
      tier: 1,
      roles: ["value_props", "trust_bar"],
      allowedSlots: ["main", "pdp_below_fold"],
      variants: ["grid_3", "list", "strip"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["heading", "items"],
        properties: {
          heading: { type: "string", minLength: 1, maxLength: 160 },
          subheading: { type: "string", maxLength: 320 },
          items: {
            type: "array",
            minItems: 1,
            maxItems: 8,
            items: {
              type: "object",
              additionalProperties: false,
              required: ["title", "body"],
              properties: {
                title: { type: "string", minLength: 1, maxLength: 80 },
                body: { type: "string", minLength: 1, maxLength: 240 },
                icon: { type: "string", maxLength: 48 },
              },
            },
          },
        },
      },
      tokenOverridesAllowed: ["bg", "surface", "fg", "radiusCardPx"],
      supportsExperiment: true,
      rendererTarget: target("archway-value-props", "ArchwayValueProps", "value_props"),
      constraints: { maxPerPage: 4, maxInlineJsBytes: 1024, minContrastRatio: 4.5 },
    },
    {
      componentType: "archway.social_proof@1",
      tier: 1,
      roles: ["social_proof"],
      allowedSlots: ["main", "pdp_below_fold"],
      variants: ["cards", "quote_strip", "compact"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["heading"],
        properties: {
          heading: { type: "string", minLength: 1, maxLength: 160 },
          rating: { type: "number", minimum: 1, maximum: 5 },
          reviewCount: { type: "integer", minimum: 0 },
          quote: { type: "string", maxLength: 400 },
          author: { type: "string", maxLength: 120 },
        },
      },
      tokenOverridesAllowed: ["bg", "surface", "fg", "accent", "radiusCardPx"],
      supportsExperiment: true,
      rendererTarget: target("archway-social-proof", "ArchwaySocialProof", "social_proof"),
      constraints: { maxPerPage: 4, maxInlineJsBytes: 2048, minContrastRatio: 4.5 },
    },
    {
      componentType: "archway.offer_bundle@1",
      tier: 1,
      roles: ["offer_bundle", "product_showcase"],
      allowedSlots: ["main", "pdp_buybox", "landing_offer"],
      variants: ["cards", "tiered", "compact"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["heading", "offerSlotKey"],
        properties: {
          heading: { type: "string", minLength: 1, maxLength: 160 },
          subheading: { type: "string", maxLength: 320 },
          badge: { type: "string", maxLength: 64 },
          ctaLabel: { type: "string", maxLength: 64 },
          offerSlotKey: { type: "string", minLength: 1, maxLength: 64 },
        },
      },
      tokenOverridesAllowed: ["bg", "surface", "fg", "accent", "accentFg", "radiusCardPx"],
      supportsOfferBinding: true,
      supportsExperiment: true,
      rendererTarget: target("archway-offer-bundle", "ArchwayOfferBundle", "offer_bundle"),
      constraints: { maxPerPage: 3, maxInlineJsBytes: 4096, minContrastRatio: 4.5 },
    },
    {
      componentType: "archway.bundle_builder@1",
      tier: 1,
      roles: ["offer_bundle", "product_showcase"],
      allowedSlots: ["main", "pdp_buybox", "landing_offer"],
      variants: ["cards", "tiered", "compact"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["heading", "offerSlotKey"],
        properties: {
          heading: { type: "string", minLength: 1, maxLength: 160 },
          subheading: { type: "string", maxLength: 320 },
          badge: { type: "string", maxLength: 64 },
          ctaLabel: { type: "string", maxLength: 64 },
          offerSlotKey: { type: "string", minLength: 1, maxLength: 64 },
        },
      },
      tokenOverridesAllowed: ["bg", "surface", "fg", "accent", "accentFg", "radiusCardPx"],
      supportsOfferBinding: true,
      supportsExperiment: true,
      rendererTarget: target("archway-bundle-builder", "ArchwayBundleBuilder", "bundle_builder"),
      constraints: { maxPerPage: 3, maxInlineJsBytes: 4096, minContrastRatio: 4.5 },
    },
    {
      componentType: "archway.quantity_breaks@1",
      tier: 1,
      roles: ["quantity_breaks"],
      allowedSlots: ["main", "pdp_buybox", "landing_offer"],
      variants: ["compact", "highlighted"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["heading", "offerSlotKey"],
        properties: {
          heading: { type: "string", minLength: 1, maxLength: 160 },
          badge: { type: "string", maxLength: 64 },
          ctaLabel: { type: "string", maxLength: 64 },
          offerSlotKey: { type: "string", minLength: 1, maxLength: 64 },
        },
      },
      tokenOverridesAllowed: ["bg", "surface", "fg", "accent", "accentFg", "radiusCardPx"],
      supportsOfferBinding: true,
      supportsExperiment: true,
      rendererTarget: target("archway-quantity-breaks", "ArchwayQuantityBreaks", "quantity_breaks"),
      constraints: { maxPerPage: 2, maxInlineJsBytes: 3072, minContrastRatio: 4.5 },
    },
    {
      componentType: "archway.faq_accordion@1",
      tier: 1,
      roles: ["faq"],
      allowedSlots: ["main", "pdp_below_fold"],
      variants: ["minimal", "bordered"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["heading", "items"],
        properties: {
          heading: { type: "string", minLength: 1, maxLength: 160 },
          items: {
            type: "array",
            minItems: 1,
            maxItems: 20,
            items: {
              type: "object",
              additionalProperties: false,
              required: ["question", "answer"],
              properties: {
                question: { type: "string", minLength: 1, maxLength: 200 },
                answer: { type: "string", minLength: 1, maxLength: 1000 },
              },
            },
          },
        },
      },
      tokenOverridesAllowed: ["bg", "surface", "fg", "radiusCardPx"],
      rendererTarget: target("archway-faq-accordion", "ArchwayFaqAccordion", "faq_accordion"),
      constraints: { maxPerPage: 2, maxInlineJsBytes: 1024, minContrastRatio: 4.5 },
    },
    {
      componentType: "archway.cta_banner@1",
      tier: 1,
      roles: ["cta_banner", "announcement"],
      allowedSlots: ["above_fold", "main", "post_purchase"],
      variants: ["centered", "split"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["headline", "ctaLabel", "ctaHref"],
        properties: {
          headline: { type: "string", minLength: 1, maxLength: 160 },
          body: { type: "string", maxLength: 320 },
          ctaLabel: { type: "string", minLength: 1, maxLength: 64 },
          ctaHref: { type: "string", format: "url", maxLength: 512 },
        },
      },
      tokenOverridesAllowed: ["bg", "surface", "fg", "accent", "accentFg", "radiusCardPx"],
      supportsExperiment: true,
      rendererTarget: target("archway-cta-banner", "ArchwayCtaBanner", "cta_banner"),
      constraints: { maxPerPage: 3, maxInlineJsBytes: 1024, minContrastRatio: 4.5 },
    },
    {
      componentType: "archway.footer_legal@1",
      tier: 1,
      roles: ["footer"],
      allowedSlots: ["footer"],
      variants: ["compact", "columns"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["copyright"],
        properties: {
          copyright: { type: "string", minLength: 1, maxLength: 200 },
          disclaimer: { type: "string", maxLength: 500 },
        },
      },
      tokenOverridesAllowed: ["bg", "fg"],
      rendererTarget: target("archway-footer-legal", "ArchwayFooterLegal", "footer_legal"),
      constraints: { maxPerPage: 1, maxInlineJsBytes: 0, minContrastRatio: 4.5 },
    },
    {
      componentType: "archway.footer@1",
      tier: 1,
      roles: ["footer"],
      allowedSlots: ["footer"],
      variants: ["compact", "columns"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["copyright"],
        properties: {
          copyright: { type: "string", minLength: 1, maxLength: 200 },
          disclaimer: { type: "string", maxLength: 500 },
        },
      },
      tokenOverridesAllowed: ["bg", "fg"],
      rendererTarget: target("archway-footer", "ArchwayFooter", "footer"),
      constraints: { maxPerPage: 1, maxInlineJsBytes: 0, minContrastRatio: 4.5 },
    },
    {
      componentType: "layout.stack@1",
      tier: 2,
      roles: ["editorial", "custom", "comparison"],
      allowedSlots: ["main", "pdp_below_fold"],
      variants: ["normal", "tight", "airy"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          heading: { type: "string", maxLength: 160 },
          gapPx: { type: "integer", minimum: 0, maximum: 64 },
        },
      },
      tokenOverridesAllowed: ["bg", "surface", "fg", "radiusCardPx"],
      rendererTarget: target("archway-layout-stack", "ArchwayLayoutStack", "layout_stack"),
      constraints: { maxInlineJsBytes: 0, minContrastRatio: 4.5 },
    },
    {
      componentType: "layout.grid@1",
      tier: 2,
      roles: ["value_props", "product_showcase", "editorial", "custom"],
      allowedSlots: ["main", "pdp_below_fold"],
      variants: ["cols_2", "cols_3", "cols_4"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          heading: { type: "string", maxLength: 160 },
          columns: { type: "integer", minimum: 1, maximum: 6 },
          gapPx: { type: "integer", minimum: 0, maximum: 64 },
        },
      },
      tokenOverridesAllowed: ["bg", "surface", "fg", "radiusCardPx"],
      rendererTarget: target("archway-layout-grid", "ArchwayLayoutGrid", "layout_grid"),
      constraints: { maxInlineJsBytes: 0, minContrastRatio: 4.5 },
    },
    {
      componentType: "layout.split@1",
      tier: 2,
      roles: ["hero", "editorial", "product_showcase", "custom"],
      allowedSlots: ["above_fold", "main", "pdp_below_fold"],
      variants: ["media_left", "media_right", "even"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          heading: { type: "string", maxLength: 160 },
          ratio: { type: "string", enum: ["50_50", "60_40", "40_60"] },
          gapPx: { type: "integer", minimum: 0, maximum: 64 },
        },
      },
      tokenOverridesAllowed: ["bg", "surface", "fg", "radiusCardPx"],
      rendererTarget: target("archway-layout-split", "ArchwayLayoutSplit", "layout_split"),
      constraints: { maxInlineJsBytes: 0, minContrastRatio: 4.5 },
    },
    {
      componentType: "ui.card@1",
      tier: 2,
      roles: ["value_props", "social_proof", "product_showcase", "editorial", "custom"],
      allowedSlots: ["main", "pdp_below_fold", "pdp_buybox"],
      variants: ["elevated", "bordered", "flat"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          title: { type: "string", maxLength: 160 },
          body: { type: "string", maxLength: 1000 },
          badge: { type: "string", maxLength: 64 },
          imageUrl: { type: "string", format: "url", maxLength: 2048 },
          imageAlt: { type: "string", maxLength: 240 },
          href: { type: "string", format: "url", maxLength: 512 },
        },
      },
      tokenOverridesAllowed: ["bg", "surface", "fg", "radiusCardPx"],
      rendererTarget: target("archway-ui-card", "ArchwayUiCard", "ui_card"),
      constraints: { maxInlineJsBytes: 0, minContrastRatio: 4.5 },
    },
    {
      componentType: "ui.badge@1",
      tier: 2,
      roles: ["announcement", "trust_bar", "custom"],
      allowedSlots: ["above_fold", "main", "pdp_buybox"],
      variants: ["solid", "subtle", "outline"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["label"],
        properties: {
          label: { type: "string", minLength: 1, maxLength: 80 },
          icon: { type: "string", maxLength: 48 },
        },
      },
      tokenOverridesAllowed: ["accent", "accentFg", "surface", "fg"],
      rendererTarget: target("archway-ui-badge", "ArchwayUiBadge", "ui_badge"),
      constraints: { maxInlineJsBytes: 0, minContrastRatio: 4.5 },
    },
    {
      componentType: "ui.richtext@1",
      tier: 2,
      roles: ["editorial", "custom"],
      allowedSlots: ["main", "pdp_below_fold"],
      variants: ["prose", "narrow"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          title: { type: "string", maxLength: 160 },
          body: { type: "string", maxLength: 4000 },
        },
      },
      tokenOverridesAllowed: ["bg", "fg"],
      rendererTarget: target("archway-ui-richtext", "ArchwayUiRichtext", "ui_richtext"),
      constraints: { maxInlineJsBytes: 0, minContrastRatio: 4.5 },
    },
    {
      componentType: "ui.button@1",
      tier: 2,
      roles: ["cta_banner", "custom"],
      allowedSlots: ["above_fold", "main", "pdp_buybox"],
      variants: ["primary", "secondary", "ghost"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["label", "href"],
        properties: {
          label: { type: "string", minLength: 1, maxLength: 80 },
          href: { type: "string", format: "url", maxLength: 512 },
          offerSlotKey: { type: "string", maxLength: 64 },
        },
      },
      tokenOverridesAllowed: ["accent", "accentFg"],
      supportsOfferBinding: true,
      rendererTarget: target("archway-ui-button", "ArchwayUiButton", "ui_button"),
      constraints: { maxInlineJsBytes: 0, minContrastRatio: 4.5 },
    },
    {
      componentType: "ui.media@1",
      tier: 2,
      roles: ["editorial", "product_showcase", "custom"],
      allowedSlots: ["above_fold", "main", "pdp_below_fold"],
      variants: ["rounded", "full_bleed"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["imageUrl", "alt"],
        properties: {
          imageUrl: { type: "string", format: "url", maxLength: 2048 },
          alt: { type: "string", minLength: 1, maxLength: 240 },
          caption: { type: "string", maxLength: 240 },
        },
      },
      tokenOverridesAllowed: ["radiusCardPx"],
      rendererTarget: target("archway-ui-media", "ArchwayUiMedia", "ui_media"),
      constraints: { maxInlineJsBytes: 0 },
    },
  ];
}

function buildEmailStarterComponents(): readonly ComponentManifestEntry[] {
  return [
    {
      componentType: "email.hero_editorial@1",
      tier: 1,
      roles: ["hero"],
      allowedSlots: ["email_body"],
      variants: ["editorial", "centered"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["headline"],
        properties: {
          headline: { type: "string", minLength: 1, maxLength: 160 },
          body: { type: "string", maxLength: 600 },
          imageUrl: { type: "string", format: "public_https_url", maxLength: 2048 },
          alt: { type: "string", maxLength: 240 },
        },
      },
      tokenOverridesAllowed: ["bg", "fg", "accent"],
      rendererTarget: { emailBlockType: "split" },
      constraints: { maxPerPage: 1, minContrastRatio: 4.5 },
    },
    {
      componentType: "email.cta_button@1",
      tier: 1,
      roles: ["cta_banner"],
      allowedSlots: ["email_body"],
      variants: ["primary", "secondary"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["label", "href"],
        properties: {
          label: { type: "string", minLength: 1, maxLength: 64 },
          href: { type: "string", format: "public_https_url", maxLength: 2048 },
        },
      },
      tokenOverridesAllowed: ["accent", "accentFg"],
      rendererTarget: { emailBlockType: "button" },
      constraints: { minContrastRatio: 4.5 },
    },
    {
      componentType: "email.product_grid_2col@1",
      tier: 1,
      roles: ["product_showcase", "offer_bundle"],
      allowedSlots: ["email_body"],
      variants: ["grid_2col", "cards"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["heading"],
        properties: {
          heading: { type: "string", minLength: 1, maxLength: 160 },
          ctaLabel: { type: "string", maxLength: 64 },
        },
      },
      tokenOverridesAllowed: ["bg", "surface", "fg", "accent"],
      rendererTarget: { emailBlockType: "product" },
      constraints: { maxPerPage: 3, minContrastRatio: 4.5 },
    },
    {
      componentType: "email.coupon_banner@1",
      tier: 1,
      roles: ["announcement", "offer_bundle"],
      allowedSlots: ["email_body"],
      variants: ["dashed", "solid"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["code"],
        properties: {
          code: { type: "string", minLength: 1, maxLength: 64 },
          description: { type: "string", maxLength: 240 },
        },
      },
      tokenOverridesAllowed: ["bg", "surface", "fg", "accent"],
      rendererTarget: { emailBlockType: "coupon" },
      constraints: { maxPerPage: 2, minContrastRatio: 4.5 },
    },
    {
      componentType: "email.footer_unsubscribe@1",
      tier: 1,
      roles: ["footer"],
      allowedSlots: ["email_body", "footer"],
      variants: ["minimal"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["text"],
        properties: {
          text: { type: "string", minLength: 1, maxLength: 500 },
        },
      },
      tokenOverridesAllowed: ["bg", "fg"],
      rendererTarget: { emailBlockType: "text" },
      constraints: { maxPerPage: 1, minContrastRatio: 4.5 },
    },
  ];
}

function buildMdxContainerEntry(
  componentType: string,
  mdxComponentName: EditorialJsxContainerTag,
  roles: readonly SemanticRole[],
): ComponentManifestEntry {
  return {
    componentType,
    tier: 1,
    roles,
    allowedSlots: ["main", "article_body"],
    variants: ["default"],
    propsSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        title: { type: "string", maxLength: 240 },
        text: { type: "string", maxLength: 8000 },
        body: { type: "string", maxLength: 8000 },
      },
    },
    tokenOverridesAllowed: [],
    rendererTarget: { mdxComponentName },
  };
}

function buildContentMdxStarterComponents(): readonly ComponentManifestEntry[] {
  return [
    {
      componentType: "archway.mdx_section@1",
      tier: 1,
      roles: ["editorial"],
      allowedSlots: ["main", "article_body"],
      variants: ["default"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          title: { type: "string", maxLength: 200 },
        },
      },
      tokenOverridesAllowed: [],
      rendererTarget: { mdxComponentName: "Section" },
    },
    {
      componentType: "archway.mdx_heading@1",
      tier: 1,
      roles: ["editorial", "hero"],
      allowedSlots: ["main", "article_body"],
      variants: ["default"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["text", "level"],
        properties: {
          text: { type: "string", minLength: 1, maxLength: 240 },
          level: { type: "integer", minimum: 1, maximum: 6 },
        },
      },
      tokenOverridesAllowed: [],
      rendererTarget: { mdxComponentName: "Heading" },
    },
    {
      componentType: "archway.mdx_paragraph@1",
      tier: 1,
      roles: ["editorial"],
      allowedSlots: ["main", "article_body"],
      variants: ["default"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["text"],
        properties: {
          text: { type: "string", maxLength: 12000 },
        },
      },
      tokenOverridesAllowed: [],
      rendererTarget: { mdxComponentName: "Paragraph" },
    },
    {
      componentType: "archway.mdx_quote@1",
      tier: 1,
      roles: ["editorial", "social_proof"],
      allowedSlots: ["main", "article_body"],
      variants: ["default"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          text: { type: "string", maxLength: 4000 },
          body: { type: "string", maxLength: 4000 },
        },
      },
      tokenOverridesAllowed: [],
      rendererTarget: { mdxComponentName: "Quote" },
    },
    {
      componentType: "archway.mdx_image@1",
      tier: 1,
      roles: ["editorial"],
      allowedSlots: ["main", "article_body"],
      variants: ["default"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          src: { type: "string", format: "url", maxLength: 2048 },
          imageUrl: { type: "string", format: "url", maxLength: 2048 },
          alt: { type: "string", maxLength: 512 },
          title: { type: "string", maxLength: 256 },
          href: { type: "string", format: "url", maxLength: 2048 },
          decorative: { type: "boolean" },
        },
      },
      tokenOverridesAllowed: [],
      rendererTarget: { mdxComponentName: "Image" },
    },
    {
      componentType: "archway.mdx_figure@1",
      tier: 1,
      roles: ["editorial"],
      allowedSlots: ["main", "article_body"],
      variants: ["default"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          src: { type: "string", format: "url", maxLength: 2048 },
          imageUrl: { type: "string", format: "url", maxLength: 2048 },
          alt: { type: "string", maxLength: 512 },
          caption: { type: "string", maxLength: 512 },
          width: { type: "string", maxLength: 64 },
          height: { type: "string", maxLength: 64 },
        },
      },
      tokenOverridesAllowed: [],
      rendererTarget: { mdxComponentName: "Figure" },
    },
    {
      componentType: "archway.mdx_video@1",
      tier: 1,
      roles: ["editorial"],
      allowedSlots: ["main", "article_body"],
      variants: ["default"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["url"],
        properties: {
          url: { type: "string", format: "public_https_url", maxLength: 2048 },
          title: { type: "string", maxLength: 256 },
        },
      },
      tokenOverridesAllowed: [],
      rendererTarget: { mdxComponentName: "Video" },
    },
    {
      componentType: "archway.mdx_divider@1",
      tier: 1,
      roles: ["editorial"],
      allowedSlots: ["main", "article_body"],
      variants: ["default"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        properties: {},
      },
      tokenOverridesAllowed: [],
      rendererTarget: { mdxComponentName: "Divider" },
    },
    {
      componentType: "archway.mdx_list@1",
      tier: 1,
      roles: ["editorial"],
      allowedSlots: ["main", "article_body"],
      variants: ["bullet", "numbered"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          ordered: { type: "boolean" },
          items: { type: "array", items: { type: "string", maxLength: 2000 } },
          text: { type: "string", maxLength: 4000 },
        },
      },
      tokenOverridesAllowed: [],
      rendererTarget: { mdxComponentName: "List" },
    },
    {
      componentType: "archway.mdx_callout@1",
      tier: 1,
      roles: ["editorial", "announcement"],
      allowedSlots: ["main", "article_body"],
      variants: ["default", "info", "tip", "warning", "danger", "note"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          calloutType: { type: "string", maxLength: 64 },
          title: { type: "string", maxLength: 256 },
          text: { type: "string", maxLength: 4000 },
        },
      },
      tokenOverridesAllowed: [],
      rendererTarget: { mdxComponentName: "Callout" },
    },
    {
      componentType: "archway.mdx_pullquote@1",
      tier: 1,
      roles: ["editorial", "social_proof"],
      allowedSlots: ["main", "article_body"],
      variants: ["default"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          author: { type: "string", maxLength: 160 },
          text: { type: "string", maxLength: 2000 },
        },
      },
      tokenOverridesAllowed: [],
      rendererTarget: { mdxComponentName: "PullQuote" },
    },
    {
      componentType: "archway.mdx_code@1",
      tier: 1,
      roles: ["editorial"],
      allowedSlots: ["main", "article_body"],
      variants: ["default"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        required: ["text"],
        properties: {
          language: { type: "string", maxLength: 64 },
          text: { type: "string", maxLength: 32000 },
        },
      },
      tokenOverridesAllowed: [],
      rendererTarget: { mdxComponentName: "CodeBlock" },
    },
    {
      componentType: "archway.mdx_raw@1",
      tier: 3,
      roles: ["editorial", "custom"],
      allowedSlots: ["main", "article_body"],
      variants: ["default"],
      propsSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          text: { type: "string", maxLength: 32000 },
        },
      },
      tokenOverridesAllowed: [],
      rendererTarget: { mdxComponentName: "RawMdx" },
    },
    buildMdxContainerEntry("archway.mdx_tldr_box@1", "TLDRBox", ["editorial"]),
    buildMdxContainerEntry("archway.mdx_numbered_steps@1", "NumberedSteps", ["editorial"]),
    buildMdxContainerEntry("archway.mdx_faq@1", "FAQ", ["faq", "editorial"]),
    buildMdxContainerEntry("archway.mdx_quick_answer@1", "QuickAnswer", ["editorial"]),
    buildMdxContainerEntry("archway.mdx_policy_summary@1", "PolicySummary", ["editorial"]),
    buildMdxContainerEntry("archway.mdx_diagnostic@1", "Diagnostic", ["editorial"]),
  ];
}

export function createStarterManifest(
  adapter: ThemeAdapter,
  options: StarterManifestOptions = {},
): ArchwayComponentManifestV1 {
  const brandKit = options.brandKit ?? DEFAULT_BRAND_KIT;
  const shopId = options.shopId ?? "shop_starter";
  const components =
    adapter === "campaigns_email"
      ? buildEmailStarterComponents()
      : adapter === "archway_content_mdx"
        ? buildContentMdxStarterComponents()
        : buildWebStarterComponents(adapter);

  return {
    schemaVersion: COMPONENT_MANIFEST_SCHEMA_VERSION,
    shopId,
    themeAdapter: adapter,
    ...(options.themeId !== undefined ? { themeId: options.themeId } : {}),
    brandKit,
    components,
  };
}

export const buildStarterComponentManifest = createStarterManifest;

export function createShopifyOs2StarterManifest(
  options: StarterManifestOptions = {},
): ArchwayComponentManifestV1 {
  return createStarterManifest("shopify_os2", options);
}

export function createArchwayCommerceStarterManifest(
  options: StarterManifestOptions = {},
): ArchwayComponentManifestV1 {
  return createStarterManifest("archway_commerce_react", options);
}

export function createCampaignsEmailStarterManifest(
  options: StarterManifestOptions = {},
): ArchwayComponentManifestV1 {
  return createStarterManifest("campaigns_email", options);
}

export function createContentMdxStarterManifest(
  options: StarterManifestOptions = {},
): ArchwayComponentManifestV1 {
  return createStarterManifest("archway_content_mdx", options);
}

// --- Shared Manifest Node Conformance Validator ---

const MEDIA_URL_PROP_KEYS: ReadonlySet<string> = new Set([
  "src",
  "imageUrl",
  "heroImage",
  "mediaUrl",
  "thumbnailUrl",
  "logoUrl",
  "ogImageUrl",
  "image",
]);

export function validatePropValueAgainstSchema(
  value: unknown,
  schema: JsonSchemaProperty,
  path: string,
  errors: ValidationIssue[],
  options: { readonly urlPolicy?: UrlValidationPolicy; readonly propKey?: string } = {},
): void {
  const urlPolicy = options.urlPolicy ?? "strict";
  const isMediaKey = options.propKey !== undefined && MEDIA_URL_PROP_KEYS.has(options.propKey);

  switch (schema.type) {
    case "string": {
      if (typeof value !== "string") {
        errors.push({
          path,
          code: "invalid_prop_type",
          message: `Expected string at "${path}".`,
        });
        return;
      }
      if (schema.minLength !== undefined && value.length < schema.minLength) {
        errors.push({
          path,
          code: "prop_min_length",
          message: `String at "${path}" must be at least ${schema.minLength} characters.`,
        });
      }
      const exceedsMaxLength = schema.maxLength !== undefined && value.length > schema.maxLength;
      if (exceedsMaxLength) {
        errors.push({
          path,
          code: "prop_max_length",
          message: `String at "${path}" exceeds maxLength ${schema.maxLength}.`,
        });
      }
      if (schema.pattern !== undefined && !exceedsMaxLength) {
        try {
          if (!new RegExp(schema.pattern).test(value)) {
            errors.push({
              path,
              code: "prop_pattern_mismatch",
              message: `String at "${path}" does not match required pattern.`,
            });
          }
        } catch {
          errors.push({
            path,
            code: "invalid_schema_pattern",
            message: `Manifest prop schema pattern at "${path}" is invalid.`,
          });
        }
      }
      if (schema.format === "url") {
        const effectivePolicy: UrlValidationPolicy = isMediaKey ? "strict" : urlPolicy;
        if (!isSafeUrl(value, effectivePolicy)) {
          errors.push({
            path,
            code: "unsafe_url",
            message:
              effectivePolicy === "editorial"
                ? `URL at "${path}" must be a safe relative path, public https:// URL, #anchor, mailto:, or tel: link.`
                : `URL at "${path}" must be a safe relative path or public https:// URL.`,
          });
        }
      } else if (schema.format === "public_https_url" && !isSafePublicHttpsUrl(value)) {
        errors.push({
          path,
          code: "unsafe_url",
          message: `URL at "${path}" must be a public https:// URL.`,
        });
      } else if (schema.format === "hex_color" && !isHexColor(value)) {
        errors.push({
          path,
          code: "invalid_prop_format",
          message: `Color at "${path}" must be a #RGB or #RRGGBB hex color.`,
        });
      }
      break;
    }
    case "number":
    case "integer": {
      if (
        typeof value !== "number" ||
        !Number.isFinite(value) ||
        (schema.type === "integer" && !Number.isInteger(value))
      ) {
        errors.push({
          path,
          code: "invalid_prop_type",
          message: `Expected ${schema.type} at "${path}".`,
        });
        return;
      }
      if (schema.minimum !== undefined && value < schema.minimum) {
        errors.push({
          path,
          code: "prop_out_of_range",
          message: `Value at "${path}" must be >= ${schema.minimum}.`,
        });
      }
      if (schema.maximum !== undefined && value > schema.maximum) {
        errors.push({
          path,
          code: "prop_out_of_range",
          message: `Value at "${path}" must be <= ${schema.maximum}.`,
        });
      }
      break;
    }
    case "boolean": {
      if (typeof value !== "boolean") {
        errors.push({
          path,
          code: "invalid_prop_type",
          message: `Expected boolean at "${path}".`,
        });
        return;
      }
      break;
    }
    case "array": {
      if (!Array.isArray(value)) {
        errors.push({
          path,
          code: "invalid_prop_type",
          message: `Expected array at "${path}".`,
        });
        return;
      }
      if (schema.minItems !== undefined && value.length < schema.minItems) {
        errors.push({
          path,
          code: "prop_min_items",
          message: `Array at "${path}" requires at least ${schema.minItems} item(s).`,
        });
      }
      if (schema.maxItems !== undefined && value.length > schema.maxItems) {
        errors.push({
          path,
          code: "prop_max_items",
          message: `Array at "${path}" exceeds maxItems ${schema.maxItems}.`,
        });
      }
      if (schema.items) {
        for (let i = 0; i < value.length; i += 1) {
          validatePropValueAgainstSchema(value[i], schema.items, `${path}[${i}]`, errors, {
            urlPolicy,
          });
        }
      }
      break;
    }
    case "object": {
      if (!isPlainObject(value)) {
        errors.push({
          path,
          code: "invalid_prop_type",
          message: `Expected object at "${path}".`,
        });
        return;
      }
      if (schema.required) {
        for (const req of schema.required) {
          if (!hasOwn(value, req) || value[req] === undefined) {
            errors.push({
              path: `${path}.${req}`,
              code: "missing_required_prop",
              message: `Missing required property "${req}" at "${path}".`,
            });
          }
        }
      }
      for (const [k, v] of Object.entries(value)) {
        if (v === undefined) continue;
        const propSchema =
          schema.properties && hasOwn(schema.properties as Record<string, unknown>, k)
            ? schema.properties[k]
            : undefined;
        if (!propSchema) {
          if (schema.additionalProperties === false) {
            errors.push({
              path: `${path}.${k}`,
              code: "unknown_prop",
              message: `Unknown property "${k}" at "${path}".`,
            });
          }
        } else {
          validatePropValueAgainstSchema(v, propSchema, `${path}.${k}`, errors, {
            urlPolicy,
            propKey: k,
          });
        }
      }
      break;
    }
  }

  if (schema.enum !== undefined && !schema.enum.includes(value as string | number | boolean)) {
    errors.push({
      path,
      code: "invalid_prop_enum",
      message: `Value at "${path}" must be one of: ${schema.enum.join(", ")}.`,
    });
  }
}

export function validatePropsAgainstManifestEntry(
  props: Readonly<Record<string, unknown>>,
  entry: ComponentManifestEntry,
  basePath: string,
  errors: ValidationIssue[],
  options: { readonly urlPolicy?: UrlValidationPolicy } = {},
): void {
  const schema = entry.propsSchema;
  if (schema.required) {
    for (const req of schema.required) {
      if (!hasOwn(props as Record<string, unknown>, req) || props[req] === undefined) {
        errors.push({
          path: `${basePath}.${req}`,
          code: "missing_required_prop",
          message: `Component "${entry.componentType}" requires prop "${req}".`,
        });
      }
    }
  }
  for (const [key, val] of Object.entries(props)) {
    if (val === undefined) continue;
    const fieldSchema = hasOwn(schema.properties as Record<string, unknown>, key)
      ? schema.properties[key]
      : undefined;
    if (!fieldSchema) {
      errors.push({
        path: `${basePath}.${key}`,
        code: "unknown_prop",
        message: `Unknown prop "${key}" is not allowed on component "${entry.componentType}".`,
      });
    } else {
      validatePropValueAgainstSchema(val, fieldSchema, `${basePath}.${key}`, errors, {
        ...(options.urlPolicy !== undefined ? { urlPolicy: options.urlPolicy } : {}),
        propKey: key,
      });
    }
  }
}

export const VARIANT_URL_PROP_KEY_RE =
  /^(?:url|href|src|link|actionUrl|ctaHref|imageUrl|mediaUrl|thumbnailUrl|logoUrl|ogImageUrl|image|heroImage)$|(?:Url|Href)$/;

function inspectVariantUrlsWithoutManifest(
  value: unknown,
  path: string,
  errors: ValidationIssue[],
  urlPolicy: UrlValidationPolicy,
  depth = 0,
): void {
  if (depth > 16 || value === null || value === undefined || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      inspectVariantUrlsWithoutManifest(value[i], `${path}[${i}]`, errors, urlPolicy, depth + 1);
    }
    return;
  }
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    const nextPath = `${path}.${k}`;
    if (typeof v === "string" && v.trim().length > 0 && VARIANT_URL_PROP_KEY_RE.test(k)) {
      const effectivePolicy: UrlValidationPolicy = MEDIA_URL_PROP_KEYS.has(k)
        ? "strict"
        : urlPolicy;
      if (!isSafeUrl(v, effectivePolicy)) {
        errors.push({
          path: nextPath,
          code: "unsafe_url",
          message: `URL at "${nextPath}" is not allowed.`,
        });
      }
    } else if (v !== null && typeof v === "object") {
      inspectVariantUrlsWithoutManifest(v, nextPath, errors, urlPolicy, depth + 1);
    }
  }
}

export interface ValidateNodeAgainstManifestOptions {
  readonly path?: string;
  readonly slot?: string;
  readonly urlPolicy?: UrlValidationPolicy;
  readonly usageCounts?: Map<string, number>;
  readonly offerSlotKeys?: ReadonlySet<string>;
  readonly manifest?: ArchwayComponentManifestV1;
  readonly manifestByType?: ReadonlyMap<string, ComponentManifestEntry>;
  readonly skipVariants?: boolean;
}

/**
 * Validates a Page section or block against its ComponentManifestEntry:
 * maxPerPage, roles, allowedSlots, variants, tokenOverridesAllowed, supportsExperiment,
 * supportsOfferBinding, strict propsSchema (including format: "url"), and section experiment variants.
 */
export function validateNodeAgainstManifestEntry<
  TNode extends ArchwayPageSection | ArchwayPageBlock,
>(
  node: TNode,
  entry: ComponentManifestEntry,
  options: ValidateNodeAgainstManifestOptions = {},
): ValidationResult<TNode> {
  const errors: ValidationIssue[] = [];
  const isSection = "sectionId" in node;
  const basePath =
    options.path ?? (isSection ? `section(${node.sectionId})` : `block(${node.blockId})`);
  const urlPolicy = options.urlPolicy ?? "strict";

  if (options.usageCounts !== undefined) {
    const count = (options.usageCounts.get(node.componentType) ?? 0) + 1;
    options.usageCounts.set(node.componentType, count);
    if (entry.constraints?.maxPerPage !== undefined && count > entry.constraints.maxPerPage) {
      errors.push({
        path: `${basePath}.componentType`,
        code: "max_per_page_exceeded",
        message: `Component "${node.componentType}" exceeds maxPerPage (${entry.constraints.maxPerPage}).`,
      });
    }
  }

  if (!entry.roles.includes(node.role)) {
    errors.push({
      path: `${basePath}.role`,
      code: "disallowed_role",
      message: `Role "${node.role}" is not allowed for component "${node.componentType}".`,
    });
  }

  const slot = isSection ? (options.slot ?? node.slot) : options.slot;
  if (slot !== undefined && !entry.allowedSlots.includes(slot)) {
    errors.push({
      path: `${basePath}.slot`,
      code: "disallowed_slot",
      message: `Slot "${slot}" is not allowed for component "${node.componentType}".`,
    });
  }

  if (node.variant !== undefined && !entry.variants.includes(node.variant)) {
    errors.push({
      path: `${basePath}.variant`,
      code: "invalid_variant",
      message: `Variant "${node.variant}" is not supported by component "${node.componentType}".`,
    });
  }

  if (isSection && node.styleOverrides) {
    for (const key of Object.keys(node.styleOverrides)) {
      if (
        node.styleOverrides[key as keyof typeof node.styleOverrides] !== undefined &&
        !(entry.tokenOverridesAllowed as readonly string[]).includes(key)
      ) {
        errors.push({
          path: `${basePath}.styleOverrides.${key}`,
          code: "disallowed_token_override",
          message: `Token override "${key}" is not allowed on component "${node.componentType}".`,
        });
      }
    }
  }

  if (
    isSection &&
    (node.experimentKey !== undefined || (node.variants !== undefined && node.variants.length > 0))
  ) {
    if (entry.supportsExperiment !== true) {
      errors.push({
        path: `${basePath}.experimentKey`,
        code: "experiment_not_supported",
        message: `Component "${node.componentType}" does not support experiments.`,
      });
    }
  }

  validatePropsAgainstManifestEntry(node.props, entry, `${basePath}.props`, errors, { urlPolicy });

  const propOfferSlot =
    typeof node.props["offerSlotKey"] === "string" && node.props["offerSlotKey"].length > 0
      ? node.props["offerSlotKey"]
      : undefined;
  const blockOfferSlot = !isSection ? node.offerSlotKey : undefined;

  if (propOfferSlot !== undefined) {
    if (entry.supportsOfferBinding !== true) {
      errors.push({
        path: `${basePath}.props.offerSlotKey`,
        code: "invalid_offer_binding",
        message: `Component "${node.componentType}" does not support offer bindings.`,
      });
    }
    if (options.offerSlotKeys && !options.offerSlotKeys.has(propOfferSlot)) {
      errors.push({
        path: `${basePath}.props.offerSlotKey`,
        code: "invalid_offer_binding",
        message: `offerSlotKey "${propOfferSlot}" is not declared in offerSlotKeys.`,
      });
    }
  }
  if (blockOfferSlot !== undefined) {
    if (entry.supportsOfferBinding !== true) {
      errors.push({
        path: `${basePath}.offerSlotKey`,
        code: "invalid_offer_binding",
        message: `Component "${node.componentType}" does not support offer bindings.`,
      });
    }
    if (options.offerSlotKeys && !options.offerSlotKeys.has(blockOfferSlot)) {
      errors.push({
        path: `${basePath}.offerSlotKey`,
        code: "invalid_offer_binding",
        message: `offerSlotKey "${blockOfferSlot}" is not declared in offerSlotKeys.`,
      });
    }
  }

  if (
    isSection &&
    node.variants !== undefined &&
    node.variants.length > 0 &&
    options.skipVariants !== true
  ) {
    let manifestLookup: ReadonlyMap<string, ComponentManifestEntry> | undefined =
      options.manifestByType;
    if (!manifestLookup && options.manifest) {
      const m = new Map<string, ComponentManifestEntry>();
      for (const comp of options.manifest.components) {
        m.set(comp.componentType, comp);
      }
      manifestLookup = m;
    }

    for (let vi = 0; vi < node.variants.length; vi += 1) {
      const variant = node.variants[vi]!;
      const vPath = `${basePath}.variants[${vi}]`;
      const targetComp = variant.componentType ?? node.componentType;
      const mergedVariantProps: Record<string, unknown> = {
        ...node.props,
        ...variant.propsPatch,
      };

      if (targetComp === node.componentType) {
        validatePropsAgainstManifestEntry(mergedVariantProps, entry, `${vPath}.props`, errors, {
          urlPolicy,
        });
        const vOfferSlot =
          typeof mergedVariantProps["offerSlotKey"] === "string" &&
          mergedVariantProps["offerSlotKey"].length > 0
            ? mergedVariantProps["offerSlotKey"]
            : undefined;
        if (vOfferSlot !== undefined) {
          if (entry.supportsOfferBinding !== true) {
            errors.push({
              path: `${vPath}.props.offerSlotKey`,
              code: "invalid_offer_binding",
              message: `Component "${targetComp}" does not support offer bindings.`,
            });
          }
          if (options.offerSlotKeys && !options.offerSlotKeys.has(vOfferSlot)) {
            errors.push({
              path: `${vPath}.props.offerSlotKey`,
              code: "invalid_offer_binding",
              message: `offerSlotKey "${vOfferSlot}" is not declared in offerSlotKeys.`,
            });
          }
        }
      } else if (manifestLookup) {
        const vEntry = manifestLookup.get(targetComp);
        if (!vEntry) {
          errors.push({
            path: `${vPath}.componentType`,
            code: "unknown_component",
            message: `Variant component "${targetComp}" is not registered in the manifest.`,
          });
        } else {
          let variantUsageCounts: Map<string, number> | undefined;
          if (options.usageCounts !== undefined) {
            variantUsageCounts = new Map(options.usageCounts);
            const baseCount = variantUsageCounts.get(node.componentType) ?? 0;
            if (baseCount > 0) {
              variantUsageCounts.set(node.componentType, baseCount - 1);
            }
          }
          const vRes = validateNodeAgainstManifestEntry(
            { ...node, componentType: targetComp, props: mergedVariantProps },
            vEntry,
            {
              path: vPath,
              ...(slot !== undefined ? { slot } : {}),
              urlPolicy,
              ...(variantUsageCounts !== undefined ? { usageCounts: variantUsageCounts } : {}),
              ...(options.offerSlotKeys !== undefined
                ? { offerSlotKeys: options.offerSlotKeys }
                : {}),
              skipVariants: true,
            },
          );
          if (!vRes.ok) {
            errors.push(...vRes.errors);
          }
        }
      } else {
        inspectVariantUrlsWithoutManifest(
          variant.propsPatch,
          `${vPath}.propsPatch`,
          errors,
          urlPolicy,
        );
      }
    }
  }

  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, value: node };
}

// --- Page Document (`archway-page-block/1`) ---

const PAGE_TOP_KEYS: ReadonlySet<string> = new Set([
  "schemaVersion",
  "pageKey",
  "slug",
  "pageKind",
  "seo",
  "themeOverride",
  "sections",
]);
const PAGE_SEO_KEYS: ReadonlySet<string> = new Set([
  "title",
  "description",
  "ogImageUrl",
  "noIndex",
]);
const PAGE_STYLE_OVERRIDE_KEYS: ReadonlySet<string> = new Set([
  "bg",
  "surface",
  "fg",
  "accent",
  "accentFg",
  "radiusCardPx",
]);
const PAGE_SECTION_KEYS: ReadonlySet<string> = new Set([
  "sectionId",
  "role",
  "slot",
  "componentType",
  "variant",
  "props",
  "styleOverrides",
  "showOn",
  "showIf",
  "experimentKey",
  "variants",
  "universalRef",
  "blocks",
  "lock",
]);
const PAGE_SECTION_VARIANT_KEYS: ReadonlySet<string> = new Set([
  "variantKey",
  "showIf",
  "componentType",
  "propsPatch",
]);
const PAGE_BLOCK_KEYS: ReadonlySet<string> = new Set([
  "blockId",
  "role",
  "componentType",
  "variant",
  "props",
  "showOn",
  "showIf",
  "offerSlotKey",
  "mdxBody",
  "universalRef",
  "lock",
]);
const MDX_INLINE_KEYS: ReadonlySet<string> = new Set(["text", "bold", "italic", "code", "href"]);

export interface ValidatePageOptions {
  readonly urlPolicy?: UrlValidationPolicy;
}

function validateMdxInlineArray(
  input: unknown,
  path: string,
  errors: ValidationIssue[],
  urlPolicy: UrlValidationPolicy = "strict",
): void {
  if (!Array.isArray(input)) {
    errors.push({ path, code: "invalid_type", message: "inline must be an array." });
    return;
  }
  for (let i = 0; i < input.length; i += 1) {
    const item = input[i];
    const itemPath = `${path}[${i}]`;
    if (!isPlainObject(item)) {
      errors.push({
        path: itemPath,
        code: "invalid_type",
        message: "MDX inline item must be an object.",
      });
      continue;
    }
    pushUnexpectedKeys(item, MDX_INLINE_KEYS, itemPath, errors);
    if (typeof item["text"] !== "string") {
      errors.push({
        path: `${itemPath}.text`,
        code: "invalid_type",
        message: "text must be a string.",
      });
    }
    for (const flag of ["bold", "italic", "code"] as const) {
      if (hasOwn(item, flag) && item[flag] !== undefined && typeof item[flag] !== "boolean") {
        errors.push({
          path: `${itemPath}.${flag}`,
          code: "invalid_type",
          message: `${flag} must be a boolean.`,
        });
      }
    }
    if (hasOwn(item, "href") && item["href"] !== undefined) {
      if (!isSafeUrl(item["href"], urlPolicy)) {
        errors.push({
          path: `${itemPath}.href`,
          code: "unsafe_url",
          message:
            urlPolicy === "editorial"
              ? "href must be a safe relative path, public https:// URL, #anchor, mailto:, or tel: link."
              : "href must be a safe relative path or public https:// URL.",
        });
      }
    }
  }
}

export function validateMdxVBlock(
  input: unknown,
  path: string,
  errors: ValidationIssue[],
  urlPolicy: UrlValidationPolicy = "strict",
): void {
  if (!isPlainObject(input)) {
    errors.push({ path, code: "invalid_type", message: "mdxBody item must be an object." });
    return;
  }
  const kind = input["kind"];
  switch (kind) {
    case "heading": {
      pushUnexpectedKeys(input, new Set(["kind", "level", "inline"]), path, errors);
      const lvl = input["level"];
      if (typeof lvl !== "number" || !Number.isInteger(lvl) || lvl < 1 || lvl > 6) {
        errors.push({
          path: `${path}.level`,
          code: "out_of_range",
          message: "heading.level must be 1..6.",
        });
      }
      validateMdxInlineArray(input["inline"], `${path}.inline`, errors, urlPolicy);
      return;
    }
    case "paragraph":
    case "bulletItem":
    case "numberedItem":
    case "quote": {
      pushUnexpectedKeys(input, new Set(["kind", "inline"]), path, errors);
      validateMdxInlineArray(input["inline"], `${path}.inline`, errors, urlPolicy);
      return;
    }
    case "code": {
      pushUnexpectedKeys(input, new Set(["kind", "language", "text"]), path, errors);
      if (typeof input["language"] !== "string" || input["language"].length > 64) {
        errors.push({
          path: `${path}.language`,
          code: "invalid_type",
          message: "code.language must be a string.",
        });
      }
      if (typeof input["text"] !== "string") {
        errors.push({
          path: `${path}.text`,
          code: "invalid_type",
          message: "code.text must be a string.",
        });
      }
      return;
    }
    case "rawMdx": {
      pushUnexpectedKeys(input, new Set(["kind", "text"]), path, errors);
      if (typeof input["text"] !== "string") {
        errors.push({
          path: `${path}.text`,
          code: "invalid_type",
          message: "rawMdx.text must be a string.",
        });
      }
      return;
    }
    case "image": {
      pushUnexpectedKeys(input, new Set(["kind", "src", "alt", "title", "href"]), path, errors);
      if (!isSafeUrl(input["src"], "strict")) {
        errors.push({
          path: `${path}.src`,
          code: "unsafe_url",
          message: "image.src must be a safe URL.",
        });
      }
      if (typeof input["alt"] !== "string" || input["alt"].length > 512) {
        errors.push({
          path: `${path}.alt`,
          code: "invalid_type",
          message: "image.alt must be a string.",
        });
      }
      if (
        hasOwn(input, "title") &&
        input["title"] !== undefined &&
        typeof input["title"] !== "string"
      ) {
        errors.push({
          path: `${path}.title`,
          code: "invalid_type",
          message: "image.title must be a string.",
        });
      }
      if (
        hasOwn(input, "href") &&
        input["href"] !== undefined &&
        !isSafeUrl(input["href"], urlPolicy)
      ) {
        errors.push({
          path: `${path}.href`,
          code: "unsafe_url",
          message: "image.href must be a safe URL.",
        });
      }
      return;
    }
    case "divider": {
      pushUnexpectedKeys(input, new Set(["kind"]), path, errors);
      return;
    }
    case "callout": {
      pushUnexpectedKeys(input, new Set(["kind", "calloutType", "title", "inline"]), path, errors);
      if (typeof input["calloutType"] !== "string" || input["calloutType"].length > 64) {
        errors.push({
          path: `${path}.calloutType`,
          code: "invalid_type",
          message: "calloutType must be a string.",
        });
      }
      if (typeof input["title"] !== "string" || input["title"].length > 256) {
        errors.push({
          path: `${path}.title`,
          code: "invalid_type",
          message: "title must be a string.",
        });
      }
      validateMdxInlineArray(input["inline"], `${path}.inline`, errors, urlPolicy);
      return;
    }
    case "pullquote": {
      pushUnexpectedKeys(input, new Set(["kind", "author", "inline"]), path, errors);
      if (typeof input["author"] !== "string" || input["author"].length > 160) {
        errors.push({
          path: `${path}.author`,
          code: "invalid_type",
          message: "author must be a string.",
        });
      }
      validateMdxInlineArray(input["inline"], `${path}.inline`, errors, urlPolicy);
      return;
    }
    case "figure": {
      pushUnexpectedKeys(
        input,
        new Set(["kind", "src", "alt", "caption", "width", "height"]),
        path,
        errors,
      );
      if (!isSafeUrl(input["src"], "strict")) {
        errors.push({
          path: `${path}.src`,
          code: "unsafe_url",
          message: "figure.src must be a safe URL.",
        });
      }
      for (const f of ["alt", "caption", "width", "height"] as const) {
        if (typeof input[f] !== "string") {
          errors.push({
            path: `${path}.${f}`,
            code: "invalid_type",
            message: `figure.${f} must be a string.`,
          });
        }
      }
      return;
    }
    case "video": {
      pushUnexpectedKeys(input, new Set(["kind", "url"]), path, errors);
      if (!isSafePublicHttpsUrl(input["url"])) {
        errors.push({
          path: `${path}.url`,
          code: "unsafe_url",
          message: "video.url must be a public https:// URL.",
        });
      }
      return;
    }
    default:
      errors.push({
        path: `${path}.kind`,
        code: "invalid_enum",
        message: "Unsupported mdxBody block kind.",
      });
  }
}

export function validateStyleOverrides(
  input: unknown,
  path = "styleOverrides",
): ValidationResult<PageStyleOverrides> {
  const errors: ValidationIssue[] = [];
  if (!checkSafety(input, path, errors)) return { ok: false, errors };
  if (!isPlainObject(input)) {
    return {
      ok: false,
      errors: [{ path, code: "invalid_type", message: "styleOverrides must be a plain object." }],
    };
  }
  pushUnexpectedKeys(input, PAGE_STYLE_OVERRIDE_KEYS, path, errors);

  for (const colorKey of ["bg", "surface", "fg", "accent", "accentFg"] as const) {
    if (hasOwn(input, colorKey) && input[colorKey] !== undefined && !isHexColor(input[colorKey])) {
      errors.push({
        path: `${path}.${colorKey}`,
        code: "invalid_hex_color",
        message: `styleOverrides.${colorKey} must be a #RGB or #RRGGBB hex color.`,
      });
    }
  }
  if (hasOwn(input, "radiusCardPx") && input["radiusCardPx"] !== undefined) {
    const r = input["radiusCardPx"];
    if (typeof r !== "number" || !Number.isFinite(r) || r < 0 || r > 32) {
      errors.push({
        path: `${path}.radiusCardPx`,
        code: "out_of_range",
        message: "styleOverrides.radiusCardPx must be between 0 and 32.",
      });
    }
  }
  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, value: input as unknown as PageStyleOverrides };
}

export function validatePageBlock(
  input: unknown,
  path = "block",
  options: ValidatePageOptions = {},
): ValidationResult<ArchwayPageBlock> {
  const errors: ValidationIssue[] = [];
  const urlPolicy = options.urlPolicy ?? "strict";
  if (!checkSafety(input, path, errors)) return { ok: false, errors };
  if (!isPlainObject(input)) {
    return {
      ok: false,
      errors: [{ path, code: "invalid_type", message: "Page block must be a plain object." }],
    };
  }

  pushUnexpectedKeys(input, PAGE_BLOCK_KEYS, path, errors);

  if (!isSafeNodeId(input["blockId"])) {
    errors.push({
      path: `${path}.blockId`,
      code: "invalid_node_id",
      message: "blockId must match ^[a-z][a-z0-9_-]{1,63}$.",
    });
  }
  if (typeof input["role"] !== "string" || !SEMANTIC_ROLE_SET.has(input["role"])) {
    errors.push({ path: `${path}.role`, code: "invalid_enum", message: "Invalid semantic role." });
  }
  if (!isSafeComponentType(input["componentType"])) {
    errors.push({
      path: `${path}.componentType`,
      code: "invalid_component_type",
      message: "componentType must match <namespace>.<name>@<major>.",
    });
  }
  if (
    hasOwn(input, "variant") &&
    input["variant"] !== undefined &&
    !isSafeKeySlug(input["variant"])
  ) {
    errors.push({
      path: `${path}.variant`,
      code: "invalid_identifier",
      message: "variant must be a lowercase slug key.",
    });
  }
  if (!isPlainObject(input["props"])) {
    errors.push({
      path: `${path}.props`,
      code: "invalid_type",
      message: "props must be a plain object.",
    });
  }
  if (
    hasOwn(input, "showOn") &&
    input["showOn"] !== undefined &&
    (typeof input["showOn"] !== "string" || !SHOW_ON_SET.has(input["showOn"]))
  ) {
    errors.push({
      path: `${path}.showOn`,
      code: "invalid_enum",
      message: "showOn must be all, desktop, or mobile.",
    });
  }
  if (hasOwn(input, "showIf") && input["showIf"] !== undefined) {
    const res = validateShowIfPredicate(input["showIf"], `${path}.showIf`);
    if (!res.ok) errors.push(...res.errors);
  }
  if (
    hasOwn(input, "offerSlotKey") &&
    input["offerSlotKey"] !== undefined &&
    !isSafeKeySlug(input["offerSlotKey"])
  ) {
    errors.push({
      path: `${path}.offerSlotKey`,
      code: "invalid_identifier",
      message: "offerSlotKey must be a lowercase slug key.",
    });
  }
  if (hasOwn(input, "mdxBody") && input["mdxBody"] !== undefined) {
    const body = input["mdxBody"];
    if (!Array.isArray(body)) {
      errors.push({
        path: `${path}.mdxBody`,
        code: "invalid_type",
        message: "mdxBody must be an array.",
      });
    } else {
      for (let i = 0; i < body.length; i += 1) {
        validateMdxVBlock(body[i], `${path}.mdxBody[${i}]`, errors, urlPolicy);
      }
    }
  }
  if (hasOwn(input, "universalRef") && input["universalRef"] !== undefined) {
    const res = validateUniversalRef(input["universalRef"], `${path}.universalRef`);
    if (!res.ok) errors.push(...res.errors);
  }
  if (hasOwn(input, "lock") && input["lock"] !== undefined) {
    const res = validateNodeLockPolicy(input["lock"], `${path}.lock`);
    if (!res.ok) errors.push(...res.errors);
  }

  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, value: input as unknown as ArchwayPageBlock };
}

export function validatePageSection(
  input: unknown,
  path = "section",
  options: ValidatePageOptions = {},
): ValidationResult<ArchwayPageSection> {
  const errors: ValidationIssue[] = [];
  if (!checkSafety(input, path, errors)) return { ok: false, errors };
  if (!isPlainObject(input)) {
    return {
      ok: false,
      errors: [{ path, code: "invalid_type", message: "Page section must be a plain object." }],
    };
  }

  pushUnexpectedKeys(input, PAGE_SECTION_KEYS, path, errors);

  if (!isSafeNodeId(input["sectionId"])) {
    errors.push({
      path: `${path}.sectionId`,
      code: "invalid_node_id",
      message: "sectionId must match ^[a-z][a-z0-9_-]{1,63}$.",
    });
  }
  if (typeof input["role"] !== "string" || !SEMANTIC_ROLE_SET.has(input["role"])) {
    errors.push({ path: `${path}.role`, code: "invalid_enum", message: "Invalid semantic role." });
  }
  if (!isSafeKeySlug(input["slot"])) {
    errors.push({
      path: `${path}.slot`,
      code: "invalid_identifier",
      message: "slot must be a lowercase slug key.",
    });
  }
  if (!isSafeComponentType(input["componentType"])) {
    errors.push({
      path: `${path}.componentType`,
      code: "invalid_component_type",
      message: "componentType must match <namespace>.<name>@<major>.",
    });
  }
  if (
    hasOwn(input, "variant") &&
    input["variant"] !== undefined &&
    !isSafeKeySlug(input["variant"])
  ) {
    errors.push({
      path: `${path}.variant`,
      code: "invalid_identifier",
      message: "variant must be a lowercase slug key.",
    });
  }
  if (!isPlainObject(input["props"])) {
    errors.push({
      path: `${path}.props`,
      code: "invalid_type",
      message: "props must be a plain object.",
    });
  }
  if (hasOwn(input, "styleOverrides") && input["styleOverrides"] !== undefined) {
    const res = validateStyleOverrides(input["styleOverrides"], `${path}.styleOverrides`);
    if (!res.ok) errors.push(...res.errors);
  }
  if (
    hasOwn(input, "showOn") &&
    input["showOn"] !== undefined &&
    (typeof input["showOn"] !== "string" || !SHOW_ON_SET.has(input["showOn"]))
  ) {
    errors.push({
      path: `${path}.showOn`,
      code: "invalid_enum",
      message: "showOn must be all, desktop, or mobile.",
    });
  }
  if (hasOwn(input, "showIf") && input["showIf"] !== undefined) {
    const res = validateShowIfPredicate(input["showIf"], `${path}.showIf`);
    if (!res.ok) errors.push(...res.errors);
  }
  if (
    hasOwn(input, "experimentKey") &&
    input["experimentKey"] !== undefined &&
    !isSafeKeySlug(input["experimentKey"])
  ) {
    errors.push({
      path: `${path}.experimentKey`,
      code: "invalid_identifier",
      message: "experimentKey must be a lowercase slug key.",
    });
  }
  if (hasOwn(input, "variants") && input["variants"] !== undefined) {
    const variants = input["variants"];
    if (!Array.isArray(variants) || variants.length > 20) {
      errors.push({
        path: `${path}.variants`,
        code: "invalid_type",
        message: "variants must be an array of at most 20 items.",
      });
    } else {
      const seenVariantKeys = new Set<string>();
      for (let i = 0; i < variants.length; i += 1) {
        const v = variants[i];
        const vPath = `${path}.variants[${i}]`;
        if (!isPlainObject(v)) {
          errors.push({
            path: vPath,
            code: "invalid_type",
            message: "variant must be a plain object.",
          });
          continue;
        }
        pushUnexpectedKeys(v, PAGE_SECTION_VARIANT_KEYS, vPath, errors);
        if (!isSafeKeySlug(v["variantKey"])) {
          errors.push({
            path: `${vPath}.variantKey`,
            code: "invalid_identifier",
            message: "variantKey must be a lowercase slug key.",
          });
        } else if (seenVariantKeys.has(v["variantKey"])) {
          errors.push({
            path: `${vPath}.variantKey`,
            code: "duplicate_variant_key",
            message: `Duplicate variantKey "${v["variantKey"]}".`,
          });
        } else {
          seenVariantKeys.add(v["variantKey"]);
        }
        if (hasOwn(v, "showIf") && v["showIf"] !== undefined) {
          const res = validateShowIfPredicate(v["showIf"], `${vPath}.showIf`);
          if (!res.ok) errors.push(...res.errors);
        }
        if (
          hasOwn(v, "componentType") &&
          v["componentType"] !== undefined &&
          !isSafeComponentType(v["componentType"])
        ) {
          errors.push({
            path: `${vPath}.componentType`,
            code: "invalid_component_type",
            message: "variant componentType must match <namespace>.<name>@<major>.",
          });
        }
        if (!isPlainObject(v["propsPatch"])) {
          errors.push({
            path: `${vPath}.propsPatch`,
            code: "invalid_type",
            message: "propsPatch must be a plain object.",
          });
        }
      }
    }
  }
  if (hasOwn(input, "universalRef") && input["universalRef"] !== undefined) {
    const res = validateUniversalRef(input["universalRef"], `${path}.universalRef`);
    if (!res.ok) errors.push(...res.errors);
  }
  if (hasOwn(input, "blocks") && input["blocks"] !== undefined) {
    const blocks = input["blocks"];
    if (!Array.isArray(blocks)) {
      errors.push({
        path: `${path}.blocks`,
        code: "invalid_type",
        message: "blocks must be an array.",
      });
    } else {
      for (let i = 0; i < blocks.length; i += 1) {
        const res = validatePageBlock(blocks[i], `${path}.blocks[${i}]`, options);
        if (!res.ok) errors.push(...res.errors);
      }
    }
  }
  if (hasOwn(input, "lock") && input["lock"] !== undefined) {
    const res = validateNodeLockPolicy(input["lock"], `${path}.lock`);
    if (!res.ok) errors.push(...res.errors);
  }

  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, value: input as unknown as ArchwayPageSection };
}

export function validatePageDocument(
  input: unknown,
  path = "page",
  options: ValidatePageOptions = {},
): ValidationResult<ArchwayPageDocumentV1> {
  const errors: ValidationIssue[] = [];
  if (!checkSafety(input, path, errors)) return { ok: false, errors };
  if (!isPlainObject(input)) {
    return {
      ok: false,
      errors: [{ path, code: "invalid_type", message: "Page document must be a plain object." }],
    };
  }

  pushUnexpectedKeys(input, PAGE_TOP_KEYS, path, errors);

  if (input["schemaVersion"] !== PAGE_DOCUMENT_SCHEMA_VERSION) {
    errors.push({
      path: `${path}.schemaVersion`,
      code: "invalid_schema_version",
      message: `schemaVersion must equal "${PAGE_DOCUMENT_SCHEMA_VERSION}".`,
    });
  }
  if (!isSafeKeySlug(input["pageKey"])) {
    errors.push({
      path: `${path}.pageKey`,
      code: "invalid_identifier",
      message: "pageKey must be a lowercase slug key.",
    });
  }
  if (!isSafePageSlug(input["slug"])) {
    errors.push({
      path: `${path}.slug`,
      code: "invalid_slug",
      message: "slug must be a valid URL slug path (1..128 chars).",
    });
  }
  if (typeof input["pageKind"] !== "string" || !PAGE_KIND_SET.has(input["pageKind"])) {
    errors.push({
      path: `${path}.pageKind`,
      code: "invalid_enum",
      message: `pageKind must be one of: ${PAGE_KINDS.join(", ")}.`,
    });
  }

  const seoRaw = input["seo"];
  if (!isPlainObject(seoRaw)) {
    errors.push({
      path: `${path}.seo`,
      code: "invalid_type",
      message: "seo must be a plain object.",
    });
  } else {
    pushUnexpectedKeys(seoRaw, PAGE_SEO_KEYS, `${path}.seo`, errors);
    const title = seoRaw["title"];
    if (
      typeof title !== "string" ||
      title.trim().length < 1 ||
      title.length > 160 ||
      hasControlChar(title)
    ) {
      errors.push({
        path: `${path}.seo.title`,
        code: "invalid_type",
        message: "seo.title must be a non-empty single-line string up to 160 chars.",
      });
    }
    if (hasOwn(seoRaw, "description") && seoRaw["description"] !== undefined) {
      const desc = seoRaw["description"];
      if (typeof desc !== "string" || desc.length > 320 || hasControlChar(desc, true)) {
        errors.push({
          path: `${path}.seo.description`,
          code: "invalid_type",
          message: "seo.description must be a string up to 320 chars.",
        });
      }
    }
    if (hasOwn(seoRaw, "ogImageUrl") && seoRaw["ogImageUrl"] !== undefined) {
      if (!isSafePublicHttpsUrl(seoRaw["ogImageUrl"])) {
        errors.push({
          path: `${path}.seo.ogImageUrl`,
          code: "unsafe_url",
          message: "seo.ogImageUrl must be a public https:// URL.",
        });
      }
    }
    if (
      hasOwn(seoRaw, "noIndex") &&
      seoRaw["noIndex"] !== undefined &&
      typeof seoRaw["noIndex"] !== "boolean"
    ) {
      errors.push({
        path: `${path}.seo.noIndex`,
        code: "invalid_type",
        message: "seo.noIndex must be a boolean.",
      });
    }
  }

  if (hasOwn(input, "themeOverride") && input["themeOverride"] !== undefined) {
    const themeOverride = input["themeOverride"];
    if (!isPlainObject(themeOverride)) {
      errors.push({
        path: `${path}.themeOverride`,
        code: "invalid_type",
        message: "themeOverride must be a plain object.",
      });
    } else {
      pushUnexpectedKeys(themeOverride, BRAND_COLORS_KEY_SET, `${path}.themeOverride`, errors);
      for (const [k, v] of Object.entries(themeOverride)) {
        if (v !== undefined && !isHexColor(v)) {
          errors.push({
            path: `${path}.themeOverride.${k}`,
            code: "invalid_hex_color",
            message: `themeOverride.${k} must be a #RGB or #RRGGBB hex color.`,
          });
        }
      }
    }
  }

  const sectionsRaw = input["sections"];
  if (!Array.isArray(sectionsRaw) || sectionsRaw.length === 0) {
    errors.push({
      path: `${path}.sections`,
      code: "empty_sections",
      message: "sections must be a non-empty array.",
    });
  } else {
    const seenIds = new Set<string>();
    for (let i = 0; i < sectionsRaw.length; i += 1) {
      const res = validatePageSection(sectionsRaw[i], `${path}.sections[${i}]`, options);
      if (!res.ok) {
        errors.push(...res.errors);
      } else {
        const sec = res.value;
        if (seenIds.has(sec.sectionId)) {
          errors.push({
            path: `${path}.sections[${i}].sectionId`,
            code: "duplicate_id",
            message: `Duplicate node ID "${sec.sectionId}".`,
          });
        } else {
          seenIds.add(sec.sectionId);
        }
        if (sec.blocks) {
          for (let j = 0; j < sec.blocks.length; j += 1) {
            const blk = sec.blocks[j]!;
            if (seenIds.has(blk.blockId)) {
              errors.push({
                path: `${path}.sections[${i}].blocks[${j}].blockId`,
                code: "duplicate_id",
                message: `Duplicate node ID "${blk.blockId}".`,
              });
            } else {
              seenIds.add(blk.blockId);
            }
          }
        }
      }
    }
  }

  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, value: input as unknown as ArchwayPageDocumentV1 };
}

// --- Email Document (`archway-email-block/1`) ---

const EMAIL_TOP_KEYS: ReadonlySet<string> = new Set([
  "schemaVersion",
  "isMarketing",
  "subject",
  "previewText",
  "brandKitRef",
  "documentTheme",
  "sections",
]);
const EMAIL_THEME_KEYS: ReadonlySet<string> = new Set([
  "backgroundColor",
  "surfaceColor",
  "textColor",
  "accentColor",
  "fontFamily",
  "headingFontFamily",
  "buttonRadiusPx",
  "darkMode",
]);
const EMAIL_DARK_MODE_KEYS: ReadonlySet<string> = new Set([
  "backgroundColor",
  "surfaceColor",
  "textColor",
]);
const EMAIL_SECTION_KEYS: ReadonlySet<string> = new Set([
  "sectionId",
  "role",
  "componentType",
  "variant",
  "layout",
  "showOn",
  "showIf",
  "universalRef",
  "lock",
  "blocks",
]);
const EMAIL_BLOCK_KEYS: ReadonlySet<string> = new Set([
  "blockId",
  "type",
  "role",
  "componentType",
  "variant",
  "column",
  "style",
  "showOn",
  "showIf",
  "variants",
  "contentRepeat",
  "universalRef",
  "htmlCleanHash",
  "content",
  "lock",
]);
const EMAIL_VARIANT_KEYS: ReadonlySet<string> = new Set(["variantId", "showIf", "content"]);
const EMAIL_REPEAT_KEYS: ReadonlySet<string> = new Set(["repeatFor", "itemAlias", "emptyFallback"]);
const EMAIL_STYLE_COLOR_KEYS: ReadonlySet<string> = new Set([
  "backgroundColor",
  "color",
  "textColor",
  "borderColor",
  "accentColor",
  "surfaceColor",
]);
const EMAIL_ALIGN_VALUES: ReadonlySet<string> = new Set(["left", "center", "right"]);
const SAFE_EMAIL_STYLE_KEY_RE = /^[a-z][A-Za-z0-9]{0,63}$/;
const SAFE_EMAIL_FONT_STACK_RE = /^[a-zA-Z0-9,\s_-]{1,160}$/;
const SAFE_CSS_VALUE_CHARS_RE = /^[a-zA-Z0-9\s#%.,+\-/()]+$/;
const SAFE_CSS_FUNCTIONS: ReadonlySet<string> = new Set([
  "rgb",
  "rgba",
  "hsl",
  "hsla",
  "calc",
  "min",
  "max",
  "clamp",
  "minmax",
  "repeat",
]);
const CSS_FUNCTION_CALL_RE = /([a-zA-Z_-]+)\s*\(/g;

function isSafeEmailInlineFontStack(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const trimmed = value.trim();
  return (
    trimmed.length >= 1 &&
    trimmed.length <= 160 &&
    !hasControlChar(trimmed) &&
    SAFE_EMAIL_FONT_STACK_RE.test(trimmed) &&
    !UNSAFE_FONT_TOKEN_RE.test(trimmed)
  );
}

function isSafeEmailCssDeclarationValue(value: string, maxLen = 256): boolean {
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen) return false;
  if (hasControlChar(trimmed)) return false;
  if (!SAFE_CSS_VALUE_CHARS_RE.test(trimmed)) return false;
  if (trimmed.includes("//")) return false;

  let parenDepth = 0;
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (ch === "(") {
      parenDepth += 1;
      if (parenDepth > 4) return false;
    } else if (ch === ")") {
      parenDepth -= 1;
      if (parenDepth < 0) return false;
    }
  }
  if (parenDepth !== 0) return false;

  CSS_FUNCTION_CALL_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = CSS_FUNCTION_CALL_RE.exec(trimmed)) !== null) {
    if (!SAFE_CSS_FUNCTIONS.has(match[1]!.toLowerCase())) {
      return false;
    }
  }
  return true;
}

export function validateEmailBlockColumn(
  input: unknown,
  path = "column",
): ValidationResult<number | string> {
  if (typeof input === "number") {
    if (!Number.isSafeInteger(input) || input < 0 || input > 11) {
      return {
        ok: false,
        errors: [
          {
            path,
            code: "out_of_range",
            message: "block.column integer index must be between 0 and 11.",
          },
        ],
      };
    }
    return { ok: true, value: input };
  }
  if (isSafeKeySlug(input)) {
    return { ok: true, value: input };
  }
  return {
    ok: false,
    errors: [
      {
        path,
        code: "invalid_type",
        message: "block.column must be an integer 0..11 or a safe lowercase slug key.",
      },
    ],
  };
}

export function validateEmailBlockStyle(
  input: unknown,
  path = "style",
): ValidationResult<EmailBlockStyle> {
  const errors: ValidationIssue[] = [];
  if (!checkSafety(input, path, errors)) return { ok: false, errors };
  if (!isPlainObject(input)) {
    return {
      ok: false,
      errors: [{ path, code: "invalid_type", message: "block.style must be a plain object." }],
    };
  }
  for (const [key, val] of Object.entries(input)) {
    if (val === undefined) continue;
    const itemPath = `${path}.${key}`;
    if (!SAFE_EMAIL_STYLE_KEY_RE.test(key)) {
      errors.push({
        path: itemPath,
        code: "invalid_style_key",
        message: `style property key "${key}" must match ^[a-z][A-Za-z0-9]{0,63}$.`,
      });
      continue;
    }
    if (EMAIL_STYLE_COLOR_KEYS.has(key)) {
      if (!isSafeEmailCssColor(val)) {
        errors.push({
          path: itemPath,
          code: "invalid_color",
          message: `style.${key} must be a safe CSS color.`,
        });
      }
      continue;
    }
    if (key === "fontFamily" || key === "headingFontFamily") {
      if (!isSafeEmailInlineFontStack(val)) {
        errors.push({
          path: itemPath,
          code: "invalid_font_stack",
          message: `style.${key} must be a safe quote-free CSS font stack.`,
        });
      }
      continue;
    }
    if (typeof val === "boolean") continue;
    if (typeof val === "number") {
      if (!Number.isFinite(val)) {
        errors.push({
          path: itemPath,
          code: "invalid_type",
          message: `style.${key} must be a finite number.`,
        });
      }
      continue;
    }
    if (typeof val === "string") {
      if (!isSafeEmailCssDeclarationValue(val, 256)) {
        errors.push({
          path: itemPath,
          code: "invalid_style_value",
          message: `style.${key} contains an unsafe or overly long CSS value.`,
        });
      }
      continue;
    }
    errors.push({
      path: itemPath,
      code: "invalid_type",
      message: `style.${key} must be a string, finite number, or boolean.`,
    });
  }
  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, value: input as unknown as EmailBlockStyle };
}

export function validateEmailSectionLayout(
  input: unknown,
  path = "layout",
): ValidationResult<EmailSectionLayout> {
  const errors: ValidationIssue[] = [];
  if (!checkSafety(input, path, errors)) return { ok: false, errors };
  if (!isPlainObject(input)) {
    return {
      ok: false,
      errors: [{ path, code: "invalid_type", message: "section.layout must be a plain object." }],
    };
  }
  for (const [key, val] of Object.entries(input)) {
    if (val === undefined) continue;
    const itemPath = `${path}.${key}`;
    if (!SAFE_EMAIL_STYLE_KEY_RE.test(key)) {
      errors.push({
        path: itemPath,
        code: "invalid_style_key",
        message: `layout property key "${key}" must match ^[a-z][A-Za-z0-9]{0,63}$.`,
      });
      continue;
    }
    if (key === "columns") {
      if (typeof val !== "number" || !Number.isInteger(val) || val < 1 || val > 12) {
        errors.push({
          path: itemPath,
          code: "out_of_range",
          message: "layout.columns must be an integer between 1 and 12.",
        });
      }
      continue;
    }
    if (key === "stackOnMobile" || key === "fullWidth") {
      if (typeof val !== "boolean") {
        errors.push({
          path: itemPath,
          code: "invalid_type",
          message: `layout.${key} must be a boolean.`,
        });
      }
      continue;
    }
    if (EMAIL_STYLE_COLOR_KEYS.has(key)) {
      if (!isSafeEmailCssColor(val)) {
        errors.push({
          path: itemPath,
          code: "invalid_color",
          message: `layout.${key} must be a safe CSS color.`,
        });
      }
      continue;
    }
    if (key === "fontFamily" || key === "headingFontFamily") {
      if (!isSafeEmailInlineFontStack(val)) {
        errors.push({
          path: itemPath,
          code: "invalid_font_stack",
          message: `layout.${key} must be a safe quote-free CSS font stack.`,
        });
      }
      continue;
    }
    if (key === "align") {
      if (typeof val !== "string" || !EMAIL_ALIGN_VALUES.has(val)) {
        errors.push({
          path: itemPath,
          code: "invalid_enum",
          message: 'layout.align must be "left", "center", or "right".',
        });
      }
      continue;
    }
    if (key.endsWith("Px")) {
      if (typeof val !== "number" || !Number.isFinite(val) || val < 0 || val > 2400) {
        errors.push({
          path: itemPath,
          code: "out_of_range",
          message: `layout.${key} must be a finite number between 0 and 2400.`,
        });
      }
      continue;
    }
    if (typeof val === "boolean") continue;
    if (typeof val === "number") {
      if (!Number.isFinite(val)) {
        errors.push({
          path: itemPath,
          code: "invalid_type",
          message: `layout.${key} must be a finite number.`,
        });
      }
      continue;
    }
    if (typeof val === "string") {
      if (!isSafeEmailCssDeclarationValue(val, 256)) {
        errors.push({
          path: itemPath,
          code: "invalid_style_value",
          message: `layout.${key} contains an unsafe or overly long CSS value.`,
        });
      }
      continue;
    }
    if (Array.isArray(val)) {
      if (val.length > 12) {
        errors.push({
          path: itemPath,
          code: "out_of_range",
          message: `layout.${key} array exceeds maximum length 12.`,
        });
      } else {
        for (let i = 0; i < val.length; i += 1) {
          const item = val[i];
          const okNum = typeof item === "number" && Number.isFinite(item) && item >= 0;
          const okStr = typeof item === "string" && isSafeEmailCssDeclarationValue(item, 32);
          if (!okNum && !okStr) {
            errors.push({
              path: `${itemPath}[${i}]`,
              code: "invalid_type",
              message: `layout.${key}[${i}] must be a non-negative finite number or safe CSS dimension string.`,
            });
          }
        }
      }
      continue;
    }
    errors.push({
      path: itemPath,
      code: "invalid_type",
      message: `layout.${key} must be a safe scalar or scalar array.`,
    });
  }
  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, value: input as unknown as EmailSectionLayout };
}

export function validateEmailBlock(
  input: unknown,
  path = "block",
): ValidationResult<ArchwayEmailBlock> {
  const errors: ValidationIssue[] = [];
  if (!checkSafety(input, path, errors)) return { ok: false, errors };
  if (!isPlainObject(input)) {
    return {
      ok: false,
      errors: [{ path, code: "invalid_type", message: "Email block must be a plain object." }],
    };
  }

  pushUnexpectedKeys(input, EMAIL_BLOCK_KEYS, path, errors);

  if (!isSafeEmailNodeId(input["blockId"])) {
    errors.push({
      path: `${path}.blockId`,
      code: "invalid_node_id",
      message: "blockId must be a safe non-empty identifier (1..64 chars).",
    });
  }
  if (typeof input["type"] !== "string" || !EMAIL_BLOCK_TYPE_SET.has(input["type"])) {
    errors.push({
      path: `${path}.type`,
      code: "invalid_enum",
      message: `type must be one of the 18 canonical email block types.`,
    });
  }
  if (
    hasOwn(input, "role") &&
    input["role"] !== undefined &&
    (typeof input["role"] !== "string" || !SEMANTIC_ROLE_SET.has(input["role"]))
  ) {
    errors.push({ path: `${path}.role`, code: "invalid_enum", message: "Invalid semantic role." });
  }
  if (
    hasOwn(input, "componentType") &&
    input["componentType"] !== undefined &&
    !isSafeComponentType(input["componentType"])
  ) {
    errors.push({
      path: `${path}.componentType`,
      code: "invalid_component_type",
      message: "componentType must match <namespace>.<name>@<major>.",
    });
  }
  if (
    hasOwn(input, "variant") &&
    input["variant"] !== undefined &&
    !isSafeKeySlug(input["variant"])
  ) {
    errors.push({
      path: `${path}.variant`,
      code: "invalid_identifier",
      message: "variant must be a lowercase slug key.",
    });
  }
  if (hasOwn(input, "column") && input["column"] !== undefined) {
    const res = validateEmailBlockColumn(input["column"], `${path}.column`);
    if (!res.ok) errors.push(...res.errors);
  }
  if (hasOwn(input, "style") && input["style"] !== undefined) {
    const res = validateEmailBlockStyle(input["style"], `${path}.style`);
    if (!res.ok) errors.push(...res.errors);
  }
  if (
    hasOwn(input, "showOn") &&
    input["showOn"] !== undefined &&
    (typeof input["showOn"] !== "string" || !SHOW_ON_SET.has(input["showOn"]))
  ) {
    errors.push({
      path: `${path}.showOn`,
      code: "invalid_enum",
      message: "showOn must be all, desktop, or mobile.",
    });
  }
  if (hasOwn(input, "showIf") && input["showIf"] !== undefined) {
    const res = validateShowIfPredicate(input["showIf"], `${path}.showIf`);
    if (!res.ok) errors.push(...res.errors);
  }
  if (hasOwn(input, "variants") && input["variants"] !== undefined) {
    const variants = input["variants"];
    if (!Array.isArray(variants) || variants.length > 10) {
      errors.push({
        path: `${path}.variants`,
        code: "invalid_type",
        message: "variants must be an array of at most 10 items.",
      });
    } else {
      for (let i = 0; i < variants.length; i += 1) {
        const v = variants[i];
        const vPath = `${path}.variants[${i}]`;
        if (!isPlainObject(v)) {
          errors.push({
            path: vPath,
            code: "invalid_type",
            message: "variant must be a plain object.",
          });
          continue;
        }
        pushUnexpectedKeys(v, EMAIL_VARIANT_KEYS, vPath, errors);
        if (
          typeof v["variantId"] !== "string" ||
          v["variantId"].trim().length === 0 ||
          v["variantId"].length > 64
        ) {
          errors.push({
            path: `${vPath}.variantId`,
            code: "invalid_identifier",
            message: "variantId must be a non-empty string up to 64 chars.",
          });
        }
        const predRes = validateShowIfPredicate(v["showIf"], `${vPath}.showIf`);
        if (!predRes.ok) errors.push(...predRes.errors);
        if (!isPlainObject(v["content"])) {
          errors.push({
            path: `${vPath}.content`,
            code: "invalid_type",
            message: "variant content must be a plain object.",
          });
        }
      }
    }
  }
  if (hasOwn(input, "contentRepeat") && input["contentRepeat"] !== undefined) {
    const rep = input["contentRepeat"];
    const repPath = `${path}.contentRepeat`;
    if (!isPlainObject(rep)) {
      errors.push({
        path: repPath,
        code: "invalid_type",
        message: "contentRepeat must be a plain object.",
      });
    } else {
      pushUnexpectedKeys(rep, EMAIL_REPEAT_KEYS, repPath, errors);
      if (!isSafeFieldPath(rep["repeatFor"])) {
        errors.push({
          path: `${repPath}.repeatFor`,
          code: "invalid_field_path",
          message: "contentRepeat.repeatFor must be a safe field path.",
        });
      }
      const alias = rep["itemAlias"];
      if (
        typeof alias !== "string" ||
        !ITEM_ALIAS_PATTERN.test(alias) ||
        FORBIDDEN_OBJECT_KEYS.has(alias)
      ) {
        errors.push({
          path: `${repPath}.itemAlias`,
          code: "invalid_identifier",
          message: "contentRepeat.itemAlias must be a safe snake_case identifier.",
        });
      }
      if (hasOwn(rep, "emptyFallback") && rep["emptyFallback"] !== undefined) {
        if (typeof rep["emptyFallback"] !== "string" || rep["emptyFallback"].length > 1024) {
          errors.push({
            path: `${repPath}.emptyFallback`,
            code: "invalid_type",
            message: "contentRepeat.emptyFallback must be a string up to 1024 chars.",
          });
        }
      }
    }
  }
  if (hasOwn(input, "universalRef") && input["universalRef"] !== undefined) {
    const res = validateUniversalRef(input["universalRef"], `${path}.universalRef`);
    if (!res.ok) errors.push(...res.errors);
  }
  if (hasOwn(input, "htmlCleanHash") && input["htmlCleanHash"] !== undefined) {
    if (
      typeof input["htmlCleanHash"] !== "string" ||
      input["htmlCleanHash"].length > 128 ||
      hasControlChar(input["htmlCleanHash"])
    ) {
      errors.push({
        path: `${path}.htmlCleanHash`,
        code: "invalid_type",
        message: "htmlCleanHash must be a valid hash string.",
      });
    }
  }
  if (
    hasOwn(input, "content") &&
    input["content"] !== undefined &&
    !isPlainObject(input["content"])
  ) {
    errors.push({
      path: `${path}.content`,
      code: "invalid_type",
      message: "content must be a plain object.",
    });
  }
  if (hasOwn(input, "lock") && input["lock"] !== undefined) {
    const res = validateNodeLockPolicy(input["lock"], `${path}.lock`);
    if (!res.ok) errors.push(...res.errors);
  }

  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, value: input as unknown as ArchwayEmailBlock };
}

export function validateEmailSection(
  input: unknown,
  path = "section",
): ValidationResult<ArchwayEmailSection> {
  const errors: ValidationIssue[] = [];
  if (!checkSafety(input, path, errors)) return { ok: false, errors };
  if (!isPlainObject(input)) {
    return {
      ok: false,
      errors: [{ path, code: "invalid_type", message: "Email section must be a plain object." }],
    };
  }

  pushUnexpectedKeys(input, EMAIL_SECTION_KEYS, path, errors);

  if (!isSafeEmailNodeId(input["sectionId"])) {
    errors.push({
      path: `${path}.sectionId`,
      code: "invalid_node_id",
      message: "sectionId must be a safe non-empty identifier (1..64 chars).",
    });
  }
  if (
    hasOwn(input, "role") &&
    input["role"] !== undefined &&
    (typeof input["role"] !== "string" || !SEMANTIC_ROLE_SET.has(input["role"]))
  ) {
    errors.push({ path: `${path}.role`, code: "invalid_enum", message: "Invalid semantic role." });
  }
  if (
    hasOwn(input, "componentType") &&
    input["componentType"] !== undefined &&
    !isSafeComponentType(input["componentType"])
  ) {
    errors.push({
      path: `${path}.componentType`,
      code: "invalid_component_type",
      message: "componentType must match <namespace>.<name>@<major>.",
    });
  }
  if (
    hasOwn(input, "variant") &&
    input["variant"] !== undefined &&
    !isSafeKeySlug(input["variant"])
  ) {
    errors.push({
      path: `${path}.variant`,
      code: "invalid_identifier",
      message: "variant must be a lowercase slug key.",
    });
  }
  if (hasOwn(input, "layout") && input["layout"] !== undefined) {
    const res = validateEmailSectionLayout(input["layout"], `${path}.layout`);
    if (!res.ok) errors.push(...res.errors);
  }
  if (
    hasOwn(input, "showOn") &&
    input["showOn"] !== undefined &&
    (typeof input["showOn"] !== "string" || !SHOW_ON_SET.has(input["showOn"]))
  ) {
    errors.push({
      path: `${path}.showOn`,
      code: "invalid_enum",
      message: "showOn must be all, desktop, or mobile.",
    });
  }
  if (hasOwn(input, "showIf") && input["showIf"] !== undefined) {
    const res = validateShowIfPredicate(input["showIf"], `${path}.showIf`);
    if (!res.ok) errors.push(...res.errors);
  }
  if (hasOwn(input, "universalRef") && input["universalRef"] !== undefined) {
    const res = validateUniversalRef(input["universalRef"], `${path}.universalRef`);
    if (!res.ok) errors.push(...res.errors);
  }
  if (hasOwn(input, "lock") && input["lock"] !== undefined) {
    const res = validateNodeLockPolicy(input["lock"], `${path}.lock`);
    if (!res.ok) errors.push(...res.errors);
  }

  const blocks = input["blocks"];
  if (!Array.isArray(blocks) || blocks.length === 0) {
    errors.push({
      path: `${path}.blocks`,
      code: "empty_blocks",
      message: "Email section blocks must be a non-empty array.",
    });
  } else {
    for (let i = 0; i < blocks.length; i += 1) {
      const res = validateEmailBlock(blocks[i], `${path}.blocks[${i}]`);
      if (!res.ok) errors.push(...res.errors);
    }
  }

  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, value: input as unknown as ArchwayEmailSection };
}

export function validateEmailDocument(
  input: unknown,
  path = "email",
): ValidationResult<ArchwayEmailDocumentV1> {
  const errors: ValidationIssue[] = [];
  if (!checkSafety(input, path, errors)) return { ok: false, errors };
  if (!isPlainObject(input)) {
    return {
      ok: false,
      errors: [{ path, code: "invalid_type", message: "Email document must be a plain object." }],
    };
  }

  pushUnexpectedKeys(input, EMAIL_TOP_KEYS, path, errors);

  if (input["schemaVersion"] !== EMAIL_DOCUMENT_SCHEMA_VERSION) {
    errors.push({
      path: `${path}.schemaVersion`,
      code: "invalid_schema_version",
      message: `schemaVersion must equal "${EMAIL_DOCUMENT_SCHEMA_VERSION}".`,
    });
  }
  if (
    hasOwn(input, "isMarketing") &&
    input["isMarketing"] !== undefined &&
    typeof input["isMarketing"] !== "boolean"
  ) {
    errors.push({
      path: `${path}.isMarketing`,
      code: "invalid_type",
      message: "isMarketing must be a boolean.",
    });
  }
  const subject = input["subject"];
  if (
    typeof subject !== "string" ||
    subject.trim().length < 1 ||
    subject.length > 256 ||
    hasControlChar(subject)
  ) {
    errors.push({
      path: `${path}.subject`,
      code: "invalid_type",
      message: "subject must be a non-empty single-line string up to 256 chars.",
    });
  }
  if (hasOwn(input, "previewText") && input["previewText"] !== undefined) {
    const previewText = input["previewText"];
    if (
      typeof previewText !== "string" ||
      previewText.length > 256 ||
      hasControlChar(previewText)
    ) {
      errors.push({
        path: `${path}.previewText`,
        code: "invalid_type",
        message: "previewText must be a single-line string up to 256 chars.",
      });
    }
  }
  if (hasOwn(input, "brandKitRef") && input["brandKitRef"] !== undefined) {
    if (!isSafeRefId(input["brandKitRef"])) {
      errors.push({
        path: `${path}.brandKitRef`,
        code: "invalid_identifier",
        message: "brandKitRef must be a safe non-empty reference identifier.",
      });
    }
  }
  if (hasOwn(input, "documentTheme") && input["documentTheme"] !== undefined) {
    const theme = input["documentTheme"];
    if (!isPlainObject(theme)) {
      errors.push({
        path: `${path}.documentTheme`,
        code: "invalid_type",
        message: "documentTheme must be a plain object.",
      });
    } else {
      pushUnexpectedKeys(theme, EMAIL_THEME_KEYS, `${path}.documentTheme`, errors);
      for (const cKey of ["backgroundColor", "surfaceColor", "textColor", "accentColor"] as const) {
        if (hasOwn(theme, cKey) && theme[cKey] !== undefined && !isSafeEmailCssColor(theme[cKey])) {
          errors.push({
            path: `${path}.documentTheme.${cKey}`,
            code: "invalid_color",
            message: `documentTheme.${cKey} must be a safe CSS color.`,
          });
        }
      }
      for (const fKey of ["fontFamily", "headingFontFamily"] as const) {
        if (hasOwn(theme, fKey) && theme[fKey] !== undefined && !isSafeFontStack(theme[fKey])) {
          errors.push({
            path: `${path}.documentTheme.${fKey}`,
            code: "invalid_font_stack",
            message: `documentTheme.${fKey} must be a safe CSS font stack.`,
          });
        }
      }
      if (hasOwn(theme, "buttonRadiusPx") && theme["buttonRadiusPx"] !== undefined) {
        const br = theme["buttonRadiusPx"];
        if (typeof br !== "number" || !Number.isFinite(br) || br < 0 || br > 999) {
          errors.push({
            path: `${path}.documentTheme.buttonRadiusPx`,
            code: "out_of_range",
            message: "documentTheme.buttonRadiusPx must be a finite number between 0 and 999.",
          });
        }
      }
      if (hasOwn(theme, "darkMode") && theme["darkMode"] !== undefined) {
        const dm = theme["darkMode"];
        if (!isPlainObject(dm)) {
          errors.push({
            path: `${path}.documentTheme.darkMode`,
            code: "invalid_type",
            message: "documentTheme.darkMode must be a plain object.",
          });
        } else {
          pushUnexpectedKeys(dm, EMAIL_DARK_MODE_KEYS, `${path}.documentTheme.darkMode`, errors);
          for (const dmKey of ["backgroundColor", "surfaceColor", "textColor"] as const) {
            if (hasOwn(dm, dmKey) && dm[dmKey] !== undefined && !isSafeEmailCssColor(dm[dmKey])) {
              errors.push({
                path: `${path}.documentTheme.darkMode.${dmKey}`,
                code: "invalid_color",
                message: `documentTheme.darkMode.${dmKey} must be a safe CSS color.`,
              });
            }
          }
        }
      }
    }
  }

  const sectionsRaw = input["sections"];
  if (!Array.isArray(sectionsRaw) || sectionsRaw.length === 0) {
    errors.push({
      path: `${path}.sections`,
      code: "empty_sections",
      message: "sections must be a non-empty array.",
    });
  } else {
    const seenIds = new Set<string>();
    for (let i = 0; i < sectionsRaw.length; i += 1) {
      const res = validateEmailSection(sectionsRaw[i], `${path}.sections[${i}]`);
      if (!res.ok) {
        errors.push(...res.errors);
      } else {
        const sec = res.value;
        if (seenIds.has(sec.sectionId)) {
          errors.push({
            path: `${path}.sections[${i}].sectionId`,
            code: "duplicate_id",
            message: `Duplicate node ID "${sec.sectionId}".`,
          });
        } else {
          seenIds.add(sec.sectionId);
        }
        for (let j = 0; j < sec.blocks.length; j += 1) {
          const blk = sec.blocks[j]!;
          if (seenIds.has(blk.blockId)) {
            errors.push({
              path: `${path}.sections[${i}].blocks[${j}].blockId`,
              code: "duplicate_id",
              message: `Duplicate node ID "${blk.blockId}".`,
            });
          } else {
            seenIds.add(blk.blockId);
          }
        }
      }
    }
  }

  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, value: input as unknown as ArchwayEmailDocumentV1 };
}

// Deterministic preflight linter: static showIf contradictions, WCAG 2.1 contrast, manifest conformance, editorial MDX representability, a11y, security & budgets.
import {
  canonicalJsonStringify,
  hasOwn,
  isPlainObject,
  omitUndefinedColorOverrides,
  sha256CanonicalJson,
  sha256Text,
} from "./internal.ts";
import {
  EDITORIAL_JSX_CONTAINER_TAGS,
  EMAIL_DOCUMENT_SCHEMA_VERSION,
  PAGE_DOCUMENT_SCHEMA_VERSION,
  isHexColor,
  isSafeUrl,
  scanForSecretsOrPii,
  validateEmailDocument,
  validateNodeAgainstManifestEntry,
  validatePageDocument,
  type ArchwayBrandKitV1,
  type ArchwayComponentManifestV1,
  type ArchwayDocumentV1,
  type ArchwayEmailDocumentV1,
  type ArchwayMdxVBlock,
  type ArchwayPageDocumentV1,
  type ComponentManifestEntry,
  type EditorialJsxContainerTag,
  type NodeLockPolicy,
  type ShowIfPredicate,
  type UrlValidationPolicy,
  type ValidationIssue,
} from "./schema.ts";

export {
  EDITORIAL_JSX_CONTAINER_TAGS,
  hasHtmlTagEventHandlerLinear,
  hasScriptTagLinear,
  validateNodeAgainstManifestEntry,
} from "./schema.ts";

export interface LintIssue {
  readonly severity: "error" | "warning";
  readonly code: string;
  readonly nodeIds: readonly string[];
  readonly path?: string;
  readonly message: string;
}

export interface LintResult {
  readonly ok: boolean;
  readonly issues: readonly LintIssue[];
  readonly stats: Readonly<Record<string, number | string>>;
}

export type MdxFragmentValidatorHook = (
  fragment: string,
) => boolean | { readonly ok: boolean; readonly message?: string };

export interface LintPageOptions {
  readonly manifest?: ArchwayComponentManifestV1;
  readonly brandKit?: ArchwayBrandKitV1;
  readonly maxSections?: number;
  readonly maxDepth?: number;
  readonly offerSlotKeys?: readonly string[];
  readonly flagEmailsAsPii?: boolean;
  readonly urlPolicy?: UrlValidationPolicy;
  readonly mode?: "default" | "editorial_mdx";
  readonly validateMdxFragment?: MdxFragmentValidatorHook;
}

export type EmailHtmlMeasureHook = (
  doc: ArchwayEmailDocumentV1,
  options: { readonly emitSignifiers: false },
) => string | number;

export interface LintEmailOptions {
  readonly brandKit?: ArchwayBrandKitV1;
  readonly manifest?: ArchwayComponentManifestV1;
  readonly renderedHtmlBytes?: number;
  readonly measureRenderedHtml?: EmailHtmlMeasureHook;
  readonly gmailWarnBytes?: number;
  readonly gmailBlockBytes?: number;
  readonly verifyHtmlCleanHash?: boolean;
  readonly flagEmailsAsPii?: boolean;
}

export const DEFAULT_MAX_PAGE_SECTIONS = 24;
export const DEFAULT_MAX_PAGE_DEPTH = 4;
export const DEFAULT_GMAIL_WARN_BYTES = 85 * 1024;
export const DEFAULT_GMAIL_BLOCK_BYTES = 95 * 1024;

// --- Static showIf Contradiction Analysis ---

function eqContradictsRange(eqVal: number, rangeOp: ShowIfPredicate["op"], bound: number): boolean {
  switch (rangeOp) {
    case "gt":
      return eqVal <= bound;
    case "gte":
      return eqVal < bound;
    case "lt":
      return eqVal >= bound;
    case "lte":
      return eqVal > bound;
    default:
      return false;
  }
}

function isRangeOp(op: ShowIfPredicate["op"]): boolean {
  return op === "gt" || op === "gte" || op === "lt" || op === "lte";
}

/**
 * Static contradiction check between two predicates targeting the same field.
 * Covers eq, neq, exists, not_exists, gt, gte, lt, and lte symmetrically.
 */
export function predicatesContradict(a: ShowIfPredicate, b: ShowIfPredicate): boolean {
  if (a.field !== b.field) return false;

  if (a.op === "eq" && b.op === "eq" && a.value !== b.value) return true;
  if (a.op === "eq" && b.op === "neq" && a.value === b.value) return true;
  if (a.op === "neq" && b.op === "eq" && a.value === b.value) return true;
  if (a.op === "exists" && b.op === "not_exists") return true;
  if (a.op === "not_exists" && b.op === "exists") return true;
  if (a.op === "not_exists" && b.op === "eq" && b.value !== null && b.value !== undefined) {
    return true;
  }
  if (b.op === "not_exists" && a.op === "eq" && a.value !== null && a.value !== undefined) {
    return true;
  }

  if (a.op === "not_exists" && isRangeOp(b.op)) return true;
  if (b.op === "not_exists" && isRangeOp(a.op)) return true;

  if (typeof a.value === "number" && typeof b.value === "number") {
    if (a.op === "eq" && isRangeOp(b.op) && eqContradictsRange(a.value, b.op, b.value)) {
      return true;
    }
    if (b.op === "eq" && isRangeOp(a.op) && eqContradictsRange(b.value, a.op, a.value)) {
      return true;
    }
    if ((a.op === "gt" || a.op === "gte") && (b.op === "lt" || b.op === "lte")) {
      if (a.value > b.value) return true;
      if (a.value === b.value && (a.op === "gt" || b.op === "lt")) return true;
    }
    if ((b.op === "gt" || b.op === "gte") && (a.op === "lt" || a.op === "lte")) {
      if (b.value > a.value) return true;
      if (b.value === a.value && (b.op === "gt" || a.op === "lt")) return true;
    }
  }

  return false;
}

// --- WCAG 2.1 Relative Luminance & Contrast Math ---

function parseHexChannels(hex: string): readonly [number, number, number] {
  if (!isHexColor(hex)) {
    throw new RangeError(`Invalid hex color "${hex}". Expected #RGB or #RRGGBB.`);
  }
  const raw = hex.slice(1);
  if (raw.length === 3) {
    const r = Number.parseInt(raw[0]! + raw[0]!, 16);
    const g = Number.parseInt(raw[1]! + raw[1]!, 16);
    const b = Number.parseInt(raw[2]! + raw[2]!, 16);
    return [r, g, b];
  }
  const r = Number.parseInt(raw.slice(0, 2), 16);
  const g = Number.parseInt(raw.slice(2, 4), 16);
  const b = Number.parseInt(raw.slice(4, 6), 16);
  return [r, g, b];
}

function linearizeSrgbChannel(channel255: number): number {
  const s = channel255 / 255;
  return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
}

/** Exact WCAG 2.1 relative luminance in [0, 1] for a #RGB or #RRGGBB hex color. */
export function relativeLuminance(hex: string): number {
  const [r, g, b] = parseHexChannels(hex);
  return (
    0.2126 * linearizeSrgbChannel(r) +
    0.7152 * linearizeSrgbChannel(g) +
    0.0722 * linearizeSrgbChannel(b)
  );
}

/** Exact WCAG 2.1 contrast ratio in [1, 21] between two #RGB or #RRGGBB hex colors. */
export function contrastRatio(hexA: string, hexB: string): number {
  const l1 = relativeLuminance(hexA);
  const l2 = relativeLuminance(hexB);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

// --- Shared Lint Helpers ---

function appendValidationIssues(
  valErrors: readonly ValidationIssue[],
  nodeIds: readonly string[],
  issues: LintIssue[],
): void {
  for (const err of valErrors) {
    issues.push({
      severity: "error",
      code: err.code,
      nodeIds,
      path: err.path,
      message: err.message,
    });
  }
}

function lintLockSanity(
  lock: NodeLockPolicy | undefined,
  nodeId: string,
  path: string,
  issues: LintIssue[],
  parentLock?: NodeLockPolicy,
): void {
  if (parentLock?.mode === "locked" && lock && lock.mode !== "locked") {
    issues.push({
      severity: "warning",
      code: "parent_lock_overrides_child",
      nodeIds: [nodeId],
      path,
      message: `Node "${nodeId}" declares lock "${lock.mode}", which is overridden by its locked parent section.`,
    });
  }
  if (!lock) return;
  if (lock.mode === "unlocked" && lock.editableProps && lock.editableProps.length > 0) {
    issues.push({
      severity: "warning",
      code: "redundant_lock_editable_props",
      nodeIds: [nodeId],
      path: `${path}.editableProps`,
      message: `Node "${nodeId}" is unlocked so editableProps has no effect.`,
    });
  }
  if (lock.mode === "locked" && lock.editableProps && lock.editableProps.length > 0) {
    issues.push({
      severity: "warning",
      code: "conflicting_lock_policy",
      nodeIds: [nodeId],
      path: `${path}.editableProps`,
      message: `Node "${nodeId}" is locked; editableProps will be ignored.`,
    });
  }
  if (lock.mode === "copy_only" && lock.editableProps && lock.editableProps.length === 0) {
    issues.push({
      severity: "warning",
      code: "empty_editable_props",
      nodeIds: [nodeId],
      path: `${path}.editableProps`,
      message: `Node "${nodeId}" has copy_only lock with an empty editableProps list.`,
    });
  }
}

const IMAGE_URL_TO_ALT_KEYS: ReadonlyArray<readonly [string, readonly string[]]> = [
  ["imageUrl", ["imageAlt", "alt"]],
  ["heroImage", ["heroImageAlt", "imageAlt", "alt"]],
  ["mediaUrl", ["mediaAlt", "alt"]],
  ["thumbnailUrl", ["thumbnailAlt", "alt"]],
  ["src", ["alt"]],
  ["image", ["imageAlt", "alt"]],
];

const URL_PROP_KEY_RE =
  /^(?:url|href|src|link|actionUrl|ctaHref|imageUrl|mediaUrl|thumbnailUrl|logoUrl|ogImageUrl|image|heroImage)$|(?:Url|Href)$/;

const STRICT_MEDIA_URL_KEY_RE =
  /^(?:src|imageUrl|heroImage|mediaUrl|thumbnailUrl|logoUrl|ogImageUrl|image)$/;

function measureObjectNestingDepth(value: unknown, depth = 0): number {
  if (value === null || typeof value !== "object") return depth;
  if (Array.isArray(value)) {
    let max = depth;
    for (const item of value) {
      const childDepth = measureObjectNestingDepth(item, depth + 1);
      if (childDepth > max) max = childDepth;
    }
    return max;
  }
  let max = depth;
  for (const child of Object.values(value as Record<string, unknown>)) {
    if (child !== null && typeof child === "object") {
      const childDepth = measureObjectNestingDepth(child, depth + 1);
      if (childDepth > max) max = childDepth;
    }
  }
  return max;
}

function inspectPropsAccessibilityAndUrls(
  value: unknown,
  path: string,
  nodeIds: readonly string[],
  issues: LintIssue[],
  urlPolicy: UrlValidationPolicy = "strict",
  depth = 0,
): void {
  if (depth > 16 || value === null || value === undefined || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      inspectPropsAccessibilityAndUrls(
        value[i],
        `${path}[${i}]`,
        nodeIds,
        issues,
        urlPolicy,
        depth + 1,
      );
    }
    return;
  }

  const obj = value as Record<string, unknown>;
  const isDecorative = obj["decorative"] === true;

  if (!isDecorative) {
    for (const [imgKey, altKeys] of IMAGE_URL_TO_ALT_KEYS) {
      const imgVal = obj[imgKey];
      if (typeof imgVal === "string" && imgVal.trim().length > 0) {
        const hasAlt = altKeys.some(
          (k) => typeof obj[k] === "string" && (obj[k] as string).trim().length > 0,
        );
        if (!hasAlt) {
          issues.push({
            severity: "error",
            code: "missing_image_alt",
            nodeIds,
            path: `${path}.${imgKey}`,
            message: `Image prop "${imgKey}" requires non-empty alt text (${altKeys.join(" or ")}).`,
          });
        }
      }
    }
  }

  for (const [k, v] of Object.entries(obj)) {
    const nextPath = `${path}.${k}`;
    if (typeof v === "string" && v.trim().length > 0 && URL_PROP_KEY_RE.test(k)) {
      const effectivePolicy: UrlValidationPolicy = STRICT_MEDIA_URL_KEY_RE.test(k)
        ? "strict"
        : urlPolicy;
      if (!isSafeUrl(v, effectivePolicy)) {
        issues.push({
          severity: "error",
          code: "unsafe_url",
          nodeIds,
          path: nextPath,
          message:
            effectivePolicy === "editorial"
              ? `Unsafe URL at "${nextPath}". Only safe relative paths, public https:// URLs, #anchors, mailto:, or tel: links are allowed.`
              : `Unsafe URL at "${nextPath}". Only safe relative paths or public https:// URLs are allowed.`,
        });
      }
    } else if (v !== null && typeof v === "object") {
      inspectPropsAccessibilityAndUrls(v, nextPath, nodeIds, issues, urlPolicy, depth + 1);
    }
  }
}

function inspectMergedVariantAccessibility(
  baseProps: Readonly<Record<string, unknown>>,
  variantPatch: Readonly<Record<string, unknown>>,
  path: string,
  nodeIds: readonly string[],
  issues: LintIssue[],
  urlPolicy: UrlValidationPolicy,
): void {
  const merged: Record<string, unknown> = { ...baseProps, ...variantPatch };
  const isDecorative = merged["decorative"] === true;

  // Check image alt on merged props whenever the variant touches an image key, alt key, or decorative flag.
  if (!isDecorative) {
    for (const [imgKey, altKeys] of IMAGE_URL_TO_ALT_KEYS) {
      const variantTouchesImageOrAlt =
        hasOwn(variantPatch as Record<string, unknown>, imgKey) ||
        hasOwn(variantPatch as Record<string, unknown>, "decorative") ||
        altKeys.some((k) => hasOwn(variantPatch as Record<string, unknown>, k));
      if (!variantTouchesImageOrAlt) continue;
      const imgVal = merged[imgKey];
      if (typeof imgVal === "string" && imgVal.trim().length > 0) {
        const hasAlt = altKeys.some(
          (k) => typeof merged[k] === "string" && (merged[k] as string).trim().length > 0,
        );
        if (!hasAlt) {
          issues.push({
            severity: "error",
            code: "missing_image_alt",
            nodeIds,
            path: `${path}.${imgKey}`,
            message: `Variant merged image prop "${imgKey}" requires non-empty alt text (${altKeys.join(" or ")}).`,
          });
        }
      }
    }
  }

  // Check nested objects/arrays & all URLs introduced by variantPatch.
  for (const [k, v] of Object.entries(variantPatch)) {
    const nextPath = `${path}.${k}`;
    if (typeof v === "string" && v.trim().length > 0 && URL_PROP_KEY_RE.test(k)) {
      const effectivePolicy: UrlValidationPolicy = STRICT_MEDIA_URL_KEY_RE.test(k)
        ? "strict"
        : urlPolicy;
      if (!isSafeUrl(v, effectivePolicy)) {
        issues.push({
          severity: "error",
          code: "unsafe_url",
          nodeIds,
          path: nextPath,
          message: `Unsafe URL at "${nextPath}".`,
        });
      }
    } else if (v !== null && typeof v === "object") {
      inspectPropsAccessibilityAndUrls(v, nextPath, nodeIds, issues, urlPolicy, 1);
    }
  }
}

function appendSecretAndXssFindings(
  target: unknown,
  issues: LintIssue[],
  flagEmails?: boolean,
): void {
  const findings = scanForSecretsOrPii(target, flagEmails !== undefined ? { flagEmails } : {});
  for (const f of findings) {
    // Classify strictly from finding.kind (matched value / finding semantics), never from f.path!
    const code =
      f.kind === "secret"
        ? "secret_detected"
        : f.kind === "pii"
          ? "pii_detected"
          : "unsafe_html_or_script";
    issues.push({
      severity: "error",
      code,
      nodeIds: [],
      path: f.path,
      message: `${f.label} detected at "${f.path}".`,
    });
  }
}

function isH1Props(role: string, props: Readonly<Record<string, unknown>>): boolean {
  const headingLevel = props["headingLevel"] ?? props["level"];
  const headingTag = props["headingTag"];
  if (headingLevel === 1 || headingTag === "h1") return true;
  return (
    role === "hero" &&
    headingLevel === undefined &&
    headingTag === undefined &&
    (typeof props["headline"] === "string" || typeof props["heading"] === "string")
  );
}

// --- Fail-Closed Editorial MDX Projection & JSX Breakout Validator ---

const EDITORIAL_JSX_CONTAINER_BY_COMPONENT: Readonly<Record<string, EditorialJsxContainerTag>> = {
  "archway.mdx_tldr_box@1": "TLDRBox",
  "archway.mdx_numbered_steps@1": "NumberedSteps",
  "archway.mdx_faq@1": "FAQ",
  "archway.mdx_quick_answer@1": "QuickAnswer",
  "archway.mdx_policy_summary@1": "PolicySummary",
  "archway.mdx_diagnostic@1": "Diagnostic",
};

const EDITORIAL_JSX_CONTAINER_TAG_SET: ReadonlySet<string> = new Set(EDITORIAL_JSX_CONTAINER_TAGS);
const ANY_CONTAINER_OPEN_TAG_RE = new RegExp(
  `<(?:${EDITORIAL_JSX_CONTAINER_TAGS.join("|")})(?=[\\s/>{]|$)`,
);
const ANY_CONTAINER_CLOSING_PREFIX_RE = new RegExp(
  `<\\s*\\/\\s*(?:${EDITORIAL_JSX_CONTAINER_TAGS.join("|")})(?![\\w$.:-])`,
  "i",
);

interface MdxComponentPropSpec {
  readonly allowedVariants: readonly string[];
  readonly allowedProps: Readonly<
    Record<string, "string" | "boolean" | "integer_1_6" | "string_array">
  >;
  readonly mutuallyExclusivePropGroups?: readonly (readonly string[])[];
}

const EDITORIAL_JSX_CONTAINER_PROP_SPEC: MdxComponentPropSpec = {
  allowedVariants: ["default"],
  allowedProps: { title: "string", text: "string", body: "string" },
  mutuallyExclusivePropGroups: [["text", "body"]],
};

const KNOWN_MDX_COMPONENT_SPECS: Readonly<Record<string, MdxComponentPropSpec>> = {
  "archway.mdx_section@1": {
    allowedVariants: ["default"],
    allowedProps: { title: "string" },
  },
  "archway.mdx_heading@1": {
    allowedVariants: ["default"],
    allowedProps: { text: "string", level: "integer_1_6" },
  },
  "archway.mdx_paragraph@1": {
    allowedVariants: ["default"],
    allowedProps: { text: "string", body: "string" },
    mutuallyExclusivePropGroups: [["text", "body"]],
  },
  "archway.mdx_quote@1": {
    allowedVariants: ["default"],
    allowedProps: { text: "string", body: "string" },
    mutuallyExclusivePropGroups: [["text", "body"]],
  },
  "archway.mdx_list@1": {
    allowedVariants: ["default", "bullet", "numbered", "unordered", "ordered"],
    allowedProps: { ordered: "boolean", items: "string_array", text: "string" },
    mutuallyExclusivePropGroups: [["items", "text"]],
  },
  "archway.mdx_code@1": {
    allowedVariants: ["default"],
    allowedProps: { language: "string", text: "string", code: "string" },
    mutuallyExclusivePropGroups: [["text", "code"]],
  },
  "archway.mdx_callout@1": {
    allowedVariants: ["default", "info", "tip", "warning", "danger", "note", "caution"],
    allowedProps: { calloutType: "string", title: "string", text: "string", body: "string" },
    mutuallyExclusivePropGroups: [["text", "body"]],
  },
  "archway.mdx_pullquote@1": {
    allowedVariants: ["default"],
    allowedProps: { author: "string", text: "string", quote: "string", body: "string" },
    mutuallyExclusivePropGroups: [["text", "quote", "body"]],
  },
  "archway.mdx_image@1": {
    allowedVariants: ["default"],
    allowedProps: {
      src: "string",
      imageUrl: "string",
      alt: "string",
      title: "string",
      href: "string",
      decorative: "boolean",
    },
    mutuallyExclusivePropGroups: [["src", "imageUrl"]],
  },
  "archway.mdx_figure@1": {
    allowedVariants: ["default"],
    allowedProps: {
      src: "string",
      imageUrl: "string",
      alt: "string",
      caption: "string",
      width: "string",
      height: "string",
    },
    mutuallyExclusivePropGroups: [["src", "imageUrl"]],
  },
  "archway.mdx_video@1": {
    allowedVariants: ["default"],
    allowedProps: { url: "string", title: "string" },
  },
  "archway.mdx_divider@1": {
    allowedVariants: ["default"],
    allowedProps: {},
  },
  "archway.mdx_raw@1": {
    allowedVariants: ["default"],
    allowedProps: { text: "string" },
  },
  "archway.mdx_tldr_box@1": EDITORIAL_JSX_CONTAINER_PROP_SPEC,
  "archway.mdx_numbered_steps@1": EDITORIAL_JSX_CONTAINER_PROP_SPEC,
  "archway.mdx_faq@1": EDITORIAL_JSX_CONTAINER_PROP_SPEC,
  "archway.mdx_quick_answer@1": EDITORIAL_JSX_CONTAINER_PROP_SPEC,
  "archway.mdx_policy_summary@1": EDITORIAL_JSX_CONTAINER_PROP_SPEC,
  "archway.mdx_diagnostic@1": EDITORIAL_JSX_CONTAINER_PROP_SPEC,
};

const JSX_TAG_START_RE = /^[$_\p{ID_Start}]$/u;
const JSX_TAG_CONTINUE_RE = /^[$\u200c\u200d\p{ID_Continue}.:-]$/u;

function readCodePointAt(
  str: string,
  index: number,
): { readonly ch: string; readonly len: number } | null {
  const cp = str.codePointAt(index);
  if (cp === undefined) return null;
  return { ch: String.fromCodePoint(cp), len: cp > 0xffff ? 2 : 1 };
}

const ASCII_PUNCT_RE = /^[!"#$%&'()*+,\-./:;<=>?@[\\\]^_`{|}~]$/;
const ESM_LINE_START_RE = /^(?:import|export)(?=[\s{*'"/]|$)/;
const DISALLOWED_INLINE_FENCE_RE = /`{3,}|~{3,}/;
const INDENTED_FENCE_CLOSER_RE = /^ {1,3}(?:`{3,}|~{3,})/;
const FENCE_TRAILING_WS_RE = /^[ \t]*$/;
const INDENTED_CODE_LINE_RE = /^(?: {4}| {0,3}\t)/;
const BLOCKQUOTE_LINE_RE = /^[ \t]*>/;

const DISALLOWED_MDX_RAW_TAG_NAMES: ReadonlySet<string> = new Set([
  "script",
  "iframe",
  "object",
  "embed",
  "applet",
  "base",
  "meta",
  "link",
  "style",
  "svg",
  "math",
  "animate",
  "set",
  "foreignobject",
  "portal",
  "template",
  "plaintext",
]);
const DISALLOWED_MDX_RAW_ATTR_NAMES: ReadonlySet<string> = new Set([
  "srcdoc",
  "dangerouslysetinnerhtml",
  "formaction",
  "xlink:href",
]);
const EVENT_HANDLER_ATTR_RE = /^on[a-z]+$/;

function isDisallowedJsxAttrName(rawName: string): boolean {
  const name = rawName.trim().toLowerCase();
  if (name.length === 0) return false;
  return DISALLOWED_MDX_RAW_ATTR_NAMES.has(name) || EVENT_HANDLER_ATTR_RE.test(name);
}

function segmentStartsWithDangerousScheme(segment: string): boolean {
  let s = segment.trimStart().toLowerCase();
  if (s.startsWith("url=")) {
    s = s.slice(4).trimStart();
  }
  if (s.startsWith("javascript:") || s.startsWith("vbscript:")) {
    return true;
  }
  if (s.startsWith("data:")) {
    return s.slice(5).trimStart().startsWith("text/html");
  }
  return false;
}

function hasObfuscatedDangerousUri(raw: string, checkSemicolonSegments = false): boolean {
  let out = "";
  let i = 0;
  while (i < raw.length) {
    const ch = raw[i]!;
    if (ch === "\\" && i + 1 < raw.length && ASCII_PUNCT_RE.test(raw[i + 1]!)) {
      const next = raw[i + 1]!;
      const code = next.charCodeAt(0);
      if (code > 0x1f && code !== 0x7f) {
        out += next;
      }
      i += 2;
      continue;
    }
    if (ch === "&") {
      if (raw[i + 1] === "#") {
        let j = i + 2;
        const isHex = raw[j] === "x" || raw[j] === "X";
        if (isHex) j += 1;
        const numStart = j;
        while (
          j < raw.length &&
          (isHex
            ? (raw[j]! >= "0" && raw[j]! <= "9") ||
              (raw[j]! >= "a" && raw[j]! <= "f") ||
              (raw[j]! >= "A" && raw[j]! <= "F")
            : raw[j]! >= "0" && raw[j]! <= "9")
        ) {
          j += 1;
        }
        if (j > numStart) {
          let nz = numStart;
          while (nz < j && raw[nz] === "0") {
            nz += 1;
          }
          const sigDigits = raw.slice(nz, j);
          const cp =
            sigDigits.length === 0
              ? 0
              : sigDigits.length > 7
                ? 0x110000
                : Number.parseInt(sigDigits, isHex ? 16 : 10);
          if (j < raw.length && raw[j] === ";") j += 1;
          if (Number.isInteger(cp) && cp > 0x1f && cp <= 0x10ffff && cp !== 0x7f) {
            out += String.fromCodePoint(cp);
          }
          i = j;
          continue;
        }
      } else {
        const lowerSlice = raw.slice(i, i + 9).toLowerCase();
        if (lowerSlice.startsWith("&colon;")) {
          out += ":";
          i += 7;
          continue;
        }
        if (lowerSlice.startsWith("&sol;")) {
          out += "/";
          i += 5;
          continue;
        }
        if (lowerSlice.startsWith("&lt;")) {
          out += "<";
          i += 4;
          continue;
        }
        if (lowerSlice.startsWith("&gt;")) {
          out += ">";
          i += 4;
          continue;
        }
        if (lowerSlice.startsWith("&tab;")) {
          i += 5;
          continue;
        }
        if (lowerSlice.startsWith("&newline;")) {
          i += 9;
          continue;
        }
      }
    }
    const code = ch.charCodeAt(0);
    if (code > 0x1f && code !== 0x7f) {
      out += ch;
    }
    i += 1;
  }
  if (segmentStartsWithDangerousScheme(out)) {
    return true;
  }
  if (checkSemicolonSegments && out.includes(";")) {
    for (const part of out.split(";")) {
      if (segmentStartsWithDangerousScheme(part)) {
        return true;
      }
    }
  }
  return false;
}

function hasUnsafeMarkdownLinkOnLine(line: string): boolean {
  let pos = 0;
  while (pos < line.length) {
    const idx = line.indexOf("](", pos);
    if (idx === -1) return false;
    let depth = 1;
    let j = idx + 2;
    let closed = false;
    let destEnd = -1;
    while (j < line.length) {
      const ch = line[j]!;
      if (ch === "<" || ch === ">" || ch === "{" || ch === "}" || ch === "`") {
        return true;
      }
      if (ch === "\\") {
        if (j + 1 >= line.length) return true;
        const next = line[j + 1]!;
        if (next === "<" || next === ">" || next === "{" || next === "}" || next === "`") {
          return true;
        }
        j += 2;
        continue;
      }
      if (
        (ch === '"' || ch === "'") &&
        j > idx + 2 &&
        (line[j - 1] === " " || line[j - 1] === "\t")
      ) {
        if (destEnd === -1) destEnd = j;
        const quote = ch;
        j += 1;
        let titleClosed = false;
        while (j < line.length) {
          const tc = line[j]!;
          if (tc === "<" || tc === ">" || tc === "{" || tc === "}" || tc === "`") {
            return true;
          }
          if (tc === "\\") {
            if (j + 1 >= line.length) return true;
            const next = line[j + 1]!;
            if (next === "<" || next === ">" || next === "{" || next === "}" || next === "`") {
              return true;
            }
            j += 2;
            continue;
          }
          if (tc === quote) {
            titleClosed = true;
            j += 1;
            break;
          }
          j += 1;
        }
        if (!titleClosed) {
          return true;
        }
        continue;
      }
      if (ch === "(") {
        depth += 1;
      } else if (ch === ")") {
        depth -= 1;
        if (depth === 0) {
          if (destEnd === -1) destEnd = j;
          closed = true;
          j += 1;
          break;
        }
      }
      j += 1;
    }
    if (!closed) {
      return true;
    }
    const dest = line.slice(idx + 2, destEnd);
    if (hasObfuscatedDangerousUri(dest)) {
      return true;
    }
    pos = j;
  }
  return false;
}

/**
 * Verifies in linear O(N) time that a raw MDX or container text fragment is strictly self-contained:
 * column-1 fenced code blocks, single-line inline code spans, and balanced JSX/HTML tags without
 * unverified `{...}` expressions, ESM `import`/`export` lines, HTML comments, indented/nested fences,
 * indented-code/blockquote tag spoofing, or Markdown link/definition delimiter smuggling.
 * When `validateMdxFragment` is provided, also runs the caller-supplied MDX parser hook.
 */
function checkMdxFragmentSelfContained(
  rawText: string,
  nodeIds: readonly string[],
  path: string,
  issues: LintIssue[],
  validateMdxFragment?: MdxFragmentValidatorHook,
): void {
  if (rawText.length === 0) return;

  const fail = (message: string): void => {
    issues.push({
      severity: "error",
      code: "unrepresentable_in_mdx",
      nodeIds,
      path,
      message,
    });
  };

  if (validateMdxFragment !== undefined) {
    let hookRes: ReturnType<MdxFragmentValidatorHook>;
    try {
      hookRes = validateMdxFragment(rawText);
    } catch (err) {
      const detail =
        err instanceof Error && err.message.trim().length > 0 ? `: ${err.message}` : "";
      fail(`MDX fragment threw in caller validateMdxFragment parser check${detail}.`);
      return;
    }
    const passed =
      hookRes === true || (typeof hookRes === "object" && hookRes !== null && hookRes.ok === true);
    if (!passed) {
      const msg =
        typeof hookRes === "object" && hookRes !== null && typeof hookRes.message === "string"
          ? hookRes.message
          : "MDX fragment failed caller validateMdxFragment parser check.";
      fail(msg);
      return;
    }
  }

  const normalized = rawText.replaceAll("\r\n", "\n");
  if (/[\r\u2028\u2029\ufeff]/.test(normalized)) {
    fail("Disallowed line terminator or BOM (CR / U+2028 / U+2029 / U+FEFF) in MDX fragment.");
    return;
  }

  let inFence: { char: "`" | "~"; len: number } | null = null;
  const tagStack: string[] = [];
  let i = 0;
  let atLineStart = true;
  let paraSeenTick = false;
  let paraSeenDelimiterAfterTick = false;

  while (i < normalized.length) {
    if (atLineStart) {
      let eol = i;
      while (eol < normalized.length && normalized[eol] !== "\n") {
        eol += 1;
      }
      const line = normalized.slice(i, eol);
      const fc = i < normalized.length ? normalized[i]! : "";
      if (fc === "`" || fc === "~") {
        let runEnd = i;
        while (runEnd < eol && normalized[runEnd] === fc) {
          runEnd += 1;
        }
        const runLen = runEnd - i;
        if (runLen >= 3) {
          const rest = normalized.slice(runEnd, eol);
          if (inFence === null) {
            if (fc === "`" && rest.includes("`")) {
              fail("Invalid backtick fence info string in MDX fragment.");
              return;
            }
            inFence = { char: fc, len: runLen };
            paraSeenTick = false;
            paraSeenDelimiterAfterTick = false;
            i = eol < normalized.length ? eol + 1 : eol;
            atLineStart = true;
            continue;
          }
          if (inFence.char === fc && runLen >= inFence.len) {
            if (!FENCE_TRAILING_WS_RE.test(rest)) {
              fail("Invalid trailing characters after closing code fence in MDX fragment.");
              return;
            }
            inFence = null;
            paraSeenTick = false;
            paraSeenDelimiterAfterTick = false;
            i = eol < normalized.length ? eol + 1 : eol;
            atLineStart = true;
            continue;
          }
        }
      }
      if (inFence !== null) {
        if (INDENTED_FENCE_CLOSER_RE.test(line)) {
          fail("Indented closing code fence inside fenced block is disallowed in MDX fragments.");
          return;
        }
        i = eol < normalized.length ? eol + 1 : eol;
        atLineStart = true;
        continue;
      }
      if (ESM_LINE_START_RE.test(line)) {
        fail("MDX ESM import/export statements are disallowed in MDX fragments.");
        return;
      }
      if (DISALLOWED_INLINE_FENCE_RE.test(line)) {
        fail("Indented, nested, or inline fenced code blocks are disallowed in MDX fragments.");
        return;
      }
      if (INDENTED_CODE_LINE_RE.test(line) && /[<>{}`~]/.test(line)) {
        fail("Indented code lines containing MDX/JSX delimiters are disallowed in MDX fragments.");
        return;
      }
      const isBlockquoteLine = BLOCKQUOTE_LINE_RE.test(line);
      const scanLine = isBlockquoteLine ? line.replace(/^[ \t]*(?:>[ \t]*)+/, "") : line;
      if (isBlockquoteLine && /[<>{}`~]/.test(scanLine)) {
        fail("Blockquote lines containing MDX/JSX delimiters are disallowed in MDX fragments.");
        return;
      }
      if (line.includes("]:")) {
        fail("Reference link and footnote definitions are disallowed in MDX fragments.");
        return;
      }
      if (FENCE_TRAILING_WS_RE.test(line)) {
        paraSeenTick = false;
        paraSeenDelimiterAfterTick = false;
      } else {
        // Paragraph backtick-sandwich guard: no parser (CommonMark, GFM table, or GFM autolink)
        // can swallow `<`/`>`/`{`/`}` inside an inline code span unless backticks appear both before and after it.
        for (let k = 0; k < scanLine.length; k += 1) {
          const lc = scanLine[k]!;
          if (lc === "`") {
            if (paraSeenDelimiterAfterTick) {
              fail(
                "MDX/JSX delimiters ('<', '>', '{', '}') cannot be bracketed between inline backticks in the same MDX paragraph.",
              );
              return;
            }
            paraSeenTick = true;
          } else if (lc === "<" || lc === ">" || lc === "{" || lc === "}") {
            if (paraSeenTick) {
              paraSeenDelimiterAfterTick = true;
            }
          }
        }
      }
      if (hasUnsafeMarkdownLinkOnLine(line)) {
        fail(
          "Markdown link destination/title containing MDX/JSX delimiters or spanning lines is disallowed in MDX fragments.",
        );
        return;
      }
      atLineStart = false;
    }

    const ch = normalized[i]!;
    if (ch === "\n") {
      i += 1;
      atLineStart = true;
      continue;
    }

    if (ch === "\\" && i + 1 < normalized.length && ASCII_PUNCT_RE.test(normalized[i + 1]!)) {
      if (/[<>{}`~]/.test(normalized[i + 1]!)) {
        fail("Backslash-escaped MDX/JSX delimiters are disallowed in MDX fragments.");
        return;
      }
      i += 2;
      continue;
    }

    if (ch === "`") {
      let tickEnd = i;
      while (tickEnd < normalized.length && normalized[tickEnd] === "`") {
        tickEnd += 1;
      }
      const tickLen = tickEnd - i;
      let search = tickEnd;
      let closed = -1;
      while (search < normalized.length) {
        const sc = normalized[search]!;
        if (sc === "\n") {
          break;
        }
        if (sc === "`") {
          let closeEnd = search;
          while (closeEnd < normalized.length && normalized[closeEnd] === "`") {
            closeEnd += 1;
          }
          if (closeEnd - search === tickLen) {
            closed = closeEnd;
            break;
          }
          search = closeEnd;
        } else {
          search += 1;
        }
      }
      if (closed === -1) {
        fail("Unclosed inline code backtick span on line in MDX fragment.");
        return;
      }
      i = closed;
      continue;
    }

    if (ch === "{" || ch === "}") {
      fail(`Unverified JSX expression/comment delimiter "${ch}" is disallowed in MDX fragments.`);
      return;
    }

    if (ch === "-" && normalized.startsWith("-->", i)) {
      fail('Unmatched HTML comment close "-->" in MDX fragment.');
      return;
    }

    if (ch === "<") {
      if (
        i + 1 >= normalized.length ||
        normalized[i + 1] === " " ||
        normalized[i + 1] === "\t" ||
        normalized[i + 1] === "\n"
      ) {
        i += 1;
        continue;
      }

      if (normalized[i + 1] === "/") {
        let j = i + 2;
        while (j < normalized.length && (normalized[j] === " " || normalized[j] === "\t")) j += 1;
        const nameStart = j;
        const firstCp = readCodePointAt(normalized, j);
        if (firstCp !== null && JSX_TAG_START_RE.test(firstCp.ch)) {
          j += firstCp.len;
          while (j < normalized.length) {
            const nextCp = readCodePointAt(normalized, j);
            if (nextCp === null || !JSX_TAG_CONTINUE_RE.test(nextCp.ch)) break;
            j += nextCp.len;
          }
        }
        const tagName = normalized.slice(nameStart, j);
        while (j < normalized.length && (normalized[j] === " " || normalized[j] === "\t")) j += 1;
        if (j >= normalized.length || normalized[j] !== ">") {
          fail(`Malformed closing JSX tag "</${tagName}" in MDX fragment.`);
          return;
        }
        const expected = tagStack.pop();
        if (expected === undefined || expected !== tagName) {
          fail(`Unmatched closing JSX tag "</${tagName}>" in MDX fragment.`);
          return;
        }
        i = j + 1;
        continue;
      }

      if (normalized[i + 1] === ">") {
        tagStack.push("");
        i += 2;
        continue;
      }

      const openCp = readCodePointAt(normalized, i + 1);
      if (openCp !== null && JSX_TAG_START_RE.test(openCp.ch)) {
        let j = i + 1 + openCp.len;
        while (j < normalized.length) {
          const nextCp = readCodePointAt(normalized, j);
          if (nextCp === null || !JSX_TAG_CONTINUE_RE.test(nextCp.ch)) break;
          j += nextCp.len;
        }
        const tagName = normalized.slice(i + 1, j);
        if (DISALLOWED_MDX_RAW_TAG_NAMES.has(tagName.toLowerCase())) {
          fail(`Disallowed active HTML/SVG JSX tag <${tagName}> in MDX fragment.`);
          return;
        }
        let attrQuote: "'" | '"' | null = null;
        let attrValueStart = -1;
        let attrNameBuf = "";
        let closeTagEnd = -1;
        while (j < normalized.length) {
          const tc = normalized[j]!;
          if (tc === "\n") {
            fail(
              `Line breaks inside opening JSX tag <${tagName}> are disallowed in MDX fragments.`,
            );
            return;
          }
          if (tc === "\\") {
            fail(`Disallowed backslash inside opening JSX tag <${tagName}> in MDX fragment.`);
            return;
          }
          if (attrQuote !== null) {
            if (tc === attrQuote) {
              const attrVal = normalized.slice(attrValueStart, j);
              if (hasObfuscatedDangerousUri(attrVal, true)) {
                fail(`Disallowed unsafe URI scheme inside opening JSX tag <${tagName}>.`);
                return;
              }
              attrQuote = null;
              attrValueStart = -1;
            }
            j += 1;
            continue;
          }
          if (/[^\S \t]/.test(tc)) {
            fail(`Disallowed whitespace inside opening JSX tag <${tagName}> in MDX fragment.`);
            return;
          }
          if (tc === "'" || tc === '"') {
            if (isDisallowedJsxAttrName(attrNameBuf)) {
              fail(
                `Disallowed active attribute "${attrNameBuf}" inside opening JSX tag <${tagName}>.`,
              );
              return;
            }
            attrNameBuf = "";
            attrQuote = tc;
            attrValueStart = j + 1;
            j += 1;
            continue;
          }
          if (tc === "{" || tc === "}") {
            fail(`JSX expression delimiters are disallowed inside opening <${tagName}> tag.`);
            return;
          }
          if (tc === " " || tc === "\t" || tc === "=" || tc === "/" || tc === ">") {
            if (isDisallowedJsxAttrName(attrNameBuf)) {
              fail(
                `Disallowed active attribute "${attrNameBuf}" inside opening JSX tag <${tagName}>.`,
              );
              return;
            }
            attrNameBuf = "";
            if (tc === "=") {
              j += 1;
              while (j < normalized.length && (normalized[j] === " " || normalized[j] === "\t")) {
                j += 1;
              }
              if (j >= normalized.length || (normalized[j] !== '"' && normalized[j] !== "'")) {
                fail(
                  `JSX attribute values inside opening <${tagName}> tag must be quoted strings.`,
                );
                return;
              }
              attrQuote = normalized[j] as "'" | '"';
              attrValueStart = j + 1;
              j += 1;
              continue;
            }
            if (tc === ">") {
              closeTagEnd = j;
              break;
            }
            j += 1;
            continue;
          }
          attrNameBuf += tc;
          j += 1;
        }
        if (closeTagEnd === -1) {
          fail(`Unclosed opening JSX tag <${tagName}> in MDX fragment.`);
          return;
        }
        let prev = closeTagEnd - 1;
        while (prev > i && (normalized[prev] === " " || normalized[prev] === "\t")) {
          prev -= 1;
        }
        const selfClosing = normalized[prev] === "/";
        if (!selfClosing) {
          tagStack.push(tagName);
        }
        i = closeTagEnd + 1;
        continue;
      }

      fail("Disallowed or non-JSX character sequence immediately after '<' in MDX fragment.");
      return;
    }

    i += 1;
  }

  if (inFence !== null) {
    fail("Unclosed fenced code block in MDX fragment.");
    return;
  }
  if (tagStack.length > 0) {
    const unclosed = tagStack[tagStack.length - 1]!;
    fail(`Unclosed JSX tag <${unclosed || ""}> in MDX fragment.`);
  }
}

function checkRawMdxJsxContainerBreakout(
  rawText: string,
  nodeIds: readonly string[],
  path: string,
  issues: LintIssue[],
): void {
  const trimmed = rawText.trim();
  if (trimmed.length === 0) return;

  for (const tag of EDITORIAL_JSX_CONTAINER_TAGS) {
    const openAtStart = new RegExp(`^<${tag}(?=[\\s/>{]|$)`);
    const anyOpenTagRe = new RegExp(`<${tag}(?=[\\s/>{]|$)`);
    const closePrefixRe = new RegExp(`<\\s*\\/\\s*${tag}(?![\\w$.:-])`, "gi");
    const closeTagRe = new RegExp(`<\\s*\\/\\s*${tag}\\s*>`, "g");
    const openMatchesStart = openAtStart.test(trimmed);

    if (openMatchesStart) {
      // Find end of opening tag. Reject JSX expression braces `{`/`}` and backslashes inside opening tags
      // so comment-quote smuggling (`a={/*"*/1}/><Evil/>`) and escape smuggling cannot bypass single-root enforcement.
      let quote: string | null = null;
      let openEnd = -1;
      for (let i = 0; i < trimmed.length; i += 1) {
        const ch = trimmed[i]!;
        if (ch === "\\") {
          issues.push({
            severity: "error",
            code: "unrepresentable_in_mdx",
            nodeIds,
            path,
            message: `Disallowed backslash escape in opening <${tag}> JSX container tag.`,
          });
          return;
        }
        if (quote !== null) {
          if (ch === quote) quote = null;
        } else if (ch === "{" || ch === "}") {
          issues.push({
            severity: "error",
            code: "unrepresentable_in_mdx",
            nodeIds,
            path,
            message: `JSX expression braces are disallowed inside opening <${tag}> container tag.`,
          });
          return;
        } else if (ch === '"' || ch === "'") {
          quote = ch;
        } else if (ch === ">") {
          openEnd = i;
          break;
        }
      }
      if (openEnd === -1) {
        issues.push({
          severity: "error",
          code: "unrepresentable_in_mdx",
          nodeIds,
          path,
          message: `Malformed opening <${tag}> JSX container tag in raw MDX.`,
        });
        return;
      }

      // Skip trailing whitespace before `/` when detecting self-closing tags (e.g. `<FAQ / >`).
      let prevIdx = openEnd - 1;
      while (prevIdx >= 0 && /\s/.test(trimmed[prevIdx]!)) {
        prevIdx -= 1;
      }
      const isSelfClosing = prevIdx >= 0 && trimmed[prevIdx] === "/";
      if (isSelfClosing) {
        if (openEnd !== trimmed.length - 1) {
          issues.push({
            severity: "error",
            code: "unrepresentable_in_mdx",
            nodeIds,
            path,
            message: `Multi-root JSX breakout after self-closing <${tag} /> container.`,
          });
        }
        return;
      }

      const afterOpen = trimmed.slice(openEnd + 1);
      if (ANY_CONTAINER_OPEN_TAG_RE.test(afterOpen)) {
        issues.push({
          severity: "error",
          code: "unrepresentable_in_mdx",
          nodeIds,
          path,
          message: `Multiple or nested editorial JSX container openers detected inside <${tag}> in raw MDX.`,
        });
        return;
      }

      const closeMatches = [...trimmed.matchAll(closeTagRe)];
      const closePrefixMatches = [...trimmed.matchAll(closePrefixRe)];
      if (closeMatches.length === 0) {
        issues.push({
          severity: "error",
          code: "unrepresentable_in_mdx",
          nodeIds,
          path,
          message: `Unclosed <${tag}> JSX container in raw MDX.`,
        });
        return;
      }
      const firstClose = closeMatches[0]!;
      const firstCloseIdx = firstClose.index ?? 0;
      const firstCloseEnd = firstCloseIdx + firstClose[0].length;
      if (
        closeMatches.length > 1 ||
        closePrefixMatches.length > 1 ||
        firstCloseEnd !== trimmed.length ||
        ANY_CONTAINER_CLOSING_PREFIX_RE.test(trimmed.slice(openEnd + 1, firstCloseIdx))
      ) {
        issues.push({
          severity: "error",
          code: "unrepresentable_in_mdx",
          nodeIds,
          path,
          message: `Closing-tag or multi-root JSX breakout detected in <${tag}> container.`,
        });
      }
      return;
    }

    // If not starting with <Tag>, any stray </Tag closing-tag prefix or embedded <Tag opener is a breakout.
    if (closePrefixRe.test(trimmed) || anyOpenTagRe.test(trimmed)) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path,
        message: `Stray or multi-root <${tag}> container tag breakout detected in raw MDX.`,
      });
      return;
    }
  }
}

function collectOrderedTextLeaves(value: unknown, out: string[], depth = 0): void {
  if (depth > 16 || value === null || value === undefined) return;
  if (typeof value === "string") {
    out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectOrderedTextLeaves(item, out, depth + 1);
    }
    return;
  }
  if (isPlainObject(value)) {
    // Prefer text/inline order on VBlocks so concatenated streams mirror emitted MDX order.
    if (typeof value["text"] === "string") {
      out.push(value["text"]);
    }
    if (Array.isArray(value["inline"])) {
      collectOrderedTextLeaves(value["inline"], out, depth + 1);
    }
    for (const [k, v] of Object.entries(value)) {
      if (k === "text" || k === "inline" || k === "kind") continue;
      collectOrderedTextLeaves(v, out, depth + 1);
    }
  }
}

function walkStringsForContainerClosingTag(
  value: unknown,
  nodeIds: readonly string[],
  path: string,
  issues: LintIssue[],
  depth = 0,
): void {
  if (depth > 12 || value === null || value === undefined) return;
  if (typeof value === "string") {
    if (ANY_CONTAINER_CLOSING_PREFIX_RE.test(value)) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path,
        message: `JSX container closing-tag breakout detected at "${path}".`,
      });
    }
    return;
  }
  if (Array.isArray(value)) {
    let joinedInline = "";
    let hasInlineSpan = false;
    let joinedStrings = "";
    let hasStringItem = false;
    for (let i = 0; i < value.length; i += 1) {
      const item = value[i];
      if (typeof item === "string") {
        hasStringItem = true;
        joinedStrings += item;
      } else if (isPlainObject(item) && typeof item["text"] === "string") {
        hasInlineSpan = true;
        joinedInline += item["text"];
      }
      walkStringsForContainerClosingTag(item, nodeIds, `${path}[${i}]`, issues, depth + 1);
    }
    if (hasInlineSpan && value.length > 1 && ANY_CONTAINER_CLOSING_PREFIX_RE.test(joinedInline)) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path,
        message: `Split JSX container closing-tag breakout detected across inline spans at "${path}".`,
      });
    }
    if (hasStringItem && value.length > 1 && ANY_CONTAINER_CLOSING_PREFIX_RE.test(joinedStrings)) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path,
        message: `Split JSX container closing-tag breakout detected across string items at "${path}".`,
      });
    }
    if (depth === 0 && value.length > 1) {
      const orderedLeaves: string[] = [];
      collectOrderedTextLeaves(value, orderedLeaves);
      if (
        orderedLeaves.length > 1 &&
        ANY_CONTAINER_CLOSING_PREFIX_RE.test(orderedLeaves.join(""))
      ) {
        issues.push({
          severity: "error",
          code: "unrepresentable_in_mdx",
          nodeIds,
          path,
          message: `Split JSX container closing-tag breakout detected across adjacent items at "${path}".`,
        });
      }
    }
    return;
  }
  if (isPlainObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      walkStringsForContainerClosingTag(v, nodeIds, `${path}.${k}`, issues, depth + 1);
    }
  }
}

function validateKnownMdxProps(
  componentType: string,
  props: Readonly<Record<string, unknown>>,
  variant: string | undefined,
  nodeIds: readonly string[],
  basePath: string,
  issues: LintIssue[],
): void {
  const spec = hasOwn(KNOWN_MDX_COMPONENT_SPECS as Record<string, unknown>, componentType)
    ? KNOWN_MDX_COMPONENT_SPECS[componentType]
    : undefined;
  if (!spec) {
    issues.push({
      severity: "error",
      code: "unrepresentable_in_mdx",
      nodeIds,
      path: `${basePath}.componentType`,
      message: `Component "${componentType}" is not a supported editorial MDX component.`,
    });
    return;
  }

  if (variant !== undefined && !spec.allowedVariants.includes(variant)) {
    issues.push({
      severity: "error",
      code: "unrepresentable_in_mdx",
      nodeIds,
      path: `${basePath}.variant`,
      message: `Variant "${variant}" on "${componentType}" cannot be represented in MDX.`,
    });
  }

  if (componentType === "archway.mdx_list@1") {
    const ordered = props["ordered"];
    if (typeof ordered === "boolean" && variant !== undefined && variant !== "default") {
      const variantOrdered = variant === "numbered" || variant === "ordered";
      if (variantOrdered !== ordered) {
        issues.push({
          severity: "error",
          code: "unrepresentable_in_mdx",
          nodeIds,
          path: `${basePath}.props.ordered`,
          message: `ordered=${String(ordered)} conflicts with variant "${variant}" on "archway.mdx_list@1".`,
        });
      }
    }
  }

  if (componentType === "archway.mdx_callout@1") {
    const allowedCalloutTypes = spec.allowedVariants.filter((v) => v !== "default");
    const ct = props["calloutType"];
    if (typeof ct === "string" && !allowedCalloutTypes.includes(ct)) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.calloutType`,
        message: `calloutType "${ct}" on "archway.mdx_callout@1" is not a supported callout variant.`,
      });
    }
    if (
      typeof ct === "string" &&
      variant !== undefined &&
      variant !== "default" &&
      ct !== variant
    ) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.calloutType`,
        message: `calloutType "${ct}" conflicts with variant "${variant}" on "archway.mdx_callout@1".`,
      });
    }
  }

  for (const group of spec.mutuallyExclusivePropGroups ?? []) {
    const present = group.filter(
      (k) => hasOwn(props as Record<string, unknown>, k) && props[k] !== undefined,
    );
    if (present.length > 1) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props`,
        message: `Competing content props (${present.join(", ")}) on "${componentType}" cannot be represented unambiguously in MDX.`,
      });
    }
  }

  for (const [k, v] of Object.entries(props)) {
    if (v === undefined) continue;
    const expected = hasOwn(spec.allowedProps as Record<string, unknown>, k)
      ? spec.allowedProps[k]
      : undefined;
    if (!expected) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.${k}`,
        message: `Prop "${k}" on "${componentType}" cannot be represented in MDX.`,
      });
      continue;
    }
    if (expected === "string" && typeof v !== "string") {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.${k}`,
        message: `Prop "${k}" on "${componentType}" must be a string for MDX projection.`,
      });
    } else if (expected === "boolean" && typeof v !== "boolean") {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.${k}`,
        message: `Prop "${k}" on "${componentType}" must be a boolean for MDX projection.`,
      });
    } else if (
      expected === "integer_1_6" &&
      (typeof v !== "number" || !Number.isInteger(v) || v < 1 || v > 6)
    ) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.${k}`,
        message: `Prop "${k}" on "${componentType}" must be an integer 1..6 for MDX projection.`,
      });
    } else if (
      expected === "string_array" &&
      (!Array.isArray(v) || !v.every((item) => typeof item === "string"))
    ) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.${k}`,
        message: `Prop "${k}" on "${componentType}" must be a string[] for MDX projection.`,
      });
    }
  }
}

const ALLOWED_MDX_BODY_KINDS_BY_COMPONENT: Readonly<Record<string, ReadonlySet<string>>> = {
  "archway.mdx_heading@1": new Set(["heading"]),
  "archway.mdx_paragraph@1": new Set(["paragraph"]),
  "archway.mdx_quote@1": new Set(["quote"]),
  "archway.mdx_list@1": new Set(["bulletItem", "numberedItem"]),
  "archway.mdx_code@1": new Set(["code"]),
  "archway.mdx_callout@1": new Set(["callout"]),
  "archway.mdx_pullquote@1": new Set(["pullquote"]),
  "archway.mdx_image@1": new Set(["image"]),
  "archway.mdx_figure@1": new Set(["figure"]),
  "archway.mdx_video@1": new Set(["video"]),
  "archway.mdx_divider@1": new Set(["divider"]),
  "archway.mdx_raw@1": new Set(["rawMdx"]),
};

const STRUCTURED_NON_RAW_MDX_KINDS: ReadonlySet<string> = new Set([
  "heading",
  "paragraph",
  "bulletItem",
  "numberedItem",
  "quote",
  "code",
  "image",
  "divider",
  "callout",
  "pullquote",
  "figure",
  "video",
]);

function joinMdxInlineText(inline: readonly { readonly text: string }[]): string {
  let out = "";
  for (const span of inline) out += span.text;
  return out;
}

const SCALAR_MDX_CONTENT_PROPS: readonly string[] = [
  "text",
  "body",
  "quote",
  "code",
  "level",
  "calloutType",
  "language",
  "src",
  "imageUrl",
  "url",
  "alt",
  "title",
  "href",
  "author",
  "caption",
  "width",
  "height",
];

const CONTAINER_SCALAR_MDX_CONTENT_PROPS: readonly string[] = ["text", "body"];

function firstStringProp(
  props: Readonly<Record<string, unknown>>,
  keys: readonly string[],
): { readonly key: string; readonly value: string } | undefined {
  for (const key of keys) {
    if (typeof props[key] === "string") {
      return { key, value: props[key] as string };
    }
  }
  return undefined;
}

function validateMdxBodyAgainstComponentAndProps(
  componentType: string,
  props: Readonly<Record<string, unknown>>,
  variant: string | undefined,
  mdxBody: readonly ArchwayMdxVBlock[] | undefined,
  nodeIds: readonly string[],
  basePath: string,
  issues: LintIssue[],
): void {
  if (!mdxBody || mdxBody.length === 0) return;
  const allowedKinds = hasOwn(
    ALLOWED_MDX_BODY_KINDS_BY_COMPONENT as Record<string, unknown>,
    componentType,
  )
    ? ALLOWED_MDX_BODY_KINDS_BY_COMPONENT[componentType]!
    : STRUCTURED_NON_RAW_MDX_KINDS;

  for (let i = 0; i < mdxBody.length; i += 1) {
    const vb = mdxBody[i]!;
    if (!allowedKinds.has(vb.kind)) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.mdxBody[${i}].kind`,
        message: `mdxBody kind "${vb.kind}" is not allowed on component "${componentType}".`,
      });
    }
  }

  if (componentType === "archway.mdx_list@1") {
    const effectiveOrdered: boolean | undefined =
      typeof props["ordered"] === "boolean"
        ? props["ordered"]
        : variant !== undefined && variant !== "default"
          ? variant === "numbered" || variant === "ordered"
          : undefined;
    if (effectiveOrdered !== undefined) {
      const expectedKind = effectiveOrdered ? "numberedItem" : "bulletItem";
      for (let i = 0; i < mdxBody.length; i += 1) {
        const vb = mdxBody[i]!;
        if ((vb.kind === "bulletItem" || vb.kind === "numberedItem") && vb.kind !== expectedKind) {
          issues.push({
            severity: "error",
            code: "unrepresentable_in_mdx",
            nodeIds,
            path: `${basePath}.mdxBody[${i}].kind`,
            message: `List mdxBody[${i}] kind "${vb.kind}" disagrees with expected ${expectedKind} (ordered=${String(effectiveOrdered)}).`,
          });
        }
      }
    }
    if (Array.isArray(props["items"])) {
      const propItems = props["items"];
      if (propItems.length !== mdxBody.length) {
        issues.push({
          severity: "error",
          code: "unrepresentable_in_mdx",
          nodeIds,
          path: `${basePath}.props.items`,
          message: `List props.items length (${propItems.length}) disagrees with mdxBody length (${mdxBody.length}).`,
        });
      } else {
        for (let i = 0; i < mdxBody.length; i += 1) {
          const vb = mdxBody[i]!;
          if (
            (vb.kind === "bulletItem" || vb.kind === "numberedItem") &&
            typeof propItems[i] === "string" &&
            propItems[i] !== joinMdxInlineText(vb.inline)
          ) {
            issues.push({
              severity: "error",
              code: "unrepresentable_in_mdx",
              nodeIds,
              path: `${basePath}.props.items[${i}]`,
              message: `List props.items[${i}] text disagrees with mdxBody[${i}] text.`,
            });
          }
        }
      }
    } else if (typeof props["text"] === "string") {
      if (mdxBody.length > 1) {
        issues.push({
          severity: "error",
          code: "unrepresentable_in_mdx",
          nodeIds,
          path: `${basePath}.props.text`,
          message: `Scalar props.text cannot accompany a multi-item list mdxBody (${mdxBody.length} items).`,
        });
      } else {
        const first = mdxBody[0]!;
        if (
          (first.kind === "bulletItem" || first.kind === "numberedItem") &&
          props["text"] !== joinMdxInlineText(first.inline)
        ) {
          issues.push({
            severity: "error",
            code: "unrepresentable_in_mdx",
            nodeIds,
            path: `${basePath}.props.text`,
            message: `List props.text disagrees with mdxBody[0] inline text.`,
          });
        }
      }
    }
    return;
  }

  if (mdxBody.length > 1) {
    const isContainer = hasOwn(
      EDITORIAL_JSX_CONTAINER_BY_COMPONENT as Record<string, unknown>,
      componentType,
    );
    const conflictingKeys = (
      isContainer ? CONTAINER_SCALAR_MDX_CONTENT_PROPS : SCALAR_MDX_CONTENT_PROPS
    ).filter((k) => hasOwn(props as Record<string, unknown>, k) && props[k] !== undefined);
    if (conflictingKeys.length > 0) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props`,
        message: `Scalar content props (${conflictingKeys.join(", ")}) cannot accompany a multi-item mdxBody (${mdxBody.length} items) on "${componentType}".`,
      });
    }
    if (
      componentType === "archway.mdx_callout@1" &&
      variant !== undefined &&
      variant !== "default"
    ) {
      for (let i = 0; i < mdxBody.length; i += 1) {
        const item = mdxBody[i]!;
        if (item.kind === "callout" && item.calloutType !== variant) {
          issues.push({
            severity: "error",
            code: "unrepresentable_in_mdx",
            nodeIds,
            path: `${basePath}.mdxBody[${i}].calloutType`,
            message: `Callout variant "${variant}" disagrees with mdxBody[${i}].calloutType ("${item.calloutType}").`,
          });
        }
      }
    }
    return;
  }

  const isContainerComponent = hasOwn(
    EDITORIAL_JSX_CONTAINER_BY_COMPONENT as Record<string, unknown>,
    componentType,
  );
  const vb = mdxBody[0]!;
  if (isContainerComponent) {
    const contentProp = firstStringProp(props, ["text", "body"]);
    const itemText =
      "inline" in vb ? joinMdxInlineText(vb.inline) : vb.kind === "code" ? vb.text : undefined;
    if (contentProp && contentProp.value !== itemText) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.${contentProp.key}`,
        message: `Container props.${contentProp.key} disagrees with mdxBody[0] content.`,
      });
    }
    return;
  }
  if (vb.kind === "heading") {
    if (typeof props["level"] === "number" && props["level"] !== vb.level) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.level`,
        message: `Heading props.level (${props["level"]}) disagrees with mdxBody[0].level (${vb.level}).`,
      });
    }
    if (typeof props["text"] === "string" && props["text"] !== joinMdxInlineText(vb.inline)) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.text`,
        message: `Heading props.text disagrees with mdxBody[0] inline text.`,
      });
    }
  } else if (vb.kind === "paragraph" || vb.kind === "quote") {
    const contentProp = firstStringProp(props, ["text", "body"]);
    if (contentProp && contentProp.value !== joinMdxInlineText(vb.inline)) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.${contentProp.key}`,
        message: `props.${contentProp.key} disagrees with mdxBody[0] inline text.`,
      });
    }
  } else if (vb.kind === "callout") {
    const effectiveCalloutType =
      typeof props["calloutType"] === "string"
        ? props["calloutType"]
        : variant !== undefined && variant !== "default"
          ? variant
          : undefined;
    if (effectiveCalloutType !== undefined && effectiveCalloutType !== vb.calloutType) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path:
          typeof props["calloutType"] === "string"
            ? `${basePath}.props.calloutType`
            : `${basePath}.variant`,
        message: `Callout type ("${effectiveCalloutType}") disagrees with mdxBody[0].calloutType ("${vb.calloutType}").`,
      });
    }
    if (typeof props["title"] === "string" && props["title"] !== vb.title) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.title`,
        message: `Callout props.title disagrees with mdxBody[0].title.`,
      });
    }
    const contentProp = firstStringProp(props, ["text", "body"]);
    if (contentProp && contentProp.value !== joinMdxInlineText(vb.inline)) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.${contentProp.key}`,
        message: `Callout props.${contentProp.key} disagrees with mdxBody[0] inline text.`,
      });
    }
  } else if (vb.kind === "pullquote") {
    if (typeof props["author"] === "string" && props["author"] !== vb.author) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.author`,
        message: `Pullquote props.author disagrees with mdxBody[0].author.`,
      });
    }
    const contentProp = firstStringProp(props, ["text", "quote", "body"]);
    if (contentProp && contentProp.value !== joinMdxInlineText(vb.inline)) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.${contentProp.key}`,
        message: `Pullquote props.${contentProp.key} disagrees with mdxBody[0] inline text.`,
      });
    }
  } else if (vb.kind === "code") {
    if (typeof props["language"] === "string" && props["language"] !== vb.language) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.language`,
        message: `Code props.language disagrees with mdxBody[0].language.`,
      });
    }
    const contentProp = firstStringProp(props, ["text", "code"]);
    if (contentProp && contentProp.value !== vb.text) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.${contentProp.key}`,
        message: `Code props.${contentProp.key} disagrees with mdxBody[0].text.`,
      });
    }
  } else if (vb.kind === "image") {
    const srcProp = firstStringProp(props, ["src", "imageUrl"]);
    if (srcProp && srcProp.value !== vb.src) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.${srcProp.key}`,
        message: `Image props.${srcProp.key} disagrees with mdxBody[0].src.`,
      });
    }
    if (typeof props["alt"] === "string" && props["alt"] !== vb.alt) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.alt`,
        message: `Image props.alt disagrees with mdxBody[0].alt.`,
      });
    }
    if (typeof props["title"] === "string" && props["title"] !== vb.title) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.title`,
        message: `Image props.title disagrees with mdxBody[0].title.`,
      });
    }
    if (typeof props["href"] === "string" && props["href"] !== vb.href) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.href`,
        message: `Image props.href disagrees with mdxBody[0].href.`,
      });
    }
  } else if (vb.kind === "figure") {
    const srcProp = firstStringProp(props, ["src", "imageUrl"]);
    if (srcProp && srcProp.value !== vb.src) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.${srcProp.key}`,
        message: `Figure props.${srcProp.key} disagrees with mdxBody[0].src.`,
      });
    }
    if (typeof props["alt"] === "string" && props["alt"] !== vb.alt) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.alt`,
        message: `Figure props.alt disagrees with mdxBody[0].alt.`,
      });
    }
    if (typeof props["caption"] === "string" && props["caption"] !== vb.caption) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.caption`,
        message: `Figure props.caption disagrees with mdxBody[0].caption.`,
      });
    }
    if (typeof props["width"] === "string" && props["width"] !== vb.width) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.width`,
        message: `Figure props.width disagrees with mdxBody[0].width.`,
      });
    }
    if (typeof props["height"] === "string" && props["height"] !== vb.height) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.height`,
        message: `Figure props.height disagrees with mdxBody[0].height.`,
      });
    }
  } else if (vb.kind === "video") {
    if (typeof props["url"] === "string" && props["url"] !== vb.url) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.url`,
        message: `Video props.url disagrees with mdxBody[0].url.`,
      });
    }
  } else if (vb.kind === "rawMdx") {
    if (typeof props["text"] === "string" && props["text"] !== vb.text) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds,
        path: `${basePath}.props.text`,
        message: `rawMdx props.text disagrees with mdxBody[0].text.`,
      });
    }
  }
}

const UNSAFE_JSX_ATTR_VALUE_RE = /["<>{}\\]/;

/**
 * Fail-closed validator verifying that an editorial `ArchwayPageDocumentV1` can be projected
 * losslessly and safely into MDX without dropping styling/experiment/commerce metadata or
 * breaking out of editorial JSX container tags.
 */
export function validateEditorialMdxRepresentability(
  doc: ArchwayPageDocumentV1,
  options: {
    readonly manifest?: ArchwayComponentManifestV1;
    readonly validateMdxFragment?: MdxFragmentValidatorHook;
  } = {},
): readonly LintIssue[] {
  const issues: LintIssue[] = [];
  const manifestMap = new Map<string, ComponentManifestEntry>();
  if (options.manifest) {
    for (const entry of options.manifest.components) {
      manifestMap.set(entry.componentType, entry);
    }
  }

  if (doc.themeOverride !== undefined && Object.keys(doc.themeOverride).length > 0) {
    issues.push({
      severity: "error",
      code: "unrepresentable_in_mdx",
      nodeIds: [],
      path: "page.themeOverride",
      message: "page.themeOverride cannot be represented in editorial MDX.",
    });
  }

  for (let si = 0; si < doc.sections.length; si += 1) {
    const sec = doc.sections[si]!;
    const secPath = `page.sections[${si}]`;
    const secEntry = manifestMap.get(sec.componentType);

    if (sec.styleOverrides !== undefined && Object.keys(sec.styleOverrides).length > 0) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds: [sec.sectionId],
        path: `${secPath}.styleOverrides`,
        message: `Section "${sec.sectionId}" styleOverrides cannot be represented in editorial MDX.`,
      });
    }
    if (sec.universalRef !== undefined) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds: [sec.sectionId],
        path: `${secPath}.universalRef`,
        message: `Section "${sec.sectionId}" universalRef cannot be represented in editorial MDX.`,
      });
    }
    if (sec.experimentKey !== undefined) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds: [sec.sectionId],
        path: `${secPath}.experimentKey`,
        message: `Section "${sec.sectionId}" experimentKey cannot be represented in editorial MDX.`,
      });
    }
    if (sec.variants !== undefined && sec.variants.length > 0) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds: [sec.sectionId],
        path: `${secPath}.variants`,
        message: `Section "${sec.sectionId}" variants cannot be represented in editorial MDX.`,
      });
    }
    if (sec.showIf !== undefined) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds: [sec.sectionId],
        path: `${secPath}.showIf`,
        message: `Section "${sec.sectionId}" showIf predicate cannot be represented in editorial MDX.`,
      });
    }
    if (sec.showOn !== undefined && sec.showOn !== "all") {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds: [sec.sectionId],
        path: `${secPath}.showOn`,
        message: `Section "${sec.sectionId}" showOn="${sec.showOn}" cannot be represented in editorial MDX.`,
      });
    }
    if (hasOwn(sec.props as Record<string, unknown>, "offerSlotKey")) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds: [sec.sectionId],
        path: `${secPath}.props.offerSlotKey`,
        message: `Section "${sec.sectionId}" offerSlotKey cannot be represented in editorial MDX.`,
      });
    }

    // Empty extra sections cannot be represented cleanly when projecting multi-section docs to flat MDX
    // (section-level dividers have no props or child blocks by design and remain representable).
    const secBlocks = sec.blocks ?? [];
    if (
      doc.sections.length > 1 &&
      secBlocks.length === 0 &&
      Object.keys(sec.props).length === 0 &&
      sec.componentType !== "archway.mdx_divider@1"
    ) {
      issues.push({
        severity: "error",
        code: "unrepresentable_in_mdx",
        nodeIds: [sec.sectionId],
        path: secPath,
        message: `Empty extra section "${sec.sectionId}" cannot be represented in editorial MDX.`,
      });
    }

    validateKnownMdxProps(
      sec.componentType,
      sec.props,
      sec.variant,
      [sec.sectionId],
      secPath,
      issues,
    );

    const secContainerTag =
      EDITORIAL_JSX_CONTAINER_BY_COMPONENT[sec.componentType] ??
      (secEntry?.rendererTarget.mdxComponentName &&
      EDITORIAL_JSX_CONTAINER_TAG_SET.has(secEntry.rendererTarget.mdxComponentName)
        ? (secEntry.rendererTarget.mdxComponentName as EditorialJsxContainerTag)
        : undefined);
    // Always walk props on every section for JSX container closing-tag breakouts.
    if (sec.componentType === "archway.mdx_raw@1") {
      if (typeof sec.props["text"] === "string") {
        checkRawMdxJsxContainerBreakout(
          sec.props["text"],
          [sec.sectionId],
          `${secPath}.props.text`,
          issues,
        );
        checkMdxFragmentSelfContained(
          sec.props["text"],
          [sec.sectionId],
          `${secPath}.props.text`,
          issues,
          options.validateMdxFragment,
        );
      }
      for (const [k, v] of Object.entries(sec.props)) {
        if (k === "text") continue;
        walkStringsForContainerClosingTag(v, [sec.sectionId], `${secPath}.props.${k}`, issues);
      }
    } else {
      walkStringsForContainerClosingTag(sec.props, [sec.sectionId], `${secPath}.props`, issues);
    }
    if (secContainerTag !== undefined) {
      if (
        typeof sec.props["title"] === "string" &&
        UNSAFE_JSX_ATTR_VALUE_RE.test(sec.props["title"])
      ) {
        issues.push({
          severity: "error",
          code: "unrepresentable_in_mdx",
          nodeIds: [sec.sectionId],
          path: `${secPath}.props.title`,
          message: `Container section "${sec.sectionId}" title contains unsafe JSX attribute delimiter characters.`,
        });
      }
      if (typeof sec.props["text"] === "string") {
        checkMdxFragmentSelfContained(
          sec.props["text"],
          [sec.sectionId],
          `${secPath}.props.text`,
          issues,
          options.validateMdxFragment,
        );
      }
      if (typeof sec.props["body"] === "string") {
        checkMdxFragmentSelfContained(
          sec.props["body"],
          [sec.sectionId],
          `${secPath}.props.body`,
          issues,
          options.validateMdxFragment,
        );
      }
    }

    for (let bi = 0; bi < secBlocks.length; bi += 1) {
      const blk = secBlocks[bi]!;
      const blkPath = `${secPath}.blocks[${bi}]`;
      const blkEntry = manifestMap.get(blk.componentType);
      const nodeIds = [sec.sectionId, blk.blockId];

      if (blk.universalRef !== undefined) {
        issues.push({
          severity: "error",
          code: "unrepresentable_in_mdx",
          nodeIds,
          path: `${blkPath}.universalRef`,
          message: `Block "${blk.blockId}" universalRef cannot be represented in editorial MDX.`,
        });
      }
      if (blk.offerSlotKey !== undefined) {
        issues.push({
          severity: "error",
          code: "unrepresentable_in_mdx",
          nodeIds,
          path: `${blkPath}.offerSlotKey`,
          message: `Block "${blk.blockId}" offerSlotKey cannot be represented in editorial MDX.`,
        });
      }
      if (hasOwn(blk.props as Record<string, unknown>, "offerSlotKey")) {
        issues.push({
          severity: "error",
          code: "unrepresentable_in_mdx",
          nodeIds,
          path: `${blkPath}.props.offerSlotKey`,
          message: `Block "${blk.blockId}" props.offerSlotKey cannot be represented in editorial MDX.`,
        });
      }
      if (blk.showIf !== undefined) {
        issues.push({
          severity: "error",
          code: "unrepresentable_in_mdx",
          nodeIds,
          path: `${blkPath}.showIf`,
          message: `Block "${blk.blockId}" showIf predicate cannot be represented in editorial MDX.`,
        });
      }
      if (blk.showOn !== undefined && blk.showOn !== "all") {
        issues.push({
          severity: "error",
          code: "unrepresentable_in_mdx",
          nodeIds,
          path: `${blkPath}.showOn`,
          message: `Block "${blk.blockId}" showOn="${blk.showOn}" cannot be represented in editorial MDX.`,
        });
      }

      validateKnownMdxProps(blk.componentType, blk.props, blk.variant, nodeIds, blkPath, issues);
      validateMdxBodyAgainstComponentAndProps(
        blk.componentType,
        blk.props,
        blk.variant,
        blk.mdxBody,
        nodeIds,
        blkPath,
        issues,
      );

      // Check JSX container closing-tag & multi-root breakouts on EVERY block's props and mdxBody.
      const blkContainerTag =
        EDITORIAL_JSX_CONTAINER_BY_COMPONENT[blk.componentType] ??
        (blkEntry?.rendererTarget.mdxComponentName &&
        EDITORIAL_JSX_CONTAINER_TAG_SET.has(blkEntry.rendererTarget.mdxComponentName)
          ? (blkEntry.rendererTarget.mdxComponentName as EditorialJsxContainerTag)
          : undefined);
      if (
        blkContainerTag !== undefined &&
        typeof blk.props["title"] === "string" &&
        UNSAFE_JSX_ATTR_VALUE_RE.test(blk.props["title"])
      ) {
        issues.push({
          severity: "error",
          code: "unrepresentable_in_mdx",
          nodeIds,
          path: `${blkPath}.props.title`,
          message: `Container block "${blk.blockId}" title contains unsafe JSX attribute delimiter characters.`,
        });
      }

      if (blk.componentType === "archway.mdx_raw@1") {
        if (typeof blk.props["text"] === "string") {
          checkRawMdxJsxContainerBreakout(
            blk.props["text"],
            nodeIds,
            `${blkPath}.props.text`,
            issues,
          );
          checkMdxFragmentSelfContained(
            blk.props["text"],
            nodeIds,
            `${blkPath}.props.text`,
            issues,
            options.validateMdxFragment,
          );
        }
        // Inside a container section, raw blocks must not emit closing tags for any container either.
        if (secContainerTag !== undefined) {
          walkStringsForContainerClosingTag(blk.props, nodeIds, `${blkPath}.props`, issues);
        } else {
          for (const [k, v] of Object.entries(blk.props)) {
            if (k === "text") continue;
            walkStringsForContainerClosingTag(v, nodeIds, `${blkPath}.props.${k}`, issues);
          }
        }
        if (blk.mdxBody) {
          const rawChunks: string[] = [];
          for (let mi = 0; mi < blk.mdxBody.length; mi += 1) {
            const vb = blk.mdxBody[mi]!;
            if (vb.kind === "rawMdx") {
              rawChunks.push(vb.text);
              checkRawMdxJsxContainerBreakout(
                vb.text,
                nodeIds,
                `${blkPath}.mdxBody[${mi}].text`,
                issues,
              );
              checkMdxFragmentSelfContained(
                vb.text,
                nodeIds,
                `${blkPath}.mdxBody[${mi}].text`,
                issues,
                options.validateMdxFragment,
              );
              if (secContainerTag !== undefined) {
                walkStringsForContainerClosingTag(
                  vb.text,
                  nodeIds,
                  `${blkPath}.mdxBody[${mi}].text`,
                  issues,
                );
              }
            } else {
              walkStringsForContainerClosingTag(vb, nodeIds, `${blkPath}.mdxBody[${mi}]`, issues);
            }
          }
          if (rawChunks.length > 1) {
            checkRawMdxJsxContainerBreakout(
              rawChunks.join(""),
              nodeIds,
              `${blkPath}.mdxBody`,
              issues,
            );
          }
          if (blk.mdxBody.length > 1) {
            const leaves: string[] = [];
            collectOrderedTextLeaves(blk.mdxBody, leaves);
            if (leaves.length > 1 && ANY_CONTAINER_CLOSING_PREFIX_RE.test(leaves.join(""))) {
              issues.push({
                severity: "error",
                code: "unrepresentable_in_mdx",
                nodeIds,
                path: `${blkPath}.mdxBody`,
                message: `Split JSX container closing-tag breakout detected across adjacent mdxBody items.`,
              });
            }
          }
        }
      } else if (blkContainerTag !== undefined || secContainerTag !== undefined) {
        walkStringsForContainerClosingTag(blk.props, nodeIds, `${blkPath}.props`, issues);
        if (blkContainerTag !== undefined) {
          const blkText = typeof blk.props["text"] === "string" ? blk.props["text"] : "";
          const blkBody = typeof blk.props["body"] === "string" ? blk.props["body"] : "";
          if (blkText) {
            checkMdxFragmentSelfContained(
              blkText,
              nodeIds,
              `${blkPath}.props.text`,
              issues,
              options.validateMdxFragment,
            );
          }
          if (blkBody) {
            checkMdxFragmentSelfContained(
              blkBody,
              nodeIds,
              `${blkPath}.props.body`,
              issues,
              options.validateMdxFragment,
            );
          }
          if (blkText && blkBody && ANY_CONTAINER_CLOSING_PREFIX_RE.test(blkText + blkBody)) {
            issues.push({
              severity: "error",
              code: "unrepresentable_in_mdx",
              nodeIds,
              path: `${blkPath}.props`,
              message: `Split JSX container closing-tag breakout detected across text and body props on "${blk.blockId}".`,
            });
          }
        }
        if (blk.mdxBody) {
          walkStringsForContainerClosingTag(blk.mdxBody, nodeIds, `${blkPath}.mdxBody`, issues);
          if (blk.mdxBody.length > 1) {
            const blkMdxLeaves: string[] = [];
            collectOrderedTextLeaves(blk.mdxBody, blkMdxLeaves);
            if (
              blkMdxLeaves.length > 1 &&
              ANY_CONTAINER_CLOSING_PREFIX_RE.test(blkMdxLeaves.join(""))
            ) {
              issues.push({
                severity: "error",
                code: "unrepresentable_in_mdx",
                nodeIds,
                path: `${blkPath}.mdxBody`,
                message: `Split JSX container closing-tag breakout detected across mdxBody items on "${blk.blockId}".`,
              });
            }
          }
        }
      } else {
        // Walk props AND mdxBody on every ordinary block as well.
        walkStringsForContainerClosingTag(blk.props, nodeIds, `${blkPath}.props`, issues);
        if (blk.mdxBody) {
          for (let mi = 0; mi < blk.mdxBody.length; mi += 1) {
            const vb = blk.mdxBody[mi]!;
            if (vb.kind === "rawMdx") {
              checkRawMdxJsxContainerBreakout(
                vb.text,
                nodeIds,
                `${blkPath}.mdxBody[${mi}].text`,
                issues,
              );
            } else {
              walkStringsForContainerClosingTag(vb, nodeIds, `${blkPath}.mdxBody[${mi}]`, issues);
            }
          }
          if (blk.mdxBody.length > 1) {
            const leaves: string[] = [];
            collectOrderedTextLeaves(blk.mdxBody, leaves);
            if (leaves.length > 1 && ANY_CONTAINER_CLOSING_PREFIX_RE.test(leaves.join(""))) {
              issues.push({
                severity: "error",
                code: "unrepresentable_in_mdx",
                nodeIds,
                path: `${blkPath}.mdxBody`,
                message: `Split JSX container closing-tag breakout detected across adjacent mdxBody items.`,
              });
            }
          }
        }
      }
    }

    if (secContainerTag !== undefined) {
      const secText = typeof sec.props["text"] === "string" ? sec.props["text"] : "";
      const secBody = typeof sec.props["body"] === "string" ? sec.props["body"] : "";
      if (secText && secBody && ANY_CONTAINER_CLOSING_PREFIX_RE.test(secText + secBody)) {
        issues.push({
          severity: "error",
          code: "unrepresentable_in_mdx",
          nodeIds: [sec.sectionId],
          path: `${secPath}.props`,
          message: `Split JSX container closing-tag breakout detected across text and body props in "${sec.sectionId}".`,
        });
      }
      const propsOnlyLeaves: string[] = [];
      const mdxOnlyLeaves: string[] = [];
      const effectiveLeaves: string[] = [];
      if (secText) {
        propsOnlyLeaves.push(secText);
        effectiveLeaves.push(secText);
      }
      if (secBody) {
        propsOnlyLeaves.push(secBody);
        effectiveLeaves.push(secBody);
      }
      for (const blk of secBlocks) {
        const bText = typeof blk.props["text"] === "string" ? blk.props["text"] : "";
        const bBody = typeof blk.props["body"] === "string" ? blk.props["body"] : "";
        if (bText) propsOnlyLeaves.push(bText);
        if (bBody) propsOnlyLeaves.push(bBody);

        const blkMdxLeaves: string[] = [];
        collectOrderedTextLeaves(blk.mdxBody, blkMdxLeaves);
        mdxOnlyLeaves.push(...blkMdxLeaves);

        if (blkMdxLeaves.length > 0) {
          effectiveLeaves.push(...blkMdxLeaves);
        } else {
          if (bText) effectiveLeaves.push(bText);
          if (bBody) effectiveLeaves.push(bBody);
        }
      }
      const streams: readonly (readonly string[])[] = [
        propsOnlyLeaves,
        mdxOnlyLeaves,
        effectiveLeaves,
      ];
      if (
        streams.some(
          (stream) => stream.length > 1 && ANY_CONTAINER_CLOSING_PREFIX_RE.test(stream.join("")),
        )
      ) {
        issues.push({
          severity: "error",
          code: "unrepresentable_in_mdx",
          nodeIds: [sec.sectionId],
          path: `${secPath}.blocks`,
          message: `Split JSX container closing-tag breakout detected across container content in "${sec.sectionId}".`,
        });
      }
    }
  }

  return issues;
}

// --- Page Document Linter ---

export function lintPageDocument(
  doc: ArchwayPageDocumentV1,
  options: LintPageOptions = {},
): LintResult {
  const issues: LintIssue[] = [];
  const urlPolicy: UrlValidationPolicy =
    options.urlPolicy ?? (options.mode === "editorial_mdx" ? "editorial" : "strict");
  const docCheck = validatePageDocument(doc, "page", { urlPolicy });
  if (!docCheck.ok) {
    for (const err of docCheck.errors) {
      issues.push({
        severity: "error",
        code: "schema_invalid",
        nodeIds: [],
        path: err.path,
        message: err.message,
      });
    }
    return { ok: false, issues, stats: { sectionCount: 0 } };
  }

  const validDoc = docCheck.value;
  const maxSections = options.maxSections ?? DEFAULT_MAX_PAGE_SECTIONS;
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_PAGE_DEPTH;

  if (validDoc.sections.length > maxSections) {
    issues.push({
      severity: "error",
      code: "max_sections_exceeded",
      nodeIds: [],
      path: "page.sections",
      message: `Page has ${validDoc.sections.length} sections, exceeding maxSections (${maxSections}).`,
    });
  }

  const manifestMap = new Map<string, ComponentManifestEntry>();
  if (options.manifest) {
    for (const entry of options.manifest.components) {
      manifestMap.set(entry.componentType, entry);
    }
  }
  const componentUsageCounts = new Map<string, number>();
  const totalBaseUsageCounts = new Map<string, number>();
  for (const sec of validDoc.sections) {
    totalBaseUsageCounts.set(
      sec.componentType,
      (totalBaseUsageCounts.get(sec.componentType) ?? 0) + 1,
    );
    for (const blk of sec.blocks ?? []) {
      totalBaseUsageCounts.set(
        blk.componentType,
        (totalBaseUsageCounts.get(blk.componentType) ?? 0) + 1,
      );
    }
  }
  const knownOfferSlots = options.offerSlotKeys ? new Set(options.offerSlotKeys) : undefined;

  const baseBrandKit = options.brandKit ?? options.manifest?.brandKit;
  const cleanThemeOverride = validDoc.themeOverride
    ? omitUndefinedColorOverrides(validDoc.themeOverride)
    : undefined;
  const pageColors: Partial<ArchwayBrandKitV1["colors"]> = {
    ...(baseBrandKit ? baseBrandKit.colors : {}),
    ...cleanThemeOverride,
  };

  // WCAG 2.1 AA >= 4.5:1 on fg/bg, fg/surface, mutedFg/bg, mutedFg/surface, and accentFg/accent
  if (pageColors.fg && pageColors.bg) {
    const ratio = contrastRatio(pageColors.fg, pageColors.bg);
    if (ratio < 4.5) {
      issues.push({
        severity: "error",
        code: "insufficient_contrast",
        nodeIds: [],
        path: "page.themeOverride",
        message: `Page text contrast ratio ${ratio.toFixed(2)}:1 (${pageColors.fg} on ${pageColors.bg}) is below WCAG AA 4.5:1.`,
      });
    }
  }
  if (pageColors.fg && pageColors.surface) {
    const ratio = contrastRatio(pageColors.fg, pageColors.surface);
    if (ratio < 4.5) {
      issues.push({
        severity: "error",
        code: "insufficient_contrast",
        nodeIds: [],
        path: "page.themeOverride.surface",
        message: `Page text-on-surface contrast ratio ${ratio.toFixed(2)}:1 (${pageColors.fg} on ${pageColors.surface}) is below WCAG AA 4.5:1.`,
      });
    }
  }
  if (pageColors.mutedFg && pageColors.bg) {
    const ratio = contrastRatio(pageColors.mutedFg, pageColors.bg);
    if (ratio < 4.5) {
      issues.push({
        severity: "error",
        code: "insufficient_contrast",
        nodeIds: [],
        path: "page.themeOverride.mutedFg",
        message: `Page muted text contrast ratio ${ratio.toFixed(2)}:1 (${pageColors.mutedFg} on ${pageColors.bg}) is below WCAG AA 4.5:1.`,
      });
    }
  }
  if (pageColors.mutedFg && pageColors.surface) {
    const ratio = contrastRatio(pageColors.mutedFg, pageColors.surface);
    if (ratio < 4.5) {
      issues.push({
        severity: "error",
        code: "insufficient_contrast",
        nodeIds: [],
        path: "page.themeOverride.mutedFg",
        message: `Page muted text-on-surface contrast ratio ${ratio.toFixed(2)}:1 (${pageColors.mutedFg} on ${pageColors.surface}) is below WCAG AA 4.5:1.`,
      });
    }
  }
  if (pageColors.accentFg && pageColors.accent) {
    const ratio = contrastRatio(pageColors.accentFg, pageColors.accent);
    if (ratio < 4.5) {
      issues.push({
        severity: "error",
        code: "insufficient_accent_contrast",
        nodeIds: [],
        path: "page.themeOverride",
        message: `Page accent contrast ratio ${ratio.toFixed(2)}:1 (${pageColors.accentFg} on ${pageColors.accent}) is below WCAG AA 4.5:1.`,
      });
    }
  }

  const h1Sources: string[] = [];

  for (let si = 0; si < validDoc.sections.length; si += 1) {
    const sec = validDoc.sections[si]!;
    const secPath = `page.sections[${si}]`;

    const propsDepth = measureObjectNestingDepth(sec.props, 0);
    if (propsDepth > maxDepth) {
      issues.push({
        severity: "error",
        code: "max_depth_exceeded",
        nodeIds: [sec.sectionId],
        path: `${secPath}.props`,
        message: `Section "${sec.sectionId}" props nesting depth ${propsDepth} exceeds maxDepth (${maxDepth}).`,
      });
    }

    lintLockSanity(sec.lock, sec.sectionId, `${secPath}.lock`, issues);

    // Manifest conformance (shared with compilers via validateNodeAgainstManifestEntry)
    const secEntry = manifestMap.get(sec.componentType);
    if (options.manifest) {
      if (!secEntry) {
        issues.push({
          severity: "error",
          code: "unknown_component",
          nodeIds: [sec.sectionId],
          path: `${secPath}.componentType`,
          message: `Component "${sec.componentType}" is not registered in the active manifest.`,
        });
      } else {
        const check = validateNodeAgainstManifestEntry(sec, secEntry, {
          path: secPath,
          urlPolicy,
          usageCounts: componentUsageCounts,
          ...(knownOfferSlots !== undefined ? { offerSlotKeys: knownOfferSlots } : {}),
          skipVariants: true,
        });
        if (!check.ok) {
          appendValidationIssues(check.errors, [sec.sectionId], issues);
        }
      }
    } else if (
      knownOfferSlots &&
      typeof sec.props["offerSlotKey"] === "string" &&
      sec.props["offerSlotKey"].length > 0 &&
      !knownOfferSlots.has(sec.props["offerSlotKey"])
    ) {
      issues.push({
        severity: "error",
        code: "invalid_offer_binding",
        nodeIds: [sec.sectionId],
        path: `${secPath}.props.offerSlotKey`,
        message: `offerSlotKey "${sec.props["offerSlotKey"]}" is not declared in offerSlotKeys.`,
      });
    }

    // Section-level contrast check after merging brandKit + themeOverride + styleOverrides
    const cleanStyleOverrides = sec.styleOverrides
      ? omitUndefinedColorOverrides(sec.styleOverrides)
      : undefined;
    const resolvedFg = cleanStyleOverrides?.fg ?? pageColors.fg;
    const resolvedMutedFg = pageColors.mutedFg;
    const resolvedBg = cleanStyleOverrides?.bg ?? pageColors.bg;
    const resolvedSurface = cleanStyleOverrides?.surface ?? pageColors.surface;
    const resolvedAccent = cleanStyleOverrides?.accent ?? pageColors.accent;
    const resolvedAccentFg = cleanStyleOverrides?.accentFg ?? pageColors.accentFg;
    const minTextRatio = Math.max(4.5, secEntry?.constraints?.minContrastRatio ?? 4.5);

    const checkBgText =
      minTextRatio > 4.5 ||
      cleanStyleOverrides?.fg !== undefined ||
      cleanStyleOverrides?.bg !== undefined;
    if (checkBgText && resolvedFg && resolvedBg) {
      const ratio = contrastRatio(resolvedFg, resolvedBg);
      if (ratio < minTextRatio) {
        issues.push({
          severity: "error",
          code: "insufficient_contrast",
          nodeIds: [sec.sectionId],
          path: cleanStyleOverrides ? `${secPath}.styleOverrides` : secPath,
          message: `Section "${sec.sectionId}" text contrast ratio ${ratio.toFixed(2)}:1 (${resolvedFg} on ${resolvedBg}) is below ${minTextRatio}:1.`,
        });
      }
    }
    const checkSurfaceText =
      minTextRatio > 4.5 ||
      cleanStyleOverrides?.fg !== undefined ||
      cleanStyleOverrides?.surface !== undefined;
    if (checkSurfaceText && resolvedFg && resolvedSurface) {
      const ratio = contrastRatio(resolvedFg, resolvedSurface);
      if (ratio < minTextRatio) {
        issues.push({
          severity: "error",
          code: "insufficient_contrast",
          nodeIds: [sec.sectionId],
          path: cleanStyleOverrides ? `${secPath}.styleOverrides.surface` : secPath,
          message: `Section "${sec.sectionId}" surface contrast ratio ${ratio.toFixed(2)}:1 (${resolvedFg} on ${resolvedSurface}) is below ${minTextRatio}:1.`,
        });
      }
    }
    if (cleanStyleOverrides?.bg !== undefined && resolvedMutedFg && resolvedBg) {
      const ratio = contrastRatio(resolvedMutedFg, resolvedBg);
      if (ratio < 4.5) {
        issues.push({
          severity: "error",
          code: "insufficient_contrast",
          nodeIds: [sec.sectionId],
          path: `${secPath}.styleOverrides.bg`,
          message: `Section "${sec.sectionId}" muted text contrast ratio ${ratio.toFixed(2)}:1 (${resolvedMutedFg} on ${resolvedBg}) is below WCAG AA 4.5:1.`,
        });
      }
    }
    if (cleanStyleOverrides?.surface !== undefined && resolvedMutedFg && resolvedSurface) {
      const ratio = contrastRatio(resolvedMutedFg, resolvedSurface);
      if (ratio < 4.5) {
        issues.push({
          severity: "error",
          code: "insufficient_contrast",
          nodeIds: [sec.sectionId],
          path: `${secPath}.styleOverrides.surface`,
          message: `Section "${sec.sectionId}" muted text-on-surface contrast ratio ${ratio.toFixed(2)}:1 (${resolvedMutedFg} on ${resolvedSurface}) is below WCAG AA 4.5:1.`,
        });
      }
    }
    const checkAccent =
      minTextRatio > 4.5 ||
      cleanStyleOverrides?.accent !== undefined ||
      cleanStyleOverrides?.accentFg !== undefined;
    if (checkAccent && resolvedAccentFg && resolvedAccent) {
      const ratio = contrastRatio(resolvedAccentFg, resolvedAccent);
      if (ratio < minTextRatio) {
        issues.push({
          severity: "error",
          code: "insufficient_accent_contrast",
          nodeIds: [sec.sectionId],
          path: cleanStyleOverrides ? `${secPath}.styleOverrides` : secPath,
          message: `Section "${sec.sectionId}" accent contrast ratio ${ratio.toFixed(2)}:1 (${resolvedAccentFg} on ${resolvedAccent}) is below ${minTextRatio}:1.`,
        });
      }
    }

    // Detect H1 headings on section and variant H1 promotions
    let sectionCountedH1 = false;
    if (isH1Props(sec.role, sec.props)) {
      h1Sources.push(sec.sectionId);
      sectionCountedH1 = true;
    }

    // Section variants: showIf contradiction, shadowed variant, manifest validation, merged alt text, variant H1
    if (sec.variants) {
      const seenVariantShowIf = new Set<string>();
      for (let vi = 0; vi < sec.variants.length; vi += 1) {
        const variant = sec.variants[vi]!;
        const vPath = `${secPath}.variants[${vi}]`;
        const mergedProps: Record<string, unknown> = { ...sec.props, ...variant.propsPatch };

        if (!sectionCountedH1 && isH1Props(sec.role, mergedProps)) {
          h1Sources.push(`${sec.sectionId}:${variant.variantKey}`);
          sectionCountedH1 = true;
        }

        if (sec.showIf && variant.showIf && predicatesContradict(sec.showIf, variant.showIf)) {
          issues.push({
            severity: "error",
            code: "contradicting_show_if",
            nodeIds: [sec.sectionId, variant.variantKey],
            path: `${vPath}.showIf`,
            message: `Variant "${variant.variantKey}" showIf contradicts parent section "${sec.sectionId}".`,
          });
        }
        if (variant.showIf) {
          const sig = canonicalJsonStringify(variant.showIf);
          if (seenVariantShowIf.has(sig)) {
            issues.push({
              severity: "error",
              code: "shadowed_variant",
              nodeIds: [sec.sectionId, variant.variantKey],
              path: `${vPath}.showIf`,
              message: `Variant "${variant.variantKey}" is shadowed by an earlier identical showIf predicate.`,
            });
          } else {
            seenVariantShowIf.add(sig);
          }
        }
        if (options.manifest) {
          const targetComp = variant.componentType ?? sec.componentType;
          const vEntry = manifestMap.get(targetComp);
          if (!vEntry) {
            issues.push({
              severity: "error",
              code: "unknown_component",
              nodeIds: [sec.sectionId, variant.variantKey],
              path: `${vPath}.componentType`,
              message: `Variant component "${targetComp}" is not registered in the active manifest.`,
            });
          } else {
            let variantUsageCounts: Map<string, number> | undefined;
            if (targetComp !== sec.componentType) {
              variantUsageCounts = new Map(totalBaseUsageCounts);
              const baseCount = variantUsageCounts.get(sec.componentType) ?? 0;
              if (baseCount > 0) {
                variantUsageCounts.set(sec.componentType, baseCount - 1);
              }
            }
            const vCheck = validateNodeAgainstManifestEntry(
              { ...sec, componentType: targetComp, props: mergedProps },
              vEntry,
              {
                path: vPath,
                slot: sec.slot,
                urlPolicy,
                ...(variantUsageCounts !== undefined ? { usageCounts: variantUsageCounts } : {}),
                ...(knownOfferSlots !== undefined ? { offerSlotKeys: knownOfferSlots } : {}),
                skipVariants: true,
              },
            );
            if (!vCheck.ok) {
              appendValidationIssues(vCheck.errors, [sec.sectionId, variant.variantKey], issues);
            }
          }
        } else if (
          knownOfferSlots &&
          typeof mergedProps["offerSlotKey"] === "string" &&
          mergedProps["offerSlotKey"].length > 0 &&
          !knownOfferSlots.has(mergedProps["offerSlotKey"])
        ) {
          issues.push({
            severity: "error",
            code: "invalid_offer_binding",
            nodeIds: [sec.sectionId, variant.variantKey],
            path: `${vPath}.propsPatch.offerSlotKey`,
            message: `Variant offerSlotKey "${mergedProps["offerSlotKey"]}" is not declared in offerSlotKeys.`,
          });
        }
        inspectMergedVariantAccessibility(
          sec.props,
          variant.propsPatch,
          `${vPath}.propsPatch`,
          [sec.sectionId, variant.variantKey],
          issues,
          urlPolicy,
        );
      }
    }

    inspectPropsAccessibilityAndUrls(
      sec.props,
      `${secPath}.props`,
      [sec.sectionId],
      issues,
      urlPolicy,
    );

    // Child blocks
    for (let bi = 0; bi < (sec.blocks ?? []).length; bi += 1) {
      const blk = sec.blocks![bi]!;
      const blkPath = `${secPath}.blocks[${bi}]`;

      lintLockSanity(blk.lock, blk.blockId, `${blkPath}.lock`, issues, sec.lock);

      const blkDepth = measureObjectNestingDepth(blk.props, 1);
      if (blkDepth > maxDepth) {
        issues.push({
          severity: "error",
          code: "max_depth_exceeded",
          nodeIds: [sec.sectionId, blk.blockId],
          path: `${blkPath}.props`,
          message: `Block "${blk.blockId}" nesting depth ${blkDepth} exceeds maxDepth (${maxDepth}).`,
        });
      }

      if (sec.showIf && blk.showIf && predicatesContradict(sec.showIf, blk.showIf)) {
        issues.push({
          severity: "error",
          code: "contradicting_show_if",
          nodeIds: [sec.sectionId, blk.blockId],
          path: `${blkPath}.showIf`,
          message: `Block "${blk.blockId}" showIf contradicts parent section "${sec.sectionId}" on field "${blk.showIf.field}".`,
        });
      }
      if (
        sec.showOn &&
        blk.showOn &&
        sec.showOn !== "all" &&
        blk.showOn !== "all" &&
        sec.showOn !== blk.showOn
      ) {
        issues.push({
          severity: "error",
          code: "contradicting_show_on",
          nodeIds: [sec.sectionId, blk.blockId],
          path: `${blkPath}.showOn`,
          message: `Block "${blk.blockId}" showOn="${blk.showOn}" contradicts parent section showOn="${sec.showOn}".`,
        });
      }

      if (options.manifest) {
        const blkEntry = manifestMap.get(blk.componentType);
        if (!blkEntry) {
          issues.push({
            severity: "error",
            code: "unknown_component",
            nodeIds: [sec.sectionId, blk.blockId],
            path: `${blkPath}.componentType`,
            message: `Block component "${blk.componentType}" is not registered in the active manifest.`,
          });
        } else {
          // Enforce block-level maxPerPage, roles, variants, supportsOfferBinding, and propsSchema
          const check = validateNodeAgainstManifestEntry(blk, blkEntry, {
            path: blkPath,
            urlPolicy,
            usageCounts: componentUsageCounts,
            ...(knownOfferSlots !== undefined ? { offerSlotKeys: knownOfferSlots } : {}),
          });
          if (!check.ok) {
            appendValidationIssues(check.errors, [sec.sectionId, blk.blockId], issues);
          }
        }
      } else if (knownOfferSlots) {
        if (blk.offerSlotKey !== undefined && !knownOfferSlots.has(blk.offerSlotKey)) {
          issues.push({
            severity: "error",
            code: "invalid_offer_binding",
            nodeIds: [sec.sectionId, blk.blockId],
            path: `${blkPath}.offerSlotKey`,
            message: `offerSlotKey "${blk.offerSlotKey}" is not declared in offerSlotKeys.`,
          });
        }
        if (
          typeof blk.props["offerSlotKey"] === "string" &&
          blk.props["offerSlotKey"].length > 0 &&
          !knownOfferSlots.has(blk.props["offerSlotKey"])
        ) {
          issues.push({
            severity: "error",
            code: "invalid_offer_binding",
            nodeIds: [sec.sectionId, blk.blockId],
            path: `${blkPath}.props.offerSlotKey`,
            message: `offerSlotKey "${blk.props["offerSlotKey"]}" is not declared in offerSlotKeys.`,
          });
        }
      }

      // Count explicit H1, implicit role:"hero" blocks, and every H1 inside mdxBody;
      // only deduplicate with props H1 for archway.mdx_heading@1 or when text matches.
      const mdxH1Indices: number[] = [];
      const mdxH1Texts: string[] = [];
      if (blk.mdxBody) {
        for (let mi = 0; mi < blk.mdxBody.length; mi += 1) {
          const vblock = blk.mdxBody[mi]!;
          if (vblock.kind === "heading" && vblock.level === 1) {
            mdxH1Indices.push(mi);
            mdxH1Texts.push(vblock.inline.map((s) => s.text).join(""));
          }
          if (
            (vblock.kind === "image" || vblock.kind === "figure") &&
            vblock.alt.trim().length === 0
          ) {
            issues.push({
              severity: "error",
              code: "missing_image_alt",
              nodeIds: [sec.sectionId, blk.blockId],
              path: `${blkPath}.mdxBody[${mi}].alt`,
              message: `MDX ${vblock.kind} block requires non-empty alt text.`,
            });
          }
        }
      }

      if (mdxH1Indices.length > 0) {
        for (const mi of mdxH1Indices) {
          h1Sources.push(`${blk.blockId}:mdx[${mi}]`);
        }
        if (isH1Props(blk.role, blk.props)) {
          const propText =
            typeof blk.props["text"] === "string"
              ? blk.props["text"]
              : typeof blk.props["headline"] === "string"
                ? blk.props["headline"]
                : typeof blk.props["heading"] === "string"
                  ? blk.props["heading"]
                  : undefined;
          const isSyncedHeading =
            blk.componentType === "archway.mdx_heading@1" ||
            (propText !== undefined && mdxH1Texts.includes(propText));
          if (!isSyncedHeading) {
            h1Sources.push(blk.blockId);
          }
        }
      } else if (isH1Props(blk.role, blk.props)) {
        h1Sources.push(blk.blockId);
      }

      inspectPropsAccessibilityAndUrls(
        blk.props,
        `${blkPath}.props`,
        [sec.sectionId, blk.blockId],
        issues,
        urlPolicy,
      );
    }
  }

  if (h1Sources.length > 1) {
    issues.push({
      severity: "error",
      code: "multiple_h1_headings",
      nodeIds: h1Sources,
      path: "page.sections",
      message: `Page contains ${h1Sources.length} <h1> headings (${h1Sources.join(", ")}); only one <h1> is allowed per page.`,
    });
  }

  if (options.mode === "editorial_mdx") {
    const mdxIssues = validateEditorialMdxRepresentability(validDoc, {
      ...(options.manifest !== undefined ? { manifest: options.manifest } : {}),
      ...(options.validateMdxFragment !== undefined
        ? { validateMdxFragment: options.validateMdxFragment }
        : {}),
    });
    issues.push(...mdxIssues);
  }

  appendSecretAndXssFindings(validDoc, issues, options.flagEmailsAsPii);

  return {
    ok: issues.every((i) => i.severity !== "error"),
    issues,
    stats: {
      sectionCount: validDoc.sections.length,
      h1Count: h1Sources.length,
    },
  };
}

// --- Email Document Linter ---

const UNSUBSCRIBE_LIQUID_RE = /\{\{\s*(?:unsubscribe_url|preferences_url)\s*\}\}/;
const FORBIDDEN_LIQUID_TAG_RE = /\{%\s*(?:include|render)\b/i;

export function estimateEmailHtmlBytes(doc: ArchwayEmailDocumentV1): number {
  const SHELL_OVERHEAD = 1400;
  const SECTION_OVERHEAD = 320;
  const BLOCK_OVERHEAD = 260;

  let total = SHELL_OVERHEAD + Buffer.byteLength(doc.subject, "utf8");
  if (doc.previewText) {
    total += Buffer.byteLength(doc.previewText, "utf8");
  }
  for (const sec of doc.sections) {
    total += SECTION_OVERHEAD;
    for (const blk of sec.blocks) {
      total += BLOCK_OVERHEAD;
      if (blk.content) {
        total += Buffer.byteLength(canonicalJsonStringify(blk.content), "utf8");
      }
      if (blk.variants) {
        for (const v of blk.variants) {
          total += 120 + Buffer.byteLength(canonicalJsonStringify(v.content), "utf8");
        }
      }
    }
  }
  return total;
}

export function lintEmailDocument(
  doc: ArchwayEmailDocumentV1,
  options: LintEmailOptions = {},
): LintResult {
  const issues: LintIssue[] = [];
  const docCheck = validateEmailDocument(doc);
  if (!docCheck.ok) {
    for (const err of docCheck.errors) {
      issues.push({
        severity: "error",
        code: "schema_invalid",
        nodeIds: [],
        path: err.path,
        message: err.message,
      });
    }
    return { ok: false, issues, stats: { estimatedHtmlBytes: 0, gmailClipBand: "ok" } };
  }

  const validDoc = docCheck.value;
  const baseBrandKit = options.brandKit ?? options.manifest?.brandKit;
  const bg = validDoc.documentTheme?.backgroundColor ?? baseBrandKit?.colors.bg ?? "#ffffff";
  const surface = validDoc.documentTheme?.surfaceColor ?? baseBrandKit?.colors.surface;
  const fg = validDoc.documentTheme?.textColor ?? baseBrandKit?.colors.fg ?? "#111827";
  const accent = validDoc.documentTheme?.accentColor ?? baseBrandKit?.colors.accent ?? "#111827";

  if (isHexColor(bg) && isHexColor(fg)) {
    const ratio = contrastRatio(fg, bg);
    if (ratio < 4.5) {
      issues.push({
        severity: "error",
        code: "insufficient_contrast",
        nodeIds: [],
        path: "email.documentTheme",
        message: `Email text contrast ratio ${ratio.toFixed(2)}:1 (${fg} on ${bg}) is below WCAG AA 4.5:1.`,
      });
    }
  }
  if (surface !== undefined && isHexColor(surface) && isHexColor(fg)) {
    const ratio = contrastRatio(fg, surface);
    if (ratio < 4.5) {
      issues.push({
        severity: "error",
        code: "insufficient_contrast",
        nodeIds: [],
        path: "email.documentTheme.surfaceColor",
        message: `Email text-on-surface contrast ratio ${ratio.toFixed(2)}:1 (${fg} on ${surface}) is below WCAG AA 4.5:1.`,
      });
    }
  }
  if (isHexColor(bg) && isHexColor(accent)) {
    const ratio = contrastRatio(accent, bg);
    if (ratio < 3.0) {
      issues.push({
        severity: "error",
        code: "insufficient_accent_contrast",
        nodeIds: [],
        path: "email.documentTheme.accentColor",
        message: `Email accent contrast ratio ${ratio.toFixed(2)}:1 (${accent} on ${bg}) is below WCAG AA 3.0:1.`,
      });
    }
  }
  const darkMode = validDoc.documentTheme?.darkMode;
  if (darkMode) {
    if (
      darkMode.textColor &&
      darkMode.backgroundColor &&
      isHexColor(darkMode.textColor) &&
      isHexColor(darkMode.backgroundColor)
    ) {
      const ratio = contrastRatio(darkMode.textColor, darkMode.backgroundColor);
      if (ratio < 4.5) {
        issues.push({
          severity: "error",
          code: "insufficient_contrast",
          nodeIds: [],
          path: "email.documentTheme.darkMode",
          message: `Email darkMode text contrast ratio ${ratio.toFixed(2)}:1 (${darkMode.textColor} on ${darkMode.backgroundColor}) is below WCAG AA 4.5:1.`,
        });
      }
    }
    if (
      darkMode.textColor &&
      darkMode.surfaceColor &&
      isHexColor(darkMode.textColor) &&
      isHexColor(darkMode.surfaceColor)
    ) {
      const ratio = contrastRatio(darkMode.textColor, darkMode.surfaceColor);
      if (ratio < 4.5) {
        issues.push({
          severity: "error",
          code: "insufficient_contrast",
          nodeIds: [],
          path: "email.documentTheme.darkMode.surfaceColor",
          message: `Email darkMode surface contrast ratio ${ratio.toFixed(2)}:1 (${darkMode.textColor} on ${darkMode.surfaceColor}) is below WCAG AA 4.5:1.`,
        });
      }
    }
  }

  let hasUnsubscribeTag = false;

  for (let si = 0; si < validDoc.sections.length; si += 1) {
    const sec = validDoc.sections[si]!;
    const secPath = `email.sections[${si}]`;
    lintLockSanity(sec.lock, sec.sectionId, `${secPath}.lock`, issues);

    for (let bi = 0; bi < sec.blocks.length; bi += 1) {
      const blk = sec.blocks[bi]!;
      const blkPath = `${secPath}.blocks[${bi}]`;
      lintLockSanity(blk.lock, blk.blockId, `${blkPath}.lock`, issues, sec.lock);

      if (sec.showIf && blk.showIf && predicatesContradict(sec.showIf, blk.showIf)) {
        issues.push({
          severity: "error",
          code: "contradicting_show_if",
          nodeIds: [sec.sectionId, blk.blockId],
          path: `${blkPath}.showIf`,
          message: `Block "${blk.blockId}" showIf contradicts parent section "${sec.sectionId}" on field "${blk.showIf.field}".`,
        });
      }
      if (
        sec.showOn &&
        blk.showOn &&
        sec.showOn !== "all" &&
        blk.showOn !== "all" &&
        sec.showOn !== blk.showOn
      ) {
        issues.push({
          severity: "error",
          code: "contradicting_show_on",
          nodeIds: [sec.sectionId, blk.blockId],
          path: `${blkPath}.showOn`,
          message: `Block "${blk.blockId}" showOn="${blk.showOn}" contradicts parent section showOn="${sec.showOn}".`,
        });
      }

      const seenVariantShowIf = new Set<string>();
      for (let vi = 0; vi < (blk.variants ?? []).length; vi += 1) {
        const variant = blk.variants![vi]!;
        const vPath = `${blkPath}.variants[${vi}]`;
        if (sec.showIf && predicatesContradict(sec.showIf, variant.showIf)) {
          issues.push({
            severity: "error",
            code: "contradicting_show_if",
            nodeIds: [sec.sectionId, blk.blockId, variant.variantId],
            path: `${vPath}.showIf`,
            message: `Variant "${variant.variantId}" on block "${blk.blockId}" contradicts parent section "${sec.sectionId}".`,
          });
        }
        const sig = canonicalJsonStringify(variant.showIf);
        if (seenVariantShowIf.has(sig)) {
          issues.push({
            severity: "error",
            code: "shadowed_variant",
            nodeIds: [blk.blockId, variant.variantId],
            path: `${vPath}.showIf`,
            message: `Variant "${variant.variantId}" on block "${blk.blockId}" is shadowed by an earlier identical showIf condition.`,
          });
        } else {
          seenVariantShowIf.add(sig);
        }

        const vJson = JSON.stringify(variant.content);
        if (UNSUBSCRIBE_LIQUID_RE.test(vJson)) hasUnsubscribeTag = true;
        if (FORBIDDEN_LIQUID_TAG_RE.test(vJson)) {
          issues.push({
            severity: "error",
            code: "invalid_liquid_syntax",
            nodeIds: [blk.blockId, variant.variantId],
            path: `${vPath}.content`,
            message: `Variant "${variant.variantId}" uses forbidden Liquid include/render tag.`,
          });
        }
        inspectPropsAccessibilityAndUrls(
          variant.content,
          `${vPath}.content`,
          [sec.sectionId, blk.blockId, variant.variantId],
          issues,
        );
      }

      const content = blk.content ?? {};
      const contentJson = JSON.stringify(content);
      if (UNSUBSCRIBE_LIQUID_RE.test(contentJson)) hasUnsubscribeTag = true;
      if (FORBIDDEN_LIQUID_TAG_RE.test(contentJson)) {
        issues.push({
          severity: "error",
          code: "invalid_liquid_syntax",
          nodeIds: [blk.blockId],
          path: `${blkPath}.content`,
          message: `Block "${blk.blockId}" uses forbidden Liquid include/render tag.`,
        });
      }

      if (options.verifyHtmlCleanHash !== false) {
        const collectedHtml: Record<string, string> = {};
        let htmlDepthExceeded = false;
        const collectHtmlStrings = (node: unknown, pathPrefix: string, depth = 0): void => {
          if (depth > 64) {
            htmlDepthExceeded = true;
            return;
          }
          if (node === null || node === undefined || typeof node !== "object") {
            return;
          }
          if (Array.isArray(node)) {
            for (let i = 0; i < node.length; i += 1) {
              collectHtmlStrings(node[i], `${pathPrefix}[${i}]`, depth + 1);
            }
            return;
          }
          if (isPlainObject(node)) {
            for (const [k, v] of Object.entries(node)) {
              if (v === undefined) continue;
              const next = pathPrefix ? `${pathPrefix}.${k}` : k;
              if ((k === "html" || k === "rawHtml") && typeof v === "string") {
                collectedHtml[next] = v;
              } else {
                collectHtmlStrings(v, next, depth + 1);
              }
            }
          }
        };
        collectHtmlStrings(content, "");
        if (Array.isArray(blk.variants)) {
          for (let vi = 0; vi < blk.variants.length; vi += 1) {
            const v = blk.variants[vi];
            if (isPlainObject(v) && isPlainObject(v["content"])) {
              collectHtmlStrings(v["content"], `variants[${vi}].content`);
            }
          }
        }
        const htmlKeys = Object.keys(collectedHtml);
        if (blk.type === "html" || htmlKeys.length > 0 || htmlDepthExceeded) {
          let expectedHash: string;
          if (
            blk.type === "html" &&
            htmlKeys.length === 1 &&
            htmlKeys[0] === "html" &&
            typeof content["html"] === "string"
          ) {
            expectedHash = sha256Text(content["html"].trim());
          } else if (htmlKeys.length > 0) {
            expectedHash = sha256CanonicalJson(collectedHtml);
          } else {
            expectedHash = sha256Text("");
          }
          if (htmlDepthExceeded || !blk.htmlCleanHash || expectedHash !== blk.htmlCleanHash) {
            issues.push({
              severity: "error",
              code: "uncleaned_html_block",
              nodeIds: [blk.blockId],
              path: `${blkPath}.htmlCleanHash`,
              message: `HTML block "${blk.blockId}" is missing a valid htmlCleanHash matching its sanitized HTML.`,
            });
          }
        }
      }

      if (blk.type === "image" || blk.type === "video_thumbnail") {
        const alt = content["alt"];
        const decorative = content["decorative"] === true;
        if (!decorative && (typeof alt !== "string" || alt.trim().length === 0)) {
          issues.push({
            severity: "error",
            code: "missing_image_alt",
            nodeIds: [sec.sectionId, blk.blockId],
            path: `${blkPath}.content.alt`,
            message: `Email ${blk.type} block "${blk.blockId}" requires non-empty alt text.`,
          });
        }
      }

      inspectPropsAccessibilityAndUrls(
        content,
        `${blkPath}.content`,
        [sec.sectionId, blk.blockId],
        issues,
      );
    }
  }

  if (validDoc.isMarketing !== false && !hasUnsubscribeTag) {
    issues.push({
      severity: "error",
      code: "missing_unsubscribe_link",
      nodeIds: [],
      path: "email.sections",
      message: "Marketing email must include {{ unsubscribe_url }} or {{ preferences_url }}.",
    });
  }

  // Gmail clipping budget bands (85 KiB warn / 95 KiB block) measured on clean HTML (emitSignifiers: false)
  const warnBytes = options.gmailWarnBytes ?? DEFAULT_GMAIL_WARN_BYTES;
  const blockBytes = options.gmailBlockBytes ?? DEFAULT_GMAIL_BLOCK_BYTES;
  let byteSize: number;
  if (options.renderedHtmlBytes !== undefined) {
    byteSize = options.renderedHtmlBytes;
  } else if (options.measureRenderedHtml !== undefined) {
    const measured = options.measureRenderedHtml(validDoc, { emitSignifiers: false });
    byteSize = typeof measured === "string" ? Buffer.byteLength(measured, "utf8") : measured;
  } else {
    byteSize = estimateEmailHtmlBytes(validDoc);
  }

  let gmailClipBand: "ok" | "warn" | "block" | "invalid" = "ok";
  if (!Number.isFinite(byteSize) || byteSize < 0) {
    gmailClipBand = "invalid";
    issues.push({
      severity: "error",
      code: "invalid_rendered_html_size",
      nodeIds: [],
      path: "email",
      message: `Email HTML size (${String(byteSize)}) must be a non-negative finite number.`,
    });
  } else if (byteSize >= blockBytes) {
    gmailClipBand = "block";
    issues.push({
      severity: "error",
      code: "gmail_clip_budget_exceeded",
      nodeIds: [],
      path: "email",
      message: `Email HTML size (${byteSize} bytes) reaches or exceeds the Gmail clipping budget limit (${blockBytes} bytes).`,
    });
  } else if (byteSize >= warnBytes) {
    gmailClipBand = "warn";
    issues.push({
      severity: "warning",
      code: "gmail_clip_budget_warning",
      nodeIds: [],
      path: "email",
      message: `Email HTML size (${byteSize} bytes) is approaching the Gmail clipping budget limit (${warnBytes} bytes warn / ${blockBytes} bytes block).`,
    });
  }

  appendSecretAndXssFindings(validDoc, issues, options.flagEmailsAsPii);

  return {
    ok: issues.every((i) => i.severity !== "error"),
    issues,
    stats: {
      sectionCount: validDoc.sections.length,
      estimatedHtmlBytes: byteSize,
      gmailClipBand,
    },
  };
}

/**
 * Convenience dispatcher that lints either a Page (`archway-page-block/1`) or Email (`archway-email-block/1`) document.
 */
export function lintDocument(
  doc: ArchwayDocumentV1,
  options: LintPageOptions & LintEmailOptions = {},
): LintResult {
  if (isPlainObject(doc) && doc["schemaVersion"] === PAGE_DOCUMENT_SCHEMA_VERSION) {
    return lintPageDocument(doc as ArchwayPageDocumentV1, options);
  }
  if (isPlainObject(doc) && doc["schemaVersion"] === EMAIL_DOCUMENT_SCHEMA_VERSION) {
    return lintEmailDocument(doc as ArchwayEmailDocumentV1, options);
  }
  return {
    ok: false,
    issues: [
      {
        severity: "error",
        code: "schema_invalid",
        nodeIds: [],
        path: "schemaVersion",
        message: `Document schemaVersion must be "${PAGE_DOCUMENT_SCHEMA_VERSION}" or "${EMAIL_DOCUMENT_SCHEMA_VERSION}".`,
      },
    ],
    stats: {},
  };
}

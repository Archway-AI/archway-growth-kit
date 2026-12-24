// Deterministic preflight linter: static showIf contradictions, WCAG 2.1 contrast, manifest conformance, a11y, security & budgets.
import { canonicalJsonStringify, hasOwn, isPlainObject, sha256Text } from "./internal.ts";
import {
  isHexColor,
  isSafePublicHttpsUrl,
  isSafeUrl,
  scanForSecretsOrPii,
  validateEmailDocument,
  validatePageDocument,
  type ArchwayBrandKitV1,
  type ArchwayComponentManifestV1,
  type ArchwayEmailDocumentV1,
  type ArchwayPageDocumentV1,
  type ComponentManifestEntry,
  type JsonSchemaProperty,
  type NodeLockPolicy,
  type ShowIfPredicate,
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

export interface LintPageOptions {
  readonly manifest?: ArchwayComponentManifestV1;
  readonly brandKit?: ArchwayBrandKitV1;
  readonly maxSections?: number;
  readonly maxDepth?: number;
  readonly offerSlotKeys?: readonly string[];
  readonly flagEmailsAsPii?: boolean;
}

export interface LintEmailOptions {
  readonly brandKit?: ArchwayBrandKitV1;
  readonly manifest?: ArchwayComponentManifestV1;
  readonly renderedHtmlBytes?: number;
  readonly gmailWarnBytes?: number;
  readonly gmailBlockBytes?: number;
  readonly verifyHtmlCleanHash?: boolean;
  readonly flagEmailsAsPii?: boolean;
}

export const DEFAULT_MAX_PAGE_SECTIONS = 24;
export const DEFAULT_MAX_PAGE_DEPTH = 4;
export const DEFAULT_GMAIL_WARN_BYTES = 90 * 1024;
export const DEFAULT_GMAIL_BLOCK_BYTES = 102 * 1024;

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

// --- Prop Schema Validation ---

function validatePropValue(
  value: unknown,
  schema: JsonSchemaProperty,
  path: string,
  nodeIds: readonly string[],
  issues: LintIssue[],
): void {
  switch (schema.type) {
    case "string": {
      if (typeof value !== "string") {
        issues.push({
          severity: "error",
          code: "invalid_prop_type",
          nodeIds,
          path,
          message: `Expected string at "${path}".`,
        });
        return;
      }
      if (schema.minLength !== undefined && value.length < schema.minLength) {
        issues.push({
          severity: "error",
          code: "prop_min_length",
          nodeIds,
          path,
          message: `String at "${path}" must be at least ${schema.minLength} characters.`,
        });
      }
      if (schema.maxLength !== undefined && value.length > schema.maxLength) {
        issues.push({
          severity: "error",
          code: "prop_max_length",
          nodeIds,
          path,
          message: `String at "${path}" exceeds maxLength ${schema.maxLength}.`,
        });
      }
      if (schema.pattern !== undefined) {
        try {
          if (!new RegExp(schema.pattern).test(value)) {
            issues.push({
              severity: "error",
              code: "prop_pattern_mismatch",
              nodeIds,
              path,
              message: `String at "${path}" does not match required pattern.`,
            });
          }
        } catch {
          issues.push({
            severity: "error",
            code: "invalid_schema_pattern",
            nodeIds,
            path,
            message: `Manifest prop schema pattern at "${path}" is invalid.`,
          });
        }
      }
      if (schema.format === "url" && !isSafeUrl(value)) {
        issues.push({
          severity: "error",
          code: "unsafe_url",
          nodeIds,
          path,
          message: `URL at "${path}" must be a safe relative path or public https:// URL.`,
        });
      } else if (schema.format === "public_https_url" && !isSafePublicHttpsUrl(value)) {
        issues.push({
          severity: "error",
          code: "unsafe_url",
          nodeIds,
          path,
          message: `URL at "${path}" must be a public https:// URL.`,
        });
      } else if (schema.format === "hex_color" && !isHexColor(value)) {
        issues.push({
          severity: "error",
          code: "invalid_prop_format",
          nodeIds,
          path,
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
        issues.push({
          severity: "error",
          code: "invalid_prop_type",
          nodeIds,
          path,
          message: `Expected ${schema.type} at "${path}".`,
        });
        return;
      }
      if (schema.minimum !== undefined && value < schema.minimum) {
        issues.push({
          severity: "error",
          code: "prop_out_of_range",
          nodeIds,
          path,
          message: `Value at "${path}" must be >= ${schema.minimum}.`,
        });
      }
      if (schema.maximum !== undefined && value > schema.maximum) {
        issues.push({
          severity: "error",
          code: "prop_out_of_range",
          nodeIds,
          path,
          message: `Value at "${path}" must be <= ${schema.maximum}.`,
        });
      }
      break;
    }
    case "boolean": {
      if (typeof value !== "boolean") {
        issues.push({
          severity: "error",
          code: "invalid_prop_type",
          nodeIds,
          path,
          message: `Expected boolean at "${path}".`,
        });
        return;
      }
      break;
    }
    case "array": {
      if (!Array.isArray(value)) {
        issues.push({
          severity: "error",
          code: "invalid_prop_type",
          nodeIds,
          path,
          message: `Expected array at "${path}".`,
        });
        return;
      }
      if (schema.minItems !== undefined && value.length < schema.minItems) {
        issues.push({
          severity: "error",
          code: "prop_min_items",
          nodeIds,
          path,
          message: `Array at "${path}" requires at least ${schema.minItems} item(s).`,
        });
      }
      if (schema.maxItems !== undefined && value.length > schema.maxItems) {
        issues.push({
          severity: "error",
          code: "prop_max_items",
          nodeIds,
          path,
          message: `Array at "${path}" exceeds maxItems ${schema.maxItems}.`,
        });
      }
      if (schema.items) {
        for (let i = 0; i < value.length; i += 1) {
          validatePropValue(value[i], schema.items, `${path}[${i}]`, nodeIds, issues);
        }
      }
      break;
    }
    case "object": {
      if (!isPlainObject(value)) {
        issues.push({
          severity: "error",
          code: "invalid_prop_type",
          nodeIds,
          path,
          message: `Expected object at "${path}".`,
        });
        return;
      }
      if (schema.required) {
        for (const req of schema.required) {
          if (!hasOwn(value, req) || value[req] === undefined) {
            issues.push({
              severity: "error",
              code: "missing_required_prop",
              nodeIds,
              path: `${path}.${req}`,
              message: `Missing required property "${req}" at "${path}".`,
            });
          }
        }
      }
      if (schema.properties) {
        for (const [k, v] of Object.entries(value)) {
          if (v === undefined) continue;
          const propSchema = hasOwn(schema.properties as Record<string, unknown>, k)
            ? schema.properties[k]
            : undefined;
          if (!propSchema) {
            if (schema.additionalProperties === false) {
              issues.push({
                severity: "error",
                code: "unknown_prop",
                nodeIds,
                path: `${path}.${k}`,
                message: `Unknown property "${k}" at "${path}".`,
              });
            }
          } else {
            validatePropValue(v, propSchema, `${path}.${k}`, nodeIds, issues);
          }
        }
      }
      break;
    }
  }

  if (schema.enum !== undefined && !schema.enum.includes(value as string | number | boolean)) {
    issues.push({
      severity: "error",
      code: "invalid_prop_enum",
      nodeIds,
      path,
      message: `Value at "${path}" must be one of: ${schema.enum.join(", ")}.`,
    });
  }
}

function validatePropsAgainstEntry(
  props: Readonly<Record<string, unknown>>,
  entry: ComponentManifestEntry,
  basePath: string,
  nodeIds: readonly string[],
  issues: LintIssue[],
): void {
  const schema = entry.propsSchema;
  if (schema.required) {
    for (const req of schema.required) {
      if (!hasOwn(props as Record<string, unknown>, req) || props[req] === undefined) {
        issues.push({
          severity: "error",
          code: "missing_required_prop",
          nodeIds,
          path: `${basePath}.${req}`,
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
      issues.push({
        severity: "error",
        code: "unknown_prop",
        nodeIds,
        path: `${basePath}.${key}`,
        message: `Unknown prop "${key}" is not allowed on component "${entry.componentType}".`,
      });
    } else {
      validatePropValue(val, fieldSchema, `${basePath}.${key}`, nodeIds, issues);
    }
  }
}

// --- Shared Lint Helpers ---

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
  /^(?:url|href|src|link|actionUrl|ctaHref|imageUrl|mediaUrl|thumbnailUrl|logoUrl|ogImageUrl)$|(?:Url|Href)$/;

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
  depth = 0,
): void {
  if (depth > 16 || value === null || value === undefined || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      inspectPropsAccessibilityAndUrls(value[i], `${path}[${i}]`, nodeIds, issues, depth + 1);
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
      if (!isSafeUrl(v)) {
        issues.push({
          severity: "error",
          code: "unsafe_url",
          nodeIds,
          path: nextPath,
          message: `Unsafe URL at "${nextPath}". Only safe relative paths or public https:// URLs are allowed.`,
        });
      }
    } else if (v !== null && typeof v === "object") {
      inspectPropsAccessibilityAndUrls(v, nextPath, nodeIds, issues, depth + 1);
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
    issues.push({
      severity: "error",
      code:
        f.kind === "secret"
          ? "secret_detected"
          : f.kind === "pii"
            ? "pii_detected"
            : "unsafe_html_or_script",
      nodeIds: [],
      path: f.path,
      message: `${f.label} detected at "${f.path}".`,
    });
  }
}

// --- Page Document Linter ---

export function lintPageDocument(
  doc: ArchwayPageDocumentV1,
  options: LintPageOptions = {},
): LintResult {
  const issues: LintIssue[] = [];
  const docCheck = validatePageDocument(doc);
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
  const knownOfferSlots = options.offerSlotKeys ? new Set(options.offerSlotKeys) : null;

  const baseBrandKit = options.brandKit ?? options.manifest?.brandKit;
  const pageColors: Partial<ArchwayBrandKitV1["colors"]> = {
    ...(baseBrandKit ? baseBrandKit.colors : {}),
    ...validDoc.themeOverride,
  };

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

    // Depth check (section props + nested blocks).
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

    // Manifest conformance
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
        const count = (componentUsageCounts.get(sec.componentType) ?? 0) + 1;
        componentUsageCounts.set(sec.componentType, count);
        if (
          secEntry.constraints?.maxPerPage !== undefined &&
          count > secEntry.constraints.maxPerPage
        ) {
          issues.push({
            severity: "error",
            code: "max_per_page_exceeded",
            nodeIds: [sec.sectionId],
            path: `${secPath}.componentType`,
            message: `Component "${sec.componentType}" exceeds maxPerPage (${secEntry.constraints.maxPerPage}).`,
          });
        }
        if (!secEntry.roles.includes(sec.role)) {
          issues.push({
            severity: "error",
            code: "disallowed_role",
            nodeIds: [sec.sectionId],
            path: `${secPath}.role`,
            message: `Role "${sec.role}" is not allowed for component "${sec.componentType}".`,
          });
        }
        if (!secEntry.allowedSlots.includes(sec.slot)) {
          issues.push({
            severity: "error",
            code: "disallowed_slot",
            nodeIds: [sec.sectionId],
            path: `${secPath}.slot`,
            message: `Slot "${sec.slot}" is not allowed for component "${sec.componentType}".`,
          });
        }
        if (sec.variant !== undefined && !secEntry.variants.includes(sec.variant)) {
          issues.push({
            severity: "error",
            code: "invalid_variant",
            nodeIds: [sec.sectionId],
            path: `${secPath}.variant`,
            message: `Variant "${sec.variant}" is not supported by component "${sec.componentType}".`,
          });
        }
        if (sec.styleOverrides) {
          for (const key of Object.keys(sec.styleOverrides)) {
            if (
              sec.styleOverrides[key as keyof typeof sec.styleOverrides] !== undefined &&
              !(secEntry.tokenOverridesAllowed as readonly string[]).includes(key)
            ) {
              issues.push({
                severity: "error",
                code: "disallowed_token_override",
                nodeIds: [sec.sectionId],
                path: `${secPath}.styleOverrides.${key}`,
                message: `Token override "${key}" is not allowed on component "${sec.componentType}".`,
              });
            }
          }
        }
        validatePropsAgainstEntry(sec.props, secEntry, `${secPath}.props`, [sec.sectionId], issues);

        if (typeof sec.props["offerSlotKey"] === "string" && sec.props["offerSlotKey"].length > 0) {
          if (secEntry.supportsOfferBinding === false) {
            issues.push({
              severity: "error",
              code: "invalid_offer_binding",
              nodeIds: [sec.sectionId],
              path: `${secPath}.props.offerSlotKey`,
              message: `Component "${sec.componentType}" does not support offer bindings.`,
            });
          }
          if (knownOfferSlots && !knownOfferSlots.has(sec.props["offerSlotKey"])) {
            issues.push({
              severity: "error",
              code: "invalid_offer_binding",
              nodeIds: [sec.sectionId],
              path: `${secPath}.props.offerSlotKey`,
              message: `offerSlotKey "${sec.props["offerSlotKey"]}" is not declared in offerSlotKeys.`,
            });
          }
        }
      }
    }

    // Section-level contrast check after merging brandKit + themeOverride + styleOverrides
    const resolvedFg = sec.styleOverrides?.fg ?? pageColors.fg;
    const resolvedBg = sec.styleOverrides?.bg ?? pageColors.bg;
    const resolvedSurface = sec.styleOverrides?.surface ?? pageColors.surface;
    const resolvedAccent = sec.styleOverrides?.accent ?? pageColors.accent;
    const resolvedAccentFg = sec.styleOverrides?.accentFg ?? pageColors.accentFg;
    const minTextRatio = secEntry?.constraints?.minContrastRatio ?? 4.5;

    if (sec.styleOverrides && resolvedFg && resolvedBg) {
      const ratio = contrastRatio(resolvedFg, resolvedBg);
      if (ratio < minTextRatio) {
        issues.push({
          severity: "error",
          code: "insufficient_contrast",
          nodeIds: [sec.sectionId],
          path: `${secPath}.styleOverrides`,
          message: `Section "${sec.sectionId}" text contrast ratio ${ratio.toFixed(2)}:1 (${resolvedFg} on ${resolvedBg}) is below ${minTextRatio}:1.`,
        });
      }
    }
    if (sec.styleOverrides?.surface && resolvedFg && resolvedSurface) {
      const ratio = contrastRatio(resolvedFg, resolvedSurface);
      if (ratio < minTextRatio) {
        issues.push({
          severity: "error",
          code: "insufficient_contrast",
          nodeIds: [sec.sectionId],
          path: `${secPath}.styleOverrides.surface`,
          message: `Section "${sec.sectionId}" surface contrast ratio ${ratio.toFixed(2)}:1 (${resolvedFg} on ${resolvedSurface}) is below ${minTextRatio}:1.`,
        });
      }
    }
    if (sec.styleOverrides && resolvedAccentFg && resolvedAccent) {
      const ratio = contrastRatio(resolvedAccentFg, resolvedAccent);
      if (ratio < 4.5) {
        issues.push({
          severity: "error",
          code: "insufficient_accent_contrast",
          nodeIds: [sec.sectionId],
          path: `${secPath}.styleOverrides`,
          message: `Section "${sec.sectionId}" accent contrast ratio ${ratio.toFixed(2)}:1 (${resolvedAccentFg} on ${resolvedAccent}) is below WCAG AA 4.5:1.`,
        });
      }
    }

    // Detect H1 headings on section
    const headingLevel = sec.props["headingLevel"];
    const headingTag = sec.props["headingTag"];
    const isExplicitH1 = headingLevel === 1 || headingTag === "h1";
    const isImplicitHeroH1 =
      sec.role === "hero" &&
      headingLevel === undefined &&
      headingTag === undefined &&
      (typeof sec.props["headline"] === "string" || typeof sec.props["heading"] === "string");
    if (isExplicitH1 || isImplicitHeroH1) {
      h1Sources.push(sec.sectionId);
    }

    // Section variants: showIf contradiction, shadowed variant, and manifest validation
    if (sec.variants) {
      const seenVariantShowIf = new Set<string>();
      for (let vi = 0; vi < sec.variants.length; vi += 1) {
        const variant = sec.variants[vi]!;
        const vPath = `${secPath}.variants[${vi}]`;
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
            const mergedProps = { ...sec.props, ...variant.propsPatch };
            validatePropsAgainstEntry(
              mergedProps,
              vEntry,
              `${vPath}.propsPatch`,
              [sec.sectionId, variant.variantKey],
              issues,
            );
          }
        }
        inspectPropsAccessibilityAndUrls(
          variant.propsPatch,
          `${vPath}.propsPatch`,
          [sec.sectionId, variant.variantKey],
          issues,
        );
      }
    }

    inspectPropsAccessibilityAndUrls(sec.props, `${secPath}.props`, [sec.sectionId], issues);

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
          if (!blkEntry.roles.includes(blk.role)) {
            issues.push({
              severity: "error",
              code: "disallowed_role",
              nodeIds: [sec.sectionId, blk.blockId],
              path: `${blkPath}.role`,
              message: `Role "${blk.role}" is not allowed for component "${blk.componentType}".`,
            });
          }
          if (blk.variant !== undefined && !blkEntry.variants.includes(blk.variant)) {
            issues.push({
              severity: "error",
              code: "invalid_variant",
              nodeIds: [sec.sectionId, blk.blockId],
              path: `${blkPath}.variant`,
              message: `Variant "${blk.variant}" is not supported by component "${blk.componentType}".`,
            });
          }
          if (blk.offerSlotKey !== undefined && blkEntry.supportsOfferBinding === false) {
            issues.push({
              severity: "error",
              code: "invalid_offer_binding",
              nodeIds: [sec.sectionId, blk.blockId],
              path: `${blkPath}.offerSlotKey`,
              message: `Component "${blk.componentType}" does not support offer bindings.`,
            });
          }
          validatePropsAgainstEntry(
            blk.props,
            blkEntry,
            `${blkPath}.props`,
            [sec.sectionId, blk.blockId],
            issues,
          );
        }
      }

      if (
        blk.offerSlotKey !== undefined &&
        knownOfferSlots &&
        !knownOfferSlots.has(blk.offerSlotKey)
      ) {
        issues.push({
          severity: "error",
          code: "invalid_offer_binding",
          nodeIds: [sec.sectionId, blk.blockId],
          path: `${blkPath}.offerSlotKey`,
          message: `offerSlotKey "${blk.offerSlotKey}" is not declared in offerSlotKeys.`,
        });
      }

      if (blk.props["headingLevel"] === 1 || blk.props["headingTag"] === "h1") {
        h1Sources.push(blk.blockId);
      }

      if (blk.mdxBody) {
        for (let mi = 0; mi < blk.mdxBody.length; mi += 1) {
          const vblock = blk.mdxBody[mi]!;
          if (vblock.kind === "heading" && vblock.level === 1) {
            h1Sources.push(`${blk.blockId}:mdx[${mi}]`);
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

      inspectPropsAccessibilityAndUrls(
        blk.props,
        `${blkPath}.props`,
        [sec.sectionId, blk.blockId],
        issues,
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

      if (blk.type === "html" && options.verifyHtmlCleanHash !== false) {
        const htmlStr = typeof content["html"] === "string" ? content["html"] : "";
        if (!blk.htmlCleanHash || sha256Text(htmlStr.trim()) !== blk.htmlCleanHash) {
          issues.push({
            severity: "error",
            code: "uncleaned_html_block",
            nodeIds: [blk.blockId],
            path: `${blkPath}.htmlCleanHash`,
            message: `HTML block "${blk.blockId}" is missing a valid htmlCleanHash matching its sanitized HTML.`,
          });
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

  // Gmail 102 KiB clipping band check
  const warnBytes = options.gmailWarnBytes ?? DEFAULT_GMAIL_WARN_BYTES;
  const blockBytes = options.gmailBlockBytes ?? DEFAULT_GMAIL_BLOCK_BYTES;
  const byteSize = options.renderedHtmlBytes ?? estimateEmailHtmlBytes(validDoc);
  let gmailClipBand: "ok" | "warn" | "block" = "ok";
  if (byteSize >= blockBytes) {
    gmailClipBand = "block";
    issues.push({
      severity: "error",
      code: "gmail_clip_budget_exceeded",
      nodeIds: [],
      path: "email",
      message: `Email HTML size (${byteSize} bytes) reaches or exceeds the Gmail 102 KiB clipping limit (${blockBytes} bytes).`,
    });
  } else if (byteSize >= warnBytes) {
    gmailClipBand = "warn";
    issues.push({
      severity: "warning",
      code: "gmail_clip_budget_warning",
      nodeIds: [],
      path: "email",
      message: `Email HTML size (${byteSize} bytes) is approaching the Gmail 102 KiB clipping limit (${blockBytes} bytes).`,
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

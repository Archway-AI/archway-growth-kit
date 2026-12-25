// Pure target compilers for Brand Kit CSS, Shopify OS 2.0 JSON templates, and zero-write_themes App Proxy payloads.
import {
  canonicalJsonStringify,
  hasControlChar,
  hasOwn,
  omitUndefinedColorOverrides,
  sha256CanonicalJson,
} from "./internal.ts";
import {
  brandKitCssVars,
  validateBrandKit,
  validateComponentManifest,
  validateNodeAgainstManifestEntry,
  validatePageDocument,
  type ArchwayBrandKitV1,
  type ArchwayComponentManifestV1,
  type ArchwayMdxVBlock,
  type ArchwayPageDocumentV1,
  type ComponentManifestEntry,
  type PageSectionVariant,
  type PageStyleOverrides,
  type SemanticRole,
  type ShowIfPredicate,
  type ShowOnMode,
  type UniversalRef,
  type UrlValidationPolicy,
} from "./schema.ts";
import {
  pageBlockAttributes,
  pageSectionAttributes,
  resolveEffectiveLock,
  type PageBlockSignifierAttributes,
  type PageSectionSignifierAttributes,
} from "./signifiers.ts";

export { validateNodeAgainstManifestEntry } from "./schema.ts";

export interface CompilerError {
  readonly code: string;
  readonly nodeId?: string;
  readonly path?: string;
  readonly message: string;
}

// --- Brand Kit CSS Compiler ---

const UNSAFE_SELECTOR_RE = /[{};<>]|\/\*|\*\/|@import/i;

function isSafeCssScopeSelector(selector: string): boolean {
  if (typeof selector !== "string") return false;
  const trimmed = selector.trim();
  return (
    trimmed.length > 0 &&
    trimmed.length <= 128 &&
    !hasControlChar(trimmed) &&
    !UNSAFE_SELECTOR_RE.test(trimmed)
  );
}

export function compileBrandKitCss(brandKit: ArchwayBrandKitV1, scopeSelector = ":root"): string {
  const checked = validateBrandKit(brandKit);
  if (!checked.ok) {
    throw new Error(
      `Invalid brand kit: ${checked.errors.map((e) => `${e.path}: ${e.message}`).join("; ")}`,
    );
  }
  const selector = scopeSelector.trim();
  if (!isSafeCssScopeSelector(selector)) {
    throw new RangeError("scopeSelector must be a safe non-empty CSS selector.");
  }

  const vars = brandKitCssVars(checked.value);
  const lines = Object.entries(vars).map(([k, v]) => `  ${k}: ${v};`);
  return `${selector} {\n${lines.join("\n")}\n}\n`;
}

// --- Shopify OS 2.0 JSON Template Compiler (Real `type: "apps"` Host Sections) ---

export type ShopifyOs2SettingValue = string | number | boolean;

export interface ShopifyOs2Block {
  readonly type: string;
  readonly settings: Readonly<Record<string, ShopifyOs2SettingValue>>;
}

export interface ShopifyOs2Section {
  readonly type: "apps";
  readonly settings: Readonly<Record<string, ShopifyOs2SettingValue>>;
  readonly blocks: Readonly<Record<string, ShopifyOs2Block>>;
  readonly block_order: readonly string[];
}

export interface ShopifyOs2Template {
  readonly sections: Readonly<Record<string, ShopifyOs2Section>>;
  readonly order: readonly string[];
}

export interface CompileShopifyOs2Options {
  readonly appHandle: string;
  readonly extensionUid: string;
  readonly includeMargins?: boolean;
  readonly settingsKeyMap?: Readonly<Record<string, string>>;
  readonly offerSlotKeys?: readonly string[];
  readonly allowLiquidSettings?: boolean;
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

const SAFE_APP_HANDLE_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const SAFE_EXTENSION_UID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/;
const SAFE_BLOCK_HANDLE_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const SAFE_SNAKE_SETTING_KEY_RE = /^[a-z][a-z0-9_]{0,63}$/;
const LIQUID_DELIMITER_RE = /\{\{|\}\}|\{%|%\}/;

/**
 * Converts a camelCase or kebab-case prop/token key into a Shopify `{% schema %}` snake_case setting ID.
 */
export function toShopifySettingKey(key: string): string {
  return key
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z])([A-Z][a-z])/g, "$1_$2")
    .replaceAll("-", "_")
    .toLowerCase();
}

function valueContainsLiquidDelimiter(value: unknown, depth = 0): boolean {
  if (depth > 64) return true;
  if (value === null || value === undefined) return false;
  if (typeof value === "string") return LIQUID_DELIMITER_RE.test(value);
  if (Array.isArray(value)) {
    return value.some((item) => valueContainsLiquidDelimiter(item, depth + 1));
  }
  if (typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (LIQUID_DELIMITER_RE.test(k) || valueContainsLiquidDelimiter(v, depth + 1)) {
        return true;
      }
    }
  }
  return false;
}

function serializeOs2SnakeCaseSettings(
  nodeId: string,
  props: Readonly<Record<string, unknown>>,
  variant: string | undefined,
  styleOverrides: PageStyleOverrides | undefined,
  settingsKeyMap: Readonly<Record<string, string>> | undefined,
  errors: CompilerError[],
  allowLiquidSettings = false,
): Readonly<Record<string, ShopifyOs2SettingValue>> {
  const out: Record<string, ShopifyOs2SettingValue> = {};

  const assignSetting = (
    settingKey: string,
    rawVal: unknown,
    serializedVal: ShopifyOs2SettingValue,
    sourcePath: string,
  ) => {
    if (!SAFE_SNAKE_SETTING_KEY_RE.test(settingKey)) {
      errors.push({
        code: "invalid_setting_key",
        nodeId,
        path: sourcePath,
        message: `Mapped Shopify setting key "${settingKey}" is not a valid snake_case schema setting ID.`,
      });
      return;
    }
    if (hasOwn(out, settingKey)) {
      errors.push({
        code: "setting_key_collision",
        nodeId,
        path: sourcePath,
        message: `Duplicate Shopify setting key "${settingKey}" after snake_case mapping.`,
      });
      return;
    }
    if (!allowLiquidSettings && valueContainsLiquidDelimiter(rawVal)) {
      errors.push({
        code: "unsafe_liquid_setting",
        nodeId,
        path: sourcePath,
        message: `Setting "${settingKey}" contains Liquid delimiters; pass allowLiquidSettings: true to opt in.`,
      });
      return;
    }
    out[settingKey] = serializedVal;
  };

  if (variant !== undefined) {
    assignSetting("archway_variant", variant, variant, `${nodeId}.variant`);
  }
  if (styleOverrides !== undefined) {
    for (const [k, v] of Object.entries(styleOverrides)) {
      if (v !== undefined) {
        if (k.length > 64) {
          errors.push({
            code: "invalid_setting_key",
            nodeId,
            path: `${nodeId}.styleOverrides.${k}`,
            message: `Style override key exceeds 64-character limit.`,
          });
          continue;
        }
        assignSetting(
          `archway_token_${toShopifySettingKey(k)}`,
          v,
          v as string | number,
          `${nodeId}.styleOverrides.${k}`,
        );
      }
    }
  }
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null) continue;
    if (k.length > 64) {
      errors.push({
        code: "invalid_setting_key",
        nodeId,
        path: `${nodeId}.props.${k.slice(0, 64)}`,
        message: "Prop key exceeds 64-character Shopify setting key limit.",
      });
      continue;
    }
    const mappedKey =
      settingsKeyMap && hasOwn(settingsKeyMap as Record<string, unknown>, k)
        ? settingsKeyMap[k]!
        : toShopifySettingKey(k);
    if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
      assignSetting(mappedKey, v, v, `${nodeId}.props.${k}`);
    } else {
      assignSetting(mappedKey, v, canonicalJsonStringify(v), `${nodeId}.props.${k}`);
    }
  }

  return out;
}

/**
 * Compiles a static, unlocked, flat `ArchwayPageDocumentV1` into real Shopify Online Store 2.0
 * JSON template sections using `type: "apps"` host sections wrapping Theme App Extension blocks
 * keyed by `shopify://apps/<appHandle>/blocks/<blockHandle>/<extensionUid>`.
 *
 * Fails closed on:
 * - invalid `appHandle` / `extensionUid`
 * - `shopifyBlockTarget: "head"` app-embed components
 * - manifest conformance / `propsSchema` / `format: "url"` / `maxPerPage` violations
 * - dynamic or protected features that static OS 2.0 JSON cannot enforce (`themeOverride`,
 *   non-`unlocked` locks, nested `blocks`, `showIf`, non-`"all"` `showOn`, `experimentKey`,
 *   `variants`, `universalRef`).
 */
export function compileShopifyOs2Template(
  page: ArchwayPageDocumentV1,
  manifest: ArchwayComponentManifestV1,
  options: CompileShopifyOs2Options,
): ShopifyOs2CompileResult {
  const errors: CompilerError[] = [];

  if (!options || typeof options !== "object") {
    return {
      ok: false,
      errors: [
        {
          code: "invalid_os2_options",
          path: "options",
          message: "compileShopifyOs2Template requires { appHandle, extensionUid } options.",
        },
      ],
    };
  }
  if (typeof options.appHandle !== "string" || !SAFE_APP_HANDLE_RE.test(options.appHandle)) {
    errors.push({
      code: "invalid_os2_options",
      path: "options.appHandle",
      message: "options.appHandle must match ^[a-z0-9][a-z0-9_-]{0,63}$.",
    });
  }
  if (
    typeof options.extensionUid !== "string" ||
    !SAFE_EXTENSION_UID_RE.test(options.extensionUid)
  ) {
    errors.push({
      code: "invalid_os2_options",
      path: "options.extensionUid",
      message: "options.extensionUid must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$.",
    });
  }

  const pageCheck = validatePageDocument(page);
  if (!pageCheck.ok) {
    return {
      ok: false,
      errors: [
        ...errors,
        ...pageCheck.errors.map((e) => ({
          code: "invalid_page",
          path: e.path,
          message: e.message,
        })),
      ],
    };
  }
  const manifestCheck = validateComponentManifest(manifest);
  if (!manifestCheck.ok) {
    return {
      ok: false,
      errors: [
        ...errors,
        ...manifestCheck.errors.map((e) => ({
          code: "invalid_manifest",
          path: e.path,
          message: e.message,
        })),
      ],
    };
  }

  // Fail closed on page-level themeOverride
  const themeOverrideKeys = pageCheck.value.themeOverride
    ? Object.entries(pageCheck.value.themeOverride).filter(([, v]) => v !== undefined)
    : [];
  if (themeOverrideKeys.length > 0) {
    errors.push({
      code: "unsupported_os2_feature",
      path: "page.themeOverride",
      message:
        "Static Shopify OS 2.0 JSON templates cannot enforce page.themeOverride; use App Proxy delivery instead.",
    });
  }

  const byType = new Map<string, ComponentManifestEntry>();
  for (const entry of manifestCheck.value.components) {
    byType.set(entry.componentType, entry);
  }
  const usageCounts = new Map<string, number>();
  const knownOfferSlots = options.offerSlotKeys ? new Set(options.offerSlotKeys) : undefined;

  const sections: Record<string, ShopifyOs2Section> = {};
  const order: string[] = [];

  for (let si = 0; si < pageCheck.value.sections.length; si += 1) {
    const sec = pageCheck.value.sections[si]!;
    const secPath = `page.sections[${si}]`;

    // Fail closed on CRO locks and dynamic/nested features that static OS 2.0 JSON cannot enforce
    if (sec.lock !== undefined && sec.lock.mode !== "unlocked") {
      errors.push({
        code: "unsupported_os2_feature",
        nodeId: sec.sectionId,
        path: `${secPath}.lock`,
        message: `Section "${sec.sectionId}" carries lock "${sec.lock.mode}" which static OS 2.0 JSON cannot enforce.`,
      });
    }
    if (sec.blocks !== undefined && sec.blocks.length > 0) {
      errors.push({
        code: "unsupported_os2_feature",
        nodeId: sec.sectionId,
        path: `${secPath}.blocks`,
        message: `Section "${sec.sectionId}" has nested child blocks which static OS 2.0 app-block host sections cannot represent.`,
      });
    }
    if (sec.showIf !== undefined) {
      errors.push({
        code: "unsupported_os2_feature",
        nodeId: sec.sectionId,
        path: `${secPath}.showIf`,
        message: `Section "${sec.sectionId}" has showIf targeting which static OS 2.0 JSON cannot enforce.`,
      });
    }
    if (sec.showOn !== undefined && sec.showOn !== "all") {
      errors.push({
        code: "unsupported_os2_feature",
        nodeId: sec.sectionId,
        path: `${secPath}.showOn`,
        message: `Section "${sec.sectionId}" has showOn="${sec.showOn}" which static OS 2.0 JSON cannot enforce.`,
      });
    }
    if (sec.experimentKey !== undefined) {
      errors.push({
        code: "unsupported_os2_feature",
        nodeId: sec.sectionId,
        path: `${secPath}.experimentKey`,
        message: `Section "${sec.sectionId}" has experimentKey which static OS 2.0 JSON cannot enforce.`,
      });
    }
    if (sec.variants !== undefined && sec.variants.length > 0) {
      errors.push({
        code: "unsupported_os2_feature",
        nodeId: sec.sectionId,
        path: `${secPath}.variants`,
        message: `Section "${sec.sectionId}" has experiment variants which static OS 2.0 JSON cannot enforce.`,
      });
    }
    if (sec.universalRef !== undefined) {
      errors.push({
        code: "unsupported_os2_feature",
        nodeId: sec.sectionId,
        path: `${secPath}.universalRef`,
        message: `Section "${sec.sectionId}" has universalRef which static OS 2.0 JSON cannot enforce.`,
      });
    }

    const entry = byType.get(sec.componentType);
    if (!entry) {
      errors.push({
        code: "unknown_component",
        nodeId: sec.sectionId,
        path: `${secPath}.componentType`,
        message: `Component "${sec.componentType}" is not registered in the manifest.`,
      });
      continue;
    }

    // Run fail-closed manifest conformance validation (propsSchema, format: "url", roles, slots, variants, tokens, maxPerPage)
    const nodeCheck = validateNodeAgainstManifestEntry(sec, entry, {
      path: secPath,
      usageCounts,
      ...(knownOfferSlots !== undefined ? { offerSlotKeys: knownOfferSlots } : {}),
    });
    if (!nodeCheck.ok) {
      for (const e of nodeCheck.errors) {
        errors.push({
          code: e.code,
          nodeId: sec.sectionId,
          path: e.path,
          message: e.message,
        });
      }
      continue;
    }

    // Refuse compiling "head" app-embed blocks into OS 2.0 template sections
    if (entry.rendererTarget.shopifyBlockTarget === "head") {
      errors.push({
        code: "unsupported_shopify_block_target",
        nodeId: sec.sectionId,
        path: `${secPath}.componentType`,
        message: `Component "${sec.componentType}" targets "head" (app embed) and cannot be compiled into an OS 2.0 template section.`,
      });
      continue;
    }

    const blockHandle = entry.rendererTarget.shopifyBlockHandle;
    if (!blockHandle || !SAFE_BLOCK_HANDLE_RE.test(blockHandle)) {
      errors.push({
        code: "missing_shopify_block_handle",
        nodeId: sec.sectionId,
        path: `${secPath}.componentType`,
        message: `Component "${sec.componentType}" does not define a valid rendererTarget.shopifyBlockHandle.`,
      });
      continue;
    }

    const appBlockUri = `shopify://apps/${options.appHandle}/blocks/${blockHandle}/${options.extensionUid}`;
    const appBlockSettings = serializeOs2SnakeCaseSettings(
      sec.sectionId,
      sec.props,
      sec.variant,
      sec.styleOverrides,
      options.settingsKeyMap,
      errors,
      options.allowLiquidSettings === true,
    );

    const appBlockKey = `${sec.sectionId}_app`;
    const hostSection: ShopifyOs2Section = {
      type: "apps",
      settings: {
        include_margins: options.includeMargins ?? true,
      },
      blocks: {
        [appBlockKey]: {
          type: appBlockUri,
          settings: appBlockSettings,
        },
      },
      block_order: [appBlockKey],
    };

    sections[sec.sectionId] = hostSection;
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
  readonly mdxBody?: readonly ArchwayMdxVBlock[];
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
  readonly urlPolicy?: UrlValidationPolicy;
  readonly offerSlotKeys?: readonly string[];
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

function resolveAppProxyRendererTarget(
  target: ComponentManifestEntry["rendererTarget"],
): string | undefined {
  if (target.shopifyBlockTarget === "head") {
    return target.shopifySectionType ?? target.reactExportName;
  }
  return target.shopifySectionType ?? target.shopifyBlockHandle ?? target.reactExportName;
}

/**
 * Non-throwing compiler for zero-`write_themes` Shopify App Proxy / App Block payloads.
 * Runs fail-closed manifest conformance (`validateNodeAgainstManifestEntry`), preserves `mdxBody`,
 * inherits effective orthogonal parent locks onto child block signifiers, and omits `undefined`
 * `themeOverride` keys cleanly for `exactOptionalPropertyTypes`.
 */
export function compileShopifyAppProxyPayload(
  page: ArchwayPageDocumentV1,
  manifest: ArchwayComponentManifestV1,
  brandKit?: ArchwayBrandKitV1,
  options: CompileAppProxyOptions = {},
): ShopifyAppProxyCompileResult {
  const errors: CompilerError[] = [];

  const revision = options.revision ?? 0;
  if (!Number.isSafeInteger(revision) || revision < 0) {
    errors.push({
      code: "invalid_revision",
      path: "options.revision",
      message: "options.revision must be a non-negative safe integer.",
    });
  }

  const pageCheck = validatePageDocument(
    page,
    "page",
    options.urlPolicy !== undefined ? { urlPolicy: options.urlPolicy } : {},
  );
  if (!pageCheck.ok) {
    return {
      ok: false,
      errors: [
        ...errors,
        ...pageCheck.errors.map((e) => ({
          code: "invalid_page",
          path: e.path,
          message: e.message,
        })),
      ],
    };
  }

  const scopeSelector = options.scopeSelector ?? `[data-archway-page="${pageCheck.value.pageKey}"]`;
  if (!isSafeCssScopeSelector(scopeSelector)) {
    errors.push({
      code: "invalid_scope_selector",
      path: "options.scopeSelector",
      message: "options.scopeSelector must be a safe non-empty CSS selector.",
    });
  }

  const manifestCheck = validateComponentManifest(manifest);
  if (!manifestCheck.ok) {
    return {
      ok: false,
      errors: [
        ...errors,
        ...manifestCheck.errors.map((e) => ({
          code: "invalid_manifest",
          path: e.path,
          message: e.message,
        })),
      ],
    };
  }

  const effectiveBrandKit = brandKit ?? manifestCheck.value.brandKit;
  const bkCheck = validateBrandKit(effectiveBrandKit);
  if (!bkCheck.ok) {
    return {
      ok: false,
      errors: [
        ...errors,
        ...bkCheck.errors.map((e) => ({
          code: "invalid_brand_kit",
          path: e.path,
          message: e.message,
        })),
      ],
    };
  }

  // Strip undefined themeOverride entries before merging into brandKit colors.
  const mergedBrandKit: ArchwayBrandKitV1 = pageCheck.value.themeOverride
    ? {
        ...bkCheck.value,
        colors: {
          ...bkCheck.value.colors,
          ...omitUndefinedColorOverrides(pageCheck.value.themeOverride),
        },
      }
    : bkCheck.value;

  const byType = new Map<string, ComponentManifestEntry>();
  for (const entry of manifestCheck.value.components) {
    byType.set(entry.componentType, entry);
  }
  const usageCounts = new Map<string, number>();
  const totalBaseUsageCounts = new Map<string, number>();
  for (const sec of pageCheck.value.sections) {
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

  const compiledSections: CompiledAppProxySection[] = [];

  for (let si = 0; si < pageCheck.value.sections.length; si += 1) {
    const sec = pageCheck.value.sections[si]!;
    const secPath = `page.sections[${si}]`;
    const entry = byType.get(sec.componentType);
    if (!entry) {
      errors.push({
        code: "unknown_component",
        nodeId: sec.sectionId,
        path: `${secPath}.componentType`,
        message: `Component "${sec.componentType}" is not registered in the manifest.`,
      });
      continue;
    }

    // Fail-closed manifest conformance validation on section
    const secNodeCheck = validateNodeAgainstManifestEntry(sec, entry, {
      path: secPath,
      ...(options.urlPolicy !== undefined ? { urlPolicy: options.urlPolicy } : {}),
      usageCounts,
      ...(knownOfferSlots !== undefined ? { offerSlotKeys: knownOfferSlots } : {}),
      skipVariants: true,
    });
    if (!secNodeCheck.ok) {
      for (const e of secNodeCheck.errors) {
        errors.push({
          code: e.code,
          nodeId: sec.sectionId,
          path: e.path,
          message: e.message,
        });
      }
    }

    // Validate section experiment variants against manifest (roles, slots, inherited variant, styleOverrides, maxPerPage, offerSlotKey, propsSchema, and storefront renderer target)
    for (let vi = 0; vi < (sec.variants ?? []).length; vi += 1) {
      const variant = sec.variants![vi]!;
      const vPath = `${secPath}.variants[${vi}]`;
      const targetComp = variant.componentType ?? sec.componentType;
      const vEntry = byType.get(targetComp);
      if (!vEntry) {
        errors.push({
          code: "unknown_component",
          nodeId: sec.sectionId,
          path: `${vPath}.componentType`,
          message: `Variant component "${targetComp}" is not registered in the manifest.`,
        });
      } else {
        const mergedVariantProps: Record<string, unknown> = {
          ...sec.props,
          ...variant.propsPatch,
        };
        let variantUsageCounts: Map<string, number> | undefined;
        if (targetComp !== sec.componentType) {
          variantUsageCounts = new Map(totalBaseUsageCounts);
          const baseCount = variantUsageCounts.get(sec.componentType) ?? 0;
          if (baseCount > 0) {
            variantUsageCounts.set(sec.componentType, baseCount - 1);
          }
        }
        const vNodeCheck = validateNodeAgainstManifestEntry(
          { ...sec, componentType: targetComp, props: mergedVariantProps },
          vEntry,
          {
            path: vPath,
            slot: sec.slot,
            ...(options.urlPolicy !== undefined ? { urlPolicy: options.urlPolicy } : {}),
            ...(variantUsageCounts !== undefined ? { usageCounts: variantUsageCounts } : {}),
            ...(knownOfferSlots !== undefined ? { offerSlotKeys: knownOfferSlots } : {}),
            skipVariants: true,
          },
        );
        if (!vNodeCheck.ok) {
          for (const e of vNodeCheck.errors) {
            errors.push({
              code: e.code,
              nodeId: sec.sectionId,
              path: e.path,
              message: e.message,
            });
          }
        }

        const vRenderer = resolveAppProxyRendererTarget(vEntry.rendererTarget);
        if (!vRenderer) {
          errors.push({
            code: "missing_renderer_target",
            nodeId: sec.sectionId,
            path: `${vPath}.componentType`,
            message: `Variant component "${targetComp}" has no storefront renderer target.`,
          });
        }
      }
    }

    const rendererType = resolveAppProxyRendererTarget(entry.rendererTarget);
    if (!rendererType) {
      errors.push({
        code: "missing_renderer_target",
        nodeId: sec.sectionId,
        path: `${secPath}.componentType`,
        message: `Component "${sec.componentType}" has no storefront renderer target.`,
      });
      continue;
    }

    const compiledBlocks: CompiledAppProxyBlock[] = [];
    for (let bi = 0; bi < (sec.blocks ?? []).length; bi += 1) {
      const blk = sec.blocks![bi]!;
      const blkPath = `${secPath}.blocks[${bi}]`;
      const blkEntry = byType.get(blk.componentType);
      if (!blkEntry) {
        errors.push({
          code: "unknown_component",
          nodeId: blk.blockId,
          path: `${blkPath}.componentType`,
          message: `Block component "${blk.componentType}" is not registered in the manifest.`,
        });
        continue;
      }

      // Fail-closed manifest conformance validation on child block
      const blkNodeCheck = validateNodeAgainstManifestEntry(blk, blkEntry, {
        path: blkPath,
        ...(options.urlPolicy !== undefined ? { urlPolicy: options.urlPolicy } : {}),
        usageCounts,
        ...(knownOfferSlots !== undefined ? { offerSlotKeys: knownOfferSlots } : {}),
      });
      if (!blkNodeCheck.ok) {
        for (const e of blkNodeCheck.errors) {
          errors.push({
            code: e.code,
            nodeId: blk.blockId,
            path: e.path,
            message: e.message,
          });
        }
      }

      const blkRenderer = resolveAppProxyRendererTarget(blkEntry.rendererTarget);
      if (!blkRenderer) {
        errors.push({
          code: "missing_renderer_target",
          nodeId: blk.blockId,
          path: `${blkPath}.componentType`,
          message: `Block component "${blk.componentType}" has no storefront renderer target.`,
        });
        continue;
      }

      // Inherit effective orthogonal parent lock onto child block signifiers and preserve mdxBody
      const effectiveBlockLock = resolveEffectiveLock(sec.lock, blk.lock, blk.componentType);

      compiledBlocks.push({
        blockId: blk.blockId,
        role: blk.role,
        componentType: blk.componentType,
        rendererType: blkRenderer,
        ...(blk.variant !== undefined ? { variant: blk.variant } : {}),
        props: blk.props,
        ...(blk.mdxBody !== undefined ? { mdxBody: blk.mdxBody } : {}),
        showOn: blk.showOn ?? "all",
        ...(blk.showIf !== undefined ? { showIf: blk.showIf } : {}),
        ...(blk.offerSlotKey !== undefined ? { offerSlotKey: blk.offerSlotKey } : {}),
        ...(blk.universalRef !== undefined ? { universalRef: blk.universalRef } : {}),
        signifiers: pageBlockAttributes(blk, undefined, effectiveBlockLock),
      });
    }

    if (errors.length === 0) {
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

export const compileShopifyAppProxyPagePayload = compileShopifyAppProxyPayload;

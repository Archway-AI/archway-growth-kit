// Deterministic, immutable surgical AST patch engine (archway-ast-patch/1) and whole-document transition lock validators.
import {
  deepCloneJson,
  deepEqualJson,
  hasControlChar,
  hasOwn,
  inspectObjectSafety,
  isPlainObject,
  sha256CanonicalJson,
  sha256Text,
} from "./internal.ts";
import {
  AST_PATCH_SCHEMA_VERSION,
  DEFAULT_COPY_EDITABLE_PROPS,
  EDITORIAL_JSX_CONTAINER_COMPONENT_TYPES,
  EMAIL_DOCUMENT_SCHEMA_VERSION,
  PAGE_DOCUMENT_SCHEMA_VERSION,
  RAW_OR_CODE_COMPONENT_TYPES,
  SEMANTIC_ROLES,
  VARIANT_URL_PROP_KEY_RE,
  isPreWrappedJsxTag,
  isSafeComponentType,
  isSafeEmailNodeId,
  isSafeKeySlug,
  isSafeRefId,
  isVisualStylePropKey,
  validateEmailBlock,
  validateEmailBlockColumn,
  validateEmailBlockStyle,
  validateEmailDocument,
  validateEmailSection,
  validateEmailSectionLayout,
  validateMdxVBlock,
  validatePageBlock,
  validatePageDocument,
  validatePageSection,
  validateShowIfPredicate,
  validateStyleOverrides,
  type ArchwayBrandKitV1,
  type ArchwayDocumentV1,
  type ArchwayEmailBlock,
  type ArchwayEmailDocumentV1,
  type ArchwayEmailSection,
  type ArchwayMdxInline,
  type ArchwayMdxVBlock,
  type ArchwayPageBlock,
  type ArchwayPageDocumentV1,
  type ArchwayPageSection,
  type EmailBlockStyle,
  type EmailBlockType,
  type EmailSectionLayout,
  type NodeLockMode,
  type NodeLockPolicy,
  type PageSectionVariant,
  type SemanticRole,
  type ShowIfPredicate,
  type UrlValidationPolicy,
  type ValidationIssue,
  type ValidationResult,
} from "./schema.ts";

export { AST_PATCH_SCHEMA_VERSION } from "./schema.ts";

export const STORE_REVISION_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/;

export function isSafeStoreRevision(value: unknown): value is string {
  return typeof value === "string" && STORE_REVISION_PATTERN.test(value);
}

export type AstPatchOp =
  | {
      readonly op: "insert_section";
      readonly afterSectionId?: string | null;
      readonly afterRole?: SemanticRole;
      readonly section: ArchwayPageSection | ArchwayEmailSection;
    }
  | {
      readonly op: "update_section";
      readonly sectionId: string;
      readonly propsPatch?: Readonly<Record<string, unknown>>;
      readonly variant?: string;
      readonly styleOverrides?: Readonly<Record<string, unknown>> | null;
      readonly layout?: EmailSectionLayout | null;
      readonly showIf?: ShowIfPredicate | null;
    }
  | {
      readonly op: "swap_component";
      readonly targetId: string;
      readonly componentType: string;
      readonly variant?: string;
      readonly props: Readonly<Record<string, unknown>>;
    }
  | {
      readonly op: "move_section";
      readonly sectionId: string;
      readonly toIndex?: number;
      readonly afterSectionId?: string | null;
    }
  | {
      readonly op: "delete_node";
      readonly targetId: string;
    }
  | {
      readonly op: "insert_block";
      readonly sectionId: string;
      readonly afterBlockId?: string | null;
      readonly block: ArchwayPageBlock | ArchwayEmailBlock;
    }
  | {
      readonly op: "update_block";
      readonly sectionId: string;
      readonly blockId: string;
      readonly propsPatch?: Readonly<Record<string, unknown>>;
      readonly variant?: string;
      readonly showIf?: ShowIfPredicate | null;
      readonly mdxBody?: readonly ArchwayMdxVBlock[];
      readonly style?: EmailBlockStyle | null;
      readonly column?: number | string | null;
    }
  | {
      readonly op: "bind_universal_ref";
      readonly targetId: string;
      readonly sharedId: string;
      readonly versionId: string;
    }
  | {
      readonly op: "detach_universal_ref";
      readonly targetId: string;
    }
  | {
      readonly op: "set_experiment_variant";
      readonly sectionId: string;
      readonly experimentKey: string;
      readonly variantKey: string;
      readonly propsPatch: Readonly<Record<string, unknown>>;
      readonly showIf?: ShowIfPredicate;
      readonly componentType?: string;
    };

export interface AstPatchRequest {
  readonly schemaVersion: typeof AST_PATCH_SCHEMA_VERSION;
  readonly expectedRevision?: number;
  readonly expectedStoreRevision?: string;
  readonly idempotencyKey?: string;
  readonly ops: readonly AstPatchOp[];
}

export interface SanitizedHtmlOutput {
  readonly cleanHtml: string;
  readonly sha256?: string;
}

export type HtmlSanitizerHook = (html: string) => SanitizedHtmlOutput;

export interface PinnedUniversalBlockEntry {
  readonly sharedId: string;
  readonly versionId: string;
  readonly block: ArchwayEmailBlock;
}

export interface ApplyAstPatchOptions {
  readonly currentRevision?: number;
  readonly currentStoreRevision?: string;
  readonly sanitizeHtml?: HtmlSanitizerHook;
  readonly pinnedUniversalBlocks?: readonly PinnedUniversalBlockEntry[];
  readonly urlPolicy?: UrlValidationPolicy;
}

export type AstPatchErrorCode =
  | "invalid_document"
  | "invalid_patch"
  | "revision_conflict"
  | "lock_violation"
  | "style_locked_node_moved"
  | "html_sanitizer_required"
  | "target_not_found"
  | "duplicate_id"
  | "empty_sections"
  | "empty_blocks"
  | "forbidden_key"
  | "unsupported_for_document_kind"
  | "invalid_op";

export interface AstPatchError {
  readonly code: AstPatchErrorCode;
  readonly opIndex?: number;
  readonly nodeId?: string;
  readonly lockMode?: NodeLockMode;
  readonly reason?: string;
  readonly path?: string;
  readonly message: string;
}

export interface AstPatchDiffEntry {
  readonly op: AstPatchOp["op"];
  readonly targetId: string;
  readonly path: string;
  readonly before: unknown;
  readonly after: unknown;
}

export type AstPatchResult<TDoc extends ArchwayDocumentV1 = ArchwayDocumentV1> =
  | {
      readonly ok: true;
      readonly document: TDoc;
      readonly nextRevision: number;
      readonly diff: readonly AstPatchDiffEntry[];
      readonly contentSha256: string;
      readonly sanitizedUniversalBlocks?: readonly PinnedUniversalBlockEntry[];
    }
  | {
      readonly ok: false;
      readonly errors: readonly AstPatchError[];
    };

export type AstTransitionValidationResult =
  { readonly ok: true } | { readonly ok: false; readonly errors: readonly AstPatchError[] };

export interface ValidateEmailAstTransitionOptions {
  readonly prevMode?: "block_json" | "code_html";
  readonly nextMode?: "block_json" | "code_html";
}

export interface ValidatePageAstTransitionOptions {
  readonly prevBrandKit?: ArchwayBrandKitV1 | null;
  readonly brandKit?: ArchwayBrandKitV1 | null;
  readonly prevOfferBindings?: Readonly<Record<string, unknown>> | null;
  readonly offerBindings?: Readonly<Record<string, unknown>> | null;
  readonly urlPolicy?: UrlValidationPolicy;
}

const SEMANTIC_ROLE_SET: ReadonlySet<string> = new Set(SEMANTIC_ROLES);
const PATCH_REQUEST_KEYS: ReadonlySet<string> = new Set([
  "schemaVersion",
  "expectedRevision",
  "expectedStoreRevision",
  "idempotencyKey",
  "ops",
]);
const VALID_OP_NAMES: ReadonlySet<string> = new Set([
  "insert_section",
  "update_section",
  "swap_component",
  "move_section",
  "delete_node",
  "insert_block",
  "update_block",
  "bind_universal_ref",
  "detach_universal_ref",
  "set_experiment_variant",
]);

function checkAllowedKeys(
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  path: string,
  errors: ValidationIssue[],
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      errors.push({
        path: `${path}.${key}`,
        code: "unexpected_property",
        message: `Unexpected property "${key}".`,
      });
    }
  }
}

export function validateAstPatchRequest(
  input: unknown,
  path = "patch",
  options: { readonly urlPolicy?: UrlValidationPolicy } = {},
): ValidationResult<AstPatchRequest> {
  const safety = inspectObjectSafety(input, path);
  if (safety !== null) {
    return {
      ok: false,
      errors: [
        {
          path: safety.path,
          code: safety.kind,
          message: `Unsafe patch payload (${safety.kind}) at "${safety.path}".`,
        },
      ],
    };
  }
  if (!isPlainObject(input)) {
    return {
      ok: false,
      errors: [{ path, code: "invalid_type", message: "Patch request must be a plain object." }],
    };
  }

  const errors: ValidationIssue[] = [];
  checkAllowedKeys(input, PATCH_REQUEST_KEYS, path, errors);

  if (input["schemaVersion"] !== AST_PATCH_SCHEMA_VERSION) {
    errors.push({
      path: `${path}.schemaVersion`,
      code: "invalid_schema_version",
      message: `schemaVersion must equal "${AST_PATCH_SCHEMA_VERSION}".`,
    });
  }
  if (hasOwn(input, "expectedRevision") && input["expectedRevision"] !== undefined) {
    const rev = input["expectedRevision"];
    if (typeof rev !== "number" || !Number.isSafeInteger(rev) || rev < 0) {
      errors.push({
        path: `${path}.expectedRevision`,
        code: "invalid_type",
        message: "expectedRevision must be a non-negative safe integer.",
      });
    }
  }
  if (hasOwn(input, "expectedStoreRevision") && input["expectedStoreRevision"] !== undefined) {
    if (!isSafeStoreRevision(input["expectedStoreRevision"])) {
      errors.push({
        path: `${path}.expectedStoreRevision`,
        code: "invalid_identifier",
        message:
          "expectedStoreRevision must be a safe non-empty opaque revision string matching ^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$.",
      });
    }
  }
  if (hasOwn(input, "idempotencyKey") && input["idempotencyKey"] !== undefined) {
    const key = input["idempotencyKey"];
    if (
      typeof key !== "string" ||
      key.trim().length < 1 ||
      key.length > 128 ||
      hasControlChar(key)
    ) {
      errors.push({
        path: `${path}.idempotencyKey`,
        code: "invalid_identifier",
        message: "idempotencyKey must be a non-empty single-line string up to 128 chars.",
      });
    }
  }

  const urlPolicy = options.urlPolicy ?? "strict";
  const ops = input["ops"];
  if (!Array.isArray(ops) || ops.length === 0 || ops.length > 100) {
    errors.push({
      path: `${path}.ops`,
      code: "invalid_type",
      message: "ops must be a non-empty array of at most 100 patch operations.",
    });
  } else {
    for (let i = 0; i < ops.length; i += 1) {
      const op = ops[i];
      const opPath = `${path}.ops[${i}]`;
      if (!isPlainObject(op) || typeof op["op"] !== "string" || !VALID_OP_NAMES.has(op["op"])) {
        errors.push({
          path: opPath,
          code: "invalid_op",
          message: "Each patch op must be an object with a supported op discriminator.",
        });
        continue;
      }

      switch (op["op"]) {
        case "insert_section": {
          checkAllowedKeys(
            op,
            new Set(["op", "afterSectionId", "afterRole", "section"]),
            opPath,
            errors,
          );
          if (
            hasOwn(op, "afterSectionId") &&
            op["afterSectionId"] !== undefined &&
            op["afterSectionId"] !== null
          ) {
            if (!isSafeEmailNodeId(op["afterSectionId"])) {
              errors.push({
                path: `${opPath}.afterSectionId`,
                code: "invalid_node_id",
                message: "afterSectionId must be a valid section ID or null.",
              });
            }
          }
          if (hasOwn(op, "afterRole") && op["afterRole"] !== undefined) {
            if (typeof op["afterRole"] !== "string" || !SEMANTIC_ROLE_SET.has(op["afterRole"])) {
              errors.push({
                path: `${opPath}.afterRole`,
                code: "invalid_enum",
                message: "afterRole must be a valid semantic role.",
              });
            }
          }
          if (
            hasOwn(op, "afterSectionId") &&
            op["afterSectionId"] !== undefined &&
            hasOwn(op, "afterRole") &&
            op["afterRole"] !== undefined
          ) {
            errors.push({
              path: opPath,
              code: "ambiguous_anchor",
              message: "insert_section cannot specify both afterSectionId and afterRole.",
            });
          }
          if (!isPlainObject(op["section"])) {
            errors.push({
              path: `${opPath}.section`,
              code: "invalid_type",
              message: "insert_section.section must be a plain object.",
            });
          }
          break;
        }
        case "update_section": {
          checkAllowedKeys(
            op,
            new Set([
              "op",
              "sectionId",
              "propsPatch",
              "variant",
              "styleOverrides",
              "layout",
              "showIf",
            ]),
            opPath,
            errors,
          );
          if (!isSafeEmailNodeId(op["sectionId"])) {
            errors.push({
              path: `${opPath}.sectionId`,
              code: "invalid_node_id",
              message: "Invalid sectionId.",
            });
          }
          if (
            hasOwn(op, "propsPatch") &&
            op["propsPatch"] !== undefined &&
            !isPlainObject(op["propsPatch"])
          ) {
            errors.push({
              path: `${opPath}.propsPatch`,
              code: "invalid_type",
              message: "propsPatch must be an object.",
            });
          }
          if (
            hasOwn(op, "variant") &&
            op["variant"] !== undefined &&
            !isSafeKeySlug(op["variant"])
          ) {
            errors.push({
              path: `${opPath}.variant`,
              code: "invalid_identifier",
              message: "Invalid variant key.",
            });
          }
          if (
            hasOwn(op, "styleOverrides") &&
            op["styleOverrides"] !== undefined &&
            op["styleOverrides"] !== null
          ) {
            const res = validateStyleOverrides(op["styleOverrides"], `${opPath}.styleOverrides`);
            if (!res.ok) errors.push(...res.errors);
          }
          if (hasOwn(op, "layout") && op["layout"] !== undefined && op["layout"] !== null) {
            const res = validateEmailSectionLayout(op["layout"], `${opPath}.layout`);
            if (!res.ok) errors.push(...res.errors);
          }
          if (hasOwn(op, "showIf") && op["showIf"] !== undefined && op["showIf"] !== null) {
            const res = validateShowIfPredicate(op["showIf"], `${opPath}.showIf`);
            if (!res.ok) errors.push(...res.errors);
          }
          break;
        }
        case "swap_component": {
          checkAllowedKeys(
            op,
            new Set(["op", "targetId", "componentType", "variant", "props"]),
            opPath,
            errors,
          );
          if (!isSafeEmailNodeId(op["targetId"])) {
            errors.push({
              path: `${opPath}.targetId`,
              code: "invalid_node_id",
              message: "Invalid targetId.",
            });
          }
          if (!isSafeComponentType(op["componentType"])) {
            errors.push({
              path: `${opPath}.componentType`,
              code: "invalid_component_type",
              message: "Invalid componentType.",
            });
          }
          if (
            hasOwn(op, "variant") &&
            op["variant"] !== undefined &&
            !isSafeKeySlug(op["variant"])
          ) {
            errors.push({
              path: `${opPath}.variant`,
              code: "invalid_identifier",
              message: "Invalid variant key.",
            });
          }
          if (!isPlainObject(op["props"])) {
            errors.push({
              path: `${opPath}.props`,
              code: "invalid_type",
              message: "props must be a plain object.",
            });
          }
          break;
        }
        case "move_section": {
          checkAllowedKeys(
            op,
            new Set(["op", "sectionId", "toIndex", "afterSectionId"]),
            opPath,
            errors,
          );
          if (!isSafeEmailNodeId(op["sectionId"])) {
            errors.push({
              path: `${opPath}.sectionId`,
              code: "invalid_node_id",
              message: "Invalid sectionId.",
            });
          }
          const hasToIndex = hasOwn(op, "toIndex") && op["toIndex"] !== undefined;
          const hasAfter = hasOwn(op, "afterSectionId") && op["afterSectionId"] !== undefined;
          if (hasToIndex && hasAfter) {
            errors.push({
              path: opPath,
              code: "ambiguous_anchor",
              message: "move_section cannot specify both toIndex and afterSectionId.",
            });
          } else if (!hasToIndex && !hasAfter) {
            errors.push({
              path: opPath,
              code: "missing_anchor",
              message: "move_section must specify either toIndex or afterSectionId.",
            });
          }
          if (hasToIndex) {
            const idx = op["toIndex"];
            if (typeof idx !== "number" || !Number.isSafeInteger(idx) || idx < 0) {
              errors.push({
                path: `${opPath}.toIndex`,
                code: "out_of_range",
                message: "toIndex must be an integer >= 0.",
              });
            }
          }
          if (
            hasAfter &&
            op["afterSectionId"] !== null &&
            !isSafeEmailNodeId(op["afterSectionId"])
          ) {
            errors.push({
              path: `${opPath}.afterSectionId`,
              code: "invalid_node_id",
              message: "afterSectionId must be a valid section ID or null.",
            });
          }
          break;
        }
        case "delete_node": {
          checkAllowedKeys(op, new Set(["op", "targetId"]), opPath, errors);
          if (!isSafeEmailNodeId(op["targetId"])) {
            errors.push({
              path: `${opPath}.targetId`,
              code: "invalid_node_id",
              message: "Invalid targetId.",
            });
          }
          break;
        }
        case "insert_block": {
          checkAllowedKeys(
            op,
            new Set(["op", "sectionId", "afterBlockId", "block"]),
            opPath,
            errors,
          );
          if (!isSafeEmailNodeId(op["sectionId"])) {
            errors.push({
              path: `${opPath}.sectionId`,
              code: "invalid_node_id",
              message: "Invalid sectionId.",
            });
          }
          if (
            hasOwn(op, "afterBlockId") &&
            op["afterBlockId"] !== undefined &&
            op["afterBlockId"] !== null
          ) {
            if (!isSafeEmailNodeId(op["afterBlockId"])) {
              errors.push({
                path: `${opPath}.afterBlockId`,
                code: "invalid_node_id",
                message: "afterBlockId must be a valid block ID or null.",
              });
            }
          }
          if (!isPlainObject(op["block"])) {
            errors.push({
              path: `${opPath}.block`,
              code: "invalid_type",
              message: "block must be a plain object.",
            });
          }
          break;
        }
        case "update_block": {
          checkAllowedKeys(
            op,
            new Set([
              "op",
              "sectionId",
              "blockId",
              "propsPatch",
              "variant",
              "showIf",
              "mdxBody",
              "style",
              "column",
            ]),
            opPath,
            errors,
          );
          if (!isSafeEmailNodeId(op["sectionId"])) {
            errors.push({
              path: `${opPath}.sectionId`,
              code: "invalid_node_id",
              message: "Invalid sectionId.",
            });
          }
          if (!isSafeEmailNodeId(op["blockId"])) {
            errors.push({
              path: `${opPath}.blockId`,
              code: "invalid_node_id",
              message: "Invalid blockId.",
            });
          }
          if (
            hasOwn(op, "propsPatch") &&
            op["propsPatch"] !== undefined &&
            !isPlainObject(op["propsPatch"])
          ) {
            errors.push({
              path: `${opPath}.propsPatch`,
              code: "invalid_type",
              message: "propsPatch must be an object.",
            });
          }
          if (
            hasOwn(op, "variant") &&
            op["variant"] !== undefined &&
            !isSafeKeySlug(op["variant"])
          ) {
            errors.push({
              path: `${opPath}.variant`,
              code: "invalid_identifier",
              message: "Invalid variant key.",
            });
          }
          if (hasOwn(op, "showIf") && op["showIf"] !== undefined && op["showIf"] !== null) {
            const res = validateShowIfPredicate(op["showIf"], `${opPath}.showIf`);
            if (!res.ok) errors.push(...res.errors);
          }
          if (hasOwn(op, "mdxBody") && op["mdxBody"] !== undefined) {
            const body = op["mdxBody"];
            if (!Array.isArray(body)) {
              errors.push({
                path: `${opPath}.mdxBody`,
                code: "invalid_type",
                message: "mdxBody must be an array.",
              });
            } else {
              for (let mi = 0; mi < body.length; mi += 1) {
                validateMdxVBlock(body[mi], `${opPath}.mdxBody[${mi}]`, errors, urlPolicy);
              }
            }
          }
          if (hasOwn(op, "style") && op["style"] !== undefined && op["style"] !== null) {
            const res = validateEmailBlockStyle(op["style"], `${opPath}.style`);
            if (!res.ok) errors.push(...res.errors);
          }
          if (hasOwn(op, "column") && op["column"] !== undefined && op["column"] !== null) {
            const res = validateEmailBlockColumn(op["column"], `${opPath}.column`);
            if (!res.ok) errors.push(...res.errors);
          }
          break;
        }
        case "bind_universal_ref": {
          checkAllowedKeys(
            op,
            new Set(["op", "targetId", "sharedId", "versionId"]),
            opPath,
            errors,
          );
          if (!isSafeEmailNodeId(op["targetId"])) {
            errors.push({
              path: `${opPath}.targetId`,
              code: "invalid_node_id",
              message: "Invalid targetId.",
            });
          }
          if (!isSafeRefId(op["sharedId"])) {
            errors.push({
              path: `${opPath}.sharedId`,
              code: "invalid_identifier",
              message: "Invalid sharedId.",
            });
          }
          if (!isSafeRefId(op["versionId"])) {
            errors.push({
              path: `${opPath}.versionId`,
              code: "invalid_identifier",
              message: "Invalid versionId.",
            });
          }
          break;
        }
        case "detach_universal_ref": {
          checkAllowedKeys(op, new Set(["op", "targetId"]), opPath, errors);
          if (!isSafeEmailNodeId(op["targetId"])) {
            errors.push({
              path: `${opPath}.targetId`,
              code: "invalid_node_id",
              message: "Invalid targetId.",
            });
          }
          break;
        }
        case "set_experiment_variant": {
          checkAllowedKeys(
            op,
            new Set([
              "op",
              "sectionId",
              "experimentKey",
              "variantKey",
              "propsPatch",
              "showIf",
              "componentType",
            ]),
            opPath,
            errors,
          );
          if (!isSafeEmailNodeId(op["sectionId"])) {
            errors.push({
              path: `${opPath}.sectionId`,
              code: "invalid_node_id",
              message: "Invalid sectionId.",
            });
          }
          if (!isSafeKeySlug(op["experimentKey"])) {
            errors.push({
              path: `${opPath}.experimentKey`,
              code: "invalid_identifier",
              message: "Invalid experimentKey.",
            });
          }
          if (!isSafeKeySlug(op["variantKey"])) {
            errors.push({
              path: `${opPath}.variantKey`,
              code: "invalid_identifier",
              message: "Invalid variantKey.",
            });
          }
          if (!isPlainObject(op["propsPatch"])) {
            errors.push({
              path: `${opPath}.propsPatch`,
              code: "invalid_type",
              message: "propsPatch must be an object.",
            });
          }
          if (hasOwn(op, "showIf") && op["showIf"] !== undefined) {
            const res = validateShowIfPredicate(op["showIf"], `${opPath}.showIf`);
            if (!res.ok) errors.push(...res.errors);
          }
          if (
            hasOwn(op, "componentType") &&
            op["componentType"] !== undefined &&
            !isSafeComponentType(op["componentType"])
          ) {
            errors.push({
              path: `${opPath}.componentType`,
              code: "invalid_component_type",
              message: "Invalid componentType.",
            });
          }
          break;
        }
      }
    }
  }

  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, value: input as unknown as AstPatchRequest };
}

// --- Orthogonal Lock Enforcement & Policy Tables ---

const DEFAULT_COPY_ALLOWLIST: ReadonlySet<string> = new Set(DEFAULT_COPY_EDITABLE_PROPS);
const RAW_OR_CODE_COMPONENT_SET: ReadonlySet<string> = new Set(RAW_OR_CODE_COMPONENT_TYPES);
const EDITORIAL_JSX_CONTAINER_COMPONENT_SET: ReadonlySet<string> = new Set(
  EDITORIAL_JSX_CONTAINER_COMPONENT_TYPES,
);

export const EMAIL_STYLE_LOCKED_BLOCKED_KEYS: ReadonlySet<string> = new Set([
  "html",
  "rawHtml",
  "variant",
  "bold",
  "italic",
  "underline",
  "columns",
  "column",
  "renderMode",
  "style",
  "layout",
  "backgroundColor",
  "surfaceColor",
  "textColor",
  "accentColor",
  "borderColor",
  "color",
  "fontFamily",
  "headingFontFamily",
  "fontSize",
  "fontWeight",
  "padding",
  "margin",
  "borderRadius",
  "border",
  "align",
  "textAlign",
  "width",
  "height",
]);

export const EMAIL_STYLE_LOCKED_CONTENT_ALLOWLIST: Readonly<
  Record<EmailBlockType, ReadonlySet<string>>
> = {
  text: new Set([
    "text",
    "body",
    "heading",
    "subheading",
    "title",
    "headline",
    "subheadline",
    "markdown",
    "paragraphs",
    "label",
    "caption",
    "footerText",
  ]),
  image: new Set([
    "src",
    "imageUrl",
    "alt",
    "title",
    "caption",
    "href",
    "link",
    "linkUrl",
    "url",
    "decorative",
  ]),
  split: new Set([
    "headline",
    "subheadline",
    "heading",
    "subheading",
    "title",
    "body",
    "text",
    "imageUrl",
    "src",
    "alt",
    "imageAlt",
    "ctaLabel",
    "ctaHref",
    "label",
    "href",
    "link",
    "caption",
    "badge",
  ]),
  button: new Set([
    "label",
    "text",
    "ctaLabel",
    "href",
    "url",
    "link",
    "actionUrl",
    "ariaLabel",
    "title",
  ]),
  header_link_bar: new Set([
    "links",
    "logoUrl",
    "logoAlt",
    "alt",
    "title",
    "brandName",
    "tagline",
    "href",
  ]),
  divider: new Set(["label", "ariaLabel"]),
  spacer: new Set(["ariaLabel"]),
  columns: new Set(["heading", "title", "items", "cells", "caption"]),
  social: new Set(["heading", "title", "links", "items", "profiles", "label"]),
  product: new Set([
    "heading",
    "title",
    "subtitle",
    "description",
    "body",
    "ctaLabel",
    "label",
    "href",
    "url",
    "imageUrl",
    "src",
    "alt",
    "price",
    "compareAtPrice",
    "productId",
    "productHandle",
    "products",
    "items",
    "badge",
  ]),
  product_feed: new Set([
    "heading",
    "title",
    "subtitle",
    "feedId",
    "feedKey",
    "collectionHandle",
    "ctaLabel",
    "label",
    "emptyFallback",
    "maxItems",
    "items",
  ]),
  coupon: new Set([
    "code",
    "headline",
    "heading",
    "title",
    "description",
    "body",
    "text",
    "disclaimer",
    "expiresAt",
    "ctaLabel",
    "ctaHref",
    "label",
    "href",
    "badge",
  ]),
  dynamic_coupon: new Set([
    "couponRuleId",
    "couponCodeKey",
    "prefix",
    "headline",
    "heading",
    "title",
    "description",
    "body",
    "text",
    "disclaimer",
    "ctaLabel",
    "ctaHref",
    "label",
    "href",
    "badge",
  ]),
  review_quote: new Set([
    "quote",
    "body",
    "text",
    "author",
    "authorTitle",
    "source",
    "rating",
    "heading",
    "title",
    "badge",
    "verifiedLabel",
  ]),
  video_thumbnail: new Set([
    "thumbnailUrl",
    "imageUrl",
    "src",
    "alt",
    "videoUrl",
    "href",
    "url",
    "title",
    "caption",
    "playLabel",
    "decorative",
  ]),
  table: new Set(["heading", "title", "caption", "headers", "rows", "summary"]),
  universal_ref: new Set(["label", "title", "fallbackText"]),
  html: new Set(),
};

function isProtectedLock(lock: NodeLockPolicy | undefined): lock is NodeLockPolicy {
  return lock !== undefined && lock.mode !== "unlocked";
}

function isHardLock(lock: NodeLockPolicy | undefined): lock is NodeLockPolicy {
  return lock !== undefined && (lock.mode === "locked" || lock.mode === "copy_only");
}

function makeLockError(
  nodeId: string,
  lock: NodeLockPolicy,
  detail: string,
  extra: {
    readonly opIndex?: number;
    readonly path?: string;
    readonly code?: AstPatchErrorCode;
  } = {},
): AstPatchError {
  return {
    code: extra.code ?? "lock_violation",
    ...(extra.opIndex !== undefined ? { opIndex: extra.opIndex } : {}),
    nodeId,
    lockMode: lock.mode,
    ...(lock.reason !== undefined ? { reason: lock.reason } : {}),
    ...(extra.path !== undefined ? { path: extra.path } : {}),
    message: `Node "${nodeId}" is "${lock.mode}": ${detail}${lock.reason ? ` (${lock.reason})` : ""}`,
  };
}

function allowedCopyKeys(lock: NodeLockPolicy): ReadonlySet<string> {
  if (lock.editableProps !== undefined) {
    return new Set(lock.editableProps);
  }
  return DEFAULT_COPY_ALLOWLIST;
}

function hasRawOrCodeMdxItem(body: readonly ArchwayMdxVBlock[] | undefined): boolean {
  return (body ?? []).some((b) => b.kind === "code" || b.kind === "rawMdx");
}

function allowedCopyKeysForTransition(
  lock: NodeLockPolicy,
  options: {
    readonly componentType?: string;
    readonly emailBlockType?: EmailBlockType;
    readonly hasRawOrCodeMdx?: boolean;
  } = {},
): ReadonlySet<string> {
  if (lock.editableProps !== undefined) {
    return new Set(lock.editableProps);
  }
  if (
    options.emailBlockType === "html" ||
    isRawOrCodeOrJsxContainerComponent(options.componentType)
  ) {
    return new Set();
  }
  if (options.hasRawOrCodeMdx) {
    return new Set([...DEFAULT_COPY_ALLOWLIST].filter((k) => k !== "text"));
  }
  return DEFAULT_COPY_ALLOWLIST;
}

function isRawOrCodeOrJsxContainerComponent(componentType: string | undefined): boolean {
  if (componentType === undefined) return false;
  return (
    RAW_OR_CODE_COMPONENT_SET.has(componentType) ||
    EDITORIAL_JSX_CONTAINER_COMPONENT_SET.has(componentType)
  );
}

function valueHasPreWrappedJsx(value: unknown, depth = 0): boolean {
  if (depth > 12 || value === null || value === undefined) return false;
  if (typeof value === "string") return isPreWrappedJsxTag(value);
  if (Array.isArray(value)) {
    let joinedInline = "";
    let hasInline = false;
    for (const item of value) {
      if (isPlainObject(item) && typeof item["text"] === "string") {
        hasInline = true;
        joinedInline += item["text"];
      }
      if (valueHasPreWrappedJsx(item, depth + 1)) return true;
    }
    if (hasInline && value.length > 1 && isPreWrappedJsxTag(joinedInline)) return true;
    return false;
  }
  if (isPlainObject(value)) {
    for (const v of Object.values(value)) {
      if (valueHasPreWrappedJsx(v, depth + 1)) return true;
    }
  }
  return false;
}

function mdxBodyHasPreWrappedJsx(mdxBody: unknown): boolean {
  if (!Array.isArray(mdxBody)) return false;
  for (const vb of mdxBody) {
    if (!isPlainObject(vb)) continue;
    if (typeof vb["text"] === "string" && isPreWrappedJsxTag(vb["text"])) return true;
    if (typeof vb["title"] === "string" && isPreWrappedJsxTag(vb["title"])) return true;
    if (typeof vb["caption"] === "string" && isPreWrappedJsxTag(vb["caption"])) return true;
    if (Array.isArray(vb["inline"]) && valueHasPreWrappedJsx(vb["inline"], 1)) return true;
  }
  return false;
}

function nodeHasPreWrappedJsxContent(node: Record<string, unknown>): boolean {
  const props = isPlainObject(node["props"]) ? node["props"] : undefined;
  if (props) {
    for (const k of ["text", "body", "raw", "mdx"] as const) {
      if (valueHasPreWrappedJsx(props[k])) return true;
    }
  }
  if (mdxBodyHasPreWrappedJsx(node["mdxBody"])) {
    return true;
  }
  return false;
}

function patchHasPreWrappedJsxContent(propsPatch: Readonly<Record<string, unknown>>): boolean {
  for (const val of Object.values(propsPatch)) {
    if (valueHasPreWrappedJsx(val)) return true;
  }
  return false;
}

const NESTED_DEPTH_LIMIT_SENTINEL = "__nested_depth_limit_exceeded__";

const COPY_ONLY_NESTED_BLOCKED_KEYS: ReadonlySet<string> = new Set([
  "href",
  "url",
  "link",
  "linkUrl",
  "actionUrl",
  "ctaHref",
  "src",
  "image",
  "imageUrl",
  "mediaUrl",
  "thumbnailUrl",
  "logoUrl",
  "heroImage",
  "offerSlotKey",
  "productId",
  "productHandle",
  "variantId",
  "price",
  "compareAtPrice",
  "sku",
  "discountCode",
  "couponCode",
  "couponCodeKey",
  "couponRuleId",
  "calloutType",
  "ordered",
]);

function collectChangedNestedKeys(
  prevVal: unknown,
  nextVal: unknown,
  out: Set<string>,
  depth = 0,
): void {
  if (deepEqualJson(prevVal, nextVal)) return;
  if (depth > 16) {
    out.add(NESTED_DEPTH_LIMIT_SENTINEL);
    return;
  }

  // When a container switches between object and array, walk both sides so removed keys are never hidden.
  if (
    prevVal !== null &&
    typeof prevVal === "object" &&
    nextVal !== null &&
    typeof nextVal === "object" &&
    Array.isArray(prevVal) !== Array.isArray(nextVal)
  ) {
    collectChangedNestedKeys(prevVal, undefined, out, depth + 1);
    collectChangedNestedKeys(undefined, nextVal, out, depth + 1);
    return;
  }

  if (isPlainObject(nextVal)) {
    const prevObj = isPlainObject(prevVal) ? prevVal : undefined;
    const keys = new Set<string>([...Object.keys(prevObj ?? {}), ...Object.keys(nextVal)]);
    for (const k of keys) {
      const a = prevObj?.[k];
      const b = nextVal[k];
      if (a === undefined && b === undefined) continue;
      if (!deepEqualJson(a, b)) {
        out.add(k);
        collectChangedNestedKeys(a, b, out, depth + 1);
      }
    }
    return;
  }

  if (Array.isArray(nextVal)) {
    const prevArr = Array.isArray(prevVal) ? prevVal : [];
    const maxLen = Math.max(prevArr.length, nextVal.length);
    for (let i = 0; i < maxLen; i += 1) {
      collectChangedNestedKeys(prevArr[i], nextVal[i], out, depth + 1);
    }
    return;
  }

  // If a container object/array was removed or replaced by a primitive, inspect previous keys too.
  if (isPlainObject(prevVal)) {
    for (const [k, a] of Object.entries(prevVal)) {
      if (a === undefined) continue;
      out.add(k);
      collectChangedNestedKeys(a, undefined, out, depth + 1);
    }
    return;
  }

  if (Array.isArray(prevVal)) {
    for (let i = 0; i < prevVal.length; i += 1) {
      collectChangedNestedKeys(prevVal[i], undefined, out, depth + 1);
    }
  }
}

function checkSingleLockOnPageProps(
  nodeId: string,
  lock: NodeLockPolicy,
  changedKeys: readonly string[],
  context: {
    readonly opIndex?: number;
    readonly path?: string;
    readonly componentType?: string;
    readonly existingNode?: Record<string, unknown>;
    readonly prevProps?: Readonly<Record<string, unknown>>;
    readonly incomingProps?: Readonly<Record<string, unknown>>;
  },
): AstPatchError | null {
  const meta = {
    ...(context.opIndex !== undefined ? { opIndex: context.opIndex } : {}),
    ...(context.path !== undefined ? { path: context.path } : {}),
  };

  if (lock.mode === "unlocked") return null;
  if (lock.mode === "locked") {
    return makeLockError(nodeId, lock, "all mutations are blocked", meta);
  }

  const isCodeBlock = context.componentType === "archway.mdx_code@1";
  const isRawOrCode = isRawOrCodeOrJsxContainerComponent(context.componentType);
  const existingPreWrapped =
    isRawOrCode && !isCodeBlock && context.existingNode
      ? nodeHasPreWrappedJsxContent(context.existingNode)
      : false;
  const incomingPreWrapped =
    isRawOrCode && !isCodeBlock && context.incomingProps
      ? patchHasPreWrappedJsxContent(context.incomingProps)
      : false;

  if (lock.mode === "copy_only") {
    if (isRawOrCode) {
      // Raw/code/JSX-container blocks fail closed under copy_only unless editableProps explicitly lists "text".
      const explicitAllow = lock.editableProps;
      if (!explicitAllow || !explicitAllow.includes("text")) {
        return makeLockError(
          nodeId,
          lock,
          `raw/code/JSX component "${context.componentType}" is fail-closed under copy_only unless editableProps explicitly lists "text"`,
          meta,
        );
      }
      if (existingPreWrapped || incomingPreWrapped) {
        return makeLockError(
          nodeId,
          lock,
          `pre-wrapped JSX container rewrites are blocked under copy_only`,
          meta,
        );
      }
      for (const key of changedKeys) {
        if (key !== "text") {
          return makeLockError(
            nodeId,
            lock,
            `property "${key}" is not allowed on raw/code component "${context.componentType}" under copy_only`,
            meta,
          );
        }
        if (
          context.incomingProps !== undefined &&
          hasOwn(context.incomingProps as Record<string, unknown>, "text") &&
          context.incomingProps["text"] !== undefined &&
          typeof context.incomingProps["text"] !== "string"
        ) {
          return makeLockError(
            nodeId,
            lock,
            `property "text" on raw/code component "${context.componentType}" must remain a string under copy_only`,
            meta,
          );
        }
      }
      return null;
    }

    const allow = allowedCopyKeys(lock);
    const prevPropsForCopy =
      context.prevProps ??
      (context.existingNode && isPlainObject(context.existingNode["props"])
        ? (context.existingNode["props"] as Readonly<Record<string, unknown>>)
        : undefined);
    for (const key of changedKeys) {
      if (!allow.has(key)) {
        return makeLockError(
          nodeId,
          lock,
          `property "${key}" is not in editableProps allowlist`,
          meta,
        );
      }
      if (context.incomingProps !== undefined || prevPropsForCopy !== undefined) {
        const prevVal = prevPropsForCopy?.[key];
        const nextVal = context.incomingProps?.[key];
        if (typeof prevVal === "string" && nextVal !== undefined && typeof nextVal !== "string") {
          return makeLockError(
            nodeId,
            lock,
            `property "${key}" cannot change from string to non-string under copy_only`,
            meta,
          );
        }
        const explicitEditable = lock.editableProps;
        const nestedChanged = new Set<string>();
        collectChangedNestedKeys(prevVal, nextVal, nestedChanged);
        for (const nk of nestedChanged) {
          if (nk === NESTED_DEPTH_LIMIT_SENTINEL) {
            return makeLockError(
              nodeId,
              lock,
              `nested mutation inside "${key}" exceeds lock-inspection depth limit`,
              meta,
            );
          }
          if (nk === "html" || nk === "rawHtml") {
            return makeLockError(
              nodeId,
              lock,
              `nested property "${nk}" inside "${key}" is blocked under copy_only`,
              meta,
            );
          }
          const explicitNestedOk = Boolean(explicitEditable && explicitEditable.includes(nk));
          if (
            !explicitNestedOk &&
            (isVisualStylePropKey(nk) ||
              EMAIL_STYLE_LOCKED_BLOCKED_KEYS.has(nk) ||
              COPY_ONLY_NESTED_BLOCKED_KEYS.has(nk) ||
              VARIANT_URL_PROP_KEY_RE.test(nk) ||
              !DEFAULT_COPY_ALLOWLIST.has(nk))
          ) {
            return makeLockError(
              nodeId,
              lock,
              `nested restricted property "${nk}" inside "${key}" is blocked under copy_only`,
              meta,
            );
          }
        }
      }
    }
    return null;
  }

  // lock.mode === "style_locked"
  if (isRawOrCode && !isCodeBlock && changedKeys.length > 0) {
    return makeLockError(
      nodeId,
      lock,
      `raw MDX or JSX container component "${context.componentType}" cannot be edited under style_locked`,
      meta,
    );
  }
  if (existingPreWrapped || incomingPreWrapped) {
    return makeLockError(
      nodeId,
      lock,
      `pre-wrapped JSX container rewrites are blocked under style_locked`,
      meta,
    );
  }
  const prevProps =
    context.prevProps ??
    (context.existingNode && isPlainObject(context.existingNode["props"])
      ? (context.existingNode["props"] as Readonly<Record<string, unknown>>)
      : undefined);
  for (const key of changedKeys) {
    if (
      isVisualStylePropKey(key) ||
      EMAIL_STYLE_LOCKED_BLOCKED_KEYS.has(key) ||
      key === "calloutType" ||
      key === "ordered"
    ) {
      return makeLockError(
        nodeId,
        lock,
        `visual/style property "${key}" is blocked under style_locked`,
        meta,
      );
    }
    if (context.incomingProps !== undefined || prevProps !== undefined) {
      const nestedChanged = new Set<string>();
      collectChangedNestedKeys(prevProps?.[key], context.incomingProps?.[key], nestedChanged);
      for (const nk of nestedChanged) {
        if (nk === NESTED_DEPTH_LIMIT_SENTINEL) {
          return makeLockError(
            nodeId,
            lock,
            `nested mutation inside "${key}" exceeds lock-inspection depth limit`,
            meta,
          );
        }
        if (
          isVisualStylePropKey(nk) ||
          EMAIL_STYLE_LOCKED_BLOCKED_KEYS.has(nk) ||
          nk === "calloutType" ||
          nk === "ordered"
        ) {
          return makeLockError(
            nodeId,
            lock,
            `nested visual/style property "${nk}" inside "${key}" is blocked under style_locked`,
            meta,
          );
        }
      }
    }
  }
  return null;
}

function checkSingleLockOnEmailContent(
  nodeId: string,
  lock: NodeLockPolicy,
  blockType: EmailBlockType,
  changedKeys: readonly string[],
  meta: {
    readonly opIndex?: number;
    readonly path?: string;
    readonly prevContent?: Readonly<Record<string, unknown>>;
    readonly nextContent?: Readonly<Record<string, unknown>>;
  } = {},
): AstPatchError | null {
  if (lock.mode === "unlocked") return null;
  if (lock.mode === "locked") {
    return makeLockError(nodeId, lock, "all mutations are blocked", meta);
  }

  // Email raw HTML blocks are hard-blocked under BOTH copy_only and style_locked,
  // even if editableProps explicitly lists "html".
  if (blockType === "html" && changedKeys.length > 0) {
    return makeLockError(
      nodeId,
      lock,
      `raw email html blocks cannot be edited under "${lock.mode}"`,
      meta,
    );
  }

  if (lock.mode === "copy_only") {
    const allow = allowedCopyKeys(lock);
    for (const key of changedKeys) {
      if (key === "html" || key === "rawHtml" || !allow.has(key)) {
        return makeLockError(
          nodeId,
          lock,
          `property "${key}" is not allowed under copy_only`,
          meta,
        );
      }
      if (meta.prevContent !== undefined || meta.nextContent !== undefined) {
        const prevVal = meta.prevContent?.[key];
        const nextVal = meta.nextContent?.[key];
        if (typeof prevVal === "string" && nextVal !== undefined && typeof nextVal !== "string") {
          return makeLockError(
            nodeId,
            lock,
            `property "${key}" cannot change from string to non-string under copy_only`,
            meta,
          );
        }
        const explicitEditable = lock.editableProps;
        const nestedChanged = new Set<string>();
        collectChangedNestedKeys(prevVal, nextVal, nestedChanged);
        for (const nk of nestedChanged) {
          if (nk === NESTED_DEPTH_LIMIT_SENTINEL) {
            return makeLockError(
              nodeId,
              lock,
              `nested mutation inside "${key}" exceeds lock-inspection depth limit`,
              meta,
            );
          }
          if (nk === "html" || nk === "rawHtml") {
            return makeLockError(
              nodeId,
              lock,
              `nested property "${nk}" inside "${key}" is blocked under copy_only`,
              meta,
            );
          }
          const explicitNestedOk = Boolean(explicitEditable && explicitEditable.includes(nk));
          if (
            !explicitNestedOk &&
            (isVisualStylePropKey(nk) ||
              EMAIL_STYLE_LOCKED_BLOCKED_KEYS.has(nk) ||
              COPY_ONLY_NESTED_BLOCKED_KEYS.has(nk) ||
              VARIANT_URL_PROP_KEY_RE.test(nk) ||
              !DEFAULT_COPY_ALLOWLIST.has(nk))
          ) {
            return makeLockError(
              nodeId,
              lock,
              `nested restricted property "${nk}" inside "${key}" is blocked under copy_only`,
              meta,
            );
          }
        }
      }
    }
    return null;
  }

  // lock.mode === "style_locked": enforce per-block-type content allowlist & hard-blocked visual keys (top-level and nested).
  const typeAllow = EMAIL_STYLE_LOCKED_CONTENT_ALLOWLIST[blockType];
  for (const key of changedKeys) {
    if (
      EMAIL_STYLE_LOCKED_BLOCKED_KEYS.has(key) ||
      isVisualStylePropKey(key) ||
      !typeAllow.has(key)
    ) {
      return makeLockError(
        nodeId,
        lock,
        `email "${blockType}" content property "${key}" is not allowed under style_locked`,
        meta,
      );
    }
    if (meta.prevContent !== undefined || meta.nextContent !== undefined) {
      const nestedChanged = new Set<string>();
      collectChangedNestedKeys(meta.prevContent?.[key], meta.nextContent?.[key], nestedChanged);
      for (const nk of nestedChanged) {
        if (nk === NESTED_DEPTH_LIMIT_SENTINEL) {
          return makeLockError(
            nodeId,
            lock,
            `nested mutation inside "${key}" exceeds lock-inspection depth limit`,
            meta,
          );
        }
        if (EMAIL_STYLE_LOCKED_BLOCKED_KEYS.has(nk) || isVisualStylePropKey(nk)) {
          return makeLockError(
            nodeId,
            lock,
            `nested email "${blockType}" property "${nk}" inside "${key}" is not allowed under style_locked`,
            meta,
          );
        }
      }
    }
  }
  return null;
}

/**
 * Evaluates parent and child locks orthogonally (BOTH must pass; never linear rank collapse).
 */
function checkOrthogonalLocksOnPageProps(
  nodeId: string,
  locks: readonly (NodeLockPolicy | undefined)[],
  changedKeys: readonly string[],
  context: {
    readonly opIndex?: number;
    readonly path?: string;
    readonly componentType?: string;
    readonly existingNode?: Record<string, unknown>;
    readonly prevProps?: Readonly<Record<string, unknown>>;
    readonly incomingProps?: Readonly<Record<string, unknown>>;
  },
): AstPatchError | null {
  for (const lock of locks) {
    if (!lock || lock.mode === "unlocked") continue;
    const err = checkSingleLockOnPageProps(nodeId, lock, changedKeys, context);
    if (err !== null) return err;
  }
  return null;
}

function checkOrthogonalLocksOnEmailContent(
  nodeId: string,
  locks: readonly (NodeLockPolicy | undefined)[],
  blockType: EmailBlockType,
  changedKeys: readonly string[],
  meta: {
    readonly opIndex?: number;
    readonly path?: string;
    readonly prevContent?: Readonly<Record<string, unknown>>;
    readonly nextContent?: Readonly<Record<string, unknown>>;
  } = {},
): AstPatchError | null {
  for (const lock of locks) {
    if (!lock || lock.mode === "unlocked") continue;
    const err = checkSingleLockOnEmailContent(nodeId, lock, blockType, changedKeys, meta);
    if (err !== null) return err;
  }
  return null;
}

function checkVisualPropsOnProtectedChildParent(
  sectionId: string,
  guardLock: NodeLockPolicy,
  changedKeys: readonly string[],
  prevProps: Readonly<Record<string, unknown>> | undefined,
  nextProps: Readonly<Record<string, unknown>> | undefined,
  meta: { readonly opIndex?: number; readonly path?: string } = {},
): AstPatchError | null {
  for (const key of changedKeys) {
    if (isVisualStylePropKey(key) || EMAIL_STYLE_LOCKED_BLOCKED_KEYS.has(key)) {
      return makeLockError(
        sectionId,
        guardLock,
        `visual/style property "${key}" cannot be changed on section wrapping protected child block`,
        meta,
      );
    }
    const nestedChanged = new Set<string>();
    collectChangedNestedKeys(prevProps?.[key], nextProps?.[key], nestedChanged);
    for (const nk of nestedChanged) {
      if (nk === NESTED_DEPTH_LIMIT_SENTINEL) {
        return makeLockError(
          sectionId,
          guardLock,
          `nested mutation inside "${key}" exceeds lock-inspection depth limit`,
          meta,
        );
      }
      if (isVisualStylePropKey(nk) || EMAIL_STYLE_LOCKED_BLOCKED_KEYS.has(nk)) {
        return makeLockError(
          sectionId,
          guardLock,
          `nested visual/style property "${nk}" inside "${key}" cannot be changed on section wrapping protected child block`,
          meta,
        );
      }
    }
  }
  return null;
}

function checkChildBlockLocks(
  blocks: readonly { readonly blockId: string; readonly lock?: NodeLockPolicy }[] | undefined,
  predicate: (lock: NodeLockPolicy) => boolean,
  detail: string,
  meta: { readonly opIndex?: number; readonly path?: string } = {},
): AstPatchError | null {
  for (const blk of blocks ?? []) {
    if (blk.lock && predicate(blk.lock)) {
      return makeLockError(blk.blockId, blk.lock, detail, meta);
    }
  }
  return null;
}

function validateLockPolicyTransition(
  prevLock: NodeLockPolicy | undefined,
  nextLock: NodeLockPolicy | undefined,
  nodeId: string,
  path: string,
  options: {
    readonly componentType?: string;
    readonly emailBlockType?: EmailBlockType;
    readonly hasRawOrCodeMdx?: boolean;
  } = {},
): AstPatchError | null {
  const prevMode: NodeLockMode = prevLock?.mode ?? "unlocked";
  const nextMode: NodeLockMode = nextLock?.mode ?? "unlocked";

  if (prevMode === "unlocked") return null;

  if (prevLock?.reason !== undefined && nextLock?.reason !== prevLock.reason) {
    return makeLockError(
      nodeId,
      prevLock,
      `cannot modify or remove lock.reason on protected node`,
      { path: `${path}.reason` },
    );
  }

  if (prevMode === "locked") {
    if (nextMode !== "locked") {
      return makeLockError(
        nodeId,
        prevLock!,
        `cannot weaken lock mode from "locked" to "${nextMode}"`,
        { path },
      );
    }
    return null;
  }

  if (prevMode === "style_locked") {
    if (nextMode !== "style_locked" && nextMode !== "locked") {
      return makeLockError(
        nodeId,
        prevLock!,
        `cannot switch lock mode from "style_locked" to "${nextMode}" (only "locked" escalation is allowed)`,
        { path },
      );
    }
    return null;
  }

  // prevMode === "copy_only"
  if (nextMode !== "copy_only" && nextMode !== "locked") {
    return makeLockError(
      nodeId,
      prevLock!,
      `cannot switch lock mode from "copy_only" to "${nextMode}" (only "locked" escalation is allowed)`,
      { path },
    );
  }
  if (nextMode === "copy_only") {
    const prevAllowed = allowedCopyKeysForTransition(prevLock!, options);
    const nextAllowed = allowedCopyKeysForTransition(nextLock!, options);
    for (const k of nextAllowed) {
      if (!prevAllowed.has(k)) {
        return makeLockError(
          nodeId,
          prevLock!,
          `cannot widen copy_only editableProps with "${k}"`,
          { path },
        );
      }
    }
  }
  return null;
}

// --- Shared Field-Level mdxBody Lock Enforcement ---

interface NormalizedInlineRun {
  readonly text: string;
  readonly bold: boolean;
  readonly italic: boolean;
  readonly code: boolean;
  readonly href: string | null;
}

interface InlineFlagInterval {
  readonly start: number;
  readonly end: number;
  readonly value: boolean | string;
}

function normalizeInlineRuns(inline: readonly ArchwayMdxInline[]): readonly NormalizedInlineRun[] {
  const runs: NormalizedInlineRun[] = [];
  for (const span of inline) {
    const bold = Boolean(span.bold);
    const italic = Boolean(span.italic);
    const code = Boolean(span.code);
    const href = span.href ?? null;
    if (span.text.length === 0 && !bold && !italic && !code && href === null) {
      continue;
    }
    const prev = runs.at(-1);
    if (
      prev !== undefined &&
      prev.text.length > 0 &&
      span.text.length > 0 &&
      prev.bold === bold &&
      prev.italic === italic &&
      prev.code === code &&
      prev.href === href
    ) {
      runs[runs.length - 1] = {
        text: prev.text + span.text,
        bold,
        italic,
        code,
        href,
      };
    } else {
      runs.push({ text: span.text, bold, italic, code, href });
    }
  }
  return runs;
}

function inlineFlagIntervals(
  inline: readonly ArchwayMdxInline[],
  flag: "bold" | "italic" | "code" | "href",
): readonly InlineFlagInterval[] {
  const intervals: InlineFlagInterval[] = [];
  let offset = 0;
  for (const span of inline) {
    const raw = flag === "href" ? (span.href ?? null) : Boolean(span[flag]);
    const len = span.text.length;
    if (raw !== false && raw !== null) {
      const prev = intervals.at(-1);
      if (len > 0 && prev !== undefined && prev.end === offset && prev.value === raw) {
        intervals[intervals.length - 1] = { start: prev.start, end: offset + len, value: raw };
      } else {
        intervals.push({ start: offset, end: offset + len, value: raw });
      }
    }
    offset += len;
  }
  return intervals;
}

function diffMdxInlineChangedKeys(
  prevInline: readonly ArchwayMdxInline[],
  nextInline: readonly ArchwayMdxInline[],
  changedKeys: Set<string>,
): void {
  let recordedForThisInline = false;
  const recordKey = (key: string): void => {
    changedKeys.add(key);
    recordedForThisInline = true;
  };
  const prevText = inlineToPlainText(prevInline);
  const nextText = inlineToPlainText(nextInline);
  const sameText = prevText === nextText;
  if (!sameText) {
    recordKey("text");
  }

  const prevRuns = normalizeInlineRuns(prevInline);
  const nextRuns = normalizeInlineRuns(nextInline);

  for (const flag of ["bold", "italic", "code"] as const) {
    const emitKey = flag === "code" ? "inlineCode" : flag;
    const prevRunFlags = prevRuns.map((r) => r[flag]);
    const nextRunFlags = nextRuns.map((r) => r[flag]);
    if (!deepEqualJson(prevRunFlags, nextRunFlags)) {
      recordKey(emitKey);
    } else if (
      sameText &&
      !deepEqualJson(inlineFlagIntervals(prevInline, flag), inlineFlagIntervals(nextInline, flag))
    ) {
      recordKey(emitKey);
    }
  }

  const prevHrefVals = prevRuns.map((r) => r.href);
  const nextHrefVals = nextRuns.map((r) => r.href);
  const prevHasLink = prevRuns.map((r) => r.href !== null);
  const nextHasLink = nextRuns.map((r) => r.href !== null);
  if (!deepEqualJson(prevHrefVals, nextHrefVals)) {
    recordKey("href");
    if (!deepEqualJson(prevHasLink, nextHasLink)) {
      recordKey("inlineStyle");
    }
  } else if (
    sameText &&
    !deepEqualJson(inlineFlagIntervals(prevInline, "href"), inlineFlagIntervals(nextInline, "href"))
  ) {
    recordKey("href");
    recordKey("inlineStyle");
  }

  // Fail-closed backstop: if normalized inline runs still differ yet no key was recorded for this item, emit a visual change key.
  if (!recordedForThisInline && !deepEqualJson(prevRuns, nextRuns)) {
    changedKeys.add("inlineStyle");
  }
}

function checkMdxBodyMutationAgainstLocks(
  nodeId: string,
  componentType: string | undefined,
  activeLocks: readonly (NodeLockPolicy | undefined)[],
  existingNode: Record<string, unknown>,
  prevMdxBody: readonly ArchwayMdxVBlock[] | undefined,
  nextMdxBody: readonly ArchwayMdxVBlock[] | undefined,
  meta: { readonly opIndex?: number; readonly path?: string } = {},
): AstPatchError | null {
  if (deepEqualJson(prevMdxBody ?? null, nextMdxBody ?? null)) return null;
  const protectedLocks = activeLocks.filter((l): l is NodeLockPolicy => isProtectedLock(l));
  if (protectedLocks.length === 0) return null;

  const primaryLock = protectedLocks.find((l) => l.mode === "locked") ?? protectedLocks[0]!;
  if (primaryLock.mode === "locked") {
    return makeLockError(nodeId, primaryLock, "mdxBody cannot be changed under locked", meta);
  }

  if (isRawOrCodeOrJsxContainerComponent(componentType)) {
    const isCodeComponent = componentType === "archway.mdx_code@1";
    // Always inspect EVERY mdxBody entry on non-code raw/JSX blocks so split raw MDX can never defeat JSX guards.
    if (!isCodeComponent) {
      const nextHasPreWrapped = mdxBodyHasPreWrappedJsx(nextMdxBody);
      const existingHasPreWrapped = nodeHasPreWrappedJsxContent(existingNode);
      if (existingHasPreWrapped || nextHasPreWrapped) {
        return makeLockError(
          nodeId,
          primaryLock,
          `pre-wrapped JSX container rewrites in mdxBody are blocked under "${primaryLock.mode}"`,
          meta,
        );
      }
    }

    // Under any protected lock, raw/JSX-container bodies MUST be a single rawMdx item
    // and code components MUST stay a single code item (never converted to rawMdx).
    const expectedSingleKind = isCodeComponent ? "code" : "rawMdx";

    if (
      !Array.isArray(prevMdxBody) ||
      prevMdxBody.length !== 1 ||
      prevMdxBody[0]?.kind !== expectedSingleKind ||
      !Array.isArray(nextMdxBody) ||
      nextMdxBody.length !== 1 ||
      nextMdxBody[0]?.kind !== expectedSingleKind
    ) {
      return makeLockError(
        nodeId,
        primaryLock,
        `mdxBody on "${componentType}" must remain a single "${expectedSingleKind}" item under "${primaryLock.mode}"`,
        meta,
      );
    }

    const singleNext = nextMdxBody[0]!;
    const singlePrev =
      Array.isArray(prevMdxBody) && prevMdxBody.length === 1 ? prevMdxBody[0] : undefined;
    const rawChangedKeys: string[] = [];
    const incomingProps: Record<string, unknown> = {};
    const prevFieldProps: Record<string, unknown> = {};

    if (singleNext.kind === "code") {
      if (singlePrev?.kind !== "code" || singlePrev.text !== singleNext.text) {
        rawChangedKeys.push("text");
        incomingProps["text"] = singleNext.text;
        if (singlePrev?.kind === "code") prevFieldProps["text"] = singlePrev.text;
      }
      if (singlePrev?.kind !== "code" || singlePrev.language !== singleNext.language) {
        rawChangedKeys.push("language");
        incomingProps["language"] = singleNext.language;
        if (singlePrev?.kind === "code") prevFieldProps["language"] = singlePrev.language;
      }
    } else if (singleNext.kind === "rawMdx") {
      rawChangedKeys.push("text");
      incomingProps["text"] = singleNext.text;
      if (singlePrev?.kind === "rawMdx") prevFieldProps["text"] = singlePrev.text;
    }

    if (rawChangedKeys.length > 0) {
      return checkOrthogonalLocksOnPageProps(nodeId, activeLocks, rawChangedKeys, {
        ...meta,
        ...(componentType !== undefined ? { componentType } : {}),
        existingNode,
        prevProps: prevFieldProps,
        incomingProps,
      });
    }
    return null;
  }

  // Non-raw blocks: require identical VBlock count and exact kind sequence under copy_only and style_locked.
  const prevList = prevMdxBody ?? [];
  const nextList = nextMdxBody ?? [];
  if (
    prevList.length !== nextList.length ||
    prevList.some((pb, idx) => pb.kind !== nextList[idx]?.kind)
  ) {
    return makeLockError(
      nodeId,
      primaryLock,
      `mdxBody block count and kinds cannot change under "${primaryLock.mode}"`,
      meta,
    );
  }

  const changedKeys = new Set<string>();
  const prevFieldMap: Record<string, unknown> = {};
  const nextFieldMap: Record<string, unknown> = {};

  for (let i = 0; i < prevList.length; i += 1) {
    const pb = prevList[i]!;
    const nb = nextList[i]!;
    if (deepEqualJson(pb, nb)) continue;

    switch (pb.kind) {
      case "heading": {
        const nh = nb as Extract<ArchwayMdxVBlock, { kind: "heading" }>;
        if (pb.level !== nh.level) {
          changedKeys.add("level");
          prevFieldMap["level"] = pb.level;
          nextFieldMap["level"] = nh.level;
        }
        diffMdxInlineChangedKeys(pb.inline, nh.inline, changedKeys);
        break;
      }
      case "paragraph":
      case "bulletItem":
      case "numberedItem":
      case "quote": {
        const np = nb as Extract<
          ArchwayMdxVBlock,
          { kind: "paragraph" | "bulletItem" | "numberedItem" | "quote" }
        >;
        diffMdxInlineChangedKeys(pb.inline, np.inline, changedKeys);
        break;
      }
      case "code": {
        const nc = nb as Extract<ArchwayMdxVBlock, { kind: "code" }>;
        if (pb.language !== nc.language || pb.text !== nc.text) {
          const blockingCopyLock = protectedLocks.find(
            (l) => l.mode === "copy_only" && !l.editableProps?.includes("text"),
          );
          if (blockingCopyLock) {
            return makeLockError(
              nodeId,
              blockingCopyLock,
              `"code" mdxBody items are fail-closed under copy_only unless editableProps explicitly lists "text"`,
              meta,
            );
          }
        }
        if (pb.language !== nc.language) {
          changedKeys.add("language");
          prevFieldMap["language"] = pb.language;
          nextFieldMap["language"] = nc.language;
        }
        if (pb.text !== nc.text) {
          changedKeys.add("text");
          prevFieldMap["text"] = pb.text;
          nextFieldMap["text"] = nc.text;
        }
        break;
      }
      case "rawMdx": {
        const nr = nb as Extract<ArchwayMdxVBlock, { kind: "rawMdx" }>;
        if (pb.text !== nr.text) {
          const blockingStyleLock = protectedLocks.find((l) => l.mode === "style_locked");
          if (blockingStyleLock) {
            return makeLockError(
              nodeId,
              blockingStyleLock,
              `"rawMdx" mdxBody items cannot be edited under style_locked`,
              meta,
            );
          }
          const blockingCopyLock = protectedLocks.find(
            (l) => l.mode === "copy_only" && !l.editableProps?.includes("text"),
          );
          if (blockingCopyLock) {
            return makeLockError(
              nodeId,
              blockingCopyLock,
              `"rawMdx" mdxBody items are fail-closed under copy_only unless editableProps explicitly lists "text"`,
              meta,
            );
          }
          changedKeys.add("text");
          prevFieldMap["text"] = pb.text;
          nextFieldMap["text"] = nr.text;
          if (isPreWrappedJsxTag(pb.text) || isPreWrappedJsxTag(nr.text)) {
            return makeLockError(
              nodeId,
              primaryLock,
              `pre-wrapped JSX container rewrites in mdxBody are blocked under "${primaryLock.mode}"`,
              meta,
            );
          }
        }
        break;
      }
      case "image": {
        const ni = nb as Extract<ArchwayMdxVBlock, { kind: "image" }>;
        for (const field of ["src", "alt", "title", "href"] as const) {
          if (pb[field] !== ni[field]) {
            changedKeys.add(field);
            prevFieldMap[field] = pb[field];
            nextFieldMap[field] = ni[field];
          }
        }
        break;
      }
      case "callout": {
        const nc = nb as Extract<ArchwayMdxVBlock, { kind: "callout" }>;
        if (pb.calloutType !== nc.calloutType) {
          changedKeys.add("calloutType");
          changedKeys.add("variant");
          prevFieldMap["calloutType"] = pb.calloutType;
          nextFieldMap["calloutType"] = nc.calloutType;
        }
        if (pb.title !== nc.title) {
          changedKeys.add("title");
          prevFieldMap["title"] = pb.title;
          nextFieldMap["title"] = nc.title;
        }
        diffMdxInlineChangedKeys(pb.inline, nc.inline, changedKeys);
        break;
      }
      case "pullquote": {
        const npq = nb as Extract<ArchwayMdxVBlock, { kind: "pullquote" }>;
        if (pb.author !== npq.author) {
          changedKeys.add("author");
          prevFieldMap["author"] = pb.author;
          nextFieldMap["author"] = npq.author;
        }
        diffMdxInlineChangedKeys(pb.inline, npq.inline, changedKeys);
        break;
      }
      case "figure": {
        const nf = nb as Extract<ArchwayMdxVBlock, { kind: "figure" }>;
        for (const field of ["src", "alt", "caption", "width", "height"] as const) {
          if (pb[field] !== nf[field]) {
            changedKeys.add(field);
            prevFieldMap[field] = pb[field];
            nextFieldMap[field] = nf[field];
          }
        }
        break;
      }
      case "video": {
        const nv = nb as Extract<ArchwayMdxVBlock, { kind: "video" }>;
        if (pb.url !== nv.url) {
          changedKeys.add("url");
          prevFieldMap["url"] = pb.url;
          nextFieldMap["url"] = nv.url;
        }
        break;
      }
      case "divider":
        break;
    }
  }

  if (changedKeys.size > 0) {
    return checkOrthogonalLocksOnPageProps(nodeId, activeLocks, [...changedKeys], {
      ...meta,
      ...(componentType !== undefined ? { componentType } : {}),
      existingNode,
      prevProps: prevFieldMap,
      incomingProps: nextFieldMap,
    });
  }
  return null;
}

// --- MDX <-> Props / Variant Bidirectional Synchronization ---

function inlineToPlainText(inline: readonly ArchwayMdxInline[]): string {
  return inline.map((part) => part.text).join("");
}

function updateInlinePreservingUniformStyle(
  existingInline: unknown,
  newText: string,
): { readonly inline: ArchwayMdxInline[]; readonly flattenedRichSpans: boolean } {
  if (!Array.isArray(existingInline) || existingInline.length === 0) {
    return { inline: [{ text: newText }], flattenedRichSpans: false };
  }
  const typed = existingInline as readonly ArchwayMdxInline[];
  if (inlineToPlainText(typed) === newText) {
    return { inline: deepCloneJson(typed) as ArchwayMdxInline[], flattenedRichSpans: false };
  }

  const runs = normalizeInlineRuns(typed);
  const nonEmptyRuns = runs.filter((r) => r.text.length > 0);
  const effectiveRuns = nonEmptyRuns.length > 0 ? nonEmptyRuns : runs;

  if (effectiveRuns.length === 0) {
    return { inline: [{ text: newText }], flattenedRichSpans: false };
  }

  const first = effectiveRuns[0]!;
  const uniform = effectiveRuns.every(
    (r) =>
      r.bold === first.bold &&
      r.italic === first.italic &&
      r.code === first.code &&
      r.href === first.href,
  );
  if (uniform) {
    const updated: ArchwayMdxInline = {
      text: newText,
      ...(first.bold ? { bold: true } : {}),
      ...(first.italic ? { italic: true } : {}),
      ...(first.code ? { code: true } : {}),
      ...(first.href !== null ? { href: first.href } : {}),
    };
    return { inline: [updated], flattenedRichSpans: false };
  }

  return { inline: [{ text: newText }], flattenedRichSpans: true };
}

function syncPresentPropAliases(
  props: Record<string, unknown>,
  aliases: readonly string[],
  value: string,
): void {
  for (const key of aliases) {
    if (hasOwn(props, key) && props[key] !== undefined) {
      props[key] = value;
    }
  }
}

function syncMdxBodyFromPropsAndVariant(
  blk: Record<string, unknown>,
  propsPatch: Readonly<Record<string, unknown>> | undefined,
  variantChanged: string | undefined,
): boolean {
  let flattenedRichSpans = false;
  const props = isPlainObject(blk["props"]) ? (blk["props"] as Record<string, unknown>) : {};
  const componentType = typeof blk["componentType"] === "string" ? blk["componentType"] : "";
  const mdxBody = Array.isArray(blk["mdxBody"])
    ? (blk["mdxBody"] as Record<string, unknown>[])
    : null;
  const single = mdxBody && mdxBody.length === 1 && isPlainObject(mdxBody[0]) ? mdxBody[0] : null;

  // 1. variant <-> calloutType / ordered sync (scoped strictly to MDX callout/list components or mdxBody kinds)
  const isCallout = componentType === "archway.mdx_callout@1" || single?.["kind"] === "callout";
  const isList =
    componentType === "archway.mdx_list@1" ||
    (mdxBody !== null &&
      mdxBody.length > 0 &&
      mdxBody.every((item) => item["kind"] === "bulletItem" || item["kind"] === "numberedItem"));

  if (isCallout) {
    const resolvedCalloutType =
      propsPatch && hasOwn(propsPatch, "calloutType") && typeof props["calloutType"] === "string"
        ? props["calloutType"]
        : variantChanged;
    if (resolvedCalloutType !== undefined) {
      props["calloutType"] = resolvedCalloutType;
      blk["props"] = props;
      if (isSafeKeySlug(resolvedCalloutType)) {
        blk["variant"] = resolvedCalloutType;
      }
      if (single && single["kind"] === "callout") {
        single["calloutType"] = resolvedCalloutType;
      }
    }
  }

  if (isList) {
    const resolvedOrdered =
      propsPatch && hasOwn(propsPatch, "ordered") && typeof props["ordered"] === "boolean"
        ? props["ordered"]
        : variantChanged === "numbered" || variantChanged === "ordered"
          ? true
          : variantChanged === "bullet" || variantChanged === "unordered"
            ? false
            : undefined;
    if (resolvedOrdered !== undefined) {
      props["ordered"] = resolvedOrdered;
      blk["props"] = props;
      if (variantChanged === undefined) {
        blk["variant"] = resolvedOrdered ? "numbered" : "bullet";
      }
      if (mdxBody) {
        const targetKind = resolvedOrdered ? "numberedItem" : "bulletItem";
        for (const item of mdxBody) {
          if (item["kind"] === "bulletItem" || item["kind"] === "numberedItem") {
            item["kind"] = targetKind;
          }
        }
      }
    }
  }

  // 2. list items <-> text alias sync and list items -> mdxBody sync
  const syncListItemsToMdxBody = (items: readonly string[]): void => {
    if (mdxBody === null) return;
    const targetKind =
      props["ordered"] === true || blk["variant"] === "numbered" || blk["variant"] === "ordered"
        ? "numberedItem"
        : "bulletItem";
    const sameLen = mdxBody.length === items.length;
    blk["mdxBody"] = items.map((text, idx) => {
      if (sameLen && isPlainObject(mdxBody[idx])) {
        const res = updateInlinePreservingUniformStyle(mdxBody[idx]["inline"], text);
        if (res.flattenedRichSpans) flattenedRichSpans = true;
        return { kind: targetKind, inline: res.inline };
      }
      return { kind: targetKind, inline: [{ text }] };
    });
  };

  if (
    isList &&
    propsPatch &&
    hasOwn(propsPatch, "items") &&
    Array.isArray(props["items"]) &&
    props["items"].every((item) => typeof item === "string")
  ) {
    const items = props["items"] as string[];
    if (hasOwn(props, "text") && props["text"] !== undefined) {
      props["text"] = items.join("\n");
      blk["props"] = props;
    }
    syncListItemsToMdxBody(items);
    return flattenedRichSpans;
  }

  if (isList && propsPatch && hasOwn(propsPatch, "text") && typeof props["text"] === "string") {
    const items = props["text"].split(/\r?\n/);
    if (hasOwn(props, "items") && props["items"] !== undefined) {
      props["items"] = items;
      blk["props"] = props;
    }
    syncListItemsToMdxBody(items);
    return flattenedRichSpans;
  }

  // 2b. Synchronize already-present content prop aliases so patched props never leave stale siblings.
  if (propsPatch) {
    const singleKind = single?.["kind"];
    if (componentType === "archway.mdx_pullquote@1" || singleKind === "pullquote") {
      const textVal =
        hasOwn(propsPatch, "text") && typeof props["text"] === "string"
          ? props["text"]
          : hasOwn(propsPatch, "quote") && typeof props["quote"] === "string"
            ? props["quote"]
            : hasOwn(propsPatch, "body") && typeof props["body"] === "string"
              ? props["body"]
              : undefined;
      if (textVal !== undefined) {
        syncPresentPropAliases(props, ["text", "quote", "body"], textVal);
        blk["props"] = props;
      }
    } else if (componentType === "archway.mdx_code@1" || singleKind === "code") {
      const codeVal =
        hasOwn(propsPatch, "text") && typeof props["text"] === "string"
          ? props["text"]
          : hasOwn(propsPatch, "code") && typeof props["code"] === "string"
            ? props["code"]
            : undefined;
      if (codeVal !== undefined) {
        syncPresentPropAliases(props, ["text", "code"], codeVal);
        blk["props"] = props;
      }
    } else if (
      componentType === "archway.mdx_image@1" ||
      componentType === "archway.mdx_figure@1" ||
      singleKind === "image" ||
      singleKind === "figure"
    ) {
      const srcVal =
        hasOwn(propsPatch, "src") && typeof props["src"] === "string"
          ? props["src"]
          : hasOwn(propsPatch, "imageUrl") && typeof props["imageUrl"] === "string"
            ? props["imageUrl"]
            : undefined;
      if (srcVal !== undefined) {
        syncPresentPropAliases(props, ["src", "imageUrl"], srcVal);
        blk["props"] = props;
      }
    } else if (
      componentType === "archway.mdx_paragraph@1" ||
      componentType === "archway.mdx_quote@1" ||
      componentType === "archway.mdx_callout@1" ||
      EDITORIAL_JSX_CONTAINER_COMPONENT_SET.has(componentType) ||
      singleKind === "paragraph" ||
      singleKind === "quote" ||
      singleKind === "callout" ||
      singleKind === "rawMdx"
    ) {
      const textVal =
        hasOwn(propsPatch, "text") && typeof props["text"] === "string"
          ? props["text"]
          : hasOwn(propsPatch, "body") && typeof props["body"] === "string"
            ? props["body"]
            : undefined;
      if (textVal !== undefined) {
        syncPresentPropAliases(props, ["text", "body"], textVal);
        blk["props"] = props;
      }
    }
  }

  // 3. props -> single-block mdxBody sync
  if (!single || !propsPatch) return flattenedRichSpans;
  const kind = single["kind"];
  switch (kind) {
    case "heading": {
      if (hasOwn(propsPatch, "text") && typeof props["text"] === "string") {
        const res = updateInlinePreservingUniformStyle(single["inline"], props["text"]);
        single["inline"] = res.inline;
        if (res.flattenedRichSpans) flattenedRichSpans = true;
      }
      if (
        hasOwn(propsPatch, "level") &&
        typeof props["level"] === "number" &&
        Number.isInteger(props["level"]) &&
        props["level"] >= 1 &&
        props["level"] <= 6
      ) {
        single["level"] = props["level"];
      }
      break;
    }
    case "paragraph":
    case "quote":
    case "bulletItem":
    case "numberedItem": {
      const textVal = hasOwn(propsPatch, "text")
        ? props["text"]
        : hasOwn(propsPatch, "body")
          ? props["body"]
          : undefined;
      if (typeof textVal === "string") {
        const res = updateInlinePreservingUniformStyle(single["inline"], textVal);
        single["inline"] = res.inline;
        if (res.flattenedRichSpans) flattenedRichSpans = true;
      }
      break;
    }
    case "code": {
      const codeVal = hasOwn(propsPatch, "text")
        ? props["text"]
        : hasOwn(propsPatch, "code")
          ? props["code"]
          : undefined;
      if (typeof codeVal === "string") {
        single["text"] = codeVal;
      }
      if (hasOwn(propsPatch, "language") && typeof props["language"] === "string") {
        single["language"] = props["language"];
      }
      break;
    }
    case "rawMdx": {
      const rawVal = hasOwn(propsPatch, "text")
        ? props["text"]
        : hasOwn(propsPatch, "body")
          ? props["body"]
          : undefined;
      if (typeof rawVal === "string") {
        single["text"] = rawVal;
      }
      break;
    }
    case "callout": {
      if (hasOwn(propsPatch, "calloutType") && typeof props["calloutType"] === "string") {
        single["calloutType"] = props["calloutType"];
      }
      if (hasOwn(propsPatch, "title") && typeof props["title"] === "string") {
        single["title"] = props["title"];
      }
      const textVal = hasOwn(propsPatch, "text")
        ? props["text"]
        : hasOwn(propsPatch, "body")
          ? props["body"]
          : undefined;
      if (typeof textVal === "string") {
        const res = updateInlinePreservingUniformStyle(single["inline"], textVal);
        single["inline"] = res.inline;
        if (res.flattenedRichSpans) flattenedRichSpans = true;
      }
      break;
    }
    case "pullquote": {
      if (hasOwn(propsPatch, "author") && typeof props["author"] === "string") {
        single["author"] = props["author"];
      }
      const textVal = hasOwn(propsPatch, "text")
        ? props["text"]
        : hasOwn(propsPatch, "quote")
          ? props["quote"]
          : hasOwn(propsPatch, "body")
            ? props["body"]
            : undefined;
      if (typeof textVal === "string") {
        const res = updateInlinePreservingUniformStyle(single["inline"], textVal);
        single["inline"] = res.inline;
        if (res.flattenedRichSpans) flattenedRichSpans = true;
      }
      break;
    }
    case "image": {
      const srcVal = hasOwn(propsPatch, "src")
        ? props["src"]
        : hasOwn(propsPatch, "imageUrl")
          ? props["imageUrl"]
          : undefined;
      if (typeof srcVal === "string") single["src"] = srcVal;
      if (hasOwn(propsPatch, "alt") && typeof props["alt"] === "string")
        single["alt"] = props["alt"];
      if (hasOwn(propsPatch, "title") && typeof props["title"] === "string") {
        single["title"] = props["title"];
      }
      if (hasOwn(propsPatch, "href") && typeof props["href"] === "string") {
        single["href"] = props["href"];
      }
      break;
    }
    case "figure": {
      const srcVal = hasOwn(propsPatch, "src")
        ? props["src"]
        : hasOwn(propsPatch, "imageUrl")
          ? props["imageUrl"]
          : undefined;
      if (typeof srcVal === "string") single["src"] = srcVal;
      if (hasOwn(propsPatch, "alt") && typeof props["alt"] === "string")
        single["alt"] = props["alt"];
      if (hasOwn(propsPatch, "caption") && typeof props["caption"] === "string") {
        single["caption"] = props["caption"];
      }
      if (hasOwn(propsPatch, "width") && typeof props["width"] === "string") {
        single["width"] = props["width"];
      }
      if (hasOwn(propsPatch, "height") && typeof props["height"] === "string") {
        single["height"] = props["height"];
      }
      break;
    }
    case "video": {
      if (hasOwn(propsPatch, "url") && typeof props["url"] === "string") {
        single["url"] = props["url"];
      }
      break;
    }
    default:
      break;
  }
  return flattenedRichSpans;
}

function syncPropsAndVariantFromMdxBody(
  blk: Record<string, unknown>,
  prevMdxBody?: readonly ArchwayMdxVBlock[],
): void {
  const mdxBody = Array.isArray(blk["mdxBody"]) ? (blk["mdxBody"] as ArchwayMdxVBlock[]) : null;
  if (!mdxBody || mdxBody.length === 0) return;
  const props = isPlainObject(blk["props"]) ? { ...(blk["props"] as Record<string, unknown>) } : {};

  if (mdxBody.every((item) => item.kind === "bulletItem" || item.kind === "numberedItem")) {
    const first = mdxBody[0]!;
    const isOrdered = first.kind === "numberedItem";
    const prevWasList =
      Array.isArray(prevMdxBody) &&
      prevMdxBody.length > 0 &&
      prevMdxBody.every((item) => item.kind === "bulletItem" || item.kind === "numberedItem");
    const prevIsOrdered = prevWasList ? prevMdxBody[0]!.kind === "numberedItem" : undefined;
    const orderedChanged = prevIsOrdered === undefined || prevIsOrdered !== isOrdered;
    if (hasOwn(props, "ordered") || orderedChanged) {
      props["ordered"] = isOrdered;
    }
    if (orderedChanged) {
      blk["variant"] = isOrdered ? "numbered" : "bullet";
    }
    const plainItems = mdxBody.map((item) =>
      inlineToPlainText((item as { readonly inline: readonly ArchwayMdxInline[] }).inline),
    );
    if (hasOwn(props, "items")) {
      props["items"] = plainItems;
    }
    if (mdxBody.length === 1) {
      props["text"] = plainItems[0]!;
    } else if (hasOwn(props, "text") && props["text"] !== undefined) {
      props["text"] = plainItems.join("\n");
    }
    blk["props"] = props;
    return;
  }

  if (mdxBody.length !== 1) return;
  const vb = mdxBody[0]!;
  const prevSingle =
    Array.isArray(prevMdxBody) && prevMdxBody.length === 1 ? prevMdxBody[0] : undefined;

  switch (vb.kind) {
    case "heading": {
      const levelChanged = prevSingle?.kind !== "heading" || prevSingle.level !== vb.level;
      if (hasOwn(props, "level") || levelChanged) {
        props["level"] = vb.level;
      }
      props["text"] = inlineToPlainText(vb.inline);
      break;
    }
    case "paragraph":
    case "quote": {
      const plain = inlineToPlainText(vb.inline);
      if (hasOwn(props, "body")) props["body"] = plain;
      if (hasOwn(props, "text") || !hasOwn(props, "body")) props["text"] = plain;
      break;
    }
    case "code": {
      const langChanged = prevSingle?.kind !== "code" || prevSingle.language !== vb.language;
      if (hasOwn(props, "language") || langChanged) {
        props["language"] = vb.language;
      }
      if (hasOwn(props, "code")) props["code"] = vb.text;
      if (hasOwn(props, "text") || !hasOwn(props, "code")) props["text"] = vb.text;
      break;
    }
    case "rawMdx":
      if (hasOwn(props, "body")) props["body"] = vb.text;
      if (hasOwn(props, "text") || !hasOwn(props, "body")) props["text"] = vb.text;
      break;
    case "callout": {
      const plain = inlineToPlainText(vb.inline);
      const typeChanged =
        prevSingle?.kind !== "callout" || prevSingle.calloutType !== vb.calloutType;
      const titleChanged = prevSingle?.kind !== "callout" || prevSingle.title !== vb.title;
      if (hasOwn(props, "calloutType") || typeChanged) {
        props["calloutType"] = vb.calloutType;
      }
      if (hasOwn(props, "title") || titleChanged) {
        props["title"] = vb.title;
      }
      if (hasOwn(props, "body")) props["body"] = plain;
      if (hasOwn(props, "text") || !hasOwn(props, "body")) props["text"] = plain;
      if (typeChanged && isSafeKeySlug(vb.calloutType)) {
        blk["variant"] = vb.calloutType;
      }
      break;
    }
    case "pullquote": {
      const plain = inlineToPlainText(vb.inline);
      const authorChanged = prevSingle?.kind !== "pullquote" || prevSingle.author !== vb.author;
      if (hasOwn(props, "author") || authorChanged) {
        props["author"] = vb.author;
      }
      if (hasOwn(props, "quote")) props["quote"] = plain;
      if (hasOwn(props, "body")) props["body"] = plain;
      if (hasOwn(props, "text") || (!hasOwn(props, "quote") && !hasOwn(props, "body"))) {
        props["text"] = plain;
      }
      break;
    }
    case "image": {
      const srcChanged = prevSingle?.kind !== "image" || prevSingle.src !== vb.src;
      const altChanged = prevSingle?.kind !== "image" || prevSingle.alt !== vb.alt;
      const titleChanged = prevSingle?.kind !== "image" || prevSingle.title !== vb.title;
      const hrefChanged = prevSingle?.kind !== "image" || prevSingle.href !== vb.href;
      if (hasOwn(props, "src") || srcChanged) props["src"] = vb.src;
      if (hasOwn(props, "imageUrl")) props["imageUrl"] = vb.src;
      if (hasOwn(props, "alt") || altChanged) props["alt"] = vb.alt;
      if (vb.title !== undefined) {
        if (hasOwn(props, "title") || titleChanged) props["title"] = vb.title;
      } else if (hasOwn(props, "title")) {
        delete props["title"];
      }
      if (vb.href !== undefined) {
        if (hasOwn(props, "href") || hrefChanged) props["href"] = vb.href;
      } else if (hasOwn(props, "href")) {
        delete props["href"];
      }
      break;
    }
    case "figure": {
      const prevFig = prevSingle?.kind === "figure" ? prevSingle : undefined;
      if (hasOwn(props, "src") || prevFig?.src !== vb.src) props["src"] = vb.src;
      if (hasOwn(props, "imageUrl")) props["imageUrl"] = vb.src;
      if (hasOwn(props, "alt") || prevFig?.alt !== vb.alt) props["alt"] = vb.alt;
      if (hasOwn(props, "caption") || prevFig?.caption !== vb.caption) {
        props["caption"] = vb.caption;
      }
      if (hasOwn(props, "width") || prevFig?.width !== vb.width) props["width"] = vb.width;
      if (hasOwn(props, "height") || prevFig?.height !== vb.height) props["height"] = vb.height;
      break;
    }
    case "video": {
      const urlChanged = prevSingle?.kind !== "video" || prevSingle.url !== vb.url;
      if (hasOwn(props, "url") || urlChanged) props["url"] = vb.url;
      break;
    }
    case "divider":
      break;
  }
  blk["props"] = props;
}

// --- Post-Patch Email HTML Sanitizer Hook ---

const EMAIL_HTML_PAYLOAD_KEYS: ReadonlySet<string> = new Set(["html", "rawHtml"]);

function valueHasHtmlKey(node: unknown, depth = 0): boolean {
  if (depth > 64) {
    // Fail closed so deeply nested objects never bypass the mandatory HTML sanitizer.
    return true;
  }
  if (node === null || node === undefined || typeof node !== "object") {
    return false;
  }
  if (Array.isArray(node)) {
    return node.some((item) => valueHasHtmlKey(item, depth + 1));
  }
  if (isPlainObject(node)) {
    for (const [k, v] of Object.entries(node)) {
      if (v === undefined) continue;
      if (EMAIL_HTML_PAYLOAD_KEYS.has(k)) return true;
      if (valueHasHtmlKey(v, depth + 1)) return true;
    }
  }
  return false;
}

function validateHtmlPayloadTypesInValue(
  node: unknown,
  path: string,
  opIndex: number,
  nodeId: string,
  depth = 0,
): AstPatchError | null {
  if (depth > 64) {
    return {
      code: "invalid_op",
      opIndex,
      nodeId,
      path,
      message: `HTML payload nesting depth exceeded limit at "${path}".`,
    };
  }
  if (node === null || node === undefined || typeof node !== "object") {
    return null;
  }
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i += 1) {
      const err = validateHtmlPayloadTypesInValue(
        node[i],
        `${path}[${i}]`,
        opIndex,
        nodeId,
        depth + 1,
      );
      if (err !== null) return err;
    }
    return null;
  }
  if (isPlainObject(node)) {
    for (const [k, v] of Object.entries(node)) {
      if (v === undefined) continue;
      const nextPath = path ? `${path}.${k}` : k;
      if (EMAIL_HTML_PAYLOAD_KEYS.has(k) && typeof v !== "string") {
        return {
          code: "invalid_op",
          opIndex,
          nodeId,
          path: nextPath,
          message: `HTML payload property "${k}" at "${nextPath}" must be a string.`,
        };
      }
      const err = validateHtmlPayloadTypesInValue(v, nextPath, opIndex, nodeId, depth + 1);
      if (err !== null) return err;
    }
  }
  return null;
}

function validateEmailBlockHtmlTypes(
  blk: Record<string, unknown>,
  opIndex: number,
  nodeId: string,
): AstPatchError | null {
  if (isPlainObject(blk["content"])) {
    const err = validateHtmlPayloadTypesInValue(blk["content"], "content", opIndex, nodeId);
    if (err !== null) return err;
  }
  if (Array.isArray(blk["variants"])) {
    for (let vi = 0; vi < blk["variants"].length; vi += 1) {
      const variant = blk["variants"][vi];
      if (isPlainObject(variant) && isPlainObject(variant["content"])) {
        const err = validateHtmlPayloadTypesInValue(
          variant["content"],
          `variants[${vi}].content`,
          opIndex,
          nodeId,
        );
        if (err !== null) return err;
      }
    }
  }
  return null;
}

function emailBlockHasHtmlPayload(blk: Record<string, unknown>): boolean {
  if (blk["type"] === "html") return true;
  if (isPlainObject(blk["content"]) && valueHasHtmlKey(blk["content"])) {
    return true;
  }
  if (Array.isArray(blk["variants"])) {
    for (const variant of blk["variants"]) {
      if (
        isPlainObject(variant) &&
        isPlainObject(variant["content"]) &&
        valueHasHtmlKey(variant["content"])
      ) {
        return true;
      }
    }
  }
  return false;
}

function invokeSanitizeHtmlHook(
  rawHtml: string,
  sanitizeHtml: HtmlSanitizerHook,
  opIndex: number,
  nodeId: string,
  path: string,
):
  | { readonly ok: true; readonly cleanHtml: string }
  | { readonly ok: false; readonly error: AstPatchError } {
  let result: SanitizedHtmlOutput;
  try {
    result = sanitizeHtml(rawHtml);
  } catch (err) {
    return {
      ok: false,
      error: {
        code: "invalid_op",
        opIndex,
        nodeId,
        path,
        message: `sanitizeHtml hook threw: ${err instanceof Error ? err.message : String(err)}`,
      },
    };
  }
  if (
    !isPlainObject(result) ||
    typeof result.cleanHtml !== "string" ||
    (result.sha256 !== undefined &&
      (typeof result.sha256 !== "string" || result.sha256.length === 0))
  ) {
    return {
      ok: false,
      error: {
        code: "invalid_op",
        opIndex,
        nodeId,
        path,
        message: "sanitizeHtml hook must return { cleanHtml: string }.",
      },
    };
  }
  return { ok: true, cleanHtml: result.cleanHtml };
}

function sanitizeHtmlFieldsInValue(
  node: unknown,
  sanitizeHtml: HtmlSanitizerHook,
  opIndex: number,
  nodeId: string,
  path: string,
  collected: Record<string, string> | null,
  depth = 0,
): AstPatchError | null {
  if (depth > 64) {
    return {
      code: "invalid_op",
      opIndex,
      nodeId,
      path,
      message: `HTML payload nesting depth exceeded limit at "${path}".`,
    };
  }
  if (node === null || node === undefined || typeof node !== "object") {
    return null;
  }
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i += 1) {
      const err = sanitizeHtmlFieldsInValue(
        node[i],
        sanitizeHtml,
        opIndex,
        nodeId,
        `${path}[${i}]`,
        collected,
        depth + 1,
      );
      if (err !== null) return err;
    }
    return null;
  }
  if (isPlainObject(node)) {
    for (const [k, v] of Object.entries(node)) {
      if (v === undefined) continue;
      const nextPath = path ? `${path}.${k}` : k;
      if (EMAIL_HTML_PAYLOAD_KEYS.has(k)) {
        if (typeof v !== "string") {
          return {
            code: "invalid_op",
            opIndex,
            nodeId,
            path: nextPath,
            message: `HTML payload property "${k}" at "${nextPath}" must be a string.`,
          };
        }
        const sanRes = invokeSanitizeHtmlHook(v, sanitizeHtml, opIndex, nodeId, nextPath);
        if (!sanRes.ok) return sanRes.error;
        node[k] = sanRes.cleanHtml;
        if (collected !== null) {
          collected[nextPath] = sanRes.cleanHtml;
        }
        continue;
      }
      const err = sanitizeHtmlFieldsInValue(
        v,
        sanitizeHtml,
        opIndex,
        nodeId,
        nextPath,
        collected,
        depth + 1,
      );
      if (err !== null) return err;
    }
  }
  return null;
}

function runHtmlSanitizerOnEmailBlock(
  blk: Record<string, unknown>,
  sanitizeHtml: HtmlSanitizerHook,
  opIndex: number,
  nodeId: string,
): AstPatchError | null {
  // Never trust a caller-supplied htmlCleanHash; strip unconditionally and recompute deterministically when type === "html".
  delete blk["htmlCleanHash"];

  if (!emailBlockHasHtmlPayload(blk)) return null;

  const collectedAllHtml: Record<string, string> = {};
  if (isPlainObject(blk["content"])) {
    const err = sanitizeHtmlFieldsInValue(
      blk["content"],
      sanitizeHtml,
      opIndex,
      nodeId,
      "",
      collectedAllHtml,
    );
    if (err !== null) return err;
  }

  if (Array.isArray(blk["variants"])) {
    for (let vi = 0; vi < blk["variants"].length; vi += 1) {
      const variant = blk["variants"][vi];
      if (isPlainObject(variant) && isPlainObject(variant["content"])) {
        const err = sanitizeHtmlFieldsInValue(
          variant["content"],
          sanitizeHtml,
          opIndex,
          nodeId,
          `variants[${vi}].content`,
          collectedAllHtml,
        );
        if (err !== null) return err;
      }
    }
  }

  const htmlKeys = Object.keys(collectedAllHtml);
  if (
    blk["type"] === "html" &&
    htmlKeys.length === 1 &&
    htmlKeys[0] === "html" &&
    isPlainObject(blk["content"]) &&
    typeof blk["content"]["html"] === "string"
  ) {
    blk["htmlCleanHash"] = sha256Text(blk["content"]["html"].trim());
  } else if (htmlKeys.length > 0) {
    blk["htmlCleanHash"] = sha256CanonicalJson(collectedAllHtml);
  }

  return null;
}

function stringArraysEqual(a: readonly unknown[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function findConflictingPropsPatchVsMdxBody(
  componentType: string | undefined,
  propsPatch: Readonly<Record<string, unknown>>,
  mdxBody: readonly ArchwayMdxVBlock[],
): string | null {
  if (mdxBody.length === 0) return null;
  const isContainer =
    componentType !== undefined && EDITORIAL_JSX_CONTAINER_COMPONENT_SET.has(componentType);

  if (mdxBody.every((item) => item.kind === "bulletItem" || item.kind === "numberedItem")) {
    const plainItems = mdxBody.map((item) =>
      inlineToPlainText((item as { readonly inline: readonly ArchwayMdxInline[] }).inline),
    );
    if (
      hasOwn(propsPatch, "items") &&
      Array.isArray(propsPatch["items"]) &&
      !stringArraysEqual(propsPatch["items"], plainItems)
    ) {
      return "propsPatch.items conflicts with mdxBody list items in update_block.";
    }
    if (hasOwn(propsPatch, "text") && typeof propsPatch["text"] === "string") {
      const expectedText = plainItems.join("\n");
      const patchedLines = propsPatch["text"].split(/\r?\n/);
      if (propsPatch["text"] !== expectedText && !stringArraysEqual(patchedLines, plainItems)) {
        return "propsPatch.text conflicts with mdxBody list text in update_block.";
      }
    }
    return null;
  }

  if (mdxBody.length !== 1) return null;
  const vb = mdxBody[0]!;
  if (isContainer) {
    const itemText =
      "inline" in vb
        ? inlineToPlainText(vb.inline)
        : vb.kind === "code" || vb.kind === "rawMdx"
          ? vb.text
          : undefined;
    for (const k of ["text", "body"] as const) {
      if (
        hasOwn(propsPatch, k) &&
        typeof propsPatch[k] === "string" &&
        propsPatch[k] !== itemText
      ) {
        return `propsPatch.${k} conflicts with mdxBody[0] content in update_block.`;
      }
    }
    return null;
  }

  switch (vb.kind) {
    case "heading": {
      const plain = inlineToPlainText(vb.inline);
      if (typeof propsPatch["text"] === "string" && propsPatch["text"] !== plain) {
        return "propsPatch.text conflicts with mdxBody[0] heading text in update_block.";
      }
      if (typeof propsPatch["level"] === "number" && propsPatch["level"] !== vb.level) {
        return "propsPatch.level conflicts with mdxBody[0].level in update_block.";
      }
      return null;
    }
    case "paragraph":
    case "quote": {
      const plain = inlineToPlainText(vb.inline);
      for (const k of ["text", "body"] as const) {
        if (typeof propsPatch[k] === "string" && propsPatch[k] !== plain) {
          return `propsPatch.${k} conflicts with mdxBody[0] inline text in update_block.`;
        }
      }
      return null;
    }
    case "code": {
      for (const k of ["text", "code"] as const) {
        if (typeof propsPatch[k] === "string" && propsPatch[k] !== vb.text) {
          return `propsPatch.${k} conflicts with mdxBody[0] code text in update_block.`;
        }
      }
      if (typeof propsPatch["language"] === "string" && propsPatch["language"] !== vb.language) {
        return "propsPatch.language conflicts with mdxBody[0].language in update_block.";
      }
      return null;
    }
    case "rawMdx": {
      for (const k of ["text", "body"] as const) {
        if (typeof propsPatch[k] === "string" && propsPatch[k] !== vb.text) {
          return `propsPatch.${k} conflicts with mdxBody[0] rawMdx text in update_block.`;
        }
      }
      return null;
    }
    case "callout": {
      const plain = inlineToPlainText(vb.inline);
      for (const k of ["text", "body"] as const) {
        if (typeof propsPatch[k] === "string" && propsPatch[k] !== plain) {
          return `propsPatch.${k} conflicts with mdxBody[0] callout text in update_block.`;
        }
      }
      if (typeof propsPatch["title"] === "string" && propsPatch["title"] !== vb.title) {
        return "propsPatch.title conflicts with mdxBody[0].title in update_block.";
      }
      return null;
    }
    case "pullquote": {
      const plain = inlineToPlainText(vb.inline);
      for (const k of ["text", "quote", "body"] as const) {
        if (typeof propsPatch[k] === "string" && propsPatch[k] !== plain) {
          return `propsPatch.${k} conflicts with mdxBody[0] pullquote text in update_block.`;
        }
      }
      if (typeof propsPatch["author"] === "string" && propsPatch["author"] !== vb.author) {
        return "propsPatch.author conflicts with mdxBody[0].author in update_block.";
      }
      return null;
    }
    case "image": {
      for (const k of ["src", "imageUrl"] as const) {
        if (typeof propsPatch[k] === "string" && propsPatch[k] !== vb.src) {
          return `propsPatch.${k} conflicts with mdxBody[0].src in update_block.`;
        }
      }
      if (typeof propsPatch["alt"] === "string" && propsPatch["alt"] !== vb.alt) {
        return "propsPatch.alt conflicts with mdxBody[0].alt in update_block.";
      }
      if (typeof propsPatch["title"] === "string" && propsPatch["title"] !== vb.title) {
        return "propsPatch.title conflicts with mdxBody[0].title in update_block.";
      }
      if (typeof propsPatch["href"] === "string" && propsPatch["href"] !== vb.href) {
        return "propsPatch.href conflicts with mdxBody[0].href in update_block.";
      }
      return null;
    }
    case "figure": {
      for (const k of ["src", "imageUrl"] as const) {
        if (typeof propsPatch[k] === "string" && propsPatch[k] !== vb.src) {
          return `propsPatch.${k} conflicts with mdxBody[0].src in update_block.`;
        }
      }
      if (typeof propsPatch["alt"] === "string" && propsPatch["alt"] !== vb.alt) {
        return "propsPatch.alt conflicts with mdxBody[0].alt in update_block.";
      }
      if (typeof propsPatch["caption"] === "string" && propsPatch["caption"] !== vb.caption) {
        return "propsPatch.caption conflicts with mdxBody[0].caption in update_block.";
      }
      if (typeof propsPatch["width"] === "string" && propsPatch["width"] !== vb.width) {
        return "propsPatch.width conflicts with mdxBody[0].width in update_block.";
      }
      if (typeof propsPatch["height"] === "string" && propsPatch["height"] !== vb.height) {
        return "propsPatch.height conflicts with mdxBody[0].height in update_block.";
      }
      return null;
    }
    case "video": {
      if (typeof propsPatch["url"] === "string" && propsPatch["url"] !== vb.url) {
        return "propsPatch.url conflicts with mdxBody[0].url in update_block.";
      }
      return null;
    }
    case "divider":
    case "bulletItem":
    case "numberedItem":
      return null;
  }
}

/**
 * Pure helper to re-sanitize every `type: "html"` block (and any `html` content/variants) in an email
 * document using a caller-supplied sanitizer hook, recomputing `htmlCleanHash` deterministically.
 */
export function sanitizeEmailDocumentHtmlBlocks(
  doc: ArchwayEmailDocumentV1,
  sanitizeHtml: HtmlSanitizerHook,
): ArchwayEmailDocumentV1 {
  const safety = inspectObjectSafety(doc, "doc");
  if (safety !== null) {
    throw new Error(`Unsafe email document (${safety.kind}) at "${safety.path}".`);
  }
  const cloned = deepCloneJson(doc) as unknown as MutableDoc;
  for (const sec of cloned.sections) {
    for (const blk of sec.blocks ?? []) {
      const err = runHtmlSanitizerOnEmailBlock(blk, sanitizeHtml, 0, blk.blockId);
      if (err !== null) {
        throw new Error(err.message);
      }
    }
  }
  return cloned as unknown as ArchwayEmailDocumentV1;
}

/**
 * Pure helper to re-sanitize pinned universal email blocks via a caller-supplied sanitizer hook,
 * recomputing `htmlCleanHash` from `cleanHtml` inside `@archwayai/block-ast`.
 */
export function sanitizePinnedUniversalBlocks(
  entries: readonly PinnedUniversalBlockEntry[],
  sanitizeHtml: HtmlSanitizerHook,
): readonly PinnedUniversalBlockEntry[] {
  const out: PinnedUniversalBlockEntry[] = [];
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i]!;
    const blkCheck = validateEmailBlock(entry.block, `pinnedUniversalBlocks[${i}].block`);
    if (!blkCheck.ok) {
      throw new Error(
        `Invalid pinned universal block at index ${i}: ${blkCheck.errors.map((e) => e.message).join("; ")}`,
      );
    }
    const clonedBlock = deepCloneJson(blkCheck.value) as unknown as Record<string, unknown> & {
      blockId: string;
    };
    const err = runHtmlSanitizerOnEmailBlock(clonedBlock, sanitizeHtml, i, clonedBlock.blockId);
    if (err !== null) {
      throw new Error(err.message);
    }
    out.push({
      sharedId: entry.sharedId,
      versionId: entry.versionId,
      block: clonedBlock as unknown as ArchwayEmailBlock,
    });
  }
  return out;
}

// --- Shared AST Helpers ---

function collectAllNodeIds(doc: ArchwayDocumentV1): Set<string> {
  const ids = new Set<string>();
  for (const sec of doc.sections) {
    ids.add(sec.sectionId);
    const blocks = sec.blocks ?? [];
    for (const blk of blocks) {
      ids.add(blk.blockId);
    }
  }
  return ids;
}

type MutableSection = Record<string, unknown> & {
  sectionId: string;
  role?: SemanticRole;
  lock?: NodeLockPolicy;
  blocks?: Array<Record<string, unknown> & { blockId: string; lock?: NodeLockPolicy }>;
};

type MutableDoc = Record<string, unknown> & {
  schemaVersion: typeof PAGE_DOCUMENT_SCHEMA_VERSION | typeof EMAIL_DOCUMENT_SCHEMA_VERSION;
  sections: MutableSection[];
};

function findNode(
  doc: MutableDoc,
  targetId: string,
):
  | { readonly kind: "section"; readonly sectionIndex: number; readonly section: MutableSection }
  | {
      readonly kind: "block";
      readonly sectionIndex: number;
      readonly section: MutableSection;
      readonly blockIndex: number;
      readonly block: Record<string, unknown> & { blockId: string; lock?: NodeLockPolicy };
    }
  | null {
  for (let si = 0; si < doc.sections.length; si += 1) {
    const sec = doc.sections[si]!;
    if (sec.sectionId === targetId) {
      return { kind: "section", sectionIndex: si, section: sec };
    }
    const blocks = sec.blocks ?? [];
    for (let bi = 0; bi < blocks.length; bi += 1) {
      const blk = blocks[bi]!;
      if (blk.blockId === targetId) {
        return { kind: "block", sectionIndex: si, section: sec, blockIndex: bi, block: blk };
      }
    }
  }
  return null;
}

function changedRecordKeys(
  prevObj: Readonly<Record<string, unknown>> | undefined,
  nextObj: Readonly<Record<string, unknown>> | undefined,
): string[] {
  const keys = new Set<string>([...Object.keys(prevObj ?? {}), ...Object.keys(nextObj ?? {})]);
  const changed: string[] = [];
  for (const key of keys) {
    const a = prevObj?.[key];
    const b = nextObj?.[key];
    if (a === undefined && b === undefined) continue;
    if (!deepEqualJson(a, b)) {
      changed.push(key);
    }
  }
  return changed;
}

// --- Surgical AST Patch Engine ---

export function applyAstPatch<TDoc extends ArchwayDocumentV1>(
  doc: TDoc,
  patchRequest: AstPatchRequest,
  options: ApplyAstPatchOptions = {},
): AstPatchResult<TDoc> {
  // 1. Validate caller document without mutating it.
  const isPage = isPlainObject(doc) && doc["schemaVersion"] === PAGE_DOCUMENT_SCHEMA_VERSION;
  const isEmail = isPlainObject(doc) && doc["schemaVersion"] === EMAIL_DOCUMENT_SCHEMA_VERSION;
  if (!isPage && !isEmail) {
    return {
      ok: false,
      errors: [
        {
          code: "invalid_document",
          message: `Document schemaVersion must be "${PAGE_DOCUMENT_SCHEMA_VERSION}" or "${EMAIL_DOCUMENT_SCHEMA_VERSION}".`,
        },
      ],
    };
  }

  const pageOpts = options.urlPolicy !== undefined ? { urlPolicy: options.urlPolicy } : {};
  const docCheck = isPage
    ? validatePageDocument(doc, "page", pageOpts)
    : validateEmailDocument(doc);
  if (!docCheck.ok) {
    return {
      ok: false,
      errors: docCheck.errors.map((e) => ({
        code: e.code === "forbidden_key" ? "forbidden_key" : "invalid_document",
        path: e.path,
        message: e.message,
      })),
    };
  }

  // 2. Validate patch request & prototype-pollution safety.
  const patchCheck = validateAstPatchRequest(patchRequest, "patch", pageOpts);
  if (!patchCheck.ok) {
    return {
      ok: false,
      errors: patchCheck.errors.map((e) => ({
        code: e.code === "forbidden_key" ? "forbidden_key" : "invalid_patch",
        path: e.path,
        message: e.message,
      })),
    };
  }

  // 3. Enforce fail-closed optimistic concurrency for both integer AST revisions and opaque string store revisions.
  const validatedPatch = patchCheck.value;
  if (
    options.currentRevision !== undefined &&
    (!Number.isSafeInteger(options.currentRevision) || options.currentRevision < 0)
  ) {
    return {
      ok: false,
      errors: [
        {
          code: "invalid_patch",
          message: "options.currentRevision must be a non-negative safe integer.",
        },
      ],
    };
  }
  if (
    options.currentStoreRevision !== undefined &&
    !isSafeStoreRevision(options.currentStoreRevision)
  ) {
    return {
      ok: false,
      errors: [
        {
          code: "invalid_patch",
          message: "options.currentStoreRevision must be a valid opaque revision string.",
        },
      ],
    };
  }

  if (validatedPatch.expectedRevision !== undefined) {
    if (options.currentRevision === undefined) {
      return {
        ok: false,
        errors: [
          {
            code: "revision_conflict",
            message:
              "Fail-closed CAS: expectedRevision was supplied without options.currentRevision.",
          },
        ],
      };
    }
    if (validatedPatch.expectedRevision !== options.currentRevision) {
      return {
        ok: false,
        errors: [
          {
            code: "revision_conflict",
            message: `Revision mismatch: expected ${validatedPatch.expectedRevision}, current revision is ${options.currentRevision}.`,
          },
        ],
      };
    }
  }

  if (validatedPatch.expectedStoreRevision !== undefined) {
    if (options.currentStoreRevision === undefined) {
      return {
        ok: false,
        errors: [
          {
            code: "revision_conflict",
            message:
              "Fail-closed CAS: expectedStoreRevision was supplied without options.currentStoreRevision.",
          },
        ],
      };
    }
    if (validatedPatch.expectedStoreRevision !== options.currentStoreRevision) {
      return {
        ok: false,
        errors: [
          {
            code: "revision_conflict",
            message: `Store revision mismatch: expected "${validatedPatch.expectedStoreRevision}", current store revision is "${options.currentStoreRevision}".`,
          },
        ],
      };
    }
  }

  // 4. Work strictly on an isolated deep clone.
  const working = deepCloneJson(docCheck.value) as unknown as MutableDoc;
  const originalSecIds = working.sections.map((s) => s.sectionId);
  const knownIds = collectAllNodeIds(working as unknown as ArchwayDocumentV1);
  const diff: AstPatchDiffEntry[] = [];

  for (let opIndex = 0; opIndex < validatedPatch.ops.length; opIndex += 1) {
    const op = validatedPatch.ops[opIndex]!;

    switch (op.op) {
      case "insert_section": {
        const secVal = isPage
          ? validatePageSection(op.section, `ops[${opIndex}].section`, pageOpts)
          : validateEmailSection(op.section, `ops[${opIndex}].section`);
        if (!secVal.ok) {
          return {
            ok: false,
            errors: secVal.errors.map((e) => ({
              code: e.code === "forbidden_key" ? "forbidden_key" : "invalid_op",
              opIndex,
              path: e.path,
              message: e.message,
            })),
          };
        }
        const newSection = deepCloneJson(secVal.value) as unknown as MutableSection;
        const newIds = new Set<string>();
        if (knownIds.has(newSection.sectionId)) {
          return {
            ok: false,
            errors: [
              {
                code: "duplicate_id",
                opIndex,
                nodeId: newSection.sectionId,
                message: `Section ID "${newSection.sectionId}" already exists in document.`,
              },
            ],
          };
        }
        newIds.add(newSection.sectionId);
        for (const blk of newSection.blocks ?? []) {
          if (knownIds.has(blk.blockId) || newIds.has(blk.blockId)) {
            return {
              ok: false,
              errors: [
                {
                  code: "duplicate_id",
                  opIndex,
                  nodeId: blk.blockId,
                  message: `Block ID "${blk.blockId}" collides with an existing node ID.`,
                },
              ],
            };
          }
          newIds.add(blk.blockId);
        }

        if (isEmail) {
          for (const blk of newSection.blocks ?? []) {
            delete blk["htmlCleanHash"];
            const typeErr = validateEmailBlockHtmlTypes(blk, opIndex, blk.blockId);
            if (typeErr !== null) return { ok: false, errors: [typeErr] };
            if (emailBlockHasHtmlPayload(blk)) {
              if (!options.sanitizeHtml) {
                return {
                  ok: false,
                  errors: [
                    {
                      code: "html_sanitizer_required",
                      opIndex,
                      nodeId: blk.blockId,
                      message: `Inserting email HTML block "${blk.blockId}" requires options.sanitizeHtml.`,
                    },
                  ],
                };
              }
              const sanErr = runHtmlSanitizerOnEmailBlock(
                blk,
                options.sanitizeHtml,
                opIndex,
                blk.blockId,
              );
              if (sanErr !== null) return { ok: false, errors: [sanErr] };
            }
          }
        }

        let insertAt = working.sections.length;
        if (op.afterSectionId === null) {
          insertAt = 0;
        } else if (typeof op.afterSectionId === "string") {
          const idx = working.sections.findIndex((s) => s.sectionId === op.afterSectionId);
          if (idx === -1) {
            return {
              ok: false,
              errors: [
                {
                  code: "target_not_found",
                  opIndex,
                  nodeId: op.afterSectionId,
                  message: `Anchor section "${op.afterSectionId}" was not found.`,
                },
              ],
            };
          }
          insertAt = idx + 1;
        } else if (op.afterRole !== undefined) {
          const idx = working.sections.findIndex((s) => s.role === op.afterRole);
          if (idx === -1) {
            return {
              ok: false,
              errors: [
                {
                  code: "target_not_found",
                  opIndex,
                  message: `No section with role "${op.afterRole}" was found.`,
                },
              ],
            };
          }
          insertAt = idx + 1;
        }

        working.sections.splice(insertAt, 0, newSection);
        for (const id of newIds) knownIds.add(id);
        diff.push({
          op: "insert_section",
          targetId: newSection.sectionId,
          path: `sections[${insertAt}]`,
          before: null,
          after: deepCloneJson(newSection),
        });
        break;
      }

      case "update_section": {
        const idx = working.sections.findIndex((s) => s.sectionId === op.sectionId);
        if (idx === -1) {
          return {
            ok: false,
            errors: [
              {
                code: "target_not_found",
                opIndex,
                nodeId: op.sectionId,
                message: `Section "${op.sectionId}" was not found.`,
              },
            ],
          };
        }
        const sec = working.sections[idx]!;
        const lock = sec.lock;

        if (isEmail && (op.propsPatch !== undefined || op.styleOverrides !== undefined)) {
          return {
            ok: false,
            errors: [
              {
                code: "unsupported_for_document_kind",
                opIndex,
                nodeId: op.sectionId,
                message:
                  "Email sections do not carry propsPatch or styleOverrides; update child email blocks instead.",
              },
            ],
          };
        }
        if (isPage && op.layout !== undefined) {
          return {
            ok: false,
            errors: [
              {
                code: "unsupported_for_document_kind",
                opIndex,
                nodeId: op.sectionId,
                message: "Page sections do not carry email layout.",
              },
            ],
          };
        }

        const prevSecProps = isPlainObject(sec["props"])
          ? (sec["props"] as Readonly<Record<string, unknown>>)
          : {};
        const mergedSecProps =
          op.propsPatch !== undefined ? { ...prevSecProps, ...op.propsPatch } : prevSecProps;
        const changedSecPropKeys =
          op.propsPatch !== undefined ? changedRecordKeys(prevSecProps, mergedSecProps) : [];

        // Section own lock enforcement
        if (lock?.mode === "locked") {
          return {
            ok: false,
            errors: [makeLockError(op.sectionId, lock, "all mutations are blocked", { opIndex })],
          };
        }
        if (lock?.mode === "copy_only") {
          if (op.variant !== undefined) {
            return {
              ok: false,
              errors: [
                makeLockError(op.sectionId, lock, "variant changes are blocked", { opIndex }),
              ],
            };
          }
          if (op.styleOverrides !== undefined) {
            return {
              ok: false,
              errors: [
                makeLockError(op.sectionId, lock, "styleOverrides changes are blocked", {
                  opIndex,
                }),
              ],
            };
          }
          if (op.layout !== undefined) {
            return {
              ok: false,
              errors: [
                makeLockError(op.sectionId, lock, "layout changes are blocked", { opIndex }),
              ],
            };
          }
          if (op.showIf !== undefined) {
            return {
              ok: false,
              errors: [
                makeLockError(op.sectionId, lock, "showIf changes are blocked", { opIndex }),
              ],
            };
          }
          if (op.propsPatch !== undefined) {
            const propErr = checkSingleLockOnPageProps(
              op.sectionId,
              lock,
              Object.keys(op.propsPatch),
              {
                opIndex,
                ...(typeof sec["componentType"] === "string"
                  ? { componentType: sec["componentType"] }
                  : {}),
                existingNode: sec,
                prevProps: prevSecProps,
                incomingProps: mergedSecProps,
              },
            );
            if (propErr) return { ok: false, errors: [propErr] };
          }
        }
        if (lock?.mode === "style_locked") {
          if (op.styleOverrides !== undefined) {
            return {
              ok: false,
              errors: [
                makeLockError(op.sectionId, lock, "styleOverrides changes are blocked", {
                  opIndex,
                }),
              ],
            };
          }
          if (op.layout !== undefined) {
            return {
              ok: false,
              errors: [
                makeLockError(op.sectionId, lock, "layout changes are blocked", { opIndex }),
              ],
            };
          }
          if (op.variant !== undefined) {
            return {
              ok: false,
              errors: [
                makeLockError(op.sectionId, lock, "variant changes are blocked", { opIndex }),
              ],
            };
          }
          if (op.propsPatch !== undefined) {
            const propErr = checkSingleLockOnPageProps(
              op.sectionId,
              lock,
              Object.keys(op.propsPatch),
              {
                opIndex,
                ...(typeof sec["componentType"] === "string"
                  ? { componentType: sec["componentType"] }
                  : {}),
                existingNode: sec,
                prevProps: prevSecProps,
                incomingProps: mergedSecProps,
              },
            );
            if (propErr) return { ok: false, errors: [propErr] };
          }
        }

        // Protected-child guards on parent section
        const protectedChildBlock = (sec.blocks ?? []).find((b) => isProtectedLock(b.lock));
        if (protectedChildBlock && changedSecPropKeys.length > 0) {
          const visChildErr = checkVisualPropsOnProtectedChildParent(
            op.sectionId,
            protectedChildBlock.lock!,
            changedSecPropKeys,
            prevSecProps,
            mergedSecProps,
            { opIndex },
          );
          if (visChildErr) return { ok: false, errors: [visChildErr] };
        }
        if (op.styleOverrides !== undefined) {
          const childErr = checkChildBlockLocks(
            sec.blocks,
            isProtectedLock,
            `cannot change styleOverrides on section "${op.sectionId}" wrapping protected child block`,
            { opIndex },
          );
          if (childErr) return { ok: false, errors: [childErr] };
        }
        if (op.variant !== undefined) {
          const childErr = checkChildBlockLocks(
            sec.blocks,
            isProtectedLock,
            `cannot change variant on section "${op.sectionId}" wrapping protected child block`,
            { opIndex },
          );
          if (childErr) return { ok: false, errors: [childErr] };
        }
        if (op.layout !== undefined) {
          const childErr = checkChildBlockLocks(
            sec.blocks,
            isProtectedLock,
            `cannot change layout on section "${op.sectionId}" wrapping protected child block`,
            { opIndex },
          );
          if (childErr) return { ok: false, errors: [childErr] };
        }
        if (op.showIf !== undefined) {
          const childErr = checkChildBlockLocks(
            sec.blocks,
            isEmail ? isProtectedLock : isHardLock,
            isEmail
              ? `cannot change showIf on email section "${op.sectionId}" wrapping protected child block`
              : `cannot change showIf on section "${op.sectionId}" wrapping locked/copy_only child block`,
            { opIndex },
          );
          if (childErr) return { ok: false, errors: [childErr] };
        }

        if (op.propsPatch !== undefined) {
          const prevProps = isPlainObject(sec["props"]) ? deepCloneJson(sec["props"]) : {};
          const nextProps = { ...prevProps, ...deepCloneJson(op.propsPatch) };
          if (!deepEqualJson(prevProps, nextProps)) {
            sec["props"] = nextProps;
            diff.push({
              op: "update_section",
              targetId: op.sectionId,
              path: `sections[${idx}].props`,
              before: prevProps,
              after: deepCloneJson(nextProps),
            });
          }
        }
        if (op.variant !== undefined && sec["variant"] !== op.variant) {
          const before = sec["variant"] ?? null;
          sec["variant"] = op.variant;
          diff.push({
            op: "update_section",
            targetId: op.sectionId,
            path: `sections[${idx}].variant`,
            before,
            after: op.variant,
          });
        }
        if (op.styleOverrides !== undefined) {
          const before = sec["styleOverrides"] ? deepCloneJson(sec["styleOverrides"]) : null;
          if (op.styleOverrides === null) {
            delete sec["styleOverrides"];
            if (before !== null) {
              diff.push({
                op: "update_section",
                targetId: op.sectionId,
                path: `sections[${idx}].styleOverrides`,
                before,
                after: null,
              });
            }
          } else {
            const merged = {
              ...(isPlainObject(sec["styleOverrides"]) ? deepCloneJson(sec["styleOverrides"]) : {}),
              ...deepCloneJson(op.styleOverrides),
            };
            const styleCheck = validateStyleOverrides(merged, `sections[${idx}].styleOverrides`);
            if (!styleCheck.ok) {
              return {
                ok: false,
                errors: styleCheck.errors.map((e) => ({
                  code: "invalid_op",
                  opIndex,
                  nodeId: op.sectionId,
                  path: e.path,
                  message: e.message,
                })),
              };
            }
            sec["styleOverrides"] = merged;
            if (!deepEqualJson(before, merged)) {
              diff.push({
                op: "update_section",
                targetId: op.sectionId,
                path: `sections[${idx}].styleOverrides`,
                before,
                after: deepCloneJson(merged),
              });
            }
          }
        }
        if (op.layout !== undefined) {
          const before = sec["layout"] ? deepCloneJson(sec["layout"]) : null;
          if (op.layout === null) {
            delete sec["layout"];
            if (before !== null) {
              diff.push({
                op: "update_section",
                targetId: op.sectionId,
                path: `sections[${idx}].layout`,
                before,
                after: null,
              });
            }
          } else {
            const merged = {
              ...(isPlainObject(sec["layout"]) ? deepCloneJson(sec["layout"]) : {}),
              ...deepCloneJson(op.layout),
            };
            const layoutCheck = validateEmailSectionLayout(merged, `sections[${idx}].layout`);
            if (!layoutCheck.ok) {
              return {
                ok: false,
                errors: layoutCheck.errors.map((e) => ({
                  code: "invalid_op",
                  opIndex,
                  nodeId: op.sectionId,
                  path: e.path,
                  message: e.message,
                })),
              };
            }
            sec["layout"] = merged;
            if (!deepEqualJson(before, merged)) {
              diff.push({
                op: "update_section",
                targetId: op.sectionId,
                path: `sections[${idx}].layout`,
                before,
                after: deepCloneJson(merged),
              });
            }
          }
        }
        if (op.showIf !== undefined) {
          const before = sec["showIf"] ? deepCloneJson(sec["showIf"]) : null;
          if (op.showIf === null) {
            delete sec["showIf"];
            if (before !== null) {
              diff.push({
                op: "update_section",
                targetId: op.sectionId,
                path: `sections[${idx}].showIf`,
                before,
                after: null,
              });
            }
          } else {
            const nextShowIf = deepCloneJson(op.showIf);
            sec["showIf"] = nextShowIf;
            if (!deepEqualJson(before, nextShowIf)) {
              diff.push({
                op: "update_section",
                targetId: op.sectionId,
                path: `sections[${idx}].showIf`,
                before,
                after: deepCloneJson(nextShowIf),
              });
            }
          }
        }
        break;
      }

      case "swap_component": {
        const found = findNode(working, op.targetId);
        if (!found) {
          return {
            ok: false,
            errors: [
              {
                code: "target_not_found",
                opIndex,
                nodeId: op.targetId,
                message: `Target node "${op.targetId}" was not found.`,
              },
            ],
          };
        }

        const parentLock = found.kind === "block" ? found.section.lock : undefined;
        if (isProtectedLock(parentLock)) {
          return {
            ok: false,
            errors: [
              makeLockError(
                found.section.sectionId,
                parentLock,
                `cannot swap component inside "${parentLock.mode}" parent section`,
                { opIndex },
              ),
            ],
          };
        }

        const targetNode = found.kind === "section" ? found.section : found.block;
        const lock = targetNode.lock;
        if (isProtectedLock(lock)) {
          return {
            ok: false,
            errors: [makeLockError(op.targetId, lock, "swap_component is blocked", { opIndex })],
          };
        }

        // Unlocked section wrapping any protected child cannot swap componentType.
        if (found.kind === "section") {
          const childErr = checkChildBlockLocks(
            found.section.blocks,
            isProtectedLock,
            `cannot swap componentType on section "${op.targetId}" wrapping protected child block`,
            { opIndex },
          );
          if (childErr) return { ok: false, errors: [childErr] };
          if (isEmail && Object.keys(op.props).length > 0) {
            return {
              ok: false,
              errors: [
                {
                  code: "unsupported_for_document_kind",
                  opIndex,
                  nodeId: op.targetId,
                  message:
                    "Email sections do not carry props; pass empty props when swapping an email section componentType.",
                },
              ],
            };
          }
        }

        const hadMdxBody = isPage && found.kind === "block" && targetNode["mdxBody"] !== undefined;
        const before: Record<string, unknown> = {
          componentType: targetNode["componentType"] ?? null,
          variant: targetNode["variant"] ?? null,
          props: isPage
            ? deepCloneJson(targetNode["props"] ?? {})
            : found.kind === "block"
              ? deepCloneJson(targetNode["content"] ?? {})
              : {},
          ...(hadMdxBody ? { mdxBody: deepCloneJson(targetNode["mdxBody"]) } : {}),
        };

        const nextProps = deepCloneJson(op.props) as Record<string, unknown>;

        if (isEmail && found.kind === "block") {
          const propsTypeErr = validateHtmlPayloadTypesInValue(
            nextProps,
            `ops[${opIndex}].props`,
            opIndex,
            op.targetId,
          );
          if (propsTypeErr !== null) return { ok: false, errors: [propsTypeErr] };
          const existingTypeErr = validateEmailBlockHtmlTypes(targetNode, opIndex, op.targetId);
          if (existingTypeErr !== null) return { ok: false, errors: [existingTypeErr] };
          delete targetNode["htmlCleanHash"];
          const swapTouchesHtml =
            targetNode["type"] === "html" ||
            valueHasHtmlKey(nextProps) ||
            emailBlockHasHtmlPayload(targetNode);
          if (swapTouchesHtml && !options.sanitizeHtml) {
            return {
              ok: false,
              errors: [
                {
                  code: "html_sanitizer_required",
                  opIndex,
                  nodeId: op.targetId,
                  message: `Swapping email HTML block "${op.targetId}" requires options.sanitizeHtml.`,
                },
              ],
            };
          }
        }

        // Preserve archway.mdx_raw@1 mdxBody[0].text into props.text before clearing stale mdxBody.
        if (isPage && found.kind === "block") {
          if (
            targetNode["componentType"] === "archway.mdx_raw@1" &&
            (!hasOwn(nextProps, "text") || nextProps["text"] === undefined) &&
            Array.isArray(targetNode["mdxBody"]) &&
            targetNode["mdxBody"].length > 0 &&
            isPlainObject(targetNode["mdxBody"][0]) &&
            targetNode["mdxBody"][0]["kind"] === "rawMdx" &&
            typeof targetNode["mdxBody"][0]["text"] === "string"
          ) {
            nextProps["text"] = targetNode["mdxBody"][0]["text"];
          }
          delete targetNode["mdxBody"];
        }

        targetNode["componentType"] = op.componentType;
        if (op.variant !== undefined) {
          targetNode["variant"] = op.variant;
        } else {
          delete targetNode["variant"];
        }
        if (isPage) {
          targetNode["props"] = nextProps;
        } else if (found.kind === "block") {
          targetNode["content"] = nextProps;
          if (emailBlockHasHtmlPayload(targetNode) && options.sanitizeHtml) {
            const sanErr = runHtmlSanitizerOnEmailBlock(
              targetNode,
              options.sanitizeHtml,
              opIndex,
              op.targetId,
            );
            if (sanErr !== null) return { ok: false, errors: [sanErr] };
          }
        }

        const path =
          found.kind === "section"
            ? `sections[${found.sectionIndex}]`
            : `sections[${found.sectionIndex}].blocks[${found.blockIndex}]`;
        diff.push({
          op: "swap_component",
          targetId: op.targetId,
          path,
          before,
          after: {
            componentType: op.componentType,
            variant: op.variant ?? null,
            props: isPage
              ? deepCloneJson(targetNode["props"] ?? {})
              : found.kind === "block"
                ? deepCloneJson(targetNode["content"] ?? {})
                : {},
            ...(hadMdxBody ? { mdxBody: null } : {}),
          },
        });
        break;
      }

      case "move_section": {
        const fromIdx = working.sections.findIndex((s) => s.sectionId === op.sectionId);
        if (fromIdx === -1) {
          return {
            ok: false,
            errors: [
              {
                code: "target_not_found",
                opIndex,
                nodeId: op.sectionId,
                message: `Section "${op.sectionId}" was not found.`,
              },
            ],
          };
        }
        const sec = working.sections[fromIdx]!;
        if (isProtectedLock(sec.lock)) {
          return {
            ok: false,
            errors: [
              makeLockError(op.sectionId, sec.lock, "move_section is blocked", {
                opIndex,
                ...(sec.lock.mode === "style_locked" ? { code: "style_locked_node_moved" } : {}),
              }),
            ],
          };
        }
        const childMoveErr = checkChildBlockLocks(
          sec.blocks,
          isProtectedLock,
          `cannot move section "${op.sectionId}" containing protected child block`,
          { opIndex },
        );
        if (childMoveErr) return { ok: false, errors: [childMoveErr] };

        const candidateSections = [...working.sections];
        let targetIdx: number;
        if (op.toIndex !== undefined) {
          if (op.toIndex < 0 || op.toIndex >= candidateSections.length) {
            return {
              ok: false,
              errors: [
                {
                  code: "invalid_op",
                  opIndex,
                  nodeId: op.sectionId,
                  message: `toIndex ${op.toIndex} is out of bounds for ${candidateSections.length} sections.`,
                },
              ],
            };
          }
          targetIdx = op.toIndex;
          const [moved] = candidateSections.splice(fromIdx, 1);
          candidateSections.splice(targetIdx, 0, moved!);
        } else if (op.afterSectionId === null) {
          targetIdx = 0;
          const [moved] = candidateSections.splice(fromIdx, 1);
          candidateSections.splice(0, 0, moved!);
        } else {
          if (op.afterSectionId === op.sectionId) {
            return {
              ok: false,
              errors: [
                {
                  code: "invalid_op",
                  opIndex,
                  nodeId: op.sectionId,
                  message: "Cannot move a section relative to itself.",
                },
              ],
            };
          }
          const exists = candidateSections.some((s) => s.sectionId === op.afterSectionId);
          if (!exists) {
            return {
              ok: false,
              errors: [
                {
                  code: "target_not_found",
                  opIndex,
                  nodeId: op.afterSectionId!,
                  message: `Anchor section "${op.afterSectionId}" was not found.`,
                },
              ],
            };
          }
          const [moved] = candidateSections.splice(fromIdx, 1);
          const anchorIdx = candidateSections.findIndex((s) => s.sectionId === op.afterSectionId);
          targetIdx = anchorIdx + 1;
          candidateSections.splice(targetIdx, 0, moved!);
        }

        // Reject any move that displaces the surviving order of a protected section (or section with protected children).
        const candidateSecIds = candidateSections.map((s) => s.sectionId);
        for (const other of candidateSections) {
          const otherProtected = isProtectedLock(other.lock);
          const otherProtectedChild = (other.blocks ?? []).find((b) => isProtectedLock(b.lock));
          if (!otherProtected && !otherProtectedChild) continue;
          if (survivingOrderChanged(originalSecIds, candidateSecIds, other.sectionId)) {
            const hasHard =
              isHardLock(other.lock) || (other.blocks ?? []).some((b) => isHardLock(b.lock));
            const lock = otherProtected ? other.lock! : otherProtectedChild!.lock!;
            return {
              ok: false,
              errors: [
                makeLockError(
                  other.sectionId,
                  lock,
                  `move_section of "${op.sectionId}" cannot displace protected section "${other.sectionId}"`,
                  {
                    opIndex,
                    ...(!hasHard ? { code: "style_locked_node_moved" } : {}),
                  },
                ),
              ],
            };
          }
        }

        working.sections = candidateSections;
        if (fromIdx !== targetIdx) {
          diff.push({
            op: "move_section",
            targetId: op.sectionId,
            path: "sections",
            before: { index: fromIdx },
            after: { index: targetIdx },
          });
        }
        break;
      }

      case "delete_node": {
        const found = findNode(working, op.targetId);
        if (!found) {
          return {
            ok: false,
            errors: [
              {
                code: "target_not_found",
                opIndex,
                nodeId: op.targetId,
                message: `Target node "${op.targetId}" was not found.`,
              },
            ],
          };
        }

        // Block all non-unlocked lock modes (including style_locked) on delete_node.
        if (found.kind === "section") {
          const lock = found.section.lock;
          if (isProtectedLock(lock)) {
            return {
              ok: false,
              errors: [makeLockError(op.targetId, lock, "delete_node is blocked", { opIndex })],
            };
          }
          const childErr = checkChildBlockLocks(
            found.section.blocks,
            isProtectedLock,
            `cannot delete section "${op.targetId}" containing protected child block`,
            { opIndex },
          );
          if (childErr) return { ok: false, errors: [childErr] };
          if (working.sections.length <= 1) {
            return {
              ok: false,
              errors: [
                {
                  code: "empty_sections",
                  opIndex,
                  nodeId: op.targetId,
                  message: "Cannot delete the last remaining section in the document.",
                },
              ],
            };
          }

          const [removed] = working.sections.splice(found.sectionIndex, 1);
          knownIds.delete(removed!.sectionId);
          for (const blk of removed!.blocks ?? []) {
            knownIds.delete(blk.blockId);
          }
          diff.push({
            op: "delete_node",
            targetId: op.targetId,
            path: `sections[${found.sectionIndex}]`,
            before: deepCloneJson(removed),
            after: null,
          });
        } else {
          const parentLock = found.section.lock;
          if (isProtectedLock(parentLock)) {
            return {
              ok: false,
              errors: [
                makeLockError(
                  found.section.sectionId,
                  parentLock,
                  `cannot delete block inside "${parentLock.mode}" section`,
                  { opIndex },
                ),
              ],
            };
          }
          const blockLock = found.block.lock;
          if (isProtectedLock(blockLock)) {
            return {
              ok: false,
              errors: [
                makeLockError(op.targetId, blockLock, "delete_node is blocked", { opIndex }),
              ],
            };
          }
          const blocks = found.section.blocks!;
          if (isEmail && blocks.length <= 1) {
            return {
              ok: false,
              errors: [
                {
                  code: "empty_blocks",
                  opIndex,
                  nodeId: op.targetId,
                  message: "Cannot delete the last remaining block in an email section.",
                },
              ],
            };
          }

          const [removed] = blocks.splice(found.blockIndex, 1);
          knownIds.delete(removed!.blockId);
          diff.push({
            op: "delete_node",
            targetId: op.targetId,
            path: `sections[${found.sectionIndex}].blocks[${found.blockIndex}]`,
            before: deepCloneJson(removed),
            after: null,
          });
        }
        break;
      }

      case "insert_block": {
        const secIdx = working.sections.findIndex((s) => s.sectionId === op.sectionId);
        if (secIdx === -1) {
          return {
            ok: false,
            errors: [
              {
                code: "target_not_found",
                opIndex,
                nodeId: op.sectionId,
                message: `Section "${op.sectionId}" was not found.`,
              },
            ],
          };
        }
        const sec = working.sections[secIdx]!;
        // Block all non-unlocked lock modes (including style_locked) on insert_block.
        if (isProtectedLock(sec.lock)) {
          return {
            ok: false,
            errors: [makeLockError(op.sectionId, sec.lock, "insert_block is blocked", { opIndex })],
          };
        }

        const blkVal = isPage
          ? validatePageBlock(op.block, `ops[${opIndex}].block`, pageOpts)
          : validateEmailBlock(op.block, `ops[${opIndex}].block`);
        if (!blkVal.ok) {
          return {
            ok: false,
            errors: blkVal.errors.map((e) => ({
              code: e.code === "forbidden_key" ? "forbidden_key" : "invalid_op",
              opIndex,
              path: e.path,
              message: e.message,
            })),
          };
        }
        const newBlock = deepCloneJson(blkVal.value) as unknown as Record<string, unknown> & {
          blockId: string;
        };
        if (knownIds.has(newBlock.blockId)) {
          return {
            ok: false,
            errors: [
              {
                code: "duplicate_id",
                opIndex,
                nodeId: newBlock.blockId,
                message: `Block ID "${newBlock.blockId}" already exists in document.`,
              },
            ],
          };
        }

        if (isEmail) {
          delete newBlock["htmlCleanHash"];
          const typeErr = validateEmailBlockHtmlTypes(newBlock, opIndex, newBlock.blockId);
          if (typeErr !== null) return { ok: false, errors: [typeErr] };
          if (emailBlockHasHtmlPayload(newBlock)) {
            if (!options.sanitizeHtml) {
              return {
                ok: false,
                errors: [
                  {
                    code: "html_sanitizer_required",
                    opIndex,
                    nodeId: newBlock.blockId,
                    message: `Inserting email HTML block "${newBlock.blockId}" requires options.sanitizeHtml.`,
                  },
                ],
              };
            }
            const sanErr = runHtmlSanitizerOnEmailBlock(
              newBlock,
              options.sanitizeHtml,
              opIndex,
              newBlock.blockId,
            );
            if (sanErr !== null) return { ok: false, errors: [sanErr] };
          }
        }

        if (!Array.isArray(sec.blocks)) {
          sec.blocks = [];
        }
        let insertAt = sec.blocks.length;
        if (op.afterBlockId === null) {
          insertAt = 0;
        } else if (typeof op.afterBlockId === "string") {
          const anchor = sec.blocks.findIndex((b) => b.blockId === op.afterBlockId);
          if (anchor === -1) {
            return {
              ok: false,
              errors: [
                {
                  code: "target_not_found",
                  opIndex,
                  nodeId: op.afterBlockId,
                  message: `Anchor block "${op.afterBlockId}" was not found in section "${op.sectionId}".`,
                },
              ],
            };
          }
          insertAt = anchor + 1;
        }

        sec.blocks.splice(insertAt, 0, newBlock);
        knownIds.add(newBlock.blockId);
        diff.push({
          op: "insert_block",
          targetId: newBlock.blockId,
          path: `sections[${secIdx}].blocks[${insertAt}]`,
          before: null,
          after: deepCloneJson(newBlock),
        });
        break;
      }

      case "update_block": {
        const secIdx = working.sections.findIndex((s) => s.sectionId === op.sectionId);
        if (secIdx === -1) {
          return {
            ok: false,
            errors: [
              {
                code: "target_not_found",
                opIndex,
                nodeId: op.sectionId,
                message: `Section "${op.sectionId}" was not found.`,
              },
            ],
          };
        }
        const sec = working.sections[secIdx]!;
        if (sec.lock?.mode === "locked") {
          return {
            ok: false,
            errors: [
              makeLockError(
                op.sectionId,
                sec.lock,
                `cannot mutate block "${op.blockId}" inside locked section`,
                { opIndex },
              ),
            ],
          };
        }
        const blocks = sec.blocks ?? [];
        const blkIdx = blocks.findIndex((b) => b.blockId === op.blockId);
        if (blkIdx === -1) {
          return {
            ok: false,
            errors: [
              {
                code: "target_not_found",
                opIndex,
                nodeId: op.blockId,
                message: `Block "${op.blockId}" was not found in section "${op.sectionId}".`,
              },
            ],
          };
        }
        const blk = blocks[blkIdx]!;

        if (isEmail && op.mdxBody !== undefined) {
          return {
            ok: false,
            errors: [
              {
                code: "unsupported_for_document_kind",
                opIndex,
                nodeId: op.blockId,
                message: "Email blocks do not support mdxBody.",
              },
            ],
          };
        }
        if (isPage && (op.style !== undefined || op.column !== undefined)) {
          return {
            ok: false,
            errors: [
              {
                code: "unsupported_for_document_kind",
                opIndex,
                nodeId: op.blockId,
                message: "Page blocks do not support email style or column properties.",
              },
            ],
          };
        }

        // Orthogonal evaluation of both parent section lock and child block lock.
        const activeLocks: readonly (NodeLockPolicy | undefined)[] = [sec.lock, blk.lock];
        const hasAnyProtectedLock = activeLocks.some((l) => isProtectedLock(l));
        const compType =
          typeof blk["componentType"] === "string" ? blk["componentType"] : undefined;

        for (const lock of activeLocks) {
          if (!lock || lock.mode === "unlocked") continue;
          if (lock.mode === "locked") {
            return {
              ok: false,
              errors: [makeLockError(op.blockId, lock, "all mutations are blocked", { opIndex })],
            };
          }
          if (op.variant !== undefined) {
            return {
              ok: false,
              errors: [makeLockError(op.blockId, lock, "variant changes are blocked", { opIndex })],
            };
          }
          if (op.style !== undefined) {
            return {
              ok: false,
              errors: [makeLockError(op.blockId, lock, "style changes are blocked", { opIndex })],
            };
          }
          if (op.column !== undefined) {
            return {
              ok: false,
              errors: [makeLockError(op.blockId, lock, "column changes are blocked", { opIndex })],
            };
          }
          if (lock.mode === "copy_only" && op.showIf !== undefined) {
            return {
              ok: false,
              errors: [makeLockError(op.blockId, lock, "showIf changes are blocked", { opIndex })],
            };
          }
        }

        const propsKey = isPage ? "props" : "content";
        const prevBlkSnapshot = deepCloneJson(blk);
        const prevPropsSnapshot = isPlainObject(blk[propsKey]) ? deepCloneJson(blk[propsKey]) : {};
        const prevVariantSnapshot = blk["variant"] ?? null;
        const prevMdxSnapshot = Array.isArray(blk["mdxBody"])
          ? (deepCloneJson(blk["mdxBody"]) as readonly ArchwayMdxVBlock[])
          : undefined;

        if (isPage && op.mdxBody !== undefined && hasAnyProtectedLock) {
          const mdxErr = checkMdxBodyMutationAgainstLocks(
            op.blockId,
            compType,
            activeLocks,
            prevBlkSnapshot,
            prevMdxSnapshot,
            op.mdxBody,
            { opIndex },
          );
          if (mdxErr !== null) return { ok: false, errors: [mdxErr] };
        }

        if (op.propsPatch !== undefined) {
          const keys = Object.keys(op.propsPatch);
          const mergedCandidateProps = { ...prevPropsSnapshot, ...op.propsPatch };
          const propErr = isPage
            ? checkOrthogonalLocksOnPageProps(op.blockId, activeLocks, keys, {
                opIndex,
                ...(compType !== undefined ? { componentType: compType } : {}),
                existingNode: prevBlkSnapshot,
                prevProps: prevPropsSnapshot,
                incomingProps: mergedCandidateProps,
              })
            : checkOrthogonalLocksOnEmailContent(
                op.blockId,
                activeLocks,
                blk["type"] as EmailBlockType,
                keys,
                {
                  opIndex,
                  prevContent: prevPropsSnapshot,
                  nextContent: mergedCandidateProps,
                },
              );
          if (propErr !== null) return { ok: false, errors: [propErr] };
        }

        let updateTouchesHtml = false;
        if (isEmail) {
          if (op.propsPatch !== undefined) {
            const typeErr = validateHtmlPayloadTypesInValue(
              op.propsPatch,
              `ops[${opIndex}].propsPatch`,
              opIndex,
              op.blockId,
            );
            if (typeErr !== null) return { ok: false, errors: [typeErr] };
          }
          updateTouchesHtml =
            (blk["type"] === "html" && op.propsPatch !== undefined) ||
            (op.propsPatch !== undefined && valueHasHtmlKey(op.propsPatch));
          if (updateTouchesHtml && !options.sanitizeHtml) {
            return {
              ok: false,
              errors: [
                {
                  code: "html_sanitizer_required",
                  opIndex,
                  nodeId: op.blockId,
                  message: `Updating email HTML block "${op.blockId}" requires options.sanitizeHtml.`,
                },
              ],
            };
          }
        }

        if (isPage) {
          const singleOpMdx =
            op.mdxBody && op.mdxBody.length === 1 && isPlainObject(op.mdxBody[0])
              ? (op.mdxBody[0] as Record<string, unknown>)
              : null;
          const isCalloutTarget =
            compType === "archway.mdx_callout@1" ||
            singleOpMdx?.["kind"] === "callout" ||
            (op.propsPatch !== undefined && hasOwn(op.propsPatch, "calloutType"));
          if (isCalloutTarget) {
            const calloutFromVariant = op.variant;
            const calloutFromProp =
              op.propsPatch && typeof op.propsPatch["calloutType"] === "string"
                ? op.propsPatch["calloutType"]
                : undefined;
            const calloutFromMdx =
              singleOpMdx?.["kind"] === "callout" && typeof singleOpMdx["calloutType"] === "string"
                ? singleOpMdx["calloutType"]
                : undefined;
            if (
              (calloutFromVariant !== undefined &&
                calloutFromProp !== undefined &&
                calloutFromVariant !== calloutFromProp) ||
              (calloutFromVariant !== undefined &&
                calloutFromMdx !== undefined &&
                calloutFromVariant !== calloutFromMdx) ||
              (calloutFromProp !== undefined &&
                calloutFromMdx !== undefined &&
                calloutFromProp !== calloutFromMdx)
            ) {
              return {
                ok: false,
                errors: [
                  {
                    code: "invalid_op",
                    opIndex,
                    nodeId: op.blockId,
                    message:
                      "Conflicting calloutType across variant, propsPatch.calloutType, and mdxBody in update_block.",
                  },
                ],
              };
            }
          }

          const isListTarget =
            compType === "archway.mdx_list@1" ||
            (op.propsPatch !== undefined && hasOwn(op.propsPatch, "ordered")) ||
            (op.mdxBody !== undefined &&
              op.mdxBody.length > 0 &&
              op.mdxBody.every(
                (item) => item.kind === "bulletItem" || item.kind === "numberedItem",
              ));
          if (isListTarget) {
            const orderedFromVariant =
              op.variant === "numbered" || op.variant === "ordered"
                ? true
                : op.variant === "bullet" || op.variant === "unordered"
                  ? false
                  : undefined;
            const orderedFromProp =
              op.propsPatch && typeof op.propsPatch["ordered"] === "boolean"
                ? op.propsPatch["ordered"]
                : undefined;
            let orderedFromMdx: boolean | undefined;
            if (op.mdxBody && op.mdxBody.length > 0) {
              const allNumbered = op.mdxBody.every((item) => item.kind === "numberedItem");
              const allBullet = op.mdxBody.every((item) => item.kind === "bulletItem");
              if (allNumbered) orderedFromMdx = true;
              else if (allBullet) orderedFromMdx = false;
            }
            if (
              (orderedFromVariant !== undefined &&
                orderedFromProp !== undefined &&
                orderedFromVariant !== orderedFromProp) ||
              (orderedFromVariant !== undefined &&
                orderedFromMdx !== undefined &&
                orderedFromVariant !== orderedFromMdx) ||
              (orderedFromProp !== undefined &&
                orderedFromMdx !== undefined &&
                orderedFromProp !== orderedFromMdx)
            ) {
              return {
                ok: false,
                errors: [
                  {
                    code: "invalid_op",
                    opIndex,
                    nodeId: op.blockId,
                    message:
                      "Conflicting list ordering across variant, propsPatch.ordered, and mdxBody in update_block.",
                  },
                ],
              };
            }
          }
          if (op.propsPatch !== undefined && op.mdxBody !== undefined) {
            const propsMdxConflict = findConflictingPropsPatchVsMdxBody(
              compType,
              op.propsPatch,
              op.mdxBody,
            );
            if (propsMdxConflict !== null) {
              return {
                ok: false,
                errors: [
                  {
                    code: "invalid_op",
                    opIndex,
                    nodeId: op.blockId,
                    message: propsMdxConflict,
                  },
                ],
              };
            }
          }
        }

        if (op.propsPatch !== undefined) {
          const nextProps = { ...prevPropsSnapshot, ...deepCloneJson(op.propsPatch) };
          blk[propsKey] = nextProps;
        }
        if (op.variant !== undefined) {
          blk["variant"] = op.variant;
        }
        if (isPage && op.mdxBody !== undefined) {
          blk["mdxBody"] = deepCloneJson(op.mdxBody);
          syncPropsAndVariantFromMdxBody(blk, prevMdxSnapshot);
        }
        let flattenedRichInline = false;
        if (
          isPage &&
          op.mdxBody === undefined &&
          (op.propsPatch !== undefined || op.variant !== undefined)
        ) {
          flattenedRichInline = syncMdxBodyFromPropsAndVariant(blk, op.propsPatch, op.variant);
        }

        // Re-verify synced props, variant, and mdxBody against active orthogonal locks so sync cannot bypass locks.
        if (isPage && hasAnyProtectedLock) {
          if (flattenedRichInline) {
            const blockingLock = activeLocks.find((l) => isProtectedLock(l))!;
            return {
              ok: false,
              errors: [
                makeLockError(
                  op.blockId,
                  blockingLock,
                  "propsPatch.text cannot flatten mixed inline formatting or links under a lock; update mdxBody directly",
                  { opIndex },
                ),
              ],
            };
          }
          const syncedVariant = blk["variant"] ?? null;
          if (prevVariantSnapshot !== syncedVariant) {
            const blockingLock = activeLocks.find((l) => isProtectedLock(l))!;
            return {
              ok: false,
              errors: [
                makeLockError(
                  op.blockId,
                  blockingLock,
                  "variant change via mdxBody/props sync is blocked",
                  { opIndex },
                ),
              ],
            };
          }
          const syncedProps = isPlainObject(blk["props"])
            ? (blk["props"] as Readonly<Record<string, unknown>>)
            : {};
          const syncedChangedKeys = changedRecordKeys(prevPropsSnapshot, syncedProps);
          if (syncedChangedKeys.length > 0) {
            const syncedErr = checkOrthogonalLocksOnPageProps(
              op.blockId,
              activeLocks,
              syncedChangedKeys,
              {
                opIndex,
                ...(compType !== undefined ? { componentType: compType } : {}),
                existingNode: prevBlkSnapshot,
                prevProps: prevPropsSnapshot,
                incomingProps: syncedProps,
              },
            );
            if (syncedErr !== null) return { ok: false, errors: [syncedErr] };
          }
        }

        if (isEmail && updateTouchesHtml && options.sanitizeHtml && emailBlockHasHtmlPayload(blk)) {
          const sanErr = runHtmlSanitizerOnEmailBlock(
            blk,
            options.sanitizeHtml,
            opIndex,
            op.blockId,
          );
          if (sanErr !== null) return { ok: false, errors: [sanErr] };
        }

        const afterPropsSnapshot = isPlainObject(blk[propsKey]) ? deepCloneJson(blk[propsKey]) : {};
        if (!deepEqualJson(prevPropsSnapshot, afterPropsSnapshot)) {
          diff.push({
            op: "update_block",
            targetId: op.blockId,
            path: `sections[${secIdx}].blocks[${blkIdx}].${propsKey}`,
            before: prevPropsSnapshot,
            after: afterPropsSnapshot,
          });
        }
        const afterVariantSnapshot = blk["variant"] ?? null;
        if (prevVariantSnapshot !== afterVariantSnapshot) {
          diff.push({
            op: "update_block",
            targetId: op.blockId,
            path: `sections[${secIdx}].blocks[${blkIdx}].variant`,
            before: prevVariantSnapshot,
            after: afterVariantSnapshot,
          });
        }
        if (isPage) {
          const afterMdxSnapshot = Array.isArray(blk["mdxBody"])
            ? deepCloneJson(blk["mdxBody"])
            : null;
          if (!deepEqualJson(prevMdxSnapshot ?? null, afterMdxSnapshot)) {
            diff.push({
              op: "update_block",
              targetId: op.blockId,
              path: `sections[${secIdx}].blocks[${blkIdx}].mdxBody`,
              before: prevMdxSnapshot ?? null,
              after: afterMdxSnapshot,
            });
          }
        }

        if (op.style !== undefined) {
          const before = blk["style"] ? deepCloneJson(blk["style"]) : null;
          if (op.style === null) {
            delete blk["style"];
            if (before !== null) {
              diff.push({
                op: "update_block",
                targetId: op.blockId,
                path: `sections[${secIdx}].blocks[${blkIdx}].style`,
                before,
                after: null,
              });
            }
          } else {
            const merged = {
              ...(isPlainObject(blk["style"]) ? deepCloneJson(blk["style"]) : {}),
              ...deepCloneJson(op.style),
            };
            const styleCheck = validateEmailBlockStyle(
              merged,
              `sections[${secIdx}].blocks[${blkIdx}].style`,
            );
            if (!styleCheck.ok) {
              return {
                ok: false,
                errors: styleCheck.errors.map((e) => ({
                  code: "invalid_op",
                  opIndex,
                  nodeId: op.blockId,
                  path: e.path,
                  message: e.message,
                })),
              };
            }
            blk["style"] = merged;
            if (!deepEqualJson(before, merged)) {
              diff.push({
                op: "update_block",
                targetId: op.blockId,
                path: `sections[${secIdx}].blocks[${blkIdx}].style`,
                before,
                after: deepCloneJson(merged),
              });
            }
          }
        }

        if (op.column !== undefined) {
          const before = blk["column"] ?? null;
          if (op.column === null) {
            delete blk["column"];
            if (before !== null) {
              diff.push({
                op: "update_block",
                targetId: op.blockId,
                path: `sections[${secIdx}].blocks[${blkIdx}].column`,
                before,
                after: null,
              });
            }
          } else {
            blk["column"] = op.column;
            if (before !== op.column) {
              diff.push({
                op: "update_block",
                targetId: op.blockId,
                path: `sections[${secIdx}].blocks[${blkIdx}].column`,
                before,
                after: op.column,
              });
            }
          }
        }

        if (op.showIf !== undefined) {
          const before = blk["showIf"] ? deepCloneJson(blk["showIf"]) : null;
          if (op.showIf === null) {
            delete blk["showIf"];
            if (before !== null) {
              diff.push({
                op: "update_block",
                targetId: op.blockId,
                path: `sections[${secIdx}].blocks[${blkIdx}].showIf`,
                before,
                after: null,
              });
            }
          } else {
            const nextShowIf = deepCloneJson(op.showIf);
            blk["showIf"] = nextShowIf;
            if (!deepEqualJson(before, nextShowIf)) {
              diff.push({
                op: "update_block",
                targetId: op.blockId,
                path: `sections[${secIdx}].blocks[${blkIdx}].showIf`,
                before,
                after: deepCloneJson(nextShowIf),
              });
            }
          }
        }
        break;
      }

      case "bind_universal_ref": {
        const found = findNode(working, op.targetId);
        if (!found) {
          return {
            ok: false,
            errors: [
              {
                code: "target_not_found",
                opIndex,
                nodeId: op.targetId,
                message: `Target node "${op.targetId}" was not found.`,
              },
            ],
          };
        }
        // Block all non-unlocked modes on bind_universal_ref.
        if (found.kind === "block" && isProtectedLock(found.section.lock)) {
          return {
            ok: false,
            errors: [
              makeLockError(
                found.section.sectionId,
                found.section.lock,
                `bind_universal_ref is blocked on "${found.section.lock.mode}" parent section`,
                { opIndex },
              ),
            ],
          };
        }
        const targetNode = found.kind === "section" ? found.section : found.block;
        if (isProtectedLock(targetNode.lock)) {
          return {
            ok: false,
            errors: [
              makeLockError(op.targetId, targetNode.lock, "bind_universal_ref is blocked", {
                opIndex,
              }),
            ],
          };
        }
        if (found.kind === "section") {
          const childErr = checkChildBlockLocks(
            found.section.blocks,
            isProtectedLock,
            "bind_universal_ref on parent section is blocked by protected child block",
            { opIndex },
          );
          if (childErr) return { ok: false, errors: [childErr] };
        }

        const before = targetNode["universalRef"]
          ? deepCloneJson(targetNode["universalRef"])
          : null;
        const after = { sharedId: op.sharedId, versionId: op.versionId };
        targetNode["universalRef"] = after;
        const path =
          found.kind === "section"
            ? `sections[${found.sectionIndex}].universalRef`
            : `sections[${found.sectionIndex}].blocks[${found.blockIndex}].universalRef`;
        if (!deepEqualJson(before, after)) {
          diff.push({
            op: "bind_universal_ref",
            targetId: op.targetId,
            path,
            before,
            after: deepCloneJson(after),
          });
        }
        break;
      }

      case "detach_universal_ref": {
        const found = findNode(working, op.targetId);
        if (!found) {
          return {
            ok: false,
            errors: [
              {
                code: "target_not_found",
                opIndex,
                nodeId: op.targetId,
                message: `Target node "${op.targetId}" was not found.`,
              },
            ],
          };
        }
        // Block all non-unlocked modes on detach_universal_ref.
        if (found.kind === "block" && isProtectedLock(found.section.lock)) {
          return {
            ok: false,
            errors: [
              makeLockError(
                found.section.sectionId,
                found.section.lock,
                `detach_universal_ref is blocked on "${found.section.lock.mode}" parent section`,
                { opIndex },
              ),
            ],
          };
        }
        const targetNode = found.kind === "section" ? found.section : found.block;
        if (isProtectedLock(targetNode.lock)) {
          return {
            ok: false,
            errors: [
              makeLockError(op.targetId, targetNode.lock, "detach_universal_ref is blocked", {
                opIndex,
              }),
            ],
          };
        }
        if (found.kind === "section") {
          const childErr = checkChildBlockLocks(
            found.section.blocks,
            isProtectedLock,
            "detach_universal_ref on parent section is blocked by protected child block",
            { opIndex },
          );
          if (childErr) return { ok: false, errors: [childErr] };
        }
        const before = targetNode["universalRef"]
          ? deepCloneJson(targetNode["universalRef"])
          : null;
        delete targetNode["universalRef"];
        const path =
          found.kind === "section"
            ? `sections[${found.sectionIndex}].universalRef`
            : `sections[${found.sectionIndex}].blocks[${found.blockIndex}].universalRef`;
        if (before !== null) {
          diff.push({
            op: "detach_universal_ref",
            targetId: op.targetId,
            path,
            before,
            after: null,
          });
        }
        break;
      }

      case "set_experiment_variant": {
        if (!isPage) {
          return {
            ok: false,
            errors: [
              {
                code: "unsupported_for_document_kind",
                opIndex,
                nodeId: op.sectionId,
                message: "set_experiment_variant is only supported on page documents.",
              },
            ],
          };
        }
        const secIdx = working.sections.findIndex((s) => s.sectionId === op.sectionId);
        if (secIdx === -1) {
          return {
            ok: false,
            errors: [
              {
                code: "target_not_found",
                opIndex,
                nodeId: op.sectionId,
                message: `Section "${op.sectionId}" was not found.`,
              },
            ],
          };
        }
        const sec = working.sections[secIdx]!;
        const lock = sec.lock;
        const prevExperimentKey = sec["experimentKey"] ?? null;
        const prevVariants = Array.isArray(sec["variants"])
          ? (deepCloneJson(sec["variants"]) as PageSectionVariant[])
          : [];
        const existingIdx = prevVariants.findIndex((v) => v.variantKey === op.variantKey);
        const existingVariant = existingIdx >= 0 ? prevVariants[existingIdx] : undefined;
        const hasProtectedChild = (sec.blocks ?? []).some((b) => isProtectedLock(b.lock));
        const protectedChildBlock = (sec.blocks ?? []).find((b) => isProtectedLock(b.lock));

        if (lock?.mode === "locked") {
          return {
            ok: false,
            errors: [
              makeLockError(op.sectionId, lock, "set_experiment_variant is blocked", { opIndex }),
            ],
          };
        }
        const baseSecProps: Readonly<Record<string, unknown>> = isPlainObject(sec["props"])
          ? (sec["props"] as Readonly<Record<string, unknown>>)
          : {};
        const prevVariantProps = existingVariant ? existingVariant.propsPatch : {};
        const mergedVariantProps =
          existingVariant && (isProtectedLock(lock) || hasProtectedChild)
            ? { ...deepCloneJson(existingVariant.propsPatch), ...deepCloneJson(op.propsPatch) }
            : deepCloneJson(op.propsPatch);
        const prevEffectiveVariantProps: Record<string, unknown> = {
          ...baseSecProps,
          ...prevVariantProps,
        };
        const nextEffectiveVariantProps: Record<string, unknown> = {
          ...baseSecProps,
          ...mergedVariantProps,
        };
        const effectiveVariantChanged = changedRecordKeys(
          prevEffectiveVariantProps,
          nextEffectiveVariantProps,
        );

        if (lock?.mode === "copy_only") {
          if (!existingVariant) {
            return {
              ok: false,
              errors: [
                makeLockError(
                  op.sectionId,
                  lock,
                  `cannot add new experiment variant "${op.variantKey}" under copy_only`,
                  { opIndex },
                ),
              ],
            };
          }
          if (
            typeof sec["experimentKey"] === "string" &&
            sec["experimentKey"] !== op.experimentKey
          ) {
            return {
              ok: false,
              errors: [
                makeLockError(
                  op.sectionId,
                  lock,
                  "experiment variant cannot change experimentKey",
                  { opIndex },
                ),
              ],
            };
          }
          if (op.componentType !== undefined) {
            return {
              ok: false,
              errors: [
                makeLockError(
                  op.sectionId,
                  lock,
                  "experiment variant cannot change componentType",
                  { opIndex },
                ),
              ],
            };
          }
          if (op.showIf !== undefined) {
            return {
              ok: false,
              errors: [
                makeLockError(op.sectionId, lock, "experiment variant cannot change showIf", {
                  opIndex,
                }),
              ],
            };
          }
          const variantEffectiveComp =
            existingVariant.componentType ??
            (typeof sec["componentType"] === "string" ? sec["componentType"] : undefined);
          const variantExistingNode: Record<string, unknown> = {
            props: prevEffectiveVariantProps,
          };
          if (effectiveVariantChanged.length > 0) {
            const propErr = checkSingleLockOnPageProps(
              op.sectionId,
              lock,
              effectiveVariantChanged,
              {
                opIndex,
                ...(variantEffectiveComp !== undefined
                  ? { componentType: variantEffectiveComp }
                  : {}),
                existingNode: variantExistingNode,
                prevProps: prevEffectiveVariantProps,
                incomingProps: nextEffectiveVariantProps,
              },
            );
            if (propErr) return { ok: false, errors: [propErr] };
          }
        }
        if (lock?.mode === "style_locked") {
          if (op.componentType !== undefined) {
            return {
              ok: false,
              errors: [
                makeLockError(
                  op.sectionId,
                  lock,
                  "experiment variant cannot swap componentType on style_locked section",
                  { opIndex },
                ),
              ],
            };
          }
          const variantEffectiveComp =
            existingVariant?.componentType ??
            (typeof sec["componentType"] === "string" ? sec["componentType"] : undefined);
          const variantExistingNode: Record<string, unknown> = {
            props: prevEffectiveVariantProps,
          };
          if (effectiveVariantChanged.length > 0) {
            const propErr = checkSingleLockOnPageProps(
              op.sectionId,
              lock,
              effectiveVariantChanged,
              {
                opIndex,
                ...(variantEffectiveComp !== undefined
                  ? { componentType: variantEffectiveComp }
                  : {}),
                existingNode: variantExistingNode,
                prevProps: prevEffectiveVariantProps,
                incomingProps: nextEffectiveVariantProps,
              },
            );
            if (propErr) return { ok: false, errors: [propErr] };
          }
        }

        // Protected-child guards on parent section experiment variants (run regardless of parent lock mode).
        if (op.componentType !== undefined) {
          const childErr = checkChildBlockLocks(
            sec.blocks,
            isProtectedLock,
            `experiment variant cannot swap componentType on section "${op.sectionId}" wrapping protected child block`,
            { opIndex },
          );
          if (childErr) return { ok: false, errors: [childErr] };
        }
        if (op.showIf !== undefined) {
          const childErr = checkChildBlockLocks(
            sec.blocks,
            isHardLock,
            `experiment variant cannot set showIf on section "${op.sectionId}" wrapping locked/copy_only child block`,
            { opIndex },
          );
          if (childErr) return { ok: false, errors: [childErr] };
        }
        if (protectedChildBlock) {
          if (effectiveVariantChanged.length > 0) {
            const visErr = checkVisualPropsOnProtectedChildParent(
              op.sectionId,
              protectedChildBlock.lock!,
              effectiveVariantChanged,
              prevEffectiveVariantProps,
              nextEffectiveVariantProps,
              { opIndex },
            );
            if (visErr) return { ok: false, errors: [visErr] };
          }
        }

        const nextVariants = [...prevVariants];

        let nextVariant: PageSectionVariant;
        if (existingVariant && (isProtectedLock(lock) || hasProtectedChild)) {
          // Preserve existing componentType and showIf when omitted on protected sections or sections with protected children.
          const preservedShowIf =
            op.showIf !== undefined
              ? deepCloneJson(op.showIf)
              : existingVariant.showIf !== undefined
                ? deepCloneJson(existingVariant.showIf)
                : undefined;
          const preservedComponentType =
            op.componentType !== undefined ? op.componentType : existingVariant.componentType;
          nextVariant = {
            variantKey: op.variantKey,
            ...(preservedShowIf !== undefined ? { showIf: preservedShowIf } : {}),
            ...(preservedComponentType !== undefined
              ? { componentType: preservedComponentType }
              : {}),
            propsPatch: mergedVariantProps,
          };
        } else {
          nextVariant = {
            variantKey: op.variantKey,
            ...(op.showIf !== undefined ? { showIf: deepCloneJson(op.showIf) } : {}),
            ...(op.componentType !== undefined ? { componentType: op.componentType } : {}),
            propsPatch: deepCloneJson(op.propsPatch),
          };
        }

        if (existingIdx >= 0) {
          nextVariants[existingIdx] = nextVariant;
        } else {
          nextVariants.push(nextVariant);
        }

        sec["experimentKey"] = op.experimentKey;
        sec["variants"] = nextVariants;

        diff.push({
          op: "set_experiment_variant",
          targetId: op.sectionId,
          path: `sections[${secIdx}].variants`,
          before: { experimentKey: prevExperimentKey, variants: prevVariants },
          after: { experimentKey: op.experimentKey, variants: deepCloneJson(nextVariants) },
        });
        break;
      }
    }
  }

  // 5. Optional pinned universal blocks HTML sanitization (fail closed when any pinned block carries HTML without sanitizeHtml).
  let sanitizedUniversalBlocks: readonly PinnedUniversalBlockEntry[] | undefined;
  if (options.pinnedUniversalBlocks !== undefined) {
    const outPinned: PinnedUniversalBlockEntry[] = [];
    for (let pi = 0; pi < options.pinnedUniversalBlocks.length; pi += 1) {
      const entry = options.pinnedUniversalBlocks[pi]!;
      if (!isSafeRefId(entry.sharedId) || !isSafeRefId(entry.versionId)) {
        return {
          ok: false,
          errors: [
            {
              code: "invalid_patch",
              path: `pinnedUniversalBlocks[${pi}]`,
              message: "Pinned universal block entry requires valid sharedId and versionId.",
            },
          ],
        };
      }
      const blkCheck = validateEmailBlock(entry.block, `pinnedUniversalBlocks[${pi}].block`);
      if (!blkCheck.ok) {
        return {
          ok: false,
          errors: blkCheck.errors.map((e) => ({
            code: e.code === "forbidden_key" ? "forbidden_key" : "invalid_document",
            path: e.path,
            message: e.message,
          })),
        };
      }
      const clonedBlk = deepCloneJson(blkCheck.value) as unknown as Record<string, unknown> & {
        blockId: string;
      };
      delete clonedBlk["htmlCleanHash"];
      const typeErr = validateEmailBlockHtmlTypes(clonedBlk, pi, clonedBlk.blockId);
      if (typeErr !== null) return { ok: false, errors: [typeErr] };
      if (emailBlockHasHtmlPayload(clonedBlk)) {
        if (!options.sanitizeHtml) {
          return {
            ok: false,
            errors: [
              {
                code: "html_sanitizer_required",
                nodeId: clonedBlk.blockId,
                path: `pinnedUniversalBlocks[${pi}].block`,
                message: `Pinned universal HTML block "${clonedBlk.blockId}" requires options.sanitizeHtml.`,
              },
            ],
          };
        }
        const sanErr = runHtmlSanitizerOnEmailBlock(
          clonedBlk,
          options.sanitizeHtml,
          pi,
          clonedBlk.blockId,
        );
        if (sanErr !== null) return { ok: false, errors: [sanErr] };
      }
      outPinned.push({
        sharedId: entry.sharedId,
        versionId: entry.versionId,
        block: clonedBlk as unknown as ArchwayEmailBlock,
      });
    }
    sanitizedUniversalBlocks = outPinned;
  }

  // 6. Final fail-closed schema validation on resulting AST before returning.
  const finalCheck = isPage
    ? validatePageDocument(working, "page", pageOpts)
    : validateEmailDocument(working);
  if (!finalCheck.ok) {
    return {
      ok: false,
      errors: finalCheck.errors.map((e) => ({
        code: "invalid_document",
        path: e.path,
        message: e.message,
      })),
    };
  }

  // 7. Shared whole-document transition validation so patch engine and transition validators never disagree.
  const transitionCheck = isPage
    ? validatePageAstTransition(docCheck.value as ArchwayPageDocumentV1, finalCheck.value, pageOpts)
    : validateEmailAstTransition(docCheck.value as ArchwayEmailDocumentV1, finalCheck.value);
  if (!transitionCheck.ok) {
    return {
      ok: false,
      errors: transitionCheck.errors.map((e) => ({
        ...e,
        code: e.code === "style_locked_node_moved" ? e.code : "lock_violation",
      })),
    };
  }

  const nextRevision = (options.currentRevision ?? validatedPatch.expectedRevision ?? 0) + 1;
  const contentSha256 = sha256CanonicalJson(finalCheck.value);

  return {
    ok: true,
    document: finalCheck.value as TDoc,
    nextRevision,
    diff,
    contentSha256,
    ...(sanitizedUniversalBlocks !== undefined ? { sanitizedUniversalBlocks } : {}),
  };
}

// --- Shared Surviving-Order & Duplicate-ID Helpers for Transition Validators ---

function findDuplicateIdsInRawDoc(raw: unknown, docLabel: string): AstPatchError[] {
  const errors: AstPatchError[] = [];
  if (!isPlainObject(raw) || !Array.isArray(raw["sections"])) return errors;
  const seen = new Set<string>();
  const sections = raw["sections"];
  for (let si = 0; si < sections.length; si += 1) {
    const sec = sections[si];
    if (!isPlainObject(sec)) continue;
    if (typeof sec["sectionId"] === "string") {
      if (seen.has(sec["sectionId"])) {
        errors.push({
          code: "duplicate_id",
          nodeId: sec["sectionId"],
          path: `${docLabel}.sections[${si}].sectionId`,
          message: `Duplicate node ID "${sec["sectionId"]}" in ${docLabel} transition.`,
        });
      } else {
        seen.add(sec["sectionId"]);
      }
    }
    if (Array.isArray(sec["blocks"])) {
      for (let bi = 0; bi < sec["blocks"].length; bi += 1) {
        const blk = sec["blocks"][bi];
        if (!isPlainObject(blk)) continue;
        if (typeof blk["blockId"] === "string") {
          if (seen.has(blk["blockId"])) {
            errors.push({
              code: "duplicate_id",
              nodeId: blk["blockId"],
              path: `${docLabel}.sections[${si}].blocks[${bi}].blockId`,
              message: `Duplicate node ID "${blk["blockId"]}" in ${docLabel} transition.`,
            });
          } else {
            seen.add(blk["blockId"]);
          }
        }
      }
    }
  }
  return errors;
}

function survivingOrderChanged(
  prevIds: readonly string[],
  nextIds: readonly string[],
  targetId: string,
): boolean {
  const prevSet = new Set(prevIds);
  const nextSet = new Set(nextIds);
  const survivingPrev = prevIds.filter((id) => nextSet.has(id));
  const survivingNext = nextIds.filter((id) => prevSet.has(id));
  const prevIdx = survivingPrev.indexOf(targetId);
  const nextIdx = survivingNext.indexOf(targetId);
  if (prevIdx === -1 || nextIdx === -1) return false;
  if (prevIdx !== nextIdx) return true;
  const beforePrev = new Set(survivingPrev.slice(0, prevIdx));
  for (let i = 0; i < nextIdx; i += 1) {
    if (!beforePrev.has(survivingNext[i]!)) return true;
  }
  return false;
}

// --- Whole-Document Email AST Transition Validator ---

function hasAnyProtectedEmailNode(doc: ArchwayEmailDocumentV1): boolean {
  for (const sec of doc.sections) {
    if (isProtectedLock(sec.lock)) return true;
    for (const blk of sec.blocks) {
      if (isProtectedLock(blk.lock)) return true;
    }
  }
  return false;
}

/**
 * Atomically validates a whole-document email AST transition (`prevDoc` -> `nextRaw`) against
 * all merchant lock policies (`locked`, `copy_only`, `style_locked`), orthogonal parent/child
 * lock rules, anti-laundering mode checks, block/section reorder guards, `documentTheme` &
 * `brandKitRef` guards, and `block_json` -> `code_html` lock-stripping rejection.
 *
 * Note: `validateEmailAstTransition` enforces lock policies only and returns `{ ok: true }`
 * without schema-validating `nextRaw` when `prevDoc` has no protected nodes. Hosts persisting
 * whole-document edits must always run `validateEmailDocument(nextRaw)` and must call
 * `validateEmailAstTransition(prevDoc, nextRaw)` BEFORE calling
 * `sanitizeEmailDocumentHtmlBlocks(nextDoc)` and `lintEmailDocument(nextDoc)` so locked HTML
 * blocks are never falsely flagged by sanitizer rewrites while unlocked/new HTML blocks are
 * sanitized and validated before persistence.
 */
export function validateEmailAstTransition(
  prevDoc: ArchwayEmailDocumentV1,
  nextRaw: unknown,
  options: ValidateEmailAstTransitionOptions = {},
): AstTransitionValidationResult {
  // Unlocked-doc early exit: when prevDoc contains zero protected nodes, no lock constraints apply.
  if (!hasAnyProtectedEmailNode(prevDoc)) {
    return { ok: true };
  }

  // Reject block_json -> code_html lock-stripping mode switch when protected nodes exist.
  if (
    options.nextMode === "code_html" ||
    (options.prevMode === "block_json" &&
      options.nextMode !== undefined &&
      options.nextMode !== "block_json")
  ) {
    return {
      ok: false,
      errors: [
        {
          code: "lock_violation",
          path: "email.mode",
          message:
            'Cannot switch template from "block_json" to "code_html" while protected locked nodes exist.',
        },
      ],
    };
  }

  const safety = inspectObjectSafety(nextRaw, "email");
  if (safety !== null) {
    return {
      ok: false,
      errors: [
        {
          code: safety.kind === "forbidden_key" ? "forbidden_key" : "invalid_document",
          path: safety.path,
          message: `Unsafe email payload (${safety.kind}) at "${safety.path}".`,
        },
      ],
    };
  }

  // Check duplicate IDs explicitly before indexing so duplicate IDs can never shadow protected nodes.
  const dupErrors = findDuplicateIdsInRawDoc(nextRaw, "email");
  if (dupErrors.length > 0) {
    return { ok: false, errors: dupErrors };
  }

  const nextCheck = validateEmailDocument(nextRaw, "email");
  if (!nextCheck.ok) {
    return {
      ok: false,
      errors: nextCheck.errors.map((e) => ({
        code:
          e.code === "duplicate_id"
            ? "duplicate_id"
            : e.code === "forbidden_key"
              ? "forbidden_key"
              : "invalid_document",
        path: e.path,
        message: e.message,
      })),
    };
  }
  const nextDoc = nextCheck.value;
  const errors: AstPatchError[] = [];

  // Document-level guards whenever any non-unlocked node exists.
  if (!deepEqualJson(prevDoc.documentTheme ?? null, nextDoc.documentTheme ?? null)) {
    errors.push({
      code: "lock_violation",
      path: "email.documentTheme",
      message: "documentTheme cannot be changed when the email contains protected nodes.",
    });
  }
  if ((prevDoc.brandKitRef ?? null) !== (nextDoc.brandKitRef ?? null)) {
    errors.push({
      code: "lock_violation",
      path: "email.brandKitRef",
      message: "brandKitRef cannot be changed when the email contains protected nodes.",
    });
  }

  const nextSecMap = new Map<
    string,
    { readonly section: ArchwayEmailSection; readonly index: number }
  >();
  const nextBlkMap = new Map<
    string,
    {
      readonly sectionId: string;
      readonly section: ArchwayEmailSection;
      readonly block: ArchwayEmailBlock;
      readonly index: number;
    }
  >();

  for (let si = 0; si < nextDoc.sections.length; si += 1) {
    const sec = nextDoc.sections[si]!;
    nextSecMap.set(sec.sectionId, { section: sec, index: si });
    for (let bi = 0; bi < sec.blocks.length; bi += 1) {
      const blk = sec.blocks[bi]!;
      nextBlkMap.set(blk.blockId, {
        sectionId: sec.sectionId,
        section: sec,
        block: blk,
        index: bi,
      });
    }
  }

  const prevSecIds = prevDoc.sections.map((s) => s.sectionId);
  const nextSecIds = nextDoc.sections.map((s) => s.sectionId);

  for (let si = 0; si < prevDoc.sections.length; si += 1) {
    const prevSec = prevDoc.sections[si]!;
    const secPath = `email.sections[${si}]`;
    const nextSecEntry = nextSecMap.get(prevSec.sectionId);
    const secProtected = isProtectedLock(prevSec.lock);
    const hasProtectedChild = prevSec.blocks.some((b) => isProtectedLock(b.lock));
    const hasHardChild = prevSec.blocks.some((b) => isHardLock(b.lock));

    if (secProtected || hasProtectedChild) {
      if (!nextSecEntry) {
        const lock =
          prevSec.lock && prevSec.lock.mode !== "unlocked"
            ? prevSec.lock
            : prevSec.blocks.find((b) => isProtectedLock(b.lock))!.lock!;
        errors.push(
          makeLockError(
            prevSec.sectionId,
            lock,
            "protected section (or section containing protected block) cannot be deleted",
            { path: secPath },
          ),
        );
        continue;
      }

      const nextSec = nextSecEntry.section;

      // Anti-laundering lock transition check on section (also enforce against every child block type)
      const lockTransErr = validateLockPolicyTransition(
        prevSec.lock,
        nextSec.lock,
        prevSec.sectionId,
        `${secPath}.lock`,
        prevSec.componentType !== undefined ? { componentType: prevSec.componentType } : {},
      );
      if (lockTransErr) {
        errors.push(lockTransErr);
      } else {
        for (const child of prevSec.blocks) {
          const childInheritedErr = validateLockPolicyTransition(
            prevSec.lock,
            nextSec.lock,
            prevSec.sectionId,
            `${secPath}.lock`,
            { emailBlockType: child.type },
          );
          if (childInheritedErr) {
            errors.push(childInheritedErr);
            break;
          }
        }
      }

      // Section reorder check
      if (survivingOrderChanged(prevSecIds, nextSecIds, prevSec.sectionId)) {
        const onlyStyleLocked = prevSec.lock?.mode === "style_locked" && !hasHardChild;
        const lock =
          prevSec.lock && prevSec.lock.mode !== "unlocked"
            ? prevSec.lock
            : prevSec.blocks.find((b) => isProtectedLock(b.lock))!.lock!;
        errors.push(
          makeLockError(prevSec.sectionId, lock, "protected section cannot be reordered", {
            path: secPath,
            ...(onlyStyleLocked ? { code: "style_locked_node_moved" } : {}),
          }),
        );
      }

      // Section structural fields guarded whenever section OR any child is non-unlocked
      const guardLock =
        prevSec.lock && prevSec.lock.mode !== "unlocked"
          ? prevSec.lock
          : prevSec.blocks.find((b) => isProtectedLock(b.lock))!.lock!;
      for (const field of ["role", "componentType", "variant", "layout", "universalRef"] as const) {
        if (!deepEqualJson(prevSec[field] ?? null, nextSec[field] ?? null)) {
          errors.push(
            makeLockError(
              prevSec.sectionId,
              guardLock,
              `section.${field} cannot be changed when section or child is protected`,
              { path: `${secPath}.${field}` },
            ),
          );
        }
      }

      // showIf guarded whenever section is locked/copy_only OR ANY child block is non-unlocked (including style_locked)
      if (isHardLock(prevSec.lock) || hasProtectedChild) {
        const showIfLock = isHardLock(prevSec.lock)
          ? prevSec.lock
          : prevSec.blocks.find((b) => isProtectedLock(b.lock))!.lock!;
        if (!deepEqualJson(prevSec.showIf ?? null, nextSec.showIf ?? null)) {
          errors.push(
            makeLockError(
              prevSec.sectionId,
              showIfLock,
              "section.showIf cannot be changed when section is locked/copy_only or wraps a protected child block",
              { path: `${secPath}.showIf` },
            ),
          );
        }
      }

      // showOn guarded whenever section OR any child is locked/copy_only
      if (isHardLock(prevSec.lock) || hasHardChild) {
        const hardLock = isHardLock(prevSec.lock)
          ? prevSec.lock
          : prevSec.blocks.find((b) => isHardLock(b.lock))!.lock!;
        if (!deepEqualJson(prevSec.showOn ?? null, nextSec.showOn ?? null)) {
          errors.push(
            makeLockError(
              prevSec.sectionId,
              hardLock,
              "section.showOn cannot be changed when section or child is locked/copy_only",
              { path: `${secPath}.showOn` },
            ),
          );
        }
      }

      // Block membership changes (insert/delete) blocked when section itself is non-unlocked.
      if (secProtected) {
        const prevBlockIds = prevSec.blocks.map((b) => b.blockId);
        const nextBlockIds = nextSec.blocks.map((b) => b.blockId);
        const prevSet = new Set(prevBlockIds);
        const nextSet = new Set(nextBlockIds);
        for (const id of nextBlockIds) {
          if (!prevSet.has(id)) {
            errors.push(
              makeLockError(
                prevSec.sectionId,
                prevSec.lock!,
                `cannot insert block "${id}" into "${prevSec.lock!.mode}" section`,
                { path: `${secPath}.blocks` },
              ),
            );
          }
        }
        for (const id of prevBlockIds) {
          if (!nextSet.has(id)) {
            errors.push(
              makeLockError(
                prevSec.sectionId,
                prevSec.lock!,
                `cannot delete block "${id}" from "${prevSec.lock!.mode}" section`,
                { path: `${secPath}.blocks` },
              ),
            );
          }
        }
      }
    }

    // Per-block checks (orthogonally applying prevSec.lock and prevBlk.lock)
    const prevBlockIds = prevSec.blocks.map((b) => b.blockId);
    const nextSecForBlocks = nextSecEntry?.section;
    const nextBlockIds = nextSecForBlocks ? nextSecForBlocks.blocks.map((b) => b.blockId) : [];

    for (let bi = 0; bi < prevSec.blocks.length; bi += 1) {
      const prevBlk = prevSec.blocks[bi]!;
      const blkPath = `${secPath}.blocks[${bi}]`;
      const activeLocks: readonly (NodeLockPolicy | undefined)[] = [prevSec.lock, prevBlk.lock];
      const hasAnyLock = activeLocks.some((l) => isProtectedLock(l));
      if (!hasAnyLock) continue;

      const primaryLock = (isProtectedLock(prevBlk.lock) ? prevBlk.lock : prevSec.lock)!;
      const isOnlyStyleLocked =
        activeLocks.every((l) => !l || l.mode === "unlocked" || l.mode === "style_locked") &&
        activeLocks.some((l) => l?.mode === "style_locked");

      const nextBlkEntry = nextBlkMap.get(prevBlk.blockId);
      if (!nextBlkEntry) {
        errors.push(
          makeLockError(
            prevBlk.blockId,
            primaryLock,
            `protected block "${prevBlk.blockId}" cannot be deleted`,
            { path: blkPath },
          ),
        );
        continue;
      }

      const nextBlk = nextBlkEntry.block;

      // Anti-laundering lock transition check on block
      const blkLockErr = validateLockPolicyTransition(
        prevBlk.lock,
        nextBlk.lock,
        prevBlk.blockId,
        `${blkPath}.lock`,
        {
          ...(prevBlk.componentType !== undefined ? { componentType: prevBlk.componentType } : {}),
          emailBlockType: prevBlk.type,
        },
      );
      if (blkLockErr) errors.push(blkLockErr);

      // Cross-section move or intra-section reorder guard
      if (nextBlkEntry.sectionId !== prevSec.sectionId) {
        errors.push(
          makeLockError(
            prevBlk.blockId,
            primaryLock,
            `protected block "${prevBlk.blockId}" cannot be moved to another section`,
            {
              path: blkPath,
              ...(isOnlyStyleLocked ? { code: "style_locked_node_moved" } : {}),
            },
          ),
        );
      } else if (survivingOrderChanged(prevBlockIds, nextBlockIds, prevBlk.blockId)) {
        errors.push(
          makeLockError(
            prevBlk.blockId,
            primaryLock,
            `protected block "${prevBlk.blockId}" cannot be reordered`,
            {
              path: blkPath,
              ...(isOnlyStyleLocked ? { code: "style_locked_node_moved" } : {}),
            },
          ),
        );
      }

      // Structural/visual block fields (including htmlCleanHash) blocked under ALL non-unlocked modes
      for (const field of [
        "type",
        "role",
        "componentType",
        "variant",
        "column",
        "style",
        "universalRef",
        "contentRepeat",
        "htmlCleanHash",
      ] as const) {
        if (!deepEqualJson(prevBlk[field] ?? null, nextBlk[field] ?? null)) {
          errors.push(
            makeLockError(
              prevBlk.blockId,
              primaryLock,
              `block.${field} cannot be changed under "${primaryLock.mode}"`,
              { path: `${blkPath}.${field}` },
            ),
          );
        }
      }

      // showIf / showOn blocked under locked or copy_only
      if (activeLocks.some((l) => isHardLock(l))) {
        const hardLock = activeLocks.find((l) => isHardLock(l))!;
        for (const field of ["showIf", "showOn"] as const) {
          if (!deepEqualJson(prevBlk[field] ?? null, nextBlk[field] ?? null)) {
            errors.push(
              makeLockError(
                prevBlk.blockId,
                hardLock,
                `block.${field} cannot be changed under "${hardLock.mode}"`,
                { path: `${blkPath}.${field}` },
              ),
            );
          }
        }
      }

      // Key-by-key orthogonal content check (including deep nested keys)
      const changedContentKeys = changedRecordKeys(prevBlk.content, nextBlk.content);
      if (changedContentKeys.length > 0) {
        const contentErr = checkOrthogonalLocksOnEmailContent(
          prevBlk.blockId,
          activeLocks,
          prevBlk.type,
          changedContentKeys,
          {
            path: `${blkPath}.content`,
            ...(prevBlk.content !== undefined ? { prevContent: prevBlk.content } : {}),
            ...(nextBlk.content !== undefined ? { nextContent: nextBlk.content } : {}),
          },
        );
        if (contentErr) errors.push(contentErr);
      }

      // Variants check: preserve all previous variant IDs in order under copy_only and style_locked
      if (!deepEqualJson(prevBlk.variants ?? null, nextBlk.variants ?? null)) {
        if (activeLocks.some((l) => l?.mode === "locked")) {
          const locked = activeLocks.find((l) => l?.mode === "locked")!;
          errors.push(
            makeLockError(prevBlk.blockId, locked, "variants cannot be changed under locked", {
              path: `${blkPath}.variants`,
            }),
          );
        } else {
          const prevVars = prevBlk.variants ?? [];
          const nextVars = nextBlk.variants ?? [];
          const prevVarOrder = prevVars.map((v) => v.variantId);
          const nextPrefixOrder = nextVars.slice(0, prevVars.length).map((v) => v.variantId);
          if (!deepEqualJson(prevVarOrder, nextPrefixOrder)) {
            errors.push(
              makeLockError(
                prevBlk.blockId,
                primaryLock,
                `cannot delete or reorder existing variants under "${primaryLock.mode}"`,
                { path: `${blkPath}.variants` },
              ),
            );
          } else if (
            activeLocks.some((l) => l?.mode === "copy_only") &&
            prevVars.length !== nextVars.length
          ) {
            const copyLock = activeLocks.find((l) => l?.mode === "copy_only")!;
            errors.push(
              makeLockError(
                prevBlk.blockId,
                copyLock,
                "cannot add or remove variants under copy_only",
                { path: `${blkPath}.variants` },
              ),
            );
          } else {
            const prevVarById = new Map(prevVars.map((v) => [v.variantId, v]));
            for (let vi = 0; vi < nextVars.length; vi += 1) {
              const nv = nextVars[vi]!;
              const pv = prevVarById.get(nv.variantId);
              if (!pv) {
                if (activeLocks.some((l) => l?.mode === "copy_only")) {
                  const copyLock = activeLocks.find((l) => l?.mode === "copy_only")!;
                  errors.push(
                    makeLockError(
                      prevBlk.blockId,
                      copyLock,
                      `cannot add variant "${nv.variantId}" under copy_only`,
                      { path: `${blkPath}.variants[${vi}]` },
                    ),
                  );
                } else if (prevBlk.type === "html") {
                  errors.push(
                    makeLockError(
                      prevBlk.blockId,
                      primaryLock,
                      `cannot add variant "${nv.variantId}" on raw email html block under "${primaryLock.mode}"`,
                      { path: `${blkPath}.variants[${vi}]` },
                    ),
                  );
                } else {
                  const prevEffectiveContent: Record<string, unknown> = { ...prevBlk.content };
                  const nextEffectiveContent: Record<string, unknown> = {
                    ...nextBlk.content,
                    ...nv.content,
                  };
                  const vChanged = changedRecordKeys(prevEffectiveContent, nextEffectiveContent);
                  if (vChanged.length > 0) {
                    const err = checkOrthogonalLocksOnEmailContent(
                      prevBlk.blockId,
                      activeLocks,
                      prevBlk.type,
                      vChanged,
                      {
                        path: `${blkPath}.variants[${vi}].content`,
                        prevContent: prevEffectiveContent,
                        nextContent: nextEffectiveContent,
                      },
                    );
                    if (err) errors.push(err);
                  }
                }
              } else {
                if (
                  activeLocks.some((l) => l?.mode === "copy_only") &&
                  !deepEqualJson(pv.showIf, nv.showIf)
                ) {
                  const copyLock = activeLocks.find((l) => l?.mode === "copy_only")!;
                  errors.push(
                    makeLockError(
                      prevBlk.blockId,
                      copyLock,
                      `cannot change showIf on variant "${nv.variantId}" under copy_only`,
                      { path: `${blkPath}.variants[${vi}].showIf` },
                    ),
                  );
                }
                const prevEffectiveContent: Record<string, unknown> = {
                  ...prevBlk.content,
                  ...pv.content,
                };
                const nextEffectiveContent: Record<string, unknown> = {
                  ...nextBlk.content,
                  ...nv.content,
                };
                const vChanged = changedRecordKeys(prevEffectiveContent, nextEffectiveContent);
                if (vChanged.length > 0) {
                  const err = checkOrthogonalLocksOnEmailContent(
                    prevBlk.blockId,
                    activeLocks,
                    prevBlk.type,
                    vChanged,
                    {
                      path: `${blkPath}.variants[${vi}].content`,
                      prevContent: prevEffectiveContent,
                      nextContent: nextEffectiveContent,
                    },
                  );
                  if (err) errors.push(err);
                }
              }
            }
          }
        }
      }
    }
  }

  if (errors.length > 0) return { ok: false, errors };
  return { ok: true };
}

// --- Whole-Document Page AST Transition Validator ---

function hasAnyProtectedPageNode(doc: ArchwayPageDocumentV1): boolean {
  for (const sec of doc.sections) {
    if (isProtectedLock(sec.lock)) return true;
    for (const blk of sec.blocks ?? []) {
      if (isProtectedLock(blk.lock)) return true;
    }
  }
  return false;
}

function isOfferSlotProtectedByLocks(locks: readonly (NodeLockPolicy | undefined)[]): boolean {
  for (const lock of locks) {
    if (!lock || lock.mode === "unlocked") continue;
    if (lock.mode === "locked") return true;
    if (lock.mode === "copy_only" && !allowedCopyKeys(lock).has("offerSlotKey")) {
      return true;
    }
  }
  return false;
}

/**
 * Atomically validates a whole-document page AST transition (`prevAst` -> `nextAst`) against
 * all merchant lock policies (`locked`, `copy_only`, `style_locked`), orthogonal parent/child
 * lock rules, anti-laundering mode checks, `themeOverride`, `brandKit`, protected `offerSlotKey`
 * bindings, and parent-section protected-child guards (including `variants[].componentType` & `showIf`).
 *
 * Note: When `prevAst` contains zero protected nodes, returning `{ ok: true }` means no lock
 * policies were violated; it does not imply full schema validation of `nextAst` (callers should
 * also validate with `validatePageDocument` / `lintPageDocument`).
 */
export function validatePageAstTransition(
  prevAst: ArchwayPageDocumentV1,
  nextAst: unknown,
  options: ValidatePageAstTransitionOptions = {},
): AstTransitionValidationResult {
  const hasProtected = hasAnyProtectedPageNode(prevAst);
  if (!hasProtected) {
    return { ok: true };
  }

  const safety = inspectObjectSafety(nextAst, "page");
  if (safety !== null) {
    return {
      ok: false,
      errors: [
        {
          code: safety.kind === "forbidden_key" ? "forbidden_key" : "invalid_document",
          path: safety.path,
          message: `Unsafe page payload (${safety.kind}) at "${safety.path}".`,
        },
      ],
    };
  }

  const dupErrors = findDuplicateIdsInRawDoc(nextAst, "page");
  if (dupErrors.length > 0) {
    return { ok: false, errors: dupErrors };
  }

  const nextCheck = validatePageDocument(
    nextAst,
    "page",
    options.urlPolicy !== undefined ? { urlPolicy: options.urlPolicy } : {},
  );
  if (!nextCheck.ok) {
    return {
      ok: false,
      errors: nextCheck.errors.map((e) => ({
        code:
          e.code === "duplicate_id"
            ? "duplicate_id"
            : e.code === "forbidden_key"
              ? "forbidden_key"
              : "invalid_document",
        path: e.path,
        message: e.message,
      })),
    };
  }

  const nextDoc = nextCheck.value;
  const errors: AstPatchError[] = [];

  // Document-level guards whenever protected nodes exist.
  if (!deepEqualJson(prevAst.themeOverride ?? null, nextDoc.themeOverride ?? null)) {
    errors.push({
      code: "lock_violation",
      path: "page.themeOverride",
      message: "themeOverride cannot be changed while protected nodes exist.",
    });
  }

  // Fail closed whenever either prevBrandKit or brandKit is supplied (missing side treated as null).
  const optionsRec = options as Record<string, unknown>;
  const hasBrandKitGuard = hasOwn(optionsRec, "prevBrandKit") || hasOwn(optionsRec, "brandKit");
  if (hasBrandKitGuard && !deepEqualJson(options.prevBrandKit ?? null, options.brandKit ?? null)) {
    errors.push({
      code: "lock_violation",
      path: "brandKit",
      message: "brandKit cannot be added, removed, or modified while protected nodes exist.",
    });
  }

  // Protected offerSlotKey binding guard: fail closed whenever either prevOfferBindings or offerBindings is supplied.
  const hasOfferBindingsGuard =
    hasOwn(optionsRec, "prevOfferBindings") || hasOwn(optionsRec, "offerBindings");
  if (hasOfferBindingsGuard) {
    const prevBindings = options.prevOfferBindings ?? {};
    const nextBindings = options.offerBindings ?? {};
    const protectedOfferSlots = new Set<string>();
    for (const sec of prevAst.sections) {
      if (isOfferSlotProtectedByLocks([sec.lock])) {
        if (typeof sec.props["offerSlotKey"] === "string" && sec.props["offerSlotKey"].length > 0) {
          protectedOfferSlots.add(sec.props["offerSlotKey"]);
        }
        for (const v of sec.variants ?? []) {
          if (
            typeof v.propsPatch["offerSlotKey"] === "string" &&
            v.propsPatch["offerSlotKey"].length > 0
          ) {
            protectedOfferSlots.add(v.propsPatch["offerSlotKey"]);
          }
        }
      }
      for (const blk of sec.blocks ?? []) {
        if (isOfferSlotProtectedByLocks([sec.lock, blk.lock])) {
          if (blk.offerSlotKey !== undefined) {
            protectedOfferSlots.add(blk.offerSlotKey);
          }
          if (
            typeof blk.props["offerSlotKey"] === "string" &&
            blk.props["offerSlotKey"].length > 0
          ) {
            protectedOfferSlots.add(blk.props["offerSlotKey"]);
          }
        }
      }
    }
    for (const slotKey of protectedOfferSlots) {
      const prevVal = hasOwn(prevBindings as Record<string, unknown>, slotKey)
        ? prevBindings[slotKey]
        : undefined;
      const nextVal = hasOwn(nextBindings as Record<string, unknown>, slotKey)
        ? nextBindings[slotKey]
        : undefined;
      if (!deepEqualJson(prevVal ?? null, nextVal ?? null)) {
        errors.push({
          code: "lock_violation",
          path: `offerBindings.${slotKey}`,
          message: `Offer binding "${slotKey}" is referenced by a protected node and cannot be added, removed, or modified.`,
        });
      }
    }
  }

  const nextSecMap = new Map<
    string,
    { readonly section: ArchwayPageSection; readonly index: number }
  >();
  const nextBlkMap = new Map<
    string,
    {
      readonly sectionId: string;
      readonly section: ArchwayPageSection;
      readonly block: ArchwayPageBlock;
      readonly index: number;
    }
  >();

  for (let si = 0; si < nextDoc.sections.length; si += 1) {
    const sec = nextDoc.sections[si]!;
    nextSecMap.set(sec.sectionId, { section: sec, index: si });
    for (let bi = 0; bi < (sec.blocks ?? []).length; bi += 1) {
      const blk = sec.blocks![bi]!;
      nextBlkMap.set(blk.blockId, {
        sectionId: sec.sectionId,
        section: sec,
        block: blk,
        index: bi,
      });
    }
  }

  const prevSecIds = prevAst.sections.map((s) => s.sectionId);
  const nextSecIds = nextDoc.sections.map((s) => s.sectionId);

  for (let si = 0; si < prevAst.sections.length; si += 1) {
    const prevSec = prevAst.sections[si]!;
    const secPath = `page.sections[${si}]`;
    const nextSecEntry = nextSecMap.get(prevSec.sectionId);
    const secProtected = isProtectedLock(prevSec.lock);
    const prevBlocks = prevSec.blocks ?? [];
    const hasProtectedChild = prevBlocks.some((b) => isProtectedLock(b.lock));
    const hasHardChild = prevBlocks.some((b) => isHardLock(b.lock));

    if (secProtected || hasProtectedChild) {
      if (!nextSecEntry) {
        const lock = isProtectedLock(prevSec.lock)
          ? prevSec.lock
          : prevBlocks.find((b) => isProtectedLock(b.lock))!.lock!;
        errors.push(
          makeLockError(
            prevSec.sectionId,
            lock,
            "protected section (or section containing protected block) cannot be deleted",
            { path: secPath },
          ),
        );
        continue;
      }

      const nextSec = nextSecEntry.section;

      // Anti-laundering lock transition check on section (also enforce against every child block and variant componentType)
      const lockTransErr = validateLockPolicyTransition(
        prevSec.lock,
        nextSec.lock,
        prevSec.sectionId,
        `${secPath}.lock`,
        { componentType: prevSec.componentType },
      );
      if (lockTransErr) {
        errors.push(lockTransErr);
      } else {
        let inheritedErr: AstPatchError | null = null;
        for (const child of prevBlocks) {
          inheritedErr = validateLockPolicyTransition(
            prevSec.lock,
            nextSec.lock,
            prevSec.sectionId,
            `${secPath}.lock`,
            {
              componentType: child.componentType,
              hasRawOrCodeMdx: hasRawOrCodeMdxItem(child.mdxBody),
            },
          );
          if (inheritedErr) break;
        }
        if (!inheritedErr) {
          for (const v of prevSec.variants ?? []) {
            if (!v.componentType) continue;
            inheritedErr = validateLockPolicyTransition(
              prevSec.lock,
              nextSec.lock,
              prevSec.sectionId,
              `${secPath}.lock`,
              { componentType: v.componentType },
            );
            if (inheritedErr) break;
          }
        }
        if (inheritedErr) errors.push(inheritedErr);
      }

      // Section reorder check
      if (survivingOrderChanged(prevSecIds, nextSecIds, prevSec.sectionId)) {
        const onlyStyleLocked = prevSec.lock?.mode === "style_locked" && !hasHardChild;
        const lock = isProtectedLock(prevSec.lock)
          ? prevSec.lock
          : prevBlocks.find((b) => isProtectedLock(b.lock))!.lock!;
        errors.push(
          makeLockError(prevSec.sectionId, lock, "protected section cannot be moved", {
            path: secPath,
            ...(onlyStyleLocked ? { code: "style_locked_node_moved" } : {}),
          }),
        );
      }

      // Structural/style fields guarded whenever section OR any child is non-unlocked
      const guardLock = isProtectedLock(prevSec.lock)
        ? prevSec.lock
        : prevBlocks.find((b) => isProtectedLock(b.lock))!.lock!;
      for (const field of [
        "role",
        "slot",
        "componentType",
        "variant",
        "styleOverrides",
        "universalRef",
      ] as const) {
        if (!deepEqualJson(prevSec[field] ?? null, nextSec[field] ?? null)) {
          errors.push(
            makeLockError(
              prevSec.sectionId,
              guardLock,
              `section.${field} cannot be changed when section or child is protected`,
              { path: `${secPath}.${field}` },
            ),
          );
        }
      }

      // showIf / showOn guarded whenever section OR any child is locked/copy_only
      if (isHardLock(prevSec.lock) || hasHardChild) {
        const hardLock = isHardLock(prevSec.lock)
          ? prevSec.lock
          : prevBlocks.find((b) => isHardLock(b.lock))!.lock!;
        for (const field of ["showIf", "showOn"] as const) {
          if (!deepEqualJson(prevSec[field] ?? null, nextSec[field] ?? null)) {
            errors.push(
              makeLockError(
                prevSec.sectionId,
                hardLock,
                `section.${field} cannot be changed when section or child is locked/copy_only`,
                { path: `${secPath}.${field}` },
              ),
            );
          }
        }
      }

      // Parent section wrapping protected children: guard visual props, variants[].componentType, and hard-child variants[].showIf regardless of parent lock mode.
      if (hasProtectedChild) {
        const childGuardLock = prevBlocks.find((b) => isProtectedLock(b.lock))!.lock!;
        const secChangedProps = changedRecordKeys(prevSec.props, nextSec.props);
        if (secChangedProps.length > 0) {
          const visParentErr = checkVisualPropsOnProtectedChildParent(
            prevSec.sectionId,
            childGuardLock,
            secChangedProps,
            prevSec.props,
            nextSec.props,
            { path: `${secPath}.props` },
          );
          if (visParentErr) errors.push(visParentErr);
        }

        const prevVars = prevSec.variants ?? [];
        const nextVars = nextSec.variants ?? [];
        if (!deepEqualJson(prevVars, nextVars)) {
          const prevVarOrder = prevVars.map((v) => v.variantKey);
          const nextPrefixOrder = nextVars.slice(0, prevVars.length).map((v) => v.variantKey);
          if (!deepEqualJson(prevVarOrder, nextPrefixOrder)) {
            errors.push(
              makeLockError(
                prevSec.sectionId,
                childGuardLock,
                "cannot delete or reorder variants on section wrapping protected child block",
                { path: `${secPath}.variants` },
              ),
            );
          }
        }

        const prevVarMap = new Map(prevVars.map((v) => [v.variantKey, v]));
        for (let vi = 0; vi < nextVars.length; vi += 1) {
          const nv = nextVars[vi]!;
          const pv = prevVarMap.get(nv.variantKey);
          if ((pv?.componentType ?? null) !== (nv.componentType ?? null)) {
            errors.push(
              makeLockError(
                prevSec.sectionId,
                childGuardLock,
                `variants[${vi}].componentType cannot be changed on section wrapping protected child block`,
                { path: `${secPath}.variants[${vi}].componentType` },
              ),
            );
          }
          if (hasHardChild && !deepEqualJson(pv?.showIf ?? null, nv.showIf ?? null)) {
            const hardLock = prevBlocks.find((b) => isHardLock(b.lock))!.lock!;
            errors.push(
              makeLockError(
                prevSec.sectionId,
                hardLock,
                `variants[${vi}].showIf cannot be changed on section wrapping locked/copy_only child block`,
                { path: `${secPath}.variants[${vi}].showIf` },
              ),
            );
          }
          const prevEffective: Record<string, unknown> = {
            ...prevSec.props,
            ...pv?.propsPatch,
          };
          const nextEffective: Record<string, unknown> = {
            ...nextSec.props,
            ...nv.propsPatch,
          };
          const vChanged = changedRecordKeys(prevEffective, nextEffective);
          if (vChanged.length > 0) {
            const visVarErr = checkVisualPropsOnProtectedChildParent(
              prevSec.sectionId,
              childGuardLock,
              vChanged,
              prevEffective,
              nextEffective,
              { path: `${secPath}.variants[${vi}].propsPatch` },
            );
            if (visVarErr) errors.push(visVarErr);
          }
        }
      }

      // Section own lock rules for props, experimentKey, variants, and block membership
      if (secProtected) {
        const secLock = prevSec.lock!;
        const prevBlockIds = prevBlocks.map((b) => b.blockId);
        const nextBlockIds = (nextSec.blocks ?? []).map((b) => b.blockId);
        const prevSet = new Set(prevBlockIds);
        const nextSet = new Set(nextBlockIds);
        for (const id of nextBlockIds) {
          if (!prevSet.has(id)) {
            errors.push(
              makeLockError(
                prevSec.sectionId,
                secLock,
                `cannot insert block "${id}" into "${secLock.mode}" section`,
                { path: `${secPath}.blocks` },
              ),
            );
          }
        }
        for (const id of prevBlockIds) {
          if (!nextSet.has(id)) {
            errors.push(
              makeLockError(
                prevSec.sectionId,
                secLock,
                `cannot delete block "${id}" from "${secLock.mode}" section`,
                { path: `${secPath}.blocks` },
              ),
            );
          }
        }

        const changedProps = changedRecordKeys(prevSec.props, nextSec.props);
        if (changedProps.length > 0) {
          const propErr = checkSingleLockOnPageProps(prevSec.sectionId, secLock, changedProps, {
            path: `${secPath}.props`,
            componentType: prevSec.componentType,
            existingNode: prevSec as unknown as Record<string, unknown>,
            prevProps: prevSec.props,
            incomingProps: nextSec.props,
          });
          if (propErr) errors.push(propErr);
        }

        if (
          isHardLock(secLock) &&
          (prevSec.experimentKey ?? null) !== (nextSec.experimentKey ?? null)
        ) {
          errors.push(
            makeLockError(
              prevSec.sectionId,
              secLock,
              `experimentKey cannot be changed under "${secLock.mode}"`,
              { path: `${secPath}.experimentKey` },
            ),
          );
        }

        if (!deepEqualJson(prevSec.variants ?? null, nextSec.variants ?? null)) {
          if (secLock.mode === "locked") {
            errors.push(
              makeLockError(prevSec.sectionId, secLock, "variants cannot be changed under locked", {
                path: `${secPath}.variants`,
              }),
            );
          } else {
            const prevVars = prevSec.variants ?? [];
            const nextVars = nextSec.variants ?? [];
            const prevVarOrder = prevVars.map((v) => v.variantKey);
            const nextPrefixOrder = nextVars.slice(0, prevVars.length).map((v) => v.variantKey);
            if (!deepEqualJson(prevVarOrder, nextPrefixOrder)) {
              errors.push(
                makeLockError(
                  prevSec.sectionId,
                  secLock,
                  `cannot delete or reorder existing variants under "${secLock.mode}"`,
                  { path: `${secPath}.variants` },
                ),
              );
            } else if (secLock.mode === "copy_only" && prevVars.length !== nextVars.length) {
              errors.push(
                makeLockError(
                  prevSec.sectionId,
                  secLock,
                  "cannot add or remove variants under copy_only",
                  { path: `${secPath}.variants` },
                ),
              );
            } else {
              const prevVarMap = new Map(prevVars.map((v) => [v.variantKey, v]));
              for (let vi = 0; vi < nextVars.length; vi += 1) {
                const nv = nextVars[vi]!;
                const pv = prevVarMap.get(nv.variantKey);
                if ((pv?.componentType ?? null) !== (nv.componentType ?? null)) {
                  errors.push(
                    makeLockError(
                      prevSec.sectionId,
                      secLock,
                      `variant "${nv.variantKey}" componentType cannot be changed under "${secLock.mode}"`,
                      { path: `${secPath}.variants[${vi}].componentType` },
                    ),
                  );
                }
                if (
                  secLock.mode === "copy_only" &&
                  !deepEqualJson(pv?.showIf ?? null, nv.showIf ?? null)
                ) {
                  errors.push(
                    makeLockError(
                      prevSec.sectionId,
                      secLock,
                      `variant "${nv.variantKey}" showIf cannot be changed under copy_only`,
                      { path: `${secPath}.variants[${vi}].showIf` },
                    ),
                  );
                }
                const prevEffective: Record<string, unknown> = {
                  ...prevSec.props,
                  ...pv?.propsPatch,
                };
                const nextEffective: Record<string, unknown> = {
                  ...nextSec.props,
                  ...nv.propsPatch,
                };
                const vChanged = changedRecordKeys(prevEffective, nextEffective);
                if (vChanged.length > 0) {
                  const variantEffectiveComp = pv?.componentType ?? prevSec.componentType;
                  const variantExistingNode: Record<string, unknown> = {
                    props: prevEffective,
                  };
                  const vErr = checkSingleLockOnPageProps(prevSec.sectionId, secLock, vChanged, {
                    path: `${secPath}.variants[${vi}].propsPatch`,
                    componentType: variantEffectiveComp,
                    existingNode: variantExistingNode,
                    prevProps: prevEffective,
                    incomingProps: nextEffective,
                  });
                  if (vErr) errors.push(vErr);
                }
              }
            }
          }
        }
      }
    }

    // Per-block checks (orthogonally applying prevSec.lock and prevBlk.lock)
    const prevBlockIds = prevBlocks.map((b) => b.blockId);
    const nextSecForBlocks = nextSecEntry?.section;
    const nextBlockIds = nextSecForBlocks
      ? (nextSecForBlocks.blocks ?? []).map((b) => b.blockId)
      : [];

    for (let bi = 0; bi < prevBlocks.length; bi += 1) {
      const prevBlk = prevBlocks[bi]!;
      const blkPath = `${secPath}.blocks[${bi}]`;
      const activeLocks: readonly (NodeLockPolicy | undefined)[] = [prevSec.lock, prevBlk.lock];
      if (!activeLocks.some((l) => isProtectedLock(l))) continue;

      const primaryLock = (isProtectedLock(prevBlk.lock) ? prevBlk.lock : prevSec.lock)!;
      const isOnlyStyleLocked =
        activeLocks.every((l) => !l || l.mode === "unlocked" || l.mode === "style_locked") &&
        activeLocks.some((l) => l?.mode === "style_locked");

      const nextBlkEntry = nextBlkMap.get(prevBlk.blockId);
      if (!nextBlkEntry) {
        errors.push(
          makeLockError(
            prevBlk.blockId,
            primaryLock,
            `protected block "${prevBlk.blockId}" cannot be deleted`,
            { path: blkPath },
          ),
        );
        continue;
      }

      const nextBlk = nextBlkEntry.block;

      // Anti-laundering lock transition check on block
      const blkLockErr = validateLockPolicyTransition(
        prevBlk.lock,
        nextBlk.lock,
        prevBlk.blockId,
        `${blkPath}.lock`,
        {
          componentType: prevBlk.componentType,
          hasRawOrCodeMdx: hasRawOrCodeMdxItem(prevBlk.mdxBody),
        },
      );
      if (blkLockErr) errors.push(blkLockErr);

      // Cross-section move or intra-section reorder guard
      if (nextBlkEntry.sectionId !== prevSec.sectionId) {
        errors.push(
          makeLockError(
            prevBlk.blockId,
            primaryLock,
            `protected block "${prevBlk.blockId}" cannot be moved to another section`,
            {
              path: blkPath,
              ...(isOnlyStyleLocked ? { code: "style_locked_node_moved" } : {}),
            },
          ),
        );
      } else if (survivingOrderChanged(prevBlockIds, nextBlockIds, prevBlk.blockId)) {
        errors.push(
          makeLockError(
            prevBlk.blockId,
            primaryLock,
            `protected block "${prevBlk.blockId}" cannot be reordered`,
            {
              path: blkPath,
              ...(isOnlyStyleLocked ? { code: "style_locked_node_moved" } : {}),
            },
          ),
        );
      }

      // Structural fields blocked under ALL non-unlocked modes
      for (const field of ["role", "componentType", "variant", "universalRef"] as const) {
        if (!deepEqualJson(prevBlk[field] ?? null, nextBlk[field] ?? null)) {
          errors.push(
            makeLockError(
              prevBlk.blockId,
              primaryLock,
              `block.${field} cannot be changed under "${primaryLock.mode}"`,
              { path: `${blkPath}.${field}` },
            ),
          );
        }
      }

      // showIf / showOn blocked under locked or copy_only
      if (activeLocks.some((l) => isHardLock(l))) {
        const hardLock = activeLocks.find((l) => isHardLock(l))!;
        for (const field of ["showIf", "showOn"] as const) {
          if (!deepEqualJson(prevBlk[field] ?? null, nextBlk[field] ?? null)) {
            errors.push(
              makeLockError(
                prevBlk.blockId,
                hardLock,
                `block.${field} cannot be changed under "${hardLock.mode}"`,
                { path: `${blkPath}.${field}` },
              ),
            );
          }
        }
      }

      // offerSlotKey change check
      if ((prevBlk.offerSlotKey ?? null) !== (nextBlk.offerSlotKey ?? null)) {
        const offerErr = checkOrthogonalLocksOnPageProps(
          prevBlk.blockId,
          activeLocks,
          ["offerSlotKey"],
          {
            path: `${blkPath}.offerSlotKey`,
            componentType: prevBlk.componentType,
            existingNode: prevBlk as unknown as Record<string, unknown>,
            prevProps: { offerSlotKey: prevBlk.offerSlotKey },
            incomingProps: { offerSlotKey: nextBlk.offerSlotKey },
          },
        );
        if (offerErr) errors.push(offerErr);
      }

      // Key-by-key orthogonal props check (including deep nested keys)
      const changedProps = changedRecordKeys(prevBlk.props, nextBlk.props);
      if (changedProps.length > 0) {
        const propErr = checkOrthogonalLocksOnPageProps(
          prevBlk.blockId,
          activeLocks,
          changedProps,
          {
            path: `${blkPath}.props`,
            componentType: prevBlk.componentType,
            existingNode: prevBlk as unknown as Record<string, unknown>,
            prevProps: prevBlk.props,
            incomingProps: nextBlk.props,
          },
        );
        if (propErr) errors.push(propErr);
      }

      // Shared field-level mdxBody mutation check
      const mdxErr = checkMdxBodyMutationAgainstLocks(
        prevBlk.blockId,
        prevBlk.componentType,
        activeLocks,
        prevBlk as unknown as Record<string, unknown>,
        prevBlk.mdxBody,
        nextBlk.mdxBody,
        { path: `${blkPath}.mdxBody` },
      );
      if (mdxErr) errors.push(mdxErr);
    }
  }

  if (errors.length > 0) return { ok: false, errors };
  return { ok: true };
}

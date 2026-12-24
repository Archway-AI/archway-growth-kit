// Deterministic, immutable surgical AST patch engine (archway-ast-patch/1).
import {
  deepCloneJson,
  deepEqualJson,
  hasControlChar,
  hasOwn,
  inspectObjectSafety,
  isPlainObject,
  sha256CanonicalJson,
} from "./internal.ts";
import {
  AST_PATCH_SCHEMA_VERSION,
  DEFAULT_COPY_EDITABLE_PROPS,
  EMAIL_DOCUMENT_SCHEMA_VERSION,
  PAGE_DOCUMENT_SCHEMA_VERSION,
  SEMANTIC_ROLES,
  isSafeComponentType,
  isSafeEmailNodeId,
  isSafeKeySlug,
  isSafeRefId,
  validateEmailBlock,
  validateEmailDocument,
  validateEmailSection,
  validatePageBlock,
  validatePageDocument,
  validatePageSection,
  validateShowIfPredicate,
  validateStyleOverrides,
  type ArchwayDocumentV1,
  type ArchwayEmailBlock,
  type ArchwayEmailSection,
  type ArchwayPageBlock,
  type ArchwayPageSection,
  type NodeLockMode,
  type NodeLockPolicy,
  type PageSectionVariant,
  type SemanticRole,
  type ShowIfPredicate,
  type ValidationIssue,
  type ValidationResult,
} from "./schema.ts";

export { AST_PATCH_SCHEMA_VERSION } from "./schema.ts";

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
  readonly idempotencyKey?: string;
  readonly ops: readonly AstPatchOp[];
}

export interface ApplyAstPatchOptions {
  readonly currentRevision?: number;
}

export type AstPatchErrorCode =
  | "invalid_document"
  | "invalid_patch"
  | "revision_conflict"
  | "lock_violation"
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
    }
  | {
      readonly ok: false;
      readonly errors: readonly AstPatchError[];
    };

const SEMANTIC_ROLE_SET: ReadonlySet<string> = new Set(SEMANTIC_ROLES);
const PATCH_REQUEST_KEYS: ReadonlySet<string> = new Set([
  "schemaVersion",
  "expectedRevision",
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
            new Set(["op", "sectionId", "propsPatch", "variant", "styleOverrides", "showIf"]),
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
            new Set(["op", "sectionId", "blockId", "propsPatch", "variant", "showIf"]),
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

// --- Lock Enforcement Helpers ---

const DEFAULT_COPY_ALLOWLIST: ReadonlySet<string> = new Set(DEFAULT_COPY_EDITABLE_PROPS);

function makeLockError(
  opIndex: number,
  nodeId: string,
  lock: NodeLockPolicy,
  detail: string,
): AstPatchError {
  return {
    code: "lock_violation",
    opIndex,
    nodeId,
    lockMode: lock.mode,
    ...(lock.reason !== undefined ? { reason: lock.reason } : {}),
    message: `Node "${nodeId}" is "${lock.mode}": ${detail}${lock.reason ? ` (${lock.reason})` : ""}`,
  };
}

function allowedCopyKeys(lock: NodeLockPolicy): ReadonlySet<string> {
  if (lock.editableProps !== undefined) {
    return new Set(lock.editableProps);
  }
  return DEFAULT_COPY_ALLOWLIST;
}

function checkCopyOnlyProps(
  opIndex: number,
  nodeId: string,
  lock: NodeLockPolicy,
  propsPatch: Readonly<Record<string, unknown>>,
): AstPatchError | null {
  const allow = allowedCopyKeys(lock);
  for (const key of Object.keys(propsPatch)) {
    if (!allow.has(key)) {
      return makeLockError(
        opIndex,
        nodeId,
        lock,
        `property "${key}" is not in editableProps allowlist`,
      );
    }
  }
  return null;
}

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

  const docCheck = isPage ? validatePageDocument(doc) : validateEmailDocument(doc);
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
  const patchCheck = validateAstPatchRequest(patchRequest);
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

  // 3. Enforce optimistic concurrency if expectedRevision is provided.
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
    validatedPatch.expectedRevision !== undefined &&
    options.currentRevision !== undefined &&
    validatedPatch.expectedRevision !== options.currentRevision
  ) {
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

  // 4. Work strictly on an isolated deep clone.
  const working = deepCloneJson(docCheck.value) as unknown as MutableDoc;
  const knownIds = collectAllNodeIds(working as unknown as ArchwayDocumentV1);
  const diff: AstPatchDiffEntry[] = [];

  for (let opIndex = 0; opIndex < validatedPatch.ops.length; opIndex += 1) {
    const op = validatedPatch.ops[opIndex]!;

    switch (op.op) {
      case "insert_section": {
        const secVal = isPage
          ? validatePageSection(op.section, `ops[${opIndex}].section`)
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

        if (lock?.mode === "locked") {
          return {
            ok: false,
            errors: [makeLockError(opIndex, op.sectionId, lock, "all mutations are blocked")],
          };
        }
        if (lock?.mode === "copy_only") {
          if (op.variant !== undefined) {
            return {
              ok: false,
              errors: [makeLockError(opIndex, op.sectionId, lock, "variant changes are blocked")],
            };
          }
          if (op.styleOverrides !== undefined) {
            return {
              ok: false,
              errors: [
                makeLockError(opIndex, op.sectionId, lock, "styleOverrides changes are blocked"),
              ],
            };
          }
          if (op.showIf !== undefined) {
            return {
              ok: false,
              errors: [makeLockError(opIndex, op.sectionId, lock, "showIf changes are blocked")],
            };
          }
          if (op.propsPatch !== undefined) {
            const propErr = checkCopyOnlyProps(opIndex, op.sectionId, lock, op.propsPatch);
            if (propErr) return { ok: false, errors: [propErr] };
          }
        }
        if (lock?.mode === "style_locked") {
          if (op.styleOverrides !== undefined) {
            return {
              ok: false,
              errors: [
                makeLockError(opIndex, op.sectionId, lock, "styleOverrides changes are blocked"),
              ],
            };
          }
          if (op.variant !== undefined) {
            return {
              ok: false,
              errors: [makeLockError(opIndex, op.sectionId, lock, "variant changes are blocked")],
            };
          }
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
        if (parentLock && parentLock.mode !== "unlocked") {
          return {
            ok: false,
            errors: [
              makeLockError(
                opIndex,
                found.section.sectionId,
                parentLock,
                `cannot swap component inside "${parentLock.mode}" parent section`,
              ),
            ],
          };
        }

        const targetNode = found.kind === "section" ? found.section : found.block;
        const lock = targetNode.lock;
        if (lock && lock.mode !== "unlocked") {
          return {
            ok: false,
            errors: [makeLockError(opIndex, op.targetId, lock, "swap_component is blocked")],
          };
        }

        const before = {
          componentType: targetNode["componentType"] ?? null,
          variant: targetNode["variant"] ?? null,
          props: isPage
            ? deepCloneJson(targetNode["props"] ?? {})
            : found.kind === "block"
              ? deepCloneJson(targetNode["content"] ?? {})
              : {},
        };

        targetNode["componentType"] = op.componentType;
        if (op.variant !== undefined) {
          targetNode["variant"] = op.variant;
        } else {
          delete targetNode["variant"];
        }
        if (isPage) {
          targetNode["props"] = deepCloneJson(op.props);
        } else if (found.kind === "block") {
          targetNode["content"] = deepCloneJson(op.props);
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
            props: deepCloneJson(op.props),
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
        if (sec.lock && (sec.lock.mode === "locked" || sec.lock.mode === "copy_only")) {
          return {
            ok: false,
            errors: [makeLockError(opIndex, op.sectionId, sec.lock, "move_section is blocked")],
          };
        }

        let targetIdx: number;
        if (op.toIndex !== undefined) {
          if (op.toIndex < 0 || op.toIndex >= working.sections.length) {
            return {
              ok: false,
              errors: [
                {
                  code: "invalid_op",
                  opIndex,
                  nodeId: op.sectionId,
                  message: `toIndex ${op.toIndex} is out of bounds for ${working.sections.length} sections.`,
                },
              ],
            };
          }
          targetIdx = op.toIndex;
          const [moved] = working.sections.splice(fromIdx, 1);
          working.sections.splice(targetIdx, 0, moved!);
        } else if (op.afterSectionId === null) {
          targetIdx = 0;
          const [moved] = working.sections.splice(fromIdx, 1);
          working.sections.splice(0, 0, moved!);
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
          const exists = working.sections.some((s) => s.sectionId === op.afterSectionId);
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
          const [moved] = working.sections.splice(fromIdx, 1);
          const anchorIdx = working.sections.findIndex((s) => s.sectionId === op.afterSectionId);
          targetIdx = anchorIdx + 1;
          working.sections.splice(targetIdx, 0, moved!);
        }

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

        if (found.kind === "section") {
          const lock = found.section.lock;
          if (lock && (lock.mode === "locked" || lock.mode === "copy_only")) {
            return {
              ok: false,
              errors: [makeLockError(opIndex, op.targetId, lock, "delete_node is blocked")],
            };
          }
          for (const blk of found.section.blocks ?? []) {
            if (blk.lock && (blk.lock.mode === "locked" || blk.lock.mode === "copy_only")) {
              return {
                ok: false,
                errors: [
                  makeLockError(
                    opIndex,
                    blk.blockId,
                    blk.lock,
                    `cannot delete section "${op.targetId}" containing "${blk.lock.mode}" block`,
                  ),
                ],
              };
            }
          }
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
          if (parentLock && (parentLock.mode === "locked" || parentLock.mode === "copy_only")) {
            return {
              ok: false,
              errors: [
                makeLockError(
                  opIndex,
                  found.section.sectionId,
                  parentLock,
                  `cannot delete block inside "${parentLock.mode}" section`,
                ),
              ],
            };
          }
          const blockLock = found.block.lock;
          if (blockLock && (blockLock.mode === "locked" || blockLock.mode === "copy_only")) {
            return {
              ok: false,
              errors: [makeLockError(opIndex, op.targetId, blockLock, "delete_node is blocked")],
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
        if (sec.lock && (sec.lock.mode === "locked" || sec.lock.mode === "copy_only")) {
          return {
            ok: false,
            errors: [makeLockError(opIndex, op.sectionId, sec.lock, "insert_block is blocked")],
          };
        }

        const blkVal = isPage
          ? validatePageBlock(op.block, `ops[${opIndex}].block`)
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
                opIndex,
                op.sectionId,
                sec.lock,
                `cannot mutate block "${op.blockId}" inside locked section`,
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
        const lockRank: Record<NodeLockMode, number> = {
          unlocked: 0,
          style_locked: 1,
          copy_only: 2,
          locked: 3,
        };
        const lock =
          sec.lock && blk.lock
            ? lockRank[sec.lock.mode] > lockRank[blk.lock.mode]
              ? sec.lock
              : blk.lock
            : (blk.lock ?? sec.lock);

        if (lock?.mode === "locked") {
          return {
            ok: false,
            errors: [makeLockError(opIndex, op.blockId, lock, "all mutations are blocked")],
          };
        }
        if (lock?.mode === "copy_only") {
          if (op.variant !== undefined) {
            return {
              ok: false,
              errors: [makeLockError(opIndex, op.blockId, lock, "variant changes are blocked")],
            };
          }
          if (op.showIf !== undefined) {
            return {
              ok: false,
              errors: [makeLockError(opIndex, op.blockId, lock, "showIf changes are blocked")],
            };
          }
          if (op.propsPatch !== undefined) {
            const propErr = checkCopyOnlyProps(opIndex, op.blockId, lock, op.propsPatch);
            if (propErr) return { ok: false, errors: [propErr] };
          }
        }
        if (lock?.mode === "style_locked" && op.variant !== undefined) {
          return {
            ok: false,
            errors: [makeLockError(opIndex, op.blockId, lock, "variant changes are blocked")],
          };
        }

        const propsKey = isPage ? "props" : "content";
        if (op.propsPatch !== undefined) {
          const prevProps = isPlainObject(blk[propsKey]) ? deepCloneJson(blk[propsKey]) : {};
          const nextProps = { ...prevProps, ...deepCloneJson(op.propsPatch) };
          if (!deepEqualJson(prevProps, nextProps)) {
            blk[propsKey] = nextProps;
            diff.push({
              op: "update_block",
              targetId: op.blockId,
              path: `sections[${secIdx}].blocks[${blkIdx}].${propsKey}`,
              before: prevProps,
              after: deepCloneJson(nextProps),
            });
          }
        }
        if (op.variant !== undefined && blk["variant"] !== op.variant) {
          const before = blk["variant"] ?? null;
          blk["variant"] = op.variant;
          diff.push({
            op: "update_block",
            targetId: op.blockId,
            path: `sections[${secIdx}].blocks[${blkIdx}].variant`,
            before,
            after: op.variant,
          });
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
        if (
          found.kind === "block" &&
          found.section.lock &&
          (found.section.lock.mode === "locked" || found.section.lock.mode === "copy_only")
        ) {
          return {
            ok: false,
            errors: [
              makeLockError(
                opIndex,
                found.section.sectionId,
                found.section.lock,
                "bind_universal_ref is blocked on locked/copy_only parent section",
              ),
            ],
          };
        }
        const targetNode = found.kind === "section" ? found.section : found.block;
        if (
          targetNode.lock &&
          (targetNode.lock.mode === "locked" || targetNode.lock.mode === "copy_only")
        ) {
          return {
            ok: false,
            errors: [
              makeLockError(opIndex, op.targetId, targetNode.lock, "bind_universal_ref is blocked"),
            ],
          };
        }
        if (found.kind === "section") {
          const lockedChild = (found.section.blocks ?? []).find(
            (b) => b.lock?.mode === "locked" || b.lock?.mode === "copy_only",
          );
          if (lockedChild?.lock) {
            return {
              ok: false,
              errors: [
                makeLockError(
                  opIndex,
                  lockedChild.blockId,
                  lockedChild.lock,
                  "bind_universal_ref on parent section is blocked by locked/copy_only child block",
                ),
              ],
            };
          }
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
        if (
          found.kind === "block" &&
          found.section.lock &&
          (found.section.lock.mode === "locked" || found.section.lock.mode === "copy_only")
        ) {
          return {
            ok: false,
            errors: [
              makeLockError(
                opIndex,
                found.section.sectionId,
                found.section.lock,
                "detach_universal_ref is blocked on locked/copy_only parent section",
              ),
            ],
          };
        }
        const targetNode = found.kind === "section" ? found.section : found.block;
        if (
          targetNode.lock &&
          (targetNode.lock.mode === "locked" || targetNode.lock.mode === "copy_only")
        ) {
          return {
            ok: false,
            errors: [
              makeLockError(
                opIndex,
                op.targetId,
                targetNode.lock,
                "detach_universal_ref is blocked",
              ),
            ],
          };
        }
        if (found.kind === "section") {
          const lockedChild = (found.section.blocks ?? []).find(
            (b) => b.lock?.mode === "locked" || b.lock?.mode === "copy_only",
          );
          if (lockedChild?.lock) {
            return {
              ok: false,
              errors: [
                makeLockError(
                  opIndex,
                  lockedChild.blockId,
                  lockedChild.lock,
                  "detach_universal_ref on parent section is blocked by locked/copy_only child block",
                ),
              ],
            };
          }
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
        if (lock?.mode === "locked") {
          return {
            ok: false,
            errors: [
              makeLockError(opIndex, op.sectionId, lock, "set_experiment_variant is blocked"),
            ],
          };
        }
        if (lock?.mode === "copy_only") {
          if (
            typeof sec["experimentKey"] === "string" &&
            sec["experimentKey"] !== op.experimentKey
          ) {
            return {
              ok: false,
              errors: [
                makeLockError(
                  opIndex,
                  op.sectionId,
                  lock,
                  "experiment variant cannot change experimentKey",
                ),
              ],
            };
          }
          if (op.componentType !== undefined) {
            return {
              ok: false,
              errors: [
                makeLockError(
                  opIndex,
                  op.sectionId,
                  lock,
                  "experiment variant cannot change componentType",
                ),
              ],
            };
          }
          if (op.showIf !== undefined) {
            return {
              ok: false,
              errors: [
                makeLockError(
                  opIndex,
                  op.sectionId,
                  lock,
                  "experiment variant cannot change showIf",
                ),
              ],
            };
          }
          const propErr = checkCopyOnlyProps(opIndex, op.sectionId, lock, op.propsPatch);
          if (propErr) return { ok: false, errors: [propErr] };
        }
        if (lock?.mode === "style_locked" && op.componentType !== undefined) {
          return {
            ok: false,
            errors: [
              makeLockError(
                opIndex,
                op.sectionId,
                lock,
                "experiment variant cannot swap componentType on style_locked section",
              ),
            ],
          };
        }

        const prevExperimentKey = sec["experimentKey"] ?? null;
        const prevVariants = Array.isArray(sec["variants"])
          ? (deepCloneJson(sec["variants"]) as PageSectionVariant[])
          : [];

        const nextVariants = [...prevVariants];
        const existingIdx = nextVariants.findIndex((v) => v.variantKey === op.variantKey);
        const existingVariant = existingIdx >= 0 ? nextVariants[existingIdx] : undefined;

        let nextVariant: PageSectionVariant;
        if (existingVariant && (lock?.mode === "copy_only" || lock?.mode === "style_locked")) {
          // Preserve existing locked structural fields and merge patched props instead of clobbering.
          const mergedProps =
            lock.mode === "copy_only"
              ? { ...deepCloneJson(existingVariant.propsPatch), ...deepCloneJson(op.propsPatch) }
              : deepCloneJson(op.propsPatch);
          const mergedShowIf =
            lock.mode === "copy_only"
              ? existingVariant.showIf !== undefined
                ? deepCloneJson(existingVariant.showIf)
                : undefined
              : op.showIf !== undefined
                ? deepCloneJson(op.showIf)
                : undefined;
          const mergedComponentType = existingVariant.componentType;
          nextVariant = {
            variantKey: op.variantKey,
            ...(mergedShowIf !== undefined ? { showIf: mergedShowIf } : {}),
            ...(mergedComponentType !== undefined ? { componentType: mergedComponentType } : {}),
            propsPatch: mergedProps,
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

  // 5. Final fail-closed validation on resulting AST before returning.
  const finalCheck = isPage ? validatePageDocument(working) : validateEmailDocument(working);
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

  const nextRevision = (options.currentRevision ?? validatedPatch.expectedRevision ?? 0) + 1;
  const contentSha256 = sha256CanonicalJson(finalCheck.value);

  return {
    ok: true,
    document: finalCheck.value as TDoc,
    nextRevision,
    diff,
    contentSha256,
  };
}

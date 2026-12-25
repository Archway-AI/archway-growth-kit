// Runtime DOM and email signifier builders, round-trip parsers, and Studio Select Mode targets.
import {
  DEFAULT_COPY_EDITABLE_PROPS,
  EDITORIAL_JSX_CONTAINER_COMPONENT_TYPES,
  RAW_OR_CODE_COMPONENT_TYPES,
  isVisualStylePropKey,
  type ArchwayEmailBlock,
  type ArchwayEmailSection,
  type ArchwayPageBlock,
  type ArchwayPageDocumentV1,
  type ArchwayPageSection,
  type NodeLockMode,
  type NodeLockPolicy,
  type SemanticRole,
} from "./schema.ts";

const RAW_CODE_OR_CONTAINER_SET: ReadonlySet<string> = new Set<string>([
  ...RAW_OR_CODE_COMPONENT_TYPES,
  ...EDITORIAL_JSX_CONTAINER_COMPONENT_TYPES,
]);
const MAX_EMAIL_SIGNIFIER_COMMENT_LENGTH = 2048;

export interface PageSectionSignifierAttributes {
  readonly "data-archway-page": string;
  readonly "data-archway-page-rev": string;
  readonly "data-archway-section": string;
  readonly "data-archway-role": string;
  readonly "data-archway-component": string;
  readonly "data-archway-variant": string;
  readonly "data-archway-lock": string;
}

export interface PageBlockSignifierAttributes {
  readonly "data-archway-block": string;
  readonly "data-archway-role": string;
  readonly "data-archway-component": string;
  readonly "data-archway-slot": string;
  readonly "data-archway-lock": string;
}

export type ParsedSignifier =
  | {
      readonly kind: "section";
      readonly pageKey: string;
      readonly pageRevision: number | null;
      readonly sectionId: string;
      readonly role: string;
      readonly componentType: string;
      readonly variant: string;
      readonly lockMode: string;
    }
  | {
      readonly kind: "block";
      readonly blockId: string;
      readonly role: string;
      readonly componentType: string;
      readonly slot: string;
      readonly lockMode: string;
    };

export type ParsedEmailSignifier =
  | {
      readonly kind: "section";
      readonly sectionId: string;
      readonly role?: string;
      readonly componentType?: string;
      readonly lockMode: string;
    }
  | {
      readonly kind: "block";
      readonly blockId: string;
      readonly type?: string;
      readonly role?: string;
      readonly componentType?: string;
      readonly lockMode: string;
    };

export interface SelectModeTarget {
  readonly pageKey: string;
  readonly revision: number;
  readonly targetKind: "section" | "block";
  readonly targetId: string;
  readonly sectionId: string;
  readonly blockId: string | null;
  readonly role: SemanticRole;
  readonly componentType: string;
  readonly lock: NodeLockPolicy;
}

function stripControls(value: string): string {
  let out = "";
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f) || code === 0x2028 || code === 0x2029) {
      continue;
    }
    out += value[i];
  }
  return out;
}

export function escapeHtmlAttributeValue(value: string): string {
  return stripControls(value)
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function unescapeHtmlAttributeValue(value: string): string {
  return value
    .replaceAll("&gt;", ">")
    .replaceAll("&lt;", "<")
    .replaceAll("&#39;", "'")
    .replaceAll("&quot;", '"')
    .replaceAll("&amp;", "&");
}

/**
 * Sanitizes a token placed inside an HTML comment marker so comment breakout (`--`, `>`, `<`),
 * Liquid delimiter reassembly (`{{`, `}}`, `{%`, `%}`), and whitespace delimiter smuggling
 * are impossible in a single linear pass.
 */
export function sanitizeHtmlCommentToken(value: string): string {
  return stripControls(value)
    .replace(/[<>{}%]/g, "")
    .replace(/-{2,}/g, "-")
    .replace(/\s+/g, "_")
    .replace(/-+$/g, "");
}

function normalizeRevision(revision: number | undefined): number {
  if (revision === undefined) return 0;
  if (!Number.isSafeInteger(revision) || revision < 0) {
    throw new RangeError("revision must be a non-negative safe integer.");
  }
  return revision;
}

export function pageSectionAttributes(
  page: Pick<ArchwayPageDocumentV1, "pageKey">,
  section: ArchwayPageSection,
  revision?: number,
): PageSectionSignifierAttributes {
  const rev = normalizeRevision(revision);
  return {
    "data-archway-page": escapeHtmlAttributeValue(page.pageKey),
    "data-archway-page-rev": String(rev),
    "data-archway-section": escapeHtmlAttributeValue(section.sectionId),
    "data-archway-role": escapeHtmlAttributeValue(section.role),
    "data-archway-component": escapeHtmlAttributeValue(section.componentType),
    "data-archway-variant": escapeHtmlAttributeValue(section.variant ?? "default"),
    "data-archway-lock": escapeHtmlAttributeValue(section.lock?.mode ?? "unlocked"),
  };
}

export function pageBlockAttributes(
  block: ArchwayPageBlock,
  slot?: string,
  effectiveLock?: NodeLockPolicy | NodeLockMode,
): PageBlockSignifierAttributes {
  const resolvedSlot = slot ?? block.offerSlotKey ?? block.role;
  const lockMode: NodeLockMode =
    effectiveLock === undefined
      ? (block.lock?.mode ?? "unlocked")
      : typeof effectiveLock === "string"
        ? effectiveLock
        : effectiveLock.mode;
  return {
    "data-archway-block": escapeHtmlAttributeValue(block.blockId),
    "data-archway-role": escapeHtmlAttributeValue(block.role),
    "data-archway-component": escapeHtmlAttributeValue(block.componentType),
    "data-archway-slot": escapeHtmlAttributeValue(resolvedSlot),
    "data-archway-lock": escapeHtmlAttributeValue(lockMode),
  };
}

export function emailSectionComment(section: ArchwayEmailSection): string {
  const parts: string[] = [`archway:section=${sanitizeHtmlCommentToken(section.sectionId)}`];
  if (section.role !== undefined) {
    parts.push(`role=${sanitizeHtmlCommentToken(section.role)}`);
  }
  if (section.componentType !== undefined) {
    parts.push(`component=${sanitizeHtmlCommentToken(section.componentType)}`);
  }
  parts.push(`lock=${sanitizeHtmlCommentToken(section.lock?.mode ?? "unlocked")}`);
  return `<!-- ${parts.join(" ")} -->`;
}

export function emailBlockComment(block: ArchwayEmailBlock): string {
  const parts: string[] = [
    `archway:block=${sanitizeHtmlCommentToken(block.blockId)}`,
    `type=${sanitizeHtmlCommentToken(block.type)}`,
  ];
  if (block.role !== undefined) {
    parts.push(`role=${sanitizeHtmlCommentToken(block.role)}`);
  }
  if (block.componentType !== undefined) {
    parts.push(`component=${sanitizeHtmlCommentToken(block.componentType)}`);
  }
  parts.push(`lock=${sanitizeHtmlCommentToken(block.lock?.mode ?? "unlocked")}`);
  return `<!-- ${parts.join(" ")} -->`;
}

export const emailSectionSignifierComment = emailSectionComment;
export const emailBlockSignifierComment = emailBlockComment;

export function parseSignifierAttributes(
  attrs:
    | Readonly<Record<string, string | undefined>>
    | PageSectionSignifierAttributes
    | PageBlockSignifierAttributes,
): ParsedSignifier | null {
  const map = attrs as Readonly<Record<string, string | undefined>>;
  const sectionIdRaw = map["data-archway-section"];
  if (typeof sectionIdRaw === "string" && sectionIdRaw.length > 0) {
    const revRaw = map["data-archway-page-rev"];
    let pageRevision: number | null = null;
    if (typeof revRaw === "string" && /^\d+$/.test(revRaw)) {
      const parsedRev = Number.parseInt(revRaw, 10);
      if (Number.isSafeInteger(parsedRev)) {
        pageRevision = parsedRev;
      }
    }
    return {
      kind: "section",
      pageKey: unescapeHtmlAttributeValue(map["data-archway-page"] ?? ""),
      pageRevision,
      sectionId: unescapeHtmlAttributeValue(sectionIdRaw),
      role: unescapeHtmlAttributeValue(map["data-archway-role"] ?? ""),
      componentType: unescapeHtmlAttributeValue(map["data-archway-component"] ?? ""),
      variant: unescapeHtmlAttributeValue(map["data-archway-variant"] ?? "default"),
      lockMode: unescapeHtmlAttributeValue(map["data-archway-lock"] ?? "unlocked"),
    };
  }

  const blockIdRaw = map["data-archway-block"];
  if (typeof blockIdRaw === "string" && blockIdRaw.length > 0) {
    return {
      kind: "block",
      blockId: unescapeHtmlAttributeValue(blockIdRaw),
      role: unescapeHtmlAttributeValue(map["data-archway-role"] ?? ""),
      componentType: unescapeHtmlAttributeValue(map["data-archway-component"] ?? ""),
      slot: unescapeHtmlAttributeValue(map["data-archway-slot"] ?? ""),
      lockMode: unescapeHtmlAttributeValue(map["data-archway-lock"] ?? "unlocked"),
    };
  }

  return null;
}

export function parseEmailSignifierComment(comment: string): ParsedEmailSignifier | null {
  if (typeof comment !== "string" || comment.length > MAX_EMAIL_SIGNIFIER_COMMENT_LENGTH) {
    return null;
  }
  const trimmed = comment.trim();
  if (!trimmed.startsWith("<!--") || !trimmed.endsWith("-->")) return null;
  const inner = trimmed.slice(4, -3).trim();
  if (inner.length === 0) return null;

  const tokens = inner.split(/\s+/);
  const head = tokens[0]!;
  let kind: "section" | "block";
  let id: string;
  if (head.startsWith("archway:section=")) {
    kind = "section";
    id = head.slice("archway:section=".length);
  } else if (head.startsWith("archway:block=")) {
    kind = "block";
    id = head.slice("archway:block=".length);
  } else {
    return null;
  }
  if (id.length === 0) return null;

  const kv = new Map<string, string>();
  for (let i = 1; i < tokens.length; i += 1) {
    const token = tokens[i]!;
    const eq = token.indexOf("=");
    if (eq > 0) {
      kv.set(token.slice(0, eq), token.slice(eq + 1));
    }
  }

  const role = kv.get("role");
  const componentType = kv.get("component");
  const lockMode = kv.get("lock") ?? "unlocked";

  if (kind === "section") {
    return {
      kind: "section",
      sectionId: id,
      ...(role !== undefined ? { role } : {}),
      ...(componentType !== undefined ? { componentType } : {}),
      lockMode,
    };
  }
  const type = kv.get("type");
  return {
    kind: "block",
    blockId: id,
    ...(type !== undefined ? { type } : {}),
    ...(role !== undefined ? { role } : {}),
    ...(componentType !== undefined ? { componentType } : {}),
    lockMode,
  };
}

function mergeLockReasons(a: string | undefined, b: string | undefined): string | undefined {
  if (a && b && a !== b) return `${a}; ${b}`;
  return a ?? b;
}

function dedupeStrings(items: readonly string[]): readonly string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of items) {
    if (!seen.has(item)) {
      seen.add(item);
      out.push(item);
    }
  }
  return out;
}

/**
 * Resolves the effective inherited lock policy orthogonally across a parent section lock
 * and a child block lock without linear rank collapse.
 * - Any `locked` dominates.
 * - Two `copy_only` locks intersect their allowed editableProps.
 * - `style_locked` combined with `copy_only` strips visual/style keys from `copy_only` editableProps
 *   so `copy_only` can never override `style_locked`.
 */
export function resolveEffectiveLock(
  sectionLock: NodeLockPolicy | undefined,
  blockLock: NodeLockPolicy | undefined,
  componentType?: string,
): NodeLockPolicy {
  const sMode = sectionLock?.mode ?? "unlocked";
  const bMode = blockLock?.mode ?? "unlocked";

  if (sMode === "unlocked" && bMode === "unlocked") {
    return { mode: "unlocked" };
  }
  if (sMode === "locked" || bMode === "locked") {
    const reason =
      sMode === "locked" && bMode === "locked"
        ? mergeLockReasons(sectionLock?.reason, blockLock?.reason)
        : sMode === "locked"
          ? sectionLock?.reason
          : blockLock?.reason;
    return { mode: "locked", ...(reason !== undefined ? { reason } : {}) };
  }

  // Raw, code, and JSX-container components fail closed:
  // - Under `style_locked`, raw MDX and JSX container formatting rewrites are blocked, so any
  //   `style_locked` combined with `copy_only` resolves to `locked` on non-code raw/container nodes.
  // - Under `copy_only`, every copy_only lock in the chain must explicitly list "text".
  if (
    componentType !== undefined &&
    RAW_CODE_OR_CONTAINER_SET.has(componentType) &&
    (sMode === "copy_only" || bMode === "copy_only")
  ) {
    const reason = mergeLockReasons(sectionLock?.reason, blockLock?.reason);
    if (
      componentType !== "archway.mdx_code@1" &&
      (sMode === "style_locked" || bMode === "style_locked")
    ) {
      return { mode: "locked", ...(reason !== undefined ? { reason } : {}) };
    }
    const sectionAllowsText =
      sMode !== "copy_only" ||
      (Array.isArray(sectionLock?.editableProps) && sectionLock.editableProps.includes("text"));
    const blockAllowsText =
      bMode !== "copy_only" ||
      (Array.isArray(blockLock?.editableProps) && blockLock.editableProps.includes("text"));
    if (!sectionAllowsText || !blockAllowsText) {
      return { mode: "locked", ...(reason !== undefined ? { reason } : {}) };
    }
    return {
      mode: "copy_only",
      editableProps: ["text"],
      ...(reason !== undefined ? { reason } : {}),
    };
  }

  if (sMode === "unlocked") {
    return { ...blockLock! };
  }
  if (bMode === "unlocked") {
    return { ...sectionLock! };
  }
  if (sMode === "style_locked" && bMode === "style_locked") {
    const reason = mergeLockReasons(sectionLock?.reason, blockLock?.reason);
    return { mode: "style_locked", ...(reason !== undefined ? { reason } : {}) };
  }
  if (sMode === "copy_only" && bMode === "copy_only") {
    const reason = mergeLockReasons(sectionLock?.reason, blockLock?.reason);
    if (sectionLock!.editableProps === undefined && blockLock!.editableProps === undefined) {
      return {
        mode: "copy_only",
        ...(reason !== undefined ? { reason } : {}),
      };
    }
    const parentAllowed = new Set<string>(
      sectionLock!.editableProps ?? DEFAULT_COPY_EDITABLE_PROPS,
    );
    const childList = blockLock!.editableProps ?? DEFAULT_COPY_EDITABLE_PROPS;
    const intersected = dedupeStrings(childList.filter((k) => parentAllowed.has(k)));
    return {
      mode: "copy_only",
      editableProps: intersected,
      ...(reason !== undefined ? { reason } : {}),
    };
  }

  // Orthogonal merge of `style_locked` + `copy_only`: preserve copy_only allowlist while stripping
  // any visual/style prop keys (including calloutType and ordered) blocked by `style_locked`.
  const copyLock = sMode === "copy_only" ? sectionLock! : blockLock!;
  const styleLock = sMode === "style_locked" ? sectionLock! : blockLock!;
  const copyList = copyLock.editableProps ?? DEFAULT_COPY_EDITABLE_PROPS;
  const filtered = dedupeStrings(
    copyList.filter((k) => !isVisualStylePropKey(k) && k !== "calloutType" && k !== "ordered"),
  );
  const reason = mergeLockReasons(styleLock.reason, copyLock.reason);
  return {
    mode: "copy_only",
    editableProps: filtered,
    ...(reason !== undefined ? { reason } : {}),
  };
}

/**
 * Builds structured click-to-target metadata for Studio Select Mode so live DOM clicks
 * map directly to surgical AST patch targets (with effective inherited lock policy).
 */
export function buildSelectModeTarget(
  page: Pick<ArchwayPageDocumentV1, "pageKey">,
  section: ArchwayPageSection,
  block?: ArchwayPageBlock,
  revision?: number,
): SelectModeTarget {
  const rev = normalizeRevision(revision);
  if (block === undefined) {
    return {
      pageKey: page.pageKey,
      revision: rev,
      targetKind: "section",
      targetId: section.sectionId,
      sectionId: section.sectionId,
      blockId: null,
      role: section.role,
      componentType: section.componentType,
      lock: resolveEffectiveLock(undefined, section.lock, section.componentType),
    };
  }

  return {
    pageKey: page.pageKey,
    revision: rev,
    targetKind: "block",
    targetId: block.blockId,
    sectionId: section.sectionId,
    blockId: block.blockId,
    role: block.role,
    componentType: block.componentType,
    lock: resolveEffectiveLock(section.lock, block.lock, block.componentType),
  };
}

// Runtime DOM and email signifier builders, round-trip parsers, and Studio Select Mode targets.
import type {
  ArchwayEmailBlock,
  ArchwayEmailSection,
  ArchwayPageBlock,
  ArchwayPageDocumentV1,
  ArchwayPageSection,
  NodeLockMode,
  NodeLockPolicy,
  SemanticRole,
} from "./schema.ts";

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
 * Sanitizes a token placed inside an HTML comment marker so comment breakout (`--`, `>`, `<`)
 * and whitespace delimiter smuggling are impossible.
 */
export function sanitizeHtmlCommentToken(value: string): string {
  return stripControls(value)
    .replaceAll("--", "-")
    .replaceAll("<", "")
    .replaceAll(">", "")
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
): PageBlockSignifierAttributes {
  const resolvedSlot = slot ?? block.offerSlotKey ?? block.role;
  return {
    "data-archway-block": escapeHtmlAttributeValue(block.blockId),
    "data-archway-role": escapeHtmlAttributeValue(block.role),
    "data-archway-component": escapeHtmlAttributeValue(block.componentType),
    "data-archway-slot": escapeHtmlAttributeValue(resolvedSlot),
    "data-archway-lock": escapeHtmlAttributeValue(block.lock?.mode ?? "unlocked"),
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
  const match = /^<!--\s*archway:(section|block)=([^\s]+)(.*?)\s*-->$/.exec(comment.trim());
  if (!match) return null;
  const kind = match[1] as "section" | "block";
  const id = match[2]!;
  const rest = match[3]!.trim();
  const kv = new Map<string, string>();
  if (rest.length > 0) {
    for (const token of rest.split(/\s+/)) {
      const eq = token.indexOf("=");
      if (eq > 0) {
        kv.set(token.slice(0, eq), token.slice(eq + 1));
      }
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

const LOCK_RANK: Readonly<Record<NodeLockMode, number>> = {
  unlocked: 0,
  style_locked: 1,
  copy_only: 2,
  locked: 3,
};

function resolveEffectiveLock(
  sectionLock: NodeLockPolicy | undefined,
  blockLock: NodeLockPolicy | undefined,
): NodeLockPolicy {
  if (!sectionLock && !blockLock) return { mode: "unlocked" };
  if (!blockLock) return { ...sectionLock! };
  if (!sectionLock) return { ...blockLock };
  return LOCK_RANK[sectionLock.mode] > LOCK_RANK[blockLock.mode]
    ? { ...sectionLock }
    : { ...blockLock };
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
      lock: section.lock ? { ...section.lock } : { mode: "unlocked" },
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
    lock: resolveEffectiveLock(section.lock, block.lock),
  };
}

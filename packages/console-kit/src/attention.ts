import {
  isPlainRecord,
  readActor,
  readChoice,
  readId,
  readLink,
  readMatch,
  readNullableId,
  readText,
  readTime,
  type ConsoleActorRef,
  type ConsoleAppValidationIssue,
} from "./internal.ts";
import { APP_SLUG_RE, CONSOLE_ACTOR_KINDS } from "./manifest.ts";

export type { ConsoleActorRef };

export const CONSOLE_ATTENTION_SCHEMA_ID = "archway.console-attention.v1" as const;

export const CONSOLE_ATTENTION_KINDS = ["due", "problem", "request", "suggestion"] as const;
export type ConsoleAttentionKind = (typeof CONSOLE_ATTENTION_KINDS)[number];

interface ConsoleAttentionFields {
  readonly id: string;
  readonly storeId: string | null;
  readonly title: string;
  readonly detail?: string | undefined;
  readonly since: string;
  /** Root-relative path under the reporting app's studio address. */
  readonly link: string;
}

/** An item as an app reports it. The reader stamps `app`. */
export type ConsoleAttentionReportItem = ConsoleAttentionFields &
  (
    | {
        readonly kind: "due";
        readonly due: string;
        readonly actionId?: never;
        readonly from?: never;
      }
    | {
        readonly kind: "problem";
        readonly due?: string | undefined;
        readonly actionId?: never;
        readonly from?: never;
      }
    | {
        readonly kind: "request";
        readonly actionId: string;
        readonly from: ConsoleActorRef;
        readonly due?: string | undefined;
      }
    | {
        readonly kind: "suggestion";
        readonly actionId: string;
        readonly from: ConsoleActorRef;
        readonly due?: never;
      }
  );

export type ConsoleAttentionItem = ConsoleAttentionReportItem & { readonly app: string };

export interface ConsoleAttentionReport {
  readonly schema: typeof CONSOLE_ATTENTION_SCHEMA_ID;
  readonly items: readonly ConsoleAttentionReportItem[];
}

export type ConsoleAttentionReportResult =
  | {
      readonly ok: true;
      readonly items: readonly ConsoleAttentionItem[];
      /** True when an item that counts was dropped, so this app's number is too low. */
      readonly incomplete: boolean;
      /** Why each dropped item was dropped. */
      readonly issues: readonly ConsoleAppValidationIssue[];
    }
  | { readonly ok: false; readonly issues: readonly ConsoleAppValidationIssue[] };

export interface ConsoleAttentionSummary {
  /** Everything that counts, each item once, oldest first. */
  readonly items: readonly ConsoleAttentionItem[];
  /** Not counted, oldest first. */
  readonly suggestions: readonly ConsoleAttentionItem[];
  readonly total: number;
  readonly byApp: Readonly<Record<string, number>>;
  readonly requests: number;
}

function readItem(
  value: unknown,
  path: string,
  issues: ConsoleAppValidationIssue[],
): ConsoleAttentionReportItem | undefined {
  if (!isPlainRecord(value)) {
    issues.push({ path, message: "Must be an object." });
    return undefined;
  }
  const kind = readChoice(value["kind"], CONSOLE_ATTENTION_KINDS, `${path}.kind`, issues);
  if (kind === undefined) return undefined;

  const fields = {
    id: readId(value["id"], `${path}.id`, issues),
    storeId: readNullableId(value["storeId"], `${path}.storeId`, issues),
    title: readText(value["title"], `${path}.title`, 280, issues),
    ...(value["detail"] !== undefined
      ? { detail: readText(value["detail"], `${path}.detail`, 500, issues) }
      : {}),
    since: readTime(value["since"], `${path}.since`, issues),
    link: readLink(value["link"], `${path}.link`, issues),
  };
  const due = () => readTime(value["due"], `${path}.due`, issues);
  const optionalDue = () => (value["due"] !== undefined ? { due: due() } : {});
  const action = () => ({
    actionId: readId(value["actionId"], `${path}.actionId`, issues),
    from: readActor(value["from"], CONSOLE_ACTOR_KINDS, `${path}.from`, issues),
  });

  switch (kind) {
    case "due":
      return { ...fields, kind, due: due() };
    case "problem":
      return { ...fields, kind, ...optionalDue() };
    case "request":
      return { ...fields, kind, ...action(), ...optionalDue() };
    case "suggestion":
      return { ...fields, kind, ...action() };
  }
}

/**
 * Reads one app's `archway.console-attention.v1` answer and stamps `app` on each item. Pass the slug
 * of the app you asked, so that an app cannot report work for another app. An item that is not
 * valid is dropped and the others are kept.
 */
export function parseAttentionReport(
  value: unknown,
  options: { readonly app: string },
): ConsoleAttentionReportResult {
  if (!isPlainRecord(value)) {
    return { ok: false, issues: [{ path: "", message: "Report must be a JSON object." }] };
  }
  const issues: ConsoleAppValidationIssue[] = [];
  const app = readMatch(options.app, APP_SLUG_RE, "app", "app must be an app slug.", issues);
  if (value["schema"] !== CONSOLE_ATTENTION_SCHEMA_ID) {
    issues.push({ path: "schema", message: `schema must equal "${CONSOLE_ATTENTION_SCHEMA_ID}".` });
  }
  if (!Array.isArray(value["items"])) {
    issues.push({ path: "items", message: "Must be an array." });
  }
  if (issues.length > 0) return { ok: false, issues: Object.freeze(issues) };

  const entries = Array.from(value["items"] as unknown[], (entry, index) => ({ entry, index }));
  const isSuggestion = ({ entry }: { entry: unknown }) =>
    isPlainRecord(entry) && entry["kind"] === "suggestion";
  const ids = new Set<string>();
  const readItems = (list: typeof entries) =>
    list.flatMap(({ entry, index }) => {
      const path = `items[${index}]`;
      const found: ConsoleAppValidationIssue[] = [];
      const item = readItem(entry, path, found);
      if (item && ids.has(item.id)) {
        found.push({ path: `${path}.id`, message: `"${item.id}" is listed twice.` });
      }
      issues.push(...found);
      if (!item || found.length > 0) return [];
      ids.add(item.id);
      return [Object.freeze({ ...item, app })];
    });

  // Counted items are read first, so a suggestion with the same id cannot take their place.
  const countedEntries = entries.filter((entry) => !isSuggestion(entry));
  const counted = readItems(countedEntries);
  const suggestions = readItems(entries.filter(isSuggestion));
  return {
    ok: true,
    items: Object.freeze([...counted, ...suggestions]),
    incomplete: counted.length < countedEntries.length,
    issues: Object.freeze(issues),
  };
}

function compareText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareItems(a: ConsoleAttentionItem, b: ConsoleAttentionItem): number {
  return (
    Date.parse(a.since) - Date.parse(b.since) ||
    compareText(a.app, b.app) ||
    compareText(a.id, b.id) ||
    compareText(JSON.stringify(a), JSON.stringify(b))
  );
}

/** Puts suggestions last, so that a suggestion never hides counted work with the same key. */
function comparePrecedence(a: ConsoleAttentionItem, b: ConsoleAttentionItem): number {
  return Number(a.kind === "suggestion") - Number(b.kind === "suggestion") || compareItems(a, b);
}

/**
 * Merges the items of all apps and counts them. An item counts once: by `actionId` when it has one,
 * otherwise by app and `id`. For one key, a request wins over a suggestion, then the earliest
 * `since`, then the lowest app slug.
 */
export function summarizeAttention(
  items: readonly ConsoleAttentionItem[],
): ConsoleAttentionSummary {
  const seen = new Set<string>();
  const unique = items.toSorted(comparePrecedence).filter((item) => {
    const key = JSON.stringify(item.actionId === undefined ? [item.app, item.id] : [item.actionId]);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  const merged = unique.toSorted(compareItems);
  const counted = merged.filter((item) => item.kind !== "suggestion");
  const byApp = new Map<string, number>();
  for (const item of counted) byApp.set(item.app, (byApp.get(item.app) ?? 0) + 1);

  return Object.freeze({
    items: Object.freeze(counted),
    suggestions: Object.freeze(merged.filter((item) => item.kind === "suggestion")),
    total: counted.length,
    byApp: Object.freeze(Object.fromEntries(byApp)),
    requests: counted.filter((item) => item.kind === "request").length,
  });
}

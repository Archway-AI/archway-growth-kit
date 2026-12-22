import { normalizeUuidLower, parseStrictCanonicalHttpsUrl } from "./http.ts";
import type { ConsoleActorKind } from "./manifest.ts";

const ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const PERSON_ID_RE = /^console:[A-Za-z0-9._:-]{1,120}$/;
const UTC_TIME_RE = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d{3})?Z$/;
const LINK_SEGMENT_RE = /^[A-Za-z0-9._~:-]{1,128}$/;
const LINK_QUERY_RE = /^[A-Za-z0-9._~:,=&+-]*$/;
/** Characters that change the reading order, so a title could show something else than it says. */
const DIRECTION_RE = /[\u202a-\u202e\u2066-\u2069]/g;
/** Characters that Unicode calls letters or symbols but that show nothing. */
const BLANK_RE = /[\p{Default_Ignorable_Code_Point}\u2800]/gu;
const VISIBLE_RE = /[\p{L}\p{N}\p{P}\p{S}]/u;
const AGENT_ID_RE =
  /^(?!\s)[^\p{C}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800@]{1,128}(?<!\s)$/u;

export interface ConsoleAppValidationIssue {
  readonly path: string;
  readonly message: string;
}

/** Who did something. The id is never a person's name or an email address. */
export interface ConsoleActorRef {
  readonly kind: ConsoleActorKind;
  readonly id: string;
}

export function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

export function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function rejectExtraKeys(
  record: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  prefix: string,
  issues: ConsoleAppValidationIssue[],
): void {
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) {
      issues.push({
        path: prefix ? `${prefix}.${key}` : key,
        message: `Unexpected field "${key}".`,
      });
    }
  }
}

export function normalizeEndpoint(
  value: unknown,
  path: string,
  allowLoopbackHttp: boolean,
  issues: ConsoleAppValidationIssue[],
): string {
  if (typeof value !== "string") {
    issues.push({ path, message: "Must be a canonical HTTPS URL string." });
    return "";
  }
  const parsed = parseStrictCanonicalHttpsUrl(value, { maxLength: 512, allowLoopbackHttp });
  if (!parsed) {
    issues.push({
      path,
      message:
        "Must be a canonical public HTTPS URL without query, fragment, userinfo, or dot-segments.",
    });
    return "";
  }
  const trimmedPath = parsed.pathname.replace(/\/+$/, "");
  return trimmedPath ? `${parsed.origin}${trimmedPath}` : parsed.origin;
}

/** Fields that the caller does not read are ignored, so a newer writer does not break a reader. */
export function readRecord(
  value: unknown,
  path: string,
  issues: ConsoleAppValidationIssue[],
): Record<string, unknown> {
  if (!isPlainRecord(value)) {
    issues.push({ path, message: "Must be an object." });
    return {};
  }
  return value;
}

export function readList(
  value: unknown,
  path: string,
  maxLength: number,
  issues: ConsoleAppValidationIssue[],
): readonly unknown[] {
  if (!Array.isArray(value) || value.length > maxLength) {
    issues.push({ path, message: `Must be an array of up to ${maxLength} entries.` });
    return [];
  }
  // Array.from turns holes into undefined, so a sparse array cannot skip validation.
  return Array.from(value);
}

export function readMatch(
  value: unknown,
  pattern: RegExp,
  path: string,
  message: string,
  issues: ConsoleAppValidationIssue[],
): string {
  if (typeof value === "string" && pattern.test(value)) return value;
  issues.push({ path, message });
  return "";
}

export function readId(value: unknown, path: string, issues: ConsoleAppValidationIssue[]): string {
  const id = readMatch(value, ID_RE, path, `Must match ${ID_RE}.`, issues);
  return normalizeUuidLower(id) ?? id;
}

export function readNullableId(
  value: unknown,
  path: string,
  issues: ConsoleAppValidationIssue[],
): string | null {
  return value === null ? null : readId(value, path, issues);
}

export function readText(
  value: unknown,
  path: string,
  maxLength: number,
  issues: ConsoleAppValidationIssue[],
): string {
  const text =
    typeof value === "string" ? value.replace(DIRECTION_RE, "").trim().replace(/\s+/g, " ") : "";
  if (
    text.length > maxLength ||
    /\p{Cc}/u.test(text) ||
    !VISIBLE_RE.test(text.replace(BLANK_RE, ""))
  ) {
    issues.push({ path, message: `Must be 1 to ${maxLength} printable characters.` });
  }
  return text;
}

export function readChoice<T extends string>(
  value: unknown,
  choices: readonly T[],
  path: string,
  issues: ConsoleAppValidationIssue[],
): T | undefined {
  const choice = choices.find((entry) => entry === value);
  if (choice === undefined) {
    issues.push({ path, message: `Must be one of: ${choices.join(", ")}.` });
  }
  return choice;
}

export function readTime(
  value: unknown,
  path: string,
  issues: ConsoleAppValidationIssue[],
): string {
  if (typeof value === "string") {
    const match = UTC_TIME_RE.exec(value);
    const epoch = match ? Date.parse(value) : Number.NaN;
    // Date.parse rolls 30 February over into March, so compare the round trip.
    if (match && !Number.isNaN(epoch)) {
      if (new Date(epoch).toISOString() === `${match[1]}${match[2] ?? ".000"}Z`) return value;
    }
  }
  issues.push({ path, message: "Must be a real UTC time such as 2026-01-31T09:30:00Z." });
  return "";
}

function isAppLink(value: string): boolean {
  if (value.length > 512 || !value.startsWith("/")) return false;
  const [route = "", query = "", ...rest] = value.split("?");
  if (rest.length > 0 || !LINK_QUERY_RE.test(query)) return false;
  return (
    route === "/" ||
    route
      .slice(1)
      .replace(/\/$/, "")
      .split("/")
      .every((segment) => segment !== "." && segment !== ".." && LINK_SEGMENT_RE.test(segment))
  );
}

export function readLink(
  value: unknown,
  path: string,
  issues: ConsoleAppValidationIssue[],
): string {
  if (typeof value === "string" && isAppLink(value)) return value;
  issues.push({
    path,
    message: "Must be a root-relative path without dot-segments, encoding or a fragment.",
  });
  return "";
}

export function readActor<K extends ConsoleActorKind>(
  value: unknown,
  kinds: readonly [K, ...K[]],
  path: string,
  issues: ConsoleAppValidationIssue[],
): ConsoleActorRef & { readonly kind: K } {
  const actor = readRecord(value, path, issues);
  const kind = readChoice(actor["kind"], kinds, `${path}.kind`, issues) ?? kinds[0];
  const id =
    kind === "person"
      ? readMatch(
          actor["id"],
          PERSON_ID_RE,
          `${path}.id`,
          'A person id must be "console:<sub>".',
          issues,
        )
      : readMatch(
          actor["id"],
          AGENT_ID_RE,
          `${path}.id`,
          "An agent id must be 1 to 128 characters without @, invisible characters or a space at either end.",
          issues,
        );
  return Object.freeze({ kind, id });
}

/** Skips empty strings, which are values that another check already rejected. */
export function rejectRepeats(
  values: readonly string[],
  path: (index: number) => string,
  issues: ConsoleAppValidationIssue[],
): void {
  const seen = new Set<string>();
  values.forEach((value, index) => {
    if (value && seen.has(value)) {
      issues.push({ path: path(index), message: `"${value}" is listed twice.` });
    }
    seen.add(value);
  });
}

import { parseStrictCanonicalHttpsUrl } from "./http.ts";

export interface ConsoleAppValidationIssue {
  readonly path: string;
  readonly message: string;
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

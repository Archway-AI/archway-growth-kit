import type { ScopeIdKind } from "./constants.ts";

export type PgScopeValidationErrorCode =
  | "INVALID_UUID_SCOPE_ID"
  | "INVALID_TEXT_ORG_ID"
  | "INVALID_GUC_NAME"
  | "INVALID_PG_IDENTIFIER"
  | "INVALID_REGEX_PATTERN";

export class PgScopeValidationError extends Error {
  readonly code: PgScopeValidationErrorCode;
  readonly field: string;

  constructor(code: PgScopeValidationErrorCode, field: string, message: string) {
    super(message);
    this.name = "PgScopeValidationError";
    this.code = code;
    this.field = field;
  }
}

export function isPgScopeValidationError(error: unknown): error is PgScopeValidationError {
  return error instanceof PgScopeValidationError;
}

/**
 * Strict canonical lowercase UUID format (8-4-4-4-12 lowercase hex).
 * Rejects blank strings, surrounding whitespace, braces, uppercase hex, and control characters.
 */
export const LOWERCASE_UUID_SCOPE_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * Strict external/text organization identifier format (`^[A-Za-z0-9_-]{1,128}$`).
 * Rejects blank strings, whitespace, control characters, and SQL metacharacters.
 */
export const TEXT_ORG_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

/**
 * Strict PostgreSQL custom two-part GUC name (`^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$`).
 * Each segment is also bounded to PostgreSQL's 63-byte NAMEDATALEN - 1 identifier limit.
 */
export const GUC_IDENTIFIER_RE = /^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$/;

/**
 * Strict lowercase PostgreSQL unquoted identifier (`^[a-z_][a-z0-9_]{0,62}$`).
 */
export const PG_IDENTIFIER_RE = /^[a-z_][a-z0-9_]{0,62}$/;

const MAX_PG_IDENT_LENGTH = 63;

export function isValidUuidScopeId(raw: unknown): raw is string {
  return typeof raw === "string" && LOWERCASE_UUID_SCOPE_RE.test(raw);
}

export function validateUuidScopeId(raw: unknown, field = "scopeId"): string {
  if (!isValidUuidScopeId(raw)) {
    throw new PgScopeValidationError(
      "INVALID_UUID_SCOPE_ID",
      field,
      `${field} must be a strict lowercase UUID (8-4-4-4-12 lowercase hex with no whitespace).`,
    );
  }
  return raw;
}

export function isValidTextOrgId(raw: unknown): raw is string {
  return typeof raw === "string" && TEXT_ORG_ID_RE.test(raw);
}

export function validateTextOrgId(raw: unknown, field = "orgId"): string {
  if (!isValidTextOrgId(raw)) {
    throw new PgScopeValidationError(
      "INVALID_TEXT_ORG_ID",
      field,
      `${field} must match ^[A-Za-z0-9_-]{1,128}$ with no whitespace or control characters.`,
    );
  }
  return raw;
}

export function validateScopeId(kind: ScopeIdKind, raw: unknown, field = "scopeId"): string {
  return kind === "uuid" ? validateUuidScopeId(raw, field) : validateTextOrgId(raw, field);
}

export function isValidGucName(raw: unknown): raw is string {
  if (typeof raw !== "string" || !GUC_IDENTIFIER_RE.test(raw)) {
    return false;
  }
  const dot = raw.indexOf(".");
  if (dot <= 0 || dot >= raw.length - 1) {
    return false;
  }
  const prefixLen = dot;
  const suffixLen = raw.length - dot - 1;
  return prefixLen <= MAX_PG_IDENT_LENGTH && suffixLen <= MAX_PG_IDENT_LENGTH;
}

export function validateGucName(raw: unknown, field = "guc"): string {
  if (!isValidGucName(raw)) {
    throw new PgScopeValidationError(
      "INVALID_GUC_NAME",
      field,
      `${field} must match ^[a-z][a-z0-9_]*\\.[a-z][a-z0-9_]*$ with each segment <= 63 characters.`,
    );
  }
  return raw;
}

export function isValidPgIdentifier(raw: unknown): raw is string {
  return typeof raw === "string" && PG_IDENTIFIER_RE.test(raw);
}

export function validatePgIdentifier(raw: unknown, field = "identifier"): string {
  if (!isValidPgIdentifier(raw)) {
    throw new PgScopeValidationError(
      "INVALID_PG_IDENTIFIER",
      field,
      `${field} must match ^[a-z_][a-z0-9_]{0,62}$ (lowercase PostgreSQL identifier).`,
    );
  }
  return raw;
}

export function quotePgIdentifier(raw: string, field = "identifier"): string {
  const valid = validatePgIdentifier(raw, field);
  return `"${valid}"`;
}

export function quotePgLiteral(value: string): string {
  return `'${value.replaceAll("'", "''")}'`;
}

export function validateTextScopeRegexPattern(raw: unknown, field = "textPattern"): string {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 256) {
    throw new PgScopeValidationError(
      "INVALID_REGEX_PATTERN",
      field,
      `${field} must be a non-empty regular expression string (<= 256 chars).`,
    );
  }
  if (/[\0\r\n']/.test(raw)) {
    throw new PgScopeValidationError(
      "INVALID_REGEX_PATTERN",
      field,
      `${field} must not contain null bytes, newlines, or single quotes.`,
    );
  }
  return raw;
}

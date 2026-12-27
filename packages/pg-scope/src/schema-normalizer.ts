export interface NormalizePg18SchemaDumpOptions {
  /**
   * Optional deterministic header prepended to the normalized SQL output.
   * Leading/trailing newlines are normalized cleanly.
   */
  readonly header?: string;
  /**
   * Additional line-level patterns to strip after standard PostgreSQL 18 normalization.
   */
  readonly extraStripPatterns?: readonly RegExp[];
}

const VOLATILE_LINE_PATTERNS: readonly RegExp[] = [
  // PostgreSQL 17.6 / 18.x per-dump randomized \restrict / \unrestrict tokens (CVE-2025-8714).
  /^\s*\\restrict\s+\S+\s*$/,
  /^\s*\\unrestrict\s+\S+\s*$/,
  // Volatile server/client version and timestamp banners emitted by pg_dump.
  /^-- Dumped from database version .*$/,
  /^-- Dumped by pg_dump version .*$/,
  /^-- Started on .*$/,
  /^-- Completed on .*$/,
  // Older PG 18.x pg_dump clients (e.g. 18.4) emit internal pg_attver attoptions from newer PG 18.x servers (e.g. 18.7).
  /^ALTER TABLE(?:\s+ONLY)?\s+.+\s+ALTER COLUMN\s+.+\s+SET\s*\(\s*pg_attver\s*=\s*\d+\s*\);\s*$/i,
];

const MIXED_ATTVER_LINE_RE =
  /^(ALTER TABLE(?:\s+ONLY)?\s+.+\s+ALTER COLUMN\s+.+\s+SET\s*\()([^)]*)\);\s*$/i;

function stripInlinePgAttverOption(line: string): string | null {
  const match = MIXED_ATTVER_LINE_RE.exec(line);
  if (!match) {
    return line;
  }
  const prefix = match[1];
  const rawOptions = match[2];
  if (prefix === undefined || rawOptions === undefined) {
    return line;
  }
  const kept = rawOptions
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.length > 0 && !/^pg_attver\s*=\s*\d+$/i.test(part));

  if (kept.length === 0) {
    return null;
  }
  return `${prefix}${kept.join(", ")});`;
}

/**
 * Normalizes a `pg_dump --schema-only` output into a deterministic, cross-minor-version
 * PostgreSQL 18 schema snapshot by stripping:
 * - Volatile dump header/footer banners and version/timestamp lines
 * - Per-run PostgreSQL 18 `\restrict <token>` / `\unrestrict <token>` meta-commands
 * - Cross-minor PG 18.4-vs-18.7 internal `pg_attver` column option statements
 * - CRLF differences and excessive consecutive blank lines
 *
 * Pure and idempotent: `normalizePg18SchemaDump(normalizePg18SchemaDump(x)) === normalizePg18SchemaDump(x)`.
 */
export function normalizePg18SchemaDump(
  rawSql: string,
  options: NormalizePg18SchemaDumpOptions = {},
): string {
  const extraPatterns = options.extraStripPatterns ?? [];

  const withoutBanners = rawSql
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .replace(/^--\n-- PostgreSQL database dump\n--\n*/gm, "")
    .replace(/\n*--\n-- PostgreSQL database dump complete\n--\n*/gm, "\n")
    .replace(/^-- PostgreSQL database dump(?:\s+complete)?\s*$/gm, "");

  const keptLines: string[] = [];
  for (const rawLine of withoutBanners.split("\n")) {
    const line = rawLine.trimEnd();
    if (VOLATILE_LINE_PATTERNS.some((pattern) => pattern.test(line))) {
      continue;
    }
    if (extraPatterns.some((pattern) => pattern.test(line))) {
      continue;
    }
    const cleaned = stripInlinePgAttverOption(line);
    if (cleaned === null) {
      continue;
    }
    keptLines.push(cleaned);
  }

  const collapsed = keptLines
    .join("\n")
    .replace(/^\n+/, "")
    .replace(/\n{3,}/g, "\n\n")
    .trimEnd();

  const header =
    options.header !== undefined ? options.header.replace(/\r\n/g, "\n").trimEnd() : "";

  if (collapsed.length === 0) {
    return header.length > 0 ? `${header}\n` : "";
  }

  if (header.length > 0) {
    // Preserve idempotency if the caller re-normalizes output that already starts with header.
    if (collapsed === header || collapsed.startsWith(`${header}\n`)) {
      return `${collapsed}\n`;
    }
    return `${header}\n\n${collapsed}\n`;
  }

  return `${collapsed}\n`;
}

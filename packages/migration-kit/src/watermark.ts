// Universal idempotency key helpers, deterministic UTC timestamp parser, and monotonic watermark resolution.

/**
 * Regex matching RFC 3339 / ISO-8601 and BigQuery / PostgreSQL / DuckDB SQL timestamp strings
 * as defined in `archway-migration-v1.schema.json` (`#/$defs/nullableTimestamp`).
 */
export const MIGRATION_TIMESTAMP_RE =
  /^[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}(:?[0-9]{2})?)?$/;

const MIGRATION_TIMESTAMP_CAPTURE_RE =
  /^([0-9]{4})-([0-9]{2})-([0-9]{2})[T ]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?(Z|([+-])([0-9]{2})(?::?([0-9]{2}))?)?$/;

export type MigrationTimestampInput = string | Date | number | null | undefined;

export function hasControlCharacters(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function assertCanonicalKeySegment(value: string, label: string, allowColon: boolean): string {
  if (typeof value !== "string") {
    throw new TypeError(`${label} must be a non-empty string.`);
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    throw new RangeError(`${label} must be a non-empty string.`);
  }
  if (hasControlCharacters(trimmed)) {
    throw new RangeError(`${label} must not contain control characters.`);
  }
  if (!allowColon && trimmed.includes(":")) {
    throw new RangeError(`${label} must not contain ':'.`);
  }
  return trimmed;
}

/**
 * Deterministic canonical import key `<source_system>:<external_id>` shared across
 * backfill loaders and downstream idempotent upserts.
 */
export function canonicalMigrationKey(sourceSystem: string, externalId: string): string {
  const source = assertCanonicalKeySegment(sourceSystem, "sourceSystem", false);
  const id = assertCanonicalKeySegment(externalId, "externalId", true);
  return `${source}:${id}`;
}

/**
 * Deterministic canonical message / event identifier
 * `canonical:<source_system>:<entity_type>:<external_id>`.
 */
export function canonicalMigrationMessageId(
  sourceSystem: string,
  entityType: string,
  externalId: string,
): string {
  const source = assertCanonicalKeySegment(sourceSystem, "sourceSystem", false);
  const entity = assertCanonicalKeySegment(entityType, "entityType", false);
  const id = assertCanonicalKeySegment(externalId, "externalId", true);
  return `canonical:${source}:${entity}:${id}`;
}

/**
 * Deterministically parses RFC 3339 / ISO-8601 and BigQuery / PostgreSQL / DuckDB SQL
 * timestamps (e.g. `2026-10-01 12:34:56+00`, `2026-10-01 12:34:56.123456+00:00`,
 * `2026-10-01T12:34:56Z`, `2026-10-01 12:34:56`) into UTC epoch milliseconds.
 *
 * Returns `null` for `null`, `undefined`, non-finite numbers, invalid `Date` instances,
 * syntax mismatches, or impossible calendar dates (such as month 13 or Feb 29 on a non-leap year).
 */
export function parseMigrationTimestampMs(value: MigrationTimestampInput): number | null {
  if (value === null || value === undefined) {
    return null;
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? value : null;
  }
  if (value instanceof Date) {
    const ms = value.getTime();
    return Number.isFinite(ms) ? ms : null;
  }
  if (typeof value !== "string") {
    return null;
  }

  const match = MIGRATION_TIMESTAMP_CAPTURE_RE.exec(value);
  if (!match) {
    return null;
  }

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const fracRaw = match[7];
  const tzSign = match[9];
  const tzHourRaw = match[10];
  const tzMinuteRaw = match[11];

  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
    return null;
  }

  const ms = fracRaw !== undefined ? Number(fracRaw.slice(0, 3).padEnd(3, "0")) : 0;

  // Validate real calendar date (no rollover like Feb 30 -> Mar 2) across all 4-digit years.
  const check = new Date(0);
  check.setUTCFullYear(year, month - 1, day);
  check.setUTCHours(hour, minute, second, ms);
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day ||
    check.getUTCHours() !== hour ||
    check.getUTCMinutes() !== minute ||
    check.getUTCSeconds() !== second
  ) {
    return null;
  }

  let offsetMs = 0;
  if (tzSign !== undefined && tzHourRaw !== undefined) {
    const tzHour = Number(tzHourRaw);
    const tzMinute = tzMinuteRaw !== undefined ? Number(tzMinuteRaw) : 0;
    if (tzHour > 23 || tzMinute > 59) {
      return null;
    }
    const totalOffsetMinutes = tzHour * 60 + tzMinute;
    offsetMs = (tzSign === "+" ? -1 : 1) * totalOffsetMinutes * 60_000;
  }

  return check.getTime() + offsetMs;
}

/**
 * Monotonic watermark conflict resolution for Two-Speed Migrations:
 *
 * - Returns `true` when no existing record watermark is present (`null` or `undefined`)
 *   and the incoming watermark is either `null`/`undefined` or a valid timestamp.
 * - Returns `false` when an existing timestamped record would be clobbered by a timeless
 *   (`null`/`undefined`) backfill record.
 * - Returns `false` when the incoming historical backfill is older than (`<`) or equal to (`===`)
 *   the existing Fast-Start API / live webhook watermark (deterministic idempotent no-op).
 * - Returns `true` only when `incomingMs > existingMs`.
 * - Fails closed (`false`) if a non-null watermark value cannot be parsed.
 */
export function shouldApplyByWatermark(
  existingUpdatedAt: MigrationTimestampInput,
  incomingUpdatedAt: MigrationTimestampInput,
): boolean {
  if (existingUpdatedAt === null || existingUpdatedAt === undefined) {
    if (incomingUpdatedAt === null || incomingUpdatedAt === undefined) {
      return true;
    }
    return parseMigrationTimestampMs(incomingUpdatedAt) !== null;
  }

  const existingMs = parseMigrationTimestampMs(existingUpdatedAt);
  if (existingMs === null) {
    return false;
  }

  if (incomingUpdatedAt === null || incomingUpdatedAt === undefined) {
    return false;
  }

  const incomingMs = parseMigrationTimestampMs(incomingUpdatedAt);
  if (incomingMs === null) {
    return false;
  }

  return incomingMs > existingMs;
}

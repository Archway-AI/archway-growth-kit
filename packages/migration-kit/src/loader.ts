// Fail-closed URL validation and chunked NDJSON HTTP batch loader for `archway.migration.v1`.
import { createReadStream } from "node:fs";
import {
  MIGRATION_CONTRACT_VERSION,
  type MigrationEntityType,
  type MigrationRecordV1,
} from "./contract.ts";
import { parseMigrationNdjsonStream, type MigrationNdjsonLineError } from "./ndjson.ts";
import { hasControlCharacters } from "./watermark.ts";

export const DEFAULT_MIGRATION_BATCH_SIZE = 500;
export const MAX_MIGRATION_BATCH_SIZE = 10_000;
export const DEFAULT_MIGRATION_TIMEOUT_MS = 30_000;

export interface LoadBatchProgress {
  readonly batchIndex: number;
  readonly recordCount: number;
  readonly status: number | null;
  readonly dryRun: boolean;
}

export interface LoadCanonicalNdjsonOptions {
  /** Path to an NDJSON file on disk. Mutually exclusive with `input`. */
  readonly filePath?: string;
  /** Async iterable of NDJSON text or bytes. Mutually exclusive with `filePath`. */
  readonly input?: AsyncIterable<string | Uint8Array>;
  /** Destination HTTP or HTTPS endpoint URL accepting `POST` with `Content-Type: application/x-ndjson`. */
  readonly endpoint: string;
  /** Number of valid records per HTTP batch (default: 500). */
  readonly batchSize?: number;
  /** Optional Bearer token for `Authorization: Bearer <token>`. Never logged or returned. */
  readonly token?: string;
  /**
   * When true, validates all NDJSON records and plans batches locally without performing any
   * HTTP requests or requiring an auth token.
   */
  readonly dryRun?: boolean;
  /** When true, throws `MigrationNdjsonError` immediately on the first invalid NDJSON line. */
  readonly strict?: boolean;
  /** Optional extra HTTP headers (cannot override `Content-Type` or `Authorization`). */
  readonly headers?: Readonly<Record<string, string>>;
  /** Per-batch request timeout in milliseconds (default: 30_000). */
  readonly timeoutMs?: number;
  /** Maximum permitted NDJSON line size in bytes (default: 4 MiB). */
  readonly maxLineBytes?: number;
  /** Injectable `fetch` implementation for tests or custom transports. */
  readonly fetchImpl?: typeof fetch;
  /** Optional progress callback invoked per batch (counts only, zero PII/secrets). */
  readonly onBatch?: (batch: LoadBatchProgress) => void;
}

export interface LoadCanonicalNdjsonResult {
  readonly ok: boolean;
  readonly dryRun: boolean;
  readonly endpoint: string;
  readonly batchSize: number;
  readonly validRecords: number;
  readonly invalidRecords: number;
  readonly batchesPlanned: number;
  readonly batchesSent: number;
  readonly recordsSent: number;
  readonly entityCounts: Readonly<Partial<Record<MigrationEntityType, number>>>;
  readonly validationErrors: readonly MigrationNdjsonLineError[];
}

export class MigrationLoadHttpError extends Error {
  readonly status: number;
  readonly batchIndex: number;
  readonly batchSize: number;

  constructor(status: number, batchIndex: number, batchSize: number) {
    super(`Migration batch ${batchIndex} (${batchSize} records) failed with HTTP ${status}.`);
    this.name = "MigrationLoadHttpError";
    this.status = status;
    this.batchIndex = batchIndex;
    this.batchSize = batchSize;
  }
}

/**
 * Validates a migration destination URL fail-closed:
 * - Must be a non-empty string without leading/trailing whitespace or control characters.
 * - Scheme must be strictly `http:` or `https:`.
 * - Must contain a non-empty hostname.
 * - Must not contain embedded userinfo credentials (`username`, `password`, or `@` in authority).
 */
export function validateMigrationEndpointUrl(rawUrl: string): URL {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) {
    throw new RangeError("Endpoint URL must be a non-empty http:// or https:// URL.");
  }
  if (rawUrl !== rawUrl.trim() || hasControlCharacters(rawUrl)) {
    throw new RangeError(
      "Endpoint URL must not contain leading/trailing whitespace or control characters.",
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new RangeError("Endpoint URL is not a valid URL.");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new RangeError("Endpoint URL must use http:// or https:// protocol.");
  }
  if (parsed.hostname.length === 0) {
    throw new RangeError("Endpoint URL must include a hostname.");
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new RangeError("Endpoint URL must not contain embedded credentials.");
  }

  // Also reject empty-userinfo `@` authority forms like `https://@example.test/import`.
  const schemeEnd = rawUrl.indexOf("://");
  if (schemeEnd !== -1) {
    const afterScheme = rawUrl.slice(schemeEnd + 3);
    const authorityEndMatch = /[/?#]/.exec(afterScheme);
    const authority =
      authorityEndMatch === null ? afterScheme : afterScheme.slice(0, authorityEndMatch.index);
    if (authority.includes("@")) {
      throw new RangeError("Endpoint URL must not contain embedded credentials.");
    }
  }

  return parsed;
}

/** Returns a display-safe URL without query parameters or fragments so secrets cannot leak. */
export function sanitizeEndpointForDisplay(url: URL): string {
  return `${url.origin}${url.pathname}`;
}

function resolveBatchSize(raw?: number): number {
  if (raw === undefined) {
    return DEFAULT_MIGRATION_BATCH_SIZE;
  }
  if (!Number.isInteger(raw) || raw < 1 || raw > MAX_MIGRATION_BATCH_SIZE) {
    throw new RangeError(`batchSize must be an integer between 1 and ${MAX_MIGRATION_BATCH_SIZE}.`);
  }
  return raw;
}

function resolveTimeoutMs(raw?: number): number {
  if (raw === undefined) {
    return DEFAULT_MIGRATION_TIMEOUT_MS;
  }
  if (!Number.isInteger(raw) || raw < 1) {
    throw new RangeError("timeoutMs must be a positive integer.");
  }
  return raw;
}

function buildExtraHeaders(
  headers: Readonly<Record<string, string>> | undefined,
): Record<string, string> {
  const result: Record<string, string> = {};
  if (!headers) {
    return result;
  }
  for (const [name, value] of Object.entries(headers)) {
    const trimmedName = name.trim();
    if (trimmedName.length === 0 || hasControlCharacters(trimmedName)) {
      throw new RangeError("Custom header name is invalid.");
    }
    if (typeof value !== "string" || hasControlCharacters(value)) {
      throw new RangeError(`Custom header '${trimmedName}' value is invalid.`);
    }
    const lower = trimmedName.toLowerCase();
    if (lower === "content-type" || lower === "authorization") {
      throw new RangeError(
        `Custom header '${trimmedName}' cannot override managed request headers.`,
      );
    }
    result[trimmedName] = value;
  }
  return result;
}

/**
 * Streams canonical `archway.migration.v1` NDJSON records from a file or async iterable,
 * validates every record strictly, chunks valid records into batches of `batchSize`,
 * and POSTs each batch as `application/x-ndjson` (or performs an offline dry-run when `dryRun: true`).
 */
export async function loadCanonicalNdjsonToEndpoint(
  options: LoadCanonicalNdjsonOptions,
): Promise<LoadCanonicalNdjsonResult> {
  const hasFile = options.filePath !== undefined;
  const hasInput = options.input !== undefined;
  if (hasFile === hasInput) {
    throw new RangeError("Exactly one of 'filePath' or 'input' must be provided.");
  }
  if (hasFile && (typeof options.filePath !== "string" || options.filePath.trim().length === 0)) {
    throw new RangeError("filePath must be a non-empty string.");
  }

  const endpointUrl = validateMigrationEndpointUrl(options.endpoint);
  const displayEndpoint = sanitizeEndpointForDisplay(endpointUrl);
  const batchSize = resolveBatchSize(options.batchSize);
  const timeoutMs = resolveTimeoutMs(options.timeoutMs);
  const dryRun = options.dryRun ?? false;
  const strict = options.strict ?? false;
  const extraHeaders = buildExtraHeaders(options.headers);

  let bearerToken: string | undefined;
  if (!dryRun && options.token !== undefined && options.token.length > 0) {
    if (hasControlCharacters(options.token)) {
      throw new RangeError("Bearer token must not contain control characters.");
    }
    bearerToken = options.token;
  }

  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  if (!dryRun && typeof fetchFn !== "function") {
    throw new Error("No fetch implementation is available in this runtime.");
  }

  const source: AsyncIterable<string | Uint8Array> =
    options.input ?? createReadStream(options.filePath!);

  const entityCounts: Partial<Record<MigrationEntityType, number>> = {};
  const validationErrors: MigrationNdjsonLineError[] = [];
  let validRecords = 0;
  let invalidRecords = 0;
  let batchesPlanned = 0;
  let batchesSent = 0;
  let recordsSent = 0;
  let pendingBatch: MigrationRecordV1[] = [];

  const flushBatch = async (batch: readonly MigrationRecordV1[]): Promise<void> => {
    if (batch.length === 0) {
      return;
    }
    batchesPlanned += 1;
    const batchIndex = batchesPlanned;

    if (dryRun) {
      options.onBatch?.({
        batchIndex,
        recordCount: batch.length,
        status: null,
        dryRun: true,
      });
      return;
    }

    const body = `${batch.map((record) => JSON.stringify(record)).join("\n")}\n`;
    const reqHeaders: Record<string, string> = {
      ...extraHeaders,
      "content-type": "application/x-ndjson",
      accept: "application/json",
      "x-archway-migration-contract": MIGRATION_CONTRACT_VERSION,
      "x-archway-migration-batch": String(batchIndex),
      "x-archway-migration-batch-size": String(batch.length),
      ...(bearerToken !== undefined ? { authorization: `Bearer ${bearerToken}` } : {}),
    };

    const response = await fetchFn(endpointUrl.toString(), {
      method: "POST",
      headers: reqHeaders,
      body,
      signal: AbortSignal.timeout(timeoutMs),
    });

    // Always cancel/drain the response body to release keep-alive sockets without printing PII.
    await response.body?.cancel().catch(() => {});

    if (!response.ok) {
      throw new MigrationLoadHttpError(response.status, batchIndex, batch.length);
    }

    batchesSent += 1;
    recordsSent += batch.length;
    options.onBatch?.({
      batchIndex,
      recordCount: batch.length,
      status: response.status,
      dryRun: false,
    });
  };

  for await (const event of parseMigrationNdjsonStream(source, {
    strict,
    ...(options.maxLineBytes !== undefined ? { maxLineBytes: options.maxLineBytes } : {}),
  })) {
    if (!event.ok) {
      invalidRecords += 1;
      validationErrors.push(event.error);
      continue;
    }

    validRecords += 1;
    const entity = event.record.entity_type;
    entityCounts[entity] = (entityCounts[entity] ?? 0) + 1;
    pendingBatch.push(event.record);

    if (pendingBatch.length >= batchSize) {
      const batchToSend = pendingBatch;
      pendingBatch = [];
      await flushBatch(batchToSend);
    }
  }

  if (pendingBatch.length > 0) {
    const finalBatch = pendingBatch;
    pendingBatch = [];
    await flushBatch(finalBatch);
  }

  return {
    ok: invalidRecords === 0,
    dryRun,
    endpoint: displayEndpoint,
    batchSize,
    validRecords,
    invalidRecords,
    batchesPlanned,
    batchesSent,
    recordsSent,
    entityCounts,
    validationErrors,
  };
}

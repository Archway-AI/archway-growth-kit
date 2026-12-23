// Buffered and streaming NDJSON parsers for `archway.migration.v1` canonical migration records.
import { validateMigrationRecord, type MigrationRecordV1 } from "./contract.ts";

export const DEFAULT_MAX_NDJSON_LINE_BYTES = 4 * 1024 * 1024;

export type MigrationNdjsonLineErrorKind =
  "json_parse_error" | "schema_validation_error" | "line_too_large";

export interface MigrationNdjsonLineError {
  readonly line: number;
  readonly kind: MigrationNdjsonLineErrorKind;
  readonly errors: readonly string[];
}

export interface ParseMigrationNdjsonOptions {
  /** When true, throws `MigrationNdjsonError` on the first malformed JSON or invalid record line. */
  readonly strict?: boolean;
  /** Maximum UTF-8 byte length permitted per NDJSON line (default: 4 MiB). */
  readonly maxLineBytes?: number;
}

export interface ParseMigrationNdjsonResult {
  readonly records: readonly MigrationRecordV1[];
  readonly errors: readonly MigrationNdjsonLineError[];
  readonly totalLines: number;
  readonly blankLines: number;
}

export type MigrationNdjsonStreamEvent =
  | {
      readonly ok: true;
      readonly line: number;
      readonly record: MigrationRecordV1;
    }
  | {
      readonly ok: false;
      readonly line: number;
      readonly error: MigrationNdjsonLineError;
    };

export class MigrationNdjsonError extends Error {
  readonly line: number;
  readonly kind: MigrationNdjsonLineErrorKind;
  readonly errors: readonly string[];

  constructor(detail: MigrationNdjsonLineError) {
    super(`Line ${detail.line} [${detail.kind}]: ${detail.errors.join("; ")}`);
    this.name = "MigrationNdjsonError";
    this.line = detail.line;
    this.kind = detail.kind;
    this.errors = detail.errors;
  }
}

function resolveMaxLineBytes(raw?: number): number {
  if (raw === undefined) {
    return DEFAULT_MAX_NDJSON_LINE_BYTES;
  }
  if (!Number.isInteger(raw) || raw < 1) {
    throw new RangeError("maxLineBytes must be a positive integer.");
  }
  return raw;
}

function parseSingleLine(
  rawLine: string,
  lineNumber: number,
  maxLineBytes: number,
): MigrationNdjsonStreamEvent | null {
  const withoutCr = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
  const line = lineNumber === 1 && withoutCr.startsWith("\uFEFF") ? withoutCr.slice(1) : withoutCr;

  if (line.trim().length === 0) {
    return null;
  }

  if (Buffer.byteLength(line, "utf8") > maxLineBytes) {
    return {
      ok: false,
      line: lineNumber,
      error: {
        line: lineNumber,
        kind: "line_too_large",
        errors: [`Line exceeds maximum permitted size of ${maxLineBytes} bytes.`],
      },
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    return {
      ok: false,
      line: lineNumber,
      error: {
        line: lineNumber,
        kind: "json_parse_error",
        errors: ["Invalid JSON syntax."],
      },
    };
  }

  const validation = validateMigrationRecord(parsed);
  if (!validation.ok) {
    return {
      ok: false,
      line: lineNumber,
      error: {
        line: lineNumber,
        kind: "schema_validation_error",
        errors: validation.errors,
      },
    };
  }

  return {
    ok: true,
    line: lineNumber,
    record: validation.value,
  };
}

/**
 * Parses an in-memory NDJSON string line-by-line against `archway.migration.v1`.
 *
 * Blank lines are skipped. Unless `options.strict` is `true`, malformed JSON lines and
 * schema violations are recorded with 1-based line numbers without discarding valid lines.
 */
export function parseMigrationNdjson(
  input: string,
  options: ParseMigrationNdjsonOptions = {},
): ParseMigrationNdjsonResult {
  if (typeof input !== "string") {
    throw new TypeError("NDJSON input must be a string.");
  }

  const strict = options.strict ?? false;
  const maxLineBytes = resolveMaxLineBytes(options.maxLineBytes);

  if (input.length === 0) {
    return { records: [], errors: [], totalLines: 0, blankLines: 0 };
  }

  const rawLines = input.split("\n");
  if (input.endsWith("\n")) {
    rawLines.pop();
  }

  const records: MigrationRecordV1[] = [];
  const errors: MigrationNdjsonLineError[] = [];
  let blankLines = 0;

  for (let i = 0; i < rawLines.length; i += 1) {
    const lineNumber = i + 1;
    const rawLine = rawLines[i] ?? "";
    const event = parseSingleLine(rawLine, lineNumber, maxLineBytes);
    if (event === null) {
      blankLines += 1;
      continue;
    }
    if (event.ok) {
      records.push(event.record);
    } else {
      if (strict) {
        throw new MigrationNdjsonError(event.error);
      }
      errors.push(event.error);
    }
  }

  return {
    records,
    errors,
    totalLines: rawLines.length,
    blankLines,
  };
}

/**
 * Streams chunked NDJSON (`string` or `Uint8Array`) line-by-line against `archway.migration.v1`.
 *
 * Handles arbitrary UTF-8 multi-byte boundaries, `\r\n` / `\n` line endings (including `\r` and `\n`
 * split across chunks), optional leading UTF-8 BOM, and bounded line memory.
 */
export async function* parseMigrationNdjsonStream(
  stream: AsyncIterable<string | Uint8Array>,
  options: ParseMigrationNdjsonOptions = {},
): AsyncGenerator<MigrationNdjsonStreamEvent, void, void> {
  const strict = options.strict ?? false;
  const maxLineBytes = resolveMaxLineBytes(options.maxLineBytes);

  const decoder = new TextDecoder("utf-8");
  let buffer = "";
  let lineNumber = 0;
  let discardingOverlong = false;

  const processCompletedLine = (rawLine: string): MigrationNdjsonStreamEvent | null => {
    lineNumber += 1;
    if (discardingOverlong) {
      discardingOverlong = false;
      const err: MigrationNdjsonLineError = {
        line: lineNumber,
        kind: "line_too_large",
        errors: [`Line exceeds maximum permitted size of ${maxLineBytes} bytes.`],
      };
      if (strict) {
        throw new MigrationNdjsonError(err);
      }
      return { ok: false, line: lineNumber, error: err };
    }

    const event = parseSingleLine(rawLine, lineNumber, maxLineBytes);
    if (event !== null && !event.ok && strict) {
      throw new MigrationNdjsonError(event.error);
    }
    return event;
  };

  for await (const chunk of stream) {
    const text = typeof chunk === "string" ? chunk : decoder.decode(chunk, { stream: true });
    if (text.length === 0) {
      continue;
    }

    let searchStart = 0;
    let newlineIndex = text.indexOf("\n", searchStart);
    while (newlineIndex !== -1) {
      const piece = text.slice(searchStart, newlineIndex);
      const rawLine = discardingOverlong ? "" : buffer + piece;
      buffer = "";
      const event = processCompletedLine(rawLine);
      if (event !== null) {
        yield event;
      }
      searchStart = newlineIndex + 1;
      newlineIndex = text.indexOf("\n", searchStart);
    }

    const remainder = text.slice(searchStart);
    if (remainder.length > 0 && !discardingOverlong) {
      buffer += remainder;
      // Check buffered byte size (allow 1 extra byte for trailing \r and 3 bytes for BOM on line 1).
      const overhead = lineNumber === 0 ? 4 : 1;
      if (Buffer.byteLength(buffer, "utf8") > maxLineBytes + overhead) {
        buffer = "";
        discardingOverlong = true;
      }
    }
  }

  const trailingDecoded = decoder.decode();
  if (trailingDecoded.length > 0 && !discardingOverlong) {
    buffer += trailingDecoded;
  }

  if (discardingOverlong || buffer.length > 0) {
    const event = processCompletedLine(buffer);
    buffer = "";
    if (event !== null) {
      yield event;
    }
  }
}

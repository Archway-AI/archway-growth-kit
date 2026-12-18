import { randomUUID } from "node:crypto";
import { closeSync, constants as fsConstants, fstatSync, openSync, writeSync } from "node:fs";
import { canonicalizeJsonValue } from "./envelope.ts";
import {
  FORBIDDEN_OBJECT_KEYS,
  hasControlChar,
  hasLoneSurrogate,
  isPlainObject,
} from "./internal.ts";
import { scanStringForRawSecrets } from "./secrets.ts";

export const CLI_ENVELOPE_SCHEMA_VERSION = "1" as const;

export const CLI_EXIT_CODES = {
  OK: 0,
  ERROR: 1,
  DRIFT: 2,
  USAGE: 2,
  AUTH: 3,
  NOT_FOUND: 4,
  CONFLICT: 5,
  RATE_LIMIT: 6,
  UPSTREAM: 7,
  PARTIAL_SUCCESS: 8,
  INTERNAL: 10,
} as const;

export type CliExitCode = (typeof CLI_EXIT_CODES)[keyof typeof CLI_EXIT_CODES];

export type CliVersionEnvelope<TExtra extends Record<string, unknown> = Record<string, never>> = {
  readonly schema_version: typeof CLI_ENVELOPE_SCHEMA_VERSION;
  readonly version: string;
} & TExtra;

/**
 * Formats a versioned `--version --json` CLI envelope (`{ schema_version: "1", version, ... }`).
 * Recursively validates `extra` against prototype pollution, circular references, and non-JSON values.
 */
export function formatVersionEnvelope<
  TExtra extends Record<string, unknown> = Record<string, never>,
>(version: string, extra?: TExtra): CliVersionEnvelope<TExtra> {
  if (
    typeof version !== "string" ||
    version.trim().length === 0 ||
    hasControlChar(version) ||
    hasLoneSurrogate(version)
  ) {
    throw new RangeError("version must be a non-empty string without control characters.");
  }
  const out: Record<string, unknown> = {
    schema_version: CLI_ENVELOPE_SCHEMA_VERSION,
    version: version.trim(),
  };
  if (extra !== undefined) {
    if (!isPlainObject(extra)) {
      throw new TypeError("extra must be a plain object when provided.");
    }
    const canonicalExtra = canonicalizeJsonValue(extra) as Record<string, unknown>;
    for (const key of Object.getOwnPropertyNames(canonicalExtra)) {
      if (FORBIDDEN_OBJECT_KEYS.has(key)) {
        throw new RangeError(`Forbidden prototype-pollution key "${key}" in version envelope.`);
      }
      if (key === "schema_version" || key === "version") continue;
      Object.defineProperty(out, key, {
        value: canonicalExtra[key],
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }
  return out as CliVersionEnvelope<TExtra>;
}

export interface CliErrorEnvelopeInput {
  readonly code: string;
  readonly message: string;
  readonly retryable: boolean;
  readonly request_id?: string | null;
  readonly retry_after_s?: number;
  readonly details?: unknown;
}

export interface CliErrorEnvelope {
  readonly schema_version: typeof CLI_ENVELOPE_SCHEMA_VERSION;
  readonly error: {
    readonly code: string;
    readonly message: string;
    readonly retryable: boolean;
    readonly request_id: string | null;
    readonly retry_after_s?: number;
    readonly details?: unknown;
  };
}

/**
 * Formats a standard Agent-Native CLI JSON error envelope (`{ schema_version: "1", error: { ... } }`).
 * Validates `retry_after_s` (`>= 0` finite number) and canonicalizes/validates `details`.
 */
export function formatErrorEnvelope(input: CliErrorEnvelopeInput): CliErrorEnvelope {
  if (
    typeof input.code !== "string" ||
    input.code.trim().length === 0 ||
    hasControlChar(input.code) ||
    hasLoneSurrogate(input.code)
  ) {
    throw new RangeError("code must be a non-empty string without control characters.");
  }
  if (
    typeof input.message !== "string" ||
    input.message.length === 0 ||
    hasLoneSurrogate(input.message)
  ) {
    throw new RangeError("message must be a non-empty valid string.");
  }
  if (typeof input.retryable !== "boolean") {
    throw new TypeError("retryable must be a boolean.");
  }
  if (
    input.request_id !== undefined &&
    input.request_id !== null &&
    (typeof input.request_id !== "string" ||
      hasControlChar(input.request_id) ||
      hasLoneSurrogate(input.request_id))
  ) {
    throw new RangeError("request_id must be null or a string without control characters.");
  }
  if (input.retry_after_s !== undefined) {
    if (
      typeof input.retry_after_s !== "number" ||
      !Number.isFinite(input.retry_after_s) ||
      input.retry_after_s < 0
    ) {
      throw new RangeError("retry_after_s must be a non-negative finite number.");
    }
  }
  const safeDetails =
    input.details !== undefined ? canonicalizeJsonValue(input.details) : undefined;

  return {
    schema_version: CLI_ENVELOPE_SCHEMA_VERSION,
    error: {
      code: input.code.trim(),
      message: input.message,
      retryable: input.retryable,
      request_id: input.request_id ?? null,
      ...(input.retry_after_s !== undefined ? { retry_after_s: input.retry_after_s } : {}),
      ...(safeDetails !== undefined ? { details: safeDetails } : {}),
    },
  };
}

export interface CliWritableStream {
  write(chunk: string): unknown;
}

export interface CliInvocationLogEntry {
  readonly schema_version: typeof CLI_ENVELOPE_SCHEMA_VERSION;
  readonly invocation_id: string;
  readonly tool_call_id: string | null;
  readonly command: string;
  readonly ok: boolean;
  readonly exit_code: number;
  readonly duration_ms: number;
  readonly dry_run: boolean;
  readonly mutated: boolean;
  readonly recorded_at: string;
}

export interface WriteCliInvocationLogInput {
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly command: string;
  readonly ok: boolean;
  readonly exitCode: number;
  readonly durationMs: number;
  readonly dryRun: boolean;
  readonly stderr?: CliWritableStream;
  readonly mutated?: boolean;
  readonly invocationId?: string;
  readonly now?: () => Date;
}

export interface WriteCliInvocationLogResult {
  readonly written: boolean;
  readonly target: "none" | "stderr" | "file";
  readonly entry: CliInvocationLogEntry;
}

const SAFE_COMMAND_SEGMENT_PATTERN = /^[a-z][a-z0-9:_-]{0,31}$/i;

function sanitizeCommandPath(rawCommand: string): string {
  const parts = rawCommand
    .trim()
    .split(/\s+/)
    .filter((segment) => segment.length > 0);
  const safeParts: string[] = [];
  for (const part of parts) {
    if (part.startsWith("-")) break;
    if (!SAFE_COMMAND_SEGMENT_PATTERN.test(part)) break;
    if (hasControlChar(part) || hasLoneSurrogate(part)) break;
    if (scanStringForRawSecrets(part) !== null) break;
    safeParts.push(part);
    if (safeParts.length >= 3) break;
  }
  return safeParts.length > 0 ? safeParts.join(" ") : "unknown";
}

function sanitizeIdentifier(raw: string | undefined): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 256) return null;
  if (hasControlChar(trimmed) || hasLoneSurrogate(trimmed)) return null;
  if (scanStringForRawSecrets(trimmed) !== null) return null;
  return trimmed;
}

/**
 * Emits a structured local CLI invocation log line honoring `ARCHWAY_CLI_LOG_PATH` and
 * `AGENT_TOOL_CALL_ID`. Never logs raw CLI flags/args or secrets. Dry-run invocations are written
 * strictly to `stderr` (never creating or mutating `ARCHWAY_CLI_LOG_PATH`) with `mutated: false`.
 * Live log writes open `ARCHWAY_CLI_LOG_PATH` atomically with `O_NOFOLLOW | O_NONBLOCK` (`0o600`)
 * and verify `fstatSync(fd).isFile()` so symlinks, FIFOs, sockets, and directories are rejected.
 */
export function writeCliInvocationLog(
  input: WriteCliInvocationLogInput,
): WriteCliInvocationLogResult {
  const durationMs =
    typeof input.durationMs === "number" && Number.isFinite(input.durationMs)
      ? Math.max(0, Math.round(input.durationMs))
      : 0;
  const safeInvocationId = sanitizeIdentifier(input.invocationId) ?? randomUUID();
  const entry: CliInvocationLogEntry = {
    schema_version: CLI_ENVELOPE_SCHEMA_VERSION,
    invocation_id: safeInvocationId,
    tool_call_id: sanitizeIdentifier(input.env.AGENT_TOOL_CALL_ID),
    command: sanitizeCommandPath(input.command),
    ok: input.ok,
    exit_code: input.exitCode,
    duration_ms: durationMs,
    dry_run: input.dryRun,
    mutated: input.dryRun ? false : input.mutated === true,
    recorded_at: (input.now ?? (() => new Date()))().toISOString(),
  };

  const logPath = input.env.ARCHWAY_CLI_LOG_PATH?.trim();
  if (!logPath || hasControlChar(logPath) || hasLoneSurrogate(logPath)) {
    return { written: false, target: "none", entry };
  }

  const line = `${JSON.stringify(entry)}\n`;

  if (input.dryRun) {
    if (input.stderr) {
      input.stderr.write(line);
      return { written: true, target: "stderr", entry };
    }
    return { written: false, target: "stderr", entry };
  }

  const noFollowFlag = fsConstants.O_NOFOLLOW ?? 0;
  const nonBlockFlag = fsConstants.O_NONBLOCK ?? 0;
  const flags =
    fsConstants.O_WRONLY | fsConstants.O_APPEND | fsConstants.O_CREAT | noFollowFlag | nonBlockFlag;

  let fd: number | null = null;
  try {
    fd = openSync(logPath, flags, 0o600);
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { written: false, target: "file", entry };
    }
    writeSync(fd, line, null, "utf8");
    return { written: true, target: "file", entry };
  } catch {
    return { written: false, target: "file", entry };
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close failure.
      }
    }
  }
}

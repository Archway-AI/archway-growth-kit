#!/usr/bin/env node
// CLI entrypoint for @archwayai/migration-kit (`archway-migration-load`).
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { MIGRATION_CONTRACT_VERSION } from "./contract.ts";
import {
  DEFAULT_MIGRATION_BATCH_SIZE,
  MAX_MIGRATION_BATCH_SIZE,
  MigrationLoadHttpError,
  loadCanonicalNdjsonToEndpoint,
  validateMigrationEndpointUrl,
  type LoadCanonicalNdjsonResult,
} from "./loader.ts";
import { MigrationNdjsonError } from "./ndjson.ts";

export const MIGRATION_CLI_VERSION = "0.1.0" as const;
export const MIGRATION_CLI_SCHEMA_VERSION = "1" as const;

const ENV_VAR_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const MAX_TEXT_ERRORS_PRINTED = 20;

export const MIGRATION_CLI_HELP = `archway-migration-load v${MIGRATION_CLI_VERSION} - Canonical NDJSON backfill loader (${MIGRATION_CONTRACT_VERSION})

Usage:
  archway-migration-load --file <path> --endpoint <url> [options]
  archway-migration-load --version [--json]
  archway-migration-load --help

Options:
  --file <path>         Path to canonical NDJSON file (required)
  --endpoint <url>      Destination http:// or https:// NDJSON import endpoint (required)
  --batch-size <n>      Valid records per HTTP batch (default: ${DEFAULT_MIGRATION_BATCH_SIZE}, max: ${MAX_MIGRATION_BATCH_SIZE})
  --dry-run             Validate NDJSON and plan batches locally (zero HTTP requests, no token required)
  --token-env <VAR>     Environment variable name holding Bearer token (never logged)
  --strict              Abort immediately on the first invalid NDJSON line
  --json                Emit machine-readable JSON output
  --version, -v         Print CLI version and contract version
  --help, -h            Show this help message
`;

export interface ParsedMigrationCliArgs {
  readonly help: boolean;
  readonly version: boolean;
  readonly json: boolean;
  readonly dryRun: boolean;
  readonly strict: boolean;
  readonly file?: string;
  readonly endpoint?: string;
  readonly batchSize?: number;
  readonly tokenEnv?: string;
}

export interface MigrationLoadCliIo {
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly stdout?: { write(chunk: string): unknown };
  readonly stderr?: { write(chunk: string): unknown };
  readonly fetchImpl?: typeof fetch;
}

export interface MigrationLoadCliRunResult {
  readonly exitCode: number;
  readonly result?: LoadCanonicalNdjsonResult;
}

function readFlagValue(
  argv: readonly string[],
  index: number,
  flagName: string,
  inlineValue?: string,
): { readonly value: string; readonly nextIndex: number } {
  if (inlineValue !== undefined) {
    if (inlineValue.length === 0) {
      throw new RangeError(`Flag ${flagName} requires a non-empty value.`);
    }
    return { value: inlineValue, nextIndex: index };
  }
  const next = argv[index + 1];
  if (next === undefined || next.length === 0 || next.startsWith("--")) {
    throw new RangeError(`Flag ${flagName} requires a value.`);
  }
  return { value: next, nextIndex: index + 1 };
}

export function parseMigrationCliArgs(argv: readonly string[]): ParsedMigrationCliArgs {
  let help = false;
  let version = false;
  let json = false;
  let dryRun = false;
  let strict = false;
  let file: string | undefined;
  let endpoint: string | undefined;
  let batchSize: number | undefined;
  let tokenEnv: string | undefined;

  for (let i = 0; i < argv.length; i += 1) {
    const rawArg = argv[i];
    if (rawArg === undefined) continue;

    const eqIndex = rawArg.indexOf("=");
    const flag = eqIndex === -1 ? rawArg : rawArg.slice(0, eqIndex);
    const inlineVal = eqIndex === -1 ? undefined : rawArg.slice(eqIndex + 1);

    switch (flag) {
      case "--help":
      case "-h":
        help = true;
        break;
      case "--version":
      case "-v":
        version = true;
        break;
      case "--json":
        json = true;
        break;
      case "--dry-run":
        dryRun = true;
        break;
      case "--strict":
        strict = true;
        break;
      case "--file": {
        const read = readFlagValue(argv, i, "--file", inlineVal);
        file = read.value;
        i = read.nextIndex;
        break;
      }
      case "--endpoint": {
        const read = readFlagValue(argv, i, "--endpoint", inlineVal);
        endpoint = read.value;
        i = read.nextIndex;
        break;
      }
      case "--batch-size": {
        const read = readFlagValue(argv, i, "--batch-size", inlineVal);
        if (!/^[0-9]+$/.test(read.value)) {
          throw new RangeError("--batch-size must be a positive integer.");
        }
        const parsed = Number(read.value);
        if (!Number.isInteger(parsed) || parsed < 1 || parsed > MAX_MIGRATION_BATCH_SIZE) {
          throw new RangeError(
            `--batch-size must be an integer between 1 and ${MAX_MIGRATION_BATCH_SIZE}.`,
          );
        }
        batchSize = parsed;
        i = read.nextIndex;
        break;
      }
      case "--token-env": {
        const read = readFlagValue(argv, i, "--token-env", inlineVal);
        if (!ENV_VAR_NAME_RE.test(read.value)) {
          throw new RangeError(
            `Invalid environment variable name for --token-env: '${read.value}'.`,
          );
        }
        tokenEnv = read.value;
        i = read.nextIndex;
        break;
      }
      default:
        throw new RangeError(`Unknown CLI argument: '${flag}'.`);
    }
  }

  return {
    help,
    version,
    json,
    dryRun,
    strict,
    ...(file !== undefined ? { file } : {}),
    ...(endpoint !== undefined ? { endpoint } : {}),
    ...(batchSize !== undefined ? { batchSize } : {}),
    ...(tokenEnv !== undefined ? { tokenEnv } : {}),
  };
}

function formatTextSummary(result: LoadCanonicalNdjsonResult): string {
  const modeLabel = result.dryRun ? "dry-run" : "live";
  const lines: string[] = [
    `archway-migration-load v${MIGRATION_CLI_VERSION} (${modeLabel})`,
    `  contract: ${MIGRATION_CONTRACT_VERSION}`,
    `  endpoint: ${result.endpoint}`,
    `  records:  ${result.validRecords} valid, ${result.invalidRecords} invalid`,
    `  batches:  ${result.batchesPlanned} planned, ${result.batchesSent} sent (batch-size: ${result.batchSize})`,
  ];

  const entities = Object.entries(result.entityCounts);
  if (entities.length > 0) {
    const summary = entities.map(([entity, count]) => `${entity}=${count}`).join(", ");
    lines.push(`  entities: ${summary}`);
  }

  if (result.validationErrors.length > 0) {
    lines.push(`  errors:   ${result.validationErrors.length} validation failure(s)`);
    const shown = result.validationErrors.slice(0, MAX_TEXT_ERRORS_PRINTED);
    for (const err of shown) {
      lines.push(`    line ${err.line} [${err.kind}]: ${err.errors.join("; ")}`);
    }
    const omitted = result.validationErrors.length - shown.length;
    if (omitted > 0) {
      lines.push(`    ... (${omitted} additional error(s) omitted)`);
    }
  }

  lines.push("");
  return lines.join("\n");
}

function writeCliError(
  io: {
    readonly stdout: { write(chunk: string): unknown };
    readonly stderr: { write(chunk: string): unknown };
  },
  json: boolean,
  code: string,
  message: string,
): void {
  if (json) {
    io.stderr.write(
      `${JSON.stringify({
        schema_version: MIGRATION_CLI_SCHEMA_VERSION,
        ok: false,
        error: { code, message },
      })}\n`,
    );
  } else {
    io.stderr.write(`Error [${code}]: ${message}\n`);
  }
}

export async function runMigrationLoadCli(
  argv: readonly string[],
  io: MigrationLoadCliIo = {},
): Promise<MigrationLoadCliRunResult> {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const env = io.env ?? process.env;

  let args: ParsedMigrationCliArgs;
  try {
    args = parseMigrationCliArgs(argv);
  } catch (error) {
    const wantsJson = argv.includes("--json");
    writeCliError(
      { stdout, stderr },
      wantsJson,
      "INVALID_ARGUMENTS",
      error instanceof Error ? error.message : String(error),
    );
    return { exitCode: 2 };
  }

  if (args.help) {
    stdout.write(MIGRATION_CLI_HELP);
    return { exitCode: 0 };
  }

  if (args.version) {
    if (args.json) {
      stdout.write(
        `${JSON.stringify({
          schema_version: MIGRATION_CLI_SCHEMA_VERSION,
          name: "@archwayai/migration-kit",
          version: MIGRATION_CLI_VERSION,
          contractVersion: MIGRATION_CONTRACT_VERSION,
        })}\n`,
      );
    } else {
      stdout.write(
        `archway-migration-load ${MIGRATION_CLI_VERSION} (${MIGRATION_CONTRACT_VERSION})\n`,
      );
    }
    return { exitCode: 0 };
  }

  if (!args.file) {
    writeCliError(
      { stdout, stderr },
      args.json,
      "MISSING_ARGUMENT",
      "Missing required flag '--file <path>'.",
    );
    return { exitCode: 2 };
  }

  if (!args.endpoint) {
    writeCliError(
      { stdout, stderr },
      args.json,
      "MISSING_ARGUMENT",
      "Missing required flag '--endpoint <url>'.",
    );
    return { exitCode: 2 };
  }

  try {
    validateMigrationEndpointUrl(args.endpoint);
  } catch (error) {
    writeCliError(
      { stdout, stderr },
      args.json,
      "INVALID_ENDPOINT",
      error instanceof Error ? error.message : String(error),
    );
    return { exitCode: 2 };
  }

  let token: string | undefined;
  if (!args.dryRun && args.tokenEnv !== undefined) {
    const resolved = env[args.tokenEnv]?.trim();
    if (!resolved || resolved.length === 0) {
      writeCliError(
        { stdout, stderr },
        args.json,
        "MISSING_TOKEN",
        `Environment variable '${args.tokenEnv}' is not set or empty.`,
      );
      return { exitCode: 2 };
    }
    token = resolved;
  }

  try {
    const result = await loadCanonicalNdjsonToEndpoint({
      filePath: args.file,
      endpoint: args.endpoint,
      dryRun: args.dryRun,
      strict: args.strict,
      ...(args.batchSize !== undefined ? { batchSize: args.batchSize } : {}),
      ...(token !== undefined ? { token } : {}),
      ...(io.fetchImpl !== undefined ? { fetchImpl: io.fetchImpl } : {}),
    });

    if (args.json) {
      stdout.write(
        `${JSON.stringify({
          schema_version: MIGRATION_CLI_SCHEMA_VERSION,
          contractVersion: MIGRATION_CONTRACT_VERSION,
          ...result,
        })}\n`,
      );
    } else {
      stdout.write(formatTextSummary(result));
    }

    return {
      exitCode: result.ok ? 0 : 1,
      result,
    };
  } catch (error) {
    if (error instanceof MigrationNdjsonError) {
      writeCliError({ stdout, stderr }, args.json, "VALIDATION_ERROR", error.message);
      return { exitCode: 1 };
    }
    if (error instanceof MigrationLoadHttpError) {
      writeCliError({ stdout, stderr }, args.json, "HTTP_ERROR", error.message);
      return { exitCode: 1 };
    }
    const errCode =
      typeof error === "object" &&
      error !== null &&
      "code" in error &&
      typeof (error as { code?: unknown }).code === "string"
        ? (error as { code: string }).code
        : undefined;
    if (errCode === "ENOENT" || errCode === "EACCES" || errCode === "EISDIR") {
      writeCliError(
        { stdout, stderr },
        args.json,
        "FILE_READ_ERROR",
        `Unable to read NDJSON input file (${errCode}).`,
      );
      return { exitCode: 1 };
    }
    writeCliError(
      { stdout, stderr },
      args.json,
      "LOAD_ERROR",
      error instanceof Error ? error.message : "Migration load failed.",
    );
    return { exitCode: 1 };
  }
}

function isExecutedDirectly(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isExecutedDirectly()) {
  runMigrationLoadCli(process.argv.slice(2))
    .then((result) => {
      if (result.exitCode !== 0) {
        process.exitCode = result.exitCode;
      }
    })
    .catch(() => {
      process.stderr.write("Error [INTERNAL_ERROR]: Unexpected CLI failure.\n");
      process.exitCode = 1;
    });
}

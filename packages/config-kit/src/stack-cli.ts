import {
  CLI_EXIT_CODES,
  formatErrorEnvelope,
  formatVersionEnvelope,
  writeCliInvocationLog,
  type CliExitCode,
  type CliWritableStream,
} from "./cli.ts";
import {
  applyBrandStack,
  diffBrandStack,
  exportBrandStack,
  STACK_MANIFEST_SCHEMA_ID,
  validateBrandStack,
  verifyBrandStackPacks,
} from "./stack.ts";

export const STACK_CLI_VERSION = "0.1.0" as const;

export const STACK_CLI_HELP = `archway-stack v${STACK_CLI_VERSION} - Zero-dependency Estate Config-as-Code v1 brand stack CLI

Usage:
  archway-stack validate <archway.stack.json> [--env <name>] [--only <a,b>] [--remote] [--verify-packs] [--allow-loopback] [--json]
  archway-stack export <archway.stack.json> [--env <name>] [--only <a,b>] [--out-dir <dir>] [--allow-loopback] [--json]
  archway-stack diff <archway.stack.json> [--env <name>] [--only <a,b>] [--prune] [--allow-loopback] [--json]
  archway-stack drift <archway.stack.json> [--env <name>] [--only <a,b>] [--prune] [--allow-loopback] [--json]
  archway-stack apply <archway.stack.json> [--env <name>] [--only <a,b>] [--prune] [--dry-run]
                      [--confirm --stack-plan-hash <sha256:...> --idempotency-key <key>] [--allow-loopback] [--json]
  archway-stack pack verify <archway.stack.json> [--only <a,b>] [--json]

Flags:
  --env <name>                Environment overlay name (overrides default_environment)
  --only <app1,app2>          Restrict execution to comma-separated subset of stack apps
  --out-dir <dir>             Write normalized exported config JSON files into <dir>
  --remote                    Also send configs to each app's HTTP /validate endpoint
  --verify-packs              Also verify declared agent_pack checksum manifests
  --prune                     Enable pruning of omitted resources (default: false)
  --dry-run                   Force side-effect-free preview (default on apply)
  --confirm                   Execute live apply (also requires ARCHWAY_STACK_ALLOW_MUTATIONS=1)
  --stack-plan-hash <hash>    Expected stack_plan_hash from diff (required for live apply)
  --idempotency-key <key>     Root idempotency key; per-app key derived as <key>:<app>
  --allow-loopback            Permit http://127.0.0.1 / localhost / [::1] targets (dev/test only)
  --json / --pretty / --compact  Emit machine-readable JSON output
  -v, --version               Print CLI version envelope
  -h, --help                  Show this help

Exit codes:
  0 ok / clean   1 validation or check failed   2 drift detected or invalid usage
  3 auth error   5 conflict (409/412 or stale plan)   6 rate limited
  7 upstream error   8 partial apply   10 internal error
`;

export interface StackCliIo {
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly stdout?: CliWritableStream;
  readonly stderr?: CliWritableStream;
  readonly fetch?: typeof fetch;
  readonly now?: () => Date;
  readonly randomNonce?: () => string;
}

export interface StackCliResult {
  readonly exitCode: CliExitCode;
  readonly stdout: string;
  readonly stderr: string;
}

const VALUE_FLAGS: ReadonlySet<string> = new Set([
  "env",
  "only",
  "out-dir",
  "stack-plan-hash",
  "idempotency-key",
]);

const BOOLEAN_FLAGS: ReadonlySet<string> = new Set([
  "remote",
  "verify-packs",
  "prune",
  "dry-run",
  "confirm",
  "allow-loopback",
  "json",
  "pretty",
  "compact",
  "version",
  "help",
]);

const FORMAT_FLAGS = ["json", "pretty", "compact", "help", "version"] as const;

const COMMAND_ALLOWED_FLAGS: Readonly<Record<string, ReadonlySet<string>>> = {
  validate: new Set([...FORMAT_FLAGS, "env", "only", "remote", "verify-packs", "allow-loopback"]),
  export: new Set([...FORMAT_FLAGS, "env", "only", "out-dir", "allow-loopback"]),
  diff: new Set([...FORMAT_FLAGS, "env", "only", "prune", "allow-loopback"]),
  drift: new Set([...FORMAT_FLAGS, "env", "only", "prune", "allow-loopback"]),
  apply: new Set([
    ...FORMAT_FLAGS,
    "env",
    "only",
    "prune",
    "dry-run",
    "confirm",
    "stack-plan-hash",
    "idempotency-key",
    "allow-loopback",
  ]),
  "pack verify": new Set([...FORMAT_FLAGS, "only"]),
};

interface ParsedArgs {
  readonly positionals: readonly string[];
  readonly flags: Readonly<Record<string, string | boolean>>;
}

function parseStackArgv(
  argv: readonly string[],
):
  | { readonly ok: true; readonly parsed: ParsedArgs }
  | { readonly ok: false; readonly message: string } {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  let afterDoubleDash = false;

  const setUniqueFlag = (name: string, val: string | boolean): string | null => {
    if (Object.hasOwn(flags, name)) {
      return `Duplicate flag "--${name}" is not allowed.`;
    }
    flags[name] = val;
    return null;
  };

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i]!;
    if (afterDoubleDash) {
      positionals.push(token);
      continue;
    }
    if (token === "--") {
      afterDoubleDash = true;
      continue;
    }
    if (token === "-h") {
      const dupErr = setUniqueFlag("help", true);
      if (dupErr) return { ok: false, message: dupErr };
      continue;
    }
    if (token === "-v") {
      const dupErr = setUniqueFlag("version", true);
      if (dupErr) return { ok: false, message: dupErr };
      continue;
    }
    if (!token.startsWith("--")) {
      if (token.startsWith("-") && token.length > 1) {
        return { ok: false, message: `Unknown option "${token}".` };
      }
      positionals.push(token);
      continue;
    }

    const eqIdx = token.indexOf("=");
    const rawName = eqIdx >= 0 ? token.slice(2, eqIdx) : token.slice(2);
    const inlineVal = eqIdx >= 0 ? token.slice(eqIdx + 1) : undefined;

    if (BOOLEAN_FLAGS.has(rawName)) {
      let boolVal = true;
      if (inlineVal !== undefined) {
        if (inlineVal === "true") boolVal = true;
        else if (inlineVal === "false") boolVal = false;
        else return { ok: false, message: `Flag --${rawName} expects a boolean value.` };
      }
      const dupErr = setUniqueFlag(rawName, boolVal);
      if (dupErr) return { ok: false, message: dupErr };
      continue;
    }

    if (VALUE_FLAGS.has(rawName)) {
      let strVal: string;
      if (inlineVal !== undefined) {
        if (inlineVal.trim().length === 0) {
          return { ok: false, message: `Flag --${rawName} requires a non-empty value.` };
        }
        strVal = inlineVal;
      } else {
        const next = argv[i + 1];
        if (next === undefined || next.startsWith("-") || next.trim().length === 0) {
          return { ok: false, message: `Flag --${rawName} requires a non-empty value.` };
        }
        strVal = next;
        i += 1;
      }
      const dupErr = setUniqueFlag(rawName, strVal);
      if (dupErr) return { ok: false, message: dupErr };
      continue;
    }

    return { ok: false, message: `Unknown option "--${rawName}".` };
  }

  return { ok: true, parsed: { positionals, flags } };
}

function formatJson(value: unknown, compact: boolean): string {
  return `${JSON.stringify(value, null, compact ? 0 : 2)}\n`;
}

function parseOnlyApps(
  raw: string | boolean | undefined,
):
  | { readonly ok: true; readonly apps: string[] | undefined }
  | { readonly ok: false; readonly message: string } {
  if (raw === undefined) return { ok: true, apps: undefined };
  if (typeof raw !== "string") {
    return { ok: false, message: "Flag --only requires a comma-separated list of app names." };
  }
  const parts = raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  if (parts.length === 0) {
    return { ok: false, message: "Flag --only must name at least one app." };
  }
  return { ok: true, apps: parts };
}

function validateCommandFlags(
  commandKey: string,
  flags: Readonly<Record<string, string | boolean>>,
): string | null {
  const allowed = COMMAND_ALLOWED_FLAGS[commandKey];
  if (!allowed) return null;
  for (const key of Object.getOwnPropertyNames(flags)) {
    if (!allowed.has(key)) {
      return `Flag "--${key}" is not valid for command "${commandKey}".`;
    }
  }
  return null;
}

function classifyErrorExitCode(
  errors: readonly { readonly code: string; readonly status?: number }[],
): CliExitCode {
  for (const err of errors) {
    if (
      err.status === 401 ||
      err.status === 403 ||
      err.code === "MISSING_AUTH_ENV" ||
      err.code === "INVALID_AUTH_ENV" ||
      err.code === "AUTH_DENIED"
    ) {
      return CLI_EXIT_CODES.AUTH;
    }
    if (
      err.status === 409 ||
      err.status === 412 ||
      err.code === "CONFLICT" ||
      err.code === "STACK_PLAN_HASH_CONFLICT" ||
      err.code === "REVISION_CONFLICT" ||
      err.code === "PLAN_HASH_CONFLICT" ||
      err.code === "REVISION_MISMATCH" ||
      err.code === "PLAN_HASH_MISMATCH" ||
      err.code === "IDEMPOTENCY_CONFLICT" ||
      err.code === "IDEMPOTENCY_KEY_CONFLICT"
    ) {
      return CLI_EXIT_CODES.CONFLICT;
    }
    if (err.status === 429 || err.code === "RATE_LIMITED") {
      return CLI_EXIT_CODES.RATE_LIMIT;
    }
  }
  for (const err of errors) {
    if (
      err.code === "UPSTREAM_UNREACHABLE" ||
      err.code === "UPSTREAM_RESPONSE_TOO_LARGE" ||
      err.code === "UPSTREAM_REDIRECT_FORBIDDEN" ||
      (err.status !== undefined && err.status >= 500)
    ) {
      return CLI_EXIT_CODES.UPSTREAM;
    }
  }
  return CLI_EXIT_CODES.ERROR;
}

/**
 * Pure, injectable CLI runner for `archway-stack`. Never reads `process.env` or writes to global
 * `console.*` directly; callers pass `io` streams and `env`.
 */
export async function runStackCli(
  argv: readonly string[],
  io: StackCliIo = {},
): Promise<StackCliResult> {
  const env = io.env ?? {};
  const now = io.now ?? (() => new Date());
  const startMs = now().getTime();

  let commandPath = "help";
  let dryRun = true;
  let mutated = false;

  const finish = (result: StackCliResult): StackCliResult => {
    const durationMs = Math.max(0, now().getTime() - startMs);
    const stderrChunks: string[] = [];
    if (result.stderr) stderrChunks.push(result.stderr);
    const stderrSink: CliWritableStream = {
      write(chunk: string) {
        stderrChunks.push(chunk);
        io.stderr?.write(chunk);
      },
    };
    if (result.stdout) {
      io.stdout?.write(result.stdout);
    }
    if (result.stderr) {
      io.stderr?.write(result.stderr);
    }
    writeCliInvocationLog({
      env,
      command: `stack ${commandPath}`,
      ok: result.exitCode === CLI_EXIT_CODES.OK,
      exitCode: result.exitCode,
      durationMs,
      dryRun,
      mutated,
      stderr: stderrSink,
      now,
    });
    return {
      exitCode: result.exitCode,
      stdout: result.stdout,
      stderr: stderrChunks.join(""),
    };
  };

  const usageError = (message: string, compact = false): StackCliResult =>
    finish({
      exitCode: CLI_EXIT_CODES.USAGE,
      stdout: formatJson(
        formatErrorEnvelope({
          code: "INVALID_ARGUMENTS",
          message,
          retryable: false,
        }),
        compact,
      ),
      stderr: "",
    });

  const parsedArgs = parseStackArgv(argv);
  if (!parsedArgs.ok) {
    return usageError(parsedArgs.message);
  }

  const { positionals, flags } = parsedArgs.parsed;
  const compact = flags.compact === true && flags.pretty !== true;
  const asJson = flags.json === true || flags.pretty === true || flags.compact === true;

  if (
    flags.help === true ||
    (positionals.length === 0 && Object.getOwnPropertyNames(flags).length === 0)
  ) {
    return finish({
      exitCode: CLI_EXIT_CODES.OK,
      stdout: `${STACK_CLI_HELP}\n`,
      stderr: "",
    });
  }

  if (flags.version === true) {
    commandPath = "version";
    const payload = formatVersionEnvelope(STACK_CLI_VERSION, {
      cli: "archway-stack",
      stack_schema: STACK_MANIFEST_SCHEMA_ID,
    });
    return finish({
      exitCode: CLI_EXIT_CODES.OK,
      stdout: asJson ? formatJson(payload, compact) : `archway-stack v${STACK_CLI_VERSION}\n`,
      stderr: "",
    });
  }

  if (positionals.length === 0) {
    return usageError('Missing command. Run "archway-stack --help" for usage.', compact);
  }

  const cmd = positionals[0]!;
  const onlyParsed = parseOnlyApps(flags.only);
  if (!onlyParsed.ok) {
    return usageError(onlyParsed.message, compact);
  }
  const onlyApps = onlyParsed.apps;
  const envName = typeof flags.env === "string" ? flags.env : undefined;
  const allowLoopback = flags["allow-loopback"] === true;

  if (cmd === "pack") {
    if (positionals[1] !== "verify") {
      return usageError(
        "Unknown pack subcommand. Usage: archway-stack pack verify <archway.stack.json> [--only <a,b>] [--json]",
        compact,
      );
    }
    commandPath = "pack verify";
    const flagErr = validateCommandFlags("pack verify", flags);
    if (flagErr) return usageError(flagErr, compact);
    if (positionals.length !== 3) {
      return usageError(
        "Usage: archway-stack pack verify <archway.stack.json> [--only <a,b>] [--json]",
        compact,
      );
    }
    const report = verifyBrandStackPacks({
      stackPath: positionals[2]!,
      ...(onlyApps ? { onlyApps } : {}),
    });
    return finish({
      exitCode: report.ok ? CLI_EXIT_CODES.OK : CLI_EXIT_CODES.ERROR,
      stdout: formatJson(report, compact),
      stderr: "",
    });
  }

  if (
    cmd !== "validate" &&
    cmd !== "export" &&
    cmd !== "diff" &&
    cmd !== "drift" &&
    cmd !== "apply"
  ) {
    return finish({
      exitCode: CLI_EXIT_CODES.USAGE,
      stdout: formatJson(
        formatErrorEnvelope({
          code: "UNKNOWN_COMMAND",
          message: `Unknown command "${cmd}". Run "archway-stack --help" for usage.`,
          retryable: false,
        }),
        compact,
      ),
      stderr: "",
    });
  }

  const flagErr = validateCommandFlags(cmd, flags);
  if (flagErr) return usageError(flagErr, compact);

  if (positionals.length !== 2) {
    return usageError(
      `Command "${cmd}" requires exactly one path argument (<archway.stack.json>).`,
      compact,
    );
  }

  const stackPath = positionals[1]!;
  const baseOpts = {
    stackPath,
    ...(envName ? { environment: envName } : {}),
    ...(onlyApps ? { onlyApps } : {}),
    env,
    ...(io.fetch ? { fetch: io.fetch } : {}),
    allowLoopback,
    now,
    ...(io.randomNonce ? { randomNonce: io.randomNonce } : {}),
  };

  if (cmd === "validate") {
    commandPath = "validate";
    const report = await validateBrandStack({
      ...baseOpts,
      remote: flags.remote === true,
      verifyPacks: flags["verify-packs"] === true,
    });
    const remoteErrors = [
      ...report.issues.map((i) => ({
        code: i.code,
        ...(i.status !== undefined ? { status: i.status } : {}),
      })),
      ...report.apps.flatMap((a) =>
        a.issues.map((i) => ({
          code: i.code,
          ...(i.status !== undefined ? { status: i.status } : {}),
        })),
      ),
    ];
    const exitCode = report.ok ? CLI_EXIT_CODES.OK : classifyErrorExitCode(remoteErrors);
    return finish({
      exitCode,
      stdout: formatJson(report, compact),
      stderr: "",
    });
  }

  if (cmd === "export") {
    commandPath = "export";
    const outDir = typeof flags["out-dir"] === "string" ? flags["out-dir"] : undefined;
    dryRun = outDir === undefined;
    const report = await exportBrandStack({
      ...baseOpts,
      ...(outDir ? { outDir } : {}),
    });
    mutated = outDir !== undefined && report.apps.some((a) => a.written_path !== null);
    const errors = report.apps
      .map((a) => a.error)
      .filter((e): e is NonNullable<typeof e> => e !== undefined);
    return finish({
      exitCode: report.ok ? CLI_EXIT_CODES.OK : classifyErrorExitCode(errors),
      stdout: formatJson(report, compact),
      stderr: "",
    });
  }

  if (cmd === "diff" || cmd === "drift") {
    commandPath = cmd;
    const report = await diffBrandStack({
      ...baseOpts,
      prune: flags.prune === true,
    });
    if (!report.ok) {
      const errors = report.apps
        .map((a) => a.error)
        .filter((e): e is NonNullable<typeof e> => e !== undefined);
      return finish({
        exitCode: classifyErrorExitCode(errors),
        stdout: formatJson(report, compact),
        stderr: "",
      });
    }
    return finish({
      exitCode: report.has_changes ? CLI_EXIT_CODES.DRIFT : CLI_EXIT_CODES.OK,
      stdout: formatJson(report, compact),
      stderr: "",
    });
  }

  // apply
  commandPath = "apply";
  const confirm = flags.confirm === true;
  const hasExplicitDryRun = Object.hasOwn(flags, "dry-run");
  const explicitDryRunVal = hasExplicitDryRun ? flags["dry-run"] === true : undefined;
  // Explicit --dry-run=false without --confirm must NOT silently succeed as dry_run: true;
  // route into live safety gates so CONFIRMATION_REQUIRED is raised fail-closed.
  const requestedLive = explicitDryRunVal === false || (confirm && explicitDryRunVal !== true);
  dryRun = !requestedLive;

  const allowMutations = env.ARCHWAY_STACK_ALLOW_MUTATIONS === "1";
  const expectedStackPlanHash =
    typeof flags["stack-plan-hash"] === "string" ? flags["stack-plan-hash"] : undefined;
  const idempotencyKey =
    typeof flags["idempotency-key"] === "string" ? flags["idempotency-key"] : undefined;

  const report = await applyBrandStack({
    ...baseOpts,
    prune: flags.prune === true,
    dryRun,
    confirm,
    allowMutations,
    ...(expectedStackPlanHash !== undefined ? { expectedStackPlanHash } : {}),
    ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
  });
  mutated = !dryRun && report.applied_apps.length > 0;
  // If live apply was rejected before touching any app, keep invocation log side-effect-free on stderr.
  if (!report.ok && !mutated && report.failed_app === null) {
    dryRun = true;
  }

  if (report.ok) {
    return finish({
      exitCode: CLI_EXIT_CODES.OK,
      stdout: formatJson(report, compact),
      stderr: "",
    });
  }
  if (report.applied_apps.length > 0 && report.failed_app !== null) {
    return finish({
      exitCode: CLI_EXIT_CODES.PARTIAL_SUCCESS,
      stdout: formatJson(report, compact),
      stderr: "",
    });
  }
  const errors = [
    ...report.issues.map((i) => ({
      code: i.code,
      ...(i.status !== undefined ? { status: i.status } : {}),
    })),
    ...report.apps.map((a) => a.error).filter((e): e is NonNullable<typeof e> => e !== undefined),
  ];
  return finish({
    exitCode: classifyErrorExitCode(errors),
    stdout: formatJson(report, compact),
    stderr: "",
  });
}

#!/usr/bin/env node
// CLI entrypoint for @archwayai/shadow-sink (`archway-shadow-sink`).
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createShadowSinkServer, type ShadowSinkServer } from "./server.ts";
import { PostgresShadowSinkStore, type QueryExecutor } from "./sql-store.ts";
import { MemoryShadowSinkStore, type ShadowSinkStore } from "./store.ts";

export const SHADOW_SINK_CLI_VERSION = "0.1.0" as const;

export const SHADOW_SINK_CLI_HELP = `archway-shadow-sink v${SHADOW_SINK_CLI_VERSION} - Shadow-soak capture server (ZERO LIVE ACTIONS)

Usage:
  archway-shadow-sink [--version [--json]] [--help]

Environment variables:
  SHADOW_SINK_PORT          Listening port (default: 4190)
  SHADOW_SINK_HOST          Bind address (default: 127.0.0.1)
  SHADOW_SINK_AUTH_TOKEN    Optional bearer / X-Shadow-Sink-Token for admin/query endpoints
  SHADOW_SINK_DATABASE_URL  Optional Postgres connection string (uses optional host 'pg' driver)
`;

export interface ShadowSinkCliConfig {
  readonly port: number;
  readonly host: string;
  readonly authToken?: string;
  readonly databaseUrl?: string;
}

export interface ShadowSinkCliIo {
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly stdout?: { write(chunk: string): unknown };
  readonly stderr?: { write(chunk: string): unknown };
  readonly storeFactory?: (config: ShadowSinkCliConfig) => Promise<{
    readonly store: ShadowSinkStore;
    readonly mode: "memory" | "postgres";
    readonly close?: () => Promise<void>;
  }>;
}

export interface ShadowSinkCliRunResult {
  readonly exitCode: number;
  readonly server?: ShadowSinkServer;
  readonly url?: string;
  readonly close?: () => Promise<void>;
}

export function resolveShadowSinkCliConfig(
  env: Readonly<Record<string, string | undefined>>,
): ShadowSinkCliConfig {
  const rawPort = env["SHADOW_SINK_PORT"]?.trim();
  let port = 4190;
  if (rawPort && rawPort.length > 0) {
    const parsed = Number(rawPort);
    if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
      throw new RangeError(`Invalid SHADOW_SINK_PORT: "${rawPort}"`);
    }
    port = parsed;
  }
  const host = env["SHADOW_SINK_HOST"]?.trim() || "127.0.0.1";
  const authToken = env["SHADOW_SINK_AUTH_TOKEN"]?.trim() || undefined;
  const databaseUrl = env["SHADOW_SINK_DATABASE_URL"]?.trim() || undefined;
  return {
    port,
    host,
    ...(authToken !== undefined ? { authToken } : {}),
    ...(databaseUrl !== undefined ? { databaseUrl } : {}),
  };
}

interface DynamicPgPool extends QueryExecutor {
  end(): Promise<void>;
}

async function defaultStoreFactory(config: ShadowSinkCliConfig): Promise<{
  readonly store: ShadowSinkStore;
  readonly mode: "memory" | "postgres";
  readonly close?: () => Promise<void>;
}> {
  if (!config.databaseUrl) {
    return { store: new MemoryShadowSinkStore(), mode: "memory" };
  }
  const moduleName = "pg";
  let pgMod: { Pool?: new (opts: { connectionString: string }) => DynamicPgPool };
  try {
    pgMod = (await import(moduleName)) as typeof pgMod;
  } catch {
    throw new Error(
      "SHADOW_SINK_DATABASE_URL is set, but the optional 'pg' package is not installed in this runtime.",
    );
  }
  const PoolCtor = pgMod.Pool;
  if (typeof PoolCtor !== "function") {
    throw new Error("Loaded 'pg' module did not export a Pool constructor.");
  }
  const pool = new PoolCtor({ connectionString: config.databaseUrl });
  const pgStore = new PostgresShadowSinkStore({ sql: pool });
  await pgStore.migrate();
  return {
    store: pgStore,
    mode: "postgres",
    close: () => pool.end(),
  };
}

export async function runShadowSinkCli(
  argv: readonly string[],
  io: ShadowSinkCliIo = {},
): Promise<ShadowSinkCliRunResult> {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const env = io.env ?? process.env;

  const hasVersion = argv.includes("--version") || argv.includes("-v");
  const hasJson = argv.includes("--json");
  const hasHelp = argv.includes("--help") || argv.includes("-h");

  if (hasHelp) {
    stdout.write(SHADOW_SINK_CLI_HELP);
    return { exitCode: 0 };
  }

  if (hasVersion) {
    if (hasJson) {
      stdout.write(
        `${JSON.stringify({
          schema_version: "1",
          version: SHADOW_SINK_CLI_VERSION,
          name: "@archwayai/shadow-sink",
        })}\n`,
      );
    } else {
      stdout.write(`archway-shadow-sink ${SHADOW_SINK_CLI_VERSION}\n`);
    }
    return { exitCode: 0 };
  }

  let config: ShadowSinkCliConfig;
  try {
    config = resolveShadowSinkCliConfig(env);
  } catch (error) {
    stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    return { exitCode: 2 };
  }

  const factory = io.storeFactory ?? defaultStoreFactory;
  const { store, mode, close: closeStore } = await factory(config);
  const sink = createShadowSinkServer({
    store,
    ...(config.authToken !== undefined ? { authToken: config.authToken } : {}),
  });
  const bound = await sink.listen(config.port, config.host);

  stdout.write(
    [
      `[archway-shadow-sink v${SHADOW_SINK_CLI_VERSION}] SHADOW SOAK — ZERO LIVE ACTIONS`,
      `  url:   ${bound.url}`,
      `  store: ${mode}`,
      `  auth:  ${config.authToken ? "enabled" : "open"}`,
      "",
    ].join("\n"),
  );

  return {
    exitCode: 0,
    server: sink,
    url: bound.url,
    close: async () => {
      await sink.close();
      await closeStore?.();
    },
  };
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
  runShadowSinkCli(process.argv.slice(2))
    .then((result) => {
      if (result.exitCode !== 0) {
        process.exitCode = result.exitCode;
        return;
      }
      if (result.close) {
        const shutdown = () => {
          void result.close?.().finally(() => {
            process.exit(0);
          });
        };
        process.once("SIGINT", shutdown);
        process.once("SIGTERM", shutdown);
      }
    })
    .catch((error) => {
      process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
      process.exitCode = 1;
    });
}

// @archwayai/shadow-sink: Zero-dependency shadow-soak capture server, stores, and Outbox Inspector.
export {
  DEFAULT_LIST_LIMIT,
  MAX_LIST_LIMIT,
  MemoryShadowSinkStore,
  SHADOW_SINK_CHANNELS,
  normalizeListLimit,
  type MemoryShadowSinkStoreOptions,
  type ShadowSinkChannel,
  type ShadowSinkEvent,
  type ShadowSinkEventFilter,
  type ShadowSinkStats,
  type ShadowSinkStore,
} from "./store.ts";
export {
  PostgresShadowSinkStore,
  SHADOW_SINK_MIGRATION_SQL,
  type PostgresShadowSinkStoreOptions,
  type QueryExecutor,
  type QueryResult,
} from "./sql-store.ts";
export { escapeHtml, renderShadowOutboxHtml } from "./inspector.ts";
export {
  createShadowSinkServer,
  scrubShadowSinkHeaders,
  type CreateShadowSinkServerOptions,
  type ShadowSinkListenResult,
  type ShadowSinkServer,
} from "./server.ts";
export {
  SHADOW_SINK_CLI_HELP,
  SHADOW_SINK_CLI_VERSION,
  resolveShadowSinkCliConfig,
  runShadowSinkCli,
  type ShadowSinkCliConfig,
  type ShadowSinkCliIo,
  type ShadowSinkCliRunResult,
} from "./cli.ts";

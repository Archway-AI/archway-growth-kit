import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join, resolve, sep } from "node:path";
import { verifyAgentPackManifest, type VerifyAgentPackManifestResult } from "./agent-pack.ts";
import {
  buildConfigEnvelope,
  canonicalJsonStringify,
  CONFIG_SCHEMA_PATTERN,
  CONFIG_SCHEMA_VERSION,
  mergeConfigOverlay,
  sha256Hex,
  verifyConfigEnvelope,
  type ConfigEnvelope,
  type JsonObject,
  type JsonValue,
} from "./envelope.ts";
import {
  compareCodePoints,
  FORBIDDEN_OBJECT_KEYS,
  hasControlChar,
  hasLoneSurrogate,
  inspectObjectSafety,
  isPlainObject,
} from "./internal.ts";
import type { ConfigDiffAction, ConfigDiffSummary, ConfigRiskLevel } from "./plan.ts";
import { scanForRawSecrets, scanStringForRawSecrets, type SecretScanFinding } from "./secrets.ts";

export const STACK_MANIFEST_SCHEMA_ID = "archway.stack.v1" as const;
export const STACK_SCHEMA_VERSION = "1" as const;

export const STACK_ADAPTERS = ["rest_v1", "connect_rpc_v1", "local_file_v1"] as const;
export type StackAdapterKind = (typeof STACK_ADAPTERS)[number];

export const STACK_AUTH_TYPES = ["none", "bearer", "reviews_s2s_hmac", "connect_hmac_v1"] as const;
export type StackAuthKind = (typeof STACK_AUTH_TYPES)[number];

export const STACK_CROSS_CHECK_RULES = [
  "equals",
  "present",
  "subset_of",
  "host_consistent",
] as const;
export type StackCrossCheckRule = (typeof STACK_CROSS_CHECK_RULES)[number];

const MAX_STACK_FILE_BYTES = 4 * 1024 * 1024;
const DEFAULT_FETCH_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
const MAX_CONNECT_SECRET_MIN_BYTES = 32;
const MAX_UPSTREAM_ERROR_LEN = 256;
const MAX_APP_IDEMPOTENCY_KEY_LEN = 128;

const APP_NAME_PATTERN = /^[a-z][a-z0-9-]{0,63}$/;
const ENV_NAME_PATTERN = /^[a-z][a-z0-9_-]{0,63}$/;
const ENV_VAR_NAME_PATTERN = /^[A-Z_][A-Z0-9_]{0,127}$/;
const BRAND_NAME_PATTERN = /^[a-z0-9][a-z0-9._-]{0,127}$/i;
const HEADER_NAME_PATTERN = /^[A-Za-z][A-Za-z0-9-]{0,63}$/;
const PATH_PREFIX_PATTERN = /^\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/;
const PLAN_HASH_PATTERN = /^(?:sha256:)?[0-9a-f]{64}$/;
const IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9._:-]{8,96}$/;
const LOWERCASE_UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CONNECT_PROFILE_ID_PATTERN = /^[a-z0-9_-]{1,64}$/;
const CONNECT_IDENTIFIER_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
const CONNECT_NONCE_PATTERN = /^[A-Za-z0-9_-]{16,64}$/;
const REVIEWS_ACTOR_ID_PATTERN = /^[A-Za-z0-9_|:@.+/-]{1,255}$/;
const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;
const WINDOWS_DRIVE_PREFIX_PATTERN = /^[A-Za-z]:/;
const PATH_SEGMENT_PATTERN = /^[A-Za-z0-9_-]+(?:\[\*\])?$/;
const URL_USERINFO_PREFIX_PATTERN = /^https?:\/\/[^/]*@/i;

const FORBIDDEN_WORKSPACE_HEADERS: ReadonlySet<string> = new Set([
  "authorization",
  "proxy-authorization",
  "proxy-connection",
  "host",
  "content-type",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "cookie",
  "idempotency-key",
  "if-match",
  "accept",
  "expect",
  "te",
  "upgrade",
  "origin",
  "referer",
  "forwarded",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-forwarded-port",
  "x-real-ip",
  "x-http-method-override",
  "x-method-override",
  "x-api-key",
]);

const ALLOWED_ARCHWAY_WORKSPACE_HEADERS: ReadonlySet<string> = new Set([
  "x-archway-workspace",
  "x-archway-workspace-id",
]);

function isForbiddenWorkspaceHeader(rawHeader: string): boolean {
  const lower = rawHeader.toLowerCase();
  if (FORBIDDEN_OBJECT_KEYS.has(lower)) {
    return true;
  }
  if (ALLOWED_ARCHWAY_WORKSPACE_HEADERS.has(lower)) {
    return false;
  }
  return (
    FORBIDDEN_WORKSPACE_HEADERS.has(lower) ||
    lower.startsWith("x-archway-") ||
    lower.startsWith("x-connect-")
  );
}

const ALLOWED_MANIFEST_TOP_KEYS: ReadonlySet<string> = new Set([
  "schema",
  "schema_version",
  "brand",
  "default_environment",
  "apply_order",
  "apps",
  "cross_checks",
]);

const ALLOWED_APP_KEYS: ReadonlySet<string> = new Set([
  "schema",
  "adapter",
  "config",
  "overlays",
  "agent_pack",
  "current_state",
  "target",
]);

const ALLOWED_TARGET_KEYS: ReadonlySet<string> = new Set([
  "base_url",
  "base_url_env",
  "path_prefix",
  "auth",
  "workspace_header",
  "workspace_env",
]);

const ALLOWED_OVERLAY_WRAPPER_KEYS: ReadonlySet<string> = new Set([
  "schema",
  "schema_version",
  "content_sha256",
  "environment",
  "description",
  "resources",
]);

export type StackTargetAuth =
  | { readonly type: "none" }
  | { readonly type: "bearer"; readonly token_env: string }
  | {
      readonly type: "reviews_s2s_hmac";
      readonly secret_env: string;
      readonly tenant_env: string;
      readonly actor_env: string;
      readonly role: "lead" | "moderator";
      readonly actor_kind?: "person" | "agent";
    }
  | {
      readonly type: "connect_hmac_v1";
      readonly secret_env: string;
      readonly tenant_env: string;
      readonly profile_env: string;
      readonly org_env: string;
      readonly actor_env: string;
    };

export interface StackAppTarget {
  readonly base_url?: string;
  readonly base_url_env?: string;
  readonly path_prefix?: string;
  readonly auth: StackTargetAuth;
  readonly workspace_header?: string;
  readonly workspace_env?: string;
}

export interface StackAppDefinition {
  readonly schema: string;
  readonly adapter: StackAdapterKind;
  readonly config: string;
  readonly overlays?: Readonly<Record<string, string>>;
  readonly agent_pack?: string;
  readonly current_state?: string;
  readonly target?: StackAppTarget;
}

export interface StackFieldPointer {
  readonly app: string;
  readonly path: string;
}

export type StackCrossCheck =
  | {
      readonly id: string;
      readonly description?: string;
      readonly rule: "equals";
      readonly targets: readonly StackFieldPointer[];
    }
  | {
      readonly id: string;
      readonly description?: string;
      readonly rule: "present";
      readonly targets: readonly StackFieldPointer[];
    }
  | {
      readonly id: string;
      readonly description?: string;
      readonly rule: "subset_of";
      readonly from: StackFieldPointer;
      readonly in: StackFieldPointer;
      readonly allow_empty?: boolean;
    }
  | {
      readonly id: string;
      readonly description?: string;
      readonly rule: "host_consistent";
      readonly targets: readonly StackFieldPointer[];
      readonly expected?: string;
    };

export interface BrandStackManifest {
  readonly schema: typeof STACK_MANIFEST_SCHEMA_ID;
  readonly schema_version: typeof STACK_SCHEMA_VERSION;
  readonly brand: string;
  readonly default_environment?: string;
  readonly apply_order?: readonly string[];
  readonly apps: Readonly<Record<string, StackAppDefinition>>;
  readonly cross_checks?: readonly StackCrossCheck[];
}

export interface StackIssue {
  readonly code: string;
  readonly app: string | null;
  readonly path: string;
  readonly message: string;
  readonly status?: number;
}

export interface LoadedStackApp {
  readonly name: string;
  readonly definition: StackAppDefinition;
  readonly config_path: string;
  readonly overlay_path: string | null;
  readonly envelope: ConfigEnvelope<JsonObject>;
}

export interface LoadedBrandStack {
  readonly stack_root: string;
  readonly manifest_path: string;
  readonly manifest: BrandStackManifest;
  readonly environment: string | null;
  readonly app_order: readonly string[];
  readonly apps: Readonly<Record<string, LoadedStackApp>>;
  readonly peer_apps: Readonly<Record<string, LoadedStackApp>>;
  readonly issues: readonly StackIssue[];
}

export interface StackCrossCheckResult {
  readonly id: string;
  readonly rule: StackCrossCheckRule;
  readonly description?: string;
  readonly ok: boolean;
  readonly message: string;
}

export interface StackOperationOptions {
  readonly stackPath: string;
  readonly environment?: string;
  readonly onlyApps?: readonly string[];
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly fetch?: typeof fetch;
  readonly allowLoopback?: boolean;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly now?: () => Date;
  readonly randomNonce?: () => string;
}

export interface StackValidateOptions extends StackOperationOptions {
  readonly remote?: boolean;
  readonly verifyPacks?: boolean;
}

export interface StackAppValidateResult {
  readonly app: string;
  readonly schema: string;
  readonly adapter: StackAdapterKind;
  readonly ok: boolean;
  readonly content_sha256: string;
  readonly issues: readonly StackIssue[];
  readonly warnings: readonly string[];
  readonly remote_checked: boolean;
}

export interface StackValidateReport {
  readonly ok: boolean;
  readonly schema: typeof STACK_MANIFEST_SCHEMA_ID;
  readonly brand: string;
  readonly environment: string | null;
  readonly apps: readonly StackAppValidateResult[];
  readonly cross_checks: readonly StackCrossCheckResult[];
  readonly pack_verifications: readonly StackPackVerifyEntry[];
  readonly issues: readonly StackIssue[];
}

export interface StackAppExportResult {
  readonly app: string;
  readonly schema: string;
  readonly adapter: StackAdapterKind;
  readonly ok: boolean;
  readonly revision: string | null;
  readonly content_sha256: string | null;
  readonly config: ConfigEnvelope<JsonObject> | null;
  readonly written_path: string | null;
  readonly error?: { readonly code: string; readonly status?: number; readonly message: string };
}

export interface StackExportOptions extends StackOperationOptions {
  readonly outDir?: string;
}

export interface StackExportReport {
  readonly ok: boolean;
  readonly schema: typeof STACK_MANIFEST_SCHEMA_ID;
  readonly brand: string;
  readonly environment: string | null;
  readonly apps: readonly StackAppExportResult[];
  readonly issues: readonly StackIssue[];
}

export interface StackDiffOperation {
  readonly action: ConfigDiffAction;
  readonly resource: string;
  readonly key: string;
  readonly path?: string;
}

export interface StackAppDiffResult {
  readonly app: string;
  readonly schema: string;
  readonly adapter: StackAdapterKind;
  readonly ok: boolean;
  readonly base_revision: string | null;
  readonly desired_content_sha256: string;
  readonly plan_hash: string | null;
  readonly has_changes: boolean;
  readonly summary: ConfigDiffSummary | null;
  readonly risk: { readonly level: ConfigRiskLevel; readonly reasons: readonly string[] } | null;
  readonly operations: readonly StackDiffOperation[];
  readonly warnings: readonly string[];
  readonly error?: { readonly code: string; readonly status?: number; readonly message: string };
}

export interface StackDiffOptions extends StackOperationOptions {
  readonly prune?: boolean;
}

export interface StackDiffReport {
  readonly ok: boolean;
  readonly schema: typeof STACK_MANIFEST_SCHEMA_ID;
  readonly brand: string;
  readonly environment: string | null;
  readonly prune: boolean;
  readonly has_changes: boolean;
  readonly stack_plan_hash: string | null;
  readonly apps: readonly StackAppDiffResult[];
  readonly cross_checks: readonly StackCrossCheckResult[];
  readonly issues: readonly StackIssue[];
}

export interface StackAppApplyResult {
  readonly app: string;
  readonly schema: string;
  readonly adapter: StackAdapterKind;
  readonly status: "applied" | "dry_run" | "unchanged" | "failed" | "skipped";
  readonly applied: boolean;
  readonly dry_run: boolean;
  readonly idempotent_replay: boolean;
  readonly idempotency_key: string | null;
  readonly before_revision: string | null;
  readonly after_revision: string | null;
  readonly plan_hash: string | null;
  readonly rollback_snapshot: unknown;
  readonly error?: { readonly code: string; readonly status?: number; readonly message: string };
}

export interface StackApplyOptions extends StackDiffOptions {
  readonly dryRun?: boolean;
  readonly confirm?: boolean;
  readonly allowMutations?: boolean;
  readonly expectedStackPlanHash?: string;
  readonly idempotencyKey?: string;
}

export interface StackApplyReport {
  readonly ok: boolean;
  readonly schema: typeof STACK_MANIFEST_SCHEMA_ID;
  readonly brand: string;
  readonly environment: string | null;
  readonly dry_run: boolean;
  readonly prune: boolean;
  readonly applied: boolean;
  readonly stack_plan_hash: string | null;
  readonly idempotency_key: string | null;
  readonly applied_apps: readonly string[];
  readonly unchanged_apps: readonly string[];
  readonly failed_app: string | null;
  readonly skipped_apps: readonly string[];
  readonly apps: readonly StackAppApplyResult[];
  readonly rollback_snapshots: Readonly<Record<string, unknown>>;
  readonly cross_checks: readonly StackCrossCheckResult[];
  readonly issues: readonly StackIssue[];
}

export interface StackPackVerifyEntry {
  readonly app: string;
  readonly pack_dir: string;
  readonly result: VerifyAgentPackManifestResult;
}

export interface StackPackVerifyReport {
  readonly ok: boolean;
  readonly schema: typeof STACK_MANIFEST_SCHEMA_ID;
  readonly brand: string;
  readonly packs: readonly StackPackVerifyEntry[];
  readonly issues: readonly StackIssue[];
}

class StackRequestError extends Error {
  readonly code: string;
  readonly status?: number;

  constructor(code: string, message: string, status?: number) {
    super(message);
    this.name = "StackRequestError";
    this.code = code;
    if (status !== undefined) {
      this.status = status;
    }
  }
}

function isSafeRelativeStackPath(rootDir: string, relPath: string): boolean {
  if (
    relPath.length === 0 ||
    relPath.startsWith("/") ||
    relPath.includes("\\") ||
    relPath.includes("\0") ||
    WINDOWS_DRIVE_PREFIX_PATTERN.test(relPath) ||
    hasControlChar(relPath) ||
    hasLoneSurrogate(relPath)
  ) {
    return false;
  }
  const segments = relPath.split("/");
  if (
    segments.some(
      (segment) =>
        segment.length === 0 ||
        segment === "." ||
        segment === ".." ||
        FORBIDDEN_OBJECT_KEYS.has(segment),
    )
  ) {
    return false;
  }
  const resolvedRoot = resolve(rootDir);
  const resolvedTarget = resolve(resolvedRoot, relPath);
  return resolvedTarget.startsWith(`${resolvedRoot}${sep}`);
}

function assertNoSymlinkSegments(rootDir: string, relPath: string): void {
  const resolvedRoot = resolve(rootDir);
  let cursor = resolvedRoot;
  for (const segment of relPath.split("/")) {
    cursor = join(cursor, segment);
    const st = lstatSync(cursor);
    if (st.isSymbolicLink()) {
      throw new StackRequestError(
        "SYMLINK_FORBIDDEN",
        `Symbolic link forbidden at "${relPath}" (segment "${segment}").`,
      );
    }
  }
}

function resolveConfinedPackDir(
  stackRoot: string,
  relPackPath: string,
):
  | { readonly ok: true; readonly packDir: string }
  | { readonly ok: false; readonly code: string; readonly message: string } {
  if (!isSafeRelativeStackPath(stackRoot, relPackPath)) {
    return {
      ok: false,
      code: "PATH_TRAVERSAL_FORBIDDEN",
      message: `Unsafe agent_pack path "${relPackPath}" escapes stack root.`,
    };
  }
  const resolvedRoot = resolve(stackRoot);
  const packDir = resolve(resolvedRoot, relPackPath);
  try {
    assertNoSymlinkSegments(resolvedRoot, relPackPath);
    const st = lstatSync(packDir);
    if (st.isSymbolicLink()) {
      return {
        ok: false,
        code: "SYMLINK_FORBIDDEN",
        message: `Symbolic link forbidden at agent_pack "${relPackPath}".`,
      };
    }
    if (!st.isDirectory()) {
      return {
        ok: false,
        code: "INVALID_AGENT_PACK_PATH",
        message: `agent_pack path "${relPackPath}" must be a directory.`,
      };
    }
    const realRoot = realpathSync(resolvedRoot);
    const realPack = realpathSync(packDir);
    if (realPack !== realRoot && !realPack.startsWith(`${realRoot}${sep}`)) {
      return {
        ok: false,
        code: "PATH_TRAVERSAL_FORBIDDEN",
        message: `Resolved agent_pack path "${relPackPath}" escapes stack root.`,
      };
    }
    return { ok: true, packDir };
  } catch (error) {
    if (error instanceof StackRequestError) {
      return { ok: false, code: error.code, message: error.message };
    }
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (code === "ENOENT") {
      return {
        ok: false,
        code: "PACK_DIR_NOT_FOUND",
        message: `Agent pack directory not found: ${relPackPath}`,
      };
    }
    return {
      ok: false,
      code: "INVALID_AGENT_PACK_PATH",
      message:
        error instanceof Error ? error.message : `Cannot resolve agent_pack "${relPackPath}".`,
    };
  }
}

function readRegularFileNoFollow(filePath: string, maxBytes = MAX_STACK_FILE_BYTES): Buffer {
  const noFollow = fsConstants.O_NOFOLLOW ?? 0;
  const nonBlock = fsConstants.O_NONBLOCK ?? 0;
  const fd = openSync(filePath, fsConstants.O_RDONLY | noFollow | nonBlock);
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new StackRequestError("INVALID_JSON_FILE", "Target path is not a regular file.");
    }
    if (st.size > maxBytes) {
      throw new StackRequestError(
        "FILE_TOO_LARGE",
        `File exceeds maximum size of ${maxBytes} bytes.`,
      );
    }
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}

function readConfinedJsonFile(
  rootDir: string,
  relPath: string,
):
  | { readonly ok: true; readonly fullPath: string; readonly value: unknown }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
    } {
  if (!isSafeRelativeStackPath(rootDir, relPath)) {
    return {
      ok: false,
      code: "PATH_TRAVERSAL_FORBIDDEN",
      message: `Unsafe relative path "${relPath}" escapes or violates stack root containment.`,
    };
  }
  const resolvedRoot = resolve(rootDir);
  const fullPath = resolve(resolvedRoot, relPath);
  try {
    assertNoSymlinkSegments(resolvedRoot, relPath);
    const realRoot = realpathSync(resolvedRoot);
    const realFile = realpathSync(fullPath);
    if (realFile !== realRoot && !realFile.startsWith(`${realRoot}${sep}`)) {
      return {
        ok: false,
        code: "PATH_TRAVERSAL_FORBIDDEN",
        message: `Resolved path "${relPath}" escapes stack root.`,
      };
    }
    const raw = readRegularFileNoFollow(fullPath).toString("utf8");
    const parsed = JSON.parse(raw) as unknown;
    const safety = inspectObjectSafety(parsed, relPath, {
      maxDepth: 64,
      maxValues: 100_000,
    });
    if (safety !== null) {
      return {
        ok: false,
        code: safety.kind === "forbidden_key" ? "FORBIDDEN_KEY" : "INVALID_JSON_STRUCTURE",
        message: `Unsafe JSON structure (${safety.kind}) at ${safety.path}.`,
      };
    }
    return { ok: true, fullPath, value: parsed };
  } catch (error) {
    if (error instanceof StackRequestError) {
      return { ok: false, code: error.code, message: error.message };
    }
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (code === "ENOENT") {
      return { ok: false, code: "FILE_NOT_FOUND", message: `File not found: ${relPath}` };
    }
    if (code === "ELOOP" || code === "EMLINK") {
      return {
        ok: false,
        code: "SYMLINK_FORBIDDEN",
        message: `Symbolic link forbidden at "${relPath}".`,
      };
    }
    return {
      ok: false,
      code: "INVALID_JSON_FILE",
      message: error instanceof Error ? error.message : `Failed to read "${relPath}".`,
    };
  }
}

function writeConfinedJsonFileAtomic(rootDir: string, relPath: string, value: unknown): string {
  if (!isSafeRelativeStackPath(rootDir, relPath)) {
    throw new StackRequestError("PATH_TRAVERSAL_FORBIDDEN", `Unsafe output path "${relPath}".`);
  }
  const resolvedRoot = resolve(rootDir);
  mkdirSync(resolvedRoot, { recursive: true });
  const realRoot = realpathSync(resolvedRoot);

  const segments = relPath.split("/");
  let cursor = resolvedRoot;
  for (let i = 0; i < segments.length - 1; i += 1) {
    const seg = segments[i]!;
    cursor = join(cursor, seg);
    let existed = false;
    try {
      const st = lstatSync(cursor);
      existed = true;
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new StackRequestError(
          st.isSymbolicLink() ? "SYMLINK_FORBIDDEN" : "INVALID_OUTPUT_PATH",
          `Output directory segment "${seg}" is not a real directory.`,
        );
      }
    } catch (error) {
      if (error instanceof StackRequestError) throw error;
      const code = (error as NodeJS.ErrnoException | undefined)?.code;
      if (code !== "ENOENT") throw error;
    }
    if (!existed) {
      mkdirSync(cursor, { mode: 0o755 });
    }
    const realCursor = realpathSync(cursor);
    if (realCursor !== realRoot && !realCursor.startsWith(`${realRoot}${sep}`)) {
      throw new StackRequestError(
        "PATH_TRAVERSAL_FORBIDDEN",
        `Output directory "${relPath}" resolves outside output root.`,
      );
    }
  }

  const targetPath = resolve(resolvedRoot, relPath);
  try {
    const existing = lstatSync(targetPath);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new StackRequestError(
        existing.isSymbolicLink() ? "SYMLINK_FORBIDDEN" : "INVALID_OUTPUT_PATH",
        `Output target "${relPath}" is a symbolic link or non-regular file.`,
      );
    }
  } catch (error) {
    if (error instanceof StackRequestError) throw error;
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (code !== "ENOENT") throw error;
  }

  const parentDir = dirname(targetPath);
  const tmpName = `.archway-stack-${randomBytes(8).toString("hex")}.tmp`;
  const tmpPath = join(parentDir, tmpName);
  const payload = `${JSON.stringify(value, null, 2)}\n`;
  const noFollow = fsConstants.O_NOFOLLOW ?? 0;
  const nonBlock = fsConstants.O_NONBLOCK ?? 0;
  const fd = openSync(
    tmpPath,
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | noFollow | nonBlock,
    0o644,
  );
  try {
    writeFileSync(fd, payload, "utf8");
  } catch (error) {
    closeSync(fd);
    try {
      unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    throw error;
  }
  closeSync(fd);

  try {
    renameSync(tmpPath, targetPath);
  } catch (error) {
    try {
      unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    throw error;
  }
  return targetPath;
}

function classifyHostSafety(rawHostname: string): "public" | "loopback" | "forbidden" {
  const host = rawHostname.toLowerCase();
  const bare = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  const noTrailingDots = bare.replace(/\.+$/, "");

  // Unconditionally forbidden cloud metadata, unspecified (0.0.0.0/8), link-local,
  // NAT64 (64:ff9b::/96), and non-loopback `::*` IPv6 (including `::`, `::ffff:*`, `::7f00:1`).
  if (
    bare.startsWith("0.") ||
    bare === "::" ||
    bare === "0:0:0:0:0:0:0:0" ||
    bare.startsWith("169.254.") ||
    /^fe[89ab][0-9a-f]:/i.test(bare) ||
    bare === "fd00:ec2::254" ||
    bare.startsWith("64:ff9b:") ||
    (bare.startsWith("::") && bare !== "::1") ||
    bare.startsWith("0:0:0:0:0:ffff:") ||
    noTrailingDots === "metadata.google.internal" ||
    noTrailingDots === "metadata.goog"
  ) {
    return "forbidden";
  }

  // Exact strict loopback allowlist (when allowLoopback: true)
  if (bare === "127.0.0.1" || bare === "localhost" || bare === "::1") {
    return "loopback";
  }

  // Trailing-dot localhost (including localhost..), *.localhost, or other 127.x / IPv6 loopback variants
  if (
    noTrailingDots === "localhost" ||
    noTrailingDots.endsWith(".localhost") ||
    bare.startsWith("127.") ||
    bare === "0:0:0:0:0:0:0:1"
  ) {
    return "forbidden";
  }

  return "public";
}

function validateBaseUrl(rawUrl: string, allowLoopback: boolean): string {
  const trimmed = rawUrl.trim();
  if (
    trimmed.length === 0 ||
    hasControlChar(trimmed) ||
    hasLoneSurrogate(trimmed) ||
    /\s/.test(trimmed) ||
    URL_USERINFO_PREFIX_PATTERN.test(trimmed)
  ) {
    throw new StackRequestError(
      "INVALID_BASE_URL",
      "Target base URL must be a valid origin URL without whitespace, control characters, or credentials.",
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new StackRequestError("INVALID_BASE_URL", "Target base URL is not a valid absolute URL.");
  }
  if (
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash ||
    parsed.pathname !== "/"
  ) {
    throw new StackRequestError(
      "INVALID_BASE_URL",
      "Target base URL must be a bare HTTP(S) origin (no path, credentials, query, or fragment).",
    );
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new StackRequestError(
      "INSECURE_BASE_URL",
      "Target base URL must use https:// (or loopback http:// with explicit allowLoopback).",
    );
  }

  const hostClass = classifyHostSafety(parsed.hostname);
  if (hostClass === "forbidden") {
    throw new StackRequestError(
      "INSECURE_BASE_URL",
      "Target base URL host is forbidden (unspecified, link-local, or non-canonical loopback).",
    );
  }
  if (hostClass === "loopback") {
    if (!allowLoopback) {
      throw new StackRequestError(
        "INSECURE_BASE_URL",
        "Loopback target base URL requires explicit allowLoopback.",
      );
    }
    return parsed.origin;
  }

  if (parsed.protocol !== "https:") {
    throw new StackRequestError(
      "INSECURE_BASE_URL",
      "Non-loopback target base URL must use https://.",
    );
  }
  return parsed.origin;
}

function validateEnvVarName(
  value: unknown,
  path: string,
  app: string | null,
  issues: StackIssue[],
): string | null {
  if (typeof value !== "string" || !ENV_VAR_NAME_PATTERN.test(value)) {
    issues.push({
      code: "INVALID_ENV_VAR_NAME",
      app,
      path,
      message: `${path} must be an uppercase environment variable name (e.g. ARCHWAY_APP_TOKEN).`,
    });
    return null;
  }
  return value;
}

function validateTargetAuth(
  rawAuth: unknown,
  appName: string,
  issues: StackIssue[],
): StackTargetAuth | null {
  const basePath = `apps.${appName}.target.auth`;
  if (!isPlainObject(rawAuth)) {
    issues.push({
      code: "INVALID_TARGET_AUTH",
      app: appName,
      path: basePath,
      message: `${basePath} must be a plain object.`,
    });
    return null;
  }
  const type = rawAuth.type;
  if (type === "none") {
    for (const key of Object.getOwnPropertyNames(rawAuth)) {
      if (key !== "type") {
        issues.push({
          code: "INVALID_TARGET_AUTH",
          app: appName,
          path: `${basePath}.${key}`,
          message: `Unexpected key "${key}" for auth type "none".`,
        });
      }
    }
    return { type: "none" };
  }
  if (type === "bearer") {
    for (const key of Object.getOwnPropertyNames(rawAuth)) {
      if (key !== "type" && key !== "token_env") {
        issues.push({
          code: "INVALID_TARGET_AUTH",
          app: appName,
          path: `${basePath}.${key}`,
          message: `Unexpected key "${key}" for auth type "bearer".`,
        });
      }
    }
    const tokenEnv = validateEnvVarName(
      rawAuth.token_env,
      `${basePath}.token_env`,
      appName,
      issues,
    );
    return tokenEnv ? { type: "bearer", token_env: tokenEnv } : null;
  }
  if (type === "reviews_s2s_hmac") {
    const allowed = new Set([
      "type",
      "secret_env",
      "tenant_env",
      "actor_env",
      "role",
      "actor_kind",
    ]);
    for (const key of Object.getOwnPropertyNames(rawAuth)) {
      if (!allowed.has(key)) {
        issues.push({
          code: "INVALID_TARGET_AUTH",
          app: appName,
          path: `${basePath}.${key}`,
          message: `Unexpected key "${key}" for auth type "reviews_s2s_hmac".`,
        });
      }
    }
    const secretEnv = validateEnvVarName(
      rawAuth.secret_env,
      `${basePath}.secret_env`,
      appName,
      issues,
    );
    const tenantEnv = validateEnvVarName(
      rawAuth.tenant_env,
      `${basePath}.tenant_env`,
      appName,
      issues,
    );
    const actorEnv = validateEnvVarName(
      rawAuth.actor_env,
      `${basePath}.actor_env`,
      appName,
      issues,
    );
    if (rawAuth.role !== "lead" && rawAuth.role !== "moderator") {
      issues.push({
        code: "INVALID_TARGET_AUTH",
        app: appName,
        path: `${basePath}.role`,
        message: `${basePath}.role must be "lead" or "moderator".`,
      });
      return null;
    }
    if (
      rawAuth.actor_kind !== undefined &&
      rawAuth.actor_kind !== "person" &&
      rawAuth.actor_kind !== "agent"
    ) {
      issues.push({
        code: "INVALID_TARGET_AUTH",
        app: appName,
        path: `${basePath}.actor_kind`,
        message: `${basePath}.actor_kind must be "person" or "agent".`,
      });
      return null;
    }
    if (!secretEnv || !tenantEnv || !actorEnv) return null;
    return {
      type: "reviews_s2s_hmac",
      secret_env: secretEnv,
      tenant_env: tenantEnv,
      actor_env: actorEnv,
      role: rawAuth.role,
      ...(rawAuth.actor_kind !== undefined ? { actor_kind: rawAuth.actor_kind } : {}),
    };
  }
  if (type === "connect_hmac_v1") {
    const allowed = new Set([
      "type",
      "secret_env",
      "tenant_env",
      "profile_env",
      "org_env",
      "actor_env",
    ]);
    for (const key of Object.getOwnPropertyNames(rawAuth)) {
      if (!allowed.has(key)) {
        issues.push({
          code: "INVALID_TARGET_AUTH",
          app: appName,
          path: `${basePath}.${key}`,
          message: `Unexpected key "${key}" for auth type "connect_hmac_v1".`,
        });
      }
    }
    const secretEnv = validateEnvVarName(
      rawAuth.secret_env,
      `${basePath}.secret_env`,
      appName,
      issues,
    );
    const tenantEnv = validateEnvVarName(
      rawAuth.tenant_env,
      `${basePath}.tenant_env`,
      appName,
      issues,
    );
    const profileEnv = validateEnvVarName(
      rawAuth.profile_env,
      `${basePath}.profile_env`,
      appName,
      issues,
    );
    const orgEnv = validateEnvVarName(rawAuth.org_env, `${basePath}.org_env`, appName, issues);
    const actorEnv = validateEnvVarName(
      rawAuth.actor_env,
      `${basePath}.actor_env`,
      appName,
      issues,
    );
    if (!secretEnv || !tenantEnv || !profileEnv || !orgEnv || !actorEnv) return null;
    return {
      type: "connect_hmac_v1",
      secret_env: secretEnv,
      tenant_env: tenantEnv,
      profile_env: profileEnv,
      org_env: orgEnv,
      actor_env: actorEnv,
    };
  }
  issues.push({
    code: "INVALID_TARGET_AUTH",
    app: appName,
    path: `${basePath}.type`,
    message: `${basePath}.type must be one of ${STACK_AUTH_TYPES.join(", ")}.`,
  });
  return null;
}

function validatePointer(
  raw: unknown,
  knownApps: ReadonlySet<string>,
  path: string,
  issues: StackIssue[],
): StackFieldPointer | null {
  if (!isPlainObject(raw)) {
    issues.push({
      code: "INVALID_CROSS_CHECK",
      app: null,
      path,
      message: `${path} must be an object with "app" and "path".`,
    });
    return null;
  }
  for (const key of Object.getOwnPropertyNames(raw)) {
    if (key !== "app" && key !== "path") {
      issues.push({
        code: "INVALID_CROSS_CHECK",
        app: null,
        path: `${path}.${key}`,
        message: `Unexpected key "${key}" in cross-check pointer.`,
      });
    }
  }
  if (typeof raw.app !== "string" || !knownApps.has(raw.app)) {
    issues.push({
      code: "UNKNOWN_CROSS_CHECK_APP",
      app: null,
      path: `${path}.app`,
      message: `Cross-check references unknown app "${String(raw.app)}".`,
    });
    return null;
  }
  if (typeof raw.path !== "string" || !isValidFieldPath(raw.path)) {
    issues.push({
      code: "INVALID_CROSS_CHECK_PATH",
      app: raw.app,
      path: `${path}.path`,
      message: `Invalid cross-check field path "${String(raw.path)}".`,
    });
    return null;
  }
  return { app: raw.app, path: raw.path };
}

function isValidFieldPath(fieldPath: string): boolean {
  if (
    fieldPath.length === 0 ||
    fieldPath.length > 256 ||
    hasControlChar(fieldPath) ||
    hasLoneSurrogate(fieldPath)
  ) {
    return false;
  }
  const segments = fieldPath.split(".");
  if (segments.length === 0 || segments.length > 16) return false;
  for (const segment of segments) {
    if (!PATH_SEGMENT_PATTERN.test(segment)) return false;
    const key = segment.endsWith("[*]") ? segment.slice(0, -3) : segment;
    if (FORBIDDEN_OBJECT_KEYS.has(key)) return false;
  }
  return true;
}

function isValidHostString(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value === value.trim() &&
    !/\s/.test(value) &&
    !hasControlChar(value) &&
    !hasLoneSurrogate(value)
  );
}

function extractValuesAtPath(root: unknown, fieldPath: string): JsonValue[] {
  const segments = fieldPath.split(".");
  let current: unknown[] = [root];

  for (const segment of segments) {
    const isWildcard = segment.endsWith("[*]");
    const key = isWildcard ? segment.slice(0, -3) : segment;
    if (FORBIDDEN_OBJECT_KEYS.has(key)) return [];

    const next: unknown[] = [];
    for (const item of current) {
      if (!isPlainObject(item) || !Object.hasOwn(item, key)) continue;
      const child = item[key];
      if (isWildcard) {
        if (Array.isArray(child)) {
          for (const entry of child) {
            next.push(entry);
          }
        }
      } else {
        next.push(child);
      }
    }
    current = next;
    if (current.length === 0) break;
  }

  return current as JsonValue[];
}

function parseStackManifest(
  raw: unknown,
  manifestFileName: string,
  stackRoot: string,
): { readonly manifest: BrandStackManifest | null; readonly issues: readonly StackIssue[] } {
  const issues: StackIssue[] = [];
  if (!isPlainObject(raw)) {
    issues.push({
      code: "INVALID_STACK_MANIFEST",
      app: null,
      path: manifestFileName,
      message: "Stack manifest must be a plain JSON object.",
    });
    return { manifest: null, issues };
  }

  const safety = inspectObjectSafety(raw, manifestFileName, { maxDepth: 32, maxValues: 50_000 });
  if (safety !== null) {
    issues.push({
      code: safety.kind === "forbidden_key" ? "FORBIDDEN_KEY" : "INVALID_STACK_MANIFEST",
      app: null,
      path: safety.path,
      message: `Stack manifest failed safety check (${safety.kind}) at ${safety.path}.`,
    });
    return { manifest: null, issues };
  }

  for (const finding of scanForRawSecrets(raw, { basePath: manifestFileName })) {
    issues.push({
      code: finding.code === "FORBIDDEN_KEY" ? "FORBIDDEN_KEY" : "RAW_SECRET_IN_STACK_MANIFEST",
      app: null,
      path: finding.path,
      message: finding.message,
    });
  }

  for (const key of Object.getOwnPropertyNames(raw).toSorted(compareCodePoints)) {
    if (!ALLOWED_MANIFEST_TOP_KEYS.has(key)) {
      issues.push({
        code: "INVALID_STACK_MANIFEST",
        app: null,
        path: `${manifestFileName}.${key}`,
        message: `Unexpected top-level property "${key}" in stack manifest.`,
      });
    }
  }

  if (raw.schema !== STACK_MANIFEST_SCHEMA_ID) {
    issues.push({
      code: "INVALID_STACK_SCHEMA",
      app: null,
      path: `${manifestFileName}.schema`,
      message: `Stack manifest schema must equal "${STACK_MANIFEST_SCHEMA_ID}".`,
    });
  }
  if (raw.schema_version !== STACK_SCHEMA_VERSION) {
    issues.push({
      code: "INVALID_STACK_SCHEMA_VERSION",
      app: null,
      path: `${manifestFileName}.schema_version`,
      message: `Stack manifest schema_version must equal "${STACK_SCHEMA_VERSION}".`,
    });
  }
  if (typeof raw.brand !== "string" || !BRAND_NAME_PATTERN.test(raw.brand)) {
    issues.push({
      code: "INVALID_STACK_BRAND",
      app: null,
      path: `${manifestFileName}.brand`,
      message: "Stack manifest brand must match /^[a-z0-9][a-z0-9._-]{0,127}$/i.",
    });
  }

  let defaultEnvironment: string | undefined;
  if (raw.default_environment !== undefined) {
    if (
      typeof raw.default_environment !== "string" ||
      !ENV_NAME_PATTERN.test(raw.default_environment)
    ) {
      issues.push({
        code: "INVALID_ENVIRONMENT_NAME",
        app: null,
        path: `${manifestFileName}.default_environment`,
        message: "default_environment must match /^[a-z][a-z0-9_-]{0,63}$/.",
      });
    } else {
      defaultEnvironment = raw.default_environment;
    }
  }

  if (!isPlainObject(raw.apps) || Object.getOwnPropertyNames(raw.apps).length === 0) {
    issues.push({
      code: "MISSING_STACK_APPS",
      app: null,
      path: `${manifestFileName}.apps`,
      message: "Stack manifest must declare at least one app entry under apps.",
    });
    return { manifest: null, issues };
  }

  const apps: Record<string, StackAppDefinition> = {};
  const seenConfigPaths = new Map<string, string>();
  const seenOverlayPaths = new Map<string, string>();
  const seenAgentPacks: Array<{ readonly appName: string; readonly lowerPath: string }> = [];
  const seenCurrentStatePaths = new Map<string, string>();
  const currentStateEntries: Array<{
    readonly appName: string;
    readonly rawPath: string;
    readonly lowerPath: string;
  }> = [];
  const appNames = Object.getOwnPropertyNames(raw.apps).toSorted(compareCodePoints);

  for (const appName of appNames) {
    if (!APP_NAME_PATTERN.test(appName)) {
      issues.push({
        code: "INVALID_APP_NAME",
        app: appName,
        path: `apps.${appName}`,
        message: `App name "${appName}" must match ${APP_NAME_PATTERN.source}.`,
      });
      continue;
    }
    const rawApp = raw.apps[appName];
    if (!isPlainObject(rawApp)) {
      issues.push({
        code: "INVALID_APP_DEFINITION",
        app: appName,
        path: `apps.${appName}`,
        message: `App definition "${appName}" must be a plain object.`,
      });
      continue;
    }
    for (const key of Object.getOwnPropertyNames(rawApp).toSorted(compareCodePoints)) {
      if (!ALLOWED_APP_KEYS.has(key)) {
        issues.push({
          code: "INVALID_APP_DEFINITION",
          app: appName,
          path: `apps.${appName}.${key}`,
          message: `Unexpected key "${key}" in app "${appName}".`,
        });
      }
    }
    if (typeof rawApp.schema !== "string" || !CONFIG_SCHEMA_PATTERN.test(rawApp.schema)) {
      issues.push({
        code: "INVALID_APP_SCHEMA",
        app: appName,
        path: `apps.${appName}.schema`,
        message: `App "${appName}" schema must match ${CONFIG_SCHEMA_PATTERN.source}.`,
      });
    }
    if (
      typeof rawApp.adapter !== "string" ||
      !(STACK_ADAPTERS as readonly string[]).includes(rawApp.adapter)
    ) {
      issues.push({
        code: "INVALID_APP_ADAPTER",
        app: appName,
        path: `apps.${appName}.adapter`,
        message: `App "${appName}" adapter must be one of ${STACK_ADAPTERS.join(", ")}.`,
      });
    }
    if (typeof rawApp.config !== "string" || rawApp.config.trim().length === 0) {
      issues.push({
        code: "INVALID_APP_CONFIG_PATH",
        app: appName,
        path: `apps.${appName}.config`,
        message: `App "${appName}" config must be a non-empty relative path.`,
      });
    } else if (!isSafeRelativeStackPath(stackRoot, rawApp.config)) {
      issues.push({
        code: "PATH_TRAVERSAL_FORBIDDEN",
        app: appName,
        path: `apps.${appName}.config`,
        message: `Unsafe relative config path "${rawApp.config}" escapes stack root.`,
      });
    } else {
      const lowerConfig = rawApp.config.toLowerCase();
      const priorApp = seenConfigPaths.get(lowerConfig);
      if (priorApp !== undefined) {
        issues.push({
          code: "DUPLICATE_CONFIG_PATH",
          app: appName,
          path: `apps.${appName}.config`,
          message: `Config path "${rawApp.config}" collides with app "${priorApp}".`,
        });
      } else {
        seenConfigPaths.set(lowerConfig, appName);
      }
    }

    let overlays: Record<string, string> | undefined;
    if (rawApp.overlays !== undefined) {
      if (!isPlainObject(rawApp.overlays)) {
        issues.push({
          code: "INVALID_APP_OVERLAYS",
          app: appName,
          path: `apps.${appName}.overlays`,
          message: `App "${appName}" overlays must be a plain object mapping environment names to relative paths.`,
        });
      } else {
        overlays = {};
        for (const envName of Object.getOwnPropertyNames(rawApp.overlays).toSorted(
          compareCodePoints,
        )) {
          if (!ENV_NAME_PATTERN.test(envName)) {
            issues.push({
              code: "INVALID_ENVIRONMENT_NAME",
              app: appName,
              path: `apps.${appName}.overlays.${envName}`,
              message: `Overlay environment name "${envName}" is invalid.`,
            });
            continue;
          }
          const rel = rawApp.overlays[envName];
          if (typeof rel !== "string" || rel.trim().length === 0) {
            issues.push({
              code: "INVALID_APP_OVERLAYS",
              app: appName,
              path: `apps.${appName}.overlays.${envName}`,
              message: `Overlay path for "${envName}" must be a non-empty string.`,
            });
            continue;
          }
          if (!isSafeRelativeStackPath(stackRoot, rel)) {
            issues.push({
              code: "PATH_TRAVERSAL_FORBIDDEN",
              app: appName,
              path: `apps.${appName}.overlays.${envName}`,
              message: `Unsafe overlay path "${rel}" escapes stack root.`,
            });
            continue;
          }
          seenOverlayPaths.set(rel.toLowerCase(), `${appName}.overlays.${envName}`);
          Object.defineProperty(overlays, envName, {
            value: rel,
            enumerable: true,
            writable: true,
            configurable: true,
          });
        }
      }
    }

    if (rawApp.agent_pack !== undefined) {
      if (typeof rawApp.agent_pack !== "string" || rawApp.agent_pack.trim().length === 0) {
        issues.push({
          code: "INVALID_AGENT_PACK_PATH",
          app: appName,
          path: `apps.${appName}.agent_pack`,
          message: `App "${appName}" agent_pack must be a non-empty relative path when provided.`,
        });
      } else if (!isSafeRelativeStackPath(stackRoot, rawApp.agent_pack)) {
        issues.push({
          code: "PATH_TRAVERSAL_FORBIDDEN",
          app: appName,
          path: `apps.${appName}.agent_pack`,
          message: `Unsafe agent_pack path "${rawApp.agent_pack}" escapes stack root.`,
        });
      } else {
        seenAgentPacks.push({ appName, lowerPath: rawApp.agent_pack.toLowerCase() });
      }
    }

    if (rawApp.current_state !== undefined) {
      if (typeof rawApp.current_state !== "string" || rawApp.current_state.trim().length === 0) {
        issues.push({
          code: "INVALID_CURRENT_STATE_PATH",
          app: appName,
          path: `apps.${appName}.current_state`,
          message: `App "${appName}" current_state must be a non-empty relative path when provided.`,
        });
      } else if (!isSafeRelativeStackPath(stackRoot, rawApp.current_state)) {
        issues.push({
          code: "PATH_TRAVERSAL_FORBIDDEN",
          app: appName,
          path: `apps.${appName}.current_state`,
          message: `Unsafe current_state path "${rawApp.current_state}" escapes stack root.`,
        });
      } else {
        const lowerState = rawApp.current_state.toLowerCase();
        const priorStateApp = seenCurrentStatePaths.get(lowerState);
        if (priorStateApp !== undefined) {
          issues.push({
            code: "DUPLICATE_CURRENT_STATE_PATH",
            app: appName,
            path: `apps.${appName}.current_state`,
            message: `current_state path "${rawApp.current_state}" collides with app "${priorStateApp}".`,
          });
        } else {
          seenCurrentStatePaths.set(lowerState, appName);
          currentStateEntries.push({
            appName,
            rawPath: rawApp.current_state,
            lowerPath: lowerState,
          });
        }
      }
    }

    let target: StackAppTarget | undefined;
    if (rawApp.target !== undefined) {
      if (!isPlainObject(rawApp.target)) {
        issues.push({
          code: "INVALID_APP_TARGET",
          app: appName,
          path: `apps.${appName}.target`,
          message: `App "${appName}" target must be a plain object.`,
        });
      } else {
        for (const key of Object.getOwnPropertyNames(rawApp.target).toSorted(compareCodePoints)) {
          if (!ALLOWED_TARGET_KEYS.has(key)) {
            issues.push({
              code: "INVALID_APP_TARGET",
              app: appName,
              path: `apps.${appName}.target.${key}`,
              message: `Unexpected key "${key}" in apps.${appName}.target.`,
            });
          }
        }
        const rawTarget = rawApp.target;
        if (rawTarget.base_url === undefined && rawTarget.base_url_env === undefined) {
          issues.push({
            code: "MISSING_TARGET_BASE_URL",
            app: appName,
            path: `apps.${appName}.target`,
            message: `App "${appName}" target must specify base_url or base_url_env.`,
          });
        }
        if (rawTarget.base_url !== undefined) {
          if (typeof rawTarget.base_url !== "string" || rawTarget.base_url.trim().length === 0) {
            issues.push({
              code: "INVALID_TARGET_BASE_URL",
              app: appName,
              path: `apps.${appName}.target.base_url`,
              message: `apps.${appName}.target.base_url must be a non-empty URL string.`,
            });
          } else {
            try {
              validateBaseUrl(rawTarget.base_url, true);
            } catch (error) {
              issues.push({
                code: "INVALID_TARGET_BASE_URL",
                app: appName,
                path: `apps.${appName}.target.base_url`,
                message:
                  error instanceof Error
                    ? error.message
                    : `apps.${appName}.target.base_url is invalid.`,
              });
            }
          }
        }
        let baseUrlEnv: string | undefined;
        if (rawTarget.base_url_env !== undefined) {
          const validEnv = validateEnvVarName(
            rawTarget.base_url_env,
            `apps.${appName}.target.base_url_env`,
            appName,
            issues,
          );
          if (validEnv) baseUrlEnv = validEnv;
        }
        if (rawTarget.path_prefix !== undefined) {
          if (
            typeof rawTarget.path_prefix !== "string" ||
            rawTarget.path_prefix.length > 128 ||
            !PATH_PREFIX_PATTERN.test(rawTarget.path_prefix)
          ) {
            issues.push({
              code: "INVALID_TARGET_PATH_PREFIX",
              app: appName,
              path: `apps.${appName}.target.path_prefix`,
              message: `apps.${appName}.target.path_prefix must match ${PATH_PREFIX_PATTERN.source} (max 128 chars).`,
            });
          }
        }
        let workspaceHeader: string | undefined;
        let workspaceEnv: string | undefined;
        if (rawTarget.workspace_header !== undefined || rawTarget.workspace_env !== undefined) {
          if (
            typeof rawTarget.workspace_header !== "string" ||
            !HEADER_NAME_PATTERN.test(rawTarget.workspace_header) ||
            isForbiddenWorkspaceHeader(rawTarget.workspace_header)
          ) {
            issues.push({
              code: "INVALID_WORKSPACE_HEADER",
              app: appName,
              path: `apps.${appName}.target.workspace_header`,
              message: `apps.${appName}.target.workspace_header must be a safe non-auth HTTP header name.`,
            });
          } else {
            workspaceHeader = rawTarget.workspace_header;
          }
          const validWsEnv = validateEnvVarName(
            rawTarget.workspace_env,
            `apps.${appName}.target.workspace_env`,
            appName,
            issues,
          );
          if (validWsEnv) workspaceEnv = validWsEnv;
        }
        const auth = validateTargetAuth(rawTarget.auth, appName, issues);
        if (auth) {
          target = {
            ...(typeof rawTarget.base_url === "string" ? { base_url: rawTarget.base_url } : {}),
            ...(baseUrlEnv ? { base_url_env: baseUrlEnv } : {}),
            ...(typeof rawTarget.path_prefix === "string"
              ? { path_prefix: rawTarget.path_prefix }
              : {}),
            auth,
            ...(workspaceHeader && workspaceEnv
              ? { workspace_header: workspaceHeader, workspace_env: workspaceEnv }
              : {}),
          };
        }
      }
    } else if (rawApp.adapter !== "local_file_v1") {
      issues.push({
        code: "MISSING_APP_TARGET",
        app: appName,
        path: `apps.${appName}.target`,
        message: `HTTP adapter "${String(rawApp.adapter)}" requires a target configuration.`,
      });
    }

    if (
      typeof rawApp.schema === "string" &&
      typeof rawApp.adapter === "string" &&
      typeof rawApp.config === "string"
    ) {
      Object.defineProperty(apps, appName, {
        value: {
          schema: rawApp.schema,
          adapter: rawApp.adapter as StackAdapterKind,
          config: rawApp.config,
          ...(overlays ? { overlays } : {}),
          ...(typeof rawApp.agent_pack === "string" ? { agent_pack: rawApp.agent_pack } : {}),
          ...(typeof rawApp.current_state === "string"
            ? { current_state: rawApp.current_state }
            : {}),
          ...(target ? { target } : {}),
        },
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }

  const manifestLower = manifestFileName.toLowerCase();
  for (const entry of currentStateEntries) {
    if (entry.lowerPath === manifestLower) {
      issues.push({
        code: "INVALID_CURRENT_STATE_PATH",
        app: entry.appName,
        path: `apps.${entry.appName}.current_state`,
        message: `current_state path "${entry.rawPath}" must not overwrite the stack manifest "${manifestFileName}".`,
      });
    } else if (seenConfigPaths.has(entry.lowerPath)) {
      issues.push({
        code: "INVALID_CURRENT_STATE_PATH",
        app: entry.appName,
        path: `apps.${entry.appName}.current_state`,
        message: `current_state path "${entry.rawPath}" collides with declared config path of app "${seenConfigPaths.get(entry.lowerPath)}".`,
      });
    } else if (seenOverlayPaths.has(entry.lowerPath)) {
      issues.push({
        code: "INVALID_CURRENT_STATE_PATH",
        app: entry.appName,
        path: `apps.${entry.appName}.current_state`,
        message: `current_state path "${entry.rawPath}" collides with declared overlay path "${seenOverlayPaths.get(entry.lowerPath)}".`,
      });
    } else {
      const collidingPack = seenAgentPacks.find(
        (pack) =>
          entry.lowerPath === pack.lowerPath || entry.lowerPath.startsWith(`${pack.lowerPath}/`),
      );
      if (collidingPack) {
        issues.push({
          code: "INVALID_CURRENT_STATE_PATH",
          app: entry.appName,
          path: `apps.${entry.appName}.current_state`,
          message: `current_state path "${entry.rawPath}" collides with agent_pack of app "${collidingPack.appName}".`,
        });
      }
    }
  }

  const knownApps = new Set(Object.getOwnPropertyNames(apps));

  let applyOrder: string[] | undefined;
  if (raw.apply_order !== undefined) {
    if (!Array.isArray(raw.apply_order)) {
      issues.push({
        code: "INVALID_APPLY_ORDER",
        app: null,
        path: `${manifestFileName}.apply_order`,
        message: "apply_order must be an array of app names.",
      });
    } else {
      const seen = new Set<string>();
      applyOrder = [];
      for (let i = 0; i < raw.apply_order.length; i += 1) {
        const entry = raw.apply_order[i];
        if (typeof entry !== "string" || !knownApps.has(entry)) {
          issues.push({
            code: "INVALID_APPLY_ORDER",
            app: null,
            path: `${manifestFileName}.apply_order[${i}]`,
            message: `apply_order[${i}] references unknown app "${String(entry)}".`,
          });
          continue;
        }
        if (seen.has(entry)) {
          issues.push({
            code: "DUPLICATE_APPLY_ORDER",
            app: entry,
            path: `${manifestFileName}.apply_order[${i}]`,
            message: `Duplicate app "${entry}" in apply_order.`,
          });
          continue;
        }
        seen.add(entry);
        applyOrder.push(entry);
      }
      for (const appName of [...knownApps].toSorted(compareCodePoints)) {
        if (!seen.has(appName)) {
          issues.push({
            code: "INCOMPLETE_APPLY_ORDER",
            app: appName,
            path: `${manifestFileName}.apply_order`,
            message: `apply_order must include every declared app (missing "${appName}").`,
          });
        }
      }
    }
  }

  let crossChecks: StackCrossCheck[] | undefined;
  if (raw.cross_checks !== undefined) {
    if (!Array.isArray(raw.cross_checks)) {
      issues.push({
        code: "INVALID_CROSS_CHECK",
        app: null,
        path: `${manifestFileName}.cross_checks`,
        message: "cross_checks must be an array.",
      });
    } else {
      const seenIds = new Set<string>();
      crossChecks = [];
      for (let i = 0; i < raw.cross_checks.length; i += 1) {
        const item = raw.cross_checks[i];
        const checkPath = `cross_checks[${i}]`;
        if (!isPlainObject(item)) {
          issues.push({
            code: "INVALID_CROSS_CHECK",
            app: null,
            path: checkPath,
            message: `${checkPath} must be a plain object.`,
          });
          continue;
        }
        const id = item.id;
        if (typeof id !== "string" || !BRAND_NAME_PATTERN.test(id)) {
          issues.push({
            code: "INVALID_CROSS_CHECK",
            app: null,
            path: `${checkPath}.id`,
            message: `${checkPath}.id must be a valid identifier.`,
          });
          continue;
        }
        if (seenIds.has(id)) {
          issues.push({
            code: "DUPLICATE_CROSS_CHECK_ID",
            app: null,
            path: `${checkPath}.id`,
            message: `Duplicate cross-check id "${id}".`,
          });
          continue;
        }
        seenIds.add(id);

        let description: string | undefined;
        if (item.description !== undefined) {
          if (typeof item.description !== "string" || item.description.trim().length === 0) {
            issues.push({
              code: "INVALID_CROSS_CHECK",
              app: null,
              path: `${checkPath}.description`,
              message: `${checkPath}.description must be a non-empty string when provided.`,
            });
            continue;
          }
          description = item.description.trim();
        }

        const rule = item.rule;
        const allowedKeys =
          rule === "equals" || rule === "present"
            ? new Set(["id", "description", "rule", "targets"])
            : rule === "host_consistent"
              ? new Set(["id", "description", "rule", "targets", "expected"])
              : rule === "subset_of"
                ? new Set(["id", "description", "rule", "from", "in", "allow_empty"])
                : null;

        if (!allowedKeys) {
          issues.push({
            code: "INVALID_CROSS_CHECK",
            app: null,
            path: `${checkPath}.rule`,
            message: `${checkPath}.rule must be one of ${STACK_CROSS_CHECK_RULES.join(", ")}.`,
          });
          continue;
        }

        let hasUnknownKey = false;
        for (const key of Object.getOwnPropertyNames(item).toSorted(compareCodePoints)) {
          if (!allowedKeys.has(key)) {
            hasUnknownKey = true;
            issues.push({
              code: "INVALID_CROSS_CHECK",
              app: null,
              path: `${checkPath}.${key}`,
              message: `Unexpected key "${key}" in ${rule} cross-check "${id}".`,
            });
          }
        }
        if (hasUnknownKey) continue;

        if (rule === "equals" || rule === "present" || rule === "host_consistent") {
          if (!Array.isArray(item.targets) || item.targets.length < (rule === "present" ? 1 : 2)) {
            issues.push({
              code: "INVALID_CROSS_CHECK",
              app: null,
              path: `${checkPath}.targets`,
              message: `${checkPath}.targets must contain at least ${rule === "present" ? 1 : 2} pointer(s).`,
            });
            continue;
          }
          const targets: StackFieldPointer[] = [];
          for (let j = 0; j < item.targets.length; j += 1) {
            const ptr = validatePointer(
              item.targets[j],
              knownApps,
              `${checkPath}.targets[${j}]`,
              issues,
            );
            if (ptr) targets.push(ptr);
          }
          if (rule === "host_consistent") {
            if (item.expected !== undefined && !isValidHostString(item.expected)) {
              issues.push({
                code: "INVALID_CROSS_CHECK",
                app: null,
                path: `${checkPath}.expected`,
                message: `${checkPath}.expected must be a non-empty host string without whitespace or control characters.`,
              });
              continue;
            }
            crossChecks.push({
              id,
              ...(description ? { description } : {}),
              rule: "host_consistent",
              targets,
              ...(typeof item.expected === "string" ? { expected: item.expected } : {}),
            });
          } else {
            crossChecks.push({
              id,
              ...(description ? { description } : {}),
              rule,
              targets,
            });
          }
        } else if (rule === "subset_of") {
          if (item.allow_empty !== undefined && typeof item.allow_empty !== "boolean") {
            issues.push({
              code: "INVALID_CROSS_CHECK",
              app: null,
              path: `${checkPath}.allow_empty`,
              message: `${checkPath}.allow_empty must be a boolean when provided.`,
            });
            continue;
          }
          const from = validatePointer(item.from, knownApps, `${checkPath}.from`, issues);
          const targetIn = validatePointer(item.in, knownApps, `${checkPath}.in`, issues);
          if (from && targetIn) {
            crossChecks.push({
              id,
              ...(description ? { description } : {}),
              rule: "subset_of",
              from,
              in: targetIn,
              ...(item.allow_empty === true ? { allow_empty: true } : {}),
            });
          }
        }
      }
    }
  }

  if (issues.length > 0) {
    return { manifest: null, issues };
  }

  return {
    manifest: {
      schema: STACK_MANIFEST_SCHEMA_ID,
      schema_version: STACK_SCHEMA_VERSION,
      brand: raw.brand as string,
      ...(defaultEnvironment ? { default_environment: defaultEnvironment } : {}),
      ...(applyOrder ? { apply_order: applyOrder } : {}),
      apps,
      ...(crossChecks ? { cross_checks: crossChecks } : {}),
    },
    issues: [],
  };
}

function resolveSelectedAppOrder(
  manifest: BrandStackManifest,
  onlyApps: readonly string[] | undefined,
  issues: StackIssue[],
): string[] {
  const declared = Object.getOwnPropertyNames(manifest.apps).toSorted(compareCodePoints);
  const baseOrder: string[] = [];
  const added = new Set<string>();
  for (const name of manifest.apply_order ?? []) {
    if (Object.hasOwn(manifest.apps, name) && !added.has(name)) {
      baseOrder.push(name);
      added.add(name);
    }
  }
  for (const name of declared) {
    if (!added.has(name)) {
      baseOrder.push(name);
      added.add(name);
    }
  }
  if (onlyApps === undefined) {
    return baseOrder;
  }
  const wanted = new Set<string>();
  for (const rawName of onlyApps) {
    const name = rawName.trim();
    if (!name) continue;
    if (!Object.hasOwn(manifest.apps, name)) {
      issues.push({
        code: "UNKNOWN_APP_FILTER",
        app: name,
        path: `onlyApps.${name}`,
        message: `Requested app "${name}" is not declared in archway.stack.json.`,
      });
      continue;
    }
    wanted.add(name);
  }
  if (wanted.size === 0 && issues.length === 0) {
    issues.push({
      code: "EMPTY_APP_FILTER",
      app: null,
      path: "onlyApps",
      message: "onlyApps filter must select at least one declared app.",
    });
    return [];
  }
  return baseOrder.filter((name) => wanted.has(name));
}

function verifyOrNormalizeInputEnvelope(
  raw: unknown,
  expectedSchema: string,
):
  | { readonly ok: true; readonly envelope: ConfigEnvelope<JsonObject> }
  | { readonly ok: false; readonly code: string; readonly message: string } {
  if (!isPlainObject(raw)) {
    return {
      ok: false,
      code: "INVALID_ENVELOPE",
      message: "Config document must be a plain JSON object.",
    };
  }
  if (Object.hasOwn(raw, "content_sha256")) {
    const verified = verifyConfigEnvelope<JsonObject>(raw, { expectedSchema });
    if (!verified.ok) {
      return { ok: false, code: verified.code, message: verified.message };
    }
    if (!isPlainObject(verified.envelope.resources)) {
      return {
        ok: false,
        code: "INVALID_ENVELOPE",
        message: "Config envelope resources must be a plain JSON object.",
      };
    }
    return { ok: true, envelope: verified.envelope };
  }
  const allowed = new Set(["schema", "schema_version", "resources"]);
  for (const key of Object.getOwnPropertyNames(raw)) {
    if (!allowed.has(key)) {
      return {
        ok: false,
        code: "INVALID_ENVELOPE",
        message: `Config envelope contains unexpected property "${key}".`,
      };
    }
  }
  if (raw.schema !== expectedSchema) {
    return {
      ok: false,
      code: "SCHEMA_MISMATCH",
      message: `Expected config schema "${expectedSchema}", got "${String(raw.schema)}".`,
    };
  }
  if (raw.schema_version !== CONFIG_SCHEMA_VERSION) {
    return {
      ok: false,
      code: "INVALID_ENVELOPE",
      message: `Config envelope schema_version must be "${CONFIG_SCHEMA_VERSION}".`,
    };
  }
  if (!isPlainObject(raw.resources)) {
    return {
      ok: false,
      code: "INVALID_ENVELOPE",
      message: "Config envelope resources must be a plain JSON object.",
    };
  }
  try {
    return {
      ok: true,
      envelope: buildConfigEnvelope<JsonObject>({
        schema: expectedSchema,
        resources: raw.resources as JsonObject,
      }),
    };
  } catch (error) {
    return {
      ok: false,
      code: "INVALID_ENVELOPE",
      message: error instanceof Error ? error.message : "Failed to canonicalize config envelope.",
    };
  }
}

function secretFindingsToStackIssues(
  findings: readonly SecretScanFinding[],
  appName: string,
): StackIssue[] {
  return findings.map((f) => ({
    code: f.code === "FORBIDDEN_KEY" ? "FORBIDDEN_KEY" : "RAW_SECRET_DETECTED",
    app: appName,
    path: f.path,
    message: f.message,
  }));
}

function loadSingleApp(params: {
  readonly stackRoot: string;
  readonly appName: string;
  readonly def: StackAppDefinition;
  readonly environment: string | null;
  readonly issues: StackIssue[];
}): LoadedStackApp | null {
  const { stackRoot, appName, def, environment, issues } = params;
  const baseRead = readConfinedJsonFile(stackRoot, def.config);
  if (!baseRead.ok) {
    issues.push({
      code: baseRead.code,
      app: appName,
      path: def.config,
      message: baseRead.message,
    });
    return null;
  }

  const baseSecretFindings = scanForRawSecrets(baseRead.value, { basePath: def.config });
  if (baseSecretFindings.length > 0) {
    issues.push(...secretFindingsToStackIssues(baseSecretFindings, appName));
    return null;
  }

  const verifiedBase = verifyOrNormalizeInputEnvelope(baseRead.value, def.schema);
  if (!verifiedBase.ok) {
    issues.push({
      code: verifiedBase.code,
      app: appName,
      path: def.config,
      message: verifiedBase.message,
    });
    return null;
  }

  let mergedResources = verifiedBase.envelope.resources;
  let overlayFullPath: string | null = null;

  if (environment !== null && def.overlays && Object.hasOwn(def.overlays, environment)) {
    const overlayRel = def.overlays[environment]!;
    const overlayRead = readConfinedJsonFile(stackRoot, overlayRel);
    if (!overlayRead.ok) {
      issues.push({
        code: overlayRead.code,
        app: appName,
        path: overlayRel,
        message: overlayRead.message,
      });
      return null;
    }
    const overlaySecrets = scanForRawSecrets(overlayRead.value, { basePath: overlayRel });
    if (overlaySecrets.length > 0) {
      issues.push(...secretFindingsToStackIssues(overlaySecrets, appName));
      return null;
    }
    if (!isPlainObject(overlayRead.value)) {
      issues.push({
        code: "INVALID_OVERLAY",
        app: appName,
        path: overlayRel,
        message: `Overlay "${overlayRel}" must be a plain JSON object.`,
      });
      return null;
    }

    const rawOverlay = overlayRead.value;
    let overlayResources: unknown;

    if (
      Object.hasOwn(rawOverlay, "resources") ||
      Object.hasOwn(rawOverlay, "schema") ||
      Object.hasOwn(rawOverlay, "content_sha256")
    ) {
      for (const key of Object.getOwnPropertyNames(rawOverlay).toSorted(compareCodePoints)) {
        if (!ALLOWED_OVERLAY_WRAPPER_KEYS.has(key)) {
          issues.push({
            code: "INVALID_OVERLAY",
            app: appName,
            path: `${overlayRel}.${key}`,
            message: `Unexpected key "${key}" in overlay wrapper "${overlayRel}".`,
          });
          return null;
        }
      }
      if (rawOverlay.schema !== undefined && rawOverlay.schema !== def.schema) {
        issues.push({
          code: "SCHEMA_MISMATCH",
          app: appName,
          path: `${overlayRel}.schema`,
          message: `Overlay schema "${String(rawOverlay.schema)}" does not match app schema "${def.schema}".`,
        });
        return null;
      }
      if (
        rawOverlay.schema_version !== undefined &&
        rawOverlay.schema_version !== CONFIG_SCHEMA_VERSION
      ) {
        issues.push({
          code: "INVALID_OVERLAY",
          app: appName,
          path: `${overlayRel}.schema_version`,
          message: `Overlay schema_version must equal "${CONFIG_SCHEMA_VERSION}".`,
        });
        return null;
      }
      if (rawOverlay.environment !== undefined && rawOverlay.environment !== environment) {
        issues.push({
          code: "INVALID_OVERLAY",
          app: appName,
          path: `${overlayRel}.environment`,
          message: `Overlay environment "${String(rawOverlay.environment)}" does not match selected environment "${environment}".`,
        });
        return null;
      }
      if (Object.hasOwn(rawOverlay, "content_sha256")) {
        const verifiedOverlayEnv = verifyConfigEnvelope<JsonObject>(
          {
            schema: rawOverlay.schema ?? def.schema,
            schema_version: rawOverlay.schema_version ?? CONFIG_SCHEMA_VERSION,
            content_sha256: rawOverlay.content_sha256,
            resources: rawOverlay.resources,
          },
          { expectedSchema: def.schema },
        );
        if (!verifiedOverlayEnv.ok) {
          issues.push({
            code: verifiedOverlayEnv.code,
            app: appName,
            path: overlayRel,
            message: verifiedOverlayEnv.message,
          });
          return null;
        }
      }
      if (!isPlainObject(rawOverlay.resources)) {
        issues.push({
          code: "INVALID_OVERLAY",
          app: appName,
          path: `${overlayRel}.resources`,
          message: `Overlay wrapper "${overlayRel}" requires a plain object "resources" field.`,
        });
        return null;
      }
      overlayResources = rawOverlay.resources;
    } else {
      overlayResources = rawOverlay;
    }

    try {
      const merged = mergeConfigOverlay(mergedResources, overlayResources);
      if (!isPlainObject(merged)) {
        issues.push({
          code: "INVALID_OVERLAY",
          app: appName,
          path: overlayRel,
          message: `Merged resources for "${appName}" must remain a plain object.`,
        });
        return null;
      }
      mergedResources = merged;
      overlayFullPath = overlayRead.fullPath;
    } catch (error) {
      issues.push({
        code: "OVERLAY_MERGE_ERROR",
        app: appName,
        path: overlayRel,
        message: error instanceof Error ? error.message : "Failed to merge overlay.",
      });
      return null;
    }
  }

  const mergedSecretFindings = scanForRawSecrets(mergedResources, {
    basePath: `${appName}.resources`,
  });
  if (mergedSecretFindings.length > 0) {
    issues.push(...secretFindingsToStackIssues(mergedSecretFindings, appName));
    return null;
  }

  let finalEnvelope: ConfigEnvelope<JsonObject>;
  try {
    finalEnvelope = buildConfigEnvelope<JsonObject>({
      schema: def.schema,
      resources: mergedResources,
    });
  } catch (error) {
    issues.push({
      code: "OVERLAY_MERGE_ERROR",
      app: appName,
      path: `${appName}.resources`,
      message: error instanceof Error ? error.message : "Failed to canonicalize merged config.",
    });
    return null;
  }

  return {
    name: appName,
    definition: def,
    config_path: baseRead.fullPath,
    overlay_path: overlayFullPath,
    envelope: finalEnvelope,
  };
}

/**
 * Loads an `archway.stack.v1` brand repository, validates manifest containment and safety,
 * merges optional environment overlays per app, scans every document for raw secrets, and
 * verifies canonical SHA-256 config envelopes offline.
 */
export function loadBrandStack(options: {
  readonly stackPath: string;
  readonly environment?: string;
  readonly onlyApps?: readonly string[];
}): LoadedBrandStack {
  const resolvedManifestPath = resolve(options.stackPath);
  const stackRoot = dirname(resolvedManifestPath);
  const issues: StackIssue[] = [];

  let parsedRaw: unknown;
  try {
    const st = lstatSync(resolvedManifestPath);
    if (st.isSymbolicLink() || !st.isFile()) {
      issues.push({
        code: st.isSymbolicLink() ? "SYMLINK_FORBIDDEN" : "INVALID_STACK_MANIFEST",
        app: null,
        path: resolvedManifestPath,
        message: "Stack manifest path must be a regular non-symlink file.",
      });
      return emptyLoadedStack(stackRoot, resolvedManifestPath, issues);
    }
    parsedRaw = JSON.parse(
      readRegularFileNoFollow(resolvedManifestPath).toString("utf8"),
    ) as unknown;
  } catch (error) {
    issues.push({
      code: "STACK_MANIFEST_READ_ERROR",
      app: null,
      path: resolvedManifestPath,
      message: error instanceof Error ? error.message : "Failed to read stack manifest.",
    });
    return emptyLoadedStack(stackRoot, resolvedManifestPath, issues);
  }

  const parsedManifest = parseStackManifest(parsedRaw, basename(resolvedManifestPath), stackRoot);
  if (!parsedManifest.manifest) {
    return emptyLoadedStack(stackRoot, resolvedManifestPath, [...issues, ...parsedManifest.issues]);
  }
  const manifest = parsedManifest.manifest;

  const environment = options.environment ?? manifest.default_environment ?? null;
  if (environment !== null && !ENV_NAME_PATTERN.test(environment)) {
    issues.push({
      code: "INVALID_ENVIRONMENT_NAME",
      app: null,
      path: "environment",
      message: `Environment "${environment}" must match ${ENV_NAME_PATTERN.source}.`,
    });
  }

  const appOrder = resolveSelectedAppOrder(manifest, options.onlyApps, issues);
  const selectedSet = new Set(appOrder);
  const loadedApps: Record<string, LoadedStackApp> = {};
  const peerApps: Record<string, LoadedStackApp> = {};

  if (options.environment !== undefined && environment !== null && appOrder.length > 0) {
    const isKnownEnv =
      manifest.default_environment === environment ||
      Object.getOwnPropertyNames(manifest.apps).some((name) => {
        const ov = manifest.apps[name]?.overlays;
        return ov !== undefined && Object.hasOwn(ov, environment);
      });
    if (!isKnownEnv) {
      issues.push({
        code: "UNKNOWN_ENVIRONMENT_OVERLAY",
        app: null,
        path: "environment",
        message: `Explicit environment "${environment}" matches no declared environment or overlay in archway.stack.json.`,
      });
    }
  }

  for (const appName of appOrder) {
    const def = manifest.apps[appName]!;
    const loadedApp = loadSingleApp({ stackRoot, appName, def, environment, issues });
    if (loadedApp) {
      Object.defineProperty(loadedApps, appName, {
        value: loadedApp,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }

  // Also load local peer apps referenced by cross_checks touching any selected app so `--only`
  // never silently drops cross-app guardrails.
  const peerNames = new Set<string>();
  for (const check of manifest.cross_checks ?? []) {
    const refs =
      check.rule === "subset_of" ? [check.from.app, check.in.app] : check.targets.map((t) => t.app);
    if (refs.some((r) => selectedSet.has(r))) {
      for (const r of refs) {
        if (!selectedSet.has(r) && Object.hasOwn(manifest.apps, r)) {
          peerNames.add(r);
        }
      }
    }
  }

  for (const peerName of [...peerNames].toSorted(compareCodePoints)) {
    const def = manifest.apps[peerName]!;
    const loadedPeer = loadSingleApp({ stackRoot, appName: peerName, def, environment, issues });
    if (loadedPeer) {
      Object.defineProperty(peerApps, peerName, {
        value: loadedPeer,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }

  return {
    stack_root: stackRoot,
    manifest_path: resolvedManifestPath,
    manifest,
    environment,
    app_order: appOrder,
    apps: loadedApps,
    peer_apps: peerApps,
    issues,
  };
}

function emptyLoadedStack(
  stackRoot: string,
  manifestPath: string,
  issues: readonly StackIssue[],
): LoadedBrandStack {
  return {
    stack_root: stackRoot,
    manifest_path: manifestPath,
    manifest: {
      schema: STACK_MANIFEST_SCHEMA_ID,
      schema_version: STACK_SCHEMA_VERSION,
      brand: "unknown",
      apps: {},
    },
    environment: null,
    app_order: [],
    apps: {},
    peer_apps: {},
    issues,
  };
}

/**
 * Evaluates declarative cross-app consistency rules (`equals`, `present`, `subset_of`,
 * `host_consistent`) against loaded merged app envelopes without coupling to app code.
 */
export function evaluateStackCrossChecks(loaded: LoadedBrandStack): StackCrossCheckResult[] {
  const checks = loaded.manifest.cross_checks ?? [];
  const selectedSet = new Set(loaded.app_order);
  const results: StackCrossCheckResult[] = [];

  const getLoadedApp = (name: string): LoadedStackApp | undefined =>
    Object.hasOwn(loaded.apps, name)
      ? loaded.apps[name]
      : Object.hasOwn(loaded.peer_apps, name)
        ? loaded.peer_apps[name]
        : undefined;

  for (const check of checks) {
    const referencedApps =
      check.rule === "subset_of" ? [check.from.app, check.in.app] : check.targets.map((t) => t.app);

    // Only skip checks that have zero overlap with the selected app subset.
    if (selectedSet.size > 0 && !referencedApps.some((a) => selectedSet.has(a))) {
      continue;
    }

    const missingApps = referencedApps.filter((app) => getLoadedApp(app) === undefined);
    if (missingApps.length > 0) {
      results.push({
        id: check.id,
        rule: check.rule,
        ...(check.description ? { description: check.description } : {}),
        ok: false,
        message: `Cannot evaluate cross-check "${check.id}": app(s) unavailable (${[...new Set(missingApps)].join(", ")}).`,
      });
      continue;
    }

    if (check.rule === "present") {
      const missing: string[] = [];
      for (const ptr of check.targets) {
        const vals = extractValuesAtPath(getLoadedApp(ptr.app)!.envelope, ptr.path);
        const hasNonEmpty = vals.some(
          (v) => v !== null && v !== undefined && (typeof v !== "string" || v.trim().length > 0),
        );
        if (!hasNonEmpty) {
          missing.push(`${ptr.app}.${ptr.path}`);
        }
      }
      results.push({
        id: check.id,
        rule: "present",
        ...(check.description ? { description: check.description } : {}),
        ok: missing.length === 0,
        message:
          missing.length === 0
            ? `All ${check.targets.length} required cross-app field(s) are present.`
            : `Missing required cross-app field(s): ${missing.join(", ")}.`,
      });
      continue;
    }

    if (check.rule === "equals" || check.rule === "host_consistent") {
      const resolvedValues: Array<{
        readonly ref: string;
        readonly raw: JsonValue;
        readonly canonical: string;
      }> = [];
      const invalidTargets: string[] = [];
      for (const ptr of check.targets) {
        const vals = extractValuesAtPath(getLoadedApp(ptr.app)!.envelope, ptr.path);
        if (vals.length !== 1 || vals[0] === undefined || vals[0] === null) {
          invalidTargets.push(`${ptr.app}.${ptr.path}`);
        } else if (check.rule === "host_consistent" && !isValidHostString(vals[0])) {
          invalidTargets.push(`${ptr.app}.${ptr.path} (must be a non-empty host string)`);
        } else {
          resolvedValues.push({
            ref: `${ptr.app}.${ptr.path}`,
            raw: vals[0],
            canonical: canonicalJsonStringify(vals[0]),
          });
        }
      }
      if (invalidTargets.length > 0) {
        results.push({
          id: check.id,
          rule: check.rule,
          ...(check.description ? { description: check.description } : {}),
          ok: false,
          message: `Cross-check "${check.id}" invalid or missing value at: ${invalidTargets.join(", ")}.`,
        });
        continue;
      }

      const expectedCanonical =
        check.rule === "host_consistent" && check.expected !== undefined
          ? canonicalJsonStringify(check.expected)
          : resolvedValues[0]!.canonical;
      const mismatched = resolvedValues.filter((v) => v.canonical !== expectedCanonical);
      results.push({
        id: check.id,
        rule: check.rule,
        ...(check.description ? { description: check.description } : {}),
        ok: mismatched.length === 0,
        message:
          mismatched.length === 0
            ? `Matched ${expectedCanonical} across ${resolvedValues.length} apps.`
            : `Mismatch on "${check.id}": expected ${expectedCanonical}, differed at ${mismatched
                .map((m) => `${m.ref}=${m.canonical}`)
                .join(", ")}.`,
      });
      continue;
    }

    if (check.rule === "subset_of") {
      const fromValues = extractValuesAtPath(
        getLoadedApp(check.from.app)!.envelope,
        check.from.path,
      );
      const inValues = extractValuesAtPath(getLoadedApp(check.in.app)!.envelope, check.in.path);

      if (fromValues.length === 0) {
        const allowEmpty = check.allow_empty === true;
        results.push({
          id: check.id,
          rule: "subset_of",
          ...(check.description ? { description: check.description } : {}),
          ok: allowEmpty,
          message: allowEmpty
            ? `No values resolved at ${check.from.app}.${check.from.path} (permitted by allow_empty: true).`
            : `No values resolved at ${check.from.app}.${check.from.path}; subset_of failed closed.`,
        });
        continue;
      }

      const nullOrBlank = fromValues.some(
        (v) => v === null || v === undefined || (typeof v === "string" && v.trim().length === 0),
      );
      if (nullOrBlank) {
        results.push({
          id: check.id,
          rule: "subset_of",
          ...(check.description ? { description: check.description } : {}),
          ok: false,
          message: `Null or empty value found at ${check.from.app}.${check.from.path}.`,
        });
        continue;
      }

      const allowedSet = new Set(inValues.map((v) => canonicalJsonStringify(v)));
      const invalid: string[] = [];
      for (const val of fromValues) {
        const encoded = canonicalJsonStringify(val);
        if (!allowedSet.has(encoded)) {
          invalid.push(encoded);
        }
      }
      results.push({
        id: check.id,
        rule: "subset_of",
        ...(check.description ? { description: check.description } : {}),
        ok: invalid.length === 0,
        message:
          invalid.length === 0
            ? `All ${fromValues.length} value(s) from ${check.from.app}.${check.from.path} exist in ${check.in.app}.${check.in.path}.`
            : `Unresolved reference(s) from ${check.from.app}.${check.from.path} missing in ${check.in.app}.${check.in.path}: ${[...new Set(invalid)].join(", ")}.`,
      });
    }
  }

  return results;
}

function resolveAppBaseUrl(
  appName: string,
  target: StackAppTarget,
  env: Readonly<Record<string, string | undefined>>,
  allowLoopback: boolean,
): string {
  const raw = (target.base_url_env ? env[target.base_url_env] : undefined) ?? target.base_url ?? "";
  if (!raw.trim()) {
    throw new StackRequestError(
      "MISSING_BASE_URL",
      `App "${appName}" target base URL is not configured${target.base_url_env ? ` (set ${target.base_url_env})` : ""}.`,
    );
  }
  return validateBaseUrl(raw, allowLoopback);
}

function canonicalPathAndQueryForConnect(pathnameAndQuery: string): string {
  if (!pathnameAndQuery.startsWith("/") || pathnameAndQuery.startsWith("//")) {
    throw new StackRequestError(
      "INVALID_PATH",
      "Connect request path must start with a single '/'.",
    );
  }
  const parsed = new URL(pathnameAndQuery, "https://connect.local");
  const seen = new Set<string>();
  const pairs: Array<readonly [string, string]> = [];
  for (const [k, v] of parsed.searchParams.entries()) {
    if (seen.has(k)) {
      throw new StackRequestError("INVALID_QUERY", `Duplicate query parameter "${k}".`);
    }
    seen.add(k);
    pairs.push([k, v]);
  }
  if (pairs.length === 0) return parsed.pathname;
  pairs.sort(([a], [b]) => compareCodePoints(a, b));
  const sorted = new URLSearchParams();
  for (const [k, v] of pairs) sorted.append(k, v);
  return `${parsed.pathname}?${sorted.toString()}`;
}

function requireEnvValue(
  env: Readonly<Record<string, string | undefined>>,
  varName: string,
  appName: string,
  requireIso88591 = true,
): string {
  const raw = env[varName];
  if (typeof raw !== "string") {
    throw new StackRequestError(
      "MISSING_AUTH_ENV",
      `App "${appName}" requires environment variable ${varName}.`,
    );
  }
  const val = raw.trim();
  if (!val) {
    throw new StackRequestError(
      "MISSING_AUTH_ENV",
      `App "${appName}" requires environment variable ${varName}.`,
    );
  }
  if (hasControlChar(val) || hasLoneSurrogate(val)) {
    throw new StackRequestError(
      "INVALID_AUTH_ENV",
      `App "${appName}" environment variable ${varName} contains invalid control characters.`,
    );
  }
  if (requireIso88591) {
    for (let i = 0; i < val.length; i += 1) {
      if (val.charCodeAt(i) > 0xff) {
        throw new StackRequestError(
          "INVALID_AUTH_ENV",
          `App "${appName}" environment variable ${varName} contains non-ISO-8859-1 characters invalid for HTTP headers.`,
        );
      }
    }
  }
  return val;
}

function buildAuthHeaders(params: {
  readonly appName: string;
  readonly target: StackAppTarget;
  readonly method: string;
  readonly pathnameAndQuery: string;
  readonly rawBodyBytes: Uint8Array;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly now: () => Date;
  readonly randomNonce: () => string;
}): Record<string, string> {
  const { appName, target, method, pathnameAndQuery, rawBodyBytes, env, now, randomNonce } = params;
  const headers: Record<string, string> = {};

  if (target.workspace_header && target.workspace_env) {
    if (isForbiddenWorkspaceHeader(target.workspace_header)) {
      throw new StackRequestError(
        "INVALID_WORKSPACE_HEADER",
        `App "${appName}" workspace_header "${target.workspace_header}" is forbidden.`,
      );
    }
    headers[target.workspace_header.toLowerCase()] = requireEnvValue(
      env,
      target.workspace_env,
      appName,
    );
  }

  const auth = target.auth;
  if (auth.type === "none") {
    return headers;
  }

  if (auth.type === "bearer") {
    const token = requireEnvValue(env, auth.token_env, appName);
    if (/\s/.test(token)) {
      throw new StackRequestError(
        "INVALID_AUTH_ENV",
        `App "${appName}" ${auth.token_env} must not contain whitespace.`,
      );
    }
    headers.authorization = `Bearer ${token}`;
    return headers;
  }

  if (auth.type === "reviews_s2s_hmac") {
    const secret = requireEnvValue(env, auth.secret_env, appName, false);
    const tenantId = requireEnvValue(env, auth.tenant_env, appName).toLowerCase();
    const actorId = requireEnvValue(env, auth.actor_env, appName);
    if (!UUID_PATTERN.test(tenantId)) {
      throw new StackRequestError(
        "INVALID_AUTH_ENV",
        `App "${appName}" ${auth.tenant_env} must be a valid UUID.`,
      );
    }
    if (!REVIEWS_ACTOR_ID_PATTERN.test(actorId)) {
      throw new StackRequestError(
        "INVALID_AUTH_ENV",
        `App "${appName}" ${auth.actor_env} is not a valid Reviews actor identifier.`,
      );
    }
    const actorKind = auth.actor_kind ?? "person";
    const ts = Math.floor(now().getTime() / 1000);
    const canonical = [
      ts,
      method.toUpperCase(),
      pathnameAndQuery,
      tenantId,
      actorId,
      actorKind,
      auth.role,
      sha256Hex(rawBodyBytes),
    ].join("\n");
    const sig = `v1=${createHmac("sha256", secret).update(canonical, "utf8").digest("hex")}`;
    headers["x-archway-admin-signature"] = sig;
    headers["x-archway-timestamp"] = String(ts);
    headers["x-archway-tenant"] = tenantId;
    headers["x-archway-actor"] = actorId;
    headers["x-archway-actor-kind"] = actorKind;
    headers["x-archway-role"] = auth.role;
    return headers;
  }

  // connect_hmac_v1
  const secretRaw = requireEnvValue(env, auth.secret_env, appName);
  if (secretRaw.length % 4 !== 0 || !BASE64_PATTERN.test(secretRaw)) {
    throw new StackRequestError(
      "INVALID_AUTH_ENV",
      `App "${appName}" ${auth.secret_env} must be canonical base64 (>= ${MAX_CONNECT_SECRET_MIN_BYTES} bytes).`,
    );
  }
  const secretBuf = Buffer.from(secretRaw, "base64");
  if (
    secretBuf.length < MAX_CONNECT_SECRET_MIN_BYTES ||
    secretBuf.toString("base64") !== secretRaw
  ) {
    throw new StackRequestError(
      "INVALID_AUTH_ENV",
      `App "${appName}" ${auth.secret_env} must decode to at least ${MAX_CONNECT_SECRET_MIN_BYTES} bytes.`,
    );
  }

  const tenantId = requireEnvValue(env, auth.tenant_env, appName).toLowerCase();
  if (!LOWERCASE_UUID_PATTERN.test(tenantId)) {
    throw new StackRequestError(
      "INVALID_AUTH_ENV",
      `App "${appName}" ${auth.tenant_env} must be a valid UUID.`,
    );
  }
  const profileId = requireEnvValue(env, auth.profile_env, appName).toLowerCase();
  if (!CONNECT_PROFILE_ID_PATTERN.test(profileId)) {
    throw new StackRequestError(
      "INVALID_AUTH_ENV",
      `App "${appName}" ${auth.profile_env} must match ${CONNECT_PROFILE_ID_PATTERN.source}.`,
    );
  }
  const orgId = requireEnvValue(env, auth.org_env, appName);
  if (!CONNECT_IDENTIFIER_PATTERN.test(orgId) || /^archway-cli:/i.test(orgId)) {
    throw new StackRequestError(
      "INVALID_AUTH_ENV",
      `App "${appName}" ${auth.org_env} is invalid or uses a reserved namespace.`,
    );
  }
  const actorId = requireEnvValue(env, auth.actor_env, appName);
  if (!CONNECT_IDENTIFIER_PATTERN.test(actorId)) {
    throw new StackRequestError(
      "INVALID_AUTH_ENV",
      `App "${appName}" ${auth.actor_env} must match ${CONNECT_IDENTIFIER_PATTERN.source}.`,
    );
  }
  const timestamp = String(Math.floor(now().getTime() / 1000));
  const nonce = randomNonce();
  if (typeof nonce !== "string" || !CONNECT_NONCE_PATTERN.test(nonce)) {
    throw new StackRequestError(
      "INVALID_AUTH_ENV",
      `App "${appName}" nonce must match ${CONNECT_NONCE_PATTERN.source}.`,
    );
  }
  const canonicalPath = canonicalPathAndQueryForConnect(pathnameAndQuery);
  const signingString = [
    "v1",
    method.toUpperCase(),
    canonicalPath,
    timestamp,
    nonce,
    tenantId,
    profileId,
    orgId,
    actorId,
    sha256Hex(rawBodyBytes),
  ].join("\n");
  const macHex = createHmac("sha256", secretBuf).update(signingString, "utf8").digest("hex");

  headers["x-connect-admin-timestamp"] = timestamp;
  headers["x-connect-admin-nonce"] = nonce;
  headers["x-connect-admin-signature"] = `v1=${macHex}`;
  headers["x-connect-tenant-id"] = tenantId;
  headers["x-connect-profile-id"] = profileId;
  headers["x-connect-org-id"] = orgId;
  headers["x-connect-actor-id"] = actorId;
  return headers;
}

interface HttpJsonReply {
  readonly status: number;
  readonly headers: Headers;
  readonly body: unknown;
}

async function sendBoundedJsonRequest(params: {
  readonly fetchImpl: typeof fetch;
  readonly url: string;
  readonly method: "GET" | "POST";
  readonly headers: Record<string, string>;
  readonly rawBodyBytes?: Uint8Array;
  readonly timeoutMs: number;
  readonly maxResponseBytes: number;
}): Promise<HttpJsonReply> {
  const { fetchImpl, url, method, headers, rawBodyBytes, timeoutMs, maxResponseBytes } = params;
  let response: Response;
  try {
    response = await fetchImpl(url, {
      method,
      headers,
      ...(rawBodyBytes !== undefined ? { body: Buffer.from(rawBodyBytes) } : {}),
      credentials: "omit",
      redirect: "error",
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    throw new StackRequestError(
      "UPSTREAM_UNREACHABLE",
      error instanceof Error ? error.message : "Upstream request failed.",
    );
  }

  if (response.redirected || (response.status >= 300 && response.status < 400)) {
    await response.body?.cancel().catch(() => undefined);
    throw new StackRequestError(
      "UPSTREAM_REDIRECT_FORBIDDEN",
      `Upstream attempted HTTP redirect (status ${response.status}), which is forbidden.`,
      response.status,
    );
  }

  const contentLengthRaw = response.headers.get("content-length")?.trim();
  if (contentLengthRaw && /^\d+$/.test(contentLengthRaw)) {
    const declaredLen = Number(contentLengthRaw);
    if (declaredLen > maxResponseBytes) {
      await response.body?.cancel().catch(() => undefined);
      throw new StackRequestError(
        "UPSTREAM_RESPONSE_TOO_LARGE",
        `Upstream response declared Content-Length ${declaredLen} exceeding limit of ${maxResponseBytes} bytes.`,
        response.status,
      );
    }
  }

  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    if (response.body) {
      const reader = response.body.getReader();
      try {
        while (true) {
          const next = await reader.read();
          if (next.done) break;
          totalBytes += next.value.byteLength;
          if (totalBytes > maxResponseBytes) {
            await reader.cancel().catch(() => undefined);
            throw new StackRequestError(
              "UPSTREAM_RESPONSE_TOO_LARGE",
              `Upstream response exceeded maximum limit of ${maxResponseBytes} bytes.`,
              response.status,
            );
          }
          chunks.push(next.value);
        }
      } finally {
        reader.releaseLock();
      }
    } else {
      const buf = new Uint8Array(await response.arrayBuffer());
      if (buf.byteLength > maxResponseBytes) {
        throw new StackRequestError(
          "UPSTREAM_RESPONSE_TOO_LARGE",
          `Upstream response exceeded maximum limit of ${maxResponseBytes} bytes.`,
          response.status,
        );
      }
      chunks.push(buf);
    }
  } catch (error) {
    if (error instanceof StackRequestError) throw error;
    throw new StackRequestError(
      "UPSTREAM_UNREACHABLE",
      error instanceof Error ? error.message : "Failed reading upstream response stream.",
      response.status,
    );
  }

  const text = Buffer.concat(chunks).toString("utf8");
  let parsed: unknown = null;
  if (text.trim().length > 0) {
    try {
      parsed = JSON.parse(text) as unknown;
    } catch {
      throw new StackRequestError(
        "INVALID_UPSTREAM_JSON",
        `Upstream returned non-JSON response (HTTP ${response.status}).`,
        response.status,
      );
    }
    const safety = inspectObjectSafety(parsed, "upstream_response", {
      maxDepth: 64,
      maxValues: 200_000,
    });
    if (safety !== null) {
      throw new StackRequestError(
        "UNSAFE_UPSTREAM_JSON",
        `Upstream JSON failed safety check (${safety.kind}) at ${safety.path}.`,
        response.status,
      );
    }
  }
  return { status: response.status, headers: response.headers, body: parsed };
}

function unquoteEtag(raw: string | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const cleaned = trimmed
    .replace(/^W\//, "")
    .replace(/^"(.*)"$/, "$1")
    .trim();
  return cleaned.length > 0 ? cleaned : null;
}

function sanitizeUpstreamText(raw: string, fallback: string): string {
  const singleLine = raw.replace(/[\r\n\t]+/g, " ").trim();
  if (
    !singleLine ||
    hasControlChar(singleLine) ||
    hasLoneSurrogate(singleLine) ||
    scanStringForRawSecrets(singleLine) !== null
  ) {
    return fallback;
  }
  return singleLine.length > MAX_UPSTREAM_ERROR_LEN
    ? `${singleLine.slice(0, MAX_UPSTREAM_ERROR_LEN)}...`
    : singleLine;
}

function sanitizeUpstreamMessage(raw: string, status: number): string {
  return sanitizeUpstreamText(raw, `Upstream returned HTTP ${status} (message redacted).`);
}

function extractUpstreamErrorMessage(
  body: unknown,
  status: number,
): {
  readonly code: string;
  readonly message: string;
} {
  if (isPlainObject(body)) {
    const errObj = isPlainObject(body.error) ? body.error : null;
    const rawCode =
      (typeof body.code === "string" && body.code.trim()) ||
      (errObj && typeof errObj.code === "string" && errObj.code.trim()) ||
      (status === 409 || status === 412
        ? "CONFLICT"
        : status === 401 || status === 403
          ? "AUTH_DENIED"
          : status === 429
            ? "RATE_LIMITED"
            : `HTTP_${status}`);
    const code =
      /^[A-Za-z0-9_.-]{1,64}$/.test(rawCode) && scanStringForRawSecrets(rawCode) === null
        ? rawCode
        : `HTTP_${status}`;
    const rawMessage =
      (typeof body.message === "string" && body.message.trim()) ||
      (typeof body.error === "string" && body.error.trim()) ||
      (errObj && typeof errObj.message === "string" && errObj.message.trim()) ||
      `Upstream returned HTTP ${status}.`;
    return { code, message: sanitizeUpstreamMessage(rawMessage, status) };
  }
  return {
    code:
      status === 409 || status === 412
        ? "CONFLICT"
        : status === 429
          ? "RATE_LIMITED"
          : `HTTP_${status}`,
    message: `Upstream returned HTTP ${status}.`,
  };
}

function readNonNegSafeInt(a: unknown, b: unknown): number {
  if (typeof a === "number" && Number.isSafeInteger(a) && a >= 0) return a;
  if (typeof b === "number" && Number.isSafeInteger(b) && b >= 0) return b;
  return 0;
}

function normalizeSummary(raw: unknown): ConfigDiffSummary {
  if (!isPlainObject(raw)) {
    return { create: 0, update: 0, delete: 0, unchanged: 0 };
  }
  return {
    create: readNonNegSafeInt(raw.create, raw.creates),
    update: readNonNegSafeInt(raw.update, raw.updates),
    delete: readNonNegSafeInt(raw.delete, raw.deletes),
    unchanged: readNonNegSafeInt(raw.unchanged, raw.unchanged),
  };
}

function normalizeRisk(raw: unknown): {
  readonly level: ConfigRiskLevel;
  readonly reasons: readonly string[];
} {
  const validLevels = new Set<string>(["none", "low", "medium", "high"]);
  if (typeof raw === "string" && validLevels.has(raw)) {
    return { level: raw as ConfigRiskLevel, reasons: [] };
  }
  if (isPlainObject(raw) && typeof raw.level === "string" && validLevels.has(raw.level)) {
    const reasons = Array.isArray(raw.reasons)
      ? raw.reasons
          .filter((r): r is string => typeof r === "string")
          .map((r) => sanitizeUpstreamText(r, "Upstream risk reason redacted."))
      : [];
    return { level: raw.level as ConfigRiskLevel, reasons };
  }
  return { level: "low", reasons: [] };
}

function normalizeOperations(raw: unknown): StackDiffOperation[] {
  if (!Array.isArray(raw)) return [];
  const validActions = new Set<string>(["create", "update", "delete", "unchanged"]);
  const out: StackDiffOperation[] = [];
  for (const item of raw) {
    if (!isPlainObject(item)) continue;
    const action =
      typeof item.action === "string" && validActions.has(item.action)
        ? (item.action as ConfigDiffAction)
        : "update";
    const resource =
      (typeof item.resource === "string" && item.resource) ||
      (typeof item.resource_type === "string" && item.resource_type) ||
      (typeof item.section === "string" && item.section) ||
      "resource";
    const key =
      (typeof item.key === "string" && item.key) ||
      (typeof item.path === "string" && item.path) ||
      resource;
    out.push({
      action,
      resource,
      key,
      ...(typeof item.path === "string" ? { path: item.path } : {}),
    });
  }
  return out;
}

function normalizeValidationIssues(
  rawBody: unknown,
  appName: string,
): { readonly issues: StackIssue[]; readonly warnings: string[] } {
  const issues: StackIssue[] = [];
  const warnings: string[] = [];
  if (!isPlainObject(rawBody)) return { issues, warnings };

  const rawLists = [rawBody.issues, rawBody.errors];
  const seen = new Set<string>();
  for (const list of rawLists) {
    if (!Array.isArray(list)) continue;
    for (const entry of list) {
      if (isPlainObject(entry)) {
        const rawCode = typeof entry.code === "string" ? entry.code.trim() : "";
        const code =
          /^[A-Za-z0-9_.-]{1,64}$/.test(rawCode) && scanStringForRawSecrets(rawCode) === null
            ? rawCode
            : "VALIDATION_ERROR";
        const path = typeof entry.path === "string" ? sanitizeUpstreamText(entry.path, "$") : "$";
        const message =
          typeof entry.message === "string"
            ? sanitizeUpstreamText(entry.message, "Validation failed (message redacted).")
            : "Validation failed.";
        const dedupeKey = `${code}|${path}|${message}`;
        if (!seen.has(dedupeKey)) {
          seen.add(dedupeKey);
          issues.push({ code, app: appName, path, message });
        }
      } else if (typeof entry === "string") {
        const message = sanitizeUpstreamText(entry, "Validation failed (message redacted).");
        const dedupeKey = `VALIDATION_ERROR|$|${message}`;
        if (!seen.has(dedupeKey)) {
          seen.add(dedupeKey);
          issues.push({ code: "VALIDATION_ERROR", app: appName, path: "$", message });
        }
      }
    }
  }

  if (Array.isArray(rawBody.warnings)) {
    for (const w of rawBody.warnings) {
      if (typeof w === "string") {
        warnings.push(sanitizeUpstreamText(w, "Upstream warning redacted."));
      } else if (isPlainObject(w) && typeof w.message === "string") {
        warnings.push(sanitizeUpstreamText(w.message, "Upstream warning redacted."));
      }
    }
  }
  return { issues, warnings };
}

function computeLocalRevision(contentSha256: string): string {
  return `cfg_${contentSha256.slice(0, 16)}`;
}

/**
 * Shared effective-resource calculation for `local_file_v1` `diff` and `apply`.
 * When `prune` is false, managed top-level keys in `desiredRes` replace the section verbatim
 * while omitted top-level sections from `currentRes` are retained verbatim—guaranteeing exact
 * parity between `plan_hash`, written state, and post-apply zero-drift checks.
 */
function computeLocalEffectiveResources(
  currentRes: JsonObject,
  desiredRes: JsonObject,
  prune: boolean,
): JsonObject {
  const out: JsonObject = {};
  const allKeys = [
    ...new Set([
      ...Object.getOwnPropertyNames(currentRes),
      ...Object.getOwnPropertyNames(desiredRes),
    ]),
  ].toSorted(compareCodePoints);
  for (const key of allKeys) {
    if (Object.hasOwn(desiredRes, key)) {
      Object.defineProperty(out, key, {
        value: desiredRes[key],
        enumerable: true,
        writable: true,
        configurable: true,
      });
    } else if (!prune && Object.hasOwn(currentRes, key)) {
      Object.defineProperty(out, key, {
        value: currentRes[key],
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }
  return out;
}

function readLocalCurrentState(
  loaded: LoadedBrandStack,
  app: LoadedStackApp,
): { readonly envelope: ConfigEnvelope<JsonObject>; readonly revision: string } {
  if (!app.definition.current_state) {
    const empty = buildConfigEnvelope<JsonObject>({
      schema: app.definition.schema,
      resources: {},
    });
    return { envelope: empty, revision: computeLocalRevision(empty.content_sha256) };
  }
  const read = readConfinedJsonFile(loaded.stack_root, app.definition.current_state);
  if (!read.ok) {
    if (read.code === "FILE_NOT_FOUND") {
      const empty = buildConfigEnvelope<JsonObject>({
        schema: app.definition.schema,
        resources: {},
      });
      return { envelope: empty, revision: computeLocalRevision(empty.content_sha256) };
    }
    throw new StackRequestError(read.code, read.message);
  }
  const secretFindings = scanForRawSecrets(read.value, { basePath: app.definition.current_state });
  if (secretFindings.length > 0) {
    throw new StackRequestError(
      "RAW_SECRET_IN_LOCAL_STATE",
      `Local state file "${app.definition.current_state}" contains a forbidden raw secret.`,
    );
  }
  const verified = verifyConfigEnvelope<JsonObject>(read.value, {
    expectedSchema: app.definition.schema,
  });
  if (!verified.ok) {
    throw new StackRequestError(
      "INVALID_LOCAL_STATE",
      `Local state file "${app.definition.current_state}" is invalid: ${verified.message}`,
    );
  }
  if (!isPlainObject(verified.envelope.resources)) {
    throw new StackRequestError(
      "INVALID_LOCAL_STATE",
      `Local state file "${app.definition.current_state}" resources must be a plain JSON object.`,
    );
  }
  const envelope = buildConfigEnvelope<JsonObject>({
    schema: app.definition.schema,
    resources: verified.envelope.resources,
  });
  return { envelope, revision: computeLocalRevision(envelope.content_sha256) };
}

function diffLocalFileApp(
  loaded: LoadedBrandStack,
  app: LoadedStackApp,
  prune: boolean,
): StackAppDiffResult {
  try {
    const current = readLocalCurrentState(loaded, app);
    const currentRes = current.envelope.resources;
    const desiredRes = app.envelope.resources;
    const allKeys = [
      ...new Set([
        ...Object.getOwnPropertyNames(currentRes),
        ...Object.getOwnPropertyNames(desiredRes),
      ]),
    ].toSorted(compareCodePoints);
    const operations: StackDiffOperation[] = [];
    let create = 0;
    let update = 0;
    let del = 0;
    let unchanged = 0;

    for (const key of allKeys) {
      const inCurrent = Object.hasOwn(currentRes, key);
      const inDesired = Object.hasOwn(desiredRes, key);
      if (inDesired && !inCurrent) {
        create += 1;
        operations.push({ action: "create", resource: key, key, path: `resources.${key}` });
      } else if (inDesired && inCurrent) {
        const same =
          canonicalJsonStringify(currentRes[key]!) === canonicalJsonStringify(desiredRes[key]!);
        if (same) {
          unchanged += 1;
          operations.push({ action: "unchanged", resource: key, key, path: `resources.${key}` });
        } else {
          update += 1;
          operations.push({ action: "update", resource: key, key, path: `resources.${key}` });
        }
      } else if (inCurrent && !inDesired) {
        if (prune) {
          del += 1;
          operations.push({ action: "delete", resource: key, key, path: `resources.${key}` });
        } else {
          unchanged += 1;
          operations.push({ action: "unchanged", resource: key, key, path: `resources.${key}` });
        }
      }
    }

    const effectiveDesired = buildConfigEnvelope<JsonObject>({
      schema: app.definition.schema,
      resources: computeLocalEffectiveResources(currentRes, desiredRes, prune),
    });
    const planHash = `sha256:${sha256Hex(
      canonicalJsonStringify({
        base_revision: current.revision,
        desired_content_sha256: effectiveDesired.content_sha256,
        prune,
        operations,
      }),
    )}`;
    const hasChanges = create + update + del > 0;
    const riskLevel: ConfigRiskLevel =
      del > 0 ? "high" : update > 0 ? "medium" : create > 0 ? "low" : "none";
    return {
      app: app.name,
      schema: app.definition.schema,
      adapter: app.definition.adapter,
      ok: true,
      base_revision: current.revision,
      desired_content_sha256: app.envelope.content_sha256,
      plan_hash: planHash,
      has_changes: hasChanges,
      summary: { create, update, delete: del, unchanged },
      risk: {
        level: riskLevel,
        reasons: del > 0 ? ["Local config sections will be pruned."] : [],
      },
      operations,
      warnings: [],
    };
  } catch (error) {
    const reqErr =
      error instanceof StackRequestError
        ? error
        : new StackRequestError(
            "LOCAL_DIFF_FAILED",
            error instanceof Error ? error.message : "Local diff failed.",
          );
    return {
      app: app.name,
      schema: app.definition.schema,
      adapter: app.definition.adapter,
      ok: false,
      base_revision: null,
      desired_content_sha256: app.envelope.content_sha256,
      plan_hash: null,
      has_changes: false,
      summary: null,
      risk: null,
      operations: [],
      warnings: [],
      error: { code: reqErr.code, message: reqErr.message },
    };
  }
}

function defaultPathPrefix(adapter: StackAdapterKind): string {
  return adapter === "connect_rpc_v1" ? "/api/admin/connect/config" : "/v1/config";
}

function getRuntimeDeps(options: StackOperationOptions) {
  return {
    env: options.env ?? {},
    fetchImpl: options.fetch ?? globalThis.fetch,
    allowLoopback: options.allowLoopback === true,
    timeoutMs: options.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS,
    maxResponseBytes: options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES,
    now: options.now ?? (() => new Date()),
    randomNonce: options.randomNonce ?? (() => randomBytes(24).toString("base64url")),
  };
}

/**
 * Validates an entire brand stack offline (manifest, containment, overlays, raw-secret scanning,
 * canonical SHA-256 envelopes, cross-app checks, optional agent-pack verification, and optional
 * remote `/validate` round-trips).
 */
export async function validateBrandStack(
  options: StackValidateOptions,
): Promise<StackValidateReport> {
  const loaded = loadBrandStack(options);
  const crossChecks = evaluateStackCrossChecks(loaded);
  const deps = getRuntimeDeps(options);
  const appResults: StackAppValidateResult[] = [];
  const packVerifications: StackPackVerifyEntry[] = [];
  const extraIssues: StackIssue[] = [];

  for (const appName of loaded.app_order) {
    const app = loaded.apps[appName];
    if (!app) continue;

    let remoteChecked = false;
    const appIssues: StackIssue[] = [];
    const warnings: string[] = [];

    if (
      options.remote === true &&
      loaded.issues.length === 0 &&
      app.definition.adapter !== "local_file_v1"
    ) {
      try {
        const target = app.definition.target!;
        const baseUrl = resolveAppBaseUrl(appName, target, deps.env, deps.allowLoopback);
        const prefix = target.path_prefix ?? defaultPathPrefix(app.definition.adapter);
        const pathname =
          app.definition.adapter === "connect_rpc_v1" ? prefix : `${prefix}/validate`;
        const payloadObj =
          app.definition.adapter === "connect_rpc_v1"
            ? { action: "validate", config: app.envelope }
            : { config: app.envelope };
        const rawBodyBytes = Buffer.from(JSON.stringify(payloadObj), "utf8");
        const authHeaders = buildAuthHeaders({
          appName,
          target,
          method: "POST",
          pathnameAndQuery: pathname,
          rawBodyBytes,
          env: deps.env,
          now: deps.now,
          randomNonce: deps.randomNonce,
        });
        const reply = await sendBoundedJsonRequest({
          fetchImpl: deps.fetchImpl,
          url: `${baseUrl}${pathname}`,
          method: "POST",
          headers: { "content-type": "application/json", ...authHeaders },
          rawBodyBytes,
          timeoutMs: deps.timeoutMs,
          maxResponseBytes: deps.maxResponseBytes,
        });
        remoteChecked = true;
        if (reply.status !== 200 && reply.status !== 422) {
          const err = extractUpstreamErrorMessage(reply.body, reply.status);
          appIssues.push({
            code: err.code,
            app: appName,
            path: pathname,
            message: err.message,
            status: reply.status,
          });
        } else if (!isPlainObject(reply.body)) {
          appIssues.push({
            code: "INVALID_VALIDATE_RESPONSE",
            app: appName,
            path: pathname,
            message: `Remote validator returned non-object response (HTTP ${reply.status}).`,
            status: reply.status,
          });
        } else {
          const normalized = normalizeValidationIssues(reply.body, appName);
          appIssues.push(...normalized.issues);
          warnings.push(...normalized.warnings);
          if (reply.status === 422) {
            if (normalized.issues.length === 0) {
              const err = extractUpstreamErrorMessage(reply.body, 422);
              appIssues.push({
                code: err.code === "HTTP_422" ? "REMOTE_VALIDATION_FAILED" : err.code,
                app: appName,
                path: pathname,
                message: err.message,
                status: 422,
              });
            }
          } else if (reply.body.ok === false || reply.body.valid !== true) {
            if (normalized.issues.length === 0) {
              appIssues.push({
                code:
                  reply.body.valid === false
                    ? "REMOTE_VALIDATION_FAILED"
                    : "INVALID_VALIDATE_RESPONSE",
                app: appName,
                path: pathname,
                message:
                  reply.body.valid === false
                    ? "Remote validator reported valid: false."
                    : "Remote validator returned HTTP 200 without valid: true.",
              });
            }
          }
        }
      } catch (error) {
        const reqErr =
          error instanceof StackRequestError
            ? error
            : new StackRequestError(
                "REMOTE_VALIDATE_ERROR",
                error instanceof Error ? error.message : "Remote validation failed.",
              );
        appIssues.push({
          code: reqErr.code,
          app: appName,
          path: `apps.${appName}`,
          message: reqErr.message,
          ...(reqErr.status !== undefined ? { status: reqErr.status } : {}),
        });
      }
    }

    if (options.verifyPacks === true && app.definition.agent_pack) {
      const confined = resolveConfinedPackDir(loaded.stack_root, app.definition.agent_pack);
      if (!confined.ok) {
        extraIssues.push({
          code: confined.code,
          app: appName,
          path: app.definition.agent_pack,
          message: confined.message,
        });
      } else {
        const verifyRes = verifyAgentPackManifest(confined.packDir, {
          compat: "estate-v1",
          expectedConfigSchema: app.definition.schema,
          scanForSecrets: true,
        });
        packVerifications.push({ app: appName, pack_dir: confined.packDir, result: verifyRes });
      }
    }

    appResults.push({
      app: appName,
      schema: app.definition.schema,
      adapter: app.definition.adapter,
      ok: appIssues.length === 0,
      content_sha256: app.envelope.content_sha256,
      issues: appIssues,
      warnings,
      remote_checked: remoteChecked,
    });
  }

  const allIssues = [...loaded.issues, ...extraIssues];
  const ok =
    allIssues.length === 0 &&
    appResults.every((a) => a.ok) &&
    crossChecks.every((c) => c.ok) &&
    packVerifications.every((p) => p.result.ok);

  return {
    ok,
    schema: STACK_MANIFEST_SCHEMA_ID,
    brand: loaded.manifest.brand,
    environment: loaded.environment,
    apps: appResults,
    cross_checks: crossChecks,
    pack_verifications: packVerifications,
    issues: allIssues,
  };
}

/**
 * Verifies every declared `agent_pack` directory across the brand stack using strict
 * `O_NOFOLLOW` checksum verification in `estate-v1` compatibility mode.
 */
export function verifyBrandStackPacks(options: {
  readonly stackPath: string;
  readonly onlyApps?: readonly string[];
}): StackPackVerifyReport {
  const loaded = loadBrandStack(options);
  const packs: StackPackVerifyEntry[] = [];
  const issues: StackIssue[] = [...loaded.issues];

  for (const appName of loaded.app_order) {
    const def = loaded.manifest.apps[appName];
    if (!def?.agent_pack) continue;
    const confined = resolveConfinedPackDir(loaded.stack_root, def.agent_pack);
    if (!confined.ok) {
      issues.push({
        code: confined.code,
        app: appName,
        path: def.agent_pack,
        message: confined.message,
      });
      continue;
    }
    const result = verifyAgentPackManifest(confined.packDir, {
      compat: "estate-v1",
      expectedConfigSchema: def.schema,
      scanForSecrets: true,
    });
    packs.push({ app: appName, pack_dir: confined.packDir, result });
  }

  return {
    ok: issues.length === 0 && packs.every((p) => p.result.ok),
    schema: STACK_MANIFEST_SCHEMA_ID,
    brand: loaded.manifest.brand,
    packs,
    issues,
  };
}

/**
 * Exports live configuration from every configured app in the stack, normalizes heterogeneous
 * export wrappers into canonical `archway.<app>.config.v1` envelopes, and optionally writes them
 * atomically into `outDir`.
 */
export async function exportBrandStack(options: StackExportOptions): Promise<StackExportReport> {
  const loaded = loadBrandStack(options);
  const deps = getRuntimeDeps(options);
  const appResults: StackAppExportResult[] = [];
  const issues: StackIssue[] = [...loaded.issues];

  if (issues.length > 0) {
    return {
      ok: false,
      schema: STACK_MANIFEST_SCHEMA_ID,
      brand: loaded.manifest.brand,
      environment: loaded.environment,
      apps: [],
      issues,
    };
  }

  for (const appName of loaded.app_order) {
    const app = loaded.apps[appName]!;
    if (app.definition.adapter === "local_file_v1") {
      try {
        const current = readLocalCurrentState(loaded, app);
        let writtenPath: string | null = null;
        if (options.outDir) {
          writtenPath = writeConfinedJsonFileAtomic(
            options.outDir,
            app.definition.config,
            current.envelope,
          );
        }
        appResults.push({
          app: appName,
          schema: app.definition.schema,
          adapter: app.definition.adapter,
          ok: true,
          revision: current.revision,
          content_sha256: current.envelope.content_sha256,
          config: current.envelope,
          written_path: writtenPath,
        });
      } catch (error) {
        const reqErr =
          error instanceof StackRequestError
            ? error
            : new StackRequestError(
                "EXPORT_FAILED",
                error instanceof Error ? error.message : "Local export failed.",
              );
        appResults.push({
          app: appName,
          schema: app.definition.schema,
          adapter: app.definition.adapter,
          ok: false,
          revision: null,
          content_sha256: null,
          config: null,
          written_path: null,
          error: { code: reqErr.code, message: reqErr.message },
        });
      }
      continue;
    }

    try {
      const target = app.definition.target!;
      const baseUrl = resolveAppBaseUrl(appName, target, deps.env, deps.allowLoopback);
      const prefix = target.path_prefix ?? defaultPathPrefix(app.definition.adapter);
      const pathname = app.definition.adapter === "connect_rpc_v1" ? prefix : `${prefix}/export`;
      const authHeaders = buildAuthHeaders({
        appName,
        target,
        method: "GET",
        pathnameAndQuery: pathname,
        rawBodyBytes: new Uint8Array(0),
        env: deps.env,
        now: deps.now,
        randomNonce: deps.randomNonce,
      });
      const reply = await sendBoundedJsonRequest({
        fetchImpl: deps.fetchImpl,
        url: `${baseUrl}${pathname}`,
        method: "GET",
        headers: authHeaders,
        timeoutMs: deps.timeoutMs,
        maxResponseBytes: deps.maxResponseBytes,
      });
      if (reply.status !== 200 || !isPlainObject(reply.body)) {
        const err = extractUpstreamErrorMessage(reply.body, reply.status);
        appResults.push({
          app: appName,
          schema: app.definition.schema,
          adapter: app.definition.adapter,
          ok: false,
          revision: null,
          content_sha256: null,
          config: null,
          written_path: null,
          error: { code: err.code, status: reply.status, message: err.message },
        });
        continue;
      }

      const rawDoc = isPlainObject(reply.body.config)
        ? reply.body.config
        : isPlainObject(reply.body.resources)
          ? {
              schema: reply.body.schema,
              schema_version: reply.body.schema_version,
              ...(typeof reply.body.content_sha256 === "string"
                ? { content_sha256: reply.body.content_sha256 }
                : {}),
              resources: reply.body.resources,
            }
          : null;

      if (!rawDoc) {
        appResults.push({
          app: appName,
          schema: app.definition.schema,
          adapter: app.definition.adapter,
          ok: false,
          revision: null,
          content_sha256: null,
          config: null,
          written_path: null,
          error: { code: "INVALID_EXPORT_RESPONSE", message: "Export response missing config." },
        });
        continue;
      }

      const secretFindings = scanForRawSecrets(rawDoc, { basePath: `${appName}.export` });
      if (secretFindings.length > 0) {
        appResults.push({
          app: appName,
          schema: app.definition.schema,
          adapter: app.definition.adapter,
          ok: false,
          revision: null,
          content_sha256: null,
          config: null,
          written_path: null,
          error: {
            code: "RAW_SECRET_IN_EXPORT",
            message: `Exported config for "${appName}" contained a forbidden raw secret.`,
          },
        });
        continue;
      }

      const verified = verifyConfigEnvelope<JsonObject>(rawDoc, {
        expectedSchema: app.definition.schema,
      });
      if (!verified.ok) {
        appResults.push({
          app: appName,
          schema: app.definition.schema,
          adapter: app.definition.adapter,
          ok: false,
          revision: null,
          content_sha256: null,
          config: null,
          written_path: null,
          error: {
            code: "INVALID_EXPORT_ENVELOPE",
            message: verified.message,
          },
        });
        continue;
      }
      if (!isPlainObject(verified.envelope.resources)) {
        appResults.push({
          app: appName,
          schema: app.definition.schema,
          adapter: app.definition.adapter,
          ok: false,
          revision: null,
          content_sha256: null,
          config: null,
          written_path: null,
          error: {
            code: "INVALID_EXPORT_ENVELOPE",
            message: `Exported resources for "${appName}" must be a plain JSON object.`,
          },
        });
        continue;
      }

      const normalizedEnvelope = buildConfigEnvelope<JsonObject>({
        schema: app.definition.schema,
        resources: verified.envelope.resources,
      });
      const revision =
        (typeof reply.body.revision === "string" && reply.body.revision.trim()) ||
        unquoteEtag(reply.headers.get("etag")) ||
        `sha256:${normalizedEnvelope.content_sha256}`;

      let writtenPath: string | null = null;
      if (options.outDir) {
        writtenPath = writeConfinedJsonFileAtomic(
          options.outDir,
          app.definition.config,
          normalizedEnvelope,
        );
      }

      appResults.push({
        app: appName,
        schema: app.definition.schema,
        adapter: app.definition.adapter,
        ok: true,
        revision,
        content_sha256: normalizedEnvelope.content_sha256,
        config: normalizedEnvelope,
        written_path: writtenPath,
      });
    } catch (error) {
      const reqErr =
        error instanceof StackRequestError
          ? error
          : new StackRequestError(
              "EXPORT_FAILED",
              error instanceof Error ? error.message : "Export failed.",
            );
      appResults.push({
        app: appName,
        schema: app.definition.schema,
        adapter: app.definition.adapter,
        ok: false,
        revision: null,
        content_sha256: null,
        config: null,
        written_path: null,
        error: {
          code: reqErr.code,
          ...(reqErr.status !== undefined ? { status: reqErr.status } : {}),
          message: reqErr.message,
        },
      });
    }
  }

  return {
    ok: appResults.every((a) => a.ok),
    schema: STACK_MANIFEST_SCHEMA_ID,
    brand: loaded.manifest.brand,
    environment: loaded.environment,
    apps: appResults,
    issues,
  };
}

function computeStackPlanHash(params: {
  readonly brand: string;
  readonly environment: string | null;
  readonly prune: boolean;
  readonly applyOrder: readonly string[];
  readonly appDiffs: readonly StackAppDiffResult[];
}): string {
  const entries = [...params.appDiffs]
    .toSorted((a, b) => compareCodePoints(a.app, b.app))
    .map((d) => ({
      app: d.app,
      schema: d.schema,
      base_revision: d.base_revision,
      desired_content_sha256: d.desired_content_sha256,
      plan_hash: d.plan_hash,
      has_changes: d.has_changes,
    }));
  const canonical = canonicalJsonStringify({
    schema: STACK_MANIFEST_SCHEMA_ID,
    schema_version: CONFIG_SCHEMA_VERSION,
    brand: params.brand,
    environment: params.environment,
    prune: params.prune,
    apply_order: [...params.applyOrder],
    apps: entries,
  });
  return `sha256:${sha256Hex(canonical)}`;
}

async function diffLoadedStack(
  loaded: LoadedBrandStack,
  options: StackDiffOptions,
): Promise<StackDiffReport> {
  const prune = options.prune === true;
  const crossChecks = evaluateStackCrossChecks(loaded);
  const deps = getRuntimeDeps(options);

  if (loaded.issues.length > 0) {
    return {
      ok: false,
      schema: STACK_MANIFEST_SCHEMA_ID,
      brand: loaded.manifest.brand,
      environment: loaded.environment,
      prune,
      has_changes: false,
      stack_plan_hash: null,
      apps: [],
      cross_checks: crossChecks,
      issues: loaded.issues,
    };
  }

  const appDiffs: StackAppDiffResult[] = [];
  for (const appName of loaded.app_order) {
    const app = loaded.apps[appName]!;
    if (app.definition.adapter === "local_file_v1") {
      appDiffs.push(diffLocalFileApp(loaded, app, prune));
      continue;
    }

    try {
      const target = app.definition.target!;
      const baseUrl = resolveAppBaseUrl(appName, target, deps.env, deps.allowLoopback);
      const prefix = target.path_prefix ?? defaultPathPrefix(app.definition.adapter);
      const pathname = app.definition.adapter === "connect_rpc_v1" ? prefix : `${prefix}/diff`;
      const payloadObj =
        app.definition.adapter === "connect_rpc_v1"
          ? { action: "diff", config: app.envelope, prune }
          : { config: app.envelope, prune };
      const rawBodyBytes = Buffer.from(JSON.stringify(payloadObj), "utf8");
      const authHeaders = buildAuthHeaders({
        appName,
        target,
        method: "POST",
        pathnameAndQuery: pathname,
        rawBodyBytes,
        env: deps.env,
        now: deps.now,
        randomNonce: deps.randomNonce,
      });
      const reply = await sendBoundedJsonRequest({
        fetchImpl: deps.fetchImpl,
        url: `${baseUrl}${pathname}`,
        method: "POST",
        headers: { "content-type": "application/json", ...authHeaders },
        rawBodyBytes,
        timeoutMs: deps.timeoutMs,
        maxResponseBytes: deps.maxResponseBytes,
      });

      if (reply.status !== 200 || !isPlainObject(reply.body)) {
        const err = extractUpstreamErrorMessage(reply.body, reply.status);
        appDiffs.push({
          app: appName,
          schema: app.definition.schema,
          adapter: app.definition.adapter,
          ok: false,
          base_revision: null,
          desired_content_sha256: app.envelope.content_sha256,
          plan_hash: null,
          has_changes: false,
          summary: null,
          risk: null,
          operations: [],
          warnings: [],
          error: { code: err.code, status: reply.status, message: err.message },
        });
        continue;
      }

      const planObj = isPlainObject(reply.body.plan) ? reply.body.plan : reply.body;
      const baseRevision =
        (typeof planObj.base_revision === "string" && planObj.base_revision.trim()) ||
        (typeof planObj.current_revision === "string" && planObj.current_revision.trim()) ||
        null;
      const planHash =
        typeof planObj.plan_hash === "string" && PLAN_HASH_PATTERN.test(planObj.plan_hash)
          ? planObj.plan_hash
          : null;

      if (!baseRevision || !planHash) {
        appDiffs.push({
          app: appName,
          schema: app.definition.schema,
          adapter: app.definition.adapter,
          ok: false,
          base_revision: baseRevision,
          desired_content_sha256: app.envelope.content_sha256,
          plan_hash: planHash,
          has_changes: false,
          summary: null,
          risk: null,
          operations: [],
          warnings: [],
          error: {
            code: "INVALID_DIFF_RESPONSE",
            message: `Diff response for "${appName}" missing valid base_revision or plan_hash.`,
          },
        });
        continue;
      }

      const summary = normalizeSummary(planObj.summary);
      const risk = normalizeRisk(planObj.risk);
      const operations = normalizeOperations(planObj.operations ?? planObj.changes);
      const hasChanges =
        typeof planObj.has_changes === "boolean"
          ? planObj.has_changes
          : summary.create + summary.update + summary.delete > 0;
      const warnings = Array.isArray(planObj.warnings)
        ? planObj.warnings
            .map((w) =>
              typeof w === "string"
                ? sanitizeUpstreamText(w, "Upstream warning redacted.")
                : isPlainObject(w) && typeof w.message === "string"
                  ? sanitizeUpstreamText(w.message, "Upstream warning redacted.")
                  : null,
            )
            .filter((w): w is string => w !== null)
        : [];

      appDiffs.push({
        app: appName,
        schema: app.definition.schema,
        adapter: app.definition.adapter,
        ok: true,
        base_revision: baseRevision,
        desired_content_sha256: app.envelope.content_sha256,
        plan_hash: planHash,
        has_changes: hasChanges,
        summary,
        risk,
        operations,
        warnings,
      });
    } catch (error) {
      const reqErr =
        error instanceof StackRequestError
          ? error
          : new StackRequestError(
              "DIFF_FAILED",
              error instanceof Error ? error.message : "Diff failed.",
            );
      appDiffs.push({
        app: appName,
        schema: app.definition.schema,
        adapter: app.definition.adapter,
        ok: false,
        base_revision: null,
        desired_content_sha256: app.envelope.content_sha256,
        plan_hash: null,
        has_changes: false,
        summary: null,
        risk: null,
        operations: [],
        warnings: [],
        error: {
          code: reqErr.code,
          ...(reqErr.status !== undefined ? { status: reqErr.status } : {}),
          message: reqErr.message,
        },
      });
    }
  }

  const allAppsOk = appDiffs.every((d) => d.ok);
  const allChecksOk = crossChecks.every((c) => c.ok);
  const stackPlanHash =
    allAppsOk && allChecksOk
      ? computeStackPlanHash({
          brand: loaded.manifest.brand,
          environment: loaded.environment,
          prune,
          applyOrder: loaded.app_order,
          appDiffs,
        })
      : null;

  return {
    ok: allAppsOk && allChecksOk,
    schema: STACK_MANIFEST_SCHEMA_ID,
    brand: loaded.manifest.brand,
    environment: loaded.environment,
    prune,
    has_changes: appDiffs.some((d) => d.has_changes),
    stack_plan_hash: stackPlanHash,
    apps: appDiffs,
    cross_checks: crossChecks,
    issues: loaded.issues,
  };
}

/**
 * Computes a normalized multi-app diff across the entire brand stack and emits a deterministic
 * `stack_plan_hash` binding `apply_order` and every app's `base_revision`, desired SHA-256, and
 * server `plan_hash`.
 */
export async function diffBrandStack(options: StackDiffOptions): Promise<StackDiffReport> {
  const loaded = loadBrandStack(options);
  return diffLoadedStack(loaded, options);
}

function constantTimeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  return bufA.length === bufB.length && timingSafeEqual(bufA, bufB);
}

/**
 * Dry-run previews (default) or live-applies a multi-app brand stack with fail-stop ordering,
 * cross-check preflight enforcement, `stack_plan_hash` fencing, per-app derived idempotency keys
 * (`<key>:<app>`), and collected rollback snapshots.
 */
export async function applyBrandStack(options: StackApplyOptions): Promise<StackApplyReport> {
  const dryRun = options.dryRun !== false;
  const prune = options.prune === true;
  const loaded = loadBrandStack(options);
  const preflight = await diffLoadedStack(loaded, options);
  const deps = getRuntimeDeps(options);
  const issues: StackIssue[] = [...preflight.issues];

  const baseEmptyReport = (
    extraIssues: readonly StackIssue[],
    apps: readonly StackAppApplyResult[] = [],
  ): StackApplyReport => ({
    ok: false,
    schema: STACK_MANIFEST_SCHEMA_ID,
    brand: loaded.manifest.brand,
    environment: loaded.environment,
    dry_run: dryRun,
    prune,
    applied: false,
    stack_plan_hash: preflight.stack_plan_hash,
    idempotency_key: options.idempotencyKey ?? null,
    applied_apps: [],
    unchanged_apps: [],
    failed_app: null,
    skipped_apps: [],
    apps,
    rollback_snapshots: {},
    cross_checks: preflight.cross_checks,
    issues: [...issues, ...extraIssues],
  });

  if (!preflight.ok || !preflight.stack_plan_hash) {
    const failedChecks = preflight.cross_checks
      .filter((c) => !c.ok)
      .map((c): StackIssue => ({
        code: "CROSS_CHECK_FAILED",
        app: null,
        path: `cross_checks.${c.id}`,
        message: c.message,
      }));
    const failedDiffs = preflight.apps
      .filter((d) => !d.ok)
      .map((d): StackIssue => ({
        code: d.error?.code ?? "DIFF_FAILED",
        app: d.app,
        path: `apps.${d.app}`,
        message: d.error?.message ?? "Preflight diff failed.",
        ...(d.error?.status !== undefined ? { status: d.error.status } : {}),
      }));
    return baseEmptyReport([...failedChecks, ...failedDiffs]);
  }

  if (dryRun) {
    const dryResults: StackAppApplyResult[] = preflight.apps.map((d) => ({
      app: d.app,
      schema: d.schema,
      adapter: d.adapter,
      status: d.has_changes ? "dry_run" : "unchanged",
      applied: false,
      dry_run: true,
      idempotent_replay: false,
      idempotency_key: null,
      before_revision: d.base_revision,
      after_revision: d.base_revision,
      plan_hash: d.plan_hash,
      rollback_snapshot: null,
    }));
    return {
      ok: true,
      schema: STACK_MANIFEST_SCHEMA_ID,
      brand: loaded.manifest.brand,
      environment: loaded.environment,
      dry_run: true,
      prune,
      applied: false,
      stack_plan_hash: preflight.stack_plan_hash,
      idempotency_key: null,
      applied_apps: [],
      unchanged_apps: dryResults.filter((r) => r.status === "unchanged").map((r) => r.app),
      failed_app: null,
      skipped_apps: [],
      apps: dryResults,
      rollback_snapshots: {},
      cross_checks: preflight.cross_checks,
      issues: [],
    };
  }

  // Live apply safety gates (all checked BEFORE any app is mutated)
  const gateIssues: StackIssue[] = [];
  if (options.confirm !== true) {
    gateIssues.push({
      code: "CONFIRMATION_REQUIRED",
      app: null,
      path: "confirm",
      message: "Live multi-app apply requires explicit confirm: true.",
    });
  }
  if (options.allowMutations !== true) {
    gateIssues.push({
      code: "MUTATIONS_DISABLED",
      app: null,
      path: "allowMutations",
      message:
        "Live multi-app apply is disabled; set ARCHWAY_STACK_ALLOW_MUTATIONS=1 after reviewing diff.",
    });
  }
  if (
    typeof options.expectedStackPlanHash !== "string" ||
    !PLAN_HASH_PATTERN.test(options.expectedStackPlanHash)
  ) {
    gateIssues.push({
      code: "STACK_PLAN_HASH_REQUIRED",
      app: null,
      path: "expectedStackPlanHash",
      message: "Live multi-app apply requires a valid --stack-plan-hash from diff.",
    });
  } else if (!constantTimeStringEqual(options.expectedStackPlanHash, preflight.stack_plan_hash)) {
    gateIssues.push({
      code: "STACK_PLAN_HASH_CONFLICT",
      app: null,
      path: "expectedStackPlanHash",
      message: `Stack plan hash mismatch: expected ${options.expectedStackPlanHash}, fresh preflight computed ${preflight.stack_plan_hash}. Re-run diff and review changes.`,
    });
  }
  if (
    typeof options.idempotencyKey !== "string" ||
    !IDEMPOTENCY_KEY_PATTERN.test(options.idempotencyKey)
  ) {
    gateIssues.push({
      code: "IDEMPOTENCY_KEY_REQUIRED",
      app: null,
      path: "idempotencyKey",
      message:
        "Live multi-app apply requires an idempotencyKey matching /^[A-Za-z0-9._:-]{8,96}$/.",
    });
  } else if (scanStringForRawSecrets(options.idempotencyKey) !== null) {
    gateIssues.push({
      code: "RAW_SECRET_IN_IDEMPOTENCY_KEY",
      app: null,
      path: "idempotencyKey",
      message: "idempotencyKey must not resemble a secret or credential.",
    });
  } else {
    for (const appDiff of preflight.apps) {
      if (!appDiff.has_changes) continue;
      const derivedLen = options.idempotencyKey.length + 1 + appDiff.app.length;
      if (derivedLen > MAX_APP_IDEMPOTENCY_KEY_LEN) {
        gateIssues.push({
          code: "IDEMPOTENCY_KEY_TOO_LONG",
          app: appDiff.app,
          path: "idempotencyKey",
          message: `Derived per-app idempotency key for "${appDiff.app}" exceeds ${MAX_APP_IDEMPOTENCY_KEY_LEN} characters.`,
        });
      }
    }
  }
  for (const appDiff of preflight.apps) {
    if (!appDiff.has_changes) continue;
    const app = loaded.apps[appDiff.app]!;
    if (app.definition.adapter === "local_file_v1" && !app.definition.current_state) {
      gateIssues.push({
        code: "LOCAL_STATE_PATH_REQUIRED",
        app: appDiff.app,
        path: `apps.${appDiff.app}.current_state`,
        message: `Local app "${appDiff.app}" has pending changes and requires current_state path to apply.`,
      });
    }
  }

  if (gateIssues.length > 0) {
    return baseEmptyReport(gateIssues);
  }

  const rootIdempotencyKey = options.idempotencyKey!;
  const results: StackAppApplyResult[] = [];
  const appliedApps: string[] = [];
  const unchangedApps: string[] = [];
  const skippedApps: string[] = [];
  const rollbackSnapshots: Record<string, unknown> = {};
  let failedApp: string | null = null;

  for (const appDiff of preflight.apps) {
    const appName = appDiff.app;
    const app = loaded.apps[appName]!;

    if (failedApp !== null) {
      skippedApps.push(appName);
      results.push({
        app: appName,
        schema: app.definition.schema,
        adapter: app.definition.adapter,
        status: "skipped",
        applied: false,
        dry_run: false,
        idempotent_replay: false,
        idempotency_key: null,
        before_revision: appDiff.base_revision,
        after_revision: appDiff.base_revision,
        plan_hash: appDiff.plan_hash,
        rollback_snapshot: null,
      });
      continue;
    }

    if (!appDiff.has_changes) {
      unchangedApps.push(appName);
      results.push({
        app: appName,
        schema: app.definition.schema,
        adapter: app.definition.adapter,
        status: "unchanged",
        applied: false,
        dry_run: false,
        idempotent_replay: false,
        idempotency_key: null,
        before_revision: appDiff.base_revision,
        after_revision: appDiff.base_revision,
        plan_hash: appDiff.plan_hash,
        rollback_snapshot: null,
      });
      continue;
    }

    const appIdempotencyKey = `${rootIdempotencyKey}:${appName}`;

    if (app.definition.adapter === "local_file_v1") {
      try {
        const current = readLocalCurrentState(loaded, app);
        if (current.revision !== appDiff.base_revision) {
          failedApp = appName;
          results.push({
            app: appName,
            schema: app.definition.schema,
            adapter: app.definition.adapter,
            status: "failed",
            applied: false,
            dry_run: false,
            idempotent_replay: false,
            idempotency_key: appIdempotencyKey,
            before_revision: current.revision,
            after_revision: current.revision,
            plan_hash: appDiff.plan_hash,
            rollback_snapshot: null,
            error: {
              code: "CONFLICT",
              status: 409,
              message: `Local state revision changed concurrently (expected ${appDiff.base_revision}, found ${current.revision}).`,
            },
          });
          continue;
        }
        const effectiveResources = computeLocalEffectiveResources(
          current.envelope.resources,
          app.envelope.resources,
          prune,
        );
        const nextEnvelope = buildConfigEnvelope<JsonObject>({
          schema: app.definition.schema,
          resources: effectiveResources,
        });
        writeConfinedJsonFileAtomic(loaded.stack_root, app.definition.current_state!, nextEnvelope);
        const afterRevision = computeLocalRevision(nextEnvelope.content_sha256);
        appliedApps.push(appName);
        Object.defineProperty(rollbackSnapshots, appName, {
          value: current.envelope,
          enumerable: true,
          writable: true,
          configurable: true,
        });
        results.push({
          app: appName,
          schema: app.definition.schema,
          adapter: app.definition.adapter,
          status: "applied",
          applied: true,
          dry_run: false,
          idempotent_replay: false,
          idempotency_key: appIdempotencyKey,
          before_revision: current.revision,
          after_revision: afterRevision,
          plan_hash: appDiff.plan_hash,
          rollback_snapshot: current.envelope,
        });
      } catch (error) {
        failedApp = appName;
        results.push({
          app: appName,
          schema: app.definition.schema,
          adapter: app.definition.adapter,
          status: "failed",
          applied: false,
          dry_run: false,
          idempotent_replay: false,
          idempotency_key: appIdempotencyKey,
          before_revision: appDiff.base_revision,
          after_revision: appDiff.base_revision,
          plan_hash: appDiff.plan_hash,
          rollback_snapshot: null,
          error: {
            code: error instanceof StackRequestError ? error.code : "LOCAL_APPLY_FAILED",
            message: error instanceof Error ? error.message : "Local apply failed.",
          },
        });
      }
      continue;
    }

    try {
      const target = app.definition.target!;
      const baseUrl = resolveAppBaseUrl(appName, target, deps.env, deps.allowLoopback);
      const prefix = target.path_prefix ?? defaultPathPrefix(app.definition.adapter);
      const pathname = app.definition.adapter === "connect_rpc_v1" ? prefix : `${prefix}/apply`;
      const payloadObj =
        app.definition.adapter === "connect_rpc_v1"
          ? {
              action: "apply",
              config: app.envelope,
              dryRun: false,
              prune,
              expectedRevision: appDiff.base_revision,
              planHash: appDiff.plan_hash,
              idempotencyKey: appIdempotencyKey,
            }
          : {
              config: app.envelope,
              dry_run: false,
              prune,
              expected_revision: appDiff.base_revision,
              plan_hash: appDiff.plan_hash,
            };
      const rawBodyBytes = Buffer.from(JSON.stringify(payloadObj), "utf8");
      const authHeaders = buildAuthHeaders({
        appName,
        target,
        method: "POST",
        pathnameAndQuery: pathname,
        rawBodyBytes,
        env: deps.env,
        now: deps.now,
        randomNonce: deps.randomNonce,
      });
      const requestHeaders: Record<string, string> = {
        "content-type": "application/json",
        ...authHeaders,
        ...(app.definition.adapter === "rest_v1" ? { "idempotency-key": appIdempotencyKey } : {}),
      };
      const reply = await sendBoundedJsonRequest({
        fetchImpl: deps.fetchImpl,
        url: `${baseUrl}${pathname}`,
        method: "POST",
        headers: requestHeaders,
        rawBodyBytes,
        timeoutMs: deps.timeoutMs,
        maxResponseBytes: deps.maxResponseBytes,
      });

      if (reply.status !== 200 || !isPlainObject(reply.body)) {
        const err = extractUpstreamErrorMessage(reply.body, reply.status);
        failedApp = appName;
        results.push({
          app: appName,
          schema: app.definition.schema,
          adapter: app.definition.adapter,
          status: "failed",
          applied: false,
          dry_run: false,
          idempotent_replay: false,
          idempotency_key: appIdempotencyKey,
          before_revision: appDiff.base_revision,
          after_revision: appDiff.base_revision,
          plan_hash: appDiff.plan_hash,
          rollback_snapshot: null,
          error: { code: err.code, status: reply.status, message: err.message },
        });
        continue;
      }

      const receipt = isPlainObject(reply.body.receipt) ? reply.body.receipt : reply.body;
      const replayed =
        receipt.idempotent_replay === true || reply.headers.get("x-idempotent-replayed") === "true";
      const beforeRev =
        (typeof receipt.before_revision === "string" && receipt.before_revision) ||
        (typeof receipt.previous_revision === "string" && receipt.previous_revision) ||
        appDiff.base_revision;
      const afterRev =
        (typeof receipt.after_revision === "string" && receipt.after_revision) ||
        (typeof receipt.revision === "string" && receipt.revision) ||
        unquoteEtag(reply.headers.get("etag")) ||
        beforeRev;
      let rollback: unknown = Object.hasOwn(receipt, "rollback_snapshot")
        ? receipt.rollback_snapshot
        : null;
      if (rollback !== null && rollback !== undefined) {
        const hasRawSecret =
          (typeof rollback === "string" && scanStringForRawSecrets(rollback) !== null) ||
          (typeof rollback === "object" &&
            scanForRawSecrets(rollback, { basePath: `${appName}.rollback_snapshot` }).length > 0);
        if (hasRawSecret) {
          rollback = { redacted: true, reason: "RAW_SECRET_IN_ROLLBACK_SNAPSHOT" };
        }
      }
      const receiptDryRun = receipt.dry_run !== undefined && receipt.dry_run !== false;
      const bodyRejected = reply.body.ok === false || receipt.ok === false;
      const applied = !bodyRejected && receipt.applied === true && !receiptDryRun;

      if (!applied) {
        failedApp = appName;
        results.push({
          app: appName,
          schema: app.definition.schema,
          adapter: app.definition.adapter,
          status: "failed",
          applied: false,
          dry_run: false,
          idempotent_replay: replayed,
          idempotency_key: appIdempotencyKey,
          before_revision: beforeRev,
          after_revision: afterRev,
          plan_hash: appDiff.plan_hash,
          rollback_snapshot: rollback,
          error: {
            code: receiptDryRun ? "UNEXPECTED_DRY_RUN_RECEIPT" : "APPLY_NOT_COMMITTED",
            message: receiptDryRun
              ? `Upstream for "${appName}" returned dry_run: true on a live apply request.`
              : `Upstream for "${appName}" returned HTTP 200 without applied: true.`,
          },
        });
        continue;
      }

      appliedApps.push(appName);
      if (rollback !== null && rollback !== undefined) {
        Object.defineProperty(rollbackSnapshots, appName, {
          value: rollback,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      results.push({
        app: appName,
        schema: app.definition.schema,
        adapter: app.definition.adapter,
        status: "applied",
        applied: true,
        dry_run: false,
        idempotent_replay: replayed,
        idempotency_key: appIdempotencyKey,
        before_revision: beforeRev,
        after_revision: afterRev,
        plan_hash: appDiff.plan_hash,
        rollback_snapshot: rollback,
      });
    } catch (error) {
      const reqErr =
        error instanceof StackRequestError
          ? error
          : new StackRequestError(
              "APPLY_FAILED",
              error instanceof Error ? error.message : "Apply failed.",
            );
      failedApp = appName;
      results.push({
        app: appName,
        schema: app.definition.schema,
        adapter: app.definition.adapter,
        status: "failed",
        applied: false,
        dry_run: false,
        idempotent_replay: false,
        idempotency_key: appIdempotencyKey,
        before_revision: appDiff.base_revision,
        after_revision: appDiff.base_revision,
        plan_hash: appDiff.plan_hash,
        rollback_snapshot: null,
        error: {
          code: reqErr.code,
          ...(reqErr.status !== undefined ? { status: reqErr.status } : {}),
          message: reqErr.message,
        },
      });
    }
  }

  return {
    ok: failedApp === null,
    schema: STACK_MANIFEST_SCHEMA_ID,
    brand: loaded.manifest.brand,
    environment: loaded.environment,
    dry_run: false,
    prune,
    applied: appliedApps.length > 0,
    stack_plan_hash: preflight.stack_plan_hash,
    idempotency_key: rootIdempotencyKey,
    applied_apps: appliedApps,
    unchanged_apps: unchangedApps,
    failed_app: failedApp,
    skipped_apps: skippedApps,
    apps: results,
    rollback_snapshots: rollbackSnapshots,
    cross_checks: preflight.cross_checks,
    issues: [],
  };
}

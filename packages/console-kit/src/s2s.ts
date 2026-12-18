import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { normalizeUuidLower } from "./http.ts";

export const S2S_HEADER_TIMESTAMP = "x-archway-s2s-timestamp" as const;
export const S2S_HEADER_NONCE = "x-archway-s2s-nonce" as const;
export const S2S_HEADER_SIGNATURE = "x-archway-s2s-signature" as const;
export const S2S_HEADER_ORG_ID = "x-archway-org-id" as const;
export const S2S_HEADER_STORE_ID = "x-archway-store-id" as const;
export const S2S_HEADER_WORKSPACE = "x-archway-workspace" as const;

const CANONICAL_BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const MAX_SECRET_BASE64_CHARS = 4_096;
const IDENTIFIER_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const NONCE_RE = /^[A-Za-z0-9._-]{16,128}$/;
const POSITIVE_TS_RE = /^[1-9]\d{0,11}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const DEFAULT_MAX_SKEW_SECONDS = 300;
const WORKSPACE_QUERY_KEY_RE = /^workspace(?:[_-]?id)?$/i;

export interface S2sNonceStore {
  /** Returns `true` if `nonce` was unused and is now recorded until `ttlMs`; `false` if already seen. */
  consume(nonce: string, ttlMs: number): Promise<boolean> | boolean;
}

export interface SignConsoleS2sInput {
  readonly method: string;
  readonly pathname: string;
  readonly search?: string | undefined;
  readonly body?: string | Uint8Array | undefined;
  readonly secretBase64: string;
  readonly orgId: string;
  readonly storeId?: string | undefined;
  readonly workspaceId?: string | undefined;
  readonly timestampSec?: number | undefined;
  readonly nonce?: string | undefined;
}

export interface VerifyConsoleS2sInput {
  readonly method: string;
  readonly pathname: string;
  readonly search?: string | undefined;
  readonly body?: string | Uint8Array | undefined;
  readonly headers: Headers | Readonly<Record<string, string | string[] | undefined>>;
  readonly secretBase64: string;
  readonly nonceStore: S2sNonceStore;
  readonly maxSkewSeconds?: number | undefined;
  readonly requireWorkspaceHeader?: boolean | undefined;
  readonly nowMs?: (() => number) | undefined;
}

export interface VerifiedS2sContext {
  readonly orgId: string;
  readonly storeId: string | null;
  readonly workspaceId: string | null;
  readonly timestampSec: number;
  readonly nonce: string;
}

export type VerifyConsoleS2sResult =
  | { readonly ok: true; readonly context: VerifiedS2sContext }
  | { readonly ok: false; readonly status: 400 | 401 | 503; readonly error: string };

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function isValidTargetPathname(pathname: string): boolean {
  return (
    typeof pathname === "string" &&
    pathname.startsWith("/") &&
    !pathname.includes("?") &&
    !pathname.includes("#") &&
    !pathname.includes("\\") &&
    !hasControlChar(pathname)
  );
}

function isValidTargetSearch(search: string): boolean {
  return !search.includes("#") && !hasControlChar(search);
}

/**
 * Decodes a strict canonical Base64 secret (`>= 32` decoded bytes).
 * Refuses non-strings, oversized inputs, whitespace-padded strings, base64url, and non-canonical
 * padding bits.
 */
export function decodeCanonicalBase64Secret(raw: string): Buffer | null {
  if (
    typeof raw !== "string" ||
    !raw ||
    raw.length > MAX_SECRET_BASE64_CHARS ||
    raw.length % 4 !== 0 ||
    !CANONICAL_BASE64_RE.test(raw)
  ) {
    return null;
  }
  const decoded = Buffer.from(raw, "base64");
  if (decoded.byteLength < 32 || decoded.toString("base64") !== raw) {
    return null;
  }
  return decoded;
}

const HEADER_CONFLICT = Symbol("header_conflict");
type HeaderReadResult = string | null | typeof HEADER_CONFLICT;

function readHeader(
  headers: Headers | Readonly<Record<string, string | string[] | undefined>>,
  name: string,
): HeaderReadResult {
  if (headers instanceof Headers) {
    return headers.get(name);
  }
  const target = name.toLowerCase();
  let found: string | null = null;
  let seen = false;
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== target) continue;
    if (v === undefined) continue;
    if (seen) return HEADER_CONFLICT;
    seen = true;
    if (typeof v === "string") {
      found = v;
    } else if (Array.isArray(v)) {
      if (v.length === 0) continue;
      if (v.length > 1 || typeof v[0] !== "string") return HEADER_CONFLICT;
      found = v[0];
    } else {
      return HEADER_CONFLICT;
    }
  }
  return found;
}

function hasAnyAuthorizationHeader(
  headers: Headers | Readonly<Record<string, string | string[] | undefined>>,
): boolean {
  if (headers instanceof Headers) {
    const val = headers.get("authorization");
    return val !== null && val.trim().length > 0;
  }
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== "authorization" || v === undefined) continue;
    if (typeof v === "string" && v.trim().length > 0) return true;
    if (Array.isArray(v) && v.some((item) => typeof item === "string" && item.trim().length > 0)) {
      return true;
    }
  }
  return false;
}

function canonicalSearch(rawSearch: string | undefined): string {
  if (!rawSearch) return "";
  return rawSearch.startsWith("?") ? rawSearch.slice(1) : rawSearch;
}

function sha256Hex(body: string | Uint8Array | undefined): string {
  const hash = createHash("sha256");
  if (body !== undefined) {
    hash.update(body);
  }
  return hash.digest("hex");
}

function canonicalSigningInput(parts: {
  readonly method: string;
  readonly pathname: string;
  readonly search: string;
  readonly timestampSec: number;
  readonly nonce: string;
  readonly orgId: string;
  readonly storeId: string;
  readonly workspaceId: string;
  readonly bodyHash: string;
}): string {
  return [
    "v1",
    parts.method.toUpperCase(),
    parts.pathname,
    parts.search,
    String(parts.timestampSec),
    parts.nonce,
    parts.orgId,
    parts.storeId,
    parts.workspaceId,
    parts.bodyHash,
  ].join("\n");
}

/**
 * Extracts the server-injected `X-Archway-Workspace` header while rejecting ambiguous query-param
 * workspace overrides (`?workspace=...`, `?workspaceId=...`, `?workspace_id=...`, `?workspace-id=...`)
 * and ambiguous duplicate `?` prefixes with `400`.
 */
export function extractWorkspaceHeader(
  headers: Headers | Readonly<Record<string, string | string[] | undefined>>,
  search?: string,
):
  | { readonly ok: true; readonly workspaceId: string | null }
  | { readonly ok: false; readonly status: 400; readonly error: string } {
  if (search !== undefined && search.startsWith("??")) {
    return { ok: false, status: 400, error: "workspace_query_param_forbidden" };
  }
  const query = canonicalSearch(search);
  if (query) {
    if (!isValidTargetSearch(query)) {
      return { ok: false, status: 400, error: "invalid_s2s_request_target" };
    }
    const params = new URLSearchParams(query);
    for (const key of params.keys()) {
      const strippedKey = key.replace(/^\?+/, "");
      if (WORKSPACE_QUERY_KEY_RE.test(strippedKey)) {
        return { ok: false, status: 400, error: "workspace_query_param_forbidden" };
      }
    }
  }
  const raw = readHeader(headers, S2S_HEADER_WORKSPACE);
  if (raw === HEADER_CONFLICT) {
    return { ok: false, status: 400, error: "invalid_workspace_header" };
  }
  if (raw === null || raw === "") {
    return { ok: true, workspaceId: null };
  }
  if (!IDENTIFIER_RE.test(raw)) {
    return { ok: false, status: 400, error: "invalid_workspace_header" };
  }
  return { ok: true, workspaceId: raw };
}

/**
 * Signs a canonical Console -> App Tier 2 S2S HMAC-SHA256 request (`v1`), covering method, path,
 * query string, timestamp, nonce, `orgId`, optional `storeId` (UUID lowercased), optional
 * `workspaceId`, and body hash.
 */
export function signConsoleS2sRequest(
  input: SignConsoleS2sInput,
): Readonly<Record<string, string>> {
  const secret = decodeCanonicalBase64Secret(input.secretBase64);
  if (!secret) {
    throw new Error("S2S secret must be canonical Base64 decoding to at least 32 bytes.");
  }
  if (!IDENTIFIER_RE.test(input.orgId)) {
    throw new Error("Invalid orgId for S2S signature.");
  }
  if (input.storeId !== undefined && !IDENTIFIER_RE.test(input.storeId)) {
    throw new Error("Invalid storeId for S2S signature.");
  }
  if (input.workspaceId !== undefined && !IDENTIFIER_RE.test(input.workspaceId)) {
    throw new Error("Invalid workspaceId for S2S signature.");
  }
  if (!/^[A-Za-z]{1,16}$/.test(input.method)) {
    throw new Error("Invalid HTTP method for S2S signature.");
  }
  if (!isValidTargetPathname(input.pathname)) {
    throw new Error("Invalid pathname for S2S signature.");
  }
  const search = canonicalSearch(input.search);
  if (!isValidTargetSearch(search)) {
    throw new Error("Invalid search query for S2S signature.");
  }
  const timestampSec = input.timestampSec ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(timestampSec) || timestampSec <= 0) {
    throw new Error("Invalid timestampSec for S2S signature.");
  }
  const nonce = input.nonce ?? randomBytes(18).toString("base64url");
  if (!NONCE_RE.test(nonce)) {
    throw new Error("Invalid nonce for S2S signature.");
  }
  const storeId =
    input.storeId !== undefined ? (normalizeUuidLower(input.storeId) ?? input.storeId) : "";
  const workspaceId = input.workspaceId ?? "";
  const payload = canonicalSigningInput({
    method: input.method,
    pathname: input.pathname,
    search,
    timestampSec,
    nonce,
    orgId: input.orgId,
    storeId,
    workspaceId,
    bodyHash: sha256Hex(input.body),
  });
  const signature = createHmac("sha256", secret).update(payload, "utf8").digest("hex");
  return Object.freeze({
    [S2S_HEADER_TIMESTAMP]: String(timestampSec),
    [S2S_HEADER_NONCE]: nonce,
    [S2S_HEADER_SIGNATURE]: signature,
    [S2S_HEADER_ORG_ID]: input.orgId,
    ...(storeId ? { [S2S_HEADER_STORE_ID]: storeId } : {}),
    ...(workspaceId ? { [S2S_HEADER_WORKSPACE]: workspaceId } : {}),
  });
}

/**
 * Verifies a canonical Console -> App Tier 2 S2S HMAC-SHA256 request fail-closed with dual-auth
 * rejection, constant-time signature comparison, bounded timestamp skew, replay-nonce tracking,
 * lowercase UUID canonicalization, and strict workspace header checks.
 */
export async function verifyConsoleS2sRequest(
  input: VerifyConsoleS2sInput,
): Promise<VerifyConsoleS2sResult> {
  if (hasAnyAuthorizationHeader(input.headers)) {
    return { ok: false, status: 401, error: "dual_credentials_rejected" };
  }
  const secret = decodeCanonicalBase64Secret(input.secretBase64);
  if (!secret) {
    return { ok: false, status: 401, error: "s2s_unconfigured" };
  }
  const search = canonicalSearch(input.search);
  if (
    !/^[A-Za-z]{1,16}$/.test(input.method) ||
    !isValidTargetPathname(input.pathname) ||
    !isValidTargetSearch(search)
  ) {
    return { ok: false, status: 400, error: "invalid_s2s_request_target" };
  }
  const wsCheck = extractWorkspaceHeader(input.headers, input.search);
  if (!wsCheck.ok) {
    return wsCheck;
  }
  if (input.requireWorkspaceHeader && !wsCheck.workspaceId) {
    return { ok: false, status: 400, error: "missing_workspace_header" };
  }

  const rawTs = readHeader(input.headers, S2S_HEADER_TIMESTAMP);
  const nonce = readHeader(input.headers, S2S_HEADER_NONCE);
  const signature = readHeader(input.headers, S2S_HEADER_SIGNATURE);
  const orgId = readHeader(input.headers, S2S_HEADER_ORG_ID);
  const rawStoreId = readHeader(input.headers, S2S_HEADER_STORE_ID);

  if (
    typeof rawTs !== "string" ||
    !POSITIVE_TS_RE.test(rawTs) ||
    typeof nonce !== "string" ||
    !NONCE_RE.test(nonce) ||
    typeof signature !== "string" ||
    !HEX64_RE.test(signature) ||
    typeof orgId !== "string" ||
    !IDENTIFIER_RE.test(orgId) ||
    rawStoreId === HEADER_CONFLICT
  ) {
    return { ok: false, status: 401, error: "s2s_unauthorized" };
  }
  if (rawStoreId !== null && rawStoreId !== "" && !IDENTIFIER_RE.test(rawStoreId)) {
    return { ok: false, status: 401, error: "s2s_unauthorized" };
  }

  const timestampSec = Number(rawTs);
  const maxSkew = input.maxSkewSeconds ?? DEFAULT_MAX_SKEW_SECONDS;
  if (!Number.isSafeInteger(maxSkew) || maxSkew < 0 || maxSkew > 3_600) {
    return { ok: false, status: 401, error: "s2s_unconfigured" };
  }
  const rawNowMs = input.nowMs ? input.nowMs() : Date.now();
  const nowSec = Math.floor(rawNowMs / 1000);
  if (
    !Number.isFinite(rawNowMs) ||
    !Number.isSafeInteger(nowSec) ||
    !Number.isSafeInteger(timestampSec) ||
    Math.abs(nowSec - timestampSec) > maxSkew
  ) {
    return { ok: false, status: 401, error: "s2s_timestamp_out_of_range" };
  }

  const wireStoreId = rawStoreId && rawStoreId.length > 0 ? rawStoreId : "";
  const workspaceId = wsCheck.workspaceId ?? "";
  const expectedHex = createHmac("sha256", secret)
    .update(
      canonicalSigningInput({
        method: input.method,
        pathname: input.pathname,
        search,
        timestampSec,
        nonce,
        orgId,
        storeId: wireStoreId,
        workspaceId,
        bodyHash: sha256Hex(input.body),
      }),
      "utf8",
    )
    .digest("hex");

  const actualBuf = Buffer.from(signature, "hex");
  const expectedBuf = Buffer.from(expectedHex, "hex");
  if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
    return { ok: false, status: 401, error: "s2s_invalid_signature" };
  }

  const ttlMs = (maxSkew * 2 + 30) * 1000;
  let accepted: boolean;
  try {
    accepted = await input.nonceStore.consume(nonce, ttlMs);
  } catch {
    return { ok: false, status: 503, error: "s2s_nonce_store_unavailable" };
  }
  if (!accepted) {
    return { ok: false, status: 401, error: "s2s_nonce_replayed" };
  }

  const canonicalStoreId = wireStoreId ? (normalizeUuidLower(wireStoreId) ?? wireStoreId) : null;
  return {
    ok: true,
    context: Object.freeze({
      orgId,
      storeId: canonicalStoreId,
      workspaceId: workspaceId || null,
      timestampSec,
      nonce,
    }),
  };
}

/**
 * Bounded fail-closed in-memory replay-nonce store for single-process services and unit tests.
 * Refuses to evict unexpired nonces when full so replay protection never degrades within the skew
 * window. Multi-instance production deployments should back `S2sNonceStore` with Redis `SET NX PX`
 * or PostgreSQL.
 */
export function createMemoryNonceStore(
  options: {
    readonly maxEntries?: number | undefined;
    readonly nowMs?: (() => number) | undefined;
  } = {},
): S2sNonceStore {
  const maxEntries = options.maxEntries ?? 10_000;
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) {
    throw new Error("maxEntries must be a positive safe integer.");
  }
  const now = options.nowMs ?? Date.now;
  const seen = new Map<string, number>();

  function prune(currentMs: number): void {
    for (const [k, exp] of seen) {
      if (exp <= currentMs) seen.delete(k);
    }
  }

  return {
    consume(nonce: string, ttlMs: number): boolean {
      if (!Number.isFinite(ttlMs) || ttlMs <= 0) return false;
      const currentMs = now();
      if (!Number.isFinite(currentMs)) return false;
      prune(currentMs);
      const existing = seen.get(nonce);
      if (existing !== undefined && existing > currentMs) {
        return false;
      }
      if (seen.size >= maxEntries) {
        return false;
      }
      seen.set(nonce, currentMs + ttlMs);
      return true;
    },
  };
}

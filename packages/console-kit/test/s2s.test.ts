import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  S2S_HEADER_NONCE,
  S2S_HEADER_ORG_ID,
  S2S_HEADER_SIGNATURE,
  S2S_HEADER_STORE_ID,
  S2S_HEADER_TIMESTAMP,
  S2S_HEADER_WORKSPACE,
  createMemoryNonceStore,
  decodeCanonicalBase64Secret,
  extractWorkspaceHeader,
  signConsoleS2sRequest,
  verifyConsoleS2sRequest,
} from "../src/s2s.ts";

const VALID_SECRET = randomBytes(32).toString("base64");
const STORE_UPPER = "11111111-1111-4111-8111-ABCDEF123456";
const STORE_LOWER = STORE_UPPER.toLowerCase();

describe("decodeCanonicalBase64Secret", () => {
  it("accepts canonical 32+ byte Base64 secrets and rejects short, oversized, non-canonical, base64url, or whitespace-padded values", () => {
    expect(decodeCanonicalBase64Secret(VALID_SECRET)?.byteLength).toBe(32);
    expect(decodeCanonicalBase64Secret(randomBytes(16).toString("base64"))).toBeNull();
    expect(decodeCanonicalBase64Secret(randomBytes(32).toString("base64url"))).toBeNull();
    expect(decodeCanonicalBase64Secret(`0x${"ab".repeat(32)}`)).toBeNull();
    expect(decodeCanonicalBase64Secret(` ${VALID_SECRET} `)).toBeNull();
    expect(decodeCanonicalBase64Secret("A".repeat(4_100))).toBeNull();
    expect(decodeCanonicalBase64Secret(null as unknown as string)).toBeNull();
    const zeroCanonical = Buffer.alloc(32, 0).toString("base64");
    expect(decodeCanonicalBase64Secret(zeroCanonical)?.byteLength).toBe(32);
    expect(decodeCanonicalBase64Secret(`${zeroCanonical.slice(0, -2)}B=`)).toBeNull();
  });
});

describe("extractWorkspaceHeader", () => {
  it("extracts X-Archway-Workspace and rejects ?workspace*, ??workspace, and workspace-id overrides with 400", () => {
    expect(
      extractWorkspaceHeader({ [S2S_HEADER_WORKSPACE]: "ws_northwind" }, "dryRun=true"),
    ).toEqual({ ok: true, workspaceId: "ws_northwind" });

    for (const badSearch of [
      "?workspace=ws_evil",
      "???workspace=ws_evil",
      "workspaceId=ws_evil",
      "WORKSPACE_ID=ws_evil",
      "workspace-id=ws_evil",
    ]) {
      expect(extractWorkspaceHeader({ [S2S_HEADER_WORKSPACE]: "ws_northwind" }, badSearch)).toEqual(
        { ok: false, status: 400, error: "workspace_query_param_forbidden" },
      );
    }

    expect(
      extractWorkspaceHeader({
        "x-archway-workspace": "ws_a",
        "X-Archway-Workspace": "ws_b",
      }),
    ).toEqual({ ok: false, status: 400, error: "invalid_workspace_header" });
  });
});

describe("signConsoleS2sRequest / verifyConsoleS2sRequest", () => {
  it("verifies signed requests, canonicalizes UUID storeId, rejects dual credentials, replays, tampering, NaN clocks, leading-zero timestamps, and query-in-pathname", async () => {
    let now = 1_800_000_000_000;
    const nonceStore = createMemoryNonceStore({ nowMs: () => now });
    const body = JSON.stringify({ dryRun: true });
    const headers = signConsoleS2sRequest({
      method: "POST",
      pathname: "/v1/config/diff",
      search: "env=prod",
      body,
      secretBase64: VALID_SECRET,
      orgId: "org_archwayai",
      storeId: STORE_UPPER,
      workspaceId: "ws_northwind",
      timestampSec: Math.floor(now / 1000),
      nonce: "nonce_unique_1234567890",
    });

    // Dual credentials (Authorization + S2S) fail closed with 401
    expect(
      await verifyConsoleS2sRequest({
        method: "POST",
        pathname: "/v1/config/diff",
        search: "?env=prod",
        body,
        headers: { ...headers, Authorization: "Bearer some-token" },
        secretBase64: VALID_SECRET,
        nonceStore,
        nowMs: () => now,
      }),
    ).toEqual({ ok: false, status: 401, error: "dual_credentials_rejected" });

    const okRes = await verifyConsoleS2sRequest({
      method: "POST",
      pathname: "/v1/config/diff",
      search: "?env=prod",
      body,
      headers,
      secretBase64: VALID_SECRET,
      nonceStore,
      requireWorkspaceHeader: true,
      nowMs: () => now,
    });
    expect(okRes).toEqual({
      ok: true,
      context: {
        orgId: "org_archwayai",
        storeId: STORE_LOWER,
        workspaceId: "ws_northwind",
        timestampSec: 1_800_000_000,
        nonce: "nonce_unique_1234567890",
      },
    });

    // Replay of identical nonce fails closed
    expect(
      await verifyConsoleS2sRequest({
        method: "POST",
        pathname: "/v1/config/diff",
        search: "env=prod",
        body,
        headers,
        secretBase64: VALID_SECRET,
        nonceStore,
        nowMs: () => now,
      }),
    ).toEqual({ ok: false, status: 401, error: "s2s_nonce_replayed" });

    // Query string smuggled into pathname rejected fail-closed
    expect(() =>
      signConsoleS2sRequest({
        method: "POST",
        pathname: "/v1/config/diff?workspace=ws_evil",
        secretBase64: VALID_SECRET,
        orgId: "org_archwayai",
      }),
    ).toThrow();
    expect(
      await verifyConsoleS2sRequest({
        method: "POST",
        pathname: "/v1/config/diff?workspace=ws_evil",
        headers,
        secretBase64: VALID_SECRET,
        nonceStore,
        nowMs: () => now,
      }),
    ).toEqual({ ok: false, status: 400, error: "invalid_s2s_request_target" });

    // Leading-zero timestamp rejected
    expect(
      await verifyConsoleS2sRequest({
        method: "POST",
        pathname: "/v1/config/diff",
        search: "env=prod",
        body,
        headers: { ...headers, [S2S_HEADER_TIMESTAMP]: "01800000000" },
        secretBase64: VALID_SECRET,
        nonceStore,
        nowMs: () => now,
      }),
    ).toEqual({ ok: false, status: 401, error: "s2s_unauthorized" });

    // NaN clock rejected fail-closed
    const freshHeaders = signConsoleS2sRequest({
      method: "POST",
      pathname: "/v1/config/apply",
      body,
      secretBase64: VALID_SECRET,
      orgId: "org_archwayai",
      storeId: STORE_LOWER,
      workspaceId: "ws_northwind",
      timestampSec: Math.floor(now / 1000),
      nonce: "nonce_fresh_12345678901",
    });
    expect(
      await verifyConsoleS2sRequest({
        method: "POST",
        pathname: "/v1/config/apply",
        body,
        headers: freshHeaders,
        secretBase64: VALID_SECRET,
        nonceStore,
        nowMs: () => Number.NaN,
      }),
    ).toEqual({ ok: false, status: 401, error: "s2s_timestamp_out_of_range" });

    // Tampered body / org / store fails signature without consuming nonce
    expect(
      await verifyConsoleS2sRequest({
        method: "POST",
        pathname: "/v1/config/apply",
        body: JSON.stringify({ dryRun: false }),
        headers: freshHeaders,
        secretBase64: VALID_SECRET,
        nonceStore,
        nowMs: () => now,
      }),
    ).toEqual({ ok: false, status: 401, error: "s2s_invalid_signature" });

    expect(
      await verifyConsoleS2sRequest({
        method: "POST",
        pathname: "/v1/config/apply",
        body,
        headers: { ...freshHeaders, [S2S_HEADER_ORG_ID]: "org_other" },
        secretBase64: VALID_SECRET,
        nonceStore,
        nowMs: () => now,
      }),
    ).toEqual({ ok: false, status: 401, error: "s2s_invalid_signature" });

    expect(
      await verifyConsoleS2sRequest({
        method: "POST",
        pathname: "/v1/config/apply",
        body,
        headers: { ...freshHeaders, [S2S_HEADER_STORE_ID]: "22222222-2222-4222-8222-222222222222" },
        secretBase64: VALID_SECRET,
        nonceStore,
        nowMs: () => now,
      }),
    ).toEqual({ ok: false, status: 401, error: "s2s_invalid_signature" });

    // Nonce store exception returns 503
    expect(
      await verifyConsoleS2sRequest({
        method: "POST",
        pathname: "/v1/config/apply",
        body,
        headers: freshHeaders,
        secretBase64: VALID_SECRET,
        nonceStore: {
          consume: () => {
            throw new Error("redis down");
          },
        },
        nowMs: () => now,
      }),
    ).toEqual({ ok: false, status: 503, error: "s2s_nonce_store_unavailable" });

    // Unconsumed valid nonce still succeeds
    expect(
      (
        await verifyConsoleS2sRequest({
          method: "POST",
          pathname: "/v1/config/apply",
          body,
          headers: freshHeaders,
          secretBase64: VALID_SECRET,
          nonceStore,
          nowMs: () => now,
        })
      ).ok,
    ).toBe(true);

    // Bounded memory nonce store fails closed rather than evicting unexpired nonces
    const tinyStore = createMemoryNonceStore({ maxEntries: 1, nowMs: () => now });
    expect(tinyStore.consume("nonce_slot_1_1234567", 60_000)).toBe(true);
    expect(tinyStore.consume("nonce_slot_2_1234567", 60_000)).toBe(false);
    expect(tinyStore.consume("nonce_slot_1_1234567", 60_000)).toBe(false);
    now += 61_000;
    expect(tinyStore.consume("nonce_slot_2_1234567", 60_000)).toBe(true);

    // Duplicate header conflict rejected
    expect(
      await verifyConsoleS2sRequest({
        method: "GET",
        pathname: "/ready",
        headers: {
          [S2S_HEADER_TIMESTAMP]: "1800000061",
          [S2S_HEADER_NONCE]: "nonce_dup_1234567890123",
          [S2S_HEADER_SIGNATURE]: "0".repeat(64),
          "X-Archway-S2S-Signature": "1".repeat(64),
          [S2S_HEADER_ORG_ID]: "org_archwayai",
        },
        secretBase64: VALID_SECRET,
        nonceStore,
        nowMs: () => now,
      }),
    ).toEqual({ ok: false, status: 401, error: "s2s_unauthorized" });
  });
});

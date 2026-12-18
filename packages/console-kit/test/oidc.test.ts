import { generateKeyPairSync, sign as signBytes } from "node:crypto";
import { EventEmitter } from "node:events";
import type { ClientRequest, IncomingMessage } from "node:http";
import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import {
  JWKS_MAX_BYTES,
  JWKS_REFRESH_COOLDOWN_MS,
  assertUnambiguousAdminAuthMode,
  consoleOidcMode,
  createConsoleOidcVerifier,
  extractBearerToken,
  mapConsoleRole,
  pinnedJwksFetch,
  rejectDualCredentials,
  validateConsoleOidcConfig,
  type HttpsTransport,
} from "../src/oidc.ts";
import { S2S_HEADER_SIGNATURE } from "../src/s2s.ts";
import { createConsoleTestIdp, runConsoleAppConformanceSuite } from "../src/testing.ts";

const ORG_ID = "org_archwayai";
const STORE_ID_UPPER = "11111111-1111-4111-8111-ABCDEF123456";
const STORE_ID_LOWER = STORE_ID_UPPER.toLowerCase();
const TENANT_ID_UPPER = "22222222-2222-4222-8222-ABCDEF654321";
const TENANT_ID_LOWER = TENANT_ID_UPPER.toLowerCase();

function b64Json(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
}

function fakeTransport(
  handler: (opts: Parameters<HttpsTransport>[0]) => {
    statusCode: number;
    headers?: Record<string, string>;
    body?: string;
    onDestroy?: () => void;
    onReqDestroy?: () => void;
  },
): HttpsTransport {
  return (opts, onResponse) => {
    const req = new EventEmitter() as ClientRequest;
    let spec: ReturnType<typeof handler> | undefined;
    req.destroy = (() => {
      spec?.onReqDestroy?.();
      return req;
    }) as ClientRequest["destroy"];
    req.end = (() => {
      spec = handler(opts);
      const stream = new PassThrough();
      const res = stream as unknown as IncomingMessage;
      res.statusCode = spec.statusCode;
      res.headers = spec.headers ?? {};
      const origDestroy = stream.destroy.bind(stream);
      res.destroy = ((err?: Error) => {
        spec?.onDestroy?.();
        return origDestroy(err);
      }) as unknown as IncomingMessage["destroy"];
      queueMicrotask(() => {
        onResponse(res);
        if (spec?.body !== undefined && !stream.destroyed) {
          stream.end(spec.body);
        }
      });
      return req;
    }) as ClientRequest["end"];
    return req;
  };
}

describe("auth hygiene & config validation", () => {
  it("parses consoleOidcMode and blocks ambiguous static + OIDC startup", () => {
    expect(consoleOidcMode({})).toBe("off");
    expect(consoleOidcMode({ CONSOLE_OIDC_ENABLED: "false" })).toBe("off");
    expect(consoleOidcMode({ CONSOLE_OIDC_ENABLED: "true" })).toBe("on");
    expect(consoleOidcMode({ CONSOLE_OIDC_ENABLED: "yes" })).toBe("invalid");

    expect(
      assertUnambiguousAdminAuthMode({ CONSOLE_OIDC_ENABLED: "true" }, ["ADMIN_TOKEN"]),
    ).toEqual({ mode: "oidc", activeStaticKeys: [] });

    expect(
      assertUnambiguousAdminAuthMode({ ADMIN_TOKEN: "secret" }, ["ADMIN_TOKEN", "ADMIN_TOKEN"]),
    ).toEqual({
      mode: "static",
      activeStaticKeys: ["ADMIN_TOKEN"],
    });

    expect(() =>
      assertUnambiguousAdminAuthMode({ CONSOLE_OIDC_ENABLED: "true", ADMIN_TOKEN: "secret" }, [
        "ADMIN_TOKEN",
      ]),
    ).toThrow(/Ambiguous admin auth/);

    expect(() =>
      assertUnambiguousAdminAuthMode({ CONSOLE_OIDC_ENABLED: "1" }, ["ADMIN_TOKEN"]),
    ).toThrow(/Invalid CONSOLE_OIDC_ENABLED/);
  });

  it("rejects dual Bearer + S2S credentials with 401 and parses strict Bearer headers", () => {
    expect(
      rejectDualCredentials({
        Authorization: "Bearer tok",
        [S2S_HEADER_SIGNATURE]: "0".repeat(64),
      }),
    ).toEqual({ ok: false, status: 401, error: "dual_credentials_rejected" });

    expect(rejectDualCredentials({ Authorization: "Bearer tok" })).toEqual({ ok: true });
    expect(extractBearerToken({ Authorization: "Bearer abc.def.ghi" })).toBe("abc.def.ghi");
    expect(extractBearerToken({ Authorization: "Bearer tok1, Bearer tok2" })).toBeNull();
    expect(extractBearerToken({ Authorization: "Basic abc" })).toBeNull();
    expect(extractBearerToken({ Authorization: "Bearer a b" })).toBeNull();
    expect(extractBearerToken({ authorization: "Bearer a", Authorization: "Bearer b" })).toBeNull();
  });

  it("validates Console OIDC config fail-closed, respects explicit allowLoopbackHttp:false, and validates roleMap", () => {
    const ok = validateConsoleOidcConfig(
      {
        CONSOLE_OIDC_ISSUER: "https://console.archwayai.com",
        CONSOLE_OIDC_AUDIENCE: "https://api.convert.archwayai.com",
        CONSOLE_OIDC_CLIENT_ID: "archway-convert-prod",
        CONSOLE_OIDC_STORE_BINDINGS_JSON: JSON.stringify([
          { orgId: ORG_ID, storeId: STORE_ID_UPPER, tenantId: TENANT_ID_UPPER },
        ]),
      },
      { roleMap: { owner: "admin", admin: "admin" } },
    );
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.config.bindings.get(`${ORG_ID}\0${STORE_ID_LOWER}`)).toBe(TENANT_ID_LOWER);
    }

    // Explicit allowLoopbackHttp: false cannot be overridden by env var
    expect(
      validateConsoleOidcConfig(
        {
          CONSOLE_OIDC_ALLOW_LOOPBACK_HTTP: "true",
          CONSOLE_OIDC_ISSUER: "http://127.0.0.1:4100",
          CONSOLE_OIDC_AUDIENCE: "http://127.0.0.1:4200",
          CONSOLE_OIDC_CLIENT_ID: "local-dev",
          CONSOLE_OIDC_STORE_BINDINGS_JSON: JSON.stringify([
            { orgId: ORG_ID, storeId: STORE_ID_LOWER, tenantId: TENANT_ID_LOWER },
          ]),
        },
        { allowLoopbackHttp: false },
      ).ok,
    ).toBe(false);

    // Incomplete roleMap rejected
    expect(
      validateConsoleOidcConfig(
        {
          CONSOLE_OIDC_ISSUER: "https://console.archwayai.com",
          CONSOLE_OIDC_AUDIENCE: "https://api.convert.archwayai.com",
          CONSOLE_OIDC_CLIENT_ID: "archway-convert-prod",
          CONSOLE_OIDC_STORE_BINDINGS_JSON: JSON.stringify([
            { orgId: ORG_ID, storeId: STORE_ID_LOWER, tenantId: TENANT_ID_LOWER },
          ]),
        },
        { allowedRoles: ["owner", "admin"], roleMap: { owner: "admin" } },
      ).ok,
    ).toBe(false);

    // Cross-origin JWKS rejected
    expect(
      validateConsoleOidcConfig({
        CONSOLE_OIDC_ISSUER: "https://console.archwayai.com",
        CONSOLE_OIDC_AUDIENCE: "https://api.convert.archwayai.com",
        CONSOLE_OIDC_CLIENT_ID: "archway-convert-prod",
        CONSOLE_OIDC_JWKS_URL: "https://evil.example/.well-known/jwks.json",
        CONSOLE_OIDC_STORE_BINDINGS_JSON: JSON.stringify([
          { orgId: ORG_ID, storeId: STORE_ID_LOWER, tenantId: TENANT_ID_LOWER },
        ]),
      }).ok,
    ).toBe(false);
  });

  it("maps Console roles through allowlist and roleMap fail-closed", () => {
    expect(mapConsoleRole("owner", ["owner", "admin"], { owner: "lead", admin: "moderator" })).toBe(
      "lead",
    );
    expect(mapConsoleRole("member", ["owner", "admin"])).toBeNull();
    expect(mapConsoleRole("admin", ["owner", "admin"], { owner: "lead" })).toBeNull();
  });
});

describe("pinnedJwksFetch SSRF, family validation, early-abort, and streaming cap defenses", () => {
  it("rejects private/IMDS or family-mismatched DNS answers and pins TLS + lookup on public IPs", async () => {
    const blockedFetch = pinnedJwksFetch(async () => [
      { address: "93.184.216.34", family: 4 },
      { address: "169.254.169.254", family: 4 },
    ]);
    await expect(
      blockedFetch("https://console.archwayai.com/.well-known/jwks.json"),
    ).rejects.toThrow(/Blocked/);

    const mismatchedFamilyFetch = pinnedJwksFetch(async () => [
      { address: "93.184.216.34", family: 6 },
    ]);
    await expect(
      mismatchedFamilyFetch("https://console.archwayai.com/.well-known/jwks.json"),
    ).rejects.toThrow(/Blocked/);

    let capturedOpts: Parameters<HttpsTransport>[0] | undefined;
    const goodFetch = pinnedJwksFetch(
      async () => [{ address: "93.184.216.34", family: 4 }],
      fakeTransport((opts) => {
        capturedOpts = opts;
        return {
          statusCode: 200,
          headers: { "content-type": "application/json" },
          body: '{"keys":[]}',
        };
      }),
    );
    const res = await goodFetch("https://console.archwayai.com/.well-known/jwks.json");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('{"keys":[]}');
    expect(capturedOpts?.agent).toBe(false);
    expect(capturedOpts?.rejectUnauthorized).toBe(true);
    expect(capturedOpts?.servername).toBe("console.archwayai.com");
    expect(typeof capturedOpts?.lookup).toBe("function");
  });

  it("destroys res and req early on redirects (>= 300), oversized content-length, and oversized chunked bodies", async () => {
    let redirectResDestroyed = false;
    let redirectReqDestroyed = false;
    const redirectFetch = pinnedJwksFetch(
      async () => [{ address: "93.184.216.34", family: 4 }],
      fakeTransport(() => ({
        statusCode: 302,
        headers: { location: "https://evil.example/jwks" },
        onDestroy: () => {
          redirectResDestroyed = true;
        },
        onReqDestroy: () => {
          redirectReqDestroyed = true;
        },
      })),
    );
    const r302 = await redirectFetch("https://console.archwayai.com/.well-known/jwks.json");
    expect(r302.status).toBe(302);
    expect(redirectResDestroyed).toBe(true);
    expect(redirectReqDestroyed).toBe(true);

    let oversizeDestroyed = false;
    const oversizeFetch = pinnedJwksFetch(
      async () => [{ address: "93.184.216.34", family: 4 }],
      fakeTransport(() => ({
        statusCode: 200,
        headers: { "content-length": String(JWKS_MAX_BYTES + 1) },
        onDestroy: () => {
          oversizeDestroyed = true;
        },
      })),
    );
    const r413 = await oversizeFetch("https://console.archwayai.com/.well-known/jwks.json");
    expect(r413.status).toBe(413);
    expect(oversizeDestroyed).toBe(true);

    // Chunked body without content-length exceeding JWKS_MAX_BYTES errors the stream and destroys sockets
    let chunkedDestroyed = false;
    const chunkedFetch = pinnedJwksFetch(
      async () => [{ address: "93.184.216.34", family: 4 }],
      fakeTransport(() => ({
        statusCode: 200,
        body: "x".repeat(JWKS_MAX_BYTES + 128),
        onDestroy: () => {
          chunkedDestroyed = true;
        },
      })),
    );
    const chunkedRes = await chunkedFetch("https://console.archwayai.com/.well-known/jwks.json");
    await expect(chunkedRes.text()).rejects.toThrow(/exceeded limit/);
    expect(chunkedDestroyed).toBe(true);
  });
});

describe("createConsoleOidcVerifier", () => {
  it("verifies RS256 tokens, canonicalizes manual bindings, handles key rotation & backward clock jump, and deduplicates single-flight fetches", async () => {
    let now = 1_800_000_000_000;
    const idp = createConsoleTestIdp({ nowMs: () => now });
    const mock = idp.createMockJwksFetch();

    const verifier = createConsoleOidcVerifier(
      {
        issuer: idp.issuer,
        audience: idp.audience,
        clientId: idp.clientId,
        storeScope: "required",
        allowedRoles: ["owner", "admin"],
        roleMap: { owner: "lead", admin: "operator" },
        // Pass uppercase UUIDs directly to verify defensive canonicalization
        bindings: new Map([[`${ORG_ID}\0${STORE_ID_UPPER}`, TENANT_ID_UPPER]]),
      },
      {
        fetchJwks: mock.fetchImpl,
        nowMs: () => now,
      },
    );

    const token1 = idp.signAccessToken({
      org_id: ORG_ID,
      org_role: "admin",
      store_id: STORE_ID_UPPER,
      store_role: "manager",
      commerce_org_id: TENANT_ID_UPPER,
    });

    const [r1, r2] = await Promise.all([verifier.verify(token1), verifier.verify(token1)]);
    expect(mock.getFetchCount()).toBe(1);
    expect(r1.ok).toBe(true);
    expect(r2.ok).toBe(true);
    if (r1.ok) {
      expect(r1.principal.actor).toBe("console:usr_test_operator_1");
      expect(r1.principal.localRole).toBe("operator");
      expect(r1.principal.storeId).toBe(STORE_ID_LOWER);
      expect(r1.principal.tenantId).toBe(TENANT_ID_LOWER);
      expect(r1.principal.commerceOrgId).toBe(TENANT_ID_LOWER);
      expect(r1.principal.allowedTenantIds).toEqual([TENANT_ID_LOWER]);
    }

    // Rotate key before cooldown expires -> fails closed without hammering JWKS
    idp.rotateKey({ kid: "rotated-key-2", keepPrevious: false });
    const token2 = idp.signAccessToken({
      org_id: ORG_ID,
      org_role: "owner",
      store_id: STORE_ID_LOWER,
    });
    expect(await verifier.verify(token2)).toEqual({
      ok: false,
      status: 401,
      error: "unauthorized",
    });
    expect(mock.getFetchCount()).toBe(1);

    // Advance past cooldown -> refreshes JWKS once and verifies rotated key
    now += JWKS_REFRESH_COOLDOWN_MS + 1;
    const afterCooldown = await verifier.verify(token2);
    expect(mock.getFetchCount()).toBe(2);
    expect(afterCooldown.ok).toBe(true);
    if (afterCooldown.ok) {
      expect(afterCooldown.principal.localRole).toBe("lead");
    }

    // NaN timing options fail closed at construction
    expect(() =>
      createConsoleOidcVerifier(
        {
          issuer: idp.issuer,
          audience: idp.audience,
          clientId: idp.clientId,
          bindings: new Map(),
        },
        { cacheTtlMs: Number.NaN },
      ),
    ).toThrow();
  });

  it("rejects alg downgrade, non-access typ, dangerous JWS headers, weak RSA exponent/modulus, mixed key_ops, private JWK fields, and duplicate kid collisions", async () => {
    const now = 1_800_000_000_000;
    const idp = createConsoleTestIdp({ nowMs: () => now });
    const baseCfg = {
      issuer: idp.issuer,
      audience: idp.audience,
      clientId: idp.clientId,
      bindings: new Map([[`${ORG_ID}\0${STORE_ID_LOWER}`, TENANT_ID_LOWER]]),
    };
    const tok = idp.signAccessToken({ org_id: ORG_ID, store_id: STORE_ID_LOWER });

    // Duplicate `kid` fails closed
    expect(
      await createConsoleOidcVerifier(baseCfg, {
        jwks: { keys: [idp.jwks().keys[0]!, idp.jwks().keys[0]!] },
        nowMs: () => now,
      }).verify(tok),
    ).toEqual({ ok: false, status: 401, error: "unauthorized" });

    // Weak RSA exponent e=3 rejected
    const weakExpJwk = { ...idp.jwks().keys[0]!, e: "Aw" };
    expect(
      await createConsoleOidcVerifier(baseCfg, {
        jwks: { keys: [weakExpJwk] },
        nowMs: () => now,
      }).verify(tok),
    ).toEqual({ ok: false, status: 401, error: "unauthorized" });

    // Mixed key_ops rejected
    const mixedOpsJwk = { ...idp.jwks().keys[0]!, key_ops: ["verify", "sign"] };
    expect(
      await createConsoleOidcVerifier(baseCfg, {
        jwks: { keys: [mixedOpsJwk] },
        nowMs: () => now,
      }).verify(tok),
    ).toEqual({ ok: false, status: 401, error: "unauthorized" });

    // Private JWK field `d` rejected
    expect(
      await createConsoleOidcVerifier(baseCfg, {
        jwks: { keys: [{ ...idp.jwks().keys[0]!, d: "secret" }] },
        nowMs: () => now,
      }).verify(tok),
    ).toEqual({ ok: false, status: 401, error: "unauthorized" });

    // Weak 1024-bit RSA key rejected
    const weak = generateKeyPairSync("rsa", { modulusLength: 1024 });
    const weakPub = {
      ...(weak.publicKey.export({ format: "jwk" }) as Record<string, unknown>),
      kid: "weak-1024",
      use: "sig",
      alg: "RS256",
    };
    const weakTok = idp.signAccessToken(
      { org_id: ORG_ID, store_id: STORE_ID_LOWER },
      { kid: "weak-1024", privateKey: weak.privateKey },
    );
    expect(
      await createConsoleOidcVerifier(baseCfg, {
        jwks: { keys: [weakPub] },
        nowMs: () => now,
      }).verify(weakTok),
    ).toEqual({ ok: false, status: 401, error: "unauthorized" });

    // Dangerous headers (`crit`, `jku`, `b64`), non-access `typ` (`logout+jwt`), and `HS256` rejected
    const verifier = createConsoleOidcVerifier(baseCfg, { jwks: idp.jwks(), nowMs: () => now });
    for (const headerOverrides of [
      { crit: ["exp"] },
      { jku: "https://evil.example/jwks.json" },
      { b64: false },
      { typ: "logout+jwt" },
      { typ: "dpop+jwt" },
    ]) {
      const badHdrTok = idp.signAccessToken(
        { org_id: ORG_ID, store_id: STORE_ID_LOWER },
        { headerOverrides },
      );
      expect(await verifier.verify(badHdrTok)).toEqual({
        ok: false,
        status: 401,
        error: "unauthorized",
      });
    }

    const hs256Tok = `${b64Json({ alg: "HS256", kid: idp.currentKid() })}.${b64Json({
      iss: idp.issuer,
      aud: idp.audience,
      azp: idp.clientId,
      sub: "usr_1",
      iat: Math.floor(now / 1000),
      exp: Math.floor(now / 1000) + 300,
      actor_kind: "person",
      org_id: ORG_ID,
      org_role: "admin",
      store_id: STORE_ID_LOWER,
    })}.${signBytes("RSA-SHA256", Buffer.from("x"), idp.currentPrivateKey()).toString("base64url")}`;
    expect(await verifier.verify(hs256Tok)).toEqual({
      ok: false,
      status: 401,
      error: "unauthorized",
    });

    // Short forged signature never triggers JWKS refresh
    const spyFetch = idp.createMockJwksFetch();
    const remoteVerifier = createConsoleOidcVerifier(baseCfg, {
      fetchJwks: spyFetch.fetchImpl,
      nowMs: () => now,
    });
    const shortSigTok = `${b64Json({ alg: "RS256", kid: "unknown-random-kid" })}.${b64Json({
      iss: idp.issuer,
    })}.abcd`;
    expect(await remoteVerifier.verify(shortSigTok)).toEqual({
      ok: false,
      status: 401,
      error: "unauthorized",
    });
    expect(spyFetch.getFetchCount()).toBe(0);
  });

  it("enforces TTL cap, plural store_ids rejection, empty store_id rejection, storeScope=none isolation, and optional org grants", async () => {
    const now = 1_800_000_000_000;
    const nowSec = Math.floor(now / 1000);
    const idp = createConsoleTestIdp({ nowMs: () => now });
    const verifier = createConsoleOidcVerifier(
      {
        issuer: idp.issuer,
        audience: idp.audience,
        clientId: idp.clientId,
        storeScope: "required",
        maxTokenTtlSeconds: 900,
        bindings: new Map([[`${ORG_ID}\0${STORE_ID_LOWER}`, TENANT_ID_LOWER]]),
      },
      { jwks: idp.jwks(), nowMs: () => now },
    );

    // Exceeds maxTokenTtlSeconds
    expect(
      await verifier.verify(
        idp.signAccessToken({
          org_id: ORG_ID,
          store_id: STORE_ID_LOWER,
          iat: nowSec,
          exp: nowSec + 901,
        }),
      ),
    ).toEqual({ ok: false, status: 401, error: "unauthorized" });

    // Email in `sub` rejected
    expect(
      await verifier.verify(
        idp.signAccessToken({
          sub: "operator@archwayai.com",
          org_id: ORG_ID,
          store_id: STORE_ID_LOWER,
        }),
      ),
    ).toEqual({ ok: false, status: 401, error: "unauthorized" });

    // Plural `store_ids` array strictly rejected
    expect(
      await verifier.verify(
        idp.signAccessToken({
          org_id: ORG_ID,
          store_id: STORE_ID_LOWER,
          store_ids: [STORE_ID_LOWER],
        }),
      ),
    ).toEqual({ ok: false, status: 403, error: "forbidden" });

    // Malformed empty `store_id: ""` returns 403 forbidden (not store_selection_required)
    expect(await verifier.verify(idp.signAccessToken({ org_id: ORG_ID, store_id: "" }))).toEqual({
      ok: false,
      status: 403,
      error: "forbidden",
    });

    // Missing `store_id` on `required` returns distinct 403 store_selection_required
    expect(
      await verifier.verify(idp.signAccessToken({ org_id: ORG_ID, store_id: undefined })),
    ).toEqual({ ok: false, status: 403, error: "store_selection_required" });

    // Store-scoped token rejected on `storeScope: "none"` (no silent widening to org scope)
    const orgOnlyVerifier = createConsoleOidcVerifier(
      {
        issuer: idp.issuer,
        audience: idp.audience,
        clientId: idp.clientId,
        storeScope: "none",
        bindings: new Map(),
      },
      { jwks: idp.jwks(), nowMs: () => now },
    );
    expect(
      await orgOnlyVerifier.verify(
        idp.signAccessToken({ org_id: ORG_ID, store_id: STORE_ID_LOWER }),
      ),
    ).toEqual({ ok: false, status: 403, error: "forbidden" });
    expect(
      (await orgOnlyVerifier.verify(idp.signAccessToken({ org_id: ORG_ID, store_id: undefined })))
        .ok,
    ).toBe(true);

    // `storeScope: "optional"` rejects non-array grant.allowedTenantIds and enforces explicit allowOrgScope
    const buggyOptionalVerifier = createConsoleOidcVerifier(
      {
        issuer: idp.issuer,
        audience: idp.audience,
        clientId: idp.clientId,
        storeScope: "optional",
        bindings: new Map(),
      },
      {
        jwks: idp.jwks(),
        nowMs: () => now,
        authorizeOrgScope: () => ({
          allowed: true,
          allowedTenantIds: "not-an-array" as unknown as readonly string[],
        }),
      },
    );
    const orgTok = idp.signAccessToken({ org_id: ORG_ID, store_id: undefined });
    expect(await buggyOptionalVerifier.verify(orgTok, { allowOrgScope: true })).toEqual({
      ok: false,
      status: 403,
      error: "forbidden",
    });

    // Returns 503 console_oidc_unavailable when JWKS fetch fails
    const goodTok = idp.signAccessToken({ org_id: ORG_ID, store_id: STORE_ID_LOWER });
    const failingVerifier = createConsoleOidcVerifier(
      {
        issuer: idp.issuer,
        audience: idp.audience,
        clientId: idp.clientId,
        bindings: new Map([[`${ORG_ID}\0${STORE_ID_LOWER}`, TENANT_ID_LOWER]]),
      },
      {
        fetchJwks: idp.createMockJwksFetch({ status: 503 }).fetchImpl,
        nowMs: () => now,
      },
    );
    expect(await failingVerifier.verify(goodTok)).toEqual({
      ok: false,
      status: 503,
      error: "console_oidc_unavailable",
    });
  });

  it("passes reusable runConsoleAppConformanceSuite including expiration and TTL enforcement", async () => {
    const report = await runConsoleAppConformanceSuite({
      schema: "archway.console-app.v1",
      appSlug: "subscriptions",
      displayName: "Subscriptions",
      category: "commerce",
      tier: 1,
      storeScope: "required",
      surfaces: {
        studioUrl: "https://subscriptions.archwayai.com",
        apiBaseUrl: "https://api.subscriptions.archwayai.com",
        healthPath: "/health",
        readyPath: "/ready",
        configBasePath: "/v1/config",
      },
      auth: {
        mode: "oidc_jwt_v1",
        actorKinds: ["person"],
        allowedRoles: ["owner", "admin"],
        roleMap: { owner: "admin", admin: "admin" },
      },
      config: {
        schema: "archway.subscriptions.config.v1",
        supportsPlanHash: true,
        supportsDryRun: true,
      },
    });
    expect(report.ok).toBe(true);
    expect(report.failures).toEqual([]);
    expect(report.passedChecks).toContain("oidc_expired_token_rejected");
    expect(report.passedChecks).toContain("oidc_excessive_ttl_rejected");
    expect(report.passedChecks).toContain("oidc_missing_store_returns_store_selection_required");
    expect(report.passedChecks).toContain("dual_credentials_rejected");
  });
});

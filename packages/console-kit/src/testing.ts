import { generateKeyPairSync, randomUUID, sign as signBytes, type KeyObject } from "node:crypto";
import { validateConsoleAppManifest, type ConsoleAppManifest } from "./manifest.ts";
import {
  createConsoleOidcVerifier,
  rejectDualCredentials,
  type ConsoleJwksDocument,
} from "./oidc.ts";
import { S2S_HEADER_SIGNATURE } from "./s2s.ts";

export interface ConsoleTestIdpOptions {
  readonly issuer?: string | undefined;
  readonly audience?: string | undefined;
  readonly clientId?: string | undefined;
  readonly initialKid?: string | undefined;
  readonly nowMs?: (() => number) | undefined;
}

export interface SignTestTokenOptions {
  readonly kid?: string | undefined;
  readonly headerOverrides?: Readonly<Record<string, unknown>> | undefined;
  readonly privateKey?: KeyObject | undefined;
}

export interface MockJwksFetchOptions {
  readonly onFetch?: ((url: string) => void) | undefined;
  readonly status?: number | undefined;
  readonly bodyOverride?: string | undefined;
  readonly headersOverride?: Readonly<Record<string, string>> | undefined;
}

export interface ConsoleTestIdp {
  readonly issuer: string;
  readonly audience: string;
  readonly clientId: string;
  currentKid(): string;
  currentPrivateKey(): KeyObject;
  jwks(): ConsoleJwksDocument;
  rotateKey(options?: {
    readonly kid?: string | undefined;
    readonly keepPrevious?: boolean | undefined;
  }): string;
  signAccessToken(
    claimsOverrides?: Readonly<Record<string, unknown>>,
    options?: SignTestTokenOptions,
  ): string;
  createMockJwksFetch(options?: MockJwksFetchOptions): {
    readonly fetchImpl: typeof fetch;
    readonly getFetchCount: () => number;
  };
}

interface KeyEntry {
  readonly kid: string;
  readonly privateKey: KeyObject;
  readonly publicJwk: Record<string, unknown>;
}

function generateRsaKeyEntry(kid: string): KeyEntry {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const exported = publicKey.export({ format: "jwk" }) as Record<string, unknown>;
  return {
    kid,
    privateKey,
    publicJwk: {
      ...exported,
      kid,
      use: "sig",
      alg: "RS256",
    },
  };
}

function base64UrlJson(value: unknown): string {
  return Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
}

function conformanceNowMs(): number {
  return 1_800_000_000_000;
}

/**
 * Creates an ephemeral RS256 OIDC Identity Provider for unit and conformance tests.
 * Generates 2048-bit RSA keys in-memory with zero external dependencies or network sockets.
 */
export function createConsoleTestIdp(options: ConsoleTestIdpOptions = {}): ConsoleTestIdp {
  const issuer = options.issuer ?? "https://console.example.test";
  const audience = options.audience ?? "https://api.app.example.test";
  const clientId = options.clientId ?? "archway-app-test";
  const nowMs = options.nowMs ?? Date.now;

  let keyCounter = 1;
  let active = generateRsaKeyEntry(options.initialKid ?? "console-test-key-1");
  let published: KeyEntry[] = [active];

  return {
    issuer,
    audience,
    clientId,
    currentKid: () => active.kid,
    currentPrivateKey: () => active.privateKey,
    jwks: () => ({
      keys: published.map((entry) => ({ ...entry.publicJwk })),
    }),
    rotateKey(rotateOptions = {}) {
      keyCounter += 1;
      const nextKid = rotateOptions.kid ?? `console-test-key-${keyCounter}`;
      const next = generateRsaKeyEntry(nextKid);
      active = next;
      published = rotateOptions.keepPrevious === true ? [...published, next] : [next];
      return nextKid;
    },
    signAccessToken(claimsOverrides = {}, signOptions = {}) {
      const nowSec = Math.floor(nowMs() / 1000);
      const header: Record<string, unknown> = {
        alg: "RS256",
        typ: "at+jwt",
        kid: signOptions.kid ?? active.kid,
        ...signOptions.headerOverrides,
      };
      for (const [k, v] of Object.entries(header)) {
        if (v === undefined) delete header[k];
      }

      const claims: Record<string, unknown> = {
        iss: issuer,
        aud: audience,
        azp: clientId,
        sub: "usr_test_operator_1",
        jti: randomUUID(),
        iat: nowSec,
        exp: nowSec + 900,
        actor_kind: "person",
        org_id: "org_test_1",
        org_role: "admin",
        store_id: "11111111-1111-4111-8111-111111111111",
        ...claimsOverrides,
      };
      for (const [k, v] of Object.entries(claims)) {
        if (v === undefined) delete claims[k];
      }

      const encodedHeader = base64UrlJson(header);
      const encodedClaims = base64UrlJson(claims);
      const signingKey = signOptions.privateKey ?? active.privateKey;
      const sig = signBytes(
        "RSA-SHA256",
        Buffer.from(`${encodedHeader}.${encodedClaims}`, "ascii"),
        signingKey,
      ).toString("base64url");
      return `${encodedHeader}.${encodedClaims}.${sig}`;
    },
    createMockJwksFetch(fetchOptions = {}) {
      let fetchCount = 0;
      const expectedUrl = `${issuer}/.well-known/jwks.json`;
      const fetchImpl: typeof fetch = async (input) => {
        const url =
          typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        fetchCount += 1;
        fetchOptions.onFetch?.(url);
        if (url !== expectedUrl) {
          return new Response(null, { status: 404 });
        }
        const status = fetchOptions.status ?? 200;
        const body =
          fetchOptions.bodyOverride ?? JSON.stringify({ keys: published.map((e) => e.publicJwk) });
        const headers = new Headers({
          "content-type": "application/json",
          ...fetchOptions.headersOverride,
        });
        return new Response(status === 204 || status === 304 ? null : body, { status, headers });
      };
      return {
        fetchImpl,
        getFetchCount: () => fetchCount,
      };
    },
  };
}

export interface ConsoleAppConformanceReport {
  readonly ok: boolean;
  readonly appSlug: string | null;
  readonly passedChecks: readonly string[];
  readonly failures: readonly string[];
}

/**
 * Runs a reusable `archway.console-app.v1` compliance suite against a candidate app manifest:
 * validates schema strictness, RS256 OIDC verification, person/agent boundary, audience and
 * client binding, `storeScope` enforcement (`403 store_selection_required`), algorithm downgrade
 * rejection, expiration enforcement, and dual-credential rejection.
 */
export async function runConsoleAppConformanceSuite(
  rawManifest: unknown,
  options: { readonly allowLoopbackHttp?: boolean | undefined } = {},
): Promise<ConsoleAppConformanceReport> {
  const passed: string[] = [];
  const failures: string[] = [];

  const validated = validateConsoleAppManifest(rawManifest, options);
  if (!validated.ok) {
    return {
      ok: false,
      appSlug: null,
      passedChecks: Object.freeze([]),
      failures: Object.freeze(validated.issues.map((i) => `${i.path || "manifest"}: ${i.message}`)),
    };
  }
  const manifest: ConsoleAppManifest = validated.manifest;
  passed.push("manifest_valid");

  const idp = createConsoleTestIdp({
    issuer: "https://console.example.test",
    audience: manifest.surfaces.apiBaseUrl,
    clientId: `console-${manifest.appSlug}`,
    nowMs: conformanceNowMs,
  });
  const testOrgId = "org_conformance_1";
  const testStoreId = "11111111-1111-4111-8111-111111111111";
  const testTenantId = "22222222-2222-4222-8222-222222222222";
  const primaryRole = manifest.auth.allowedRoles[0] ?? "admin";
  const primaryActorKind = manifest.auth.actorKinds[0] ?? "person";

  const verifier = createConsoleOidcVerifier(
    {
      issuer: idp.issuer,
      audience: idp.audience,
      clientId: idp.clientId,
      allowLoopbackHttp: options.allowLoopbackHttp,
      storeScope: manifest.storeScope,
      allowedActorKinds: manifest.auth.actorKinds,
      allowedRoles: manifest.auth.allowedRoles,
      roleMap: manifest.auth.roleMap,
      bindings: new Map([[`${testOrgId}\0${testStoreId}`, testTenantId]]),
    },
    {
      jwks: idp.jwks(),
      nowMs: conformanceNowMs,
      authorizeOrgScope: () => ({ allowed: true, allowedTenantIds: [testTenantId] }),
    },
  );

  const validToken = idp.signAccessToken({
    org_id: testOrgId,
    org_role: primaryRole,
    actor_kind: primaryActorKind,
    store_id: manifest.storeScope === "none" ? undefined : testStoreId,
  });
  const okRes = await verifier.verify(validToken);
  if (okRes.ok && okRes.principal.actor === "console:usr_test_operator_1") {
    passed.push("oidc_valid_token_accepted");
  } else {
    failures.push("Expected valid RS256 token to be accepted.");
  }

  const wrongAudToken = idp.signAccessToken({
    aud: "https://other.example.test",
    org_id: testOrgId,
    org_role: primaryRole,
    actor_kind: primaryActorKind,
    store_id: testStoreId,
  });
  const wrongAudRes = await verifier.verify(wrongAudToken);
  if (!wrongAudRes.ok && wrongAudRes.status === 401) {
    passed.push("oidc_wrong_audience_rejected");
  } else {
    failures.push("Expected wrong audience token to fail with 401.");
  }

  const wrongClientToken = idp.signAccessToken({
    azp: "other-client-id",
    org_id: testOrgId,
    org_role: primaryRole,
    actor_kind: primaryActorKind,
    store_id: testStoreId,
  });
  const wrongClientRes = await verifier.verify(wrongClientToken);
  if (!wrongClientRes.ok && wrongClientRes.status === 403) {
    passed.push("oidc_wrong_client_rejected");
  } else {
    failures.push("Expected mismatched azp token to fail with 403.");
  }

  if (!manifest.auth.actorKinds.includes("agent")) {
    const agentToken = idp.signAccessToken({
      org_id: testOrgId,
      org_role: primaryRole,
      actor_kind: "agent",
      store_id: testStoreId,
    });
    const agentRes = await verifier.verify(agentToken);
    if (!agentRes.ok && agentRes.status === 403) {
      passed.push("oidc_agent_actor_rejected_on_person_surface");
    } else {
      failures.push("Expected actor_kind=agent to be rejected with 403 on person-only manifest.");
    }
  }

  if (manifest.storeScope === "required") {
    const missingStoreToken = idp.signAccessToken({
      org_id: testOrgId,
      org_role: primaryRole,
      actor_kind: primaryActorKind,
      store_id: undefined,
    });
    const missingStoreRes = await verifier.verify(missingStoreToken);
    if (
      !missingStoreRes.ok &&
      missingStoreRes.status === 403 &&
      missingStoreRes.error === "store_selection_required"
    ) {
      passed.push("oidc_missing_store_returns_store_selection_required");
    } else {
      failures.push("Expected missing store_id to return 403 store_selection_required.");
    }
  }

  const algNoneToken = `${base64UrlJson({ alg: "none", kid: idp.currentKid() })}.${base64UrlJson({
    iss: idp.issuer,
    aud: idp.audience,
    azp: idp.clientId,
    sub: "usr_1",
    iat: Math.floor(conformanceNowMs() / 1000),
    exp: Math.floor(conformanceNowMs() / 1000) + 600,
    actor_kind: primaryActorKind,
    org_id: testOrgId,
    org_role: primaryRole,
    store_id: testStoreId,
  })}.${Buffer.alloc(256, 1).toString("base64url")}`;
  const algNoneRes = await verifier.verify(algNoneToken);
  if (!algNoneRes.ok && algNoneRes.status === 401) {
    passed.push("oidc_alg_none_rejected");
  } else {
    failures.push("Expected alg=none token to fail with 401.");
  }

  const nowSec = Math.floor(conformanceNowMs() / 1000);
  const expiredToken = idp.signAccessToken({
    org_id: testOrgId,
    org_role: primaryRole,
    actor_kind: primaryActorKind,
    store_id: manifest.storeScope === "none" ? undefined : testStoreId,
    iat: nowSec - 1_200,
    exp: nowSec - 600,
  });
  const expiredRes = await verifier.verify(expiredToken);
  if (!expiredRes.ok && expiredRes.status === 401) {
    passed.push("oidc_expired_token_rejected");
  } else {
    failures.push("Expected expired token to fail with 401.");
  }

  const longTtlToken = idp.signAccessToken({
    org_id: testOrgId,
    org_role: primaryRole,
    actor_kind: primaryActorKind,
    store_id: manifest.storeScope === "none" ? undefined : testStoreId,
    iat: nowSec,
    exp: nowSec + 7_200,
  });
  const longTtlRes = await verifier.verify(longTtlToken);
  if (!longTtlRes.ok && longTtlRes.status === 401) {
    passed.push("oidc_excessive_ttl_rejected");
  } else {
    failures.push("Expected token exceeding max TTL to fail with 401.");
  }

  const dualCheck = rejectDualCredentials({
    authorization: `Bearer ${validToken}`,
    [S2S_HEADER_SIGNATURE]: "0".repeat(64),
  });
  if (!dualCheck.ok && dualCheck.status === 401) {
    passed.push("dual_credentials_rejected");
  } else {
    failures.push("Expected dual bearer + S2S credentials to fail with 401.");
  }

  return {
    ok: failures.length === 0,
    appSlug: manifest.appSlug,
    passedChecks: Object.freeze(passed),
    failures: Object.freeze(failures),
  };
}

import { createHash, generateKeyPairSync, randomUUID, sign, type KeyObject } from "node:crypto";
import { createServer } from "node:http";

export interface LoopbackSigningKey {
  readonly alg: "RS256" | "ES256" | "EdDSA";
  readonly kid: string;
  readonly jwk: Record<string, unknown>;
  readonly privateKey: KeyObject;
}

export interface LoopbackOidcIdpOptions {
  readonly audience?: string | undefined;
  readonly clientId?: string | undefined;
  readonly defaultOrgId?: string | undefined;
  readonly defaultSubject?: string | undefined;
  readonly defaultEmail?: string | undefined;
  readonly callbackPath?: string | undefined;
}

export interface LoopbackOidcIdpState {
  keys: Record<string, unknown>[];
  metadataRequests: number;
  fallbackRequests: number;
  jwksRequests: number;
  tokenRequests: number;
  metadataStatus: number;
  jwksStatus: number;
  oversized: boolean;
  discoveryIssuer: string | undefined;
  alternateJwks: string | undefined;
  wrongNonce: boolean;
}

export interface LoopbackOidcIdp {
  readonly issuer: string;
  readonly audience: string;
  readonly clientId: string;
  readonly keys: {
    readonly rsa: LoopbackSigningKey;
    readonly ec: LoopbackSigningKey;
    readonly ed: LoopbackSigningKey;
  };
  readonly state: LoopbackOidcIdpState;
  issue(claims?: Record<string, unknown>, key?: LoopbackSigningKey): string;
  createSigningKey(alg: "RS256" | "ES256" | "EdDSA"): LoopbackSigningKey;
  close(): Promise<void>;
}

function encodeBase64UrlJson(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function createSigningKey(alg: "RS256" | "ES256" | "EdDSA"): LoopbackSigningKey {
  const pair: { privateKey: KeyObject; publicKey: KeyObject } =
    alg === "RS256"
      ? generateKeyPairSync("rsa", { modulusLength: 2048 })
      : alg === "ES256"
        ? generateKeyPairSync("ec", { namedCurve: "P-256" })
        : generateKeyPairSync("ed25519");
  const kid = randomUUID();
  return {
    alg,
    kid,
    jwk: {
      ...(pair.publicKey.export({ format: "jwk" }) as Record<string, unknown>),
      alg,
      kid,
      use: "sig",
    },
    privateKey: pair.privateKey,
  };
}

/** Synthetic loopback OIDC / OAuth 2.1 issuer with ephemeral RSA, P-256, and Ed25519 keys for tests. */
export async function createLoopbackOidcIdp(
  options: LoopbackOidcIdpOptions = {},
): Promise<LoopbackOidcIdp> {
  const audience = options.audience ?? "https://app.example.invalid";
  const clientId = options.clientId ?? "local-admin";
  const defaultOrgId = options.defaultOrgId ?? "00000000-0000-4000-8000-000000000001";
  const defaultSubject = options.defaultSubject ?? "person-test";
  const defaultEmail = options.defaultEmail ?? "local@example.invalid";
  const callbackPath = options.callbackPath ?? "/auth/callback";

  const rsa = createSigningKey("RS256");
  const ec = createSigningKey("ES256");
  const ed = createSigningKey("EdDSA");

  let issuer = "";
  const state: LoopbackOidcIdpState = {
    keys: [rsa.jwk, ec.jwk, ed.jwk],
    metadataRequests: 0,
    fallbackRequests: 0,
    jwksRequests: 0,
    tokenRequests: 0,
    metadataStatus: 200,
    jwksStatus: 200,
    oversized: false,
    discoveryIssuer: undefined,
    alternateJwks: undefined,
    wrongNonce: false,
  };

  const pending = new Map<string, URLSearchParams>();

  function issue(claims: Record<string, unknown> = {}, key: LoopbackSigningKey = rsa): string {
    const now = Math.floor(Date.now() / 1000);
    const payload = {
      iss: issuer,
      aud: audience,
      sub: defaultSubject,
      org_id: defaultOrgId,
      iat: now - 1,
      nbf: now - 1,
      exp: now + 300,
      ...claims,
    };
    const input =
      encodeBase64UrlJson({ alg: key.alg, kid: key.kid, typ: "JWT" }) +
      "." +
      encodeBase64UrlJson(payload);
    const signature = sign(
      key.alg === "EdDSA" ? null : "sha256",
      Buffer.from(input),
      key.alg === "ES256" ? { key: key.privateKey, dsaEncoding: "ieee-p1363" } : key.privateKey,
    );
    return input + "." + signature.toString("base64url");
  }

  const server = createServer(async (req, res) => {
    const json = (status: number, value: unknown) => {
      res.writeHead(status, {
        "content-type": "application/json",
        "cache-control": "no-store",
        "access-control-allow-origin": "*",
      });
      res.end(JSON.stringify(value));
    };
    const url = new URL(req.url ?? "/", issuer);
    const path = url.pathname;

    if (
      path === "/.well-known/oauth-authorization-server" ||
      path === "/.well-known/openid-configuration"
    ) {
      if (path.endsWith("oauth-authorization-server")) {
        state.metadataRequests++;
        if (state.metadataStatus !== 200) return json(state.metadataStatus, {});
      } else {
        state.fallbackRequests++;
      }
      return json(200, {
        issuer: state.discoveryIssuer ?? issuer,
        jwks_uri: state.alternateJwks ?? issuer + "/.well-known/jwks.json",
        authorization_endpoint: issuer + "/authorize",
        token_endpoint: issuer + "/token",
      });
    }

    if (path === "/.well-known/jwks.json") {
      state.jwksRequests++;
      if (state.jwksStatus === 302) {
        res.writeHead(302, { location: issuer + "/other-keys" });
        res.end();
        return;
      }
      return json(state.jwksStatus, {
        keys: state.keys,
        ...(state.oversized ? { padding: "x".repeat(256 * 1024) } : {}),
      });
    }

    if (path === "/other-keys") return json(200, { keys: state.keys });

    if (path === "/authorize" && req.method === "GET") {
      const q = url.searchParams;
      if (
        q.get("response_type") !== "code" ||
        q.get("client_id") !== clientId ||
        !q.get("state") ||
        !q.get("nonce") ||
        !q.get("code_challenge") ||
        q.get("code_challenge_method") !== "S256" ||
        q.get("redirect_uri") !== issuer + callbackPath
      ) {
        return json(400, {});
      }
      const code = randomUUID();
      pending.set(code, q);
      const callback = new URL(callbackPath, issuer);
      callback.searchParams.set("code", code);
      callback.searchParams.set("state", q.get("state") ?? "");
      res.writeHead(302, { location: callback.href });
      res.end();
      return;
    }

    if (path === "/token" && req.method === "POST") {
      state.tokenRequests++;
      let body = "";
      for await (const chunk of req) body += chunk;
      const form = new URLSearchParams(body);
      const code = form.get("code") ?? "";
      const q = pending.get(code);
      pending.delete(code);
      const challenge = createHash("sha256")
        .update(form.get("code_verifier") ?? "")
        .digest("base64url");
      if (
        !q ||
        form.get("client_id") !== clientId ||
        form.get("grant_type") !== "authorization_code" ||
        form.get("redirect_uri") !== q.get("redirect_uri") ||
        q.get("code_challenge") !== challenge ||
        form.get("resource") !== q.get("resource") ||
        form.has("client_secret")
      ) {
        return json(400, { error: "invalid_grant" });
      }
      return json(200, {
        access_token: issue({ scope: q.get("scope") }),
        expires_in: 120,
        token_type: "Bearer",
        id_token: issue({
          aud: clientId,
          email: defaultEmail,
          nonce: state.wrongNonce ? "other" : q.get("nonce"),
        }),
      });
    }

    return json(404, {});
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });

  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("Loopback IdP could not start");
  }
  issuer = "http://127.0.0.1:" + address.port;

  return {
    issuer,
    audience,
    clientId,
    keys: { rsa, ec, ed },
    state,
    issue,
    createSigningKey,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}

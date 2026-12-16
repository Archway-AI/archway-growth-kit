import {
  createPublicKey,
  verify as verifySignature,
  type JsonWebKey,
  type KeyObject,
} from "node:crypto";

const MAX_TOKEN_BYTES = 8192;
const MAX_DOCUMENT_BYTES = 256 * 1024;
const FETCH_TIMEOUT_MS = 5000;
const DEFAULT_ACTIVE_STATES: ReadonlySet<string> = new Set([
  "active",
  "installed",
  "subscribed",
  "loading",
]);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface OidcVerifierConfig {
  readonly issuer: string;
  readonly audience: string;
  readonly jwksUrl?: string | undefined;
  readonly allowLocalHttp?: boolean | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly now?: (() => Date) | undefined;
  readonly cacheTtlMs?: number | undefined;
  readonly kidMissCooldownMs?: number | undefined;
}

export interface VerifiedOidcClaims {
  readonly subject: string;
  readonly orgId: string;
  readonly role: unknown;
  readonly orgRole: unknown;
  readonly scope: unknown;
}

export type OidcSessionRole = "owner" | "admin" | "viewer" | "unmapped_readonly";

export interface OidcTenantBinding {
  readonly id: string;
  readonly baseOrgId: string | null;
  readonly baseWorkspaceId?: string | null | undefined;
  readonly installState: string;
}

export interface OidcSessionInput {
  readonly kind: string;
  readonly token?: string | undefined;
  readonly tenantIdHeader?: string | undefined;
}

export interface OidcResolvedPrincipal {
  readonly baseOrgId: string;
  readonly baseWorkspaceId: string;
  readonly tenantId: string;
  readonly actorKind: "person";
  readonly actorId: string;
  readonly role: OidcSessionRole;
  readonly canProposeWrites: boolean;
}

export interface SessionResolver<TInput = OidcSessionInput, TPrincipal = OidcResolvedPrincipal> {
  resolve(input: TInput): Promise<TPrincipal | null>;
}

function safeUrl(value: string, allowLocalHttp: boolean): URL {
  const url = new URL(value);
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (
    url.username ||
    url.password ||
    url.hash ||
    (url.protocol !== "https:" && !(allowLocalHttp && local && url.protocol === "http:"))
  ) {
    throw new Error("OIDC URL requires HTTPS or explicitly allowed loopback HTTP");
  }
  return url;
}

function asObject(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function decodeSegment(value: string): Buffer | null {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const bytes = Buffer.from(value, "base64url");
  return bytes.toString("base64url") === value ? bytes : null;
}

function decodeObject(segment: string): Record<string, unknown> | null {
  try {
    const bytes = decodeSegment(segment);
    if (!bytes) return null;
    return asObject(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)));
  } catch {
    return null;
  }
}

type SupportedOidcAlg = "RS256" | "ES256" | "EdDSA";

interface CachedOidcKey {
  readonly alg: SupportedOidcAlg;
  readonly key: KeyObject;
}

function compileOidcJwk(jwk: Record<string, unknown>): CachedOidcKey | null {
  if (
    (jwk["use"] !== undefined && jwk["use"] !== "sig") ||
    ["d", "p", "q", "dp", "dq", "qi", "oth", "k"].some((field) => jwk[field] !== undefined) ||
    (jwk["key_ops"] !== undefined &&
      (!Array.isArray(jwk["key_ops"]) || !jwk["key_ops"].includes("verify")))
  ) {
    return null;
  }
  let inferredAlg: SupportedOidcAlg | null = null;
  if (jwk["kty"] === "RSA") inferredAlg = "RS256";
  else if (jwk["kty"] === "EC" && jwk["crv"] === "P-256") inferredAlg = "ES256";
  else if (jwk["kty"] === "OKP" && jwk["crv"] === "Ed25519") inferredAlg = "EdDSA";
  if (!inferredAlg || (jwk["alg"] !== undefined && jwk["alg"] !== inferredAlg)) return null;
  try {
    const key = createPublicKey({ key: jwk as JsonWebKey, format: "jwk" });
    if (
      inferredAlg === "RS256" &&
      (key.asymmetricKeyType !== "rsa" || (key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048)
    ) {
      return null;
    }
    if (
      inferredAlg === "ES256" &&
      (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1")
    ) {
      return null;
    }
    if (inferredAlg === "EdDSA" && key.asymmetricKeyType !== "ed25519") return null;
    return { alg: inferredAlg, key };
  } catch {
    return null;
  }
}

/** Verifies RFC 9068 / OIDC JWTs against bounded same-origin JWKS with key rotation cooldowns. */
export class OidcJwksVerifier {
  readonly #config: OidcVerifierConfig;
  readonly #fetch: typeof fetch;
  readonly #now: () => Date;
  readonly #issuerUrl: URL;
  readonly #ttl: number;
  readonly #cooldown: number;
  #knownKids: ReadonlySet<string> = new Set();
  #keyCache: ReadonlyMap<string, CachedOidcKey> = new Map();
  #loaded = false;
  #expiresAt = 0;
  #lastMiss = Number.NEGATIVE_INFINITY;
  #lastFailure = Number.NEGATIVE_INFINITY;
  #refresh: Promise<void> | undefined;

  constructor(config: OidcVerifierConfig) {
    if (
      !config.issuer ||
      config.issuer.trim() !== config.issuer ||
      !config.audience ||
      config.audience.trim() !== config.audience
    ) {
      throw new Error("OIDC issuer and audience are required");
    }
    this.#issuerUrl = safeUrl(config.issuer, config.allowLocalHttp === true);
    if (this.#issuerUrl.search) throw new Error("OIDC issuer URL cannot contain a query");
    if (config.jwksUrl) safeUrl(config.jwksUrl, config.allowLocalHttp === true);
    if (
      (config.cacheTtlMs !== undefined &&
        (!Number.isFinite(config.cacheTtlMs) || config.cacheTtlMs < 0)) ||
      (config.kidMissCooldownMs !== undefined &&
        (!Number.isFinite(config.kidMissCooldownMs) || config.kidMissCooldownMs < 0))
    ) {
      throw new Error("Invalid OIDC cache configuration");
    }
    this.#config = config;
    this.#fetch = config.fetchImpl ?? fetch;
    this.#now = config.now ?? (() => new Date());
    this.#ttl = Math.max(0, Math.min(config.cacheTtlMs ?? 300_000, 3_600_000));
    this.#cooldown = Math.max(30_000, config.kidMissCooldownMs ?? 30_000);
  }

  async #document(url: URL): Promise<Record<string, unknown>> {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(new Error("OIDC fetch timeout"));
      }, FETCH_TIMEOUT_MS);
    });
    const read = async (): Promise<Record<string, unknown>> => {
      const response = await this.#fetch(url.toString(), {
        method: "GET",
        redirect: "error",
        signal: controller.signal,
        headers: { accept: "application/json" },
      });
      if (!response.ok || !response.body) throw new Error("OIDC document unavailable");
      const declared = response.headers.get("content-length");
      if (declared !== null && (!/^\d+$/.test(declared) || Number(declared) > MAX_DOCUMENT_BYTES)) {
        throw new Error("OIDC document too large");
      }
      const reader = response.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      try {
        while (true) {
          const next = await reader.read();
          if (next.done) break;
          total += next.value.byteLength;
          if (total > MAX_DOCUMENT_BYTES) {
            await reader.cancel();
            throw new Error("OIDC document too large");
          }
          chunks.push(next.value);
        }
      } finally {
        reader.releaseLock();
      }
      const body = asObject(
        JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks))),
      );
      if (!body) throw new Error("Invalid OIDC document");
      return body;
    };
    try {
      return await Promise.race([read(), deadline]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      controller.abort();
    }
  }

  async #load(): Promise<void> {
    if (this.#refresh) return this.#refresh;
    if (this.#now().getTime() - this.#lastFailure < this.#cooldown) {
      throw new Error("OIDC fetch cooling down");
    }
    const task = (async () => {
      let jwksUrl: URL;
      if (this.#config.jwksUrl) {
        jwksUrl = safeUrl(this.#config.jwksUrl, this.#config.allowLocalHttp === true);
      } else {
        const { origin, pathname } = this.#issuerUrl;
        const path = pathname.replace(/\/+$/, "");
        const urls = new Set([
          origin + "/.well-known/oauth-authorization-server" + path,
          origin + path + "/.well-known/oauth-authorization-server",
          origin + path + "/.well-known/openid-configuration",
        ]);
        let metadata: Record<string, unknown> | undefined;
        for (const url of urls) {
          try {
            metadata = await this.#document(new URL(url));
            break;
          } catch {
            // Try the remaining well-known discovery endpoints on this issuer.
          }
        }
        if (!metadata) throw new Error("OIDC discovery unavailable");
        if (
          metadata["issuer"] !== this.#config.issuer ||
          typeof metadata["jwks_uri"] !== "string"
        ) {
          throw new Error("Invalid OIDC metadata");
        }
        jwksUrl = safeUrl(metadata["jwks_uri"], this.#config.allowLocalHttp === true);
        if (jwksUrl.origin !== this.#issuerUrl.origin) {
          throw new Error("OIDC JWKS origin mismatch");
        }
      }
      const document = await this.#document(jwksUrl);
      if (!Array.isArray(document["keys"]) || document["keys"].length > 100) {
        throw new Error("Invalid JWKS");
      }
      const keys = document["keys"].map(asObject);
      if (keys.some((key) => key === null)) throw new Error("Invalid JWKS");
      const knownKids = new Set<string>();
      const byKid = new Map<string, Record<string, unknown> | null>();
      for (const jwk of keys as Record<string, unknown>[]) {
        const kid = jwk["kid"];
        if (typeof kid !== "string") continue;
        knownKids.add(kid);
        byKid.set(kid, byKid.has(kid) ? null : jwk);
      }
      const keyCache = new Map<string, CachedOidcKey>();
      for (const [kid, jwk] of byKid) {
        if (!jwk) continue;
        const compiled = compileOidcJwk(jwk);
        if (compiled) keyCache.set(kid, compiled);
      }
      this.#knownKids = knownKids;
      this.#keyCache = keyCache;
      this.#loaded = true;
      this.#expiresAt = this.#now().getTime() + this.#ttl;
    })();
    this.#refresh = task;
    try {
      await task;
      this.#lastFailure = Number.NEGATIVE_INFINITY;
    } catch (error) {
      this.#lastFailure = this.#now().getTime();
      throw error;
    } finally {
      if (this.#refresh === task) this.#refresh = undefined;
    }
  }

  #key(kid: string, alg: string): KeyObject | null {
    const cached = this.#keyCache.get(kid);
    return cached && cached.alg === alg ? cached.key : null;
  }

  async verify(token: string): Promise<VerifiedOidcClaims | null> {
    try {
      if (Buffer.byteLength(token, "utf8") > MAX_TOKEN_BYTES) return null;
      const parts = token.split(".");
      if (parts.length !== 3) return null;
      const [encodedHeader, encodedClaims, encodedSignature] = parts as [string, string, string];
      const header = decodeObject(encodedHeader);
      const claims = decodeObject(encodedClaims);
      const signature = decodeSegment(encodedSignature);
      if (
        !header ||
        !claims ||
        !signature ||
        header["crit"] !== undefined ||
        typeof header["kid"] !== "string" ||
        !header["kid"].trim() ||
        header["kid"].trim() !== header["kid"] ||
        header["kid"].length > 256 ||
        typeof header["alg"] !== "string" ||
        !["RS256", "ES256", "EdDSA"].includes(header["alg"])
      ) {
        return null;
      }
      const alg = header["alg"];
      const kid = header["kid"];
      const loadedNow = !this.#loaded || this.#now().getTime() >= this.#expiresAt;
      if (loadedNow) await this.#load();
      let key = this.#key(kid, alg);
      if (!key && this.#refresh) {
        await this.#refresh;
        key = this.#key(kid, alg);
      }
      if (!loadedNow && !key && !this.#knownKids.has(kid)) {
        const now = this.#now().getTime();
        if (now - this.#lastMiss >= this.#cooldown) {
          this.#lastMiss = now;
          await this.#load();
          key = this.#key(kid, alg);
        }
      }
      if (!key) return null;
      const signed = Buffer.from(`${encodedHeader}.${encodedClaims}`);
      const valid =
        alg === "ES256"
          ? signature.length === 64 &&
            verifySignature("sha256", signed, { key, dsaEncoding: "ieee-p1363" }, signature)
          : verifySignature(alg === "EdDSA" ? null : "RSA-SHA256", signed, key, signature);
      if (!valid) return null;
      const now = this.#now().getTime() / 1000;
      const aud = claims["aud"];
      const exp = claims["exp"];
      const nbf = claims["nbf"];
      const iat = claims["iat"];
      const sub = claims["sub"];
      const org = claims["org_id"];
      const hasNbf = nbf !== undefined;
      const hasIat = iat !== undefined;
      if (
        !Number.isFinite(now) ||
        claims["iss"] !== this.#config.issuer ||
        !(
          aud === this.#config.audience ||
          (Array.isArray(aud) &&
            aud.every((item) => typeof item === "string") &&
            aud.includes(this.#config.audience))
        ) ||
        typeof exp !== "number" ||
        !Number.isSafeInteger(exp) ||
        exp <= now - 30 ||
        (!hasNbf && !hasIat) ||
        (hasNbf &&
          (typeof nbf !== "number" ||
            !Number.isSafeInteger(nbf) ||
            exp <= nbf ||
            nbf > now + 30)) ||
        (hasIat &&
          (typeof iat !== "number" ||
            !Number.isSafeInteger(iat) ||
            exp <= iat ||
            iat > now + 30)) ||
        typeof sub !== "string" ||
        !sub.trim() ||
        sub.trim() !== sub ||
        typeof org !== "string" ||
        !org.trim() ||
        org.trim() !== org
      ) {
        return null;
      }
      return {
        subject: sub,
        orgId: org,
        role: claims["role"],
        orgRole: claims["org_role"],
        scope: claims["scope"],
      };
    } catch {
      return null;
    }
  }
}

export interface OidcSessionResolverConfig {
  readonly verifier: OidcJwksVerifier;
  readonly getTenantById: (tenantId: string) => Promise<OidcTenantBinding | null>;
  readonly resolveTenantsByOrgId?:
    ((orgId: string) => Promise<readonly OidcTenantBinding[]>) | undefined;
  readonly writeScope?: string | undefined;
  readonly activeStates?: ReadonlySet<string> | undefined;
}

export function createOidcSessionResolver(
  config: OidcSessionResolverConfig,
): SessionResolver<OidcSessionInput, OidcResolvedPrincipal> {
  const activeStates = config.activeStates ?? DEFAULT_ACTIVE_STATES;
  return {
    async resolve(input): Promise<OidcResolvedPrincipal | null> {
      if (input.kind !== "oidc_bearer" || typeof input.token !== "string") return null;
      const claims = await config.verifier.verify(input.token);
      if (!claims) return null;
      try {
        let tenant: OidcTenantBinding | null = null;
        if (input.tenantIdHeader !== undefined) {
          if (!UUID.test(input.tenantIdHeader)) return null;
          tenant = await config.getTenantById(input.tenantIdHeader.toLowerCase());
          if (tenant?.id.toLowerCase() !== input.tenantIdHeader.toLowerCase()) return null;
        } else if (config.resolveTenantsByOrgId) {
          const active = (await config.resolveTenantsByOrgId(claims.orgId)).filter(
            (item) => item.baseOrgId === claims.orgId && activeStates.has(item.installState),
          );
          if (active.length !== 1) return null;
          tenant = active[0] ?? null;
        }
        if (
          !tenant ||
          tenant.baseOrgId !== claims.orgId ||
          !activeStates.has(tenant.installState)
        ) {
          return null;
        }
        const explicit = claims.role !== undefined || claims.orgRole !== undefined;
        const roles = [claims.role, claims.orgRole].filter((role) => role !== undefined);
        const role =
          roles.length > 0 && roles.every((item) => item === roles[0]) ? roles[0] : undefined;
        const scope =
          typeof claims.scope === "string"
            ? claims.scope.split(" ")
            : Array.isArray(claims.scope) && claims.scope.every((item) => typeof item === "string")
              ? claims.scope
              : [];
        let mapped: OidcSessionRole = "unmapped_readonly";
        if (role === "owner" || role === "admin") mapped = role;
        else if (role === "viewer" || role === "member") mapped = "viewer";
        else if (
          !explicit &&
          config.writeScope &&
          !/\s/.test(config.writeScope) &&
          scope.includes(config.writeScope)
        ) {
          mapped = "admin";
        }
        return {
          baseOrgId: claims.orgId,
          baseWorkspaceId: tenant.baseWorkspaceId ?? tenant.id,
          tenantId: tenant.id,
          actorKind: "person",
          actorId: claims.subject,
          role: mapped,
          canProposeWrites: mapped === "owner" || mapped === "admin",
        };
      } catch {
        return null;
      }
    },
  };
}

export function composeSessionResolvers<TInput, TPrincipal>(
  ...resolvers: readonly (SessionResolver<TInput, TPrincipal> | undefined)[]
): SessionResolver<TInput, TPrincipal> {
  return {
    async resolve(input) {
      for (const resolver of resolvers) {
        if (!resolver) continue;
        const principal = await resolver.resolve(input);
        if (principal) return principal;
      }
      return null;
    },
  };
}

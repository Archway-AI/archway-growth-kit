import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from "node:crypto";
import { chmod, mkdir, open, readFile, rename, rmdir, unlink } from "node:fs/promises";
import { join } from "node:path";
import { parseShopDomain, type ShopDomain } from "../hosts/shop-domain.ts";
import type { RefreshError, TokenRefresher } from "../oauth/refresh.ts";
import { err, ok, type Result } from "../result.ts";
import { Secret } from "../secret.ts";
import {
  parseDeployment,
  tenantKeyToString,
  type Deployment,
  type HostId,
} from "../tenancy/index.ts";
import type {
  CustodyExpectation,
  ExpiringToken,
  GrantRef,
  TokenCustody,
  TokenRecord,
} from "../tokens/index.ts";

export interface SecretManagerVersion {
  readonly payload: string;
  readonly etag: string;
}

export interface SecretManagerBackend {
  getSecretVersion(secretName: string): Promise<SecretManagerVersion | undefined>;
  putSecretVersion(
    secretName: string,
    payload: string,
    expectedEtag?: string | "none",
  ): Promise<boolean>;
  deleteSecret(secretName: string, expectedEtag?: string): Promise<boolean>;
}

export class InMemorySecretManagerBackend implements SecretManagerBackend {
  readonly #secrets = new Map<string, SecretManagerVersion>();

  async getSecretVersion(secretName: string): Promise<SecretManagerVersion | undefined> {
    return this.#secrets.get(secretName);
  }

  async putSecretVersion(
    secretName: string,
    payload: string,
    expectedEtag?: string | "none",
  ): Promise<boolean> {
    const existing = this.#secrets.get(secretName);
    if (expectedEtag === "none" && existing !== undefined) return false;
    if (expectedEtag !== undefined && expectedEtag !== "none" && existing?.etag !== expectedEtag) {
      return false;
    }
    this.#secrets.set(secretName, { payload, etag: randomUUID() });
    return true;
  }

  async deleteSecret(secretName: string, expectedEtag?: string): Promise<boolean> {
    const existing = this.#secrets.get(secretName);
    if (!existing) return false;
    if (expectedEtag !== undefined && existing.etag !== expectedEtag) return false;
    return this.#secrets.delete(secretName);
  }

  size(): number {
    return this.#secrets.size;
  }
}

interface EncryptedEnvelope {
  readonly v: 1;
  readonly etag: string;
  readonly iv: string;
  readonly tag: string;
  readonly ciphertext: string;
}

function masterKeyBytes(value: Buffer | string): Buffer {
  let key: Buffer;
  if (Buffer.isBuffer(value)) key = Buffer.from(value);
  else if (/^[0-9a-fA-F]{64}$/.test(value)) key = Buffer.from(value, "hex");
  else if (/^[A-Za-z0-9+/]{43}=?$/.test(value)) {
    key = Buffer.from(value, "base64");
    if (key.toString("base64").replace(/=+$/, "") !== value.replace(/=+$/, "")) {
      throw new Error("Invalid custody encryption key");
    }
  } else {
    throw new Error("Invalid custody encryption key");
  }
  if (key.length !== 32) throw new Error("Invalid custody encryption key length");
  return key;
}

function decodeBase64Strict(value: unknown): Buffer {
  if (
    typeof value !== "string" ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)
  ) {
    throw new Error("Invalid encrypted custody envelope");
  }
  return Buffer.from(value, "base64");
}

/** File custody requires a shared, durable filesystem with atomic mkdir and rename. */
export class EncryptedFileSecretManagerBackend implements SecretManagerBackend {
  readonly #dir: string;
  readonly #key: Buffer;

  constructor(options: { readonly dirPath: string; readonly masterKey: Buffer | string }) {
    if (!options.dirPath.trim()) throw new Error("Custody directory is required");
    this.#dir = options.dirPath;
    this.#key = masterKeyBytes(options.masterKey);
  }

  #path(name: string): string {
    return join(this.#dir, `${createHash("sha256").update(name).digest("hex")}.enc.json`);
  }

  async #prepare(): Promise<void> {
    await mkdir(this.#dir, { recursive: true, mode: 0o700 });
    await chmod(this.#dir, 0o700);
  }

  async #locked<T>(name: string, fn: () => Promise<T>): Promise<T> {
    await this.#prepare();
    const lock = `${this.#path(name)}.lock`;
    let acquired = false;
    for (let attempt = 0; attempt < 200; attempt++) {
      try {
        await mkdir(lock, { mode: 0o700 });
        acquired = true;
        break;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
        await new Promise((resolve) => setTimeout(resolve, 25));
      }
    }
    if (!acquired) throw new Error("Custody lock unavailable");
    try {
      return await fn();
    } finally {
      await rmdir(lock);
    }
  }

  async getSecretVersion(secretName: string): Promise<SecretManagerVersion | undefined> {
    let raw: string;
    try {
      raw = await readFile(this.#path(secretName), "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
      throw error;
    }
    try {
      const envelope = JSON.parse(raw) as Partial<EncryptedEnvelope>;
      if (envelope.v !== 1 || typeof envelope.etag !== "string" || !envelope.etag) {
        throw new Error();
      }
      const iv = decodeBase64Strict(envelope.iv);
      const tag = decodeBase64Strict(envelope.tag);
      const ciphertext = decodeBase64Strict(envelope.ciphertext);
      if (iv.length !== 12 || tag.length !== 16) throw new Error();
      const decipher = createDecipheriv("aes-256-gcm", this.#key, iv);
      decipher.setAAD(Buffer.from(JSON.stringify([secretName, envelope.etag])));
      decipher.setAuthTag(tag);
      const payload = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString(
        "utf8",
      );
      return { payload, etag: envelope.etag };
    } catch {
      throw new Error("Invalid or unauthenticated custody envelope");
    }
  }

  async putSecretVersion(
    secretName: string,
    payload: string,
    expectedEtag?: string | "none",
  ): Promise<boolean> {
    return this.#locked(secretName, async () => {
      const current = await this.getSecretVersion(secretName);
      if (
        expectedEtag === "none"
          ? current !== undefined
          : expectedEtag !== undefined && current?.etag !== expectedEtag
      ) {
        return false;
      }
      const etag = randomUUID();
      const iv = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", this.#key, iv);
      cipher.setAAD(Buffer.from(JSON.stringify([secretName, etag])));
      const ciphertext = Buffer.concat([cipher.update(payload, "utf8"), cipher.final()]);
      const envelope: EncryptedEnvelope = {
        v: 1,
        etag,
        iv: iv.toString("base64"),
        tag: cipher.getAuthTag().toString("base64"),
        ciphertext: ciphertext.toString("base64"),
      };
      const path = this.#path(secretName);
      const temp = `${path}.${randomUUID()}.tmp`;
      let renamed = false;
      try {
        const file = await open(temp, "wx", 0o600);
        try {
          await file.writeFile(JSON.stringify(envelope), "utf8");
          await file.sync();
        } finally {
          await file.close();
        }
        await rename(temp, path);
        renamed = true;
        const dir = await open(this.#dir, "r");
        try {
          await dir.sync();
        } finally {
          await dir.close();
        }
      } finally {
        if (!renamed) {
          await unlink(temp).catch((error: NodeJS.ErrnoException) => {
            if (error.code !== "ENOENT") throw error;
          });
        }
      }
      return true;
    });
  }

  async deleteSecret(secretName: string, expectedEtag?: string): Promise<boolean> {
    return this.#locked(secretName, async () => {
      const current = await this.getSecretVersion(secretName);
      if (!current || (expectedEtag !== undefined && current.etag !== expectedEtag)) return false;
      await unlink(this.#path(secretName));
      const dir = await open(this.#dir, "r");
      try {
        await dir.sync();
      } finally {
        await dir.close();
      }
      return true;
    });
  }
}

export class HttpSecretManagerBackend implements SecretManagerBackend {
  readonly #baseUrl: string;
  readonly #bearer: Secret;
  readonly #fetch: typeof fetch;

  constructor(options: {
    readonly baseUrl: string;
    readonly bearerToken: Secret;
    readonly allowLocalHttp?: boolean | undefined;
    readonly fetchImpl?: typeof fetch | undefined;
  }) {
    if (!URL.canParse(options.baseUrl)) throw new Error("Invalid secret manager URL");
    const url = new URL(options.baseUrl);
    const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    if (
      url.username ||
      url.password ||
      url.search ||
      url.hash ||
      (url.protocol !== "https:" && !(options.allowLocalHttp && url.protocol === "http:" && local))
    ) {
      throw new Error("Secret manager URL must be HTTPS (or explicitly allowed loopback HTTP)");
    }
    this.#baseUrl = url.toString().replace(/\/+$/, "");
    this.#bearer = options.bearerToken;
    this.#fetch = options.fetchImpl ?? fetch;
  }

  async #request(
    name: string,
    method: "GET" | "PUT" | "DELETE",
    options: { readonly payload?: string; readonly expectedEtag?: string } = {},
  ): Promise<Response> {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.#bearer.reveal()}`,
      Accept: "application/json",
    };
    if (options.payload !== undefined) headers["Content-Type"] = "application/json";
    if (options.expectedEtag === "none") headers["If-None-Match"] = "*";
    else if (options.expectedEtag !== undefined) headers["If-Match"] = options.expectedEtag;
    return this.#fetch(`${this.#baseUrl}/secrets/${encodeURIComponent(name)}`, {
      method,
      headers,
      ...(options.payload !== undefined
        ? { body: JSON.stringify({ payload: options.payload }) }
        : {}),
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    }).catch(() => {
      throw new Error("Secret manager request failed");
    });
  }

  async getSecretVersion(name: string): Promise<SecretManagerVersion | undefined> {
    const response = await this.#request(name, "GET");
    if (response.status === 404) return undefined;
    if (!response.ok) throw new Error(`Secret manager GET failed (${response.status})`);
    const body: unknown = await response.json().catch(() => null);
    if (
      !body ||
      typeof body !== "object" ||
      typeof (body as Record<string, unknown>)["payload"] !== "string" ||
      typeof (body as Record<string, unknown>)["etag"] !== "string" ||
      !(body as Record<string, string>)["etag"]
    ) {
      throw new Error("Invalid secret manager response");
    }
    return body as SecretManagerVersion;
  }

  async putSecretVersion(
    name: string,
    payload: string,
    expectedEtag?: string | "none",
  ): Promise<boolean> {
    const response = await this.#request(name, "PUT", {
      payload,
      ...(expectedEtag !== undefined ? { expectedEtag } : {}),
    });
    if (response.status === 409 || response.status === 412) return false;
    if (!response.ok) throw new Error(`Secret manager PUT failed (${response.status})`);
    return true;
  }

  async deleteSecret(name: string, expectedEtag?: string): Promise<boolean> {
    const response = await this.#request(
      name,
      "DELETE",
      expectedEtag !== undefined ? { expectedEtag } : {},
    );
    if (response.status === 404 || response.status === 409 || response.status === 412) return false;
    if (!response.ok) throw new Error(`Secret manager DELETE failed (${response.status})`);
    return true;
  }
}

interface SerializedTokenPayload {
  readonly mode: TokenRecord["mode"];
  readonly shop: string;
  readonly host: HostId;
  readonly deployment: string;
  readonly accessToken: string;
  readonly scopes: readonly string[];
  readonly obtainedAt: string;
  readonly grantId: string;
  readonly expiresAt?: string;
  readonly refreshToken?: string;
  readonly refreshTokenExpiresAt?: string;
}

function serializeTokenRecord(record: TokenRecord): string {
  const payload: SerializedTokenPayload =
    record.mode === "expiring"
      ? {
          mode: "expiring",
          shop: record.shop,
          host: record.host,
          deployment: record.deployment,
          accessToken: record.accessToken.reveal(),
          scopes: [...record.scopes],
          obtainedAt: record.obtainedAt.toISOString(),
          grantId: record.grantId,
          expiresAt: record.expiresAt.toISOString(),
          refreshToken: record.refreshToken.reveal(),
          refreshTokenExpiresAt: record.refreshTokenExpiresAt.toISOString(),
        }
      : {
          mode: "non-expiring",
          shop: record.shop,
          host: record.host,
          deployment: record.deployment,
          accessToken: record.accessToken.reveal(),
          scopes: [...record.scopes],
          obtainedAt: record.obtainedAt.toISOString(),
          grantId: record.grantId,
        };
  return JSON.stringify(payload);
}

function deserializeTokenRecord(payload: string): TokenRecord | undefined {
  try {
    const parsed = JSON.parse(payload) as Partial<SerializedTokenPayload>;
    if (
      (parsed.mode !== "expiring" && parsed.mode !== "non-expiring") ||
      (parsed.host !== "shopify" && parsed.host !== "commerce") ||
      typeof parsed.accessToken !== "string" ||
      !parsed.accessToken.trim() ||
      !Array.isArray(parsed.scopes) ||
      !parsed.scopes.every((scope) => typeof scope === "string") ||
      typeof parsed.obtainedAt !== "string" ||
      !Number.isFinite(Date.parse(parsed.obtainedAt)) ||
      typeof parsed.grantId !== "string" ||
      !parsed.grantId
    ) {
      return undefined;
    }
    const shop = parseShopDomain(parsed.shop);
    const deployment = parseDeployment(parsed.host, parsed.deployment);
    if (!shop.ok || !deployment.ok) return undefined;
    const base = {
      shop: shop.value,
      host: parsed.host,
      deployment: deployment.value,
      accessToken: new Secret(parsed.accessToken),
      scopes: parsed.scopes.map(String),
      obtainedAt: new Date(parsed.obtainedAt),
      grantId: parsed.grantId,
    };
    if (parsed.mode === "expiring") {
      if (
        typeof parsed.expiresAt !== "string" ||
        !Number.isFinite(Date.parse(parsed.expiresAt)) ||
        typeof parsed.refreshToken !== "string" ||
        !parsed.refreshToken.trim() ||
        typeof parsed.refreshTokenExpiresAt !== "string" ||
        !Number.isFinite(Date.parse(parsed.refreshTokenExpiresAt))
      ) {
        return undefined;
      }
      return {
        ...base,
        mode: "expiring",
        expiresAt: new Date(parsed.expiresAt),
        refreshToken: new Secret(parsed.refreshToken),
        refreshTokenExpiresAt: new Date(parsed.refreshTokenExpiresAt),
      };
    }
    return { ...base, mode: "non-expiring" };
  } catch {
    return undefined;
  }
}

function sameExpectedToken(
  held: TokenRecord | undefined,
  expect: CustodyExpectation | undefined,
): boolean {
  return (
    expect === undefined ||
    (expect === "none"
      ? held === undefined
      : held !== undefined && held.accessToken.reveal() === expect.accessToken.reveal())
  );
}

/** Secret-manager-backed TokenCustody enforcing ETag + access-token CAS and grantId-guarded deletion. */
export class SecretManagerTokenCustody implements TokenCustody {
  readonly #backend: SecretManagerBackend;
  readonly #prefix: string;

  constructor(options: { readonly backend: SecretManagerBackend; readonly prefix?: string }) {
    this.#backend = options.backend;
    this.#prefix = options.prefix ?? "archway/host-kit";
  }

  #secretName(grant: GrantRef): string {
    return `${this.#prefix}/${encodeURIComponent(tenantKeyToString(grant.tenant))}/${encodeURIComponent(grant.app)}`;
  }

  async get(grant: GrantRef): Promise<TokenRecord | undefined> {
    const version = await this.#backend.getSecretVersion(this.#secretName(grant));
    if (!version) return undefined;
    return deserializeTokenRecord(version.payload);
  }

  async put(grant: GrantRef, record: TokenRecord, expect?: CustodyExpectation): Promise<boolean> {
    const name = this.#secretName(grant);
    const serialized = serializeTokenRecord(record);
    if (expect === undefined) {
      return this.#backend.putSecretVersion(name, serialized);
    }
    const current = await this.#backend.getSecretVersion(name);
    const held = current ? deserializeTokenRecord(current.payload) : undefined;
    if (current && !held) throw new Error("Invalid stored grant");
    if (!sameExpectedToken(held, expect)) return false;
    return this.#backend.putSecretVersion(name, serialized, current ? current.etag : "none");
  }

  async delete(grant: GrantRef, expect?: { readonly grantId: string }): Promise<boolean> {
    const name = this.#secretName(grant);
    const current = await this.#backend.getSecretVersion(name);
    if (!current) return false;
    const held = deserializeTokenRecord(current.payload);
    if (!held) return false;
    if (expect && held.grantId !== expect.grantId) return false;
    return this.#backend.deleteSecret(name, current.etag);
  }
}

export async function storeNewestToken(
  custody: TokenCustody,
  grant: GrantRef,
  record: TokenRecord,
): Promise<boolean> {
  for (let attempt = 0; attempt < 3; attempt++) {
    const held = await custody.get(grant);
    if (await custody.put(grant, record, held ?? "none")) return true;
  }
  return false;
}

export interface AdvisoryLockRunner {
  runWithLock<T>(lockKey: string, fn: () => Promise<T>): Promise<T>;
}

export class InMemoryAdvisoryLockRunner implements AdvisoryLockRunner {
  readonly #tails = new Map<string, Promise<void>>();

  async runWithLock<T>(lockKey: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.#tails.get(lockKey) ?? Promise.resolve();
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = previous.then(() => next);
    this.#tails.set(lockKey, tail);
    await previous;
    try {
      return await fn();
    } finally {
      release();
      if (this.#tails.get(lockKey) === tail) {
        this.#tails.delete(lockKey);
      }
    }
  }
}

export interface RefreshedTokenPayload {
  readonly accessToken: Secret;
  readonly refreshToken: Secret;
  readonly expiresAt: Date;
  readonly refreshTokenExpiresAt: Date;
  readonly scopes?: readonly string[] | undefined;
}

export type RefreshTransport = (input: {
  readonly shop: ShopDomain;
  readonly refreshToken: Secret;
}) => Promise<
  Result<RefreshedTokenPayload, "refresh_refused" | "refresh_unavailable" | "unknown_shop">
>;

export interface CrossProcessTokenRefresherDeps {
  readonly hostId: HostId;
  readonly deployment: Deployment;
  readonly custody: TokenCustody;
  readonly advisoryLock: AdvisoryLockRunner;
  readonly refreshTransport: RefreshTransport;
  readonly now?: (() => Date) | undefined;
  readonly skewMs?: number | undefined;
}

/** Single-flight OAuth token refresher guarded by a cross-process advisory lock and CAS put. */
export class CrossProcessTokenRefresher implements TokenRefresher {
  readonly #hostId: HostId;
  readonly #deployment: Deployment;
  readonly #custody: TokenCustody;
  readonly #advisoryLock: AdvisoryLockRunner;
  readonly #refreshTransport: RefreshTransport;
  readonly #now: () => Date;
  readonly #skewMs: number;
  readonly #inFlight = new Map<string, Promise<Result<TokenRecord, RefreshError>>>();

  constructor(deps: CrossProcessTokenRefresherDeps) {
    this.#hostId = deps.hostId;
    this.#deployment = deps.deployment;
    this.#custody = deps.custody;
    this.#advisoryLock = deps.advisoryLock;
    this.#refreshTransport = deps.refreshTransport;
    this.#now = deps.now ?? (() => new Date());
    this.#skewMs = deps.skewMs ?? 35 * 60_000;
  }

  ensureFresh(grant: GrantRef, shop: ShopDomain): Promise<Result<TokenRecord, RefreshError>> {
    const key = `${tenantKeyToString(grant.tenant)}|${grant.app}|${shop}`;
    const running = this.#inFlight.get(key);
    if (running) return running;
    const promise = this.#refreshChecked(grant, shop).finally(() => {
      this.#inFlight.delete(key);
    });
    this.#inFlight.set(key, promise);
    return promise;
  }

  async #refreshChecked(
    grant: GrantRef,
    shop: ShopDomain,
  ): Promise<Result<TokenRecord, RefreshError>> {
    const initial = await this.#custody.get(grant);
    if (!initial) return err("no_token");
    if (initial.shop !== shop) return err("shop_mismatch");
    if (initial.host !== this.#hostId || initial.deployment !== this.#deployment) {
      return err("host_mismatch");
    }
    if (initial.mode === "non-expiring") return ok(initial);
    if (this.#now().getTime() + this.#skewMs < initial.expiresAt.getTime()) return ok(initial);

    const lockKey = `token_refresh:${tenantKeyToString(grant.tenant)}:${grant.app}`;
    return this.#advisoryLock.runWithLock(lockKey, async () => {
      const record = await this.#custody.get(grant);
      if (!record) return err("no_token");
      if (record.shop !== shop) return err("shop_mismatch");
      if (record.host !== this.#hostId || record.deployment !== this.#deployment) {
        return err("host_mismatch");
      }
      if (record.mode === "non-expiring") return ok(record);
      if (this.#now().getTime() + this.#skewMs < record.expiresAt.getTime()) return ok(record);
      if (this.#now() >= record.refreshTokenExpiresAt) return err("refresh_token_expired");

      const refreshed = await this.#refreshTransport({ shop, refreshToken: record.refreshToken });
      if (!refreshed.ok) return err(refreshed.error);

      const next: ExpiringToken = {
        mode: "expiring",
        shop: record.shop,
        host: record.host,
        deployment: record.deployment,
        accessToken: refreshed.value.accessToken,
        refreshToken: refreshed.value.refreshToken,
        expiresAt: refreshed.value.expiresAt,
        refreshTokenExpiresAt: refreshed.value.refreshTokenExpiresAt,
        scopes: refreshed.value.scopes ?? record.scopes,
        obtainedAt: this.#now(),
        grantId: record.grantId,
      };

      if (await this.#custody.put(grant, next, record)) return ok(next);
      const current = await this.#custody.get(grant);
      if (!current) return err("no_token");
      if (current.shop !== shop) return err("shop_mismatch");
      if (current.host !== this.#hostId || current.deployment !== this.#deployment) {
        return err("host_mismatch");
      }
      if (current.mode === "expiring" && current.expiresAt.getTime() <= this.#now().getTime()) {
        return err("refresh_unavailable");
      }
      return ok(current);
    });
  }
}

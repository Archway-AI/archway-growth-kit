import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import {
  CrossProcessTokenRefresher,
  EncryptedFileSecretManagerBackend,
  HttpSecretManagerBackend,
  InMemoryAdvisoryLockRunner,
  InMemorySecretManagerBackend,
  SecretManagerTokenCustody,
  storeNewestToken,
} from "../src/custody/index.ts";
import { parseShopDomain } from "../src/hosts/shop-domain.ts";
import { ok } from "../src/result.ts";
import { Secret } from "../src/secret.ts";
import { parseTenantKey, SHOPIFY_DEPLOYMENT } from "../src/tenancy/index.ts";
import type { ExpiringToken, GrantRef } from "../src/tokens/index.ts";

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

function makeGrant(shopId = "1001"): GrantRef {
  const tenant = parseTenantKey({
    kind: "shop",
    host: "shopify",
    deployment: SHOPIFY_DEPLOYMENT,
    shopId,
  });
  if (!tenant.ok) throw new Error("unexpected tenant error");
  return { tenant: tenant.value, app: "reviews" };
}

function makeExpiringRecord(options: {
  readonly accessToken: string;
  readonly refreshToken?: string;
  readonly grantId?: string;
  readonly expiresAt?: Date;
  readonly refreshTokenExpiresAt?: Date;
}): ExpiringToken {
  const shop = parseShopDomain("demo-shop.myshopify.com");
  if (!shop.ok) throw new Error("unexpected shop error");
  return {
    mode: "expiring",
    shop: shop.value,
    host: "shopify",
    deployment: SHOPIFY_DEPLOYMENT,
    accessToken: new Secret(options.accessToken),
    refreshToken: new Secret(options.refreshToken ?? "refresh_token_v1"),
    scopes: ["read_products"],
    obtainedAt: new Date("2026-12-16T00:00:00.000Z"),
    expiresAt: options.expiresAt ?? new Date("2026-12-16T01:00:00.000Z"),
    refreshTokenExpiresAt: options.refreshTokenExpiresAt ?? new Date("2027-03-16T00:00:00.000Z"),
    grantId: options.grantId ?? "grant-1",
  };
}

describe("@archwayai/host-kit/custody", () => {
  it("encrypts secrets at rest with 0700/0600 permissions, AAD binding, and ETag CAS", async () => {
    const dir = mkdtempSync(join(tmpdir(), "host-kit-custody-"));
    tempDirs.push(dir);
    const keyHex = randomBytes(32).toString("hex");
    const backend = new EncryptedFileSecretManagerBackend({ dirPath: dir, masterKey: keyHex });

    expect(await backend.getSecretVersion("app/t1")).toBeUndefined();
    expect(await backend.putSecretVersion("app/t1", '{"secret":"alpha"}', "none")).toBe(true);
    expect(await backend.putSecretVersion("app/t1", '{"secret":"beta"}', "none")).toBe(false);

    const v1 = await backend.getSecretVersion("app/t1");
    expect(v1?.payload).toBe('{"secret":"alpha"}');
    expect(statSync(dir).mode & 0o777).toBe(0o700);

    expect(await backend.putSecretVersion("app/t1", '{"secret":"gamma"}', "wrong-etag")).toBe(
      false,
    );
    expect(await backend.putSecretVersion("app/t1", '{"secret":"gamma"}', v1!.etag)).toBe(true);

    const v2 = await backend.getSecretVersion("app/t1");
    expect(v2?.payload).toBe('{"secret":"gamma"}');
    expect(v2?.etag).not.toBe(v1?.etag);

    const wrongKeyBackend = new EncryptedFileSecretManagerBackend({
      dirPath: dir,
      masterKey: randomBytes(32),
    });
    await expect(wrongKeyBackend.getSecretVersion("app/t1")).rejects.toThrow(
      /unauthenticated custody envelope/i,
    );

    const files = await import("node:fs").then((fs) =>
      fs.readdirSync(dir).filter((name) => name.endsWith(".enc.json")),
    );
    expect(files).toHaveLength(1);
    const encPath = join(dir, files[0]!);
    expect(statSync(encPath).mode & 0o777).toBe(0o600);
    const rawOnDisk = readFileSync(encPath, "utf8");
    expect(rawOnDisk).not.toContain("gamma");

    writeFileSync(encPath, rawOnDisk.replace('"v":1', '"v":2'));
    await expect(backend.getSecretVersion("app/t1")).rejects.toThrow(
      /unauthenticated custody envelope/i,
    );

    writeFileSync(encPath, rawOnDisk);
    expect(await backend.deleteSecret("app/t1", "wrong-etag")).toBe(false);
    expect(await backend.deleteSecret("app/t1", v2!.etag)).toBe(true);
    expect(await backend.getSecretVersion("app/t1")).toBeUndefined();
  });

  it("enforces HTTPS or explicit loopback HTTP and ETag CAS on HttpSecretManagerBackend", async () => {
    expect(
      () =>
        new HttpSecretManagerBackend({
          baseUrl: "http://vault.example.invalid",
          bearerToken: new Secret("vault-bearer-token"),
        }),
    ).toThrow(/HTTPS/i);

    expect(
      () =>
        new HttpSecretManagerBackend({
          baseUrl: "https://user:pass@vault.example.invalid",
          bearerToken: new Secret("vault-bearer-token"),
        }),
    ).toThrow(/HTTPS/i);

    const calls: { method: string; headers: Headers; url: string }[] = [];
    const store = new Map<string, { payload: string; etag: string }>();
    const backend = new HttpSecretManagerBackend({
      baseUrl: "http://127.0.0.1:9999/",
      bearerToken: new Secret("vault-bearer-token"),
      allowLocalHttp: true,
      fetchImpl: async (input, init) => {
        const url = String(input);
        const method = init?.method ?? "GET";
        const headers = new Headers(init?.headers);
        calls.push({ method, headers, url });
        const key = decodeURIComponent(url.split("/secrets/")[1] ?? "");
        const current = store.get(key);
        if (method === "GET") {
          if (!current) return new Response(null, { status: 404 });
          return Response.json(current);
        }
        if (method === "PUT") {
          if (headers.get("if-none-match") === "*" && current) {
            return new Response(null, { status: 412 });
          }
          if (headers.get("if-match") && headers.get("if-match") !== current?.etag) {
            return new Response(null, { status: 412 });
          }
          const body = JSON.parse(String(init?.body)) as { payload: string };
          store.set(key, { payload: body.payload, etag: `etag-${calls.length}` });
          return new Response(null, { status: 204 });
        }
        if (method === "DELETE") {
          if (!current || (headers.get("if-match") && headers.get("if-match") !== current.etag)) {
            return new Response(null, { status: 412 });
          }
          store.delete(key);
          return new Response(null, { status: 204 });
        }
        return new Response(null, { status: 405 });
      },
    });

    expect(await backend.putSecretVersion("k1", "p1", "none")).toBe(true);
    expect(await backend.putSecretVersion("k1", "p2", "none")).toBe(false);
    const read = await backend.getSecretVersion("k1");
    expect(read?.payload).toBe("p1");
    expect(await backend.putSecretVersion("k1", "p2", read!.etag)).toBe(true);
    const updated = await backend.getSecretVersion("k1");
    expect(updated?.payload).toBe("p2");
    expect(await backend.deleteSecret("k1", updated!.etag)).toBe(true);
    expect(await backend.getSecretVersion("k1")).toBeUndefined();
    expect(calls.every((c) => c.headers.get("authorization") === "Bearer vault-bearer-token")).toBe(
      true,
    );
  });

  it("enforces token CAS, grantId-guarded deletion, and storeNewestToken on SecretManagerTokenCustody", async () => {
    const backend = new InMemorySecretManagerBackend();
    const custody = new SecretManagerTokenCustody({ backend, prefix: "test-app" });
    const grant = makeGrant("42");

    const r1 = makeExpiringRecord({ accessToken: "token_alpha", grantId: "g1" });
    const r2 = makeExpiringRecord({ accessToken: "token_beta", grantId: "g2" });

    expect(await custody.put(grant, r1, "none")).toBe(true);
    expect(await custody.put(grant, r2, "none")).toBe(false);
    expect(await custody.put(grant, r2, r1)).toBe(true);
    expect((await custody.get(grant))?.accessToken.reveal()).toBe("token_beta");

    expect(await custody.delete(grant, { grantId: "g1" })).toBe(false);
    expect(await custody.get(grant)).toBeDefined();

    const r3 = makeExpiringRecord({ accessToken: "token_gamma", grantId: "g3" });
    expect(await storeNewestToken(custody, grant, r3)).toBe(true);
    expect((await custody.get(grant))?.grantId).toBe("g3");
    expect(await custody.delete(grant, { grantId: "g3" })).toBe(true);
    expect(await custody.get(grant)).toBeUndefined();
  });

  it("serializes concurrent token refreshes across refreshers and never overwrites a concurrent reinstall", async () => {
    const backend = new InMemorySecretManagerBackend();
    const custody = new SecretManagerTokenCustody({ backend });
    const advisoryLock = new InMemoryAdvisoryLockRunner();
    const grant = makeGrant("99");
    const now = new Date("2026-12-16T00:50:00.000Z");

    const nearExpiry = makeExpiringRecord({
      accessToken: "expiring_token_1",
      refreshToken: "refresh_1",
      grantId: "g-orig",
      expiresAt: new Date("2026-12-16T01:00:00.000Z"),
    });
    await custody.put(grant, nearExpiry);

    let refreshCalls = 0;
    const makeRefresher = () =>
      new CrossProcessTokenRefresher({
        hostId: "shopify",
        deployment: SHOPIFY_DEPLOYMENT,
        custody,
        advisoryLock,
        now: () => now,
        refreshTransport: async () => {
          refreshCalls += 1;
          await new Promise((resolve) => setTimeout(resolve, 15));
          return ok({
            accessToken: new Secret(`refreshed_token_${refreshCalls}`),
            refreshToken: new Secret(`refresh_${refreshCalls + 1}`),
            expiresAt: new Date("2026-12-16T03:00:00.000Z"),
            refreshTokenExpiresAt: new Date("2027-03-16T00:00:00.000Z"),
          });
        },
      });

    const rA = makeRefresher();
    const rB = makeRefresher();
    const [resA, resB] = await Promise.all([
      rA.ensureFresh(grant, nearExpiry.shop),
      rB.ensureFresh(grant, nearExpiry.shop),
    ]);

    expect(refreshCalls).toBe(1);
    expect(resA.ok && resA.value.accessToken.reveal()).toBe("refreshed_token_1");
    expect(resB.ok && resB.value.accessToken.reveal()).toBe("refreshed_token_1");

    const reinstallRecord = makeExpiringRecord({
      accessToken: "reinstalled_token",
      refreshToken: "refresh_reinstall",
      grantId: "g-reinstall",
      expiresAt: new Date("2026-12-16T05:00:00.000Z"),
    });
    const staleBeforeReinstall = makeExpiringRecord({
      accessToken: "old_token_2",
      refreshToken: "refresh_old_2",
      grantId: "g-old-2",
      expiresAt: new Date("2026-12-16T01:00:00.000Z"),
    });
    await custody.put(grant, staleBeforeReinstall);

    const racingRefresher = new CrossProcessTokenRefresher({
      hostId: "shopify",
      deployment: SHOPIFY_DEPLOYMENT,
      custody,
      advisoryLock,
      now: () => now,
      refreshTransport: async () => {
        await custody.put(grant, reinstallRecord);
        return ok({
          accessToken: new Secret("stale_refresh_winner_should_not_land"),
          refreshToken: new Secret("stale_refresh_rt"),
          expiresAt: new Date("2026-12-16T03:00:00.000Z"),
          refreshTokenExpiresAt: new Date("2027-03-16T00:00:00.000Z"),
        });
      },
    });

    const raceResult = await racingRefresher.ensureFresh(grant, nearExpiry.shop);
    expect(raceResult.ok && raceResult.value.accessToken.reveal()).toBe("reinstalled_token");
    expect((await custody.get(grant))?.grantId).toBe("g-reinstall");
  });
});

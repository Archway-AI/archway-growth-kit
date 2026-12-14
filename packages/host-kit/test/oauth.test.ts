import { describe, expect, it } from "vitest";
import {
  beginOAuth,
  completeOAuth,
  createMemoryOAuthStateStore,
  createTokenRefresher,
  type OAuthDeps,
} from "../src/oauth/index.ts";
import { createFakeBrowser, type FakeBrowser } from "../src/testing/fake-browser.ts";
import { createFakeWorld, WORLD_CALLBACK_PATH, type FakeWorld } from "../src/testing/world.ts";
import { probeInstall, uninstallApp } from "../src/hosts/index.ts";
import { Secret } from "../src/secret.ts";
import { tenantKeyToString } from "../src/tenancy/index.ts";

const APP = "reviews";
const KINDS = ["shopify", "commerce"] as const;

function depsFor(world: FakeWorld, extra: Partial<OAuthDeps> = {}): OAuthDeps {
  return {
    host: world.host,
    states: createMemoryOAuthStateStore(),
    custody: world.custody,

    callbackPath: WORLD_CALLBACK_PATH,
    ...extra,
  };
}

/** The owner's side: ask the app to begin, send the browser to the host, approve, and come back. */
async function begin(
  world: FakeWorld,
  deps: OAuthDeps,
  browser: FakeBrowser,
  sessionId: string,
  shopIndex = 0,
) {
  const shop = world.shop(shopIndex);
  const started = await beginOAuth(deps, {
    request: browser.request(`https://app.example/auth?shop=${shop}`),
    shop,
    sessionId,
    app: APP,
  });
  if (!started.ok) throw new Error(`begin refused: ${started.error}`);
  browser.receive(started.value.setCookie);
  return started.value;
}

async function install(
  world: FakeWorld,
  deps: OAuthDeps,
  browser: FakeBrowser,
  sessionId: string,
  shopIndex = 0,
) {
  const started = await begin(world, deps, browser, sessionId, shopIndex);
  const { callbackUrl } = world.fake.consent(started.redirectTo);
  return completeOAuth(deps, {
    priorState: "absent",
    request: browser.request(callbackUrl),
    sessionId,
    app: APP,
  });
}

describe.each(KINDS)("%s: begin", (kind) => {
  it("sends the browser to the host's consent screen with a state and the app's client id", async () => {
    const world = createFakeWorld(kind);
    const started = await begin(world, depsFor(world), createFakeBrowser(), "session-1");
    const url = new URL(started.redirectTo);
    expect(url.pathname).toBe("/admin/oauth/authorize");
    expect(url.host).toBe(kind === "shopify" ? world.shop() : new URL(world.fake.origin).host);
    expect(url.searchParams.get("client_id")).toBe(world.fake.apps[0]!.clientId);
    expect(url.searchParams.get("state")).toMatch(/^[A-Za-z0-9-]{8,}$/);
    expect(url.searchParams.get("redirect_uri")).toBe(`https://app.example${WORLD_CALLBACK_PATH}`);
  });

  it("sets the library's signed state cookie, tied to the browser", async () => {
    const world = createFakeWorld(kind);
    const browser = createFakeBrowser();
    await begin(world, depsFor(world), browser, "session-1");
    expect(browser.cookieNames()).toContain("shopify_app_state");
  });

  it("makes the state cookie last as long as the state does, not the library's 60 seconds", async () => {
    const world = createFakeWorld(kind);
    const started = await beginOAuth(depsFor(world, { stateTtlMs: 8 * 60_000 }), {
      request: createFakeBrowser().request("https://app.example/auth"),
      shop: world.shop(),
      sessionId: "s",
      app: APP,
    });
    if (!started.ok) throw new Error("begin refused");
    expect(started.value.setCookie).toHaveLength(2);
    for (const line of started.value.setCookie) {
      const expires = /expires=([^;]+)/i.exec(line)?.[1];
      expect(expires, line).toBeDefined();
      const left = new Date(expires!).getTime() - Date.now();
      expect(left).toBeGreaterThan(8 * 60_000 - 3_000);
      expect(left).toBeLessThanOrEqual(8 * 60_000 + 1_000);
    }
  });

  it("refuses a shop name that is not a shop domain", async () => {
    const world = createFakeWorld(kind);
    const result = await beginOAuth(depsFor(world), {
      request: createFakeBrowser().request("https://app.example/auth"),
      shop: "evil.example.com",
      sessionId: "s",
      app: APP,
    });
    expect(result).toEqual({ ok: false, error: "invalid_shop" });
  });

  it("refuses a request that looks like a bot", async () => {
    const world = createFakeWorld(kind);
    const result = await beginOAuth(depsFor(world), {
      request: new Request("https://app.example/auth", { headers: { "user-agent": "curl/8.0" } }),
      shop: world.shop(),
      sessionId: "s",
      app: APP,
    });
    expect(result).toEqual({ ok: false, error: "bot_detected" });
  });
});

describe("begin on Commerce", () => {
  it("refuses a shop that has no registered app", async () => {
    const world = createFakeWorld("commerce");
    const result = await beginOAuth(depsFor(world), {
      request: createFakeBrowser().request("https://app.example/auth"),
      shop: "stranger.myshopify.com",
      sessionId: "s",
      app: APP,
    });
    expect(result).toEqual({ ok: false, error: "unknown_shop" });
  });
});

describe.each(KINDS)("%s: install", (kind) => {
  it("exchanges the code, checks the token with one call, and files the token in custody", async () => {
    const world = createFakeWorld(kind);
    const deps = depsFor(world);
    const result = await install(world, deps, createFakeBrowser(), "session-1");
    if (!result.ok) throw new Error(`install failed: ${result.error.code}`);
    const grant = result.value;

    expect(grant.shop).toBe(world.shop());
    expect(grant.app).toBe(APP);
    expect(grant.tokenMode).toBe(kind === "shopify" ? "expiring" : "non-expiring");
    expect(grant.tenant).toMatchObject(
      kind === "shopify"
        ? { kind: "shop", host: "shopify", shopId: world.fake.shops[0]!.shopId }
        : { kind: "stopgap", host: "commerce", clientId: world.fake.apps[0]!.clientId },
    );

    const stored = await world.custody.get({ tenant: grant.tenant, app: APP });
    if (!stored) throw new Error("nothing in custody");
    expect(stored.mode).toBe(grant.tokenMode);
    expect(stored.scopes.length).toBeGreaterThan(0);
    const probe = await probeInstall(world.host, world.shop(), stored.accessToken);
    expect(probe.ok).toBe(true);
    if (stored.mode === "expiring") {
      expect(stored.expiresAt.getTime()).toBeGreaterThan(Date.now());
      expect(stored.refreshToken.reveal().length).toBeGreaterThan(0);
    }
  });

  it("returns no token to the caller: the result holds no secret value", async () => {
    const world = createFakeWorld(kind);
    const result = await install(world, depsFor(world), createFakeBrowser(), "session-1");
    if (!result.ok) throw new Error("install failed");
    const stored = await world.custody.get({ tenant: result.value.tenant, app: APP });
    const text = JSON.stringify(result.value) + Object.keys(result.value).join(",");
    expect(text).not.toContain(stored!.accessToken.reveal());
    expect(Object.keys(result.value)).not.toContain("accessToken");
  });

  it("clears the state cookie and drops the library's own session cookie", async () => {
    const world = createFakeWorld(kind);
    const browser = createFakeBrowser();
    const deps = depsFor(world);
    const started = await begin(world, deps, browser, "session-1");
    const { callbackUrl } = world.fake.consent(started.redirectTo);
    const result = await completeOAuth(deps, {
      priorState: "absent",
      request: browser.request(callbackUrl),
      sessionId: "session-1",
      app: APP,
    });
    if (!result.ok) throw new Error("install failed");
    browser.receive(result.value.setCookie);
    expect(browser.cookieNames()).not.toContain("shopify_app_state");
    expect(result.value.setCookie.join("\n")).not.toContain("shopify_app_session");
  });
});

describe.each(KINDS)("%s: the state belongs to one browser session", (kind) => {
  it("refuses a callback from another session, and the attempt spends the state", async () => {
    const world = createFakeWorld(kind);
    const deps = depsFor(world);
    const browser = createFakeBrowser();
    const started = await begin(world, deps, browser, "session-A");
    const { callbackUrl } = world.fake.consent(started.redirectTo);

    const stolen = await completeOAuth(deps, {
      priorState: "absent",
      request: browser.request(callbackUrl),
      sessionId: "session-B",
      app: APP,
    });
    expect(stolen).toMatchObject({ ok: false, error: { code: "session_mismatch" } });

    const owner = await completeOAuth(deps, {
      priorState: "absent",
      request: browser.request(callbackUrl),
      sessionId: "session-A",
      app: APP,
    });
    expect(owner).toMatchObject({ ok: false, error: { code: "unknown_state" } });
  });

  it("refuses a replayed callback", async () => {
    const world = createFakeWorld(kind);
    const deps = depsFor(world);
    const browser = createFakeBrowser();
    const started = await begin(world, deps, browser, "session-A");
    const { callbackUrl } = world.fake.consent(started.redirectTo);
    const first = await completeOAuth(deps, {
      priorState: "absent",
      request: browser.request(callbackUrl),
      sessionId: "session-A",
      app: APP,
    });
    expect(first.ok).toBe(true);
    const second = await completeOAuth(deps, {
      priorState: "absent",
      request: browser.request(callbackUrl),
      sessionId: "session-A",
      app: APP,
    });
    expect(second).toMatchObject({ ok: false, error: { code: "unknown_state" } });
  });

  it("refuses a state that is older than its life", async () => {
    const world = createFakeWorld(kind);
    let now = new Date("2026-12-08T10:00:00Z");
    const deps = depsFor(world, { now: () => now, stateTtlMs: 5 * 60_000 });
    const browser = createFakeBrowser();
    const started = await begin(world, deps, browser, "session-A");
    const { callbackUrl } = world.fake.consent(started.redirectTo);
    now = new Date("2026-12-08T10:06:00Z");
    const result = await completeOAuth(deps, {
      priorState: "absent",
      request: browser.request(callbackUrl),
      sessionId: "session-A",
      app: APP,
    });
    expect(result).toMatchObject({ ok: false, error: { code: "state_expired" } });
  });

  it("refuses a browser that never held the state cookie", async () => {
    const world = createFakeWorld(kind);
    const deps = depsFor(world);
    const started = await begin(world, deps, createFakeBrowser(), "session-A");
    const { callbackUrl } = world.fake.consent(started.redirectTo);
    const result = await completeOAuth(deps, {
      priorState: "absent",
      request: createFakeBrowser().request(callbackUrl),
      sessionId: "session-A",
      app: APP,
    });
    expect(result).toMatchObject({ ok: false, error: { code: "state_cookie_missing" } });
  });

  it("refuses a callback with no state, and one whose signature was changed", async () => {
    const world = createFakeWorld(kind);
    const deps = depsFor(world);
    const browser = createFakeBrowser();
    const started = await begin(world, deps, browser, "session-A");
    const { callbackUrl } = world.fake.consent(started.redirectTo);

    const noState = new URL(callbackUrl);
    noState.searchParams.delete("state");
    expect(
      await completeOAuth(deps, {
        priorState: "absent",
        request: browser.request(noState.href),
        sessionId: "session-A",
        app: APP,
      }),
    ).toMatchObject({
      ok: false,
      error: { code: "invalid_query" },
    });

    const forged = new URL(callbackUrl);
    forged.searchParams.set("hmac", "0".repeat(64));
    expect(
      await completeOAuth(deps, {
        priorState: "absent",
        request: browser.request(forged.href),
        sessionId: "session-A",
        app: APP,
      }),
    ).toMatchObject({
      ok: false,
      error: { code: "invalid_callback" },
    });
  });

  it("lets two sessions install the same shop at once, each with its own state", async () => {
    const world = createFakeWorld(kind);
    const deps = depsFor(world);
    const [a, b] = [createFakeBrowser(), createFakeBrowser()];
    const [startedA, startedB] = [
      await begin(world, deps, a, "session-A"),
      await begin(world, deps, b, "session-B"),
    ];
    const urlA = world.fake.consent(startedA.redirectTo).callbackUrl;
    const urlB = world.fake.consent(startedB.redirectTo).callbackUrl;

    // Swapped: A's browser with B's callback. The cookie does not match, so it fails, and it spends B's state.
    const swapped = await completeOAuth(deps, {
      priorState: "absent",
      request: a.request(urlB),
      sessionId: "session-A",
      app: APP,
    });
    expect(swapped.ok).toBe(false);

    // A's own callback is not touched by the other attempt.
    const doneA = await completeOAuth(deps, {
      priorState: "absent",
      request: a.request(urlA),
      sessionId: "session-A",
      app: APP,
    });
    expect(doneA.ok).toBe(true);
    const doneB = await completeOAuth(deps, {
      priorState: "absent",
      request: b.request(urlB),
      sessionId: "session-B",
      app: APP,
    });
    expect(doneB).toMatchObject({ ok: false, error: { code: "unknown_state" } });
  });
});

describe("the callback's shop is a claim, never a key", () => {
  it("refuses a callback for another shop under a valid state (Shopify, two shops)", async () => {
    const world = createFakeWorld("shopify", { shops: 2 });
    const deps = depsFor(world);
    const browser = createFakeBrowser();
    const startedForA = await begin(world, deps, browser, "session-A", 0);
    // The same browser approves shop B's screen, then presents shop A's state with it.
    const forB = await begin(world, deps, createFakeBrowser(), "session-A", 1);
    const consentB = new URL(world.fake.consent(forB.redirectTo).callbackUrl);
    consentB.searchParams.set("state", new URL(startedForA.redirectTo).searchParams.get("state")!);
    // The signature no longer matches the changed state, so sign it as the host would for these values.
    const { signOAuthQuery } = await import("../src/testing/fixtures.ts");
    const params = Object.fromEntries(consentB.searchParams);
    consentB.searchParams.set("hmac", signOAuthQuery(params, world.fake.apps[0]!.clientSecret));
    const result = await completeOAuth(deps, {
      priorState: "absent",
      request: browser.request(consentB.href),
      sessionId: "session-A",
      app: APP,
    });
    expect(result).toMatchObject({ ok: false, error: { code: "shop_mismatch" } });
  });

  it("gives two Commerce shops two tenant keys even though they report the same Shop.id", async () => {
    const world = createFakeWorld("commerce", { shops: 2 });
    const deps = depsFor(world);
    const [a, b] = [
      await install(world, deps, createFakeBrowser(), "session-A", 0),
      await install(world, deps, createFakeBrowser(), "session-B", 1),
    ];
    if (!a.ok || !b.ok) throw new Error("install failed");
    expect(tenantKeyToString(a.value.tenant)).not.toBe(tenantKeyToString(b.value.tenant));
  });
});

describe("the token mode is the host's rule, not a request parameter", () => {
  it("Shopify with a non-expiring request: the token step passes, the probe fails, nothing is stored", async () => {
    // SPIKE T1: the token step returns a token and the next call answers 403.
    const world = createFakeWorld("shopify", { tokenMode: "non-expiring" });
    const result = await install(world, depsFor(world), createFakeBrowser(), "session-1");
    expect(result).toMatchObject({ ok: false, error: { code: "token_unusable" } });
    expect(world.fake.requests.some((r) => r.path === "/admin/oauth/access_token")).toBe(true);
    expect(world.custody.size()).toBe(0);
  });

  it("Commerce with an expiring request: the host answers 400 and the install fails", async () => {
    // SPIKE T2: HTTP 400 invalid_request, so the library throws.
    const world = createFakeWorld("commerce", { tokenMode: "expiring" });
    const result = await install(world, depsFor(world), createFakeBrowser(), "session-1");
    expect(result).toMatchObject({
      ok: false,
      error: { code: "token_request_refused", status: 400 },
    });
    expect(world.custody.size()).toBe(0);
  });

  it("refuses a grant that lacks a scope the app needs, and stores nothing", async () => {
    const world = createFakeWorld("shopify", { scopes: ["write_products", "write_orders"] });
    const result = await install(world, depsFor(world), createFakeBrowser(), "session-1");
    expect(result).toMatchObject({
      ok: false,
      error: { code: "scope_insufficient", missingScopes: ["write_orders"], hostUninstall: "done" },
    });
    expect(world.custody.size()).toBe(0);
    expect(world.fake.isInstalled(world.shop())).toBe(false);
  });

  it("says the host grant may still be live when the token never worked", async () => {
    const world = createFakeWorld("shopify", { tokenMode: "non-expiring" });
    const result = await install(world, depsFor(world), createFakeBrowser(), "session-1");
    expect(result).toMatchObject({
      ok: false,
      error: { code: "token_unusable", hostUninstall: "grant_live" },
    });
  });
});

describe("a failure while keeping the token", () => {
  it("takes the grant back from the host when custody cannot store it", async () => {
    const world = createFakeWorld("shopify");
    const broken = { ...world.custody, put: () => Promise.reject(new Error("database is down")) };
    const result = await install(
      world,
      depsFor(world, { custody: broken }),
      createFakeBrowser(),
      "s1",
    );
    expect(result).toMatchObject({
      ok: false,
      error: { code: "custody_failed", hostUninstall: "done" },
    });
    expect(world.fake.isInstalled(world.shop())).toBe(false);
  });
});

describe.each(KINDS)("%s: the host and deployment are part of the grant", (kind) => {
  it("refuses a callback whose state was begun for another deployment", async () => {
    const world = createFakeWorld(kind);
    const real = createMemoryOAuthStateStore();
    const states = {
      put: (r: Parameters<typeof real.put>[0]) => real.put(r),
      take: async (state: string) => {
        const r = await real.take(state);
        return r && { ...r, deployment: "elsewhere.example" as typeof r.deployment };
      },
    };
    const result = await install(world, depsFor(world, { states }), createFakeBrowser(), "s1");
    expect(result).toMatchObject({ ok: false, error: { code: "host_mismatch" } });
    expect(world.custody.size()).toBe(0);
  });

  it("refuses to refresh a record that another host or deployment issued", async () => {
    const world = createFakeWorld(kind);
    const grant = await world.installShop();
    const ref = { tenant: grant.tenant, app: APP };
    const record = (await world.custody.get(ref))!;
    const refresher = createTokenRefresher({ host: world.host, custody: world.custody });
    const before = tokenCalls(world);
    for (const changed of [
      { ...record, deployment: "elsewhere.example" as typeof record.deployment },
      { ...record, host: (kind === "shopify" ? "commerce" : "shopify") as typeof record.host },
    ]) {
      await world.custody.put(ref, changed);
      expect(await refresher.ensureFresh(ref, world.shop())).toEqual({
        ok: false,
        error: "host_mismatch",
      });
    }
    expect(tokenCalls(world)).toBe(before);
  });
});

const tokenCalls = (world: FakeWorld) =>
  world.fake.requests.filter((r) => r.path === "/admin/oauth/access_token").length;

describe("keeping an expiring token fresh", () => {
  async function installed(kind: "shopify" | "commerce") {
    const world = createFakeWorld(kind);
    const result = await install(world, depsFor(world), createFakeBrowser(), "session-1");
    if (!result.ok) throw new Error(`install failed: ${result.error.code}`);
    const grant = { tenant: result.value.tenant, app: APP };
    return {
      world,
      grant,
      refresher: createTokenRefresher({
        host: world.host,
        custody: world.custody,
        now: () => nowRef.value,
      }),
    };
  }
  const nowRef = { value: new Date() };

  it("returns the stored token when it is not near its end, with no call to the host", async () => {
    nowRef.value = new Date();
    const { world, grant, refresher } = await installed("shopify");
    const before = tokenCalls(world);
    const result = await refresher.ensureFresh(grant, world.shop());
    expect(result.ok).toBe(true);
    expect(tokenCalls(world)).toBe(before);
  });

  it("refreshes through the library once the token is inside the skew, and stores the new record", async () => {
    const { world, grant, refresher } = await installed("shopify");
    const old = await world.custody.get(grant);
    nowRef.value = new Date(Date.now() + 58 * 60_000);
    const result = await refresher.ensureFresh(grant, world.shop());
    if (!result.ok) throw new Error(`refresh failed: ${result.error}`);
    expect(result.value.accessToken.reveal()).not.toBe(old!.accessToken.reveal());
    expect(await world.custody.get(grant)).toEqual(result.value);
    expect(result.value.mode).toBe("expiring");
    const probe = await probeInstall(world.host, world.shop(), result.value.accessToken);
    expect(probe.ok).toBe(true);
  });

  it("makes one refresh call when two callers ask at once, because the refresh token is spent by the first", async () => {
    const { world, grant, refresher } = await installed("shopify");
    const before = tokenCalls(world);
    nowRef.value = new Date(Date.now() + 58 * 60_000);
    const [a, b] = await Promise.all([
      refresher.ensureFresh(grant, world.shop()),
      refresher.ensureFresh(grant, world.shop()),
    ]);
    expect(a.ok && b.ok).toBe(true);
    expect(tokenCalls(world) - before).toBe(1);
  });

  it("a refresh answer never replaces a token stored while it was in flight", async () => {
    const { world, grant } = await installed("shopify");
    const old = (await world.custody.get(grant))!;
    const stored = { ...old, accessToken: new Secret("stored-while-in-flight") };
    let raced = false;
    const refresher = createTokenRefresher({
      host: world.host,
      custody: {
        get: (g) => world.custody.get(g),
        delete: (g, e) => world.custody.delete(g, e),
        async put(g, record, expected) {
          // A reinstall or a second instance stores its token between this refresher's read and its write.
          if (!raced) {
            raced = true;
            await world.custody.put(g, stored);
          }
          return world.custody.put(g, record, expected);
        },
      },
      now: () => nowRef.value,
    });
    nowRef.value = new Date(Date.now() + 58 * 60_000);
    const result = await refresher.ensureFresh(grant, world.shop());
    expect(result.ok && result.value.accessToken.reveal()).toBe("stored-while-in-flight");
    expect((await world.custody.get(grant))?.accessToken.reveal()).toBe("stored-while-in-flight");
  });

  it("a revoked grant's refresh token is refused like any other: one answer, refresh_refused", async () => {
    const { world, grant, refresher } = await installed("shopify");
    await uninstallApp(world.host, world.shop(), (await world.custody.get(grant))!.accessToken);
    nowRef.value = new Date(Date.now() + 58 * 60_000);
    expect(await refresher.ensureFresh(grant, world.shop())).toEqual({
      ok: false,
      error: "refresh_refused",
    });
  });

  it("says so when the refresh token itself has run out", async () => {
    const { world, grant, refresher } = await installed("shopify");
    nowRef.value = new Date(Date.now() + 91 * 24 * 3600_000);
    expect(await refresher.ensureFresh(grant, world.shop())).toEqual({
      ok: false,
      error: "refresh_token_expired",
    });
  });

  it("reports a refusal from the host, and keeps the old record", async () => {
    const { world, grant, refresher } = await installed("shopify");
    const old = await world.custody.get(grant);
    nowRef.value = new Date(Date.now() + 58 * 60_000);
    // Refresh twice behind the kit's back, as a second app instance could. Presenting the second refresh token
    // retires the kit's one (Shopify's rotation).
    if (old!.mode !== "expiring") throw new Error("fixture is wrong");
    const api = world.host.api(world.shop())!;
    const { session } = await world.host.withRoute(() =>
      api.auth.refreshToken({ shop: world.shop(), refreshToken: old!.refreshToken.reveal() }),
    );
    await world.host.withRoute(() =>
      api.auth.refreshToken({ shop: world.shop(), refreshToken: session.refreshToken! }),
    );
    expect(await refresher.ensureFresh(grant, world.shop())).toEqual({
      ok: false,
      error: "refresh_refused",
    });
    expect(await world.custody.get(grant)).toEqual(old);
  });

  it("never calls the host for a non-expiring token", async () => {
    nowRef.value = new Date(Date.now() + 400 * 24 * 3600_000);
    const { world, grant, refresher } = await installed("commerce");
    const before = tokenCalls(world);
    const result = await refresher.ensureFresh(grant, world.shop());
    expect(result.ok).toBe(true);
    expect(tokenCalls(world)).toBe(before);
  });

  it.each(["shopify", "commerce"] as const)(
    "%s: refuses a grant that belongs to another shop, before any call to the host",
    async (kind) => {
      nowRef.value = new Date(Date.now() + 58 * 60_000);
      const world = createFakeWorld(kind, { shops: 2 });
      const first = await install(world, depsFor(world), createFakeBrowser(), "s1", 0);
      if (!first.ok) throw new Error("install failed");
      const grant = { tenant: first.value.tenant, app: APP };
      const refresher = createTokenRefresher({
        host: world.host,
        custody: world.custody,
        now: () => nowRef.value,
      });
      const before = tokenCalls(world);
      expect(await refresher.ensureFresh(grant, world.shop(1))).toEqual({
        ok: false,
        error: "shop_mismatch",
      });
      expect(tokenCalls(world)).toBe(before);
      expect((await refresher.ensureFresh(grant, world.shop(0))).ok).toBe(true);
    },
  );

  it("says there is no token when custody holds none", async () => {
    const world = createFakeWorld("shopify");
    const refresher = createTokenRefresher({ host: world.host, custody: world.custody });
    const grant = {
      tenant: { kind: "shop", host: "shopify", deployment: "shopify", shopId: "1234" } as never,
      app: APP,
    };
    expect(await refresher.ensureFresh(grant, world.shop())).toEqual({
      ok: false,
      error: "no_token",
    });
  });
});

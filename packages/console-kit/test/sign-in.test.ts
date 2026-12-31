import { createHash, randomBytes } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  validateConsoleOidcConfig,
  type ConsoleOidcConfig,
  type ValidateConsoleOidcConfigOptions,
} from "../src/oidc.ts";
import {
  CONSOLE_SIGN_IN_ERROR_HEADER,
  createConsoleSignIn,
  renderConsoleSignInPage,
  type ConsoleSignInOptions,
} from "../src/sign-in.ts";
import { createConsoleTestIdp } from "../src/testing.ts";

const CONSOLE = "https://console.example.test";
const APP = "https://app.example.test";
const CALLBACK = `${APP}/auth/callback`;
const CLIENT_ID = "sample-app";
const STORE = "11111111-1111-4111-8111-111111111111";
const TENANT = "22222222-2222-4222-8222-222222222222";
const KEY = randomBytes(32).toString("base64");

let clock = Date.now();
const nowMs = () => clock;
const idp = createConsoleTestIdp({
  issuer: CONSOLE,
  audience: `${APP}/api`,
  clientId: CLIENT_ID,
  nowMs,
});

function oidcConfig(
  env: Record<string, string> = {},
  options: ValidateConsoleOidcConfigOptions = {},
): ConsoleOidcConfig {
  const values = {
    CONSOLE_OIDC_ISSUER: CONSOLE,
    CONSOLE_OIDC_AUDIENCE: `${APP}/api`,
    CONSOLE_OIDC_CLIENT_ID: CLIENT_ID,
    CONSOLE_OIDC_STORE_BINDINGS_JSON: JSON.stringify([
      { orgId: "org_test_1", storeId: STORE, tenantId: TENANT },
    ]),
    ...env,
  };
  const result = validateConsoleOidcConfig(values, options);
  if (!result.ok) throw new Error(result.error);
  return result.config;
}

/** The parts of Console that the sign-in talks to, for a person who is signed in there. */
function fakeConsole() {
  const codes = new Map<string, URLSearchParams>();
  const tokenRequests: URLSearchParams[] = [];
  const claims: Record<string, unknown> = {};

  const approve = (authorizeUrl: string, issuer = CONSOLE) => {
    const asked = new URL(authorizeUrl).searchParams;
    const code = randomBytes(16).toString("base64url");
    codes.set(code, asked);
    const back = new URL(asked.get("redirect_uri")!);
    back.search = new URLSearchParams({
      code,
      state: asked.get("state")!,
      iss: issuer,
    }).toString();
    return back.href;
  };

  const token: typeof fetch = async (input, init) => {
    expect(input).toBe(`${CONSOLE}/api/auth/oauth2/token`);
    const form = new URLSearchParams(String(init?.body));
    tokenRequests.push(form);
    const asked = codes.get(form.get("code") ?? "");
    codes.delete(form.get("code") ?? "");
    const challenge = createHash("sha256")
      .update(form.get("code_verifier") ?? "")
      .digest("base64url");
    const matches =
      asked !== undefined &&
      form.get("grant_type") === "authorization_code" &&
      challenge === asked.get("code_challenge") &&
      form.get("redirect_uri") === asked.get("redirect_uri") &&
      form.get("client_id") === asked.get("client_id") &&
      form.get("resource") === asked.get("resource");
    if (!matches) return Response.json({ error: "invalid_grant" }, { status: 400 });
    return Response.json({ access_token: idp.signAccessToken(claims), token_type: "Bearer" });
  };

  return { approve, fetch: token, tokenRequests, claims };
}

/** Keeps cookies between requests, as a browser does for one origin. */
function fakeBrowser() {
  const cookies = new Map<string, string>();
  const request = (url: string, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    if (cookies.size > 0) {
      headers.set("cookie", [...cookies].map(([name, value]) => `${name}=${value}`).join("; "));
    }
    return new Request(url, { ...init, headers });
  };
  const visit = async (
    handler: (incoming: Request) => Promise<Response>,
    url: string,
    init?: RequestInit,
  ) => {
    const response = await handler(request(url, init));
    for (const line of response.headers.getSetCookie()) {
      const [pair = "", ...attributes] = line.split("; ");
      const at = pair.indexOf("=");
      if (attributes.includes("Max-Age=0")) cookies.delete(pair.slice(0, at));
      else cookies.set(pair.slice(0, at), pair.slice(at + 1));
    }
    return response;
  };
  const named = (part: string) => [...cookies.keys()].filter((name) => name.includes(part));
  return { cookies, request, visit, named };
}

function setup(overrides: Partial<ConsoleSignInOptions> = {}) {
  const provider = fakeConsole();
  const signIn = createConsoleSignIn({
    config: oidcConfig(),
    redirectUri: CALLBACK,
    cookieKeys: [KEY],
    verifier: { jwks: idp.jwks(), nowMs },
    fetch: provider.fetch,
    ...overrides,
  });
  const browser = fakeBrowser();
  /** Follows the app to Console and returns the address Console sends the browser back to. */
  const begin = async (query = "") => {
    const started = await browser.visit(signIn.start, `${APP}/auth/start${query}`);
    return provider.approve(started.headers.get("location")!);
  };
  const finish = (url: string) => browser.visit(signIn.callback, url);
  const signInFully = async (query = "") => finish(await begin(query));
  const read = () => signIn.read(browser.request(`${APP}/reviews`));
  return { provider, signIn, browser, begin, finish, signInFully, read };
}

function expectRefusal(response: Response, status: number, error: string): void {
  expect(response.status).toBe(status);
  expect(response.headers.get(CONSOLE_SIGN_IN_ERROR_HEADER)).toBe(error);
  expect(response.headers.get("location")).toBeNull();
}

function withParam(url: string, name: string, value: string | null): string {
  const changed = new URL(url);
  if (value === null) changed.searchParams.delete(name);
  else changed.searchParams.set(name, value);
  return changed.href;
}

/**
 * Changes one character inside the authentication tag. The sealed text is untouched, so only the
 * check of the tag can refuse it.
 */
function tamper(value: string): string {
  const at = value.length - 6;
  return `${value.slice(0, at)}${value[at] === "A" ? "B" : "A"}${value.slice(at + 1)}`;
}

beforeEach(() => {
  clock = Date.now();
});

describe("signing in", () => {
  it("asks Console for one resource with PKCE and no client secret", async () => {
    const { signIn, browser, provider } = setup();

    const started = await browser.visit(signIn.start, `${APP}/auth/start`);
    const authorize = new URL(started.headers.get("location")!);

    expect(started.status).toBe(302);
    expect(`${authorize.origin}${authorize.pathname}`).toBe(`${CONSOLE}/api/auth/oauth2/authorize`);
    expect(Object.fromEntries(authorize.searchParams)).toMatchObject({
      response_type: "code",
      client_id: CLIENT_ID,
      redirect_uri: CALLBACK,
      resource: `${APP}/api`,
      scope: "profile",
      code_challenge_method: "S256",
    });
    expect(authorize.searchParams.getAll("resource")).toHaveLength(1);
    await browser.visit(signIn.callback, provider.approve(authorize.href));
    expect(provider.tokenRequests).toHaveLength(1);
    expect(provider.tokenRequests[0]!.has("client_secret")).toBe(false);
  });

  it("returns the person to their page with a session that the app can read", async () => {
    const { signInFully, read } = setup();

    const done = await signInFully(`?returnTo=${encodeURIComponent("/reviews?status=pending")}`);
    const session = await read();

    expect(done.status).toBe(302);
    expect(done.headers.get("location")).toBe(`${APP}/reviews?status=pending`);
    expect(session?.principal).toMatchObject({
      actor: "console:usr_test_operator_1",
      orgId: "org_test_1",
      storeId: STORE,
      tenantId: TENANT,
    });
    expect(session?.expiresAt).toBe(Math.floor(clock / 1000) + 900);
    expect(session?.accessToken.split(".")).toHaveLength(3);
  });

  it("keeps the token out of every page, address and readable cookie", async () => {
    const { begin, finish, read, browser } = setup();

    const done = await finish(await begin());
    const token = (await read())!.accessToken;
    const seen = [
      done.headers.get("location"),
      await done.text(),
      ...done.headers.getSetCookie(),
      ...browser.cookies.values(),
    ].join("\n");

    for (const part of token.split(".")) {
      expect(seen).not.toContain(part);
      expect(seen).not.toContain(Buffer.from(part).toString("base64url"));
    }
    expect(done.headers.get("cache-control")).toBe("no-store");
    expect(done.headers.get("referrer-policy")).toBe("no-referrer");
  });

  it("sets cookies that scripts cannot read and that only this host gets", async () => {
    const { signIn, browser, provider } = setup();

    const started = await browser.visit(signIn.start, `${APP}/auth/start`);
    const done = await browser.visit(
      signIn.callback,
      provider.approve(started.headers.get("location")!),
    );

    for (const line of [...started.headers.getSetCookie(), ...done.headers.getSetCookie()]) {
      expect(line).toMatch(/^__Host-archway-/);
      expect(line).toContain("; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=");
    }
    const session = done.headers.getSetCookie().find((line) => line.includes("-session-"));
    expect(session).toMatch(/; Max-Age=900$/);
  });

  it("lets two tabs sign in at once, in either order", async () => {
    const { begin, finish } = setup();

    const first = await begin("?returnTo=/one");
    const second = await begin("?returnTo=/two");

    expect((await finish(second)).headers.get("location")).toBe(`${APP}/two`);
    expect((await finish(first)).headers.get("location")).toBe(`${APP}/one`);
  });

  it("keeps only the newest attempts, so abandoned ones cannot fill the request", async () => {
    const { begin, finish, browser } = setup();

    const attempts: string[] = [];
    for (let i = 0; i < 9; i += 1) {
      clock += 1_000;
      attempts.push(await begin());
    }

    expect(browser.named("-signin-")).toHaveLength(4);
    expectRefusal(await finish(attempts[4]!), 400, "state_unknown");
    expect((await finish(attempts[5]!)).status).toBe(302);
    expect((await finish(attempts[8]!)).status).toBe(302);
  });

  it("asks for the store that Console named and then believes only the token", async () => {
    const { signIn, browser, provider, read } = setup();
    const other = "33333333-3333-4333-8333-333333333333";

    const started = await browser.visit(signIn.start, `${APP}/auth/start?store_id=${other}`);
    const authorize = started.headers.get("location")!;
    await browser.visit(signIn.callback, provider.approve(authorize));

    expect(new URL(authorize).searchParams.get("store_id")).toBe(other);
    expect(new URL(authorize).searchParams.get("scope")).toBe("profile");
    expect((await read())?.principal.storeId).toBe(STORE);
  });

  it("does not pass on a store id that is not an id", async () => {
    const { signIn, browser } = setup();

    const started = await browser.visit(
      signIn.start,
      `${APP}/auth/start?store_id=${encodeURIComponent("a b&scope=offline_access")}`,
    );

    expect(new URL(started.headers.get("location")!).searchParams.has("store_id")).toBe(false);
  });

  it("lets an organization with no store in, when the app says who may", async () => {
    const { signInFully, provider, read } = setup({
      config: oidcConfig({}, { storeScope: "optional" }),
      allowOrgScope: true,
      verifier: { jwks: idp.jwks(), nowMs, authorizeOrgScope: () => ({ allowed: true }) },
    });
    provider.claims["store_id"] = undefined;

    expect((await signInFully()).status).toBe(302);
    expect((await read())?.principal).toMatchObject({ scope: "org", storeId: null });
  });

  it("works over loopback http without Secure cookies", async () => {
    const config = oidcConfig({
      CONSOLE_OIDC_ISSUER: "http://127.0.0.1:4230",
      CONSOLE_OIDC_AUDIENCE: "http://127.0.0.1:4231/api",
      CONSOLE_OIDC_ALLOW_LOOPBACK_HTTP: "true",
    });
    const { signIn, browser } = setup({ config, redirectUri: "http://127.0.0.1:4231/auth/cb" });

    const started = await browser.visit(signIn.start, "http://127.0.0.1:4231/auth/start");

    expect(started.headers.getSetCookie()[0]).toMatch(/^archway-signin-/);
    expect(started.headers.getSetCookie()[0]).not.toContain("Secure");
  });
});

describe("returnTo", () => {
  it.each([
    "//evil.example",
    "///evil.example",
    "/\\evil.example",
    "\\\\evil.example",
    "/\\/evil.example",
    "/\t/evil.example",
    "/\n/evil.example",
    "/\r//evil.example",
    "\t//evil.example",
    " //evil.example",
    "/%2f%2fevil.example",
    "/%2F/evil.example",
    "/%5c%5cevil.example",
    "/%5C/evil.example",
    "/.//evil.example",
    "/..//evil.example",
    "/%2e%2e//evil.example",
    "/reviews/..//evil.example",
    "https://evil.example",
    "http://evil.example/path",
    "https:/evil.example",
    "HTTPS:evil.example",
    "//app.example.test@evil.example",
    "https://app.example.test@evil.example",
    "@evil.example",
    "evil.example",
    "javascript:alert(1)",
    "data:text/html,hello",
    "",
    `/${"a".repeat(2_000)}`,
    `/${"\u8a55".repeat(350)}`,
  ])("sends the person home instead of %j", async (returnTo) => {
    const { signInFully } = setup({ homePath: "/start-here" });

    const done = await signInFully(`?returnTo=${encodeURIComponent(returnTo)}`);

    expect(done.headers.get("location")).toBe(`${APP}/start-here`);
  });

  it.each([
    ["/reviews", "/reviews"],
    ["/reviews?q=a%20b#top", "/reviews?q=a%20b#top"],
    ["/find?next=%2F%2Fevil.example", "/find?next=%2F%2Fevil.example"],
    ["/@evil.example", "/@evil.example"],
    ["/a/../b", "/b"],
  ])("keeps %j on the app's own origin", async (returnTo, path) => {
    const { signInFully } = setup();

    const done = await signInFully(`?returnTo=${encodeURIComponent(returnTo)}`);

    expect(done.headers.get("location")).toBe(`${APP}${path}`);
  });
});

describe("callback refuses", () => {
  it.each([
    ["a changed state", "x".repeat(43)],
    ["a state of the wrong shape", "short"],
    ["no state", null],
  ])("%s", async (_label, state) => {
    const { begin, finish, provider, read } = setup();

    const refused = await finish(withParam(await begin(), "state", state));

    expectRefusal(refused, 400, "state_unknown");
    expect(provider.tokenRequests).toHaveLength(0);
    expect(await read()).toBeNull();
  });

  it("two state parameters", async () => {
    const { begin, finish, provider } = setup();
    const url = await begin();

    const refused = await finish(`${url}&state=${"x".repeat(43)}`);

    expectRefusal(refused, 400, "state_unknown");
    expect(provider.tokenRequests).toHaveLength(0);
  });

  it("a sign-in that another browser started", async () => {
    const attacker = setup();
    const victim = setup();

    const refused = await victim.finish(await attacker.begin());

    expectRefusal(refused, 400, "state_unknown");
    expect(victim.provider.tokenRequests).toHaveLength(0);
  });

  it("a pending cookie that a sibling subdomain planted under a look-alike name", async () => {
    const attacker = setup();
    const url = await attacker.begin();
    const [name] = attacker.browser.named("-signin-");
    const cookie = `\u00a0${name}=${attacker.browser.cookies.get(name!)}`;

    const response = await attacker.signIn.callback(new Request(url, { headers: { cookie } }));

    expectRefusal(response, 400, "state_unknown");
    expect(attacker.provider.tokenRequests).toHaveLength(0);
  });

  it("a changed pending cookie", async () => {
    const { begin, finish, browser, provider } = setup();
    const url = await begin();
    const [name] = browser.named("-signin-");
    browser.cookies.set(name!, tamper(browser.cookies.get(name!)!));

    expectRefusal(await finish(url), 400, "state_unknown");
    expect(provider.tokenRequests).toHaveLength(0);
  });

  it("a pending cookie moved to another state", async () => {
    const { begin, finish, browser, provider } = setup();
    const url = await begin();
    const [name] = browser.named("-signin-");
    const forged = "y".repeat(43);
    browser.cookies.set(name!.replace(/\.[^.]+$/, `.${forged}`), browser.cookies.get(name!)!);

    expectRefusal(await finish(withParam(url, "state", forged)), 400, "state_unknown");
    expect(provider.tokenRequests).toHaveLength(0);
  });

  it("an attempt that took longer than ten minutes", async () => {
    const { begin, finish, provider } = setup();
    const url = await begin();

    clock += 601_000;

    expectRefusal(await finish(url), 400, "state_unknown");
    expect(provider.tokenRequests).toHaveLength(0);
  });

  it("a second use of a callback", async () => {
    const { begin, finish, browser, provider } = setup();
    const url = await begin();
    await finish(url);
    for (const name of browser.named("-session-")) browser.cookies.delete(name);

    expectRefusal(await finish(url), 400, "state_unknown");
    expect(provider.tokenRequests).toHaveLength(1);
  });

  it("a replay that brings the old cookie back, because Console takes a code once", async () => {
    const { begin, finish, browser, read } = setup();
    const url = await begin();
    const before = new Map(browser.cookies);
    await finish(url);
    browser.cookies.clear();
    for (const [name, value] of before) browser.cookies.set(name, value);

    expectRefusal(await finish(url), 403, "console_refused");
    expect(await read()).toBeNull();
  });

  it.each([
    ["another issuer", "https://evil.example"],
    ["no issuer", null],
  ])("an answer that names %s", async (_label, issuer) => {
    const { begin, finish, provider } = setup();
    const url = await begin();

    const refused = await finish(withParam(url, "iss", issuer));

    expectRefusal(refused, 400, "issuer_mismatch");
    expect(provider.tokenRequests).toHaveLength(0);
    // The attempt is used up, so the right address no longer works either.
    expectRefusal(await finish(url), 400, "state_unknown");
  });

  it("an error from Console, without sending the person round again", async () => {
    const { begin, finish, provider } = setup();
    const url = withParam(await begin("?returnTo=/reviews"), "code", null);

    const refused = await finish(withParam(url, "error", "access_denied"));

    expectRefusal(refused, 403, "console_refused");
    expect(provider.tokenRequests).toHaveLength(0);
    expect(await refused.text()).toContain(`href="${APP}/reviews"`);
  });

  it.each([
    ["from another issuer", { iss: "https://evil.example" }],
    ["for another app's resource", { aud: "https://other.example.test/api" }],
    ["for another app's client", { azp: "other-app" }],
    ["that has expired", { iat: -1_000, exp: -100 }],
    ["that expired a moment ago", { iat: -900, exp: -5 }],
    ["for an agent", { actor_kind: "agent" }],
    ["for a role the app does not allow", { org_role: "viewer" }],
    ["for a store the app does not have", { store_id: "44444444-4444-4444-8444-444444444444" }],
  ])("a token %s", async (_label, claims) => {
    const { signInFully, provider, browser, read } = setup();
    const seconds = Math.floor(clock / 1000);
    Object.assign(provider.claims, claims);
    if ("exp" in claims) {
      Object.assign(provider.claims, { iat: seconds + claims.iat, exp: seconds + claims.exp });
    }

    expectRefusal(await signInFully(), 403, "token_refused");
    expect(browser.named("-session-")).toHaveLength(0);
    expect(await read()).toBeNull();
  });

  it("a token with no store, and says to choose one", async () => {
    const { signInFully, provider, browser } = setup();
    provider.claims["store_id"] = undefined;

    const refused = await signInFully();

    expectRefusal(refused, 403, "store_selection_required");
    expect(await refused.text()).toContain("set up this app for a store or choose a store");
    expect(browser.named("-session-")).toHaveLength(0);
  });

  it("a token too large to keep in a cookie", async () => {
    const { signInFully, provider, browser } = setup();
    provider.claims["padding"] = "x".repeat(3_000);

    expectRefusal(await signInFully(), 500, "token_too_large");
    expect(browser.named("-session-")).toHaveLength(0);
  });

  it("a request that is not a GET", async () => {
    const { signIn } = setup();

    for (const handler of [signIn.start, signIn.callback]) {
      const refused = await handler(new Request(CALLBACK, { method: "POST" }));
      expectRefusal(refused, 405, "method_not_allowed");
    }
  });
});

describe("Console trouble at the token request", () => {
  it.each([
    [
      "cannot be reached",
      async () => {
        throw new TypeError("fetch failed");
      },
    ],
    ["answers with an error of its own", async () => new Response(null, { status: 502 })],
  ])("says so when Console %s", async (_label, transport) => {
    const { signInFully, browser } = setup({ fetch: transport });

    expectRefusal(await signInFully(), 503, "console_unavailable");
    expect(browser.named("-session-")).toHaveLength(0);
  });

  it("gives up on a slow Console", async () => {
    const { signInFully } = setup({
      fetch: () => new Promise<Response>(() => {}),
      timeoutMs: 50,
    });

    expectRefusal(await signInFully(), 503, "console_unavailable");
  });

  it("stops reading a very large answer", async () => {
    let cancelled = false;
    let sent = 0;
    const chunk = new Uint8Array(16 * 1024).fill(32);
    const endless: typeof fetch = async () =>
      new Response(
        new ReadableStream({
          pull(controller) {
            sent += chunk.byteLength;
            controller.enqueue(chunk);
          },
          cancel() {
            cancelled = true;
          },
        }),
      );
    const { signInFully } = setup({ fetch: endless });

    expectRefusal(await signInFully(), 503, "console_unavailable");
    expect(cancelled).toBe(true);
    expect(sent).toBeLessThan(256 * 1024);
  });
});

describe("the token request over a real socket", () => {
  let server: Server | undefined;

  afterEach(() => {
    server?.closeAllConnections();
    server?.close();
  });

  it("does not follow a redirect with the code and verifier", async () => {
    const visited: string[] = [];
    server = createServer((req, res) => {
      visited.push(req.url ?? "");
      res.writeHead(307, { location: "/elsewhere" }).end();
    });
    await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", resolve));
    const issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const config = oidcConfig({
      CONSOLE_OIDC_ISSUER: issuer,
      CONSOLE_OIDC_ALLOW_LOOPBACK_HTTP: "true",
    });
    const { signIn, browser } = setup({ config, fetch: undefined });
    const started = await browser.visit(signIn.start, `${APP}/auth/start`);
    const state = new URL(started.headers.get("location")!).searchParams.get("state")!;

    const refused = await browser.visit(
      signIn.callback,
      `${CALLBACK}?code=abc&state=${state}&iss=${encodeURIComponent(issuer)}`,
    );

    expectRefusal(refused, 503, "console_unavailable");
    expect(visited).toEqual(["/api/auth/oauth2/token"]);
  });
});

describe("Back and reload after signing in", () => {
  it("sends a signed-in person home without using the address again", async () => {
    const { begin, finish, browser, provider } = setup();
    const url = await begin("?returnTo=/reviews");
    await finish(url);
    const cookies = new Map(browser.cookies);

    const again = await finish(url);

    expect(again.status).toBe(302);
    expect(again.headers.get("location")).toBe(`${APP}/`);
    expect(provider.tokenRequests).toHaveLength(1);
    expect(browser.cookies).toEqual(cookies);
  });
});

async function signedIn() {
  const context = setup();
  await context.signInFully();
  const [name] = context.browser.named("-session-");
  return { ...context, name: name!, value: context.browser.cookies.get(name!)! };
}

describe("reading the session", () => {
  function readWith(
    cookie: string,
    overrides: Partial<ConsoleSignInOptions> = {},
  ): ReturnType<ReturnType<typeof createConsoleSignIn>["read"]> {
    const { signIn } = setup(overrides);
    return signIn.read(new Request(`${APP}/reviews`, { headers: { cookie } }));
  }

  it("ends when the token does", async () => {
    const { read } = await signedIn();

    clock += 899_000;
    expect(await read()).not.toBeNull();
    clock += 2_000;
    expect(await read()).toBeNull();
  });

  it("answers null for a changed cookie", async () => {
    const { name, value } = await signedIn();

    expect(await readWith(`${name}=${value}`)).not.toBeNull();
    expect(await readWith(`${name}=${tamper(value)}`)).toBeNull();
    expect(await readWith(`${name}=${value.slice(0, -4)}`)).toBeNull();
    expect(await readWith(`${name}=${value}A`)).toBeNull();
    expect(await readWith(`${name}=${value}.more`)).toBeNull();
  });

  it("ignores a look-alike name that a sibling subdomain can set", async () => {
    const { name, value } = await signedIn();

    expect(await readWith(`other=1; ${name}=${value}`)).not.toBeNull();
    expect(await readWith(`\u00a0${name}=${value}`)).toBeNull();
    expect(await readWith(`other=1; \u00a0${name}=${value}`)).toBeNull();
    expect(await readWith(`${name}\u00a0=${value}`)).toBeNull();
  });

  it("opens cookies sealed with an older key and refuses an unknown one", async () => {
    const { name, value } = await signedIn();
    const newKey = randomBytes(32).toString("base64");

    expect(await readWith(`${name}=${value}`, { cookieKeys: [newKey, KEY] })).not.toBeNull();
    expect(await readWith(`${name}=${value}`, { cookieKeys: [newKey] })).toBeNull();
  });

  it("seals new cookies with the first key", async () => {
    const newKey = randomBytes(32).toString("base64");
    const rotated = setup({ cookieKeys: [newKey, KEY] });
    await rotated.signInFully();
    const [name] = rotated.browser.named("-session-");
    const cookie = `${name}=${rotated.browser.cookies.get(name!)}`;

    expect(await readWith(cookie, { cookieKeys: [newKey] })).not.toBeNull();
    expect(await readWith(cookie, { cookieKeys: [KEY] })).toBeNull();
  });

  it("checks the token again on every read", async () => {
    const { name, value } = await signedIn();
    const verifier = { jwks: idp.jwks(), nowMs, resolveBinding: () => null };

    expect(await readWith(`${name}=${value}`, { verifier })).toBeNull();
  });

  it.each([
    ["from the app's own origin", { origin: APP }, true],
    ["from the app's own page with no referrer", sameOriginNoReferrer(), true],
    ["from another site", { origin: "https://evil.example" }, false],
    ["from a sibling subdomain", { origin: "https://other.example.test" }, false],
    ["marked same-site", { "sec-fetch-site": "same-site" }, false],
    ["that says nothing about where it is from", {}, false],
  ])("answers a change sent %s only when it is the app's", async (_label, headers, allowed) => {
    const { signIn, browser } = await signedIn();

    const session = await signIn.read(
      browser.request(`${APP}/api/reviews`, { method: "POST", headers }),
    );

    expect(session !== null).toBe(allowed);
  });
});

function sameOriginNoReferrer() {
  return { origin: "null", "sec-fetch-site": "same-origin" };
}

async function signedInWithAnAttemptOpen() {
  const context = await signedIn();
  await context.begin();
  return context;
}

describe("signing out", () => {
  it("clears the session and pending cookies and shows a page that does not sign in again", async () => {
    const { signIn, browser } = await signedInWithAnAttemptOpen();

    const done = await browser.visit(signIn.signOut, `${APP}/auth/sign-out`, {
      method: "POST",
      headers: { origin: APP },
    });

    expect(done.status).toBe(200);
    expect(done.headers.get("location")).toBeNull();
    expect(await done.text()).toContain("You are signed out");
    expect(browser.cookies.size).toBe(0);
  });

  it.each([
    ["another site", { origin: "https://evil.example", "sec-fetch-site": "cross-site" }],
    ["a sibling subdomain", { origin: "https://other.example.test" }],
    ["a sender that says nothing", {}],
  ])("refuses %s and keeps the session", async (_label, headers) => {
    const { signIn, browser, read } = await signedInWithAnAttemptOpen();

    const refused = await browser.visit(signIn.signOut, `${APP}/auth/sign-out`, {
      method: "POST",
      headers,
    });

    expectRefusal(refused, 403, "cross_origin");
    expect(refused.headers.getSetCookie()).toEqual([]);
    // The person is still signed in, so the page must not say otherwise.
    expect(await refused.text()).not.toContain("not signed in");
    expect(await read()).not.toBeNull();
  });

  it("refuses a GET, so a link or an image cannot sign anyone out", async () => {
    const { signIn, browser, read } = await signedInWithAnAttemptOpen();

    const refused = await browser.visit(signIn.signOut, `${APP}/auth/sign-out`, {
      headers: { origin: APP },
    });

    expectRefusal(refused, 405, "method_not_allowed");
    expect(await read()).not.toBeNull();
  });
});

describe("settings", () => {
  it.each([
    ["no cookie key", { cookieKeys: [] }],
    ["a short cookie key", { cookieKeys: [randomBytes(16).toString("base64")] }],
    [
      "a cookie key that is not base64",
      { cookieKeys: ["a passphrase that is long enough to pass"] },
    ],
    ["an http redirect on a public host", { redirectUri: "http://app.example.test/auth/callback" }],
    ["a home path on another site", { homePath: "//evil.example" }],
    ["org scope with nobody to say who may", { allowOrgScope: true }],
  ])("throws at start-up for %s", (_label, overrides) => {
    expect(() => setup(overrides)).toThrow(/Console sign-in/);
  });
});

describe("sign-in status page rendering", () => {
  it("renders native Archway New v3 light and dark styling on refusal and sign-out pages", async () => {
    const fresh = setup();
    const refusal = await fresh.browser.visit(
      fresh.signIn.callback,
      `${CALLBACK}?code=abc&state=missing`,
    );
    const refusalHtml = await refusal.text();
    expect(refusal.status).toBe(400);
    expect(refusal.headers.get("content-type")).toBe("text/html; charset=utf-8");
    expect(refusal.headers.get("content-security-policy")).toBe(
      "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
    );
    expect(refusal.headers.get("cache-control")).toBe("no-store");
    expect(refusal.headers.get("referrer-policy")).toBe("no-referrer");
    expect(refusal.headers.get("x-content-type-options")).toBe("nosniff");
    expect(refusalHtml).toContain('data-ds-surface="app"');
    expect(refusalHtml).toContain("--bg:#f8f7f5");
    expect(refusalHtml).toContain("--bg:#09090b");
    expect(refusalHtml).toContain("Instrument Sans");
    expect(refusalHtml).toContain('<div class="actions">');
    expect(refusalHtml).toContain('<span class="mark" aria-hidden="true">');

    const { signIn, browser } = await signedInWithAnAttemptOpen();
    const signedOut = await browser.visit(signIn.signOut, `${APP}/auth/sign-out`, {
      method: "POST",
      headers: { origin: APP },
    });
    const signedOutHtml = await signedOut.text();
    expect(signedOut.status).toBe(200);
    expect(signedOutHtml).toContain('data-ds-surface="app"');
    expect(signedOutHtml).toContain("You are signed out");
    expect(signedOutHtml).toContain("Sign in again");
  });

  it("escapes HTML in title, message, href, and link labels while preserving caller headers", async () => {
    const callerHeaders = new Headers({ "retry-after": "60", "cache-control": "public" });
    callerHeaders.append("set-cookie", "a=1; Path=/; HttpOnly");
    callerHeaders.append("set-cookie", "b=2; Path=/; HttpOnly");

    const response = renderConsoleSignInPage({
      status: 429,
      title: 'Too many <script>"tries"</script>',
      message: "Wait & 'retry' <b>later</b>.",
      links: [
        ["/auth/start?returnTo=%2Fgrowth&step=1", "Try <again> & 'continue'"],
        ["https://console.example.test/stores?a=1&b=2", "Open Console"],
      ],
      headers: callerHeaders,
    });

    expect(response.status).toBe(429);
    expect(response.headers.get("retry-after")).toBe("60");
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.getSetCookie()).toEqual([
      "a=1; Path=/; HttpOnly",
      "b=2; Path=/; HttpOnly",
    ]);

    const html = await response.text();
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<b>later</b>");
    expect(html).toContain("&lt;script&gt;&quot;tries&quot;&lt;/script&gt;");
    expect(html).toContain("Wait &amp; &#39;retry&#39; &lt;b&gt;later&lt;/b&gt;.");
    expect(html).toContain('href="/auth/start?returnTo=%2Fgrowth&amp;step=1"');
    expect(html).toContain("Try &lt;again&gt; &amp; &#39;continue&#39;");
  });

  it.each([
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "//evil.example/phish",
    "https://console.example.test/\nInjected",
  ])("rejects unsafe link href %s", (badHref) => {
    expect(() =>
      renderConsoleSignInPage({
        status: 400,
        title: "Refused",
        message: "Try again.",
        links: [[badHref, "Bad"]],
      }),
    ).toThrow(/href/);
  });

  it.each([199, 204, 205, 304, 600, 400.5])("rejects non-body HTTP status %s", (badStatus) => {
    expect(() =>
      renderConsoleSignInPage({
        status: badStatus,
        title: "Invalid",
        message: "Invalid status.",
      }),
    ).toThrow(/status/);
  });
});

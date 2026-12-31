import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes } from "node:crypto";
import { isCrossOriginBrowserMutation, parseStrictCanonicalHttpsUrl } from "./http.ts";
import { isPlainRecord, requestJson } from "./internal.ts";
import {
  createConsoleOidcVerifier,
  type ConsoleOidcConfig,
  type ConsoleOidcVerifierOptions,
  type OperatorPrincipal,
} from "./oidc.ts";

/** Names why a request was refused, so an app can log it. The page says it in plain words. */
export const CONSOLE_SIGN_IN_ERROR_HEADER = "x-console-sign-in-error";

const FAILURES = {
  method_not_allowed: [405, "This address does not accept that kind of request."],
  cross_origin: [403, "Sign out from inside the app."],
  state_unknown: [400, "This sign-in has expired or was already used."],
  issuer_mismatch: [400, "The answer did not come from your Archway Console."],
  console_refused: [403, "Archway Console did not sign you in to this app."],
  console_unavailable: [503, "Archway Console could not be reached. Try again in a moment."],
  store_selection_required: [
    403,
    "Archway Console did not name a store for this app. In Console, set up this app for a store or choose a store, then try again.",
  ],
  token_refused: [403, "This app did not accept your Archway Console sign-in."],
  token_too_large: [500, "The sign-in answer from Archway Console is too large to keep."],
} as const;

export type ConsoleSignInError = keyof typeof FAILURES;

const PENDING_SECONDS = 600;
const MAX_PENDING = 4;
const MAX_COOKIE_BYTES = 4_096;
const MAX_RETURN_PATH = 1_024;
const TOKEN_MAX_BYTES = 64 * 1024;
const TOKEN_TIMEOUT_MS = 5_000;
const STATE_RE = /^[A-Za-z0-9_-]{43}$/;
const STORE_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
/** One leading slash. Browsers read "\" as "/" and drop tabs and newlines before they parse. */
const RETURN_PATH_RE = /^\/(?!\/)[^\s\p{Cc}\\]*$/u;

export interface ConsoleSignInOptions {
  /** The same settings the app's verifier uses. `audience` is the one resource asked for. */
  readonly config: ConsoleOidcConfig;
  /** The app's public callback address, as registered in Console. Its origin is the app's. */
  readonly redirectUri: string;
  /** Base64 of 32 or more random bytes each. The first seals, and all of them open. */
  readonly cookieKeys: readonly string[];
  /** Where to go when there is no usable `returnTo`. */
  readonly homePath?: string | undefined;
  readonly verifier?: ConsoleOidcVerifierOptions | undefined;
  /**
   * For an app with `storeScope: "optional"` that accepts a token with no store. It also needs
   * `verifier.authorizeOrgScope`, which says who may.
   */
  readonly allowOrgScope?: boolean | undefined;
  /** Transport for the token request. */
  readonly fetch?: typeof fetch | undefined;
  readonly timeoutMs?: number | undefined;
}

export interface ConsoleSession {
  /** For the app's server only. Never put it in a page, an address or a log. */
  readonly accessToken: string;
  readonly principal: OperatorPrincipal;
  /** Seconds since 1970, the token's own expiry. */
  readonly expiresAt: number;
}

export interface ConsoleSignInPageOptions {
  readonly status: number;
  readonly title: string;
  readonly message: string;
  readonly links?: readonly (readonly [href: string, label: string])[] | undefined;
  readonly headers?:
    Headers | Readonly<Record<string, string>> | readonly (readonly [string, string])[] | undefined;
}

export interface ConsoleSignIn {
  /** GET. Sends the person to Console. Reads `returnTo` and `store_id` from the address. */
  start(request: Request): Promise<Response>;
  /** GET. Checks Console's answer, sets the session cookie and returns the person to their page. */
  callback(request: Request): Promise<Response>;
  /** POST from the app's own origin. Ends the session in this app, not in Console. */
  signOut(request: Request): Promise<Response>;
  /** Null when signed out, expired, refused, or a change that another origin sent. */
  read(request: Request): Promise<ConsoleSession | null>;
}

interface PendingSignIn {
  readonly codeVerifier: string;
  readonly returnTo: string;
  readonly expiresAtMs: number;
}

interface SealedSession {
  readonly accessToken: string;
}

interface SealingKey {
  readonly id: string;
  readonly key: Buffer;
}

function shortHash(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("base64url").slice(0, 10);
}

function randomToken(): string {
  return randomBytes(32).toString("base64url");
}

function readSealingKey(encoded: string): SealingKey {
  const secret = Buffer.from(encoded, "base64");
  if (secret.length < 32 || secret.toString("base64") !== encoded) {
    throw new Error("Each Console sign-in cookie key must be base64 of 32 or more random bytes.");
  }
  const key = Buffer.from(hkdfSync("sha256", secret, "", "archway.console-sign-in.v1", 32));
  return { id: shortHash(key), key };
}

/** AES-256-GCM. The cookie's name is authenticated, so a value only opens under that name. */
function seal({ id, key }: SealingKey, name: string, record: object): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(name));
  const sealed = [iv, cipher.update(JSON.stringify(record), "utf8"), cipher.final()];
  return `${id}.${Buffer.concat([...sealed, cipher.getAuthTag()]).toString("base64url")}`;
}

/** The record was written by `seal`, so its shape needs no second check once it authenticates. */
function open<T>(keys: readonly SealingKey[], name: string, value: string): T | null {
  const [id, encoded = "", ...rest] = value.split(".");
  const key = keys.find((entry) => entry.id === id)?.key;
  const bytes = Buffer.from(encoded, "base64url");
  if (!key || rest.length > 0 || bytes.length < 28 || bytes.toString("base64url") !== encoded) {
    return null;
  }
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, bytes.subarray(0, 12), {
      authTagLength: 16,
    });
    decipher.setAAD(Buffer.from(name));
    decipher.setAuthTag(bytes.subarray(-16));
    const plain = [decipher.update(bytes.subarray(12, -16)), decipher.final()];
    return JSON.parse(Buffer.concat(plain).toString("utf8")) as T;
  } catch {
    return null;
  }
}

/** A path on the app's own origin, or null. */
function readReturnPath(value: string | null, origin: string): string | null {
  if (value === null || !RETURN_PATH_RE.test(value)) return null;
  const url = new URL(value, origin);
  // "/.//host" normalizes to "//host", and a router may decode "%2f" into a slash.
  if (url.origin !== origin || url.pathname.startsWith("//") || /%2f|%5c/i.test(url.pathname)) {
    return null;
  }
  const path = `${url.pathname}${url.search}${url.hash}`;
  // Measured after percent-encoding, because this is the text the pending cookie holds.
  return path.length > MAX_RETURN_PATH ? null : path;
}

/**
 * Names and values are read exactly. `trim` would also remove U+00A0. A browser lets a sibling
 * subdomain set a cookie named U+00A0 plus `__Host-...`, which would then pass for this host's own.
 */
function readCookies(request: Request): ReadonlyMap<string, string> {
  const cookies = new Map<string, string>();
  for (const part of (request.headers.get("cookie") ?? "").split(";")) {
    const pair = part.replace(/^[ \t]+/, "");
    const separator = pair.indexOf("=");
    if (separator === -1) continue;
    const name = pair.slice(0, separator);
    if (!cookies.has(name)) cookies.set(name, pair.slice(separator + 1));
  }
  return cookies;
}

function singleParam(query: URLSearchParams, name: string): string | null {
  const values = query.getAll(name);
  return values.length === 1 ? values[0]! : null;
}

function responseHeaders(cookies: readonly string[]): Headers {
  const headers = new Headers({
    "cache-control": "no-store",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
  });
  for (const cookie of cookies) headers.append("set-cookie", cookie);
  return headers;
}

function redirect(location: string, cookies: readonly string[] = []): Response {
  const headers = responseHeaders(cookies);
  headers.set("location", location);
  return new Response(null, { status: 302, headers });
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function assertSafePageHref(href: string): string {
  if (RETURN_PATH_RE.test(href)) {
    return href;
  }
  if (/[\p{Cc}\s]/u.test(href)) {
    throw new Error("Console sign-in page link href must be a root-relative path or http(s) URL.");
  }
  let parsed: URL;
  try {
    parsed = new URL(href);
  } catch {
    throw new Error("Console sign-in page link href must be a root-relative path or http(s) URL.");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Console sign-in page link href must use a root-relative path or http(s).");
  }
  return href;
}

const SIGN_IN_PAGE_STYLES =
  ":root{color-scheme:light dark;--bg:#f8f7f5;--card:#ffffff;--ink:#1c1917;--muted:#57534e;--border:rgb(28 25 23 / 0.12);--btn-bg:#1c1917;--btn-fg:#fafaf9;--btn2-bg:#ffffff;--btn2-hover:#f3f2ef;--btn2-border:rgb(28 25 23 / 0.16)}" +
  '@media (prefers-color-scheme:dark){:root:not([data-ds-mode="light"]){--bg:#09090b;--card:#16161a;--ink:#fafaf9;--muted:#d4d4d8;--border:rgb(250 250 249 / 0.1);--btn-bg:#fafaf9;--btn-fg:#09090b;--btn2-bg:#1c1c21;--btn2-hover:#24242b;--btn2-border:rgb(250 250 249 / 0.14)}}' +
  ':root[data-ds-mode="dark"]{--bg:#09090b;--card:#16161a;--ink:#fafaf9;--muted:#d4d4d8;--border:rgb(250 250 249 / 0.1);--btn-bg:#fafaf9;--btn-fg:#09090b;--btn2-bg:#1c1c21;--btn2-hover:#24242b;--btn2-border:rgb(250 250 249 / 0.14)}' +
  "*{box-sizing:border-box}" +
  'body{font-family:"Instrument Sans",ui-sans-serif,system-ui,-apple-system,sans-serif;font-size:.875rem;line-height:1.5;margin:0;min-height:100dvh;display:grid;place-items:center;padding:1.5rem;color:var(--ink);background:var(--bg);-webkit-font-smoothing:antialiased}' +
  "main{width:min(26rem,100%);padding:1.75rem;background:var(--card);border:1px solid var(--border);border-radius:.75rem}" +
  "h1{margin:1.25rem 0 0;font-size:1.125rem;line-height:1.33;font-weight:600;letter-spacing:-.025em}" +
  "p{margin:.625rem 0 0;font-size:.875rem}h1+p{color:var(--muted)}" +
  ".actions{margin-top:1.5rem;display:grid;gap:.625rem}.actions p{margin:0}" +
  ".actions a{display:block;padding:.5625rem .875rem;text-align:center;text-decoration:none;font-size:.8125rem;line-height:1.25rem;font-weight:500;border-radius:.375rem;border:1px solid var(--btn2-border);background:var(--btn2-bg);color:var(--ink);transition:opacity .12s ease,background .12s ease}" +
  ".actions a:hover{background:var(--btn2-hover)}" +
  ".actions p:first-child a{background:var(--btn-bg);color:var(--btn-fg);border-color:var(--btn-bg)}" +
  ".actions p:first-child a:hover{background:var(--btn-bg);opacity:.9}" +
  ".actions a:focus-visible{outline:2px solid var(--ink);outline-offset:2px}" +
  ".mark{display:inline-flex;align-items:center;justify-content:center;width:2.25rem;height:2.25rem;border-radius:.5rem;background:var(--btn-bg);color:var(--btn-fg)}";

const ARCHWAY_EMBLEM_SVG =
  '<span class="mark" aria-hidden="true"><svg aria-hidden="true" width="20" height="20" viewBox="0 0 32 32"><path fill="currentColor" d="M13 4h6l9 24h-6L15 10l-3 8-3-7ZM8 13l6 15H8L4 19Z"/></svg></span>';

/** Renders a standalone Archway New v3 HTML page for Console sign-in refusals and sign-out states. */
export function renderConsoleSignInPage(options: ConsoleSignInPageOptions): Response {
  const { status, title, message, links = [] } = options;
  if (
    !Number.isInteger(status) ||
    status < 200 ||
    status > 599 ||
    status === 204 ||
    status === 205 ||
    status === 304
  ) {
    throw new RangeError(
      "Console sign-in page status must be a body-bearing HTTP status (200-599).",
    );
  }
  const headers = new Headers();
  if (options.headers instanceof Headers) {
    options.headers.forEach((value, key) => {
      if (key.toLowerCase() !== "set-cookie") headers.append(key, value);
    });
    for (const cookie of options.headers.getSetCookie()) {
      headers.append("set-cookie", cookie);
    }
  } else if (Array.isArray(options.headers)) {
    for (const [key, value] of options.headers) {
      headers.append(key, value);
    }
  } else if (options.headers !== undefined) {
    for (const [key, value] of Object.entries(options.headers)) {
      headers.append(key, value);
    }
  }
  headers.set("content-type", "text/html; charset=utf-8");
  headers.set(
    "content-security-policy",
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
  );
  headers.set("cache-control", "no-store");
  headers.set("referrer-policy", "no-referrer");
  headers.set("x-content-type-options", "nosniff");

  const safeTitle = escapeHtml(title);
  const safeMessage = escapeHtml(message);
  const anchors = links
    .map(
      ([href, label]) =>
        `<p><a href="${escapeHtml(assertSafePageHref(href))}">${escapeHtml(label)}</a></p>`,
    )
    .join("");
  return new Response(
    `<!doctype html><html lang="en" data-ds-surface="app"><meta charset="utf-8">` +
      `<meta name="viewport" content="width=device-width, initial-scale=1">` +
      `<title>${safeTitle}</title><style>${SIGN_IN_PAGE_STYLES}</style>` +
      `<main>${ARCHWAY_EMBLEM_SVG}<h1>${safeTitle}</h1><p>${safeMessage}</p>` +
      `${anchors ? `<div class="actions">${anchors}</div>` : ""}</main></html>`,
    { status, headers },
  );
}

function page(
  status: number,
  title: string,
  message: string,
  links: readonly (readonly [href: string, label: string])[],
  headers: Headers,
): Response {
  return renderConsoleSignInPage({ status, title, message, links, headers });
}

/**
 * Signs a person in to an app with their Console session: authorization code with PKCE, no client
 * secret. The access token stays on the app's server, sealed in a cookie that scripts cannot read.
 * Throws at start-up when the settings are not usable.
 */
export function createConsoleSignIn(options: ConsoleSignInOptions): ConsoleSignIn {
  const { config, redirectUri } = options;
  const callbackUrl = parseStrictCanonicalHttpsUrl(redirectUri, {
    allowLoopbackHttp: config.allowLoopbackHttp === true,
  });
  if (!callbackUrl) throw new Error("Invalid Console sign-in redirectUri.");
  const appOrigin = callbackUrl.origin;
  const homePath = readReturnPath(options.homePath ?? "/", appOrigin);
  if (homePath === null) throw new Error("Invalid Console sign-in homePath.");
  const keys = options.cookieKeys.map(readSealingKey);
  const sealingKey = keys[0];
  if (!sealingKey) throw new Error("Console sign-in needs at least one cookie key.");
  if (options.allowOrgScope === true && !options.verifier?.authorizeOrgScope) {
    throw new Error("Console sign-in with allowOrgScope needs verifier.authorizeOrgScope.");
  }
  const verifier = createConsoleOidcVerifier(config, options.verifier);
  const now = options.verifier?.nowMs ?? Date.now;

  const secure = callbackUrl.protocol === "https:";
  // The client id is in the name because browsers share cookies between ports of one host.
  const app = `${secure ? "__Host-" : ""}archway`;
  const sessionCookie = `${app}-session-${shortHash(config.clientId)}`;
  const pendingPrefix = `${app}-signin-${shortHash(config.clientId)}.`;
  const attributes = `; Path=/; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;
  const setCookie = (name: string, value: string, maxAge: number) =>
    `${name}=${value}${attributes}; Max-Age=${maxAge}`;
  const clearCookie = (name: string) => setCookie(name, "", 0);
  const pendingNames = (cookies: ReadonlyMap<string, string>) =>
    [...cookies.keys()].filter((name) => name.startsWith(pendingPrefix));

  const isForged = (request: Request) =>
    isCrossOriginBrowserMutation({
      method: request.method,
      // A page with a no-referrer policy sends "null". Sec-Fetch-Site still says where it is.
      origin: request.headers.get("origin") === "null" ? null : request.headers.get("origin"),
      secFetchSite: request.headers.get("sec-fetch-site"),
      expectedOrigin: appOrigin,
      requireOriginOrSameOriginFetch: true,
    });

  function refuse(
    error: ConsoleSignInError,
    cookies: readonly string[] = [],
    returnTo = homePath,
  ): Response {
    const [status, message] = FAILURES[error];
    const headers = responseHeaders(cookies);
    headers.set(CONSOLE_SIGN_IN_ERROR_HEADER, error);
    // These two refuse the request itself. The person may well be signed in already.
    const unchanged = error === "cross_origin" || error === "method_not_allowed";
    return page(
      status,
      unchanged ? "Nothing changed" : "You are not signed in",
      message,
      [
        [`${appOrigin}${returnTo}`, unchanged ? "Go to the app" : "Try again"],
        [config.issuer, "Open Archway Console"],
      ],
      headers,
    );
  }

  /** The one rule for a usable token, so `callback` never keeps a session that `read` refuses. */
  async function accept(accessToken: string): Promise<ConsoleSession | ConsoleSignInError> {
    const result = await verifier.verify(accessToken, {
      allowOrgScope: options.allowOrgScope === true,
    });
    if (!result.ok) {
      if (result.error === "console_oidc_unavailable") return "console_unavailable";
      return result.error === "store_selection_required" ? result.error : "token_refused";
    }
    const { expiresAt } = result.principal;
    // The verifier allows for clock drift. A session ends when its token does.
    if (expiresAt * 1000 <= now()) return "token_refused";
    return { accessToken, principal: result.principal, expiresAt };
  }

  async function read(request: Request): Promise<ConsoleSession | null> {
    if (isForged(request)) return null;
    const value = readCookies(request).get(sessionCookie);
    if (value === undefined) return null;
    const sealed = open<SealedSession>(keys, sessionCookie, value);
    if (!sealed) return null;
    const session = await accept(sealed.accessToken);
    return typeof session === "string" ? null : session;
  }

  async function exchange(
    code: string,
    codeVerifier: string,
  ): Promise<ConsoleSession | ConsoleSignInError> {
    let answer;
    try {
      answer = await requestJson(
        `${config.issuer}/api/auth/oauth2/token`,
        {
          method: "POST",
          headers: {
            accept: "application/json",
            "content-type": "application/x-www-form-urlencoded",
          },
          body: new URLSearchParams({
            grant_type: "authorization_code",
            code,
            code_verifier: codeVerifier,
            redirect_uri: redirectUri,
            client_id: config.clientId,
            resource: config.audience,
          }).toString(),
        },
        {
          fetch: options.fetch ?? fetch,
          timeoutMs: options.timeoutMs ?? TOKEN_TIMEOUT_MS,
          maxBytes: TOKEN_MAX_BYTES,
        },
      );
    } catch {
      return "console_unavailable";
    }
    if (answer.status >= 500) return "console_unavailable";
    if (answer.status !== 200) return "console_refused";
    const token = isPlainRecord(answer.body) ? answer.body["access_token"] : undefined;
    return typeof token === "string" ? accept(token) : "token_refused";
  }

  return {
    read,

    async start(request) {
      if (request.method !== "GET") return refuse("method_not_allowed");
      const query = new URL(request.url).searchParams;
      const state = randomToken();
      const pending: PendingSignIn = {
        codeVerifier: randomToken(),
        returnTo: readReturnPath(query.get("returnTo"), appOrigin) ?? homePath,
        expiresAtMs: now() + PENDING_SECONDS * 1000,
      };

      const authorize = new URL(`${config.issuer}/api/auth/oauth2/authorize`);
      authorize.search = new URLSearchParams({
        response_type: "code",
        client_id: config.clientId,
        redirect_uri: redirectUri,
        // Not "openid": Console then adds its UserInfo address to the token's audience.
        scope: "profile",
        resource: config.audience,
        state,
        code_challenge: createHash("sha256").update(pending.codeVerifier).digest("base64url"),
        code_challenge_method: "S256",
      }).toString();
      // A request for a store, not a choice. The app reads the store from the token.
      const storeId = query.get("store_id");
      if (storeId && STORE_ID_RE.test(storeId)) authorize.searchParams.set("store_id", storeId);

      // Each attempt has its own cookie, so tabs do not overwrite each other. Keep the newest few.
      const cookies = readCookies(request);
      const surplus = pendingNames(cookies)
        .map((name) => ({
          name,
          expiresAtMs: open<PendingSignIn>(keys, name, cookies.get(name)!)?.expiresAtMs ?? 0,
        }))
        .toSorted((a, b) => b.expiresAtMs - a.expiresAtMs)
        .filter((entry, index) => index >= MAX_PENDING - 1 || entry.expiresAtMs <= now());

      const name = `${pendingPrefix}${state}`;
      return redirect(authorize.href, [
        ...surplus.map((entry) => clearCookie(entry.name)),
        setCookie(name, seal(sealingKey, name, pending), PENDING_SECONDS),
      ]);
    },

    async callback(request) {
      if (request.method !== "GET") return refuse("method_not_allowed");
      const query = new URL(request.url).searchParams;
      const state = singleParam(query, "state");
      const name = state !== null && STATE_RE.test(state) ? `${pendingPrefix}${state}` : null;
      const value = name === null ? undefined : readCookies(request).get(name);
      const pending =
        name === null || value === undefined ? null : open<PendingSignIn>(keys, name, value);
      if (name === null || !pending || pending.expiresAtMs <= now()) {
        // Back or reload after signing in ends up here. Nothing from this address is used.
        if (await read(request)) return redirect(`${appOrigin}${homePath}`);
        return refuse("state_unknown");
      }

      // From here on the attempt is used up, whatever the outcome. A refusal never redirects,
      // so a person whom this app cannot accept does not go round in a circle.
      const used = [clearCookie(name)];
      const fail = (error: ConsoleSignInError) => refuse(error, used, pending.returnTo);
      if (singleParam(query, "iss") !== config.issuer) return fail("issuer_mismatch");
      const code = singleParam(query, "code");
      if (query.has("error") || code === null) return fail("console_refused");

      const session = await exchange(code, pending.codeVerifier);
      if (typeof session === "string") return fail(session);
      const sealed = seal(sealingKey, sessionCookie, {
        accessToken: session.accessToken,
      });
      if (sessionCookie.length + 1 + sealed.length > MAX_COOKIE_BYTES) {
        return fail("token_too_large");
      }
      const maxAge = Math.ceil(session.expiresAt - now() / 1000);
      return redirect(`${appOrigin}${pending.returnTo}`, [
        ...used,
        setCookie(sessionCookie, sealed, maxAge),
      ]);
    },

    async signOut(request) {
      if (request.method !== "POST") return refuse("method_not_allowed");
      if (isForged(request)) return refuse("cross_origin");
      const cleared = [sessionCookie, ...pendingNames(readCookies(request))].map(clearCookie);
      // A page, not a redirect home: home would start again, and Console would sign them back in.
      return page(
        200,
        "You are signed out",
        "You are signed out of this app. You may still be signed in to Archway Console.",
        [
          [`${appOrigin}${homePath}`, "Sign in again"],
          [config.issuer, "Open Archway Console"],
        ],
        responseHeaders(cleared),
      );
    },
  };
}

const DEFAULT_STORAGE_PREFIX = "archway_console_oidc";
const ATTEMPT_TTL_MS = 10 * 60_000;
const MAX_SESSION_TTL_MS = 24 * 60 * 60_000;
const MAX_RESPONSE_BYTES = 256 * 1024;
const DEFAULT_SCOPES = "openid profile email";

export interface OidcLoginOptions {
  readonly issuerUrl: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly resource?: string | undefined;
  readonly scopes?: string | readonly string[] | undefined;
  readonly returnTo?: string | undefined;
  readonly storagePrefix?: string | undefined;
}

export interface OidcSession {
  readonly accessToken: string;
  readonly expiresAt: number;
  readonly claims: {
    readonly sub: string | null;
    readonly orgId: string | null;
    readonly email: string | null;
  };
  readonly tenantId: string | null;
}

export interface CompleteOidcCallbackOptions {
  readonly code: string;
  readonly state: string;
  readonly expectedClient?: Pick<OidcLoginOptions, "issuerUrl" | "clientId"> | undefined;
  readonly storagePrefix?: string | undefined;
}

export interface OidcSessionHeadersOptions {
  readonly apiUrl: string;
  readonly configuredApiUrl?: string | undefined;
  readonly tenantId: string;
  readonly storagePrefix?: string | undefined;
}

export interface ConsoleOidcBrowserClientOptions {
  readonly apiUrl?: string | undefined;
  readonly storagePrefix?: string | undefined;
}

export interface ConsoleOidcBrowserClient {
  isStandalone(): boolean;
  startLogin(options: Omit<OidcLoginOptions, "storagePrefix">): Promise<string>;
  completeCallback(
    options: Omit<CompleteOidcCallbackOptions, "storagePrefix">,
  ): Promise<{ readonly session: OidcSession; readonly returnTo: string }>;
  getActiveSession(): OidcSession | null;
  setActiveTenantId(tenantId: string): OidcSession;
  clearSession(): void;
  apiUrl(): string;
  sessionHeaders(targetApiUrl: string, tenantId: string): Record<string, string>;
}

interface PendingOidcLogin {
  readonly issuerUrl: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly resource?: string;
  readonly returnTo: string;
  readonly state: string;
  readonly nonce: string;
  readonly verifier: string;
  readonly tokenEndpoint: string;
  readonly startedAt: number;
}

let sessionEpoch = 0;

function storageKeys(prefix: string | undefined): {
  readonly attemptKey: string;
  readonly sessionKey: string;
} {
  const normalized = prefix?.trim() || DEFAULT_STORAGE_PREFIX;
  return {
    attemptKey: `${normalized}_attempt`,
    sessionKey: `${normalized}_session`,
  };
}

export function isStandaloneOidcContext(): boolean {
  return typeof window !== "undefined" && window.self === window.top;
}

function standaloneWindow(): Window {
  if (!isStandaloneOidcContext()) {
    throw new Error("Console sign-in is available in standalone Admin.");
  }
  return window;
}

function validHttpUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error("Invalid Console SSO URL.");
  }
  const loopback =
    url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]";
  if (
    (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) ||
    url.username ||
    url.password ||
    url.hash
  ) {
    throw new Error("Console SSO requires HTTPS or a local loopback URL.");
  }
  return url;
}

function base64Url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
}

export async function generatePkcePair(): Promise<{ verifier: string; challenge: string }> {
  const verifier = base64Url(crypto.getRandomValues(new Uint8Array(32)));
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return { verifier, challenge: base64Url(new Uint8Array(hash)) };
}

function asRecord(raw: unknown): Record<string, unknown> {
  return raw !== null && typeof raw === "object" && !Array.isArray(raw)
    ? (raw as Record<string, unknown>)
    : {};
}

async function responseJson(response: Response): Promise<Record<string, unknown>> {
  if (!response.ok || !response.body) {
    throw new Error("Console SSO returned an unsuccessful response.");
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0;
  let text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_RESPONSE_BYTES) throw new Error("Console SSO response is too large.");
      text += decoder.decode(value, { stream: true });
    }
    return asRecord(JSON.parse(text + decoder.decode()));
  } catch {
    void reader.cancel().catch(() => {});
    throw new Error("Console SSO returned an invalid response.");
  }
}

function discoveryEndpoint(origin: string, value: unknown): string {
  if (typeof value !== "string") throw new Error("Missing Console SSO endpoint.");
  const url = validHttpUrl(value);
  if (url.origin !== origin) {
    throw new Error("Console SSO endpoints must match the issuer origin.");
  }
  return url.toString();
}

export async function discoverOidcEndpoints(
  issuerUrl: string,
): Promise<{ authorizationEndpoint: string; tokenEndpoint: string }> {
  const issuer = validHttpUrl(issuerUrl);
  if (issuer.search) throw new Error("Console SSO issuer cannot contain a query.");
  const issuerPath = issuer.pathname.replace(/\/+$/, "");
  const urls = new Set([
    `${issuer.origin}/.well-known/oauth-authorization-server${issuerPath}`,
    `${issuer.origin}${issuerPath}/.well-known/oauth-authorization-server`,
    `${issuer.origin}${issuerPath}/.well-known/openid-configuration`,
  ]);
  for (const url of urls) {
    try {
      const metadata = await responseJson(
        await fetch(url, {
          credentials: "omit",
          redirect: "error",
          cache: "no-store",
          signal: AbortSignal.timeout(5000),
        }),
      );
      if (metadata["issuer"] !== issuerUrl) continue;
      return {
        authorizationEndpoint: discoveryEndpoint(issuer.origin, metadata["authorization_endpoint"]),
        tokenEndpoint: discoveryEndpoint(issuer.origin, metadata["token_endpoint"]),
      };
    } catch {
      // Try remaining well-known discovery endpoints on this issuer.
    }
  }
  throw new Error("Could not discover valid Console SSO endpoints.");
}

function safeReturnTo(value: string | undefined, origin: string): string {
  if (!value?.startsWith("/") || value.startsWith("//") || /[\\\s]/.test(value)) return "/";
  const target = new URL(value, origin);
  return target.origin === origin &&
    !target.pathname.startsWith("//") &&
    target.pathname !== "/auth/callback"
    ? target.pathname + target.search + target.hash
    : "/";
}

export async function startOidcLogin(options: OidcLoginOptions): Promise<string> {
  const browser = standaloneWindow();
  const { attemptKey } = storageKeys(options.storagePrefix);
  const epoch = ++sessionEpoch;
  const redirect = validHttpUrl(options.redirectUri);
  if (redirect.origin !== browser.location.origin || redirect.search || !options.clientId.trim()) {
    throw new Error("Invalid Console SSO client or callback URL.");
  }
  const issuerUrl = options.issuerUrl.trim();
  const resource = options.resource?.trim();
  const scopes = (
    typeof options.scopes === "string" ? options.scopes : options.scopes?.join(" ")
  )?.trim();
  const [endpoints, pkce] = await Promise.all([
    discoverOidcEndpoints(issuerUrl),
    generatePkcePair(),
  ]);
  if (epoch !== sessionEpoch) throw new Error("Console sign-in was cancelled.");
  const state = base64Url(crypto.getRandomValues(new Uint8Array(32)));
  const nonce = base64Url(crypto.getRandomValues(new Uint8Array(32)));
  const pending: PendingOidcLogin = {
    issuerUrl,
    clientId: options.clientId,
    redirectUri: redirect.toString(),
    ...(resource ? { resource } : {}),
    returnTo: safeReturnTo(options.returnTo, browser.location.origin),
    state,
    nonce,
    verifier: pkce.verifier,
    tokenEndpoint: endpoints.tokenEndpoint,
    startedAt: Date.now(),
  };
  browser.sessionStorage.setItem(attemptKey, JSON.stringify(pending));
  const login = new URL(endpoints.authorizationEndpoint);
  login.searchParams.set("client_id", pending.clientId);
  login.searchParams.set("redirect_uri", pending.redirectUri);
  login.searchParams.set("response_type", "code");
  login.searchParams.set("code_challenge", pkce.challenge);
  login.searchParams.set("code_challenge_method", "S256");
  login.searchParams.set("state", state);
  login.searchParams.set("nonce", nonce);
  login.searchParams.set("scope", scopes || DEFAULT_SCOPES);
  if (resource) login.searchParams.set("resource", resource);
  return login.toString();
}

function readStored(storage: Storage, key: string): Record<string, unknown> {
  try {
    return asRecord(JSON.parse(storage.getItem(key) ?? "null"));
  } catch {
    return {};
  }
}

function readJwtDisplayClaims(token: string): Record<string, unknown> {
  const parts = token.split(".");
  const payload = parts[1];
  if (parts.length !== 3 || !payload || !/^[A-Za-z0-9_-]+$/.test(payload)) return {};
  try {
    const data = atob(payload.replaceAll("-", "+").replaceAll("_", "/"));
    const bytes = Uint8Array.from(data, (char) => char.charCodeAt(0));
    return asRecord(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)));
  } catch {
    return {};
  }
}

function validAccessToken(value: unknown): value is string {
  return (
    typeof value === "string" &&
    /^[A-Za-z0-9._~+/-]+={0,2}$/.test(value) &&
    value.length <= 8192 &&
    value === value.trim()
  );
}

function displayString(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 && value.length <= 320 ? value : null;
}

export async function completeOidcCallback({
  code,
  state,
  expectedClient,
  storagePrefix,
}: CompleteOidcCallbackOptions): Promise<{
  readonly session: OidcSession;
  readonly returnTo: string;
}> {
  const browser = standaloneWindow();
  const { attemptKey, sessionKey } = storageKeys(storagePrefix);
  const storage = browser.sessionStorage;
  const pending = readStored(storage, attemptKey);
  if (!state || pending["state"] !== state) {
    throw new Error("Console sign-in state did not match.");
  }
  storage.removeItem(attemptKey);
  const epoch = ++sessionEpoch;
  const {
    verifier,
    nonce,
    issuerUrl,
    clientId,
    redirectUri,
    tokenEndpoint,
    resource,
    returnTo,
    startedAt,
  } = pending;
  const now = Date.now();
  if (
    (expectedClient &&
      (!expectedClient.issuerUrl ||
        !expectedClient.clientId ||
        expectedClient.issuerUrl !== issuerUrl ||
        expectedClient.clientId !== clientId)) ||
    !code ||
    code.length > 8192 ||
    typeof startedAt !== "number" ||
    startedAt > now ||
    now - startedAt >= ATTEMPT_TTL_MS ||
    typeof verifier !== "string" ||
    !/^[A-Za-z0-9_-]{43}$/.test(verifier) ||
    typeof nonce !== "string" ||
    typeof issuerUrl !== "string" ||
    typeof clientId !== "string" ||
    typeof redirectUri !== "string" ||
    validHttpUrl(redirectUri).origin !== browser.location.origin
  ) {
    throw new Error("Console sign-in has expired or is incomplete.");
  }

  const form = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    code_verifier: verifier,
    redirect_uri: redirectUri,
    client_id: clientId,
  });
  if (typeof resource === "string" && resource) form.set("resource", resource);
  let body: Record<string, unknown>;
  try {
    const url = discoveryEndpoint(validHttpUrl(issuerUrl).origin, tokenEndpoint);
    body = await responseJson(
      await fetch(url, {
        method: "POST",
        body: form,
        credentials: "omit",
        redirect: "error",
        cache: "no-store",
        signal: AbortSignal.timeout(5000),
        headers: { Accept: "application/json" },
      }),
    );
  } catch {
    throw new Error("Could not complete the Console token exchange.");
  }
  if (epoch !== sessionEpoch) throw new Error("Console sign-in was cancelled.");
  const {
    access_token: accessToken,
    expires_in: expiresIn,
    token_type: tokenType,
    id_token: idToken,
  } = body;
  if (
    !validAccessToken(accessToken) ||
    typeof expiresIn !== "number" ||
    !Number.isSafeInteger(expiresIn) ||
    expiresIn <= 0 ||
    (tokenType !== undefined &&
      (typeof tokenType !== "string" || tokenType.toLowerCase() !== "bearer"))
  ) {
    throw new Error("Console did not return a valid access token.");
  }
  const idClaims = typeof idToken === "string" ? readJwtDisplayClaims(idToken) : {};
  if (idToken !== undefined && idClaims["nonce"] !== nonce) {
    throw new Error("Console sign-in nonce did not match.");
  }
  const accessClaims = readJwtDisplayClaims(accessToken);
  const reportedExpiry = now + Math.min(expiresIn * 1000, MAX_SESSION_TTL_MS);
  const claimExpiry = accessClaims["exp"];
  const expiresAt =
    typeof claimExpiry === "number" && Number.isSafeInteger(claimExpiry)
      ? Math.min(reportedExpiry, claimExpiry * 1000)
      : reportedExpiry;
  if (expiresAt <= Date.now()) throw new Error("The Console access token has expired.");

  const session: OidcSession = {
    accessToken,
    expiresAt,
    claims: {
      sub: displayString(accessClaims["sub"] ?? idClaims["sub"]),
      orgId: displayString(accessClaims["org_id"] ?? idClaims["org_id"]),
      email: displayString(idClaims["email"] ?? accessClaims["email"]),
    },
    tenantId: null,
  };
  storage.setItem(sessionKey, JSON.stringify(session));
  return {
    session,
    returnTo: safeReturnTo(
      typeof returnTo === "string" ? returnTo : undefined,
      browser.location.origin,
    ),
  };
}

export function normalizeOidcTenantId(tenantId: string): string | null {
  const cleaned = tenantId.trim().toLowerCase();
  return /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(cleaned) ? cleaned : null;
}

export function getActiveOidcSession(storagePrefix?: string): OidcSession | null {
  if (!isStandaloneOidcContext()) return null;
  const { sessionKey } = storageKeys(storagePrefix);
  try {
    const storage = window.sessionStorage;
    const { accessToken, expiresAt, claims: rawClaims, tenantId } = readStored(storage, sessionKey);
    if (
      !validAccessToken(accessToken) ||
      typeof expiresAt !== "number" ||
      !Number.isFinite(expiresAt) ||
      expiresAt <= Date.now()
    ) {
      storage.removeItem(sessionKey);
      return null;
    }
    const claims = asRecord(rawClaims);
    return {
      accessToken,
      expiresAt,
      claims: {
        sub: displayString(claims["sub"]),
        orgId: displayString(claims["orgId"]),
        email: displayString(claims["email"]),
      },
      tenantId: typeof tenantId === "string" ? normalizeOidcTenantId(tenantId) : null,
    };
  } catch {
    return null;
  }
}

export function setActiveOidcTenantId(tenantId: string, storagePrefix?: string): OidcSession {
  const browser = standaloneWindow();
  const { sessionKey } = storageKeys(storagePrefix);
  const canonical = normalizeOidcTenantId(tenantId);
  if (!canonical) throw new Error("Enter a valid tenant UUID.");
  const active = getActiveOidcSession(storagePrefix);
  if (!active) throw new Error("Sign in with Console before selecting a tenant.");
  const session = { ...active, tenantId: canonical };
  browser.sessionStorage.setItem(sessionKey, JSON.stringify(session));
  return session;
}

export function clearOidcSession(storagePrefix?: string): void {
  if (!isStandaloneOidcContext()) return;
  const { attemptKey, sessionKey } = storageKeys(storagePrefix);
  sessionEpoch++;
  try {
    window.sessionStorage.removeItem(attemptKey);
    window.sessionStorage.removeItem(sessionKey);
  } catch {
    // Ignore storage removal errors in restricted browser contexts.
  }
}

export function normalizeOidcApiUrl(configuredApiUrl?: string): string {
  const browser = standaloneWindow();
  const configured = configuredApiUrl?.trim();
  const url = validHttpUrl(configured || browser.location.origin);
  if (url.search) throw new Error("Invalid Console SSO API URL.");
  return url.toString().replace(/\/+$/, "");
}

export function oidcSessionHeaders(options: OidcSessionHeadersOptions): Record<string, string> {
  if (
    validHttpUrl(options.apiUrl).toString().replace(/\/+$/, "") !==
    normalizeOidcApiUrl(options.configuredApiUrl)
  ) {
    throw new Error("Console sessions can only be used with the configured API.");
  }
  const session = getActiveOidcSession(options.storagePrefix);
  if (session === null || !session.tenantId || session.tenantId !== options.tenantId) {
    throw new Error("The Console session or selected tenant is no longer active.");
  }
  return { Authorization: `Bearer ${session.accessToken}`, "X-Tenant-Id": options.tenantId };
}

export function createConsoleOidcBrowserClient(
  options: ConsoleOidcBrowserClientOptions = {},
): ConsoleOidcBrowserClient {
  const prefix = options.storagePrefix;
  const configuredApiUrl = options.apiUrl;
  return {
    isStandalone: () => isStandaloneOidcContext(),
    startLogin: (loginOptions) => startOidcLogin({ ...loginOptions, storagePrefix: prefix }),
    completeCallback: (callbackOptions) =>
      completeOidcCallback({ ...callbackOptions, storagePrefix: prefix }),
    getActiveSession: () => getActiveOidcSession(prefix),
    setActiveTenantId: (tenantId) => setActiveOidcTenantId(tenantId, prefix),
    clearSession: () => clearOidcSession(prefix),
    apiUrl: () => normalizeOidcApiUrl(configuredApiUrl),
    sessionHeaders: (targetApiUrl, tenantId) =>
      oidcSessionHeaders({
        apiUrl: targetApiUrl,
        configuredApiUrl,
        tenantId,
        storagePrefix: prefix,
      }),
  };
}

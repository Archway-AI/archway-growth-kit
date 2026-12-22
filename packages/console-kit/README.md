# @archwayai/console-kit

Zero-runtime-dependency, framework-agnostic Apache-2.0 primitives for the Archway Console App Plug-In Standard (`archway.console-app.v1`). Uses only Node.js built-ins (`node:crypto`, `node:dns/promises`, `node:https`, `node:net`, `node:stream`) and works cleanly in Node `http.createServer`, Hono, and Next.js.

## Parts

| Import                                | What it holds                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@archwayai/console-kit`              | Full re-export of all ten modules below.                                                                                                                                                                                                                                                                                                                                                                                                            |
| `@archwayai/console-kit/manifest`     | `archway.console-app.v1` strict manifest validation (`validateConsoleAppManifest`), server-side pinned app allowlist (`createPinnedAppRegistry`) sorted by `launcherOrder`, traversal-safe deep-link resolution (`resolveAppDeepLink`), canonical slug constants, and multi-store OAuth scope helpers (`buildStoreScope`/`parseStoreScope`).                                                                                                        |
| `@archwayai/console-kit/frame`        | `archway.console-frame.v1`, the data behind every app's frame: organization, apps, stores, attention totals and links (`validateConsoleFrame`).                                                                                                                                                                                                                                                                                                     |
| `@archwayai/console-kit/attention`    | `archway.console-attention.v1`, the items an app reports (`parseAttentionReport`), and the one place that merges and counts them (`summarizeAttention`).                                                                                                                                                                                                                                                                                            |
| `@archwayai/console-kit/agent-action` | `archway.console-agent-action.v1`, one action that an agent asked for or took, with its state (`validateAgentAction`).                                                                                                                                                                                                                                                                                                                              |
| `@archwayai/console-kit/sign-in`      | One server-side sign-in from Console for an app (`createConsoleSignIn`): start, callback, sign-out and read. See [Signing in from Console](#signing-in-from-console).                                                                                                                                                                                                                                                                               |
| `@archwayai/console-kit/frame-client` | `fetchConsoleFrame`, which asks Console for the frame data with the person's token and answers null on any failure.                                                                                                                                                                                                                                                                                                                                 |
| `@archwayai/console-kit/oidc`         | Hardened RS256-only JWKS & OIDC JWT verifier (`createConsoleOidcVerifier`), DNS-pinned SSRF-safe `pinnedJwksFetch`, `validateConsoleOidcConfig`, `mapConsoleRole`, `assertUnambiguousAdminAuthMode`, `rejectDualCredentials`, and `extractBearerToken`.                                                                                                                                                                                             |
| `@archwayai/console-kit/s2s`          | Uniform Console-to-App Tier 2 HMAC-SHA256 request signing and verification (`signConsoleS2sRequest`, `verifyConsoleS2sRequest`), strict canonical Base64 secret decoding, workspace header guard (`extractWorkspaceHeader`), and `createMemoryNonceStore`.                                                                                                                                                                                          |
| `@archwayai/console-kit/http`         | Lowercase UUID canonicalization (`normalizeUuidLower`), non-public IP blocklist (`isBlockedIpAddress`), strict canonical HTTPS URL validation (`parseStrictCanonicalHttpsUrl`), DNS-pinned lookup (`createPinnedLookup`), admin response headers (`applyAdminResponseHeaders`), Node HTTP keep-alive hardening (`hardenNodeHttpServer`), CSRF origin guard (`isCrossOriginBrowserMutation`), and CSP script hashing (`computeInlineScriptCspHash`). |
| `@archwayai/console-kit/testing`      | Ephemeral in-memory RS256 test Identity Provider (`createConsoleTestIdp`) and reusable `archway.console-app.v1` compliance runner (`runConsoleAppConformanceSuite`).                                                                                                                                                                                                                                                                                |

## Example

```ts
import {
  applyAdminResponseHeaders,
  assertUnambiguousAdminAuthMode,
  createConsoleOidcVerifier,
  extractBearerToken,
  rejectDualCredentials,
  validateConsoleOidcConfig,
} from "@archwayai/console-kit";

assertUnambiguousAdminAuthMode(env, ["ADMIN_API_KEY"]);

const cfg = validateConsoleOidcConfig(env, {
  storeScope: "required",
  allowedRoles: ["owner", "admin"],
  roleMap: { owner: "admin", admin: "admin" },
});
if (!cfg.ok) throw new Error(cfg.error);

const verifier = createConsoleOidcVerifier(cfg.config);

export async function authenticateRequest(headers: Headers) {
  const dual = rejectDualCredentials(headers);
  if (!dual.ok) return dual;

  const token = extractBearerToken(headers);
  if (!token) return { ok: false as const, status: 401 as const, error: "unauthorized" as const };

  return verifier.verify(token);
}

const responseHeaders = applyAdminResponseHeaders(new Headers());
```

## Frame, attention and agent actions

Console writes the frame. Each app reports its own attention items. The service that records agent actions writes them. A field that a reader does not know is ignored and left out of the result, so a newer writer does not break an older reader.

```ts
import { parseAttentionReport, summarizeAttention } from "@archwayai/console-kit/attention";

// `answers` holds one entry for each app you asked: its slug and the parsed JSON body.
const reports = answers.map(({ app, body }) => ({
  app,
  report: parseAttentionReport(body, { app }),
}));
// Name these in the frame's `attention.incomplete`. Their count may be too low.
const incomplete = reports
  .filter(({ report }) => !report.ok || report.incomplete)
  .map(({ app }) => app);
const items = reports.flatMap(({ report }) => (report.ok ? report.items : []));
const { total, byApp, requests, suggestions } = summarizeAttention(items);
```

- An app answers with `{ schema, items }` and does not name itself. Pass the slug of the app you asked.
- `actionLabel` is optional. It is what the item's button says, such as "Fix DNS".
- An item that is not valid is dropped and the others are kept. `incomplete` is true when the dropped item was one that counts. There is no limit on the number of items, so limit the size of the body you fetch.
- An item counts once. The key is `actionId` when the item has one, and otherwise the app, kind and `id`. So one order can be due and have a problem, and both count. For one key, a request wins over a suggestion, then the earliest `since` wins, then the lowest app slug. A suggestion never counts and has its own list.
- The app that owns the work reports it. A service that only records agent actions reports an action when it belongs to no app, and leaves the others to their app.
- A frame and an agent action each carry their `schema` id.
- `approvedBy` is a person, `"rule"` when a rule allowed the action, or null when nothing approved it. `declinedBy` is a person or `"rule"`. An agent is refused in both, but the kit cannot tell whether a `console:<sub>` belongs to a person. The writer must take the approver from a signed-in session.
- `receiptId` is the id of the receipt, not a link. `app` is null for an action that belongs to no Archway app, and `retry` is then null too.
- Times are UTC, such as `2026-01-31T09:30:00Z`, with optional milliseconds.
- Ids match `[A-Za-z0-9._:-]{1,128}`. UUID ids come back in lowercase. A person is `console:<sub>`. An agent id is 1 to 128 characters without `@`, invisible characters or a space at either end.
- Leave out an optional field that has no value. `null` or an empty string there makes the item invalid.
- Text comes back on one line, and direction overrides, embeddings and isolates are removed. Text that shows nothing is not valid. Titles take up to 280 characters, `detail` and `reason` up to 500, and names and `actionLabel` up to 80. A frame takes up to 64 apps, 500 stores and 100 other organizations.
- Links are root-relative paths with an optional query. They take up to 512 characters, no `%` encoding and no fragment. To open an item or retry link, append it to the app's `url`. `new URL(link, url)` would drop the path of the studio address.
- Frame `links` are paths in Console. The frame has no Console address, so an app uses the one it already has.

## Signing in from Console

A person who is signed in to Console opens an app and is in, with nothing to paste. The app runs the authorization code flow with PKCE, `state` and one resource. It holds no client secret. The access token stays on the app's server, sealed in a cookie that page scripts cannot read.

```ts
import { consoleOidcMode, validateConsoleOidcConfig } from "@archwayai/console-kit/oidc";
import { createConsoleSignIn } from "@archwayai/console-kit/sign-in";

// Until CONSOLE_OIDC_ENABLED is "true", `signIn` is null and the app works as before.
const oidc =
  consoleOidcMode(env) === "on"
    ? validateConsoleOidcConfig(env, { storeScope: "required", allowedRoles: ["owner", "admin"] })
    : null;
if (oidc && !oidc.ok) throw new Error(oidc.error);

export const signIn = oidc
  ? createConsoleSignIn({
      config: oidc.config,
      redirectUri: "https://reviews.example.com/auth/callback",
      cookieKeys: env.SIGN_IN_COOKIE_KEYS!.split(","), // `openssl rand -base64 32`
    })
  : null;
```

| Setting                            | Value                                                                                                                                             |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CONSOLE_OIDC_ENABLED`             | `true` turns sign-in on. Anything else keeps it off.                                                                                              |
| `CONSOLE_OIDC_ISSUER`              | Console's origin, such as `https://console.example.com`, with no path or slash at the end.                                                        |
| `CONSOLE_OIDC_AUDIENCE`            | The app's resource address, exactly as Console has it.                                                                                            |
| `CONSOLE_OIDC_CLIENT_ID`           | The client id Console gave the app.                                                                                                               |
| `CONSOLE_OIDC_STORE_BINDINGS_JSON` | Which of the app's tenants each store is: `[{ "orgId", "storeId", "tenantId" }]`. `tenantId` is a UUID. Needed when `storeScope` is `"required"`. |
| `CONSOLE_OIDC_JWKS_URL`            | Optional. Where Console's signing keys are, on the issuer's origin.                                                                               |
| `CONSOLE_OIDC_ALLOW_LOOPBACK_HTTP` | Local development only. `true` allows `http://localhost` and `http://127.0.0.1`, each with a port, in the addresses above and in `redirectUri`.   |
| `SIGN_IN_COOKIE_KEYS`              | The app's own secret, one key or several with commas between them. The example above reads it, and needs it when sign-in is on.                   |

`console_oidc_unconfigured` means a `CONSOLE_OIDC_` setting is missing or not in the form above.

Route the handlers when `signIn` is there. They take a web `Request` and answer a `Response`. In Next.js, where `off` answers 404:

```ts
const off = () => new Response(null, { status: 404 });
export const GET = (request: Request) => signIn?.start(request) ?? off(); // app/auth/start/route.ts
export const GET = (request: Request) => signIn?.callback(request) ?? off(); // app/auth/callback/route.ts
export const POST = (request: Request) => signIn?.signOut(request) ?? off(); // app/auth/sign-out/route.ts
```

In a plain Node server:

```ts
createServer(async (req, res) => {
  try {
    const request = new Request(`https://reviews.example.com${req.url}`, {
      method: req.method,
      headers: req.headers as Record<string, string>,
    });
    const response = await route(request); // your router, which calls the handlers
    const body = await response.text();
    res.statusCode = response.status;
    res.setHeaders(response.headers); // keeps each Set-Cookie header apart
    res.end(body);
  } catch (error) {
    // `new Request` throws on some methods, such as TRACE. Uncaught, one request stops the server.
    console.error(error);
    res.writeHead(500).end();
  }
});
```

`read(request)` answers `{ accessToken, principal, expiresAt }` or null. `expiresAt` is in seconds. When a page gets null, redirect to the start route with `?returnTo=` set to the page's path. When an API request gets null, answer 401. In a Next.js server component, which only reads, build the request from the incoming headers: `new Request(appUrl, { headers: await headers() })`. In a route that changes data, pass the route's own `request`.

The page for the app's own data still decides what the person may see. `read` says who the person is and which store the token names.

### In Console

Register the app as a public client that requires PKCE, with the exact `redirectUri`, and let that client ask for the app's resource (`config.audience`). The sign-in asks for the `profile` scope, so allow the client that scope. It does not ask for `openid`: Console would then add its UserInfo address to the token's `aud`, and the app needs no ID token. The token names the app's resource alone. A client that is not marked as trusted shows the person a consent page the first time. With the default settings above, only an owner or admin gets in, and Console must know which store they mean.

An app that has to open before there is a store, such as for first-time setup, uses `storeScope: "optional"`, sets `allowOrgScope: true` and passes `verifier.authorizeOrgScope`. Its session has `principal.scope` `"org"` and no `storeId`.

### Rules the handlers keep

| Question                     | What happens                                                                                                                                                                                                                                                                                                            |
| ---------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Cookie names                 | `__Host-archway-session-<id>` for the session and `__Host-archway-signin-<id>.<state>` for an attempt, where `<id>` is a hash of the client id. `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`. Over loopback http there is no `__Host-` prefix and no `Secure`.                                                        |
| Sealing                      | AES-256-GCM with a key derived from your secret. The cookie name is authenticated, so one cookie cannot pose as another.                                                                                                                                                                                                |
| Rotating a key               | The first key seals and every key opens. To replace one without signing anyone out, add the new key second, then move it first, then remove the old key after an hour. Each step is a deploy that must finish before the next.                                                                                          |
| A token too large            | A cookie over 4096 bytes would be dropped by the browser, so the callback refuses it and says so. Console tokens are about 1 KB, and the sealed cookie is about 1.7 KB.                                                                                                                                                 |
| Two tabs at once             | Each attempt has its own cookie for ten minutes. Both finish, in either order. The newest four attempts are kept.                                                                                                                                                                                                       |
| Back or reload after sign-in | The attempt is used up. A person who has a session goes to `homePath`. Nothing from the address is used.                                                                                                                                                                                                                |
| Expiry                       | The session ends when the token does, at most an hour. There is no refresh token. The app starts again, and the person, still signed in to Console, comes straight back.                                                                                                                                                |
| `returnTo`                   | A path on the app's own origin, up to 1024 characters once percent-encoded. Anything else becomes `homePath`.                                                                                                                                                                                                           |
| `store_id`                   | Sent on to Console as a request for that store. The store the app uses is `principal.storeId`, from the token. Do not start again only because the two differ.                                                                                                                                                          |
| A change from another origin | `read` answers null for anything but GET, HEAD and OPTIONS unless the request comes from the app's own origin. If you build the `Request` yourself, give it the real method and headers.                                                                                                                                |
| Sign-out                     | POST from the app's own origin. It ends the session in this app and shows a signed-out page. It does not redirect to a page that would sign the person straight back in, and it does not sign them out of Console.                                                                                                      |
| Refusals                     | A page with a way to try again, never a redirect, so a person the app cannot accept does not loop. The `x-console-sign-in-error` header holds a short code for your logs: `state_unknown`, `issuer_mismatch`, `console_refused`, `console_unavailable`, `store_selection_required`, `token_refused`, `token_too_large`. |

Link to the start route with a plain link. A framework that fetches links ahead of a click would start attempts that nobody finishes.

### The frame

```ts
import { fetchConsoleFrame } from "@archwayai/console-kit/frame-client";

const session = await signIn?.read(request);
const frame =
  session && oidc
    ? await fetchConsoleFrame({
        consoleUrl: oidc.config.issuer,
        accessToken: session.accessToken,
        allowLoopbackHttp: oidc.config.allowLoopbackHttp,
      })
    : null;
// null: draw the app's own menu. With AppFrame from @archwayai/ui, join `frame.links` to
// your Console address, then pass `oidc ? (frame ?? "unavailable") : "none"`.
```

It waits two seconds at most, reads at most 512 KB, follows no redirect and checks the answer with `validateConsoleFrame`.

## Security guarantees

- **Zero runtime dependencies** and zero global `process.env` reads; callers inject environment maps, headers, clocks, and transports explicitly.
- **RS256-only JWKS hardening**: rejects `alg: "none"`, symmetric algorithms, `crit` headers, weak `< 2048`-bit RSA keys, private JWK material (`d`, `p`, `q`, `k`), non-`sig` uses, and duplicate `kid` collisions fail-closed.
- **DNS-pinned SSRF protection**: `pinnedJwksFetch` resolves DNS once, rejects any non-public-unicast IPv4/IPv6 answer (loopback, RFC 1918, IMDS, CGNAT, ULA, IPv4-mapped IPv6, NAT64), pins the TLS socket to the verified addresses, enforces TLS verification and SNI, rejects redirects, caps payloads at 256 KiB, and aborts early on `>= 300` or oversized responses.
- **Strict single-store tenant isolation**: enforces exact `iss`, `aud`, `azp`/`client_id`, `actor_kind`, bounded `exp - iat` TTL, lowercase UUID canonicalization, and returns distinct `403 store_selection_required` when `storeScope: "required"` lacks a verified `store_id`.
- **Fail-closed auth hygiene**: rejects dual Bearer + S2S credentials (`401`), blocks startup when static admin secrets and Console OIDC are both enabled, rejects workspace query-parameter overrides (`400`), and enforces constant-time S2S HMAC verification with replay-nonce tracking.

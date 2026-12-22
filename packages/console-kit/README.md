# @archwayai/console-kit

Zero-runtime-dependency, framework-agnostic Apache-2.0 primitives for the Archway Console App Plug-In Standard (`archway.console-app.v1`). Uses only Node.js built-ins (`node:crypto`, `node:dns/promises`, `node:https`, `node:net`, `node:stream`) and works cleanly in Node `http.createServer`, Hono, and Next.js.

## Parts

| Import                                | What it holds                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@archwayai/console-kit`              | Full re-export of all eight modules below.                                                                                                                                                                                                                                                                                                                                                                                                          |
| `@archwayai/console-kit/manifest`     | `archway.console-app.v1` strict manifest validation (`validateConsoleAppManifest`), server-side pinned app allowlist (`createPinnedAppRegistry`) sorted by `launcherOrder`, traversal-safe deep-link resolution (`resolveAppDeepLink`), canonical slug constants, and multi-store OAuth scope helpers (`buildStoreScope`/`parseStoreScope`).                                                                                                        |
| `@archwayai/console-kit/frame`        | `archway.console-frame.v1`, the data behind every app's frame: organization, apps, stores, attention totals and links (`validateConsoleFrame`).                                                                                                                                                                                                                                                                                                     |
| `@archwayai/console-kit/attention`    | `archway.console-attention.v1`, the items an app reports (`parseAttentionReport`), and the one place that merges and counts them (`summarizeAttention`).                                                                                                                                                                                                                                                                                            |
| `@archwayai/console-kit/agent-action` | `archway.console-agent-action.v1`, one action that an agent asked for or took, with its state (`validateAgentAction`).                                                                                                                                                                                                                                                                                                                              |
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

## Security guarantees

- **Zero runtime dependencies** and zero global `process.env` reads; callers inject environment maps, headers, clocks, and transports explicitly.
- **RS256-only JWKS hardening**: rejects `alg: "none"`, symmetric algorithms, `crit` headers, weak `< 2048`-bit RSA keys, private JWK material (`d`, `p`, `q`, `k`), non-`sig` uses, and duplicate `kid` collisions fail-closed.
- **DNS-pinned SSRF protection**: `pinnedJwksFetch` resolves DNS once, rejects any non-public-unicast IPv4/IPv6 answer (loopback, RFC 1918, IMDS, CGNAT, ULA, IPv4-mapped IPv6, NAT64), pins the TLS socket to the verified addresses, enforces TLS verification and SNI, rejects redirects, caps payloads at 256 KiB, and aborts early on `>= 300` or oversized responses.
- **Strict single-store tenant isolation**: enforces exact `iss`, `aud`, `azp`/`client_id`, `actor_kind`, bounded `exp - iat` TTL, lowercase UUID canonicalization, and returns distinct `403 store_selection_required` when `storeScope: "required"` lacks a verified `store_id`.
- **Fail-closed auth hygiene**: rejects dual Bearer + S2S credentials (`401`), blocks startup when static admin secrets and Console OIDC are both enabled, rejects workspace query-parameter overrides (`400`), and enforces constant-time S2S HMAC verification with replay-nonce tracking.

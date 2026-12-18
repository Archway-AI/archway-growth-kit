# @archwayai/console-kit

Zero-runtime-dependency, framework-agnostic Apache-2.0 primitives for the Archway Console App Plug-In Standard (`archway.console-app.v1`). Uses only Node.js built-ins (`node:crypto`, `node:dns/promises`, `node:https`, `node:net`, `node:stream`) and works cleanly in Node `http.createServer`, Hono, and Next.js.

## Parts

| Import                            | What it holds                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| --------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@archwayai/console-kit`          | Full re-export of all five modules below.                                                                                                                                                                                                                                                                                                                                                                                                           |
| `@archwayai/console-kit/manifest` | `archway.console-app.v1` strict manifest validation (`validateConsoleAppManifest`), server-side pinned app allowlist (`createPinnedAppRegistry`) sorted by `launcherOrder`, traversal-safe deep-link resolution (`resolveAppDeepLink`), canonical slug constants, and multi-store OAuth scope helpers (`buildStoreScope`/`parseStoreScope`).                                                                                                        |
| `@archwayai/console-kit/oidc`     | Hardened RS256-only JWKS & OIDC JWT verifier (`createConsoleOidcVerifier`), DNS-pinned SSRF-safe `pinnedJwksFetch`, `validateConsoleOidcConfig`, `mapConsoleRole`, `assertUnambiguousAdminAuthMode`, `rejectDualCredentials`, and `extractBearerToken`.                                                                                                                                                                                             |
| `@archwayai/console-kit/s2s`      | Uniform Console-to-App Tier 2 HMAC-SHA256 request signing and verification (`signConsoleS2sRequest`, `verifyConsoleS2sRequest`), strict canonical Base64 secret decoding, workspace header guard (`extractWorkspaceHeader`), and `createMemoryNonceStore`.                                                                                                                                                                                          |
| `@archwayai/console-kit/http`     | Lowercase UUID canonicalization (`normalizeUuidLower`), non-public IP blocklist (`isBlockedIpAddress`), strict canonical HTTPS URL validation (`parseStrictCanonicalHttpsUrl`), DNS-pinned lookup (`createPinnedLookup`), admin response headers (`applyAdminResponseHeaders`), Node HTTP keep-alive hardening (`hardenNodeHttpServer`), CSRF origin guard (`isCrossOriginBrowserMutation`), and CSP script hashing (`computeInlineScriptCspHash`). |
| `@archwayai/console-kit/testing`  | Ephemeral in-memory RS256 test Identity Provider (`createConsoleTestIdp`) and reusable `archway.console-app.v1` compliance runner (`runConsoleAppConformanceSuite`).                                                                                                                                                                                                                                                                                |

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

## Security guarantees

- **Zero runtime dependencies** and zero global `process.env` reads; callers inject environment maps, headers, clocks, and transports explicitly.
- **RS256-only JWKS hardening**: rejects `alg: "none"`, symmetric algorithms, `crit` headers, weak `< 2048`-bit RSA keys, private JWK material (`d`, `p`, `q`, `k`), non-`sig` uses, and duplicate `kid` collisions fail-closed.
- **DNS-pinned SSRF protection**: `pinnedJwksFetch` resolves DNS once, rejects any non-public-unicast IPv4/IPv6 answer (loopback, RFC 1918, IMDS, CGNAT, ULA, IPv4-mapped IPv6, NAT64), pins the TLS socket to the verified addresses, enforces TLS verification and SNI, rejects redirects, caps payloads at 256 KiB, and aborts early on `>= 300` or oversized responses.
- **Strict single-store tenant isolation**: enforces exact `iss`, `aud`, `azp`/`client_id`, `actor_kind`, bounded `exp - iat` TTL, lowercase UUID canonicalization, and returns distinct `403 store_selection_required` when `storeScope: "required"` lacks a verified `store_id`.
- **Fail-closed auth hygiene**: rejects dual Bearer + S2S credentials (`401`), blocks startup when static admin secrets and Console OIDC are both enabled, rejects workspace query-parameter overrides (`400`), and enforces constant-time S2S HMAC verification with replay-nonce tracking.

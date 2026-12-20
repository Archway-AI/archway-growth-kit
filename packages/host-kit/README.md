# @archwayai/host-kit

The shared install, OAuth, webhook, token custody, and privacy layer for Shopify and Archway Commerce apps. It builds on `@shopify/shopify-api` 15.1.4 (the core library only) and supports two hosts: Shopify and Archway Commerce.

## Parts

| Import                                | What it holds                                                                                                                                                                                                                                                                                                                       |
| ------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@archwayai/host-kit/hosts`           | The host adapter interface with a Shopify and a Commerce adapter. A fetch router with an allow-list. Reading the shop key. `PENDING_APPROVAL` as `waiting`. Scope comparison with implied reads. Subscribe by `uri`. Uninstall. One library configuration per Commerce shop.                                                        |
| `@archwayai/host-kit/oauth`           | `beginOAuth` and `completeOAuth`, with a `state` kept against the browser session. Both token modes. `createTokenRefresher`.                                                                                                                                                                                                        |
| `@archwayai/host-kit/webhooks`        | `createWebhookReceiver`: signature check, dedupe by webhook id, and a router for the customer privacy topics to one erasure handler and for the app's own topics. `app/uninstalled` and `shop/redact` go to the app's `onShopLifecycle` with a read-only host check (`checkHost`). The replay ledger port and an in-memory adapter. |
| `@archwayai/host-kit/tenancy`         | The tenant key `(host, deployment, shop id)` and the stopgap `(deployment, client id)`. Types and validation.                                                                                                                                                                                                                       |
| `@archwayai/host-kit/tokens`          | The token custody port and an in-memory adapter. Tokens never live in an app's own table. `releaseToken`, the app's operator step.                                                                                                                                                                                                  |
| `@archwayai/host-kit/custody`         | Secret-manager custody backends (`EncryptedFileSecretManagerBackend`, `HttpSecretManagerBackend`, `InMemorySecretManagerBackend`), `SecretManagerTokenCustody` with ETag + token CAS, and `CrossProcessTokenRefresher` guarded by `AdvisoryLockRunner`.                                                                             |
| `@archwayai/host-kit/console-oidc`    | Standalone Archway Console / OIDC JWKS JWT verifier (`RS256`, `ES256`, `EdDSA`), RFC 9068 claim checks, bounded same-origin discovery, `createOidcSessionResolver`, and `composeSessionResolvers`.                                                                                                                                  |
| `@archwayai/host-kit/console-browser` | Zero-dependency browser WebCrypto `S256` PKCE client for standalone Admin sign-in (`window.self === window.top` isolation, state/nonce checks, tenant header binding).                                                                                                                                                              |
| `@archwayai/host-kit/token-broker`    | Framework-agnostic private lease handler for worker processes calling `POST /internal/token-broker/lease` with constant-time shared-secret auth and fail-closed custody errors.                                                                                                                                                     |
| `@archwayai/host-kit/machine`         | `transition`, the table-driven state machine helper, and the install state machine as a table.                                                                                                                                                                                                                                      |
| `@archwayai/host-kit/shopify-shell`   | Modular Shopify App Shell ("Flagship + Wedge"): Growth Kit module catalog, `optional_scopes` partitioning, `planModuleActivation` (`shopify.scopes.request` planner), enabled-module App Bridge nav filter, and `shopify.app.toml` `[access_scopes]` renderer.                                                                      |
| `@archwayai/host-kit/testing`         | Signed webhook fixtures, a fake of each host, `createLoopbackOidcIdp`, `hostSuite` (reusable portability checks), and `registerTransitionTests`.                                                                                                                                                                                    |

## Use

```ts
const router = createFetchRouter();
router.allowShopifyShops();
const shopify = shopifyHost({
  clientId,
  clientSecret: new Secret(secret),
  appOrigin,
  scopes,
  router,
});
router.install(); // the library's fetch is process-wide: install one router

// Begin. The app's route calls this, then sends the browser to `redirectTo` with `setCookie`.
const started = await beginOAuth(deps, { request, shop, sessionId, app: "reviews" });

// Callback. The token goes to custody; the result has no token field. `priorState` comes from the app's install store:
// only a first grant (`absent` or `uninstalled`) is rolled back when the install fails.
const done = await completeOAuth(deps, { request, sessionId, app: "reviews", priorState });

// One receiver per app and process, kept for the life of the process.
const receiver = createWebhookReceiver(webhookDeps);

// One route per host for all webhooks, privacy topics included.
const response = await receiver.receive({ rawBody, headers });
return new Response(null, { status: response.status });
```

## How the two hosts differ

|                       | Shopify                                                                     | Commerce                                                                                         |
| --------------------- | --------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| Token request         | `expiring=1` is required. `expiring=0` gives a token that then answers 403. | `expiring=1` is refused with HTTP 400. `expiring=0` works until expiring tokens are enabled.     |
| Shop key              | `Shop.id`                                                                   | Stopgap `(deployment, client id)` while `Shop.id` and `myshopifyDomain` are shared across shops. |
| A large write         | Done at once                                                                | `PENDING_APPROVAL`: waiting, with a request id                                                   |
| Library configuration | One for all shops                                                           | One per shop (per-shop client id and secret).                                                    |
| Webhook subscription  | `uri`. The library's `register` is never called.                            | `uri` (the library's `register` is not used).                                                    |

## Rules the code keeps

- No token leaves custody. `Secret` hides a value from string, JSON and inspect output. The install result has no token field (a type test pins it).
- A shop domain is a routing value and never a key. OAuth state is looked up by the `state` value and tied to the app's browser session. Erasure uses the customer id and the verified shop.
- The kit reads no environment variable, logs nothing and imports one library runtime adapter (`web-api`). `test/boundaries.test.ts` enforces it.
- The kit never deletes a token or erases data. The receiver gets custody as `Pick<TokenCustody, "get">` (a type test pins it). Only the app's `releaseToken` call deletes.

## Uninstall and `shop/redact`: the app decides

The kit passes `app/uninstalled` and `shop/redact` on to the app and does nothing else. It never ends a token, never erases data, never blocks a sign-in and never raises an alert. The app decides, with a person confirming.

**A `shop/redact` can be a replay.** Its signed body is `{ shop_id, shop_domain }`, the same bytes every time for a shop, so a body captured a year ago passes the signature check today. `app/uninstalled` carries the shop object, and `shop/update` carries the same object. The kit cannot tell a replay from a real delivery, so it passes each one on.

For each delivery the receiver:

1. Checks the signature and finds the tenant. A shop it cannot place answers 503, so the host retries: `privacy_unknown_tenant`, or `privacy_no_credentials` for a Commerce shop with no secret.
2. Drops a repeat of the same delivery: the same webhook id, topic and body. The webhook id is not signed, so a reused id under another topic or body is a different delivery.
3. Checks the body's shape and that the body names the header's shop. A body of another topic or another shop answers 400, and the app's `onLifecycleRefused` gets it, so a person sees it. One exception passes: a `shop/update` body is the same shop object, so it passes as `app/uninstalled`. `app/uninstalled` must be a shop object: a numeric `id` and the strings `domain` and `myshopify_domain`. Verify this payload shape against live Commerce deployments before relying on it automatically. On Commerce the shop's own secret proves the shop, so its `myshopify_domain` (the host's public host) is not compared with the header.
4. Records when it first saw the signed body (`firstSeenAt`). Every `shop/redact` for a shop has the same bytes, so a genuine second uninstall shows the first one's time. Never drop an event on `firstSeenAt`.
5. Asks the host about the token custody holds, with one read-only Admin call (`checkHost`). A host that does not answer within 2 seconds is `unavailable`, so the answer leaves time inside the host's five seconds.
6. Calls `onShopLifecycle` once. It answers 200 when the callback returns, and 500 when the callback throws, so the host retries.

```ts
onShopLifecycle: async (event) => {
	// event: tenant, shop, topic, webhookId, receivedAt, firstSeenAt, tokenHeld, grantId, hostAnswer
	await offboardingQueue.add(event); // for a person to review. Do not erase here.
},
```

The callback must finish within five seconds, or the host counts the delivery as failed (shopify.dev, troubleshoot webhooks). It must also give the same result when it runs twice.

`hostAnswer` tells the app what the host says about the held token:

| `status`   | `reason`                                                                                         | What it means                                                                                                                                                                                                                                                                                                                 |
| ---------- | ------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `live`     | `probe_ok`                                                                                       | The token works, so the app is installed. A `shop/redact` now is a replay or a late retry. Do not erase.                                                                                                                                                                                                                      |
| `not_live` | `unauthorized`                                                                                   | The host refused a token that had time left (401). The token is dead. That does not prove the shop removed the app: a re-consent whose new token was not stored also retires the old one, and so may a rotated client secret.                                                                                                 |
| `unknown`  | `no_token`, `access_token_expired`, `forbidden`, `unavailable`, `shop_mismatch`, `host_mismatch` | Nothing either way. `forbidden` is a 403 (a missing scope or a forbidden shop). `unavailable` is any other status, such as 402 (a frozen shop), 423 (a locked shop), 429 or 5xx, or no answer within 2 seconds. A token with under 30 minutes left (`access_token_expired`) is not sent, because its 401 would prove nothing. |

The 30 minutes cover clocks that differ: `expiresAt` was computed on the instance that stored the token. Keep every instance's clock within 30 minutes of the host's, or a 401 from a token's own expiry can read as `not_live`.

For a fresh answer on a live install, call your refresher's `ensureFresh`, then `checkHost`. The refresher renews a token with under 35 minutes left, so its token is always outside the 30-minute margin.

What happens to an expiring Shopify token after a real uninstall:

1. The uninstall ends the access token and the refresh token at once.
2. `app/uninstalled` arrives within moments, while the stored token has most of its hour left. Its `hostAnswer` is `not_live`, as long as more than 30 minutes are left.
3. From then on no check can say `not_live` again. The token nears its end, so `checkHost` says `unknown` (`access_token_expired`), and `ensureFresh` fails with `refresh_refused`. A refused refresh is the same answer for an uninstall and for a re-consent that retired the token, so it proves nothing.
4. `shop/redact` comes 48 hours later and arrives as `unknown`.

So keep the `not_live` answer and its `grantId` from the `app/uninstalled` event, as a lead for the person. A 401 for a grant may not be permanent: a suspended shop or disabled module may return 401 and later recover. Until live host verification confirms permanent revocation semantics, the event's `not_live` alone does not justify `releaseToken`. A refresh keeps the `grantId`, and a reinstall or re-consent stores a new one.

**Check the host before you act.** Treat every event as a claim. Before you change anything:

1. Have a person confirm the shop removed the app, for example in the host's admin or with the merchant.
2. Run `checkHost` again (after `ensureFresh` for an expiring token). If it says `live`, the app is installed: change nothing.
3. Release the held token only for a `grantId` with one of two proofs: a fresh `checkHost` that says `not_live`, or a person who confirmed the uninstall in the host's admin (on Shopify after the first half hour, when no check can say `not_live` any more). Call `releaseToken(custody, grant, { grantId })`. It deletes only while custody still holds that grant's token, so a reinstall or re-consent in between keeps its new token. With no `not_live` for the grant, keep the token. The kit never calls `releaseToken`.

**Erasure is the app's job.** Shopify sends `shop/redact` 48 hours after the store owner uninstalls the app, and the API terms require you to delete the store's data within 30 days of the uninstall (shopify.dev, privacy law compliance). Use that one deadline: the uninstall plus 30 days. Count from the `app/uninstalled` event's `receivedAt` when the app has it. Otherwise count from the `shop/redact`'s `receivedAt` plus 28 days, and remember that a `shop/redact` the host delivered late moves that date later than the real one. The kit gives no due date and no reminder, so the app tracks it.

1. Erase only after steps 1 and 2: a person confirmed the uninstall, and the fresh check did not say `live`.
2. Read the `grantId` custody holds (or that it holds none) before you erase, and again after. If it changed, the shop installed the app again while you erased: stop, and have a person look.
3. Erase only data from before the uninstall. Data from a later install belongs to that install.

Verify against live hosts before production rollout: the exact body of a live Commerce `app/uninstalled` webhook, and whether a module switch-off or shop suspension returns 401 on either host. On Shopify `myshopify_domain` is the shop field the kit checks in `app/uninstalled`.

## Production readiness checklist

1. **App-side erasure flow designed and reviewed**: who confirms, what is erased in which store, and how the 30 days are tracked.
2. **Live `hostSuite` run on both hosts**: 401 and 403; suspended, frozen and locked shops; a module switched off; refresh rotation on both hosts, including whether a new Commerce grant retires the earlier token; and the body of a real `app/uninstalled`.
3. Recorded privacy bodies from both hosts.
4. A cross-process lock around a refresh, in the custody adapter, before an app runs on more than one instance.
5. A durable replay-ledger adapter. The memory adapter is for tests only.
6. Serialize `completeOAuth` per (tenant, app). Two concurrent consents for one shop are last-writer-wins.
7. The custody rule that a suspend or module switch-off keeps the token record.

## Replays

Only the body of a webhook is signed. The webhook id, the time and the topic are plain headers, so anyone who holds one old signed body can send it again with a new id.

- **One body, one erasure.** `customers/redact` and `customers/data_request` reach the erasure handler on receipt. The SHA-256 of each body acted on is kept per tenant and app in the replay ledger, and a repeat answers `stale` (`body_seen`) whatever its webhook id. A failed erasure does not count, so the host's retry runs. A handler failure answers 500 `handler_failed` with the error's class or code as the detail, never its message, which can carry customer data.
- **One body, one topic.** Each privacy topic, and `app/uninstalled`, checks that the body has exactly that topic's shape and names the header's shop. The shapes exclude each other, so a body sent under another of these topics answers 400 `malformed` and is never acted on, and the genuine delivery is still acted on later. App topics take no part: `products/create` and `products/update` can carry identical bodies, and refusing one would lose a real event.
- **Privacy topics, `app/uninstalled` and `shop/redact` the app cannot place** are answered 503, so the host retries: `privacy_unknown_tenant`, `privacy_no_credentials` (Commerce, no secret for the shop) and `tenant_lookup_failed`. The tenant resolver and `credentialsFor` must keep answering for a shop after it removed the app.
- **Custody writes** take the record the writer read and change nothing if another write landed in between. A refresh and `completeOAuth` write this way, so a refresh never replaces a token a reinstall or a second instance stored. Every token record carries a `grantId`, set once by `completeOAuth` and kept by every refresh; a delete that names it never deletes a token from a later grant.
- **Re-consent.** A new grant retires the earlier refresh tokens at once, so a re-consent whose new token is not kept leaves the old install to die within the hour. A re-consent that lacks a scope stores its new token (`hostUninstall: "kept"`). One whose token cannot be checked or stored reports `hostUninstall: "broken"`: ask the owner to install again. A consent counts as a re-consent when custody holds a token for the tenant, whatever `priorState` says, so a wrong `absent` or `uninstalled` never uninstalls a live app. Custody that cannot be read answers `custody_failed` with `hostUninstall: "grant_live"` and uninstalls nothing. (A tenant key that cannot be read leaves only `priorState` to go on.)

## Verifying the shop of an app topic

The topic header is not signed on either host: a body signed for one topic can be sent again under another, such as an `orders/create` body as `orders/cancelled`. A handler acts on the state of the resource read from the host, or on fields of the body such as `cancelled_at`, never on the topic alone.

A handler for one of the app's own topics gets `event.claimed`, with `proof`. On Commerce (with per-shop secrets) each shop has its own secret, so `proof` is `signature` and the shop is proven. On Shopify one secret signs every shop, so `proof` is `header_only`: a body captured from shop A can be sent again under shop B's header. Before such a delivery changes B's data, read the resource it names through the Admin API with B's token, and act on what the host returns:

```ts
const { claimed } = event;
const id = JSON.parse(event.rawBody).admin_graphql_api_id;
const token = await custody.get({ tenant: claimed.tenant, app: "reviews" });
const read = await adminGraphql(
  host,
  claimed.shop,
  token.accessToken,
  `query($id: ID!) { node(id: $id) { id } }`,
  { id },
);
// No node in B means the body is not B's: drop it. Otherwise use the fields the host returned, not the body's.
```

## Limits to know

- The library gives its state cookie 60 seconds. The kit moves the cookie's `expires` to the state's own end (10 minutes by default), so both last as long as `stateTtlMs`.
- The library's fetch function is process-wide, so one fetch router is installed per process. The router routes by adapter and shop: each adapter runs its library calls through `host.withRoute`, and a call made outside an adapter is refused. In tests, one fake world is live at a time.
- The library accepts only `*.myshopify.com` style shop names. A Commerce shop must have `urls.shopDomain` on such a name.
- The fakes encode what the spike measured. They are not recorded exchanges.
- The single-flight refresh holds within one process. A cross-process lock around a refresh, in the custody adapter, must land before an app runs on more than one instance. Compare-and-set keeps the token stored first when two refreshes race; the lock is the real fix.
- Live host verification should cover each host's exact responses for 401 and 403, suspended/frozen/locked shops, module switch-off, refresh rotation, and real `app/uninstalled` bodies.
- The fake host follows Shopify's documented refresh-token rules (shopify.dev, access tokens): a refresh token lives 90 days; a spent one stays usable until its successor refresh token is presented, or 30 days after its first use, or its own expiry, whichever comes first; a new grant retires every earlier refresh token at once; and every invalid or expired refresh token gets 401 `invalid_request`. A refresh leaves the old access token valid until its own `expires_in` ends (shopify.dev, token exchange). The fake assumes (pending live host verification) that on Commerce a new grant retires the earlier non-expiring token at once. On Shopify an earlier non-expiring token is not retired; it keeps answering 403.
- The in-memory replay ledger is for tests only: it forgets on restart and has no cap. A deployed app needs a durable adapter, which keeps the hash of every customer privacy body acted on and when it first saw each `app/uninstalled` and `shop/redact` body, for as long as a replay matters.
- A genuine second `customers/redact` or `customers/data_request` whose body is byte-identical to an earlier one is answered `stale`. Shopify's payload has no request id, so that happens when a customer asks again with no new orders. The app should treat its first erasure of a customer as covering later data, or erase by customer id on its own schedule.

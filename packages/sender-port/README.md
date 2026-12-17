# @archwayai/sender-port

Zero-dependency mail delivery port, unified HMAC-SHA256 suppressions (surviving PII erasure), RFC 8058 one-click unsubscribe, per-shop deliverability circuit breaker (`<0.3%` complaint / `>=5%` hard-bounce isolating marketing from transactional/support streams), and Resend Standard Webhooks & AWS SES v2 feedback parsers.

Designed for multi-stream growth apps:

- **Campaigns** (`marketing` & `transactional` streams)
- **Reviews** (`reviews_request` stream — honors marketing unsubscribes & complaints automatically)
- **Helpdesk / Support** (`support` stream — isolated from marketing deliverability pauses while honoring hard-bounce & erasure tombstones)

## Batch sending

`UnifiedSenderService.sendBatch(requests, { providerConcurrency })` sends many requests with the same per-item guarantees as `send`. It returns one `SendBatchItemOutcome` per request, in input order: `{ ok: true, result }` or `{ ok: false, error }`, where `error` is what `send` would have thrown for that item. Requests that share an idempotency key are dispatched at most once and share one outcome.

`sendBatch` reads each request's fields once, when the call starts, into a frozen copy. It shallow-copies `headers` and `metadata`. Preflight, the claim, the provider payload, and the event all use that copy, so changing a request object after the call starts has no effect. An item whose clock reading `Date` cannot represent fails with a `RangeError` before its claim. After a provider accepts an item, a failure that affects only that item fails only that item: it stays `unknown`, and the other items still record their receipts and keep their outcomes.

The batch path uses optional store, provider, and sink methods when they exist. Each one falls back to its single-item method when it is absent:

| Optional method                                                 | Fallback                           |
| --------------------------------------------------------------- | ---------------------------------- |
| `SuppressionStore.getMany`                                      | `get` per recipient                |
| `TenantDeliverabilityStore.recordSentMany`                      | `recordSent` per delivery          |
| `MailProviderDispatch.sendBatch`                                | `sendRaw` with bounded concurrency |
| `onEventBatch` (constructor option)                             | `onEvent` per event                |
| `SendIdempotencyStore.runBatch` (`SendIdempotencyBatchContext`) | `send` per distinct key            |

`providerConcurrency` limits in-flight `sendRaw` calls across both providers for the whole call. A subclass that overrides `UnifiedSenderService.checkMailability` keeps that override on the batch path. A subclass of `InMemorySendIdempotencyStore` that overrides `runOnce` but not `runBatch` takes the `send` path, so its own single-flight still applies.

### Events and erasure

With a compatible `runBatch`, `sendBatch` publishes each workspace's events right after that workspace's post-send suppression read, with one `onEventBatch` call per workspace. On the `runOnce`-only fallback, each item runs through `send`, so each event goes out in its own singleton call. A failed read fails only the items it covered: the whole workspace with `getMany`, one recipient with `get`. Other items keep their outcomes and events. This narrows the window in which an erasure can commit between the read and the publish, but it cannot close it. A strict erase-before-publish guarantee across processes needs the erasure fence checked atomically at the durable outbox or event sink.

### SQL store contract for `runBatch`

- **One ownership protocol.** `runOnce`, `runBatch`, and operator reconciliation must share it, and it must cover keys with and without a stored record. Durable lease rows or sorted session advisory locks on a pinned connection both work. Release ownership on every exit path.
- **Commit before the provider.** Never hold one SQL transaction open across provider I/O. Each context method commits before it resolves, so `markDispatchStartedBatch` has committed every `dispatching` intent before any send.
- **Guard the claim in a current view.** The service sends every claimed key without a second check. The claim must take locks in the same order as the suppression, erasure, and readiness writers, then read those tables in a snapshot taken after the locks are held. A `READ COMMITTED` anti-join inside the claim statement reads a snapshot from before its lock wait and can miss a committed erasure. Return each refusal explicitly. `SendDispatchIntent` carries `stream`, `workspaceId`, `tenantKey`, `fromEmail`, and `recipientEmailHmac` for these joins.
- **Cleanup failures.** If `runBatch` rejects after its callback resolved, `sendBatch` returns the callback's outcomes, because each item's state was already committed. The store reports its own release failure. The callback rejects only on a failure before any provider call, such as a failed preflight read or a failed `markDispatchStartedBatch`. In that case `sendBatch` rejects and no item was sent.

Idempotency-store method calls per `sendBatch` call. These are TypeScript method calls, not SQL statements:

| Case                                                     | Method calls | Calls                                                                                                                                  |
| -------------------------------------------------------- | ------------ | -------------------------------------------------------------------------------------------------------------------------------------- |
| All sent                                                 | 4            | `runBatch`, `markDispatchStartedBatch`, `recordDispatchOutcomesBatch` if implemented, else `recordResultBatch`, `markBookkeepingBatch` |
| Some failed or stale, with `recordDispatchOutcomesBatch` | 4            | `runBatch`, `markDispatchStartedBatch`, `recordDispatchOutcomesBatch`, `markBookkeepingBatch`                                          |
| Some failed or stale, without it                         | 5            | `runBatch`, `markDispatchStartedBatch`, `markDispatchUnknownBatch`, `recordResultBatch`, `markBookkeepingBatch`                        |

Stale `dispatching` keys found at load share the one unknown write with failed dispatches. `recordDispatchOutcomesBatch` is an optional context method. When a store implements it, an all-sent batch also writes its receipts through it, with no unknown keys. `InMemorySendIdempotencyStore` does not implement it, so with that store a batch with failed or stale items uses the five-call row.

A SQL adapter can need more than one statement for one method call. For example, with session advisory locks on a pinned connection, `runBatch` can take ownership, load state, and release ownership in three separate statements. `markDispatchStartedBatch` can lock guard rows in one statement and then claim against a fresh snapshot in another. Transaction control adds statements too. Measure an adapter's SQL statements and round trips directly.

Each workspace also adds at most two suppression reads (preflight and post-send), one `getStats`, one `recordSentMany`, and, with a compatible `runBatch`, one `onEventBatch` call. Each provider adds one `sendBatch` call. The 240-recipient test checks these method counts for the in-memory stores.

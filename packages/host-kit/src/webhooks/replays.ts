// The replay ledger: which signed bodies the kit acted on, and when it first saw each lifecycle body. Only the body of a
// webhook is signed, so a captured body can be sent again with a new webhook id, or under another topic, at any time.
// A replay carries the identical body, so the SHA-256 of the raw body names it whatever webhook id it was given.
//
// A Postgres adapter: one row per (grant, topic, sha256) for claims, with the claim time for the lease, and one row per
// (grant, sha256) for the time a lifecycle body was first seen. Both are kept for as long as a replay matters.
import { tenantKeyToString } from "../tenancy/index.ts";
import type { GrantRef } from "../tokens/index.ts";

/** A signed body the kit acts on once. */
export interface SignedBody {
  readonly topic: "customers/redact" | "customers/data_request";
  readonly sha256: string;
}

/** `claimed`: act on it. `seen`: this body was acted on before. `in_flight`: another copy is being acted on now. */
export type BodyClaim = "claimed" | "seen" | "in_flight";

export interface ReplayLedger {
  /**
   * Claims a signed body for one grant. A claim older than the adapter's lease can be taken again, so a crash does
   * not block the host's retry for good. A body acted on is kept for good.
   */
  claimBody(grant: GrantRef, body: SignedBody): Promise<BodyClaim>;
  /** `done`: the body was acted on, so a repeat is `seen`. Otherwise the claim is let go and a retry may claim it. */
  settleBody(grant: GrantRef, body: SignedBody, done: boolean): Promise<void>;
  /** Records when a signed body was first seen and returns that time. `app/uninstalled` and `shop/redact` use it. */
  firstSeen(grant: GrantRef, sha256: string, at: Date): Promise<Date>;
}

const keyOf = (grant: GrantRef) =>
  `${tenantKeyToString(grant.tenant)}|${encodeURIComponent(grant.app)}`;

const bodyKey = (grant: GrantRef, body: SignedBody) =>
  `${keyOf(grant)}|${body.topic}|${body.sha256}`;

/**
 * For tests only. It forgets on restart and grows without a cap: dropping an entry would let that replay through.
 * A deployed app needs a durable adapter.
 */
export function createMemoryReplayLedger(
  options: { readonly clock?: () => number; readonly leaseMs?: number } = {},
): ReplayLedger {
  const clock = options.clock ?? Date.now;
  const leaseMs = options.leaseMs ?? 5 * 60_000;
  const bodies = new Map<string, { done: true } | { done: false; since: number }>();
  const firstSeenAt = new Map<string, Date>();

  return {
    claimBody(grant, body) {
      const key = bodyKey(grant, body);
      const seen = bodies.get(key);
      if (seen?.done) return Promise.resolve("seen");
      if (seen && clock() - seen.since < leaseMs) return Promise.resolve("in_flight");
      bodies.set(key, { done: false, since: clock() });
      return Promise.resolve("claimed");
    },
    settleBody(grant, body, done) {
      const key = bodyKey(grant, body);
      if (done) bodies.set(key, { done: true });
      else bodies.delete(key);
      return Promise.resolve();
    },
    firstSeen(grant, sha256, at) {
      const key = `${keyOf(grant)}|${sha256}`;
      const first = firstSeenAt.get(key) ?? at;
      firstSeenAt.set(key, first);
      return Promise.resolve(first);
    },
  };
}

// Which deliveries were handled. A delivery counts as seen only after its handler has succeeded: marking
// it earlier would swallow the host's retry of a failed one. A claim stops two copies running at once.
export type ClaimResult = "claimed" | "processed" | "in_flight";

export interface DeliveryLog {
  /** `claimed`: run it. `processed`: done before. `in_flight`: another copy is running now. */
  claim(key: string): Promise<ClaimResult>;
  complete(key: string): Promise<void>;
  /** The handler failed. Let the retry run. */
  release(key: string): Promise<void>;
}

export interface MemoryDeliveryLogOptions {
  readonly now?: () => number;
  /** A claim older than this can be taken again, so a crashed handler does not block its retry for good. Default 5 minutes. */
  readonly leaseMs?: number;
}

export function createMemoryDeliveryLog(options: MemoryDeliveryLogOptions = {}): DeliveryLog {
  const now = options.now ?? Date.now;
  const leaseMs = options.leaseMs ?? 5 * 60_000;
  const state = new Map<string, { done: true } | { done: false; since: number }>();
  return {
    claim(key) {
      const seen = state.get(key);
      if (seen?.done) return Promise.resolve("processed");
      if (seen && now() - seen.since < leaseMs) return Promise.resolve("in_flight");
      state.set(key, { done: false, since: now() });
      return Promise.resolve("claimed");
    },
    complete(key) {
      state.set(key, { done: true });
      return Promise.resolve();
    },
    release(key) {
      state.delete(key);
      return Promise.resolve();
    },
  };
}

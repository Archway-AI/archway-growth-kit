// Storage contracts and default in-memory store for @archwayai/shadow-sink.

export const SHADOW_SINK_CHANNELS = [
  "email",
  "sms",
  "whatsapp",
  "social",
  "shopify_mutation",
  "webhook",
  "event",
] as const;

export type ShadowSinkChannel = (typeof SHADOW_SINK_CHANNELS)[number];

export interface ShadowSinkEvent {
  readonly id: string;
  readonly receivedAt: string;
  readonly app: string;
  readonly store: string | null;
  readonly channel: ShadowSinkChannel;
  readonly provider: string;
  readonly topic: string | null;
  readonly recipient: string | null;
  readonly subject: string | null;
  readonly idempotencyKey: string | null;
  readonly method: string;
  readonly path: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly payload: unknown;
}

export interface ShadowSinkEventFilter {
  readonly app?: string;
  readonly store?: string;
  readonly channel?: string;
  readonly recipient?: string;
  readonly limit?: number;
}

export interface ShadowSinkStats {
  readonly total: number;
  readonly byApp: Readonly<Record<string, number>>;
  readonly byChannel: Readonly<Record<string, number>>;
  readonly byStore: Readonly<Record<string, number>>;
}

export interface ShadowSinkStore {
  append(event: ShadowSinkEvent): Promise<ShadowSinkEvent>;
  getById(id: string): Promise<ShadowSinkEvent | null>;
  list(filter?: ShadowSinkEventFilter): Promise<readonly ShadowSinkEvent[]>;
  stats(): Promise<ShadowSinkStats>;
  clear?(): Promise<void>;
}

export interface MemoryShadowSinkStoreOptions {
  /** Maximum events retained in memory (ring-evicts oldest). Default: 10,000. */
  readonly maxEvents?: number;
}

const DEFAULT_MAX_EVENTS = 10_000;
export const DEFAULT_LIST_LIMIT = 100;
export const MAX_LIST_LIMIT = 1_000;

export function normalizeListLimit(limit: number | undefined): number {
  if (limit === undefined || !Number.isFinite(limit)) return DEFAULT_LIST_LIMIT;
  const floored = Math.floor(limit);
  if (floored < 1) return 1;
  if (floored > MAX_LIST_LIMIT) return MAX_LIST_LIMIT;
  return floored;
}

export class MemoryShadowSinkStore implements ShadowSinkStore {
  private readonly maxEvents: number;
  private readonly ordered: ShadowSinkEvent[] = [];
  private readonly byId = new Map<string, ShadowSinkEvent>();

  constructor(options: MemoryShadowSinkStoreOptions = {}) {
    const max = options.maxEvents ?? DEFAULT_MAX_EVENTS;
    if (!Number.isInteger(max) || max < 1) {
      throw new RangeError("maxEvents must be a positive integer.");
    }
    this.maxEvents = max;
  }

  async append(event: ShadowSinkEvent): Promise<ShadowSinkEvent> {
    const frozen: ShadowSinkEvent = Object.freeze({
      ...event,
      headers: Object.freeze({ ...event.headers }),
    });
    if (this.byId.has(frozen.id)) {
      const idx = this.ordered.findIndex((item) => item.id === frozen.id);
      if (idx >= 0) this.ordered.splice(idx, 1);
    }
    this.ordered.push(frozen);
    this.byId.set(frozen.id, frozen);
    while (this.ordered.length > this.maxEvents) {
      const evicted = this.ordered.shift();
      if (evicted) this.byId.delete(evicted.id);
    }
    return frozen;
  }

  async getById(id: string): Promise<ShadowSinkEvent | null> {
    return this.byId.get(id) ?? null;
  }

  async list(filter: ShadowSinkEventFilter = {}): Promise<readonly ShadowSinkEvent[]> {
    const limit = normalizeListLimit(filter.limit);
    const app = filter.app?.trim();
    const store = filter.store?.trim();
    const channel = filter.channel?.trim();
    const recipient = filter.recipient?.trim().toLowerCase();

    const matched: ShadowSinkEvent[] = [];
    for (let i = this.ordered.length - 1; i >= 0 && matched.length < limit; i -= 1) {
      const item = this.ordered[i];
      if (!item) continue;
      if (app && item.app !== app) continue;
      if (store && item.store !== store) continue;
      if (channel && item.channel !== channel) continue;
      if (recipient && (item.recipient === null || item.recipient.toLowerCase() !== recipient)) {
        continue;
      }
      matched.push(item);
    }
    return matched;
  }

  async stats(): Promise<ShadowSinkStats> {
    const byApp: Record<string, number> = {};
    const byChannel: Record<string, number> = {};
    const byStore: Record<string, number> = {};
    for (const item of this.ordered) {
      byApp[item.app] = (byApp[item.app] ?? 0) + 1;
      byChannel[item.channel] = (byChannel[item.channel] ?? 0) + 1;
      if (item.store !== null) {
        byStore[item.store] = (byStore[item.store] ?? 0) + 1;
      }
    }
    return {
      total: this.ordered.length,
      byApp,
      byChannel,
      byStore,
    };
  }

  async clear(): Promise<void> {
    this.ordered.length = 0;
    this.byId.clear();
  }
}

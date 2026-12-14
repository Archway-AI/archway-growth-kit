// The in-flight grant, kept by the app between `begin` and `callback`. It is looked up by the `state`
// value, which only the browser that began the grant holds. A shop domain is never the lookup key: on
// Commerce the domain is free text, and two people can start a grant for the same shop at once.
import type { TokenMode } from "../hosts/index.ts";
import type { ShopDomain } from "../hosts/index.ts";
import type { Deployment, HostId } from "../tenancy/index.ts";

export interface OAuthStateRecord {
  readonly state: string;
  /** The app's own session for the browser. The Base session once the session seam exists. */
  readonly sessionId: string;
  readonly host: HostId;
  readonly deployment: Deployment;
  readonly shop: ShopDomain;
  readonly app: string;
  /** The mode the host's rule chose at begin. The callback uses this one, even if the flag changed since. */
  readonly tokenMode: TokenMode;
  readonly expiresAt: Date;
}

export interface OAuthStateStore {
  put(record: OAuthStateRecord): Promise<void>;
  /** Returns the record and deletes it in one step, so a state is used once. */
  take(state: string): Promise<OAuthStateRecord | undefined>;
}

export function createMemoryOAuthStateStore(): OAuthStateStore {
  const records = new Map<string, OAuthStateRecord>();
  return {
    put(record) {
      records.set(record.state, record);
      return Promise.resolve();
    },
    take(state) {
      const record = records.get(state);
      records.delete(state);
      return Promise.resolve(record);
    },
  };
}

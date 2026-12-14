// A small world of fakes: one fake host, a fetch router wired to it, a host adapter on top, and the
// in-memory ports. Tests and the reusable suite build one per case. `createFakeWorld` makes the library's
// fetch point at the fake for the whole process, so one world is live at a time per test file.
import { Secret } from "../secret.ts";
import {
  beginOAuth,
  completeOAuth,
  createMemoryOAuthStateStore,
  type CallbackFailure,
  type InstallGrant,
  type OAuthDeps,
} from "../oauth/index.ts";
import type { InstallState } from "../machine/install.ts";
import { err, type Result } from "../result.ts";
import type { TenantKey } from "../tenancy/index.ts";
import {
  createMemoryDeliveryLog,
  createMemoryReplayLedger,
  createWebhookReceiver,
  type ErasureRequest,
  type ShopLifecycleEvent,
  type ShopLifecycleRefused,
  type WebhookDeps,
  type WebhookReceiver,
  type WebhookResponse,
} from "../webhooks/index.ts";
import { createFakeBrowser } from "./fake-browser.ts";
import type { SignedWebhook } from "./fixtures.ts";
import {
  commerceHost,
  createFetchRouter,
  uninstallApp,
  parseShopDomain,
  shopifyHost,
  type HostAdapter,
  type ShopDomain,
  type TokenMode,
} from "../hosts/index.ts";
import { createMemoryTokenCustody, type MemoryTokenCustody } from "../tokens/index.ts";
import { createFakeHost, type FakeHost, type FakeKind } from "./fake-host.ts";

export const WORLD_APP_ORIGIN = "https://app.example";
export const WORLD_CALLBACK_PATH = "/auth/callback";
export const WORLD_SCOPES = ["read_products", "write_products"] as const;

export interface FakeWorldOptions {
  readonly shops?: number;
  /** Overrides the host's token mode, to test the wrong one. */
  readonly tokenMode?: TokenMode;
  readonly scopes?: readonly string[];
}

export const WORLD_APP = "reviews";

export interface FakeWorld {
  readonly kind: FakeKind;
  readonly fake: FakeHost;
  readonly host: HostAdapter;
  readonly custody: MemoryTokenCustody;
  readonly oauth: OAuthDeps;
  readonly webhooks: WebhookDeps;
  /** One receiver over `webhooks`, made once, as an app makes one per process. */
  readonly receiver: WebhookReceiver;
  /** What the injected handlers received, in order. */
  readonly erasures: ErasureRequest[];
  readonly lifecycle: ShopLifecycleEvent[];
  readonly refused: ShopLifecycleRefused[];
  /** The shop at an index, as the kit sees it. */
  shop(index?: number): ShopDomain;
  /**
   * Runs the whole OAuth handshake as the shop owner and says how it ended. Remembers the shop's tenant on success.
   * The prior install state defaults to what the world knows: `absent` for a shop never installed, `active` while
   * custody holds its token, else `uninstalled`.
   */
  tryInstallShop(
    index?: number,
    options?: { readonly priorState?: InstallState },
  ): Promise<Result<InstallGrant, CallbackFailure>>;
  /** The same, and throws if the install fails. */
  installShop(index?: number): Promise<InstallGrant>;
  /**
   * The shop owner removes the app on the host. The host ends the token and queues its own deliveries, and the kit
   * has heard nothing yet: custody still holds the token, as in the minutes before `app/uninstalled` arrives.
   */
  uninstallOnHost(index?: number): Promise<void>;
  /** Hands a signed delivery to the kit's receiver, as the app's route would. */
  deliver(signed: SignedWebhook): Promise<WebhookResponse>;
}

export function createFakeWorld(kind: FakeKind, options: FakeWorldOptions = {}): FakeWorld {
  const fake = createFakeHost({ kind, shops: options.shops ?? 1 });
  const router = createFetchRouter({ fetch: fake.fetch });
  router.allowShopifyShops();
  const scopes = options.scopes ?? WORLD_SCOPES;
  const common = {
    appOrigin: WORLD_APP_ORIGIN,
    scopes,
    router,
    ...(options.tokenMode ? { tokenMode: options.tokenMode } : {}),
  };

  let host: HostAdapter;
  if (kind === "shopify") {
    const app = fake.apps[0]!;
    host = shopifyHost({
      ...common,
      clientId: app.clientId,
      clientSecret: new Secret(app.clientSecret),
    });
  } else {
    const byShop = new Map(fake.apps.map((app) => [app.shops[0]!, app]));
    host = commerceHost({
      ...common,
      deployment: new URL(fake.origin).host,
      origin: fake.origin,
      credentialsFor: (shop) => {
        const app = byShop.get(shop);
        return app
          ? { clientId: app.clientId, clientSecret: new Secret(app.clientSecret) }
          : undefined;
      },
    });
  }
  router.install();

  const custody = createMemoryTokenCustody();
  const oauth: OAuthDeps = {
    host,
    states: createMemoryOAuthStateStore(),
    custody,
    callbackPath: WORLD_CALLBACK_PATH,
  };
  const tenants = new Map<string, TenantKey>();
  const erasures: ErasureRequest[] = [];
  const lifecycle: ShopLifecycleEvent[] = [];
  const refused: ShopLifecycleRefused[] = [];
  const webhooks: WebhookDeps = {
    host,
    app: WORLD_APP,
    replays: createMemoryReplayLedger(),
    deliveries: createMemoryDeliveryLog(),
    tenants: ({ shop }) => Promise.resolve(tenants.get(shop)),
    erase: (request) => {
      erasures.push(request);
      return Promise.resolve();
    },
    custody,
    onShopLifecycle: (event) => {
      lifecycle.push(event);
      return Promise.resolve();
    },
    onLifecycleRefused: (event) => {
      refused.push(event);
      return Promise.resolve();
    },
  };

  const receiver = createWebhookReceiver(webhooks);
  const shop = (index = 0): ShopDomain => {
    const parsed = parseShopDomain(fake.shops[index]?.domain);
    if (!parsed.ok) throw new Error("the fake host made an invalid shop domain");
    return parsed.value;
  };

  return {
    kind,
    fake,
    host,
    custody,
    oauth,
    webhooks,
    receiver,
    erasures,
    lifecycle,
    refused,
    shop,
    async tryInstallShop(index = 0, install = {}) {
      const known = tenants.get(shop(index));
      const priorState =
        install.priorState ??
        (!known
          ? "absent"
          : (await custody.get({ tenant: known, app: WORLD_APP }))
            ? "active"
            : "uninstalled");
      const browser = createFakeBrowser();
      const sessionId = `session-${Math.random().toString(16).slice(2)}`;
      const started = await beginOAuth(oauth, {
        request: browser.request(`${WORLD_APP_ORIGIN}/auth`),
        shop: shop(index),
        sessionId,
        app: WORLD_APP,
      });
      if (!started.ok) throw new Error(`begin refused: ${started.error}`);
      browser.receive(started.value.setCookie);
      const { callbackUrl } = fake.consent(started.value.redirectTo);
      const done = await completeOAuth(oauth, {
        request: browser.request(callbackUrl),
        sessionId,
        app: WORLD_APP,
        priorState,
      });
      if (!done.ok) return err(done.error);
      tenants.set(done.value.shop, done.value.tenant);
      return done;
    },
    async installShop(index = 0) {
      const done = await this.tryInstallShop(index);
      if (!done.ok) throw new Error(`install refused: ${done.error.code}`);
      return done.value;
    },
    async uninstallOnHost(index = 0) {
      const tenant = tenants.get(shop(index));
      const token = tenant && (await custody.get({ tenant, app: WORLD_APP }));
      if (!token) throw new Error("nothing is installed on this shop");
      const gone = await uninstallApp(host, shop(index), token.accessToken);
      if (!gone.ok) throw new Error("the fake host refused the uninstall");
    },
    deliver: (signed) => receiver.receive({ rawBody: signed.body, headers: signed.headers }),
  };
}

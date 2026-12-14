import { expectTypeOf, it } from "vitest";
import type { InstallGrant, OAuthDeps } from "../src/oauth/index.ts";
import type {
  ClaimedTenant,
  WebhookDeps,
  WebhookEvent,
  WebhookReceiver,
} from "../src/webhooks/index.ts";

it("an app topic's tenant is reached only through a claim that says what proves it", () => {
  expectTypeOf<WebhookEvent>().not.toHaveProperty("tenant");
  expectTypeOf<WebhookEvent>().not.toHaveProperty("shop");
  expectTypeOf<WebhookEvent["claimed"]>().toEqualTypeOf<ClaimedTenant>();
  expectTypeOf<ClaimedTenant["proof"]>().toEqualTypeOf<"signature" | "header_only">();
});

it("the kit leads no offboarding: no lifecycles, no erase step, no operator steps", () => {
  expectTypeOf<WebhookDeps>().not.toHaveProperty("autoSettle");
  expectTypeOf<WebhookDeps>().not.toHaveProperty("offboarding");
  expectTypeOf<WebhookDeps>().not.toHaveProperty("onUninstalled");
  expectTypeOf<WebhookDeps>().not.toHaveProperty("escalate");
  expectTypeOf<WebhookReceiver>().not.toHaveProperty("settleErasure");
  expectTypeOf<WebhookReceiver>().not.toHaveProperty("confirmErasure");
  expectTypeOf<InstallGrant>().not.toHaveProperty("lifecycle");
  expectTypeOf<OAuthDeps>().not.toHaveProperty("offboarding");
});

it("the receiver can read a token and has no way to write or delete one", () => {
  expectTypeOf<WebhookDeps["custody"]>().toHaveProperty("get");
  expectTypeOf<WebhookDeps["custody"]>().not.toHaveProperty("put");
  expectTypeOf<WebhookDeps["custody"]>().not.toHaveProperty("delete");
});

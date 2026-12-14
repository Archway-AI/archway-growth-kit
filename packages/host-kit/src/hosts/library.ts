// The one place that configures Shopify's library. The library keeps its runtime adapter and its fetch
// function in process-wide state, so the kit picks the web-standard adapter (Request and Response) here
// and nowhere imports another one. Do not import `@shopify/shopify-api/adapters/node` next to the kit.
import "@shopify/shopify-api/adapters/web-api";
import { ApiVersion, LogSeverity, shopifyApi } from "@shopify/shopify-api";
import type { Secret } from "../secret.ts";

export type ShopifyApi = ReturnType<typeof shopifyApi>;

export interface LibraryConfig {
  readonly clientId: string;
  readonly clientSecret: Secret;
  readonly appOrigin: string;
  readonly scopes: readonly string[];
}

/** The Admin API version of the portability spike. One version for every app until a reason to split. */
export const ADMIN_API_VERSION = ApiVersion.October26;

export function createLibrary(config: LibraryConfig): ShopifyApi {
  const origin = new URL(config.appOrigin);
  return shopifyApi({
    apiKey: config.clientId,
    apiSecretKey: config.clientSecret.reveal(),
    scopes: [...config.scopes],
    hostName: origin.host,
    hostScheme: origin.protocol === "https:" ? "https" : "http",
    apiVersion: ADMIN_API_VERSION,
    isEmbeddedApp: false,
    // The library logs to the console by default, and could print part of a callback. The kit logs nothing.
    logger: { level: LogSeverity.Error, httpRequests: false, log: () => Promise.resolve() },
  });
}

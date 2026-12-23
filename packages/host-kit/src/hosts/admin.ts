// Admin API calls the kit itself makes: the probe after an install, webhook subscription and uninstall.
// An app makes its own calls through `adminGraphql` and reads a write with `classifyMutation`.
import { Session } from "@shopify/shopify-api";
import type { Secret } from "../secret.ts";
import { err, ok, type Result } from "../result.ts";
import {
  classifyGraphqlOperation,
  interceptShadowMutation,
  type ShadowMutationRecord,
  type ShadowMutationsConfig,
} from "./shadow-mutations.ts";
import type { HostAdapter, InstallProbe } from "./types.ts";
import type { ShopDomain } from "./shop-domain.ts";

export interface GraphqlResponse {
  readonly data?: unknown;
  readonly errors?: readonly { readonly message?: string }[];
  readonly extensions?: Readonly<Record<string, unknown>>;
}

export type AdminError =
  | { readonly kind: "unknown_shop" }
  | { readonly kind: "http"; readonly status: number }
  | { readonly kind: "graphql"; readonly messages: readonly string[] }
  | { readonly kind: "network"; readonly message: string };

const asRecord = (value: unknown): Record<string, unknown> | undefined =>
  typeof value === "object" && value !== null ? (value as Record<string, unknown>) : undefined;

export interface AdminGraphqlOptions {
  readonly operationName?: string;
  readonly shadowMutations?: ShadowMutationsConfig;
}

export async function adminGraphql(
  host: HostAdapter,
  shop: ShopDomain,
  token: Secret,
  query: string,
  variables?: Record<string, unknown>,
  options?: AdminGraphqlOptions,
): Promise<Result<GraphqlResponse, AdminError>> {
  const api = host.api(shop);
  if (!api) return err({ kind: "unknown_shop" });

  if (options?.shadowMutations?.enabled) {
    const classification = classifyGraphqlOperation(query, options.operationName);
    if (classification.isMutation) {
      const reason =
        classification.kind === "query" ? "ambiguous_or_unparseable" : classification.kind;
      const record: ShadowMutationRecord = {
        shop,
        app: options.shadowMutations.app ?? "host-kit",
        store: options.shadowMutations.store ?? shop,
        operationName: options.operationName ?? classification.operationName,
        query,
        ...(variables !== undefined ? { variables } : {}),
        reason,
        interceptedAt: new Date().toISOString(),
      };
      try {
        const synthetic = await interceptShadowMutation(options.shadowMutations, record);
        return ok({ data: synthetic.data, extensions: synthetic.extensions });
      } catch (error) {
        const message = error instanceof Error ? error.message : "shadow sink request failed";
        return err({ kind: "network", message });
      }
    }
  }

  const session = new Session({
    id: `offline_${shop}`,
    shop,
    state: "",
    isOnline: false,
    accessToken: token.reveal(),
  });
  try {
    const client = new api.clients.Graphql({ session });
    const response = await host.withRoute(() =>
      client.request(query, variables ? { variables } : {}),
    );
    const extensions = asRecord(response.extensions);
    const data =
      response.data === undefined && extensions?.["shadowSink"] === true ? {} : response.data;
    return ok({ data, ...(extensions ? { extensions } : {}) });
  } catch (error) {
    const status = asRecord(asRecord(error)?.["response"])?.["code"];
    if (typeof status === "number") return err({ kind: "http", status });
    const message = error instanceof Error ? error.message : "request failed";
    // The message may quote the response. It never carries the token, which the kit puts in a header only.
    return err({ kind: "network", message });
  }
}

const isDeadToken = (e: AdminError) => e.kind === "http" && (e.status === 401 || e.status === 403);

const PROBE = `query KitProbe { shop { id myshopifyDomain } currentAppInstallation { accessScopes { handle } } }`;

export type ProbeError = "token_unusable" | "probe_failed";

/**
 * One cheap call after the token step. The token step alone proves nothing: Shopify issues a non-expiring
 * token to a new app and then answers 403 on every call (SPIKE T1). An install is real only when this passes.
 */
export async function probeInstall(
  host: HostAdapter,
  shop: ShopDomain,
  token: Secret,
): Promise<Result<InstallProbe, ProbeError>> {
  const res = await adminGraphql(host, shop, token, PROBE);
  if (!res.ok) return err(isDeadToken(res.error) ? "token_unusable" : "probe_failed");
  const data = asRecord(res.value.data);
  const shopData = asRecord(data?.["shop"]);
  const scopes = asRecord(data?.["currentAppInstallation"])?.["accessScopes"];
  if (
    typeof shopData?.["id"] !== "string" ||
    typeof shopData["myshopifyDomain"] !== "string" ||
    !Array.isArray(scopes)
  ) {
    return err("probe_failed");
  }
  return ok({
    shopGid: shopData["id"],
    myshopifyDomain: shopData["myshopifyDomain"],
    scopes: scopes.flatMap((s) => {
      const handle = asRecord(s)?.["handle"];
      return typeof handle === "string" ? [handle] : [];
    }),
  });
}

/**
 * What the host says about a grant, from one probe call with a token. Only `unauthorized` (401) can mean the grant
 * ended, and only for a token that is not new: a 403 means a missing scope or a suspended, frozen or locked shop.
 * How each host answers each edge case should be verified against live host deployments.
 */
export type GrantAnswer = "live" | "unauthorized" | "forbidden" | "unavailable";

export async function probeGrant(
  host: HostAdapter,
  shop: ShopDomain,
  token: Secret,
): Promise<GrantAnswer> {
  const res = await adminGraphql(host, shop, token, PROBE);
  if (res.ok) return "live";
  if (res.error.kind !== "http") return "unavailable";
  if (res.error.status === 401) return "unauthorized";
  if (res.error.status === 403) return "forbidden";
  return "unavailable";
}

export interface SubscribeStatus {
  readonly topic: string;
  readonly status: "subscribed" | "already_subscribed" | "failed";
  readonly errors?: readonly string[];
}

const SUBSCRIBE = `mutation KitSubscribe($topic: WebhookSubscriptionTopic!, $uri: String!) {
  webhookSubscriptionCreate(topic: $topic, webhookSubscription: { uri: $uri, format: JSON }) {
    webhookSubscription { id topic }
    userErrors { field message }
  }
}`;

/**
 * Subscribes by `uri`. The library's own `webhooks.register` sends `callbackUrl`, which Commerce's schema
 * lacks, so the kit never calls it. "Already been taken"
 * means a subscription for this address exists, which is the state that was asked for.
 */
export async function subscribeWebhooks(
  host: HostAdapter,
  shop: ShopDomain,
  token: Secret,
  options: { readonly uri: string; readonly topics: readonly string[] },
): Promise<Result<SubscribeStatus[], AdminError>> {
  const statuses: SubscribeStatus[] = [];
  for (const topic of options.topics) {
    const res = await adminGraphql(host, shop, token, SUBSCRIBE, { topic, uri: options.uri });
    if (!res.ok) return res;
    const payload = asRecord(asRecord(res.value.data)?.["webhookSubscriptionCreate"]);
    const messages = ((payload?.["userErrors"] as { message?: string }[] | undefined) ?? []).map(
      (e) => e.message ?? "unknown error",
    );
    if (messages.length === 0) statuses.push({ topic, status: "subscribed" });
    else if (messages.every((m) => /already been taken/i.test(m)))
      statuses.push({ topic, status: "already_subscribed" });
    else statuses.push({ topic, status: "failed", errors: messages });
  }
  return ok(statuses);
}

export type UninstallError = "token_unusable" | "refused" | "unknown_shop" | "request_failed";

const UNINSTALL = `mutation KitUninstall { appUninstall { app { id } userErrors { field message } } }`;

/** The same call on both hosts. A dead token means the grant is already gone. */
export async function uninstallApp(
  host: HostAdapter,
  shop: ShopDomain,
  token: Secret,
): Promise<Result<void, UninstallError>> {
  const res = await adminGraphql(host, shop, token, UNINSTALL);
  if (!res.ok) {
    if (res.error.kind === "unknown_shop") return err("unknown_shop");
    return err(isDeadToken(res.error) ? "token_unusable" : "request_failed");
  }
  const payload = asRecord(asRecord(res.value.data)?.["appUninstall"]);
  const userErrors = (payload?.["userErrors"] as unknown[] | undefined) ?? [];
  return !payload || userErrors.length > 0 ? err("refused") : ok(undefined);
}

// One write has three outcomes. Shopify gives `done` at once. Commerce can answer HTTP 200 with a user
// error `PENDING_APPROVAL` and an empty result: a person must approve first (SPIKE item 2). That is
// `waiting`, never `failed`. Waiting is final for the call: do not send it again, and do not make a new
// idempotency key. The host sends a webhook when the request is decided.
import type { GraphqlResponse } from "./admin.ts";

export type MutationOutcome =
  | { readonly kind: "done" }
  | {
      readonly kind: "waiting";
      readonly requestId: string | undefined;
      readonly action: string | undefined;
    }
  | { readonly kind: "refused"; readonly errors: readonly string[] };

interface UserError {
  readonly message?: string;
  readonly code?: string;
}

interface Governance {
  readonly requestId?: string;
  readonly action?: string;
}

/** `root` is the mutation's field name in `data`, for example `productVariantsBulkUpdate`. */
export function classifyMutation(response: GraphqlResponse, root: string): MutationOutcome {
  const payload = (
    response.data as Record<string, { userErrors?: UserError[] } | null | undefined> | undefined
  )?.[root];
  if (!payload) {
    const messages = (response.errors ?? [])
      .map((e) => e.message)
      .filter((m): m is string => typeof m === "string");
    return { kind: "refused", errors: messages.length > 0 ? messages : [`no payload for ${root}`] };
  }
  const userErrors = payload.userErrors ?? [];
  if (userErrors.some((e) => e.code === "PENDING_APPROVAL")) {
    const governance = (response.extensions?.["governance"] as Governance[] | undefined)?.[0];
    return { kind: "waiting", requestId: governance?.requestId, action: governance?.action };
  }
  if (userErrors.length > 0)
    return { kind: "refused", errors: userErrors.map((e) => e.message ?? "unknown error") };
  return { kind: "done" };
}

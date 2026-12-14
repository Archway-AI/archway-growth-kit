import { AuthScopes } from "@shopify/shopify-api";

/** True when `granted` covers `required`. A write scope covers the read scope of the same resource. Compares sets, never strings. */
export const scopesSatisfy = (granted: readonly string[], required: readonly string[]): boolean =>
  missingScopes(granted, required).length === 0;

/** The required scopes that `granted` does not cover. */
export function missingScopes(granted: readonly string[], required: readonly string[]): string[] {
  const have = new AuthScopes([...granted]);
  return new AuthScopes([...required]).toArray().filter((scope) => !have.has(scope));
}

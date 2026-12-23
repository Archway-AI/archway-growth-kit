// Fail-closed GraphQL operation classifier and shadow-mutation interception fence for @archwayai/host-kit.
// Reads no environment variables globally and logs nothing (enforced by test/boundaries.test.ts).

export type GraphqlOperationKind =
  "query" | "mutation" | "subscription" | "ambiguous_or_unparseable";

export interface GraphqlOperationClassification {
  readonly kind: GraphqlOperationKind;
  readonly isMutation: boolean;
  readonly operationName: string | null;
}

export interface ShadowMutationRecord {
  readonly shop: string;
  readonly app: string;
  readonly store: string;
  readonly operationName: string | null;
  readonly query: string;
  readonly variables?: Readonly<Record<string, unknown>>;
  readonly reason: Exclude<GraphqlOperationKind, "query">;
  readonly interceptedAt: string;
}

export interface ShadowMutationsConfig {
  readonly enabled: boolean;
  /** Shadow sink base URL (e.g. `http://127.0.0.1:4190`). Intercepted mutations POST to `${sinkUrl}/shopify-mutation`. */
  readonly sinkUrl?: string;
  readonly app?: string;
  readonly store?: string;
  readonly authToken?: string;
  readonly onIntercept?: (record: ShadowMutationRecord) => void | Promise<void>;
  /** Custom fetch used solely to forward intercepted mutations to `sinkUrl`. Default: `globalThis.fetch`. */
  readonly sinkFetch?: typeof fetch;
}

export interface ShadowMutationSyntheticResponse {
  readonly data: Record<string, never>;
  readonly extensions: {
    readonly shadowSink: true;
    readonly intercepted: true;
    readonly receiptId?: string;
  };
}

type TokenKind = "name" | "punctuator" | "string" | "number";

interface GqlToken {
  readonly kind: TokenKind;
  readonly value: string;
}

const NAME_START_RE = /[A-Za-z_]/;
const NAME_CONTINUE_RE = /[A-Za-z0-9_]/;
const SINGLE_PUNCTUATORS = new Set([
  "{",
  "}",
  "(",
  ")",
  "[",
  "]",
  ":",
  "=",
  "@",
  "$",
  "!",
  "|",
  "&",
]);

/**
 * Lexes a GraphQL document while stripping `#` comments and accurately skipping both regular
 * (`"..."`) and block (`"""..."""`) string literals. Returns `null` on any lexical error so the
 * classifier fails closed.
 */
function tokenizeGraphql(source: string): readonly GqlToken[] | null {
  const tokens: GqlToken[] = [];
  const len = source.length;
  let i = 0;

  while (i < len) {
    const ch = source[i]!;

    // Ignored tokens: whitespace, BOM, commas.
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "," || ch === "\uFEFF") {
      i += 1;
      continue;
    }

    // Comment: `#` to end of line.
    if (ch === "#") {
      i += 1;
      while (i < len && source[i] !== "\n" && source[i] !== "\r") {
        i += 1;
      }
      continue;
    }

    // String / BlockString literal.
    if (ch === '"') {
      if (source[i + 1] === '"' && source[i + 2] === '"') {
        i += 3;
        let closed = false;
        while (i < len) {
          if (
            source[i] === "\\" &&
            source[i + 1] === '"' &&
            source[i + 2] === '"' &&
            source[i + 3] === '"'
          ) {
            i += 4;
            continue;
          }
          if (source[i] === '"' && source[i + 1] === '"' && source[i + 2] === '"') {
            i += 3;
            closed = true;
            break;
          }
          i += 1;
        }
        if (!closed) return null;
        tokens.push({ kind: "string", value: '"""' });
        continue;
      }

      i += 1;
      let closed = false;
      while (i < len) {
        const cur = source[i]!;
        if (cur === "\n" || cur === "\r") return null;
        if (cur === "\\") {
          if (i + 1 >= len) return null;
          i += 2;
          continue;
        }
        if (cur === '"') {
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) return null;
      tokens.push({ kind: "string", value: '"' });
      continue;
    }

    // Spread punctuator `...`.
    if (ch === ".") {
      if (source[i + 1] === "." && source[i + 2] === ".") {
        tokens.push({ kind: "punctuator", value: "..." });
        i += 3;
        continue;
      }
      return null;
    }

    // Single-character punctuators.
    if (SINGLE_PUNCTUATORS.has(ch)) {
      tokens.push({ kind: "punctuator", value: ch });
      i += 1;
      continue;
    }

    // Names.
    if (NAME_START_RE.test(ch)) {
      const start = i;
      i += 1;
      while (i < len && NAME_CONTINUE_RE.test(source[i]!)) {
        i += 1;
      }
      tokens.push({ kind: "name", value: source.slice(start, i) });
      continue;
    }

    // Numbers (IntValue / FloatValue).
    if (ch === "-" || (ch >= "0" && ch <= "9")) {
      const start = i;
      if (ch === "-") {
        i += 1;
        if (i >= len || source[i]! < "0" || source[i]! > "9") return null;
      }
      while (i < len && source[i]! >= "0" && source[i]! <= "9") i += 1;
      if (i < len && source[i] === ".") {
        i += 1;
        if (i >= len || source[i]! < "0" || source[i]! > "9") return null;
        while (i < len && source[i]! >= "0" && source[i]! <= "9") i += 1;
      }
      if (i < len && (source[i] === "e" || source[i] === "E")) {
        i += 1;
        if (i < len && (source[i] === "+" || source[i] === "-")) i += 1;
        if (i >= len || source[i]! < "0" || source[i]! > "9") return null;
        while (i < len && source[i]! >= "0" && source[i]! <= "9") i += 1;
      }
      tokens.push({ kind: "number", value: source.slice(start, i) });
      continue;
    }

    // Any unrecognized character fails closed.
    return null;
  }

  return tokens;
}

const MATCHING_CLOSE: Readonly<Record<string, string>> = {
  "{": "}",
  "(": ")",
  "[": "]",
};
const CLOSING_DELIMITERS = new Set(["}", ")", "]"]);

/** Advances past a balanced `{ ... }` or `( ... )` group starting at `tokens[start]`. Returns next index or -1 on mismatch. */
function skipBalancedGroup(
  tokens: readonly GqlToken[],
  start: number,
  openChar: "{" | "(",
): number {
  const first = tokens[start];
  if (!first || first.kind !== "punctuator" || first.value !== openChar) return -1;
  const stack: string[] = [MATCHING_CLOSE[openChar]!];
  let idx = start + 1;
  while (idx < tokens.length && stack.length > 0) {
    const tok = tokens[idx]!;
    if (tok.kind === "punctuator") {
      const expectedClose = MATCHING_CLOSE[tok.value];
      if (expectedClose) {
        stack.push(expectedClose);
      } else if (CLOSING_DELIMITERS.has(tok.value)) {
        if (stack.pop() !== tok.value) return -1;
      }
    }
    idx += 1;
  }
  return stack.length === 0 ? idx : -1;
}

/** Skips zero or more GraphQL directives (`@name` or `@name(...)`). Returns next index or -1 on malformed directive. */
function skipDirectives(tokens: readonly GqlToken[], start: number): number {
  let idx = start;
  while (idx < tokens.length) {
    const tok = tokens[idx];
    if (!tok || tok.kind !== "punctuator" || tok.value !== "@") break;
    idx += 1;
    const nameTok = tokens[idx];
    if (!nameTok || nameTok.kind !== "name") return -1;
    idx += 1;
    const maybeArgs = tokens[idx];
    if (maybeArgs && maybeArgs.kind === "punctuator" && maybeArgs.value === "(") {
      idx = skipBalancedGroup(tokens, idx, "(");
      if (idx < 0) return -1;
    }
  }
  return idx;
}

interface ParsedOperation {
  readonly kind: "query" | "mutation" | "subscription";
  readonly name: string | null;
}

const FAIL_CLOSED: GraphqlOperationClassification = {
  kind: "ambiguous_or_unparseable",
  isMutation: true,
  operationName: null,
};

/**
 * Classifies a GraphQL executable document fail-closed.
 * - Strips `#` comments and string/block-string literals before inspecting definitions.
 * - Handles fragments and multi-operation documents using `operationName`.
 * - Treats `query` and anonymous shorthand `{ ... }` as read-only (`isMutation: false`).
 * - Treats `mutation`, `subscription`, and any unparseable or ambiguous document as mutating (`isMutation: true`).
 */
export function classifyGraphqlOperation(
  query: string,
  operationName?: string | null,
): GraphqlOperationClassification {
  if (typeof query !== "string" || query.trim().length === 0) {
    return FAIL_CLOSED;
  }

  const tokens = tokenizeGraphql(query);
  if (!tokens || tokens.length === 0) {
    return FAIL_CLOSED;
  }

  const operations: ParsedOperation[] = [];
  let idx = 0;

  while (idx < tokens.length) {
    const tok = tokens[idx]!;

    // Shorthand anonymous query: `{ ... }`
    if (tok.kind === "punctuator" && tok.value === "{") {
      const next = skipBalancedGroup(tokens, idx, "{");
      if (next < 0) return FAIL_CLOSED;
      operations.push({ kind: "query", name: null });
      idx = next;
      continue;
    }

    if (tok.kind !== "name") {
      return FAIL_CLOSED;
    }

    // Fragment definition: `fragment Name on TypeCondition [Directives] { ... }`
    if (tok.value === "fragment") {
      const fragName = tokens[idx + 1];
      const onKw = tokens[idx + 2];
      const typeName = tokens[idx + 3];
      if (
        !fragName ||
        fragName.kind !== "name" ||
        fragName.value === "on" ||
        !onKw ||
        onKw.kind !== "name" ||
        onKw.value !== "on" ||
        !typeName ||
        typeName.kind !== "name"
      ) {
        return FAIL_CLOSED;
      }
      idx = skipDirectives(tokens, idx + 4);
      if (idx < 0) return FAIL_CLOSED;
      idx = skipBalancedGroup(tokens, idx, "{");
      if (idx < 0) return FAIL_CLOSED;
      continue;
    }

    // Operation definition: `(query | mutation | subscription) [Name] [VariableDefinitions] [Directives] { ... }`
    if (tok.value === "query" || tok.value === "mutation" || tok.value === "subscription") {
      const kind = tok.value;
      idx += 1;

      let name: string | null = null;
      const maybeName = tokens[idx];
      if (maybeName && maybeName.kind === "name") {
        name = maybeName.value;
        idx += 1;
      }

      const maybeVars = tokens[idx];
      if (maybeVars && maybeVars.kind === "punctuator" && maybeVars.value === "(") {
        idx = skipBalancedGroup(tokens, idx, "(");
        if (idx < 0) return FAIL_CLOSED;
      }

      idx = skipDirectives(tokens, idx);
      if (idx < 0) return FAIL_CLOSED;

      idx = skipBalancedGroup(tokens, idx, "{");
      if (idx < 0) return FAIL_CLOSED;

      operations.push({ kind, name });
      continue;
    }

    // Any other top-level definition (SDL, unknown keyword, stray token) fails closed.
    return FAIL_CLOSED;
  }

  if (operations.length === 0) {
    return FAIL_CLOSED;
  }

  const normalizedOpName =
    typeof operationName === "string" && operationName.trim().length > 0
      ? operationName.trim()
      : null;

  if (operations.length === 1) {
    const only = operations[0]!;
    if (normalizedOpName !== null && only.name !== normalizedOpName) {
      return {
        kind: "ambiguous_or_unparseable",
        isMutation: true,
        operationName: normalizedOpName,
      };
    }
    return {
      kind: only.kind,
      isMutation: only.kind !== "query",
      operationName: only.name,
    };
  }

  // Multi-operation document: every operation must be uniquely named and `operationName` must match one.
  const seenNames = new Set<string>();
  let matched: ParsedOperation | null = null;
  for (const op of operations) {
    if (op.name === null || seenNames.has(op.name)) {
      return {
        kind: "ambiguous_or_unparseable",
        isMutation: true,
        operationName: normalizedOpName,
      };
    }
    seenNames.add(op.name);
    if (normalizedOpName !== null && op.name === normalizedOpName) {
      matched = op;
    }
  }

  if (!matched) {
    return {
      kind: "ambiguous_or_unparseable",
      isMutation: true,
      operationName: normalizedOpName,
    };
  }

  return {
    kind: matched.kind,
    isMutation: matched.kind !== "query",
    operationName: matched.name,
  };
}

/**
 * Returns `true` if `query` (for optional `operationName`) is a mutation, subscription, or an
 * unparseable/ambiguous GraphQL document (fail-closed). Returns `false` only for unambiguous read queries.
 */
export function isGraphqlMutation(query: string, operationName?: string | null): boolean {
  return classifyGraphqlOperation(query, operationName).isMutation;
}

export function normalizeShadowSinkUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new RangeError(`Invalid shadowMutations sinkUrl: "${rawUrl}"`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new RangeError(`shadowMutations sinkUrl must use http or https: "${rawUrl}"`);
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}`;
}

/**
 * Resolves `ShadowMutationsConfig` from an explicitly injected environment map.
 * Recognizes `ARCHWAY_HOST_SHADOW_MUTATIONS` (`"1"` / `"true"`) and `ARCHWAY_SHADOW_SINK_URL`,
 * plus optional `ARCHWAY_SHADOW_SINK_APP`, `ARCHWAY_SHADOW_SINK_STORE`, and `ARCHWAY_SHADOW_SINK_AUTH_TOKEN`.
 */
export function resolveShadowMutationsFromEnv(
  env: Readonly<Record<string, string | undefined>>,
): ShadowMutationsConfig {
  const rawEnabled = env["ARCHWAY_HOST_SHADOW_MUTATIONS"]?.trim().toLowerCase();
  const enabled = rawEnabled === "1" || rawEnabled === "true";
  if (!enabled) {
    return { enabled: false };
  }
  const rawSinkUrl = env["ARCHWAY_SHADOW_SINK_URL"]?.trim();
  const sinkUrl =
    rawSinkUrl && rawSinkUrl.length > 0 ? normalizeShadowSinkUrl(rawSinkUrl) : undefined;
  const app = env["ARCHWAY_SHADOW_SINK_APP"]?.trim() || undefined;
  const store = env["ARCHWAY_SHADOW_SINK_STORE"]?.trim() || undefined;
  const authToken = env["ARCHWAY_SHADOW_SINK_AUTH_TOKEN"]?.trim() || undefined;
  return {
    enabled: true,
    ...(sinkUrl !== undefined ? { sinkUrl } : {}),
    ...(app !== undefined ? { app } : {}),
    ...(store !== undefined ? { store } : {}),
    ...(authToken !== undefined ? { authToken } : {}),
  };
}

/**
 * Handles an intercepted GraphQL mutation: invokes `onIntercept` and, when `sinkUrl` is configured,
 * forwards the captured payload to `${sinkUrl}/shopify-mutation`. Never contacts Shopify.
 */
export async function interceptShadowMutation(
  config: ShadowMutationsConfig,
  record: ShadowMutationRecord,
): Promise<ShadowMutationSyntheticResponse> {
  await config.onIntercept?.(record);

  let receiptId: string | undefined;
  if (config.sinkUrl) {
    const baseUrl = normalizeShadowSinkUrl(config.sinkUrl);
    const sinkFetch = config.sinkFetch ?? globalThis.fetch;
    const headers: Record<string, string> = {
      "content-type": "application/json",
      "x-archway-app": record.app,
      "x-archway-store": record.store,
    };
    if (config.authToken) {
      headers["authorization"] = `Bearer ${config.authToken}`;
    }
    const response = await sinkFetch(`${baseUrl}/shopify-mutation`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        shop: record.shop,
        app: record.app,
        store: record.store,
        operationName: record.operationName,
        query: record.query,
        ...(record.variables !== undefined ? { variables: record.variables } : {}),
        reason: record.reason,
        interceptedAt: record.interceptedAt,
      }),
    });
    if (!response.ok) {
      throw new Error(
        `Shadow sink rejected intercepted Shopify mutation with HTTP ${response.status}.`,
      );
    }
    try {
      const body = (await response.json()) as {
        readonly extensions?: { readonly receiptId?: unknown };
      };
      if (typeof body?.extensions?.receiptId === "string" && body.extensions.receiptId.length > 0) {
        receiptId = body.extensions.receiptId;
      }
    } catch {
      // Non-JSON 2xx response still succeeds without a receiptId.
    }
  }

  return {
    data: {},
    extensions: {
      shadowSink: true,
      intercepted: true,
      ...(receiptId !== undefined ? { receiptId } : {}),
    },
  };
}

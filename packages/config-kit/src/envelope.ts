import { createHash, timingSafeEqual } from "node:crypto";
import {
  compareCodePoints,
  FORBIDDEN_OBJECT_KEYS,
  hasControlChar,
  hasLoneSurrogate,
  isPlainObject,
} from "./internal.ts";

export const CONFIG_SCHEMA_VERSION = "1" as const;
export const CONFIG_SCHEMA_PATTERN = /^archway\.[a-z][a-z0-9]*(?:-[a-z0-9]+)*\.config\.v1$/;
export const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;

export const CANONICAL_DEFAULT_MAX_DEPTH = 64;
export const CANONICAL_DEFAULT_MAX_VALUES = 100_000;
export const CANONICAL_DEFAULT_MAX_BYTES = 16 * 1024 * 1024;

export type JsonPrimitive = string | number | boolean | null;
export type JsonArray = JsonValue[];
export type JsonObject = { [key: string]: JsonValue };
export type JsonValue = JsonPrimitive | JsonArray | JsonObject;

export type CanonicalJsonErrorCode =
  | "FORBIDDEN_KEY"
  | "CIRCULAR_REFERENCE"
  | "MAX_DEPTH_EXCEEDED"
  | "MAX_VALUES_EXCEEDED"
  | "MAX_BYTES_EXCEEDED"
  | "UNREPRESENTABLE_VALUE";

export class CanonicalJsonError extends Error {
  readonly code: CanonicalJsonErrorCode;
  readonly path: string;

  constructor(code: CanonicalJsonErrorCode, path: string, message: string) {
    super(message);
    this.name = "CanonicalJsonError";
    this.code = code;
    this.path = path;
  }
}

export interface CanonicalJsonOptions {
  readonly maxDepth?: number;
  readonly maxValues?: number;
  readonly maxBytes?: number;
}

interface CanonicalLimits {
  readonly maxDepth: number;
  readonly maxValues: number;
  readonly maxBytes: number;
}

interface CanonicalBudget {
  values: number;
  bytes: number;
}

function validatePositiveLimit(value: number | undefined, fallback: number, name: string): number {
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) {
    throw new RangeError(`${name} must be a positive safe integer.`);
  }
  return value;
}

function resolveCanonicalLimits(options: CanonicalJsonOptions): CanonicalLimits {
  return {
    maxDepth: validatePositiveLimit(options.maxDepth, CANONICAL_DEFAULT_MAX_DEPTH, "maxDepth"),
    maxValues: validatePositiveLimit(options.maxValues, CANONICAL_DEFAULT_MAX_VALUES, "maxValues"),
    maxBytes: validatePositiveLimit(options.maxBytes, CANONICAL_DEFAULT_MAX_BYTES, "maxBytes"),
  };
}

function spendValues(budget: CanonicalBudget, limits: CanonicalLimits, path: string): void {
  budget.values += 1;
  if (budget.values > limits.maxValues) {
    throw new CanonicalJsonError(
      "MAX_VALUES_EXCEEDED",
      path || "$",
      `Canonical JSON value count exceeds limit (${limits.maxValues}).`,
    );
  }
}

function spendBytes(
  budget: CanonicalBudget,
  limits: CanonicalLimits,
  text: string,
  path: string,
): string {
  budget.bytes += Buffer.byteLength(text, "utf8");
  if (budget.bytes > limits.maxBytes) {
    throw new CanonicalJsonError(
      "MAX_BYTES_EXCEEDED",
      path || "$",
      `Canonical JSON byte size exceeds limit (${limits.maxBytes}).`,
    );
  }
  return text;
}

function validateArrayShape(value: unknown[], path: string): void {
  if (
    Object.getPrototypeOf(value) !== Array.prototype ||
    Object.getOwnPropertySymbols(value).length > 0
  ) {
    throw new CanonicalJsonError(
      "UNREPRESENTABLE_VALUE",
      path || "$",
      "Arrays with custom prototypes or symbol properties cannot be canonicalized.",
    );
  }
  const ownNames = Object.getOwnPropertyNames(value);
  for (const name of ownNames) {
    if (FORBIDDEN_OBJECT_KEYS.has(name)) {
      const badPath = path ? `${path}.${name}` : name;
      throw new CanonicalJsonError(
        "FORBIDDEN_KEY",
        badPath,
        `Forbidden prototype-pollution key "${name}" on array at ${badPath}.`,
      );
    }
  }
  if (ownNames.length !== value.length + 1) {
    throw new CanonicalJsonError(
      "UNREPRESENTABLE_VALUE",
      path || "$",
      "Sparse arrays or arrays with extra own properties cannot be canonicalized.",
    );
  }
}

function validateObjectEntries(
  value: Record<string, unknown>,
  path: string,
): ReadonlyArray<readonly [key: string, val: unknown]> {
  if (Object.getOwnPropertySymbols(value).length > 0) {
    throw new CanonicalJsonError(
      "UNREPRESENTABLE_VALUE",
      path || "$",
      "Objects with symbol properties cannot be canonicalized.",
    );
  }
  const ownNames = Object.getOwnPropertyNames(value).toSorted(compareCodePoints);
  const entries: Array<readonly [string, unknown]> = [];
  for (const key of ownNames) {
    const nextPath = path ? `${path}.${key}` : key;
    if (FORBIDDEN_OBJECT_KEYS.has(key)) {
      throw new CanonicalJsonError(
        "FORBIDDEN_KEY",
        nextPath,
        `Forbidden prototype-pollution key "${key}" at ${nextPath}.`,
      );
    }
    if (hasLoneSurrogate(key)) {
      throw new CanonicalJsonError(
        "UNREPRESENTABLE_VALUE",
        nextPath,
        `Object key at ${nextPath} contains a lone UTF-16 surrogate.`,
      );
    }
    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
      throw new CanonicalJsonError(
        "UNREPRESENTABLE_VALUE",
        nextPath,
        `Non-enumerable or accessor property "${key}" at ${nextPath} cannot be canonicalized.`,
      );
    }
    entries.push([key, desc.value]);
  }
  return entries;
}

/**
 * Recursively canonicalizes a JSON-compatible value: sorts plain object keys deterministically,
 * omits `undefined` object properties, normalizes `-0` to `0`, enforces depth/value/byte budgets,
 * and rejects prototype-pollution keys (`__proto__`, `constructor`, `prototype`), circular
 * references, lone UTF-16 surrogates, non-finite numbers, and non-plain objects.
 */
export function canonicalizeJsonValue(
  value: unknown,
  options: CanonicalJsonOptions = {},
): JsonValue {
  const limits = resolveCanonicalLimits(options);
  const budget: CanonicalBudget = { values: 0, bytes: 0 };
  const ancestors = new Set<object>();

  const walk = (node: unknown, path: string, depth: number): JsonValue => {
    spendValues(budget, limits, path);

    if (node === null) {
      spendBytes(budget, limits, "null", path);
      return null;
    }

    switch (typeof node) {
      case "boolean":
        spendBytes(budget, limits, node ? "true" : "false", path);
        return node;
      case "string":
        if (hasLoneSurrogate(node)) {
          throw new CanonicalJsonError(
            "UNREPRESENTABLE_VALUE",
            path || "$",
            `String at ${path || "$"} contains a lone UTF-16 surrogate.`,
          );
        }
        spendBytes(budget, limits, JSON.stringify(node), path);
        return node;
      case "number": {
        if (!Number.isFinite(node)) {
          throw new CanonicalJsonError(
            "UNREPRESENTABLE_VALUE",
            path || "$",
            `Non-finite number at ${path || "$"} cannot be represented in canonical JSON.`,
          );
        }
        const normalized = Object.is(node, -0) ? 0 : node;
        spendBytes(budget, limits, String(normalized), path);
        return normalized;
      }
      case "object":
        break;
      default:
        throw new CanonicalJsonError(
          "UNREPRESENTABLE_VALUE",
          path || "$",
          `Value of type "${typeof node}" at ${path || "$"} cannot be represented in canonical JSON.`,
        );
    }

    const nextDepth = depth + 1;
    if (nextDepth > limits.maxDepth) {
      throw new CanonicalJsonError(
        "MAX_DEPTH_EXCEEDED",
        path || "$",
        `Nesting depth exceeds limit (${limits.maxDepth}) at ${path || "$"}.`,
      );
    }
    if (ancestors.has(node)) {
      throw new CanonicalJsonError(
        "CIRCULAR_REFERENCE",
        path || "$",
        `Circular reference detected at ${path || "$"}.`,
      );
    }

    ancestors.add(node);
    try {
      if (Array.isArray(node)) {
        validateArrayShape(node, path);
        spendBytes(budget, limits, "[]", path);
        const out: JsonValue[] = [];
        for (let i = 0; i < node.length; i += 1) {
          if (i > 0) spendBytes(budget, limits, ",", path);
          const itemPath = path ? `${path}[${i}]` : `[${i}]`;
          const desc = Object.getOwnPropertyDescriptor(node, i);
          if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
            throw new CanonicalJsonError(
              "UNREPRESENTABLE_VALUE",
              itemPath,
              `Sparse hole or accessor at ${itemPath} cannot be canonicalized.`,
            );
          }
          out.push(walk(desc.value, itemPath, nextDepth));
        }
        return out;
      }

      if (!isPlainObject(node)) {
        throw new CanonicalJsonError(
          "UNREPRESENTABLE_VALUE",
          path || "$",
          `Non-plain object at ${path || "$"} cannot be canonicalized.`,
        );
      }

      const entries = validateObjectEntries(node, path);
      spendBytes(budget, limits, "{}", path);
      const out: JsonObject = {};
      let emitted = 0;
      for (const [key, child] of entries) {
        if (child === undefined) continue;
        if (emitted > 0) spendBytes(budget, limits, ",", path);
        const childPath = path ? `${path}.${key}` : key;
        spendBytes(budget, limits, `${JSON.stringify(key)}:`, childPath);
        Object.defineProperty(out, key, {
          value: walk(child, childPath, nextDepth),
          enumerable: true,
          writable: true,
          configurable: true,
        });
        emitted += 1;
      }
      return out;
    } finally {
      ancestors.delete(node);
    }
  };

  return walk(value, "", 0);
}

/**
 * Serializes a JSON-compatible value to deterministic RFC 8785-ordered canonical JSON, omitting
 * `undefined` object properties and rejecting prototype pollution, cycles, excessive depth/size,
 * lone surrogates, and non-JSON values.
 */
export function canonicalJsonStringify(value: unknown, options: CanonicalJsonOptions = {}): string {
  const limits = resolveCanonicalLimits(options);
  const budget: CanonicalBudget = { values: 0, bytes: 0 };
  const ancestors = new Set<object>();

  const walk = (node: unknown, path: string, depth: number): string => {
    spendValues(budget, limits, path);

    if (node === null) return spendBytes(budget, limits, "null", path);

    switch (typeof node) {
      case "boolean":
        return spendBytes(budget, limits, node ? "true" : "false", path);
      case "string":
        if (hasLoneSurrogate(node)) {
          throw new CanonicalJsonError(
            "UNREPRESENTABLE_VALUE",
            path || "$",
            `String at ${path || "$"} contains a lone UTF-16 surrogate.`,
          );
        }
        return spendBytes(budget, limits, JSON.stringify(node), path);
      case "number":
        if (!Number.isFinite(node)) {
          throw new CanonicalJsonError(
            "UNREPRESENTABLE_VALUE",
            path || "$",
            `Non-finite number at ${path || "$"} cannot be represented in canonical JSON.`,
          );
        }
        return spendBytes(budget, limits, String(Object.is(node, -0) ? 0 : node), path);
      case "object":
        break;
      default:
        throw new CanonicalJsonError(
          "UNREPRESENTABLE_VALUE",
          path || "$",
          `Value of type "${typeof node}" at ${path || "$"} cannot be represented in canonical JSON.`,
        );
    }

    const nextDepth = depth + 1;
    if (nextDepth > limits.maxDepth) {
      throw new CanonicalJsonError(
        "MAX_DEPTH_EXCEEDED",
        path || "$",
        `Nesting depth exceeds limit (${limits.maxDepth}) at ${path || "$"}.`,
      );
    }
    if (ancestors.has(node)) {
      throw new CanonicalJsonError(
        "CIRCULAR_REFERENCE",
        path || "$",
        `Circular reference detected at ${path || "$"}.`,
      );
    }

    ancestors.add(node);
    try {
      if (Array.isArray(node)) {
        validateArrayShape(node, path);
        spendBytes(budget, limits, "[]", path);
        const parts: string[] = [];
        for (let i = 0; i < node.length; i += 1) {
          if (i > 0) spendBytes(budget, limits, ",", path);
          const itemPath = path ? `${path}[${i}]` : `[${i}]`;
          const desc = Object.getOwnPropertyDescriptor(node, i);
          if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
            throw new CanonicalJsonError(
              "UNREPRESENTABLE_VALUE",
              itemPath,
              `Sparse hole or accessor at ${itemPath} cannot be canonicalized.`,
            );
          }
          parts.push(walk(desc.value, itemPath, nextDepth));
        }
        return `[${parts.join(",")}]`;
      }

      if (!isPlainObject(node)) {
        throw new CanonicalJsonError(
          "UNREPRESENTABLE_VALUE",
          path || "$",
          `Non-plain object at ${path || "$"} cannot be canonicalized.`,
        );
      }

      const entries = validateObjectEntries(node, path);
      spendBytes(budget, limits, "{}", path);
      const parts: string[] = [];
      for (const [key, child] of entries) {
        if (child === undefined) continue;
        if (parts.length > 0) spendBytes(budget, limits, ",", path);
        const childPath = path ? `${path}.${key}` : key;
        const encodedKey = spendBytes(budget, limits, `${JSON.stringify(key)}:`, childPath);
        const encodedVal = walk(child, childPath, nextDepth);
        parts.push(`${encodedKey}${encodedVal}`);
      }
      return `{${parts.join(",")}}`;
    } finally {
      ancestors.delete(node);
    }
  };

  return walk(value, "", 0);
}

/**
 * Computes lowercase hex SHA-256 over UTF-8 text or raw bytes.
 */
export function sha256Hex(input: string | Uint8Array): string {
  return createHash("sha256").update(input).digest("hex");
}

export interface ConfigEnvelope<TResources = unknown> {
  readonly schema: string;
  readonly schema_version: typeof CONFIG_SCHEMA_VERSION;
  readonly content_sha256: string;
  readonly resources: TResources;
}

export interface BuildConfigEnvelopeInput<TResources = unknown> {
  readonly schema: string;
  readonly schema_version?: typeof CONFIG_SCHEMA_VERSION;
  readonly resources: TResources;
}

/**
 * Computes the canonical SHA-256 over `{ schema, schema_version, resources }` (explicitly excluding
 * `content_sha256`).
 */
export function computeConfigContentSha256(
  input: {
    readonly schema: string;
    readonly schema_version?: typeof CONFIG_SCHEMA_VERSION;
    readonly resources: unknown;
  },
  options: CanonicalJsonOptions = {},
): string {
  const schemaVersion = input.schema_version ?? CONFIG_SCHEMA_VERSION;
  const canonical = canonicalJsonStringify(
    {
      schema: input.schema,
      schema_version: schemaVersion,
      resources: input.resources,
    },
    options,
  );
  return sha256Hex(canonical);
}

/**
 * Formats a deterministic config revision token (`"cfg_" + contentSha256.slice(0, 16)` by default).
 */
export function formatConfigRevision(contentSha256: string, prefix = "cfg_"): string {
  if (typeof contentSha256 !== "string" || !SHA256_HEX_PATTERN.test(contentSha256)) {
    throw new RangeError("contentSha256 must be a 64-character lowercase hex SHA-256 digest.");
  }
  if (typeof prefix !== "string" || hasControlChar(prefix) || hasLoneSurrogate(prefix)) {
    throw new RangeError("prefix must be a valid string without control characters.");
  }
  return `${prefix}${contentSha256.slice(0, 16)}`;
}

/**
 * Builds a canonical Estate Config-as-Code v1 envelope `{ schema, schema_version, content_sha256, resources }`.
 */
export function buildConfigEnvelope<TResources = unknown>(
  input: BuildConfigEnvelopeInput<TResources>,
  options: CanonicalJsonOptions = {},
): ConfigEnvelope<TResources> {
  if (typeof input.schema !== "string" || !CONFIG_SCHEMA_PATTERN.test(input.schema)) {
    throw new RangeError(
      `Invalid config schema "${String(input.schema)}"; expected pattern ${CONFIG_SCHEMA_PATTERN.source}.`,
    );
  }
  const schemaVersion = input.schema_version ?? CONFIG_SCHEMA_VERSION;
  if (schemaVersion !== CONFIG_SCHEMA_VERSION) {
    throw new RangeError(
      `Unsupported config schema_version "${String(schemaVersion)}"; expected "${CONFIG_SCHEMA_VERSION}".`,
    );
  }
  const canonicalResources = canonicalizeJsonValue(input.resources, options);
  const contentSha256 = computeConfigContentSha256(
    {
      schema: input.schema,
      schema_version: schemaVersion,
      resources: canonicalResources,
    },
    options,
  );
  return {
    schema: input.schema,
    schema_version: schemaVersion,
    content_sha256: contentSha256,
    resources: canonicalResources as TResources,
  };
}

export interface VerifyConfigEnvelopeOptions {
  readonly expectedSchema?: string;
  readonly allowUnknownEnvelopeKeys?: boolean;
  readonly canonicalOptions?: CanonicalJsonOptions;
}

export type VerifyConfigEnvelopeErrorCode =
  "INVALID_ENVELOPE" | "SCHEMA_MISMATCH" | "HASH_MISMATCH";

export type VerifyConfigEnvelopeResult<TResources = unknown> =
  | {
      readonly ok: true;
      readonly envelope: ConfigEnvelope<TResources>;
      readonly revision: string;
      readonly content_sha256: string;
    }
  | {
      readonly ok: false;
      readonly code: VerifyConfigEnvelopeErrorCode;
      readonly message: string;
      readonly expected_sha256?: string;
      readonly actual_sha256?: string;
    };

const ALLOWED_ENVELOPE_KEYS: ReadonlySet<string> = new Set([
  "schema",
  "schema_version",
  "content_sha256",
  "resources",
]);

/**
 * Verifies a canonical Estate Config-as-Code v1 envelope structure, schema pattern/expectation,
 * `schema_version === "1"`, and constant-time SHA-256 digest match.
 */
export function verifyConfigEnvelope<TResources = unknown>(
  envelope: unknown,
  options: VerifyConfigEnvelopeOptions = {},
): VerifyConfigEnvelopeResult<TResources> {
  if (!isPlainObject(envelope)) {
    return {
      ok: false,
      code: "INVALID_ENVELOPE",
      message: "Config envelope must be a plain JSON object.",
    };
  }
  if (Object.getOwnPropertySymbols(envelope).length > 0) {
    return {
      ok: false,
      code: "INVALID_ENVELOPE",
      message: "Config envelope must not contain symbol properties.",
    };
  }

  const fields = new Map<string, unknown>();
  for (const key of Object.getOwnPropertyNames(envelope)) {
    if (FORBIDDEN_OBJECT_KEYS.has(key)) {
      return {
        ok: false,
        code: "INVALID_ENVELOPE",
        message: `Config envelope contains forbidden key "${key}".`,
      };
    }
    const desc = Object.getOwnPropertyDescriptor(envelope, key);
    if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
      return {
        ok: false,
        code: "INVALID_ENVELOPE",
        message: `Config envelope property "${key}" must be an enumerable data property.`,
      };
    }
    if (options.allowUnknownEnvelopeKeys !== true && !ALLOWED_ENVELOPE_KEYS.has(key)) {
      return {
        ok: false,
        code: "INVALID_ENVELOPE",
        message: `Config envelope contains unexpected property "${key}".`,
      };
    }
    fields.set(key, desc.value);
  }

  const schemaVal = fields.get("schema");
  if (typeof schemaVal !== "string") {
    return {
      ok: false,
      code: "INVALID_ENVELOPE",
      message: 'Config envelope requires a string "schema" field.',
    };
  }
  if (!CONFIG_SCHEMA_PATTERN.test(schemaVal)) {
    return {
      ok: false,
      code: "SCHEMA_MISMATCH",
      message: `Config envelope schema "${schemaVal}" does not match ${CONFIG_SCHEMA_PATTERN.source}.`,
    };
  }
  if (options.expectedSchema !== undefined && schemaVal !== options.expectedSchema) {
    return {
      ok: false,
      code: "SCHEMA_MISMATCH",
      message: `Expected config schema "${options.expectedSchema}", got "${schemaVal}".`,
    };
  }

  if (fields.get("schema_version") !== CONFIG_SCHEMA_VERSION) {
    return {
      ok: false,
      code: "INVALID_ENVELOPE",
      message: `Config envelope schema_version must be "${CONFIG_SCHEMA_VERSION}".`,
    };
  }

  const declaredSha = fields.get("content_sha256");
  if (typeof declaredSha !== "string" || !SHA256_HEX_PATTERN.test(declaredSha)) {
    return {
      ok: false,
      code: "INVALID_ENVELOPE",
      message:
        'Config envelope "content_sha256" must be a 64-character lowercase hex SHA-256 digest.',
    };
  }

  if (!fields.has("resources") || fields.get("resources") === undefined) {
    return {
      ok: false,
      code: "INVALID_ENVELOPE",
      message: 'Config envelope requires a "resources" field.',
    };
  }

  let canonicalResources: JsonValue;
  let actualSha256: string;
  try {
    canonicalResources = canonicalizeJsonValue(fields.get("resources"), options.canonicalOptions);
    actualSha256 = computeConfigContentSha256(
      {
        schema: schemaVal,
        schema_version: CONFIG_SCHEMA_VERSION,
        resources: canonicalResources,
      },
      options.canonicalOptions,
    );
  } catch (error) {
    return {
      ok: false,
      code: "INVALID_ENVELOPE",
      message:
        error instanceof Error
          ? `Config envelope resources could not be canonicalized: ${error.message}`
          : "Config envelope resources could not be canonicalized.",
    };
  }

  const declaredBytes = Buffer.from(declaredSha, "hex");
  const actualBytes = Buffer.from(actualSha256, "hex");
  if (declaredBytes.length !== actualBytes.length || !timingSafeEqual(declaredBytes, actualBytes)) {
    return {
      ok: false,
      code: "HASH_MISMATCH",
      message: `Config envelope content_sha256 mismatch: declared ${declaredSha}, computed ${actualSha256}.`,
      expected_sha256: declaredSha,
      actual_sha256: actualSha256,
    };
  }

  const verifiedEnvelope: ConfigEnvelope<TResources> = {
    schema: schemaVal,
    schema_version: CONFIG_SCHEMA_VERSION,
    content_sha256: actualSha256,
    resources: canonicalResources as TResources,
  };

  return {
    ok: true,
    envelope: verifiedEnvelope,
    revision: formatConfigRevision(actualSha256),
    content_sha256: actualSha256,
  };
}

export interface ComputePlanHashInput {
  readonly base_revision: string;
  readonly desired_content_sha256: string;
  readonly prune: boolean;
  readonly operations: readonly unknown[];
}

/**
 * Computes a deterministic `"sha256:<hex>"` plan hash over base revision, desired content hash,
 * prune flag, and ordered diff operations.
 */
export function computePlanHash(
  input: ComputePlanHashInput,
  options: CanonicalJsonOptions = {},
): string {
  if (typeof input.base_revision !== "string" || input.base_revision.trim().length === 0) {
    throw new RangeError("base_revision must be a non-empty string.");
  }
  if (
    typeof input.desired_content_sha256 !== "string" ||
    !SHA256_HEX_PATTERN.test(input.desired_content_sha256)
  ) {
    throw new RangeError(
      "desired_content_sha256 must be a 64-character lowercase hex SHA-256 digest.",
    );
  }
  if (typeof input.prune !== "boolean") {
    throw new TypeError("prune must be a boolean.");
  }
  if (!Array.isArray(input.operations)) {
    throw new TypeError("operations must be an array.");
  }

  const canonical = canonicalJsonStringify(
    {
      base_revision: input.base_revision,
      desired_content_sha256: input.desired_content_sha256,
      prune: input.prune,
      operations: input.operations,
    },
    options,
  );
  return `sha256:${sha256Hex(canonical)}`;
}

export interface MergeOverlayOptions {
  readonly maxDepth?: number;
  readonly maxValues?: number;
  readonly maxBytes?: number;
}

type ClassifiedPlainObject =
  | { readonly kind: "secret_ref"; readonly ref: string }
  | {
      readonly kind: "plain";
      readonly entries: ReadonlyArray<readonly [key: string, val: unknown]>;
    };

function classifyPlainObject(value: Record<string, unknown>, path: string): ClassifiedPlainObject {
  const entries = validateObjectEntries(value, path);
  const hasSecretRefKey = entries.some(([key]) => key === "$secretRef");
  const definedEntries = entries.filter(([, val]) => val !== undefined);

  if (hasSecretRefKey) {
    if (
      definedEntries.length !== 1 ||
      definedEntries[0]?.[0] !== "$secretRef" ||
      typeof definedEntries[0]?.[1] !== "string"
    ) {
      throw new CanonicalJsonError(
        "UNREPRESENTABLE_VALUE",
        path || "$",
        `Malformed or hybrid "$secretRef" object at ${path || "$"} cannot be merged.`,
      );
    }
    const refVal = definedEntries[0][1];
    if (hasLoneSurrogate(refVal)) {
      throw new CanonicalJsonError(
        "UNREPRESENTABLE_VALUE",
        path ? `${path}.$secretRef` : "$secretRef",
        "Secret reference contains a lone UTF-16 surrogate.",
      );
    }
    return { kind: "secret_ref", ref: refVal };
  }

  return { kind: "plain", entries: definedEntries };
}

function safeCloneJson(
  value: unknown,
  path: string,
  depth: number,
  limits: CanonicalLimits,
  budget: CanonicalBudget,
  ancestors: Set<object>,
): JsonValue {
  spendValues(budget, limits, path);

  if (value === null) {
    spendBytes(budget, limits, "null", path);
    return null;
  }

  switch (typeof value) {
    case "boolean":
      spendBytes(budget, limits, value ? "true" : "false", path);
      return value;
    case "string":
      if (hasLoneSurrogate(value)) {
        throw new CanonicalJsonError(
          "UNREPRESENTABLE_VALUE",
          path || "$",
          `String at ${path || "$"} contains a lone UTF-16 surrogate.`,
        );
      }
      spendBytes(budget, limits, JSON.stringify(value), path);
      return value;
    case "number": {
      if (!Number.isFinite(value)) {
        throw new CanonicalJsonError(
          "UNREPRESENTABLE_VALUE",
          path || "$",
          `Non-finite number at ${path || "$"} cannot be merged in a config overlay.`,
        );
      }
      const normalized = Object.is(value, -0) ? 0 : value;
      spendBytes(budget, limits, String(normalized), path);
      return normalized;
    }
    case "object":
      break;
    default:
      throw new CanonicalJsonError(
        "UNREPRESENTABLE_VALUE",
        path || "$",
        `Value of type "${typeof value}" at ${path || "$"} cannot be merged in a config overlay.`,
      );
  }

  const nextDepth = depth + 1;
  if (nextDepth > limits.maxDepth) {
    throw new CanonicalJsonError(
      "MAX_DEPTH_EXCEEDED",
      path || "$",
      `Overlay merge depth exceeds limit (${limits.maxDepth}) at ${path || "$"}.`,
    );
  }
  if (ancestors.has(value)) {
    throw new CanonicalJsonError(
      "CIRCULAR_REFERENCE",
      path || "$",
      `Circular reference detected during overlay merge at ${path || "$"}.`,
    );
  }

  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      validateArrayShape(value, path);
      spendBytes(budget, limits, "[]", path);
      const out: JsonValue[] = [];
      for (let i = 0; i < value.length; i += 1) {
        if (i > 0) spendBytes(budget, limits, ",", path);
        const itemPath = path ? `${path}[${i}]` : `[${i}]`;
        const desc = Object.getOwnPropertyDescriptor(value, i);
        if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
          throw new CanonicalJsonError(
            "UNREPRESENTABLE_VALUE",
            itemPath,
            `Sparse hole or accessor at ${itemPath} cannot be merged in a config overlay.`,
          );
        }
        out.push(safeCloneJson(desc.value, itemPath, nextDepth, limits, budget, ancestors));
      }
      return out;
    }

    if (!isPlainObject(value)) {
      throw new CanonicalJsonError(
        "UNREPRESENTABLE_VALUE",
        path || "$",
        `Non-plain object at ${path || "$"} cannot be merged in a config overlay.`,
      );
    }

    const classified = classifyPlainObject(value, path);
    if (classified.kind === "secret_ref") {
      spendBytes(budget, limits, `{"$secretRef":${JSON.stringify(classified.ref)}}`, path);
      return { $secretRef: classified.ref };
    }

    spendBytes(budget, limits, "{}", path);
    const out: JsonObject = {};
    let emitted = 0;
    for (const [key, child] of classified.entries) {
      if (emitted > 0) spendBytes(budget, limits, ",", path);
      const childPath = path ? `${path}.${key}` : key;
      spendBytes(budget, limits, `${JSON.stringify(key)}:`, childPath);
      Object.defineProperty(out, key, {
        value: safeCloneJson(child, childPath, nextDepth, limits, budget, ancestors),
        enumerable: true,
        writable: true,
        configurable: true,
      });
      emitted += 1;
    }
    return out;
  } finally {
    ancestors.delete(value);
  }
}

/**
 * Prototype-safe deep merge for plain config objects. Arrays and `{ "$secretRef": ... }` leaf
 * objects are replaced atomically (never deep-merging into or out of `$secretRef` objects).
 * Rejects malformed/hybrid `$secretRef` objects, prototype-pollution keys, circular references,
 * sparse arrays, non-finite numbers, lone surrogates, and excessive depth/value/byte budgets in
 * both `base` and `overlay`.
 */
export function mergeConfigOverlay(
  base: unknown,
  overlay: unknown,
  options: MergeOverlayOptions = {},
): JsonValue {
  const limits = resolveCanonicalLimits(options);
  const budget: CanonicalBudget = { values: 0, bytes: 0 };
  const baseAncestors = new Set<object>();
  const overlayAncestors = new Set<object>();

  const merge = (left: unknown, right: unknown, path: string, depth: number): JsonValue => {
    if (right === undefined) {
      return safeCloneJson(left, path, depth, limits, budget, baseAncestors);
    }

    const rightIsPlain = isPlainObject(right);
    const leftIsPlain = isPlainObject(left);

    if (rightIsPlain) {
      const rightClassified = classifyPlainObject(right, path);
      if (rightClassified.kind === "secret_ref") {
        if (depth + 1 > limits.maxDepth) {
          throw new CanonicalJsonError(
            "MAX_DEPTH_EXCEEDED",
            path || "$",
            `Overlay merge depth exceeds limit (${limits.maxDepth}) at ${path || "$"}.`,
          );
        }
        // Still validate base subtree against prototype pollution / invalid values.
        if (left !== undefined) {
          safeCloneJson(left, path, depth, limits, budget, baseAncestors);
        }
        spendValues(budget, limits, path);
        spendBytes(budget, limits, `{"$secretRef":${JSON.stringify(rightClassified.ref)}}`, path);
        return { $secretRef: rightClassified.ref };
      }

      if (leftIsPlain) {
        const leftClassified = classifyPlainObject(left, path);
        if (leftClassified.kind === "secret_ref") {
          return safeCloneJson(right, path, depth, limits, budget, overlayAncestors);
        }

        const nextDepth = depth + 1;
        if (nextDepth > limits.maxDepth) {
          throw new CanonicalJsonError(
            "MAX_DEPTH_EXCEEDED",
            path || "$",
            `Overlay merge depth exceeds limit (${limits.maxDepth}) at ${path || "$"}.`,
          );
        }
        if (baseAncestors.has(left) || overlayAncestors.has(right)) {
          throw new CanonicalJsonError(
            "CIRCULAR_REFERENCE",
            path || "$",
            `Circular reference detected during overlay merge at ${path || "$"}.`,
          );
        }

        spendValues(budget, limits, path);
        spendBytes(budget, limits, "{}", path);

        baseAncestors.add(left);
        overlayAncestors.add(right);
        try {
          const rightMap = new Map<string, unknown>(rightClassified.entries);
          const out: JsonObject = {};
          let emitted = 0;

          for (const [key, leftChild] of leftClassified.entries) {
            if (emitted > 0) spendBytes(budget, limits, ",", path);
            const childPath = path ? `${path}.${key}` : key;
            spendBytes(budget, limits, `${JSON.stringify(key)}:`, childPath);
            if (rightMap.has(key)) {
              Object.defineProperty(out, key, {
                value: merge(leftChild, rightMap.get(key), childPath, nextDepth),
                enumerable: true,
                writable: true,
                configurable: true,
              });
            } else {
              Object.defineProperty(out, key, {
                value: safeCloneJson(
                  leftChild,
                  childPath,
                  nextDepth,
                  limits,
                  budget,
                  baseAncestors,
                ),
                enumerable: true,
                writable: true,
                configurable: true,
              });
            }
            emitted += 1;
          }

          for (const [key, rightChild] of rightClassified.entries) {
            if (Object.hasOwn(out, key)) continue;
            if (emitted > 0) spendBytes(budget, limits, ",", path);
            const childPath = path ? `${path}.${key}` : key;
            spendBytes(budget, limits, `${JSON.stringify(key)}:`, childPath);
            Object.defineProperty(out, key, {
              value: safeCloneJson(
                rightChild,
                childPath,
                nextDepth,
                limits,
                budget,
                overlayAncestors,
              ),
              enumerable: true,
              writable: true,
              configurable: true,
            });
            emitted += 1;
          }

          return out;
        } finally {
          baseAncestors.delete(left);
          overlayAncestors.delete(right);
        }
      }

      if (left !== undefined) {
        safeCloneJson(left, path, depth, limits, budget, baseAncestors);
      }
      return safeCloneJson(right, path, depth, limits, budget, overlayAncestors);
    }

    // right is primitive, null, array, or non-plain object
    if (left !== undefined) {
      safeCloneJson(left, path, depth, limits, budget, baseAncestors);
    }
    return safeCloneJson(right, path, depth, limits, budget, overlayAncestors);
  };

  return merge(base, overlay, "", 0);
}

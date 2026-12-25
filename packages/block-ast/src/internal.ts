import { createHash } from "node:crypto";

export const FORBIDDEN_OBJECT_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

export const DEFAULT_SAFETY_MAX_DEPTH = 64;
export const DEFAULT_SAFETY_MAX_VALUES = 100_000;

export function compareCodePoints(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function hasOwn(obj: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

/**
 * Returns true if `value` contains disallowed control characters.
 * When `allowMultiline` is true, `\n` (0x0a), `\r` (0x0d), and `\t` (0x09) are allowed.
 */
export function hasControlChar(value: string, allowMultiline = false): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (allowMultiline && (code === 0x09 || code === 0x0a || code === 0x0d)) {
      continue;
    }
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f) || code === 0x2028 || code === 0x2029) {
      return true;
    }
  }
  return false;
}

export function hasLoneSurrogate(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : -1;
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
        continue;
      }
      return true;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

export type ObjectSafetyFailure =
  | { readonly kind: "forbidden_key"; readonly path: string; readonly key: string }
  | { readonly kind: "max_depth"; readonly path: string }
  | { readonly kind: "max_values"; readonly path: string }
  | { readonly kind: "circular"; readonly path: string }
  | { readonly kind: "accessor_or_non_enumerable"; readonly path: string }
  | { readonly kind: "symbol_key"; readonly path: string }
  | { readonly kind: "non_plain_object"; readonly path: string }
  | { readonly kind: "unrepresentable_value"; readonly path: string };

export interface InspectObjectSafetyOptions {
  readonly maxDepth?: number;
  readonly maxValues?: number;
}

/**
 * Fail-closed structural safety walk over JSON-like values.
 * Blocks prototype pollution keys, cycles, non-plain objects, getters, symbol keys,
 * non-finite numbers, functions, bigints, and depth/value exhaustion.
 */
export function inspectObjectSafety(
  value: unknown,
  basePath = "",
  options: InspectObjectSafetyOptions = {},
): ObjectSafetyFailure | null {
  const maxDepth = options.maxDepth ?? DEFAULT_SAFETY_MAX_DEPTH;
  const maxValues = options.maxValues ?? DEFAULT_SAFETY_MAX_VALUES;
  const ancestors = new Set<object>();
  let visitedValues = 0;

  const visit = (node: unknown, path: string, depth: number): ObjectSafetyFailure | null => {
    visitedValues += 1;
    if (visitedValues > maxValues) {
      return { kind: "max_values", path: path || "$" };
    }
    if (node === null || node === undefined || typeof node === "boolean") {
      return null;
    }
    if (typeof node === "string") {
      return hasLoneSurrogate(node) ? { kind: "unrepresentable_value", path: path || "$" } : null;
    }
    if (typeof node === "number") {
      return Number.isFinite(node) ? null : { kind: "unrepresentable_value", path: path || "$" };
    }
    if (typeof node !== "object") {
      return { kind: "unrepresentable_value", path: path || "$" };
    }
    if (depth >= maxDepth) {
      return { kind: "max_depth", path: path || "$" };
    }
    if (ancestors.has(node)) {
      return { kind: "circular", path: path || "$" };
    }

    ancestors.add(node);
    try {
      if (Array.isArray(node)) {
        if (Object.getPrototypeOf(node) !== Array.prototype) {
          return { kind: "non_plain_object", path: path || "$" };
        }
        if (Object.getOwnPropertySymbols(node).length > 0) {
          return { kind: "symbol_key", path: path || "$" };
        }
        const ownNames = Object.getOwnPropertyNames(node);
        for (const name of ownNames) {
          if (FORBIDDEN_OBJECT_KEYS.has(name)) {
            return {
              kind: "forbidden_key",
              path: path ? `${path}.${name}` : name,
              key: name,
            };
          }
        }
        if (ownNames.length !== node.length + 1) {
          return { kind: "non_plain_object", path: path || "$" };
        }
        for (let i = 0; i < node.length; i += 1) {
          const itemPath = path ? `${path}[${i}]` : `[${i}]`;
          const desc = Object.getOwnPropertyDescriptor(node, i);
          if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
            return { kind: "accessor_or_non_enumerable", path: itemPath };
          }
          const hit = visit(desc.value, itemPath, depth + 1);
          if (hit !== null) return hit;
        }
        return null;
      }

      if (!isPlainObject(node)) {
        return { kind: "non_plain_object", path: path || "$" };
      }
      if (Object.getOwnPropertySymbols(node).length > 0) {
        return { kind: "symbol_key", path: path || "$" };
      }

      for (const key of Object.getOwnPropertyNames(node).toSorted(compareCodePoints)) {
        const nextPath = path ? `${path}.${key}` : key;
        if (FORBIDDEN_OBJECT_KEYS.has(key)) {
          return { kind: "forbidden_key", path: nextPath, key };
        }
        const desc = Object.getOwnPropertyDescriptor(node, key);
        if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
          return { kind: "accessor_or_non_enumerable", path: nextPath };
        }
        const hit = visit(desc.value, nextPath, depth + 1);
        if (hit !== null) return hit;
      }
      return null;
    } finally {
      ancestors.delete(node);
    }
  };

  return visit(value, basePath, 0);
}

function encodeCanonicalJson(node: unknown): string {
  if (node === null) return "null";
  if (typeof node === "boolean") return node ? "true" : "false";
  if (typeof node === "number") {
    if (!Number.isFinite(node)) {
      throw new Error("Cannot canonicalize non-finite number.");
    }
    return Object.is(node, -0) ? "0" : JSON.stringify(node);
  }
  if (typeof node === "string") {
    return JSON.stringify(node);
  }
  if (Array.isArray(node)) {
    const parts: string[] = [];
    for (const item of node) {
      parts.push(item === undefined ? "null" : encodeCanonicalJson(item));
    }
    return `[${parts.join(",")}]`;
  }
  if (isPlainObject(node)) {
    const keys = Object.keys(node).toSorted(compareCodePoints);
    const parts: string[] = [];
    for (const key of keys) {
      const val = node[key];
      if (val === undefined) continue;
      parts.push(`${JSON.stringify(key)}:${encodeCanonicalJson(val)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new Error("Unsupported value in canonical JSON serialization.");
}

/**
 * Produces deterministic canonical JSON with lexicographically (code-point) sorted object keys.
 * Undefined object entries are omitted; non-finite numbers and unsafe objects throw.
 */
export function canonicalJsonStringify(value: unknown): string {
  const safety = inspectObjectSafety(value);
  if (safety !== null) {
    throw new Error(`Cannot canonicalize unsafe value (${safety.kind}) at ${safety.path}.`);
  }

  return encodeCanonicalJson(value);
}

export function sha256Text(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export function sha256CanonicalJson(value: unknown): string {
  return sha256Text(canonicalJsonStringify(value));
}

function cloneJsonValue(node: unknown): unknown {
  if (node === null || typeof node !== "object") {
    return node;
  }
  if (Array.isArray(node)) {
    return node.map((item) => cloneJsonValue(item));
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (FORBIDDEN_OBJECT_KEYS.has(k) || v === undefined) {
      continue;
    }
    out[k] = cloneJsonValue(v);
  }
  return out;
}

/**
 * Pure deep clone for JSON-like plain values. Never copies prototypes or forbidden keys.
 */
export function deepCloneJson<T>(value: T): T {
  return cloneJsonValue(value) as T;
}

export function deepEqualJson(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") {
    return false;
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!deepEqualJson(a[i], b[i])) return false;
    }
    return true;
  }
  const aKeys = Object.keys(a as Record<string, unknown>).filter(
    (k) => (a as Record<string, unknown>)[k] !== undefined,
  );
  const bKeys = Object.keys(b as Record<string, unknown>).filter(
    (k) => (b as Record<string, unknown>)[k] !== undefined,
  );
  if (aKeys.length !== bKeys.length) return false;
  for (const key of aKeys) {
    if (!hasOwn(b as Record<string, unknown>, key)) return false;
    if (!deepEqualJson((a as Record<string, unknown>)[key], (b as Record<string, unknown>)[key])) {
      return false;
    }
  }
  return true;
}

/**
 * Strips explicit `undefined` color override entries so spreading partial theme/style
 * overrides over Brand Kit defaults never erases base colors.
 */
export function omitUndefinedColorOverrides<T extends object>(overrides: T): Partial<T> {
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(overrides)) {
    if (v !== undefined) {
      clean[k] = v;
    }
  }
  return clean as Partial<T>;
}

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

/**
 * Returns `true` if `value` contains C0 controls (`\u0000-\u001f`), DEL (`\u007f`),
 * C1 controls (`\u0080-\u009f`), or Unicode line/paragraph separators (`\u2028`, `\u2029`).
 */
export function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f) || code === 0x2028 || code === 0x2029) {
      return true;
    }
  }
  return false;
}

export function hasWhitespaceOrControlChar(value: string): boolean {
  return /\s/.test(value) || hasControlChar(value);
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
  | { readonly kind: "non_plain_object"; readonly path: string };

export interface InspectObjectSafetyOptions {
  readonly maxDepth?: number;
  readonly maxValues?: number;
}

/**
 * Fail-closed structural safety walk over JSON-like objects and arrays.
 * Reports prototype-pollution keys, depth/value budget exhaustion, circular references,
 * non-plain objects, symbol properties, sparse array holes, and getter/non-enumerable properties.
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
    if (node === null || typeof node !== "object") {
      return null;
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
        for (const name of Object.getOwnPropertyNames(node)) {
          if (FORBIDDEN_OBJECT_KEYS.has(name)) {
            return {
              kind: "forbidden_key",
              path: path ? `${path}.${name}` : name,
              key: name,
            };
          }
        }
        if (Object.getOwnPropertyNames(node).length !== node.length + 1) {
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

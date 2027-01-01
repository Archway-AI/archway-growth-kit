const SCHEMA = "archway.entity-selection.v1";

export interface EntityRef {
  readonly app: string;
  readonly binding: string;
  readonly kind: string;
  readonly id: string;
}

export interface PinnedEntity {
  readonly ref: EntityRef;
  readonly revision: string;
}

export interface ResolvedSelection {
  readonly schema: typeof SCHEMA;
  readonly items: readonly PinnedEntity[];
}

export type SelectionComparison =
  | { readonly status: "match" }
  | {
      readonly status: "changed";
      readonly added: readonly EntityRef[];
      readonly removed: readonly EntityRef[];
      readonly revised: readonly EntityRef[];
    };

function record(
  input: unknown,
  keys: readonly string[],
  path: string,
): asserts input is Record<string, unknown> {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw new TypeError(path);
  }
  const prototype = Object.getPrototypeOf(input);
  if (prototype !== Object.prototype && prototype !== null) throw new TypeError(path);
  for (const key of keys) {
    const field = Object.getOwnPropertyDescriptor(input, key);
    if (!field || !("value" in field)) throw new TypeError(`${path}.${key}`);
  }
  if (Reflect.ownKeys(input).length !== keys.length) throw new TypeError(path);
}

function opaque(value: unknown, path: string): string {
  if (
    typeof value !== "string" ||
    !/^[\u0020-\u007e\u0080-\ud7ff\ue000-\u{10ffff}]{1,256}$/u.test(value) ||
    value.trim() !== value
  ) {
    throw new TypeError(path);
  }
  return value;
}

function readRef(input: unknown, path: string): EntityRef {
  record(input, ["app", "binding", "kind", "id"], path);
  return Object.freeze({
    app: opaque(input.app, `${path}.app`),
    binding: opaque(input.binding, `${path}.binding`),
    kind: opaque(input.kind, `${path}.kind`),
    id: opaque(input.id, `${path}.id`),
  });
}

export function parseEntityRef(input: unknown): EntityRef {
  return readRef(input, "$");
}

export function parseResolvedSelection(input: unknown): ResolvedSelection {
  record(input, ["schema", "items"], "$");
  if (input.schema !== SCHEMA) throw new TypeError("$.schema");
  const entries = input.items;
  if (
    !Array.isArray(entries) ||
    entries.length < 1 ||
    entries.length > 1_000 ||
    Reflect.ownKeys(entries).length !== entries.length + 1
  ) {
    throw new TypeError("$.items");
  }

  const items: PinnedEntity[] = [];
  const ids = new Set<string>();
  for (let i = 0; i < entries.length; i++) {
    const path = `$.items[${i}]`;
    const entry = Object.getOwnPropertyDescriptor(entries, i);
    if (!entry || !("value" in entry)) throw new TypeError(path);
    const item: unknown = entry.value;
    record(item, ["ref", "revision"], path);
    const ref = readRef(item.ref, `${path}.ref`);
    const revision = opaque(item.revision, `${path}.revision`);
    const first = items[0]?.ref;
    if (
      first &&
      (ref.app !== first.app || ref.binding !== first.binding || ref.kind !== first.kind)
    ) {
      throw new TypeError(`${path}.ref`);
    }
    if (ids.has(ref.id)) throw new TypeError(`${path}.ref.id`);
    ids.add(ref.id);
    items.push(Object.freeze({ ref, revision }));
  }
  return Object.freeze({ schema: SCHEMA, items: Object.freeze(items) });
}

function identity({ app, binding, kind, id }: EntityRef): string {
  return JSON.stringify([app, binding, kind, id]);
}

export function compareSelection(
  expected: ResolvedSelection,
  current: ResolvedSelection,
): SelectionComparison {
  const before = parseResolvedSelection(expected).items;
  const after = parseResolvedSelection(current).items;
  const remaining = new Map(before.map((item) => [identity(item.ref), item]));
  const added: EntityRef[] = [];
  const revised: EntityRef[] = [];
  for (const { ref, revision } of after) {
    const key = identity(ref);
    const previous = remaining.get(key);
    if (!previous) added.push(ref);
    else if (previous.revision !== revision) revised.push(ref);
    remaining.delete(key);
  }
  if (!remaining.size && !added.length && !revised.length) return { status: "match" };
  const removed = Array.from(remaining.values(), (item) => item.ref);
  return { status: "changed", added, removed, revised };
}

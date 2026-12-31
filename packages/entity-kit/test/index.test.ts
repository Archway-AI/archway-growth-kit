import { describe, expect, it } from "vitest";
import {
  compareSelection,
  parseEntityRef,
  parseResolvedSelection,
  type EntityRef,
  type PinnedEntity,
} from "../src/index.ts";

const ref: EntityRef = { app: "catalog", binding: "store:north", kind: "product", id: "001" };
const first: PinnedEntity = { ref, revision: "r1" };
const second: PinnedEntity = { ref: { ...ref, id: "002" }, revision: "r2" };
const schema = "archway.entity-selection.v1";

function selection(...items: PinnedEntity[]) {
  return parseResolvedSelection({ schema, items });
}

describe("parseEntityRef", () => {
  it("copies and freezes opaque identifiers without changing their spelling", () => {
    const source = { ...ref, id: "Réf e\u0301 / 🍎", binding: "A|B:C" };
    const parsed = parseEntityRef(source);
    expect(parsed).toEqual(source);
    expect(parsed).not.toBe(source);
    expect(Object.isFrozen(parsed)).toBe(true);
  });

  it("rejects unpaired surrogates that cannot round-trip through UTF-8", () => {
    for (const value of ["\ud800", "a\udfff", "\ud801b"]) {
      expect(() => parseEntityRef({ ...ref, id: value })).toThrow(TypeError);
      expect(() => selection({ ...first, revision: value })).toThrow(TypeError);
    }
  });

  it("counts Unicode code points in identifiers and revisions", () => {
    const limit = "🍎".repeat(256);
    const item = { ref: { ...ref, id: limit }, revision: limit };
    expect(selection(item).items).toEqual([item]);
    expect(() => parseEntityRef({ ...ref, id: limit + "a" })).toThrow(TypeError);
    expect(() => selection({ ...first, revision: limit + "a" })).toThrow(TypeError);
  });

  it.each(["app", "binding", "kind", "id", "revision"])("rejects invalid %s values", (key) => {
    for (const value of [null, 0, {}, "", " x", "x\u00a0", "x\u0000y", "x\u001fy", "x\u007fy"]) {
      const item =
        key === "revision" ? { ref, revision: value } : { ...first, ref: { ...ref, [key]: value } };
      expect(() => parseResolvedSelection({ schema, items: [item] })).toThrow(TypeError);
    }
  });

  it("rejects missing, inherited, computed and unknown fields without exposing input", () => {
    const partial = { app: ref.app, binding: ref.binding, kind: ref.kind };
    const computed = {
      ...partial,
      get id() {
        throw new Error("private");
      },
    };
    for (const input of [
      null,
      [],
      partial,
      Object.create(ref),
      computed,
      { ...ref, [Symbol()]: 1 },
    ]) {
      expect(() => parseEntityRef(input)).toThrow(TypeError);
    }
    expect(() => parseEntityRef({ ...ref, private: "value" })).toThrow(/^\$$/);
  });
});

describe("parseResolvedSelection", () => {
  it("takes an independent, deeply frozen snapshot in input order", () => {
    const item = { ref: { ...ref }, revision: first.revision };
    const source = { schema, items: [second, item] };
    const parsed = parseResolvedSelection(source);
    item.ref.id = "different";
    item.revision = "new";
    source.items.reverse();
    expect(parsed).toEqual({ schema, items: [second, first] });
    expect(Object.isFrozen(parsed)).toBe(true);
    expect(Object.isFrozen(parsed.items)).toBe(true);
    for (const entry of parsed.items) {
      expect(Object.isFrozen(entry)).toBe(true);
      expect(Object.isFrozen(entry.ref)).toBe(true);
    }
  });

  it("rejects malformed envelopes, symbolic selections and additional fields at any depth", () => {
    const invalid = [
      null,
      { items: [first] },
      { schema: "archway.entity-selection.v2", items: [first] },
      { schema },
      { schema, items: null },
      { schema, items: { query: "all" } },
      { schema, items: [first], query: "all" },
      { schema, items: [null] },
      { schema, items: [{ query: "all" }] },
      { schema, items: [{ ref }] },
      { schema, items: [{ ...first, approved: true }] },
      { schema, items: [{ ...first, ref: { ...ref, role: "owner" } }] },
      { schema, items: Object.assign([first], { query: "all" }) },
    ];
    for (const input of invalid) expect(() => parseResolvedSelection(input)).toThrow(TypeError);
  });

  it("requires 1 through 1,000 dense entries", () => {
    const items = Array.from({ length: 1_000 }, (_, i) => ({
      ...first,
      ref: { ...ref, id: String(i) },
    }));
    expect(selection(...items).items).toHaveLength(1_000);
    expect(() => selection(...items, { ...first, ref: { ...ref, id: "extra" } })).toThrow(
      TypeError,
    );
    expect(() => selection()).toThrow(TypeError);
    const sparse = [first];
    sparse[2] = second;
    expect(() => parseResolvedSelection({ schema, items: sparse })).toThrow(TypeError);
  });

  it("rejects duplicate identities even when revisions differ", () => {
    expect(() => selection(first, first)).toThrow(TypeError);
    expect(() => selection(first, { ...first, revision: "r3" })).toThrow(TypeError);
  });

  it.each(["app", "binding", "kind"])("requires one %s per selection", (key) => {
    expect(() => selection(first, { ...second, ref: { ...second.ref, [key]: "other" } })).toThrow(
      TypeError,
    );
  });

  it("reports only a trusted field path for a malformed nested value", () => {
    const input = { schema, items: [first, { ...second, ref: { ...second.ref, id: " private" } }] };
    expect(() => parseResolvedSelection(input)).toThrow(/^\$\.items\[1\]\.ref\.id$/);
  });
});

describe("compareSelection", () => {
  it.each(["expected", "current"])("rejects duplicate identities in %s", (side) => {
    const valid = selection(first);
    const input = { ...valid, items: [first] };
    const compare = () =>
      side === "expected" ? compareSelection(input, valid) : compareSelection(valid, input);
    expect(compare()).toEqual({ status: "match" });
    input.items.unshift({ ...first, revision: "r0" });
    expect(compare).toThrow(TypeError);
  });

  it.each(["expected", "current"])("rejects an unknown schema in %s", (side) => {
    const valid = selection(first);
    const input = { ...valid };
    Object.assign(input, { schema: "archway.entity-selection.v2" });
    const compare = () =>
      side === "expected" ? compareSelection(input, valid) : compareSelection(valid, input);
    expect(compare).toThrow(TypeError);
  });

  it("preserves native ID case and leading zeros in revision tokens", () => {
    const upper = { ...ref, id: "A" };
    const lower = { ...ref, id: "a" };
    const original = selection({ ref: upper, revision: "0018" });
    expect(original.items[0]?.revision).toBe("0018");
    expect(compareSelection(original, selection({ ref: lower, revision: "0018" }))).toEqual({
      status: "changed",
      added: [lower],
      removed: [upper],
      revised: [],
    });
  });

  it("reports removal even when all remaining revisions match", () => {
    expect(compareSelection(selection(first, second), selection(first))).toEqual({
      status: "changed",
      added: [],
      removed: [second.ref],
      revised: [],
    });
  });

  it("lists every changed revision", () => {
    const current = selection({ ...first, revision: "r3" }, { ...second, revision: "r4" });
    expect(compareSelection(selection(first, second), current)).toEqual({
      status: "changed",
      added: [],
      removed: [],
      revised: [first.ref, second.ref],
    });
  });

  it("ignores order", () => {
    expect(compareSelection(selection(first, second), selection(second, first))).toEqual({
      status: "match",
    });
  });

  it("reports a revision change on its own", () => {
    const revised = selection({ ...first, revision: "R1" });
    expect(compareSelection(selection(first), revised)).toEqual({
      status: "changed",
      added: [],
      removed: [],
      revised: [ref],
    });
  });

  it("distinguishes additions, removals and revision changes", () => {
    const third = { ...first, ref: { ...ref, id: "003" } };
    const current = selection(third, { ...second, revision: "R2" });
    expect(compareSelection(selection(first, second), current)).toEqual({
      status: "changed",
      added: [third.ref],
      removed: [ref],
      revised: [second.ref],
    });
  });

  it.each(["app", "binding", "kind", "id"])("treats a different %s as a new identity", (key) => {
    const changed = { ...ref, [key]: "other" };
    expect(compareSelection(selection(first), selection({ ...first, ref: changed }))).toEqual({
      status: "changed",
      added: [changed],
      removed: [ref],
      revised: [],
    });
  });

  it("distinguishes identities that collide when joined with a delimiter", () => {
    const before = { ...ref, app: "a:b", binding: "c" };
    const after = { ...ref, app: "a", binding: "b:c" };
    expect(
      compareSelection(selection({ ...first, ref: before }), selection({ ...first, ref: after })),
    ).toEqual({
      status: "changed",
      added: [after],
      removed: [before],
      revised: [],
    });
  });
});

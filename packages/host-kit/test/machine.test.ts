import { describe, expect, it } from "vitest";
import { transition, type Row } from "../src/machine/index.ts";
import {
  checkTable,
  registerTransitionTests,
  transitionCases,
  type TableSpec,
} from "../src/testing/transition-tests.ts";

type S = "a" | "b" | "c" | "orphan";
type E = "go" | "back" | "skip";
type A = "owner" | "robot";

const rows: readonly Row<S, E, A>[] = [
  { from: ["a"], event: "go", to: "b" },
  { from: ["b"], event: "go", actors: ["robot"], to: "c" },
  { from: ["b", "c"], event: "back", actors: ["owner", "robot"], to: "a" },
];

describe("transition (lifted from reviews)", () => {
  it("moves along a row that any actor may fire", () => {
    expect(transition(rows, "a", "go")).toEqual({ ok: true, to: "b" });
    expect(transition(rows, "a", "go", "owner")).toEqual({ ok: true, to: "b" });
  });

  it("refuses an event that no row has for the state", () => {
    expect(transition(rows, "c", "go")).toEqual({ ok: false, error: "illegal_transition" });
    expect(transition(rows, "a", "skip")).toEqual({ ok: false, error: "illegal_transition" });
  });

  it("refuses an actor that the row does not list, and an anonymous caller", () => {
    expect(transition(rows, "b", "go", "owner")).toEqual({ ok: false, error: "actor_not_allowed" });
    expect(transition(rows, "b", "go")).toEqual({ ok: false, error: "actor_not_allowed" });
    expect(transition(rows, "b", "go", "robot")).toEqual({ ok: true, to: "c" });
  });
});

const spec: TableSpec<S, E, A> = {
  name: "demo",
  states: ["a", "b", "c", "orphan"],
  events: ["go", "back", "skip"],
  actors: ["owner", "robot"],
  initial: ["a"],
  rows,
};

describe("checkTable", () => {
  it("reports the state that no event path reaches, and an event no row uses", () => {
    expect(checkTable(spec)).toEqual([
      { problem: "unreachable_state", state: "orphan" },
      { problem: "unused_event", event: "skip" },
    ]);
  });

  it("reports a row that names a state, event or actor the spec does not list", () => {
    const bad = {
      ...spec,
      rows: [
        ...rows,
        { from: ["a"], event: "go" as E, to: "zzz" as S },
        { from: ["q" as S], event: "back" as E, actors: ["ghost" as A], to: "a" as S },
      ],
    };
    const problems = checkTable(bad).map((p) => p.problem);
    expect(problems).toContain("unknown_state");
    expect(problems).toContain("unknown_actor");
  });

  it("reports two rows that could both fire for the same state, event and actor", () => {
    const ambiguous = {
      ...spec,
      rows: [...rows, { from: ["a" as S], event: "go" as E, actors: ["owner" as A], to: "c" as S }],
    };
    expect(checkTable(ambiguous)).toContainEqual({
      problem: "ambiguous_rows",
      state: "a",
      event: "go",
      actor: "owner",
    });
  });

  it("does not call two rows ambiguous when their actors do not overlap", () => {
    const disjoint = {
      ...spec,
      rows: [
        { from: ["a" as S], event: "go" as E, actors: ["owner" as A], to: "b" as S },
        { from: ["a" as S], event: "go" as E, actors: ["robot" as A], to: "c" as S },
        { from: ["b" as S, "c" as S], event: "back" as E, to: "a" as S },
      ],
    };
    expect(checkTable(disjoint).map((p) => p.problem)).not.toContain("ambiguous_rows");
  });
});

describe("transitionCases", () => {
  it("names every state, event and actor combination, so each pair that is not in the table is a case", () => {
    const cases = transitionCases(spec);
    // 4 states x 3 events x (2 actors + anonymous)
    expect(cases).toHaveLength(36);
    expect(cases).toContainEqual({
      state: "a",
      event: "go",
      actor: undefined,
      expected: { ok: true, to: "b" },
    });
    expect(cases).toContainEqual({
      state: "orphan",
      event: "go",
      actor: "owner",
      expected: { ok: false, error: "illegal_transition" },
    });
    expect(cases).toContainEqual({
      state: "b",
      event: "go",
      actor: "owner",
      expected: { ok: false, error: "actor_not_allowed" },
    });
  });
});

// The generated tests, run on a table that has no problems.
const clean: TableSpec<S, E, A> = {
  ...spec,
  states: ["a", "b", "c"],
  events: ["go", "back"],
};
registerTransitionTests({ describe, it, expect }, clean);

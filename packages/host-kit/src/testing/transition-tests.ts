// Turns a transition table (machine/index.ts) into tests. A table can be wrong in two ways: in its
// shape (a row that names a state nobody declared, two rows that both fire, a state nothing reaches)
// and in what it allows. `checkTable` finds the first kind. `transitionCases` lists every state,
// event and actor combination with the answer the table must give, so a pair that is not in the table
// is a case too and must be refused. The test API is passed in, so the kit does not depend on a runner.
import { transition, type Row, type TransitionResult } from "../machine/index.ts";

export interface TableSpec<S extends string, E extends string, A extends string> {
  readonly name: string;
  readonly states: readonly S[];
  readonly events: readonly E[];
  readonly actors: readonly A[];
  /** States that can be entered from outside the table. Reachability starts here. */
  readonly initial: readonly S[];
  readonly rows: readonly Row<S, E, A>[];
}

export type TableProblem =
  | { readonly problem: "unknown_state"; readonly state: string }
  | { readonly problem: "unknown_event"; readonly event: string }
  | { readonly problem: "unknown_actor"; readonly actor: string }
  | {
      readonly problem: "ambiguous_rows";
      readonly state: string;
      readonly event: string;
      readonly actor: string | undefined;
    }
  | { readonly problem: "unreachable_state"; readonly state: string }
  | { readonly problem: "unused_event"; readonly event: string };

export function checkTable<S extends string, E extends string, A extends string>(
  spec: TableSpec<S, E, A>,
): TableProblem[] {
  const problems: TableProblem[] = [];
  const states = new Set<string>(spec.states);
  const events = new Set<string>(spec.events);
  const actors = new Set<string>(spec.actors);
  const seen = new Set<string>();
  const once = (problem: TableProblem) => {
    const key = JSON.stringify(problem);
    if (!seen.has(key)) {
      seen.add(key);
      problems.push(problem);
    }
  };

  for (const row of spec.rows) {
    for (const state of [...row.from, row.to])
      if (!states.has(state)) once({ problem: "unknown_state", state });
    if (!events.has(row.event)) once({ problem: "unknown_event", event: row.event });
    for (const actor of row.actors ?? [])
      if (!actors.has(actor)) once({ problem: "unknown_actor", actor });
  }

  // Two rows are ambiguous when one (state, event, actor) can fire both. No actor means anyone, anonymous included.
  const callers: (A | undefined)[] = [...spec.actors, undefined];
  const fires = (row: Row<S, E, A>, actor: A | undefined) =>
    row.actors === undefined || (actor !== undefined && row.actors.includes(actor));
  for (const [i, a] of spec.rows.entries()) {
    for (const b of spec.rows.slice(i + 1)) {
      if (a.event !== b.event) continue;
      for (const state of a.from.filter((s) => b.from.includes(s))) {
        for (const actor of callers) {
          if (fires(a, actor) && fires(b, actor))
            once({ problem: "ambiguous_rows", state, event: a.event, actor });
        }
      }
    }
  }

  const reached = new Set<string>(spec.initial);
  for (let grew = true; grew;) {
    grew = false;
    for (const row of spec.rows) {
      if (row.from.some((s) => reached.has(s)) && !reached.has(row.to)) {
        reached.add(row.to);
        grew = true;
      }
    }
  }
  for (const state of spec.states)
    if (!reached.has(state)) once({ problem: "unreachable_state", state });

  const used = new Set<string>(spec.rows.map((row) => row.event));
  for (const event of spec.events) if (!used.has(event)) once({ problem: "unused_event", event });
  return problems;
}

export interface TransitionCase<S extends string, E extends string, A extends string> {
  readonly state: S;
  readonly event: E;
  readonly actor: A | undefined;
  readonly expected: TransitionResult<S>;
}

/** The answer the rows give, worked out here by reading the rows, not by calling `transition`. */
export function transitionCases<S extends string, E extends string, A extends string>(
  spec: TableSpec<S, E, A>,
): TransitionCase<S, E, A>[] {
  const cases: TransitionCase<S, E, A>[] = [];
  for (const state of spec.states) {
    for (const event of spec.events) {
      const forPair = spec.rows.filter((row) => row.event === event && row.from.includes(state));
      for (const actor of [...spec.actors, undefined]) {
        const row = forPair.find(
          (r) => r.actors === undefined || (actor !== undefined && r.actors.includes(actor)),
        );
        const expected: TransitionResult<S> =
          forPair.length === 0
            ? { ok: false, error: "illegal_transition" }
            : row
              ? { ok: true, to: row.to }
              : { ok: false, error: "actor_not_allowed" };
        cases.push({ state, event, actor, expected });
      }
    }
  }
  return cases;
}

/** The part of a test runner that `registerTransitionTests` needs. Vitest and Jest both fit. */
export interface TestApi {
  describe(name: string, body: () => void): void;
  it(name: string, body: () => void): void;
  expect(actual: unknown): { toEqual(expected: unknown): void };
}

/** One test for the table's shape, then one per event that checks every state and actor against the table. */
export function registerTransitionTests<S extends string, E extends string, A extends string>(
  api: TestApi,
  spec: TableSpec<S, E, A>,
): void {
  const cases = transitionCases(spec);
  api.describe(`${spec.name} transition table`, () => {
    api.it("has no structural problem", () => {
      api.expect(checkTable(spec)).toEqual([]);
    });
    for (const event of spec.events) {
      api.it(`${event}: fires only where the table says, and is refused everywhere else`, () => {
        for (const c of cases.filter((candidate) => candidate.event === event)) {
          api.expect({ ...c, actual: transition(spec.rows, c.state, c.event, c.actor) }).toEqual({
            ...c,
            actual: c.expected,
          });
        }
      });
    }
  });
}

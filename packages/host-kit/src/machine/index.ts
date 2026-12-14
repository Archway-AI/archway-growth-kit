// One way to write a state machine: a table of rows. Anything not in the table is refused, so a
// new state or event cannot become legal by accident. The tables are the source of truth that
// the service calls; the spec's tables are copied by hand into the tests.
//
// Lifted without change from archway-reviews (`src/domain/machine.ts`), so every app uses one helper.
// `testing/transition-tests.ts` turns a table into tests.

export type TransitionResult<S extends string> =
  | { readonly ok: true; readonly to: S }
  | { readonly ok: false; readonly error: "illegal_transition" | "actor_not_allowed" };

export interface Row<S extends string, E extends string, A extends string> {
  readonly from: readonly S[];
  readonly event: E;
  /** When omitted, any actor may fire the row. */
  readonly actors?: readonly A[];
  readonly to: S;
}

export function transition<S extends string, E extends string, A extends string>(
  rows: readonly Row<S, E, A>[],
  from: S,
  event: E,
  actor?: A,
): TransitionResult<S> {
  const candidates = rows.filter((row) => row.event === event && row.from.includes(from));
  if (candidates.length === 0) return { ok: false, error: "illegal_transition" };
  const row = candidates.find(
    (candidate) => candidate.actors === undefined || (actor && candidate.actors.includes(actor)),
  );
  return row ? { ok: true, to: row.to } : { ok: false, error: "actor_not_allowed" };
}

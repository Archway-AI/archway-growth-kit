import { describe, expect, it } from "vitest";
import {
  INSTALL_ACTORS,
  INSTALL_EVENTS,
  INSTALL_SPEC,
  INSTALL_STATES,
  transitionInstall,
  type InstallActor,
  type InstallEvent,
  type InstallState,
} from "../src/machine/install.ts";
import { registerTransitionTests } from "../src/testing/transition-tests.ts";

// The generated tests: structure, then every row, then every pair that is not in the table.
registerTransitionTests({ describe, it, expect }, INSTALL_SPEC);

// Independent reference copy of the install state machine rows, kept apart from the table in src. If the table
// drifts from the document, one of these fails.
const DOCUMENT_ROWS: readonly [InstallState, InstallEvent, InstallActor, InstallState][] = [
  // "The normal path is granted, bound, installed, subscribed, loading, active." (transition 1)
  ["absent", "code_exchanged", "shop_owner", "granted"],
  ["granted", "bound", "base_member", "bound"],
  ["bound", "module_installed", "system", "installed"],
  ["installed", "webhooks_subscribed", "system", "subscribed"],
  ["subscribed", "load_started", "system", "loading"],
  ["loading", "load_finished", "system", "active"],
  // `scope_drift`
  ["active", "scope_needed", "system", "scope_drift"],
  ["scope_drift", "scope_granted", "shop_owner", "active"],
  // `suspended`
  ["active", "suspend", "base", "suspended"],
  ["loading", "suspend", "system", "suspended"],
  ["suspended", "resume", "base", "installed"],
  // Transition 2: a failure before `bound` uninstalls the app on the host.
  ["granted", "bind_refused", "system", "uninstalled"],
  // Transition 3: a grant that stays in `granted` is uninstalled.
  ["granted", "grant_timed_out", "system", "uninstalled"],
  // `uninstalled`: the host sends app/uninstalled, from any live state.
  ["granted", "host_uninstalled", "host", "uninstalled"],
  ["active", "host_uninstalled", "host", "uninstalled"],
  ["suspended", "host_uninstalled", "host", "uninstalled"],
  // Transition 4: an org admin removes the module.
  ["bound", "module_removed", "org_admin", "uninstalled"],
  ["active", "module_removed", "org_admin", "uninstalled"],
  // Rules the document states in words, not as rows. Each is a choice that the table records:
  // `suspended` is "Base disables the module, the connector service revokes the token, or Base is down", so any live module state can suspend.
  ["bound", "suspend", "base", "suspended"],
  ["bound", "suspend", "system", "suspended"],
  ["installed", "suspend", "base", "suspended"],
  ["installed", "suspend", "system", "suspended"],
  ["subscribed", "suspend", "base", "suspended"],
  ["subscribed", "suspend", "system", "suspended"],
  ["loading", "suspend", "base", "suspended"],
  ["active", "suspend", "system", "suspended"],
  ["scope_drift", "suspend", "base", "suspended"],
  ["scope_drift", "suspend", "system", "suspended"],
  // Whoever can suspend can resume. A resume goes to `installed`, so the module loads again (a choice: the document names no state).
  ["suspended", "resume", "system", "installed"],
  // "The host sends app/uninstalled, from any live state", and a repeated delivery changes nothing.
  ["bound", "host_uninstalled", "host", "uninstalled"],
  ["installed", "host_uninstalled", "host", "uninstalled"],
  ["subscribed", "host_uninstalled", "host", "uninstalled"],
  ["loading", "host_uninstalled", "host", "uninstalled"],
  ["scope_drift", "host_uninstalled", "host", "uninstalled"],
  ["uninstalled", "host_uninstalled", "host", "uninstalled"],
  // Transition 4: an org admin removes the module, from any state that has one.
  ["installed", "module_removed", "org_admin", "uninstalled"],
  ["subscribed", "module_removed", "org_admin", "uninstalled"],
  ["loading", "module_removed", "org_admin", "uninstalled"],
  ["scope_drift", "module_removed", "org_admin", "uninstalled"],
  ["suspended", "module_removed", "org_admin", "uninstalled"],
  // Transition 6: reinstall from `uninstalled` returns to `granted`.
  ["uninstalled", "code_exchanged", "shop_owner", "granted"],
];

describe("install state machine transition specification", () => {
  it.each(DOCUMENT_ROWS)("%s + %s by %s -> %s", (from, event, actor, to) => {
    expect(transitionInstall(from, event, actor)).toEqual({ ok: true, to });
  });

  it("allows nothing the document does not list: every other (state, event, actor) is refused", () => {
    // The generated tests read the answer from the same lookup the helper uses, so a wrong extra row passes them.
    // This one checks the whole space against the hand-copied rows only.
    const allowed = new Map(
      DOCUMENT_ROWS.map(([from, event, actor, to]) => [`${from}|${event}|${actor}`, to]),
    );
    const surprises: string[] = [];
    for (const from of INSTALL_STATES)
      for (const event of INSTALL_EVENTS)
        for (const actor of INSTALL_ACTORS) {
          const got = transitionInstall(from, event, actor);
          const want = allowed.get(`${from}|${event}|${actor}`);
          if (want === undefined ? got.ok : !got.ok || got.to !== want)
            surprises.push(`${from} + ${event} by ${actor} -> ${got.ok ? got.to : got.error}`);
        }
    expect(surprises).toEqual([]);
  });

  it("walks the normal path to active", () => {
    const path: [InstallEvent, InstallActor][] = [
      ["code_exchanged", "shop_owner"],
      ["bound", "base_member"],
      ["module_installed", "system"],
      ["webhooks_subscribed", "system"],
      ["load_started", "system"],
      ["load_finished", "system"],
    ];
    let state: InstallState = "absent";
    for (const [event, actor] of path) {
      const next = transitionInstall(state, event, actor);
      if (!next.ok) throw new Error(`${state} + ${event} refused`);
      state = next.to;
    }
    expect(state).toBe("active");
  });

  it("cannot reach a bound workspace without a Base member (the binding rule)", () => {
    expect(transitionInstall("granted", "bound", "shop_owner")).toEqual({
      ok: false,
      error: "actor_not_allowed",
    });
    expect(transitionInstall("granted", "bound", "system")).toEqual({
      ok: false,
      error: "actor_not_allowed",
    });
  });

  it("cannot skip the history load", () => {
    expect(transitionInstall("subscribed", "load_finished", "system")).toEqual({
      ok: false,
      error: "illegal_transition",
    });
  });

  it("never runs backwards out of `uninstalled` except by a new grant", () => {
    for (const event of [
      "bound",
      "module_installed",
      "resume",
      "load_finished",
      "suspend",
    ] as const) {
      for (const actor of [
        "host",
        "shop_owner",
        "base_member",
        "org_admin",
        "base",
        "system",
      ] as const) {
        expect(transitionInstall("uninstalled", event, actor).ok).toBe(false);
      }
    }
  });

  it("treats a repeated app/uninstalled as done, not as an error", () => {
    expect(transitionInstall("uninstalled", "host_uninstalled", "host")).toEqual({
      ok: true,
      to: "uninstalled",
    });
  });
});

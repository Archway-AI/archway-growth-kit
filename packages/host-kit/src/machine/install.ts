// The install state machine: one per (shop key, app). This file
// holds the transition table only. Persistence and side effects live in the consuming app.
//
// Comment labels ("row" and "T1" to "T6") identify the corresponding transition cases.
import { transition, type Row, type TransitionResult } from "./index.ts";
import type { TableSpec } from "../testing/transition-tests.ts";

export const INSTALL_STATES = [
  /** No install row. The only state that comes before `granted`. */
  "absent",
  "granted",
  "bound",
  "installed",
  "subscribed",
  "loading",
  "active",
  "scope_drift",
  "suspended",
  "uninstalled",
] as const;
export type InstallState = (typeof INSTALL_STATES)[number];

export const INSTALL_EVENTS = [
  "code_exchanged",
  "bound",
  "bind_refused",
  "grant_timed_out",
  "module_installed",
  "webhooks_subscribed",
  "load_started",
  "load_finished",
  "scope_needed",
  "scope_granted",
  "suspend",
  "resume",
  "host_uninstalled",
  "module_removed",
] as const;
export type InstallEvent = (typeof INSTALL_EVENTS)[number];

export const INSTALL_ACTORS = [
  /** The host, by webhook. */
  "host",
  /** The shop owner, in the host's consent screen. */
  "shop_owner",
  /** A signed-in Base member. */
  "base_member",
  "org_admin",
  /** Base: it disables a module or it is down for writes. */
  "base",
  /** The app's own steps and timers. */
  "system",
] as const;
export type InstallActor = (typeof INSTALL_ACTORS)[number];

type R = Row<InstallState, InstallEvent, InstallActor>;

/** States in which a host grant and a bound workspace both exist. A module may exist from `installed`. */
const BOUND_ONWARD = [
  "bound",
  "installed",
  "subscribed",
  "loading",
  "active",
  "scope_drift",
  "suspended",
] as const;

export const INSTALL_ROWS: readonly R[] = [
  // Row `granted`: "A shop owner approves the app on the host, and the code is exchanged."
  // T6: "From `uninstalled`, a new grant returns the app to `granted`."
  {
    from: ["absent", "uninstalled"],
    event: "code_exchanged",
    actors: ["shop_owner"],
    to: "granted",
  },
  // Row `bound`: "A signed-in Base member binds the shop key to a workspace."
  { from: ["granted"], event: "bound", actors: ["base_member"], to: "bound" },
  // Row `bound`: "Refused if the key is bound in another org". T2: "A failure before `bound` uninstalls the app on the host."
  { from: ["granted"], event: "bind_refused", actors: ["system"], to: "uninstalled" },
  // T3: "A grant that stays in `granted` for 24 hours (a guess) is uninstalled."
  { from: ["granted"], event: "grant_timed_out", actors: ["system"], to: "uninstalled" },
  // Row `installed`: "Base installs the module in that workspace."
  { from: ["bound"], event: "module_installed", actors: ["system"], to: "installed" },
  // Row `subscribed`: "The app subscribes to the webhooks its granted scopes allow."
  { from: ["installed"], event: "webhooks_subscribed", actors: ["system"], to: "subscribed" },
  // Row `loading`: "The history load runs, by paged queries."
  { from: ["subscribed"], event: "load_started", actors: ["system"], to: "loading" },
  // Row `active`: "The load ends."
  { from: ["loading"], event: "load_finished", actors: ["system"], to: "active" },
  // Row `scope_drift`: "A module version needs a scope that the owner has not granted."
  { from: ["active"], event: "scope_needed", actors: ["system"], to: "scope_drift" },
  // Row `scope_drift`: "Back to `active` when granted." The owner grants it on the consent screen.
  { from: ["scope_drift"], event: "scope_granted", actors: ["shop_owner"], to: "active" },
  // Row `suspended`: "Base disables the module, the connector service revokes the token, or Base is down for writes."
  {
    from: BOUND_ONWARD.filter((s) => s !== "suspended"),
    event: "suspend",
    actors: ["base", "system"],
    to: "suspended",
  },
  // The document gives no way out of `suspended`. Rule chosen here: resume at `installed`. Each step is
  // idempotent ("Each step is idempotent, so a retry after a crash reaches the same state"), so the
  // subscribe and the load run again and nothing starts from a stale state.
  { from: ["suspended"], event: "resume", actors: ["base", "system"], to: "installed" },
  // Row `uninstalled`: "The host sends `app/uninstalled`." From any state that holds a grant. The webhook
  // is at-least-once, so a repeat from `uninstalled` stays there.
  {
    from: ["granted", ...BOUND_ONWARD, "uninstalled"],
    event: "host_uninstalled",
    actors: ["host"],
    to: "uninstalled",
  },
  // T4: "An org admin who removes the module in Base makes the app call `appUninstall` on the host first. Then the state is `uninstalled`."
  // From `bound` on, because T2 says that after `bound` the state holds "until it succeeds or an org admin removes the module".
  { from: BOUND_ONWARD, event: "module_removed", actors: ["org_admin"], to: "uninstalled" },
];

export const INSTALL_SPEC: TableSpec<InstallState, InstallEvent, InstallActor> = {
  name: "install",
  states: INSTALL_STATES,
  events: INSTALL_EVENTS,
  actors: INSTALL_ACTORS,
  initial: ["absent"],
  rows: INSTALL_ROWS,
};

export const transitionInstall = (
  from: InstallState,
  event: InstallEvent,
  actor?: InstallActor,
): TransitionResult<InstallState> => transition(INSTALL_ROWS, from, event, actor);

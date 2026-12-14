// Table-driven state machine for WorkflowRun lifecycles, verified via @archwayai/host-kit/testing.
import type { Row } from "@archwayai/host-kit/machine";
import type { WorkflowStatus } from "./types.ts";

export const WORKFLOW_STATES = [
  "queued",
  "running",
  "sleeping",
  "waiting_signal",
  "completed",
  "failed",
  "cancelled",
  "unknown_interrupted",
] as const satisfies readonly WorkflowStatus[];

export const WORKFLOW_EVENTS = [
  "claim",
  "sleep",
  "wait_signal",
  "wake",
  "signal_received",
  "retry",
  "lease_expired",
  "side_effect_interrupted",
  "complete",
  "fail",
  "cancel",
] as const;

export type WorkflowEvent = (typeof WORKFLOW_EVENTS)[number];

export const WORKFLOW_ACTORS = ["worker", "system", "caller"] as const;
export type WorkflowActor = (typeof WORKFLOW_ACTORS)[number];

export const WORKFLOW_RUN_ROWS: readonly Row<WorkflowStatus, WorkflowEvent, WorkflowActor>[] = [
  { from: ["queued"], event: "claim", actors: ["worker"], to: "running" },
  { from: ["running"], event: "sleep", actors: ["worker"], to: "sleeping" },
  { from: ["running"], event: "wait_signal", actors: ["worker"], to: "waiting_signal" },
  {
    from: ["sleeping", "waiting_signal"],
    event: "wake",
    actors: ["worker", "system"],
    to: "queued",
  },
  {
    from: ["waiting_signal"],
    event: "signal_received",
    actors: ["caller", "system"],
    to: "queued",
  },
  { from: ["running"], event: "retry", actors: ["worker"], to: "queued" },
  { from: ["running"], event: "lease_expired", actors: ["system"], to: "queued" },
  {
    from: ["running"],
    event: "side_effect_interrupted",
    actors: ["worker", "system"],
    to: "unknown_interrupted",
  },
  { from: ["running"], event: "complete", actors: ["worker"], to: "completed" },
  { from: ["running"], event: "fail", actors: ["worker"], to: "failed" },
  {
    from: ["queued", "running", "sleeping", "waiting_signal"],
    event: "cancel",
    actors: ["caller", "system"],
    to: "cancelled",
  },
];

export const WORKFLOW_RUN_SPEC = {
  name: "WorkflowRun",
  states: WORKFLOW_STATES,
  events: WORKFLOW_EVENTS,
  actors: WORKFLOW_ACTORS,
  initial: ["queued"] as const,
  rows: WORKFLOW_RUN_ROWS,
};

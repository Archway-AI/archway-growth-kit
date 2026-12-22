import {
  isPlainRecord,
  readActor,
  readChoice,
  readId,
  readLink,
  readMatch,
  readNullableId,
  readRecord,
  readText,
  readTime,
  rejectExtraKeys,
  type ConsoleActorRef,
  type ConsoleAppValidationIssue,
} from "./internal.ts";
import { APP_SLUG_RE } from "./manifest.ts";

export type { ConsoleActorRef };

export const CONSOLE_AGENT_ACTION_SCHEMA_ID = "archway.console-agent-action.v1" as const;

export const CONSOLE_AGENT_ACTION_STATES = [
  "waiting",
  "running",
  "done",
  "failed",
  "unknown",
  "declined",
  "expired",
  "undone",
] as const;
export type ConsoleAgentActionState = (typeof CONSOLE_AGENT_ACTION_STATES)[number];

export const CONSOLE_UNDO_KINDS = ["any_time", "until", "until_sent", "never"] as const;

export type ConsoleUndo =
  | { readonly kind: "until"; readonly at: string }
  | { readonly kind: "any_time" | "until_sent" | "never"; readonly at?: never };

export type ConsolePersonRef = ConsoleActorRef & { readonly kind: "person" };
export type ConsoleAgentRef = ConsoleActorRef & { readonly kind: "agent" };

type StateField =
  | "approvedBy"
  | "declinedBy"
  | "startedAt"
  | "endedAt"
  | "checkedAt"
  | "canStop"
  | "receiptId"
  | "undo"
  | "reason"
  | "retry";

/** One state with its own fields. The fields of the other states are not allowed. */
type InState<S extends ConsoleAgentActionState, F> = { readonly state: S } & Readonly<F> & {
    readonly [K in Exclude<StateField, keyof F>]?: never;
  };

/** `approvedBy` is null when a rule allowed the action, and `declinedBy` when a rule refused it. */
interface Approval {
  approvedBy: ConsolePersonRef | null;
}

export type ConsoleAgentActionOutcome =
  | InState<"waiting", Record<never, never>>
  | InState<"running", Approval & { startedAt: string | null; canStop: boolean }>
  | InState<"done", Approval & { endedAt: string; receiptId: string; undo: ConsoleUndo }>
  | InState<"failed", Approval & { endedAt: string; reason: string; retry: string | null }>
  /** The result could not be confirmed, so it is neither done nor failed. */
  | InState<"unknown", Approval & { checkedAt: string; reason: string }>
  | InState<"declined", { declinedBy: ConsolePersonRef | null; endedAt: string }>
  | InState<"expired", { endedAt: string }>
  | InState<"undone", Approval & { endedAt: string; receiptId: string }>;

export interface ConsoleAgentActionFields {
  readonly schema: typeof CONSOLE_AGENT_ACTION_SCHEMA_ID;
  readonly id: string;
  readonly agent: ConsoleAgentRef;
  /** Null when the agent ran on a schedule. */
  readonly askedBy: ConsolePersonRef | null;
  readonly app: string;
  readonly storeId: string | null;
  readonly change: { readonly title: string; readonly detail?: string | undefined };
  readonly createdAt: string;
}

export type ConsoleAgentAction = ConsoleAgentActionFields & ConsoleAgentActionOutcome;

export type ConsoleAgentActionResult =
  | { readonly ok: true; readonly action: ConsoleAgentAction }
  | { readonly ok: false; readonly issues: readonly ConsoleAppValidationIssue[] };

function readUndo(value: unknown, issues: ConsoleAppValidationIssue[]): ConsoleUndo {
  if (!isPlainRecord(value)) {
    issues.push({ path: "undo", message: "Must be an object." });
    return { kind: "never" };
  }
  const kind = readChoice(value["kind"], CONSOLE_UNDO_KINDS, "undo.kind", issues) ?? "never";
  const undo: ConsoleUndo =
    kind === "until" ? { kind, at: readTime(value["at"], "undo.at", issues) } : { kind };
  rejectExtraKeys(value, new Set(Object.keys(undo)), "undo", issues);
  return Object.freeze(undo);
}

function readOutcome(
  state: ConsoleAgentActionState,
  value: Record<string, unknown>,
  issues: ConsoleAppValidationIssue[],
): ConsoleAgentActionOutcome {
  const decidedBy = (key: "approvedBy" | "declinedBy") =>
    value[key] === null ? null : readActor(value[key], ["person"], key, issues);
  const endedAt = () => readTime(value["endedAt"], "endedAt", issues);
  const reason = () => readText(value["reason"], "reason", 500, issues);
  const receiptId = () => readId(value["receiptId"], "receiptId", issues);

  switch (state) {
    case "waiting":
      return { state };
    case "running":
      if (typeof value["canStop"] !== "boolean") {
        issues.push({ path: "canStop", message: "Must be true or false." });
      }
      return {
        state,
        approvedBy: decidedBy("approvedBy"),
        startedAt:
          value["startedAt"] === null ? null : readTime(value["startedAt"], "startedAt", issues),
        canStop: value["canStop"] === true,
      };
    case "done":
      return {
        state,
        approvedBy: decidedBy("approvedBy"),
        endedAt: endedAt(),
        receiptId: receiptId(),
        undo: readUndo(value["undo"], issues),
      };
    case "failed":
      return {
        state,
        approvedBy: decidedBy("approvedBy"),
        endedAt: endedAt(),
        reason: reason(),
        retry: value["retry"] === null ? null : readLink(value["retry"], "retry", issues),
      };
    case "unknown":
      return {
        state,
        approvedBy: decidedBy("approvedBy"),
        checkedAt: readTime(value["checkedAt"], "checkedAt", issues),
        reason: reason(),
      };
    case "declined":
      return {
        state,
        declinedBy: decidedBy("declinedBy"),
        endedAt: endedAt(),
      };
    case "expired":
      return { state, endedAt: endedAt() };
    case "undone":
      return {
        state,
        approvedBy: decidedBy("approvedBy"),
        endedAt: endedAt(),
        receiptId: receiptId(),
      };
  }
}

/** Validates one `archway.console-agent-action.v1` action. */
export function validateAgentAction(value: unknown): ConsoleAgentActionResult {
  if (!isPlainRecord(value)) {
    return { ok: false, issues: [{ path: "", message: "Agent action must be a JSON object." }] };
  }
  const issues: ConsoleAppValidationIssue[] = [];
  if (value["schema"] !== CONSOLE_AGENT_ACTION_SCHEMA_ID) {
    issues.push({
      path: "schema",
      message: `schema must equal "${CONSOLE_AGENT_ACTION_SCHEMA_ID}".`,
    });
  }
  const state = readChoice(value["state"], CONSOLE_AGENT_ACTION_STATES, "state", issues);
  if (state === undefined) return { ok: false, issues: Object.freeze(issues) };

  const change = readRecord(value["change"], "change", ["title", "detail"], issues);
  const action: ConsoleAgentAction = {
    schema: CONSOLE_AGENT_ACTION_SCHEMA_ID,
    id: readId(value["id"], "id", issues),
    agent: readActor(value["agent"], ["agent"], "agent", issues),
    askedBy:
      value["askedBy"] === null ? null : readActor(value["askedBy"], ["person"], "askedBy", issues),
    app: readMatch(value["app"], APP_SLUG_RE, "app", "app must be an app slug.", issues),
    storeId: readNullableId(value["storeId"], "storeId", issues),
    change: Object.freeze({
      title: readText(change["title"], "change.title", 160, issues),
      ...(change["detail"] !== undefined
        ? { detail: readText(change["detail"], "change.detail", 500, issues) }
        : {}),
    }),
    createdAt: readTime(value["createdAt"], "createdAt", issues),
    ...readOutcome(state, value, issues),
  };
  // `action` holds exactly the fields of this state, so any other key in the input is unknown.
  rejectExtraKeys(value, new Set(Object.keys(action)), "", issues);

  if (issues.length > 0) return { ok: false, issues: Object.freeze(issues) };
  return { ok: true, action: Object.freeze(action) };
}

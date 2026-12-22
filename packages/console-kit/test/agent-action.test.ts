import { describe, expect, it } from "vitest";
import {
  CONSOLE_AGENT_ACTION_SCHEMA_ID,
  validateAgentAction,
  type ConsoleAgentAction,
  type ConsoleAgentActionFields,
  type ConsoleAgentActionOutcome,
  type ConsoleAgentActionState,
  type ConsoleUndo,
} from "../src/agent-action.ts";

const PERSON = { kind: "person", id: "console:usr_1" } as const;
const AGENT = { kind: "agent", id: "agent_ops" } as const;
const AT = "2026-12-21T10:20:00Z";

const BASE: ConsoleAgentActionFields = {
  schema: CONSOLE_AGENT_ACTION_SCHEMA_ID,
  id: "act_refund_42",
  agent: AGENT,
  askedBy: PERSON,
  app: "commerce",
  storeId: "store_north",
  change: { title: "Refund order 42", detail: "The parcel arrived damaged." },
  createdAt: "2026-12-21T10:14:00.250Z",
};

const STATES = {
  waiting: { state: "waiting" },
  running: { state: "running", approvedBy: PERSON, startedAt: null, canStop: true },
  done: {
    state: "done",
    approvedBy: "rule",
    endedAt: AT,
    receiptId: "rcpt_1",
    undo: { kind: "until", at: "2026-12-22T10:20:00Z" },
  },
  failed: {
    state: "failed",
    approvedBy: PERSON,
    endedAt: AT,
    reason: "The card was closed.",
    retry: "/orders/42?step=refund",
  },
  unknown: { state: "unknown", approvedBy: PERSON, checkedAt: AT, reason: "No reply in time." },
  declined: { state: "declined", declinedBy: PERSON, endedAt: AT },
  expired: { state: "expired", endedAt: AT },
  undone: { state: "undone", approvedBy: PERSON, endedAt: AT, receiptId: "rcpt_2" },
} as const satisfies Record<ConsoleAgentActionState, ConsoleAgentActionOutcome>;

function accepts(overrides: object, state: ConsoleAgentActionState = "waiting"): boolean {
  return validateAgentAction({ ...BASE, ...STATES[state], ...overrides }).ok;
}

function withAgent(id: string): boolean {
  return accepts({ agent: { kind: "agent", id } });
}

describe("validateAgentAction", () => {
  it("accepts an action in each state and returns it unchanged", () => {
    for (const outcome of Object.values(STATES)) {
      const input = { ...BASE, ...outcome };
      expect(validateAgentAction(input)).toEqual({ ok: true, action: input });
    }
  });

  it("accepts an action that nobody asked for, with no app and no store", () => {
    expect(accepts({ askedBy: null, app: null, storeId: null })).toBe(true);
  });

  it("tells a rule that decided from an action that nothing approved", () => {
    expect(accepts({ approvedBy: "rule" }, "done")).toBe(true);
    expect(accepts({ approvedBy: null }, "done")).toBe(true);
    expect(accepts({ approvedBy: "policy" }, "done")).toBe(false);
    expect(accepts({ declinedBy: "rule" }, "declined")).toBe(true);
    expect(accepts({ declinedBy: null }, "declined")).toBe(false);
  });

  it("rejects an agent as the approver or the person who declined", () => {
    expect(accepts({ approvedBy: AGENT }, "running")).toBe(false);
    expect(accepts({ approvedBy: AGENT }, "done")).toBe(false);
    expect(accepts({ declinedBy: AGENT }, "declined")).toBe(false);
    expect(accepts({ approvedBy: { kind: "person", id: AGENT.id } }, "done")).toBe(false);
  });

  it("rejects an agent field that is a person, and a person field that is an agent", () => {
    expect(accepts({ agent: PERSON })).toBe(false);
    expect(accepts({ askedBy: AGENT })).toBe(false);
  });

  it("drops the fields of another state and fields it does not know", () => {
    const input = { ...BASE, ...STATES.waiting };
    const extra = { receiptId: "rcpt_1", approvedBy: PERSON, note: "x" };
    expect(validateAgentAction({ ...input, ...extra })).toEqual({ ok: true, action: input });
  });

  it("rejects a state without all of its fields", () => {
    for (const [state, outcome] of Object.entries(STATES)) {
      for (const field of Object.keys(outcome)) {
        const input: Record<string, unknown> = { ...BASE, ...outcome };
        delete input[field];
        expect(validateAgentAction(input).ok, `${state} without ${field}`).toBe(false);
      }
    }
  });

  it("accepts each kind of undo, and a time only for until", () => {
    for (const kind of ["any_time", "until_sent", "never"]) {
      const res = validateAgentAction({ ...BASE, ...STATES.done, undo: { kind, at: AT } });
      expect(res.ok && res.action.undo, kind).toEqual({ kind });
    }
    expect(accepts({ undo: { kind: "until" } }, "done")).toBe(false);
    expect(accepts({ undo: { kind: "later" } }, "done")).toBe(false);
  });

  it("rejects unsafe links, control characters and email ids", () => {
    expect(accepts({ retry: null }, "failed")).toBe(true);
    expect(accepts({ app: null, retry: null }, "failed")).toBe(true);
    expect(accepts({ app: null, retry: "/orders/42" }, "failed")).toBe(false);
    expect(accepts({ retry: "https://example.com/retry" }, "failed")).toBe(false);
    expect(accepts({ retry: "/orders/../admin" }, "failed")).toBe(false);
    expect(accepts({ change: { title: "Refund\u0000" } })).toBe(false);
    expect(accepts({ id: "sam@example.com" })).toBe(false);
  });

  it("takes an agent id as its owner wrote it, but not an email address", () => {
    expect(withAgent("Claude Code")).toBe(true);
    expect(withAgent("x".repeat(128))).toBe(true);
    for (const id of [
      "",
      " ops",
      "ops@example.com",
      "ops\u202e",
      "a\u2028b",
      "ops\u3164",
      "\u2800",
      "x".repeat(129),
    ]) {
      expect(withAgent(id), JSON.stringify(id)).toBe(false);
    }
  });

  it("does not type-check an illegal state", () => {
    const wide = { ...BASE, ...STATES.waiting, receiptId: "rcpt_1" };
    // @ts-expect-error a waiting action has no receipt, even when it arrives through a variable
    const claimed: ConsoleAgentAction = wide;
    // @ts-expect-error an agent can never be the approver
    const selfApproved: ConsoleAgentAction = { ...BASE, ...STATES.running, approvedBy: AGENT };

    const res = validateAgentAction(claimed);
    expect(res.ok && res.action).not.toHaveProperty("receiptId");
    expect(validateAgentAction(selfApproved).ok).toBe(false);
  });

  it("does not type-check an illegal undo", () => {
    const wide = { kind: "never" as const, at: AT };
    // @ts-expect-error only "until" has a time
    const undo: ConsoleUndo = wide;

    expect(undo.kind).toBe("never");
  });
});

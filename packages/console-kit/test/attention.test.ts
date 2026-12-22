import { describe, expect, it } from "vitest";
import {
  CONSOLE_ATTENTION_SCHEMA_ID,
  parseAttentionReport,
  summarizeAttention,
  type ConsoleAttentionItem,
  type ConsoleAttentionReportItem,
} from "../src/attention.ts";

const AGENT = { kind: "agent", id: "agent_ops" } as const;
const SINCE = "2026-12-21T10:14:00Z";

function fields(id: string, since: string = SINCE) {
  return { id, storeId: "store_north", title: `Item ${id}`, since, link: `/items/${id}` };
}

function due(id: string): ConsoleAttentionReportItem {
  return { ...fields(id), kind: "due", due: "2026-12-22T17:00:00.000Z" };
}

function problem(id: string): ConsoleAttentionReportItem {
  return { ...fields(id), kind: "problem" };
}

function request(id: string, actionId: string, since?: string): ConsoleAttentionReportItem {
  return { ...fields(id, since), kind: "request", actionId, from: AGENT };
}

function suggestion(id: string, actionId: string): ConsoleAttentionReportItem {
  return { ...fields(id), kind: "suggestion", actionId, from: AGENT };
}

function report(items: readonly unknown[]) {
  return { schema: CONSOLE_ATTENTION_SCHEMA_ID, items };
}

function parsed(app: string, items: readonly unknown[]): readonly ConsoleAttentionItem[] {
  const res = parseAttentionReport(report(items), { app });
  if (!res.ok) throw new Error(JSON.stringify(res.issues));
  return res.items;
}

function accepts(item: unknown): boolean {
  return parseAttentionReport(report([item]), { app: "commerce" }).ok;
}

function permutations<T>(list: readonly T[]): T[][] {
  if (list.length <= 1) return [[...list]];
  return list.flatMap((head, index) =>
    permutations(list.toSpliced(index, 1)).map((tail) => [head, ...tail]),
  );
}

describe("parseAttentionReport", () => {
  it("stamps the app that was asked on each item", () => {
    const items = parsed("helpdesk", [due("t1"), problem("t2")]);
    expect(items.map((item) => item.app)).toEqual(["helpdesk", "helpdesk"]);
  });

  it("rejects an item that names its own app", () => {
    expect(accepts(due("a"))).toBe(true);
    expect(accepts({ ...due("a"), app: "commerce" })).toBe(false);
  });

  it("rejects fields that the kind does not have", () => {
    expect(accepts({ ...suggestion("a", "act_1"), due: SINCE })).toBe(false);
    expect(accepts({ ...problem("a"), actionId: "act_1" })).toBe(false);
    expect(accepts({ ...due("a"), from: AGENT })).toBe(false);
    expect(accepts({ ...fields("a"), kind: "due" })).toBe(false);
    expect(accepts({ ...fields("a"), kind: "request", from: AGENT })).toBe(false);
    expect(accepts({ ...fields("a"), kind: "reminder" })).toBe(false);
  });

  it("accepts root-relative links with a query", () => {
    for (const link of ["/", "/orders", "/orders/42?tab=refunds&from=list", "/a/console:abc"]) {
      expect(accepts({ ...due("a"), link }), link).toBe(true);
    }
  });

  it("rejects absolute, protocol-relative and traversal links", () => {
    for (const link of [
      "https://example.com/orders",
      "javascript:alert(1)",
      "orders",
      "//example.com",
      "/\\example.com",
      "/orders/../admin",
      "/orders/./1",
      "/orders/%2e%2e/admin",
      "/orders//1",
      "/orders/",
      "/orders#top",
      "/orders?next=//example.com",
      "/orders?a=1?b=2",
      "/orders\n",
    ]) {
      expect(accepts({ ...due("a"), link }), link).toBe(false);
    }
  });

  it("rejects __proto__ keys and control characters", () => {
    const polluted = JSON.parse(`{"__proto__": {}, ${JSON.stringify(due("a")).slice(1)}`);
    expect(accepts(polluted)).toBe(false);
    expect(accepts({ ...due("a"), title: "Two\nlines" })).toBe(false);
    expect(accepts({ ...due("a"), detail: "bell\u0007" })).toBe(false);
  });

  it("rejects email addresses as ids and names as person ids", () => {
    expect(accepts({ ...due("a"), id: "sam@example.com" })).toBe(false);
    for (const id of ["sam@example.com", "console:sam@example.com", "Sam"]) {
      const from = { kind: "person", id };
      expect(accepts({ ...request("a", "act_1"), from }), id).toBe(false);
    }
    const from = { kind: "person", id: "console:usr_1" };
    expect(accepts({ ...request("a", "act_1"), from })).toBe(true);
  });

  it("rejects times that are not real UTC times", () => {
    for (const since of [
      "2026-02-30T10:00:00Z",
      "2026-12-21T24:00:00Z",
      "2026-12-21T10:14:00+01:00",
      "2026-12-21T10:14Z",
      "2026-12-21",
    ]) {
      expect(accepts({ ...due("a"), since }), since).toBe(false);
    }
  });

  it("rejects a repeated id, a wrong schema and an oversized list", () => {
    const app = { app: "commerce" };
    expect(parseAttentionReport(report([due("a"), problem("a")]), app).ok).toBe(false);
    expect(parseAttentionReport({ schema: "v2", items: [] }, app).ok).toBe(false);
    const many = Array.from({ length: 501 }, (_, index) => due(`a${index}`));
    expect(parseAttentionReport(report(many), app).ok).toBe(false);
  });

  it("does not type-check an item with another kind's fields", () => {
    const base = { ...fields("a"), kind: "suggestion" as const, actionId: "act_1", from: AGENT };
    const legal: ConsoleAttentionReportItem = base;
    // @ts-expect-error nothing waits for a suggestion, so it has no due
    const dated: ConsoleAttentionReportItem = { ...base, due: SINCE };
    const nagging = { ...base, due: SINCE };
    // @ts-expect-error a suggestion has no due, even when it arrives through a variable
    const held: ConsoleAttentionReportItem = nagging;
    const wide = { ...fields("a"), kind: "due" as const, due: SINCE, actionId: "act_1" };
    // @ts-expect-error a due item has no actionId, even when it arrives through a variable
    const linked: ConsoleAttentionReportItem = wide;

    expect(accepts(legal)).toBe(true);
    expect(accepts(dated)).toBe(false);
    expect(accepts(held)).toBe(false);
    expect(accepts(linked)).toBe(false);
  });
});

describe("summarizeAttention", () => {
  const sample = [
    parsed("commerce", [due("c1"), request("c2", "act_refund")]),
    parsed("campaigns", [problem("m1"), request("m2", "act_send"), suggestion("m3", "act_idea")]),
    parsed("helpdesk", [due("h1"), request("h2", "act_reply")]),
    parsed("connections", [request("n1", "act_reconnect")]),
  ];

  it("counts due, problem and request items by app, and never suggestions", () => {
    const summary = summarizeAttention(sample.flat());
    expect(summary.total).toBe(7);
    expect(summary.byApp).toEqual({ commerce: 2, campaigns: 2, helpdesk: 2, connections: 1 });
    expect(summary.requests).toBe(4);
    expect(summary.suggestions).toBe(1);
    expect(summary.items).toHaveLength(8);
  });

  it("counts one action once, for the earliest report and then the lowest app slug", () => {
    const reports = [
      parsed("helpdesk", [request("h1", "act_1", "2026-12-21T10:00:00.500Z")]),
      parsed("commerce", [request("c1", "act_1", "2026-12-21T10:00:00Z")]),
      parsed("campaigns", [request("m1", "act_2")]),
      parsed("attribution", [request("l1", "act_2")]),
    ];
    const expected = summarizeAttention(reports.flat());

    expect(expected.total).toBe(2);
    expect(expected.requests).toBe(2);
    expect(expected.byApp).toEqual({ commerce: 1, attribution: 1 });
    for (const order of permutations(reports)) {
      expect(summarizeAttention(order.flat())).toEqual(expected);
    }
  });

  it("lets an earlier suggestion stand for a later request for the same action", () => {
    const items = [
      ...parsed("commerce", [suggestion("c1", "act_1")]),
      ...parsed("helpdesk", [request("h1", "act_1", "2026-12-21T11:00:00Z")]),
    ];
    const summary = summarizeAttention(items);
    expect(summary.items.map((item) => item.kind)).toEqual(["suggestion"]);
    expect([summary.total, summary.requests, summary.suggestions]).toEqual([0, 0, 1]);
  });

  it("keeps the same id from two apps apart, and counts an app named constructor", () => {
    const items = [...parsed("commerce", [due("a")]), ...parsed("constructor", [due("a")])];
    const summary = summarizeAttention([...items, ...items]);
    expect(summary.total).toBe(2);
    expect(summary.byApp).toEqual({ commerce: 1, constructor: 1 });
  });

  it("does not depend on order when one app sends an id twice", () => {
    const first = parsed("commerce", [request("a", "act_1")]);
    const second = parsed("commerce", [request("a", "act_2")]);
    expect(summarizeAttention([...first, ...second])).toEqual(
      summarizeAttention([...second, ...first]),
    );
  });

  it("returns zero counts for no items", () => {
    expect(summarizeAttention([])).toEqual({
      items: [],
      total: 0,
      byApp: {},
      requests: 0,
      suggestions: 0,
    });
  });
});

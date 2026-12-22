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

function read(items: readonly unknown[]) {
  const res = parseAttentionReport(report(items), { app: "commerce" });
  if (!res.ok) throw new Error(JSON.stringify(res.issues));
  return res;
}

function accepts(item: unknown): boolean {
  return read([item]).items.length === 1;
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

  it("refuses an app that is not a slug", () => {
    expect(parseAttentionReport(report([]), { app: "Help Desk" }).ok).toBe(false);
  });

  it("ignores fields it does not know, and never lets an item choose its app", () => {
    const res = read([{ ...due("a"), app: "helpdesk", color: "red" }]);
    expect(res.items).toEqual([{ ...due("a"), app: "commerce" }]);
    expect(res.incomplete).toBe(false);
  });

  it("drops the fields of another kind", () => {
    const [idea, failure] = read([
      { ...suggestion("a", "act_1"), due: SINCE },
      { ...problem("b"), actionId: "act_1" },
    ]).items.toSorted((a, b) => (a.id < b.id ? -1 : 1));
    expect(idea).toEqual({ ...suggestion("a", "act_1"), app: "commerce" });
    expect(failure).toEqual({ ...problem("b"), app: "commerce" });
  });

  it("rejects an unknown kind and a kind without all of its fields", () => {
    expect(accepts({ ...fields("a"), kind: "due" })).toBe(false);
    expect(accepts({ ...fields("a"), kind: "request", from: AGENT })).toBe(false);
    expect(accepts({ ...fields("a"), kind: "reminder" })).toBe(false);
  });

  it("keeps good items beside a bad one, and says when the count is too low", () => {
    const good = [due("a"), request("b", "act_1")];
    const badIdea = read([...good, { ...suggestion("c", "act_2"), title: "x".repeat(281) }]);
    expect(badIdea.items.map((item) => item.id)).toEqual(["a", "b"]);
    expect(badIdea.incomplete).toBe(false);
    expect(badIdea.issues.map((issue) => issue.path)).toEqual(["items[2].title"]);

    const badWork = read([{ ...problem("c"), link: "https://example.com" }, ...good]);
    expect(badWork.items.map((item) => item.id)).toEqual(["a", "b"]);
    expect(badWork.incomplete).toBe(true);
    expect(read([...good, { ...fields("c"), kind: "reminder" }]).incomplete).toBe(true);
    const badIdeaLast = [
      { ...problem("c"), title: "" },
      { ...suggestion("d", "act_2"), title: "" },
    ];
    expect(read(badIdeaLast).incomplete).toBe(true);
  });

  it("counts two pieces of work on one record, and one piece sent twice once", () => {
    const both = read([
      due("order_42"),
      request("order_42", "act_9"),
      suggestion("order_42", "act_8"),
    ]);
    const summary = summarizeAttention(both.items);
    expect([summary.total, summary.requests, summary.suggestions.length]).toEqual([2, 1, 1]);
    expect(both.incomplete).toBe(false);

    const late = summarizeAttention(read([due("order_42"), problem("order_42")]).items);
    expect(late.items.map((item) => item.kind).toSorted()).toEqual(["due", "problem"]);

    const twice = read([due("a"), due("a")]);
    expect(summarizeAttention(twice.items).total).toBe(1);
    expect(twice.incomplete).toBe(false);
  });

  it("counts every item of a long list", () => {
    const many = Array.from({ length: 1200 }, (_, index) => due(`a${index}`));
    expect(summarizeAttention(read(many).items).total).toBe(1200);
  });

  it("accepts root-relative links with a query", () => {
    for (const link of [
      "/",
      "/orders",
      "/orders/",
      "/orders/42?tab=refunds&from=list",
      "/a/console:abc",
    ]) {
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
      "//",
      "/orders//",
      `/orders?q=${"x".repeat(512)}`,
      "/orders#top",
      "/orders?next=//example.com",
      "/orders?a=1?b=2",
      "/orders\n",
    ]) {
      expect(accepts({ ...due("a"), link }), link).toBe(false);
    }
  });

  it("ignores a __proto__ key", () => {
    const [item] = read([
      JSON.parse(`{"__proto__": {"x": 1}, ${JSON.stringify(due("a")).slice(1)}`),
    ]).items;
    expect(item).toEqual({ ...due("a"), app: "commerce" });
    expect(Object.getPrototypeOf(item)).toBe(Object.prototype);
  });

  it("puts text on one line and rejects text that cannot be read as written", () => {
    const [item] = read([{ ...due("a"), detail: "Two\n  lines" }]).items;
    expect(item?.detail).toBe("Two lines");
    const [labelled] = read([{ ...due("a"), actionLabel: "Fix\nDNS" }]).items;
    expect(labelled?.actionLabel).toBe("Fix DNS");
    expect(accepts({ ...due("a"), actionLabel: "x".repeat(80) })).toBe(true);
    expect(accepts({ ...due("a"), actionLabel: "x".repeat(81) })).toBe(false);
    for (const title of ["", "bell\u0007", "next\u0085line", "\u200b", "\u3164", "\u2800 \u2800"]) {
      expect(accepts({ ...due("a"), title }), JSON.stringify(title)).toBe(false);
    }
    const [refund] = read([{ ...due("a"), title: "Refund \u202e00.5$ \u20682041\u2069" }]).items;
    expect(refund?.title).toBe("Refund 00.5$ 2041");
    expect(
      accepts({ ...due("a"), title: "\u05e9\u05dc\u05d5\u05dd \ud83d\udc68\u200d\ud83c\udf73" }),
    ).toBe(true);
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

  it("refuses a wrong schema and items that are not a list", () => {
    expect(parseAttentionReport({ schema: "v2", items: [] }, { app: "commerce" }).ok).toBe(false);
    expect(parseAttentionReport({ ...report([]), items: {} }, { app: "commerce" }).ok).toBe(false);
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

    expect(read([legal, dated, held]).items[0]).not.toHaveProperty("due");
    expect(read([linked]).items[0]).not.toHaveProperty("actionId");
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
    expect(summary.items).toHaveLength(7);
    expect(summary.suggestions.map((item) => item.id)).toEqual(["m3"]);
  });

  it("counts one action once, for the earliest report and then the lowest app slug", () => {
    const reports = [
      parsed("helpdesk", [request("h1", "act_1", "2026-12-21T10:00:00.500Z")]),
      parsed("commerce", [request("c1", "act_1", "2026-12-21T10:00:00Z")]),
      parsed("campaigns", [request("m1", "act_2")]),
      parsed("attribution", [request("z1", "act_2")]),
    ];
    const expected = summarizeAttention(reports.flat());

    expect(expected.total).toBe(2);
    expect(expected.requests).toBe(2);
    expect(expected.byApp).toEqual({ commerce: 1, attribution: 1 });
    for (const order of permutations(reports)) {
      expect(summarizeAttention(order.flat())).toEqual(expected);
    }
  });

  it("never lets a suggestion hide a request for the same action", () => {
    const items = [
      ...parsed("commerce", [suggestion("c1", "act_1")]),
      ...parsed("helpdesk", [request("h1", "act_1", "2026-12-21T11:00:00Z")]),
    ];
    const summary = summarizeAttention(items);
    expect(summary.items.map((item) => item.kind)).toEqual(["request"]);
    expect([summary.total, summary.requests, summary.suggestions.length]).toEqual([1, 1, 0]);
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
      suggestions: [],
    });
  });
});

import { describe, expect, it } from "vitest";
import { parseAttentionReport, summarizeAttention } from "../src/attention.ts";
import { CONSOLE_FRAME_SCHEMA_ID, validateConsoleFrame } from "../src/frame.ts";

const COMMERCE = {
  slug: "commerce",
  name: "Commerce",
  url: "https://commerce.example.com",
  group: "sell",
  storeScope: "required",
  storeIds: ["store_north"],
};
const CAMPAIGNS = {
  slug: "campaigns",
  name: "Campaigns",
  url: "https://campaigns.example.com/studio",
  group: "engage",
  storeScope: "optional",
  storeIds: ["store_north", "store_south"],
};
const LINKS = {
  home: "/",
  stores: "/stores",
  attention: "/attention?view=all",
  people: "/people",
  orgSettings: "/settings/organization",
  mySettings: "/settings/me",
};
const NORTH = { id: "store_north", name: "North", host: "archway" };
const SOUTH = { id: "store_south", name: "South", host: "shopify" };

function sampleFrame(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema: CONSOLE_FRAME_SCHEMA_ID,
    org: { id: "org_example", name: "Example Goods", role: "owner" },
    otherOrgs: [{ id: "org_other", name: "Other Goods", role: "viewer" }],
    apps: [COMMERCE, CAMPAIGNS],
    stores: [NORTH, SOUTH],
    attention: { total: 3, byApp: { commerce: 1, campaigns: 2 }, incomplete: [] },
    links: LINKS,
    ...overrides,
  };
}

function accepts(overrides: Record<string, unknown>): boolean {
  return validateConsoleFrame(sampleFrame(overrides)).ok;
}

function acceptsApp(overrides: Record<string, unknown>): boolean {
  return accepts({ apps: [{ ...COMMERCE, ...overrides }, CAMPAIGNS] });
}

function acceptsAttention(total: number, byApp: object, incomplete: unknown = []): boolean {
  return accepts({ attention: { total, byApp, incomplete } });
}

function asRole(role: string, orgSettings: string | null): boolean {
  return accepts({
    org: { id: "org_example", name: "Example Goods", role },
    links: { ...LINKS, orgSettings },
  });
}

describe("validateConsoleFrame", () => {
  it("accepts a frame and returns it unchanged", () => {
    expect(validateConsoleFrame(sampleFrame())).toEqual({ ok: true, frame: sampleFrame() });
  });

  it("takes the total and byApp of an attention summary", () => {
    const report = parseAttentionReport(
      {
        schema: "archway.console-attention.v1",
        items: [
          {
            kind: "problem",
            id: "send_7",
            storeId: null,
            title: "A send failed",
            since: "2026-12-21T10:00:00Z",
            link: "/sends/7",
          },
        ],
      },
      { app: "campaigns" },
    );
    const { total, byApp } = summarizeAttention(report.ok ? report.items : []);
    expect(total).toBe(1);
    expect(acceptsAttention(total, byApp)).toBe(true);
  });

  it("rejects a total that differs from the sum of byApp", () => {
    expect(acceptsAttention(4, { commerce: 1, campaigns: 2 })).toBe(false);
    expect(acceptsAttention(0, {})).toBe(true);
    expect(acceptsAttention(-1, { commerce: -1 })).toBe(false);
    expect(acceptsAttention(1.5, { commerce: 1.5 })).toBe(false);
  });

  it("rejects a byApp entry for an app that is not listed", () => {
    expect(acceptsAttention(1, { helpdesk: 1 })).toBe(false);
    const byApp = JSON.parse('{"__proto__": 1}');
    expect(acceptsAttention(1, byApp)).toBe(false);
  });

  it("names the apps whose count may be too low", () => {
    expect(acceptsAttention(1, { commerce: 1 }, ["campaigns"])).toBe(true);
    expect(acceptsAttention(1, { commerce: 1 }, ["helpdesk"])).toBe(false);
    expect(acceptsAttention(1, { commerce: 1 }, ["campaigns", "campaigns"])).toBe(false);
    expect(accepts({ attention: { total: 1, byApp: { commerce: 1 } } })).toBe(false);
  });

  it("rejects an unknown store id", () => {
    expect(acceptsApp({ storeIds: ["store_west"] })).toBe(false);
    expect(accepts({ stores: [NORTH] })).toBe(false);
  });

  it("matches UUID store ids without regard to case", () => {
    const id = "3F2504E0-4F89-41D3-9A0C-0305E82C3301";
    const res = validateConsoleFrame(
      sampleFrame({
        stores: [{ ...NORTH, id: id.toLowerCase() }],
        apps: [
          { ...COMMERCE, storeIds: [id] },
          { ...CAMPAIGNS, storeIds: [] },
        ],
      }),
    );
    expect(res.ok && res.frame.apps[0]?.storeIds).toEqual([id.toLowerCase()]);
  });

  it("rejects repeated slugs and ids", () => {
    expect(accepts({ apps: [COMMERCE, { ...CAMPAIGNS, slug: "commerce" }] })).toBe(false);
    expect(accepts({ stores: [NORTH, SOUTH, NORTH] })).toBe(false);
    expect(accepts({ otherOrgs: [{ id: "org_example", name: "Again", role: "admin" }] })).toBe(
      false,
    );
    expect(acceptsApp({ storeIds: ["store_north", "store_north"] })).toBe(false);
  });

  it("gives organization settings to owners and admins only", () => {
    for (const role of ["owner", "admin"]) {
      expect(asRole(role, "/settings/organization"), role).toBe(true);
    }
    for (const role of ["member", "viewer"]) {
      expect(asRole(role, "/settings/organization"), role).toBe(false);
      expect(asRole(role, null), role).toBe(true);
    }
  });

  it("takes null for people, but not a missing or absolute link", () => {
    expect(accepts({ links: { ...LINKS, people: null } })).toBe(true);
    expect(accepts({ links: { ...LINKS, people: undefined } })).toBe(false);
    expect(accepts({ links: { ...LINKS, people: "https://example.com" } })).toBe(false);
  });

  it("rejects absolute, protocol-relative and traversal links", () => {
    for (const home of ["https://example.com", "//example.com", "/a/../b", "home"]) {
      expect(accepts({ links: { ...LINKS, home } }), home).toBe(false);
    }
  });

  it("accepts only strict HTTPS app addresses, and loopback HTTP on request", () => {
    for (const url of [
      "http://commerce.example.com",
      "https://user@commerce.example.com",
      "https://commerce.example.com?next=1",
      "https://commerce.internal",
      "/commerce",
    ]) {
      expect(acceptsApp({ url }), url).toBe(false);
    }
    const local = sampleFrame({
      apps: [{ ...COMMERCE, url: "http://localhost:3000" }, CAMPAIGNS],
    });
    expect(validateConsoleFrame(local).ok).toBe(false);
    expect(validateConsoleFrame(local, { allowLoopbackHttp: true }).ok).toBe(true);
  });

  it("ignores fields it does not know", () => {
    const input = sampleFrame({ theme: "dark", apps: [{ ...COMMERCE, color: "teal" }, CAMPAIGNS] });
    expect(validateConsoleFrame(input)).toEqual({ ok: true, frame: sampleFrame() });
  });

  it("rejects unknown values and control characters", () => {
    expect(acceptsApp({ group: "growth" })).toBe(false);
    expect(acceptsApp({ storeScope: "all" })).toBe(false);
    expect(accepts({ stores: [{ ...NORTH, host: "other" }, SOUTH] })).toBe(false);
    expect(accepts({ stores: [{ ...NORTH, name: "No\u0007rth" }, SOUTH] })).toBe(false);
  });

  it("accepts optional boolean isShadow on stores while keeping omitted isShadow backwards-compatible", () => {
    const withShadow = sampleFrame({
      stores: [
        { ...NORTH, isShadow: true },
        { ...SOUTH, isShadow: false },
      ],
    });
    const parsedShadow = validateConsoleFrame(withShadow);
    expect(parsedShadow.ok).toBe(true);
    if (parsedShadow.ok) {
      expect(parsedShadow.frame.stores[0]?.isShadow).toBe(true);
      expect(parsedShadow.frame.stores[1]?.isShadow).toBe(false);
    }

    const withoutShadow = validateConsoleFrame(sampleFrame());
    expect(withoutShadow.ok).toBe(true);
    if (withoutShadow.ok) {
      expect("isShadow" in withoutShadow.frame.stores[0]!).toBe(false);
    }

    expect(accepts({ stores: [{ ...NORTH, isShadow: "true" }, SOUTH] })).toBe(false);
    expect(accepts({ stores: [{ ...NORTH, isShadow: 1 }, SOUTH] })).toBe(false);
    expect(accepts({ stores: [{ ...NORTH, isShadow: null }, SOUTH] })).toBe(false);
  });
});

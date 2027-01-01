import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { parseResolvedSelection, type EntityRef } from "../src/index.ts";

const script = fileURLToPath(new URL("../examples/selection.mjs", import.meta.url));
const result = JSON.parse(execFileSync(process.execPath, [script], { encoding: "utf8" }));
const rows: { ref: EntityRef; recommendation: string }[] = result.draft.recommendations;
const rowFor = (id: string) => rows.find(({ ref }) => ref.id === id);

it("keeps the new Compass out of the draft and reports the Field mug revision change", () => {
  const original = parseResolvedSelection(result.expected);
  const refreshed = parseResolvedSelection(result.current);
  const scope = { app: "commerce", binding: "binding_store_17", kind: "product" };
  const mug = { ...scope, id: "prod_123" };
  const compass = { ...scope, id: "prod_135" };
  expect(result.synthetic).toBe(true);
  expect(result.liveQuery).toMatchObject({ today: 12, tomorrow: 13, minimumOnHand: 50 });
  expect(result.liveQuery.comparison).toEqual({
    status: "changed",
    added: [compass],
    removed: [],
    revised: [mug],
  });
  expect(result.liveQuery.newMatches).toEqual([{ name: "Compass", ref: compass }]);
  expect(original.items).toHaveLength(12);
  expect(original.items).toContainEqual({ ref: mug, revision: "18" });
  expect(refreshed.items).toContainEqual({ ref: mug, revision: "19" });
  expect(refreshed.items.map((item) => item.ref)).toEqual(original.items.map((item) => item.ref));
  expect(result.comparison).toEqual({
    status: "changed",
    added: [],
    removed: [],
    revised: [mug],
  });
  expect(result.draft.status).toBe("draft");
  expect(rows.map(({ ref }) => ref)).toEqual(original.items.map((item) => item.ref));
});

it("requests sales data for absent metrics and unknown units but keeps measured zero", () => {
  expect(rowFor("prod_125")).toEqual({
    ref: expect.objectContaining({ id: "prod_125" }),
    name: "Pocket stove",
    onHand: 60,
    metricsStatus: "absent",
    recommendation: "request sales data",
  });
  expect(rowFor("prod_126")).toMatchObject({
    metricsStatus: "present",
    unitsSold30d: null,
    recommendation: "request sales data",
  });
  expect(rowFor("prod_123")).toMatchObject({
    metricsStatus: "present",
    unitsSold30d: 0,
    conversionBps: 0,
    activeOffers: [],
    recommendation: "draft promotion",
  });
});

it("reviews overstock when rates are unknown, offers are active or unknown, or reviews are negative", () => {
  const review = { metricsStatus: "present", recommendation: "review overstock" };
  expect(rowFor("prod_124")).toMatchObject({
    ...review,
    unitsSold30d: 0,
    conversionBps: 0,
    activeOffers: ["Summer bundle"],
  });
  expect(rowFor("prod_128")).toMatchObject({ ...review, activeOffers: null });
  expect(rowFor("prod_130")).toMatchObject({ ...review, marginBps: null });
  expect(rowFor("prod_131")).toMatchObject({
    ...review,
    onHand: 68,
    unitsSold30d: 4,
    marginBps: 3100,
    conversionBps: null,
    reviewSentiment: "positive",
    activeOffers: [],
  });
  expect(rowFor("prod_133")).toMatchObject({ ...review, reviewSentiment: "negative" });
});

it("checks stock, margin and conversion thresholds before drafting 10% off", () => {
  expect(rowFor("prod_129")).toMatchObject({
    onHand: 120,
    unitsSold30d: 60,
    recommendation: "hold",
  });
  expect(rowFor("prod_127")).toMatchObject({
    onHand: 50,
    marginBps: 2999,
    recommendation: "review overstock",
  });
  expect(rowFor("prod_134")).toMatchObject({
    conversionBps: 200,
    recommendation: "review overstock",
  });
  const promotions = rows.filter(({ recommendation }) => recommendation === "draft promotion");
  expect(rows.filter((row) => "discountBps" in row)).toEqual(promotions);
  expect(promotions).toMatchObject([
    { ref: { id: "prod_123" }, name: "Field mug", discountBps: 1000 },
    {
      ref: { id: "prod_132" },
      name: "Headlamp",
      onHand: 71,
      unitsSold30d: 35,
      marginBps: 3000,
      conversionBps: 199,
      discountBps: 1000,
    },
  ]);
});

it("summarizes the draft, exclusions and recheck in a narrow terminal", () => {
  const summary = execFileSync(process.execPath, [script, "--summary"], { encoding: "utf8" });
  expect(summary).toContain("synthetic data");
  expect(summary).toContain("The draft covers 12 products. The live query now matches 13.");
  expect(summary).toContain("Compass is a new match and stays out of the draft.");
  expect(summary).toContain("Field mug changed from revision 18 to 19. Recheck before approval.");
  expect(summary.split("\n")).toContain("2 draft promotions");
  expect(summary).toContain("Field mug at 10% off");
  expect(summary).toContain("Headlamp at 10% off");
  expect(summary).toContain("No actions executed.");
  expect(summary.split("\n").every((line) => line.length < 80)).toBe(true);
});

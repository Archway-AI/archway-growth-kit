import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";
import { parseResolvedSelection } from "../src/index.ts";

it("keeps new query matches out of the twelve-product draft", () => {
  const script = fileURLToPath(new URL("../examples/selection.mjs", import.meta.url));
  const result = JSON.parse(execFileSync(process.execPath, [script], { encoding: "utf8" }));
  const original = parseResolvedSelection(result.expected);
  const refreshed = parseResolvedSelection(result.current);
  expect(result.synthetic).toBe(true);
  expect(result.liveQuery).toMatchObject({ today: 12, tomorrow: 13 });
  expect(result.liveQuery.comparison.added).toMatchObject([{ id: "prod_135" }]);
  expect(original.items).toHaveLength(12);
  expect(refreshed.items.map((item) => item.ref)).toEqual(original.items.map((item) => item.ref));
  expect(result.comparison).toMatchObject({
    status: "changed",
    added: [],
    removed: [],
    revised: [{ id: "prod_123" }],
  });
  expect(result.draft.status).toBe("draft");
  const rows = result.draft.recommendations;
  expect(rows).toHaveLength(12);
  expect(rows.map((row: { ref: unknown }) => row.ref)).toEqual(
    original.items.map((item) => item.ref),
  );
  expect(rows[1]).toMatchObject({
    unitsSold30d: 0,
    activeOffers: ["Summer bundle"],
    recommendation: "review overstock",
  });
  expect(rows[6]).toMatchObject({ onHand: 120, unitsSold30d: 60, recommendation: "hold" });
  expect(rows[2]).toMatchObject({ metricsStatus: "absent", recommendation: "request sales data" });
  expect(rows[2]).not.toHaveProperty("unitsSold30d");
  expect(rows[5]).toMatchObject({ metricsStatus: "present", activeOffers: null });
  expect(rows[0]).toMatchObject({ metricsStatus: "present", activeOffers: [] });
  expect(result.liveQuery.newMatches).toMatchObject([{ name: "Compass", ref: { id: "prod_135" } }]);
  expect(
    rows.filter((row: { recommendation: string }) => row.recommendation === "draft promotion"),
  ).toMatchObject([
    { ref: { id: "prod_123" }, discountBps: 1000 },
    { ref: { id: "prod_132" }, discountBps: 1000 },
  ]);
});

import { isDeepStrictEqual } from "node:util";
import { compareSelection, parseResolvedSelection } from "../src/index.ts";

const scope = { app: "commerce", binding: "binding_store_17", kind: "product" };

function product(id, name, onHand, revision) {
  return { ref: { ...scope, id }, name, onHand, revision };
}

const today = [
  product("prod_123", "Field mug", 108, "18"),
  product("prod_124", "Trail flask", 82, "7"),
  product("prod_125", "Pocket stove", 60, "9"),
  product("prod_126", "Camp kettle", 96, "3"),
  product("prod_127", "Folding stool", 50, "5"),
  product("prod_128", "Rain shell", 52, "11"),
  product("prod_129", "Enamel bowl", 120, "2"),
  product("prod_130", "Hammock", 89, "4"),
  product("prod_131", "Dry bag", 68, "8"),
  product("prod_132", "Headlamp", 71, "6"),
  product("prod_133", "Map case", 54, "2"),
  product("prod_134", "Lantern", 64, "15"),
];

const minimumOnHand = 50;
const eligible = (catalog) => catalog.filter((row) => row.onHand >= minimumOnHand);

function resolve(products) {
  return parseResolvedSelection({
    schema: "archway.entity-selection.v1",
    items: products.map(({ ref, revision }) => ({ ref, revision })),
  });
}

const selected = eligible(today);
const expected = resolve(selected);

function metrics(unitsSold30d, marginBps, conversionBps, reviewSentiment, activeOffers) {
  return { unitsSold30d, marginBps, conversionBps, reviewSentiment, activeOffers };
}

// Only the metrics authorized for this store are available to the draft.
const authorizedMetrics = new Map([
  ["prod_123", metrics(0, 4200, 0, "positive", [])],
  ["prod_124", metrics(0, 3600, 0, "positive", ["Summer bundle"])],
  ["prod_126", metrics(null, 3800, 150, "positive", [])],
  ["prod_127", metrics(6, 2999, 74, "positive", [])],
  ["prod_128", metrics(8, 3400, 95, "positive", null)],
  ["prod_129", metrics(60, 3200, 199, "positive", [])],
  ["prod_130", metrics(11, null, 60, "positive", [])],
  ["prod_131", metrics(4, 3100, null, "positive", [])],
  ["prod_132", metrics(35, 3000, 199, "positive", [])],
  ["prod_133", metrics(9, 3700, 110, "negative", [])],
  ["prod_134", metrics(20, 4200, 200, "positive", [])],
]);

const recommendations = selected.map(({ ref, name, onHand }) => {
  const data = authorizedMetrics.get(ref.id);
  if (data === undefined) {
    return { ref, name, onHand, metricsStatus: "absent", recommendation: "request sales data" };
  }
  const { unitsSold30d, marginBps, conversionBps, reviewSentiment, activeOffers } = data;
  const review = { ref, name, onHand, metricsStatus: "present", ...data };
  if (unitsSold30d === null) return { ...review, recommendation: "request sales data" };
  if (onHand <= 2 * unitsSold30d) return { ...review, recommendation: "hold" };
  if (
    marginBps !== null &&
    marginBps >= 3000 &&
    conversionBps !== null &&
    conversionBps < 200 &&
    reviewSentiment === "positive" &&
    activeOffers?.length === 0
  ) {
    return { ...review, recommendation: "draft promotion", discountBps: 1000 };
  }
  return { ...review, recommendation: "review overstock" };
});

const tomorrow = [
  ...today.map((p) => (p.ref.id === "prod_123" ? { ...p, onHand: 101, revision: "19" } : p)),
  product("prod_135", "Compass", 75, "1"),
];

// A fresh query can grow. Re-read only the references pinned to this draft.
const refreshed = resolve(eligible(tomorrow));
const current = resolve(
  expected.items.flatMap(({ ref }) => tomorrow.filter((row) => isDeepStrictEqual(row.ref, ref))),
);

const queryComparison = compareSelection(expected, refreshed);
const newMatches =
  queryComparison.status === "changed"
    ? eligible(tomorrow)
        .filter(({ ref }) => queryComparison.added.some((added) => isDeepStrictEqual(added, ref)))
        .map(({ ref, name }) => ({ ref, name }))
    : [];

const result = {
  synthetic: true,
  liveQuery: {
    ...scope,
    minimumOnHand,
    today: selected.length,
    tomorrow: refreshed.items.length,
    comparison: queryComparison,
    newMatches,
  },
  comparison: compareSelection(expected, current),
  draft: {
    status: "draft",
    inventory: { source: "synthetic inventory", asOf: "2026-06-01T12:00:00Z" },
    metrics: {
      source: "authorized sales, contribution margin, conversion and reviews",
      asOf: "2026-06-01T00:00:00Z",
    },
    activeOffers: { source: "authorized offers", asOf: "2026-06-01T12:00:00Z" },
    overstockRule: "On hand exceeds twice the units sold in the last 30 days.",
    recommendations,
  },
  expected,
  current,
};

function summary({ liveQuery, comparison, draft, expected: before, current: after }) {
  const promotions = draft.recommendations.filter(
    (row) => row.recommendation === "draft promotion",
  );
  const lines = [
    "Product review (synthetic data)",
    "",
    `The draft covers ${before.items.length} products. The live query now matches ${liveQuery.tomorrow}.`,
    ...liveQuery.newMatches.map(({ name }) => `${name} is a new match and stays out of the draft.`),
  ];
  if (comparison.status === "changed") {
    for (const ref of comparison.revised) {
      const matches = (row) => isDeepStrictEqual(row.ref, ref);
      const { name } = draft.recommendations.find(matches);
      const from = before.items.find(matches).revision;
      const to = after.items.find(matches).revision;
      lines.push(`${name} changed from revision ${from} to ${to}. Recheck before approval.`);
    }
  }
  return [
    ...lines,
    "",
    `${promotions.length} draft promotions`,
    ...promotions.map(({ name, discountBps }) => `  - ${name} at ${discountBps / 100}% off`),
    "",
    "No actions executed.",
  ].join("\n");
}

export { result, refreshed };

if (import.meta.main) {
  console.log(
    process.argv.includes("--summary") ? summary(result) : JSON.stringify(result, null, 2),
  );
}

const schema = "archway.entity-selection.v1";
const ref = { app: "shop", binding: "east", kind: "product", id: "0001" };
const first = { ref, revision: "007" };

function selection(...items: unknown[]) {
  return { schema, items };
}

function pin(id: unknown, revision: unknown = first.revision) {
  return { ref: { ...ref, id }, revision };
}

function vector(name: string, input: unknown, outcome: "valid" | "invalid" | "schema-only") {
  return {
    name,
    inputJson: JSON.stringify(input),
    schemaValid: outcome !== "invalid",
    parserValid: outcome === "valid",
  };
}

export const strings: [name: string, value: string, valid: boolean][] = [
  ["empty", "", false],
  ["one", "a", true],
  ["ascii-limit", "a".repeat(256), true],
  ["ascii-over", "a".repeat(257), false],
  ["astral-limit", "🍐".repeat(256), true],
  ["astral-over", "🍐".repeat(257), false],
  ["inner-space", "a b", true],
  ["next-line", "\u0085", true],
  ["leading-space", " x", false],
  ["trailing-space", "x ", false],
  ["nbsp", "\u00a0x", false],
  ["bom", "x\ufeff", false],
  ["ideographic-space", "x\u3000", false],
  ["tab", "a\tb", false],
  ["newline", "x\n", false],
  ["nul", "a\0b", false],
  ["del", "a\u007fb", false],
  ["unpaired-high", "\ud800", false],
  ["unpaired-low", "a\udfff", false],
];

export const vectors = [
  ...[0, 1, 1000, 1001].map((count) => {
    const items = Array.from({ length: count }, (_, index) => pin(String(index)));
    return vector(
      `count-${count}`,
      { schema, items },
      count === 1 || count === 1000 ? "valid" : "invalid",
    );
  }),
  ...strings.flatMap(([name, value, valid]) => [
    vector(`id-${name}`, selection(pin(value)), valid ? "valid" : "invalid"),
    vector(`revision-${name}`, selection(pin(ref.id, value)), valid ? "valid" : "invalid"),
  ]),
  vector("leading-zeros", selection(first, pin("1")), "valid"),
  vector("unicode", selection(pin("東京🍐", "版03"), pin("é"), pin("e\u0301")), "valid"),
  vector("id-number", selection(pin(1)), "invalid"),
  vector("revision-null", selection(pin(ref.id, null)), "invalid"),
  vector("wrong-version", { schema: "archway.entity-selection.v2", items: [first] }, "invalid"),
  vector("missing-items", { schema }, "invalid"),
  vector("missing-schema", { items: [first] }, "invalid"),
  vector("missing-ref", selection({ revision: first.revision }), "invalid"),
  vector("missing-revision", selection({ ref }), "invalid"),
  ...Object.keys(ref).map((key) => {
    const partial = Object.fromEntries(Object.entries(ref).filter(([field]) => field !== key));
    return vector(`missing-${key}`, selection({ ...first, ref: partial }), "invalid");
  }),
  vector("extra-root", { ...selection(first), query: "all" }, "invalid"),
  vector("extra-item", selection({ ...first, approved: true }), "invalid"),
  vector("extra-ref", selection({ ...first, ref: { ...ref, role: "admin" } }), "invalid"),
  vector("duplicate-exact", selection(first, first), "invalid"),
  vector("duplicate-new-revision", selection(first, pin(ref.id, "008")), "schema-only"),
  ...["app", "binding", "kind"].map((key) => {
    const second = { ...first, ref: { ...ref, id: "0002", [key]: "other" } };
    return vector(`mixed-${key}`, selection(first, second), "schema-only");
  }),
];

if (import.meta.main) console.log(JSON.stringify(vectors));

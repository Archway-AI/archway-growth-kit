import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { fileURLToPath } from "node:url";
import { refreshed, result } from "../selection.mjs";
import { parseResolvedSelection } from "../../src/index.ts";

const read = (file) => readFileSync(new URL(file, import.meta.url), "utf8");

export function renderPage() {
  const { expected: saved, current: fresh, liveQuery, draft } = result;
  const [newProduct] = liveQuery.newMatches;
  const compass = refreshed.items.find(({ ref }) => ref.id === newProduct.ref.id);
  const demoNames = [...draft.recommendations, newProduct].map(({ ref, name }) => [ref.id, name]);
  const samples = ["saved", "live"].map((name) =>
    parseResolvedSelection(JSON.parse(read("../selections/" + name + ".json"))),
  );
  const inputs = JSON.stringify({ saved, fresh, compass, samples, demoNames }).replaceAll(
    "<",
    "\\u003c",
  );
  const library = stripTypeScriptTypes(read("../../src/index.ts"), { mode: "strip" });
  const client = read("client.mjs");
  return read("shell.html")
    .replace("/*LIBRARY*/", () => library)
    .replace(
      "/*APP*/",
      () => client + "\nmount(" + inputs + ", { compareSelection, parseResolvedSelection });",
    );
}

if (import.meta.main) {
  const html = renderPage();
  const dir = new URL("dist/", import.meta.url);
  const path = new URL("selection-diff.html", dir);
  mkdirSync(dir, { recursive: true });
  writeFileSync(path, html);
  console.log(fileURLToPath(path));
}

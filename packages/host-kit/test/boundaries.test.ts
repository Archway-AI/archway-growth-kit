// Architectural boundaries enforced across host-kit source files. A banned name
// in source fails the test. Comment lines are skipped, so a comment can explain why a thing is banned.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const SRC = fileURLToPath(new URL("../src/", import.meta.url));

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? sourceFiles(path) : path.endsWith(".ts") ? [path] : [];
  });
}

const code = (file: string) =>
  readFileSync(file, "utf8")
    .split("\n")
    .filter((line) => !/^\s*(\/\/|\/\*|\*)/.test(line))
    .join("\n");

const BANNED: readonly [pattern: RegExp, why: string][] = [
  [
    /webhooks\.register\b/,
    "the library's register sends callbackUrl, which Commerce lacks: subscribe with uri",
  ],
  [/\.addHandlers\b/, "handlers belong to the library's register flow, which the kit does not use"],
  [/shopify-app-session-storage/, "tokens live in custody, never in a session-storage package"],
  [/@shopify\/shopify-app-/, "the framework packages assume an embedded app"],
  [/adapters\/node/, "the runtime adapter is process-wide: the kit uses the web-api adapter only"],
  [/process\.env/, "configuration is injected, never read from the environment"],
  [/\bconsole\.(log|info|debug|warn|error)\b/, "the kit logs nothing: it could print a secret"],
];

describe("kit source boundaries", () => {
  const files = sourceFiles(SRC);

  it("finds the source", () => {
    expect(files.length).toBeGreaterThan(10);
  });

  it.each(BANNED)("never uses %s", (pattern, why) => {
    const hits = files
      .filter((file) => pattern.test(code(file)))
      .map((file) => file.slice(SRC.length));
    expect(hits, why).toEqual([]);
  });

  it("imports the web-api adapter exactly once, in the library module", () => {
    const importers = files
      .filter((file) => /adapters\/web-api/.test(code(file)))
      .map((file) => file.slice(SRC.length));
    expect(importers).toEqual(["hosts/library.ts"]);
  });

  it("holds no token-shaped literal", () => {
    const shaped = /["'`](shp(at|ss|ua|ca)|cmat)_[0-9a-f]{8,}/i;
    expect(files.filter((file) => shaped.test(readFileSync(file, "utf8")))).toEqual([]);
  });
});

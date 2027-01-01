import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";

it.each(["build", "check"])("produces a standalone HTML file from %s.mjs", (command) => {
  const script = fileURLToPath(new URL(`../examples/browser/${command}.mjs`, import.meta.url));
  const file = execFileSync(process.execPath, [script], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
  const html = readFileSync(file, "utf8");
  expect(html).toMatch(/^<!doctype html>/i);
  expect(html).not.toMatch(/<(?:link|script|iframe|img)\b[^>]*\b(?:src|href)\s*=/i);
  const scripts = [...html.matchAll(/<script type="module">([\s\S]*?)<\/script>/g)];
  expect(scripts).toHaveLength(command === "build" ? 1 : 2);
  for (const [, module] of scripts) {
    execFileSync(process.execPath, ["--input-type=module", "--check"], { input: module });
  }
});

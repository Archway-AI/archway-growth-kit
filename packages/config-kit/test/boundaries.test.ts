import { readdirSync, readFileSync, statSync } from "node:fs";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const PKG_ROOT = fileURLToPath(new URL("../", import.meta.url));
const SRC = fileURLToPath(new URL("../src/", import.meta.url));
const TEST = fileURLToPath(new URL("../test/", import.meta.url));
const BRAND_EXAMPLE = fileURLToPath(new URL("../../../examples/brand-stack/", import.meta.url));

function walkFiles(dir: string, predicate: (path: string) => boolean): string[] {
  return readdirSync(dir).flatMap((name) => {
    const full = join(dir, name);
    return statSync(full).isDirectory()
      ? walkFiles(full, predicate)
      : predicate(full)
        ? [full]
        : [];
  });
}

function tsFiles(dir: string): string[] {
  return walkFiles(dir, (full) => full.endsWith(".ts"));
}

const ALLOWED_NODE_BUILTINS = new Set(["node:crypto", "node:fs", "node:path"]);

function buildCleanRoomBannedPatterns(): readonly RegExp[] {
  return [
    new RegExp(["@archway", "-ai/"].join("")),
    new RegExp(["work", "space:"].join("")),
    new RegExp(["/", "Users", "/"].join("")),
    new RegExp(`\\b${["A", "R", "C", "-"].join("")}\\d+\\b`),
    new RegExp(["archwayai", "\\.io"].join("")),
  ];
}

function buildForbiddenLiteralSecretPatterns(): readonly RegExp[] {
  return [
    new RegExp(["A", "K", "I", "A"].join("")),
    new RegExp(["A", "S", "I", "A"].join("")),
    new RegExp(["-----", "BEGIN "].join("") + "(?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    new RegExp(["ey", "J"].join("") + "[A-Za-z0-9_-]{6,}\\."),
    new RegExp(["s", "k", "_", "live", "_"].join("")),
    new RegExp(["p", "k", "_", "live", "_"].join("")),
    new RegExp(["r", "k", "_", "live", "_"].join("")),
    new RegExp(["shp", "at", "_"].join("")),
    new RegExp(["shp", "ss", "_"].join("")),
    new RegExp(["g", "hp", "_"].join("")),
    new RegExp(["git", "hub", "_", "pat", "_"].join("")),
    new RegExp(["x", "ox", "b", "-"].join("")),
    new RegExp(["wh", "sec", "_"].join("")),
  ];
}

describe("config-kit zero-dependency & clean-room boundaries", () => {
  const srcFiles = tsFiles(SRC);
  const packageDocFiles = [
    join(PKG_ROOT, "README.md"),
    join(PKG_ROOT, "package.json"),
    join(PKG_ROOT, "NOTICE"),
  ];
  const exampleFiles = walkFiles(
    BRAND_EXAMPLE,
    (full) => full.endsWith(".json") || full.endsWith(".md"),
  );
  const allScannedFiles = [...srcFiles, ...tsFiles(TEST), ...packageDocFiles, ...exampleFiles];

  it("declares zero runtime dependencies in package.json", () => {
    const pkg = JSON.parse(readFileSync(join(PKG_ROOT, "package.json"), "utf8")) as {
      dependencies?: Record<string, string>;
    };
    expect(pkg.dependencies).toBeUndefined();
  });

  it("imports only allowed Node built-ins (node:crypto, node:fs, node:path) and relative .ts modules in src/", () => {
    const importRe = /^\s*(?:import|export)\s+(?:type\s+)?[\s\S]*?\sfrom\s+["']([^"']+)["']/gm;
    for (const file of srcFiles) {
      const text = readFileSync(file, "utf8");
      for (const match of text.matchAll(importRe)) {
        const spec = match[1] ?? "";
        const isRelative = spec.startsWith("./") && spec.endsWith(".ts");
        const isAllowedBuiltin = ALLOWED_NODE_BUILTINS.has(spec);
        expect(isRelative || isAllowedBuiltin, `${file}: disallowed import "${spec}"`).toBe(true);
      }
    }
  });

  it("never reads process.env or calls console.* directly in library src/ modules", () => {
    for (const file of srcFiles) {
      const code = readFileSync(file, "utf8")
        .split("\n")
        .filter((line) => !/^\s*(\/\/|\/\*|\*)/.test(line))
        .join("\n");
      const isCliBinEntrypoint = basename(file) === "stack-cli-main.ts";
      if (!isCliBinEntrypoint) {
        expect(code, `${file} must not access process.env`).not.toMatch(/\bprocess\.env\b/);
      }
      expect(code, `${file} must not call console.*`).not.toMatch(
        /\bconsole\.(log|info|debug|warn|error)\b/,
      );
    }
  });

  it("contains zero clean-room violations across src/, test/, README.md, package.json, and NOTICE", () => {
    const banned = buildCleanRoomBannedPatterns();
    for (const file of allScannedFiles) {
      const text = readFileSync(file, "utf8");
      for (const pattern of banned) {
        expect(text, `${file} matched clean-room pattern ${pattern}`).not.toMatch(pattern);
      }
    }
  });

  it("contains zero literal secret prefixes across src/, test/, README.md, package.json, and NOTICE", () => {
    const patterns = buildForbiddenLiteralSecretPatterns();
    for (const file of allScannedFiles) {
      const text = readFileSync(file, "utf8");
      for (const pattern of patterns) {
        expect(text, `${file} matched forbidden literal secret prefix ${pattern}`).not.toMatch(
          pattern,
        );
      }
    }
  });
});

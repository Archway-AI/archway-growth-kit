import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";

const PKG_ROOT = fileURLToPath(new URL("../", import.meta.url));
const SRC = fileURLToPath(new URL("../src/", import.meta.url));
const TEST = fileURLToPath(new URL("../test/", import.meta.url));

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

const ALLOWED_NODE_BUILTINS = new Set(["node:async_hooks", "node:crypto"]);

function buildCleanRoomBannedPatterns(): readonly RegExp[] {
  return [
    new RegExp(["@archway", "-ai/"].join("")),
    new RegExp(["work", "space:"].join("")),
    new RegExp(["/", "Users", "/"].join("")),
    new RegExp(`\\b${["A", "R", "C", "-"].join("")}\\d+\\b`),
    new RegExp(["archwayai", "\\.io"].join("")),
  ];
}

describe("pg-scope zero-dependency & clean-room boundaries", () => {
  const srcFiles = tsFiles(SRC);
  const packageDocFiles = [
    join(PKG_ROOT, "README.md"),
    join(PKG_ROOT, "package.json"),
    join(PKG_ROOT, "NOTICE"),
    ...walkFiles(join(PKG_ROOT, "docs"), () => true),
  ];
  const allScannedFiles = [...srcFiles, ...tsFiles(TEST), ...packageDocFiles];

  it("declares zero runtime dependencies in package.json", () => {
    const pkg = JSON.parse(readFileSync(join(PKG_ROOT, "package.json"), "utf8")) as {
      dependencies?: Record<string, string>;
    };
    expect(pkg.dependencies).toBeUndefined();
  });

  it("imports only allowed Node built-ins (node:async_hooks, node:crypto) and relative .ts modules in src/", () => {
    for (const file of srcFiles) {
      const source = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest);
      function visit(node: ts.Node): void {
        if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
          if (node.moduleSpecifier) checkImport(node.moduleSpecifier);
        } else if (
          ts.isCallExpression(node) &&
          node.expression.kind === ts.SyntaxKind.ImportKeyword
        ) {
          checkImport(node.arguments[0]);
        } else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument)) {
          checkImport(node.argument.literal);
        }
        ts.forEachChild(node, visit);
      }
      function checkImport(specifier: ts.Node | undefined): void {
        if (!specifier || !ts.isStringLiteralLike(specifier)) {
          throw new Error(`${file}: expected a literal import specifier`);
        }
        const spec = specifier.text;
        const isRelative = spec.startsWith("./") && spec.endsWith(".ts");
        expect(
          isRelative || ALLOWED_NODE_BUILTINS.has(spec),
          `${file}: disallowed import "${spec}"`,
        ).toBe(true);
      }
      visit(source);
    }
  });

  it("never reads process.env, calls console.*, or references drizzle-orm internals in src/", () => {
    for (const file of srcFiles) {
      const code = readFileSync(file, "utf8")
        .split("\n")
        .filter((line) => !/^\s*(\/\/|\/\*|\*)/.test(line))
        .join("\n");
      expect(code, `${file} must not access process.env`).not.toMatch(/\bprocess\.env\b/);
      expect(code, `${file} must not call console.*`).not.toMatch(
        /\bconsole\.(log|info|debug|warn|error)\b/,
      );
      expect(code, `${file} must not couple to drizzle-orm`).not.toMatch(/drizzle-orm/i);
    }
  });

  it("contains zero clean-room violations across source, tests, and package documentation", () => {
    const banned = buildCleanRoomBannedPatterns();
    for (const file of allScannedFiles) {
      const text = readFileSync(file, "utf8");
      for (const pattern of banned) {
        expect(text, `${file} matched clean-room pattern ${pattern}`).not.toMatch(pattern);
      }
    }
  });
});

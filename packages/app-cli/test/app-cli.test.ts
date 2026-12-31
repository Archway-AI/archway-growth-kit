import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  CLI_VERSION,
  computeDiffHash,
  diffAppUpgrade,
  parseAppSource,
  planAppInstall,
  runCli,
  scaffoldStarterApp,
  STARTER_TEMPLATES,
  validateArchwayAppManifest,
} from "../src/index.ts";

const EXAMPLES_DIR = resolve(import.meta.dirname, "../../../examples/app-starters");

describe("@archwayai/app-cli manifest, starters & CLI", () => {
  it("prints structured --version --json envelope", async () => {
    const out: string[] = [];
    const code = await runCli(["--version", "--json"], { stdout: (l) => out.push(l) });
    expect(code).toBe(0);
    expect(JSON.parse(out.join("\n"))).toEqual({
      schema_version: "1",
      package: "@archwayai/app-cli",
      version: CLI_VERSION,
    });
  });

  it("parses GitHub shorthands, GitHub URLs, and rejects private hosts", () => {
    expect(parseAppSource("northwind/vip-discount@v1.2.0")).toEqual({
      kind: "github",
      owner: "northwind",
      repo: "vip-discount",
      ref: "v1.2.0",
      canonical: "northwind/vip-discount@v1.2.0",
    });
    expect(parseAppSource("https://github.com/northwind/vip-discount/tree/main")).toEqual({
      kind: "github",
      owner: "northwind",
      repo: "vip-discount",
      ref: "main",
      canonical: "northwind/vip-discount@main",
    });
    expect(() => parseAppSource("https://169.254.169.254/archway-app.json")).toThrow(
      /public host/i,
    );
    expect(() => parseAppSource("http://localhost:4318/archway-app.json")).toThrow(/https/i);
  });

  it("scaffolds, validates, fixes hashes, and plans all 3 starter templates", async () => {
    const base = mkdtempSync(join(tmpdir(), "archway-app-cli-starters-"));
    try {
      for (const template of STARTER_TEMPLATES) {
        const dir = join(base, template);
        const initOut: string[] = [];
        const initCode = await runCli(
          ["app", "init", dir, "--template", template, "--slug", `demo-${template}`, "--json"],
          { stdout: (l) => initOut.push(l) },
        );
        expect(initCode).toBe(0);
        const initJson = JSON.parse(initOut.join("\n")) as { ok: boolean; slug: string };
        expect(initJson.ok).toBe(true);
        expect(initJson.slug).toBe(`demo-${template}`);

        const readme = readFileSync(join(dir, "README.md"), "utf8");
        expect(readme).not.toContain("—");
        expect(readme).not.toMatch(/^npx @archwayai\/app-cli\b/m);
        expect(readme).toContain("packages/app-cli/dist/cli.js");

        const valOut: string[] = [];
        const valCode = await runCli(["validate", dir, "--json"], {
          stdout: (l) => valOut.push(l),
        });
        expect(valCode).toBe(0);
        expect((JSON.parse(valOut.join("\n")) as { ok: boolean }).ok).toBe(true);

        const planOut: string[] = [];
        const planCode = await runCli(
          [
            "plan",
            dir,
            "--hosts",
            "commerce,convert,campaigns,subscriptions",
            "--console",
            "--json",
          ],
          { stdout: (l) => planOut.push(l) },
        );
        expect(planCode).toBe(0);
        expect((JSON.parse(planOut.join("\n")) as { ok: boolean }).ok).toBe(true);
      }

      // Mutate pixel file in function starter -> validate fails -> --fix-hashes repairs it
      const fnDir = join(base, "function");
      writeFileSync(
        join(fnDir, "pixels/vip-pixel.js"),
        "analytics.subscribe('checkout_completed', () => {});\n",
      );
      const failCode = await runCli(["validate", fnDir, "--json"], { stdout: () => {} });
      expect(failCode).toBe(1);

      const fixOut: string[] = [];
      const fixCode = await runCli(["validate", fnDir, "--fix-hashes", "--json"], {
        stdout: (l) => fixOut.push(l),
      });
      expect(fixCode).toBe(0);
      const fixJson = JSON.parse(fixOut.join("\n")) as {
        ok: boolean;
        fixedHashes: Array<{ path: string }>;
      };
      expect(fixJson.ok).toBe(true);
      expect(fixJson.fixedHashes.map((h) => h.path)).toEqual(["pixels/vip-pixel.js"]);
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });

  it("validates all 3 checked-in examples/app-starters repositories", async () => {
    for (const template of STARTER_TEMPLATES) {
      const starterDir = join(EXAMPLES_DIR, template);
      const out: string[] = [];
      const code = await runCli(["validate", starterDir, "--json"], {
        stdout: (l) => out.push(l),
      });
      expect(code, out.join("\n")).toBe(0);
      const parsed = JSON.parse(out.join("\n")) as { ok: boolean };
      expect(parsed.ok).toBe(true);
    }
  });

  it("computes capability diffs requiring re-consent on added scopes, hosts, or code hashes", () => {
    const tmp = mkdtempSync(join(tmpdir(), "archway-app-diff-"));
    try {
      scaffoldStarterApp(tmp, { template: "function", slug: "northwind-vip" });
      const rawV1 = JSON.parse(readFileSync(join(tmp, "archway-app.json"), "utf8")) as Record<
        string,
        unknown
      >;
      const v1 = validateArchwayAppManifest(rawV1);
      expect(v1.ok).toBe(true);
      if (!v1.ok) return;

      const v2Raw = structuredClone(rawV1);
      v2Raw.version = "2.0.0";
      const ext = v2Raw.extends as Record<string, unknown>;
      const comm = ext.commerce as Record<string, unknown>;
      comm.oauth = {
        appUrl: "https://vip.example.com",
        redirectUrls: ["https://vip.example.com/cb"],
        scopes: ["read_orders", "read_customers"],
      };
      const v2 = validateArchwayAppManifest(v2Raw);
      expect(v2.ok).toBe(true);
      if (!v2.ok) return;

      const diff = diffAppUpgrade(
        { manifest: v1.value, pinnedSha: "1".repeat(40) },
        { manifest: v2.value, pinnedSha: "2".repeat(40) },
      );
      expect(diff.requiresReconsent).toBe(true);
      expect(diff.addedScopes).toEqual(["read_customers", "read_orders"]);
      expect(diff.addedOutboundHosts).toEqual(["vip.example.com"]);
      expect(computeDiffHash(diff)).toMatch(/^[0-9a-f]{64}$/);

      // Standalone Commerce plan rejects console-only manifest cleanly
      const consoleOnlyPlan = planAppInstall(
        {
          schema: "archway.app.v1",
          slug: "bi-only",
          name: "BI Only",
          version: "1.0.0",
          description: "Console-only BI app",
          developer: { name: "Northwind" },
          console: {
            group: "data",
            storeScope: "optional",
            studioUrl: "https://bi.example.com",
            redirectUris: ["https://bi.example.com/cb"],
            allowedRoles: ["owner", "admin"],
          },
          extends: {},
        },
        { mode: "standalone-commerce", enabledHosts: ["commerce"] },
      );
      expect(consoleOnlyPlan.installable).toBe(false);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

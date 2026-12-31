import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const ROOT = resolve(import.meta.dirname, "..");
const PACKAGES = [
  {
    dir: "packages/host-kit",
    name: "@archwayai/host-kit",
    requiredFiles: [
      "package/LICENSE",
      "package/NOTICE",
      "package/README.md",
      "package/package.json",
      "package/dist/index.js",
      "package/dist/index.d.ts",
      "package/dist/hosts/index.js",
      "package/dist/oauth/index.js",
      "package/dist/webhooks/index.js",
      "package/dist/tenancy/index.js",
      "package/dist/tokens/index.js",
      "package/dist/custody/index.js",
      "package/dist/console-oidc/index.js",
      "package/dist/console-browser/index.js",
      "package/dist/token-broker/index.js",
      "package/dist/machine/index.js",
      "package/dist/shopify-shell/index.js",
      "package/dist/testing/index.js",
    ],
    smokeImports: [
      "dist/index.js",
      "dist/hosts/index.js",
      "dist/oauth/index.js",
      "dist/webhooks/index.js",
      "dist/tenancy/index.js",
      "dist/tokens/index.js",
      "dist/custody/index.js",
      "dist/console-oidc/index.js",
      "dist/console-browser/index.js",
      "dist/token-broker/index.js",
      "dist/machine/index.js",
      "dist/shopify-shell/index.js",
      "dist/testing/index.js",
    ],
  },
  {
    dir: "packages/config-kit",
    name: "@archwayai/config-kit",
    requiredFiles: [
      "package/LICENSE",
      "package/NOTICE",
      "package/README.md",
      "package/package.json",
      "package/dist/index.js",
      "package/dist/index.d.ts",
      "package/dist/internal.js",
      "package/dist/internal.d.ts",
      "package/dist/envelope.js",
      "package/dist/envelope.d.ts",
      "package/dist/secrets.js",
      "package/dist/secrets.d.ts",
      "package/dist/plan.js",
      "package/dist/plan.d.ts",
      "package/dist/adapter.js",
      "package/dist/adapter.d.ts",
      "package/dist/conformance.js",
      "package/dist/conformance.d.ts",
      "package/dist/agent-pack.js",
      "package/dist/agent-pack.d.ts",
      "package/dist/cli.js",
      "package/dist/cli.d.ts",
      "package/dist/stack.js",
      "package/dist/stack.d.ts",
      "package/dist/stack-cli.js",
      "package/dist/stack-cli.d.ts",
      "package/dist/stack-cli-main.js",
      "package/dist/stack-cli-main.d.ts",
    ],
    smokeImports: [
      "dist/index.js",
      "dist/envelope.js",
      "dist/secrets.js",
      "dist/plan.js",
      "dist/adapter.js",
      "dist/conformance.js",
      "dist/agent-pack.js",
      "dist/cli.js",
      "dist/stack.js",
      "dist/stack-cli.js",
    ],
  },
  {
    dir: "packages/console-kit",
    name: "@archwayai/console-kit",
    requiredFiles: [
      "package/LICENSE",
      "package/NOTICE",
      "package/README.md",
      "package/package.json",
      "package/dist/index.js",
      "package/dist/index.d.ts",
      "package/dist/manifest.js",
      "package/dist/manifest.d.ts",
      "package/dist/internal.js",
      "package/dist/internal.d.ts",
      "package/dist/frame.js",
      "package/dist/frame.d.ts",
      "package/dist/attention.js",
      "package/dist/attention.d.ts",
      "package/dist/agent-action.js",
      "package/dist/agent-action.d.ts",
      "package/dist/oidc.js",
      "package/dist/oidc.d.ts",
      "package/dist/sign-in.js",
      "package/dist/sign-in.d.ts",
      "package/dist/frame-client.js",
      "package/dist/frame-client.d.ts",
      "package/dist/s2s.js",
      "package/dist/s2s.d.ts",
      "package/dist/http.js",
      "package/dist/http.d.ts",
      "package/dist/testing.js",
      "package/dist/testing.d.ts",
    ],
    smokeImports: [
      "dist/index.js",
      "dist/manifest.js",
      "dist/frame.js",
      "dist/attention.js",
      "dist/agent-action.js",
      "dist/oidc.js",
      "dist/sign-in.js",
      "dist/frame-client.js",
      "dist/s2s.js",
      "dist/http.js",
      "dist/testing.js",
    ],
  },
  {
    dir: "packages/sender-port",
    name: "@archwayai/sender-port",
    requiredFiles: [
      "package/LICENSE",
      "package/NOTICE",
      "package/README.md",
      "package/package.json",
      "package/dist/index.js",
      "package/dist/index.d.ts",
      "package/dist/webhooks.js",
      "package/dist/webhooks.d.ts",
    ],
    smokeImports: ["dist/index.js", "dist/webhooks.js"],
  },
  {
    dir: "packages/workflow-kit",
    name: "@archwayai/workflow-kit",
    requiredFiles: [
      "package/LICENSE",
      "package/NOTICE",
      "package/README.md",
      "package/package.json",
      "package/dist/index.js",
      "package/dist/index.d.ts",
      "package/dist/postgres-runner.js",
      "package/dist/temporal-adapter.js",
      "package/dist/schema.js",
    ],
    smokeImports: [
      "dist/index.js",
      "dist/postgres-runner.js",
      "dist/temporal-adapter.js",
      "dist/schema.js",
    ],
  },
  {
    dir: "packages/shadow-sink",
    name: "@archwayai/shadow-sink",
    requiredFiles: [
      "package/LICENSE",
      "package/NOTICE",
      "package/README.md",
      "package/package.json",
      "package/sql/0001_shadow_sink_events.sql",
      "package/dist/index.js",
      "package/dist/index.d.ts",
      "package/dist/server.js",
      "package/dist/server.d.ts",
      "package/dist/store.js",
      "package/dist/store.d.ts",
      "package/dist/sql-store.js",
      "package/dist/sql-store.d.ts",
      "package/dist/inspector.js",
      "package/dist/inspector.d.ts",
      "package/dist/cli.js",
      "package/dist/cli.d.ts",
    ],
    smokeImports: [
      "dist/index.js",
      "dist/server.js",
      "dist/store.js",
      "dist/sql-store.js",
      "dist/cli.js",
    ],
  },
  {
    dir: "packages/migration-kit",
    name: "@archwayai/migration-kit",
    requiredFiles: [
      "package/LICENSE",
      "package/NOTICE",
      "package/README.md",
      "package/package.json",
      "package/contracts/archway-migration-v1.schema.json",
      "package/dist/index.js",
      "package/dist/index.d.ts",
      "package/dist/contract.js",
      "package/dist/contract.d.ts",
      "package/dist/ndjson.js",
      "package/dist/ndjson.d.ts",
      "package/dist/watermark.js",
      "package/dist/watermark.d.ts",
      "package/dist/loader.js",
      "package/dist/loader.d.ts",
      "package/dist/cli.js",
      "package/dist/cli.d.ts",
    ],
    smokeImports: [
      "dist/index.js",
      "dist/contract.js",
      "dist/ndjson.js",
      "dist/watermark.js",
      "dist/loader.js",
      "dist/cli.js",
    ],
  },
  {
    dir: "packages/block-ast",
    name: "@archwayai/block-ast",
    requiredFiles: [
      "package/LICENSE",
      "package/NOTICE",
      "package/README.md",
      "package/package.json",
      "package/contracts/archway-brand-kit-v1.schema.json",
      "package/contracts/archway-component-manifest-v1.schema.json",
      "package/contracts/archway-page-block-v1.schema.json",
      "package/contracts/archway-ast-patch-v1.schema.json",
      "package/dist/index.js",
      "package/dist/index.d.ts",
      "package/dist/internal.js",
      "package/dist/internal.d.ts",
      "package/dist/schema.js",
      "package/dist/schema.d.ts",
      "package/dist/patch.js",
      "package/dist/patch.d.ts",
      "package/dist/lint.js",
      "package/dist/lint.d.ts",
      "package/dist/signifiers.js",
      "package/dist/signifiers.d.ts",
      "package/dist/compilers.js",
      "package/dist/compilers.d.ts",
      "package/dist/mcp.js",
      "package/dist/mcp.d.ts",
    ],
    smokeImports: [
      "dist/index.js",
      "dist/schema.js",
      "dist/patch.js",
      "dist/lint.js",
      "dist/signifiers.js",
      "dist/compilers.js",
      "dist/mcp.js",
    ],
  },
  {
    dir: "packages/app-cli",
    name: "@archwayai/app-cli",
    requiredFiles: [
      "package/LICENSE",
      "package/NOTICE",
      "package/README.md",
      "package/package.json",
      "package/dist/index.js",
      "package/dist/index.d.ts",
      "package/dist/manifest.js",
      "package/dist/manifest.d.ts",
      "package/dist/starters.js",
      "package/dist/starters.d.ts",
      "package/dist/dev-sync.js",
      "package/dist/dev-sync.d.ts",
      "package/dist/cli.js",
      "package/dist/cli.d.ts",
    ],
    smokeImports: [
      "dist/index.js",
      "dist/manifest.js",
      "dist/starters.js",
      "dist/dev-sync.js",
      "dist/cli.js",
    ],
  },
  {
    dir: "packages/pg-scope",
    name: "@archwayai/pg-scope",
    requiredFiles: [
      "package/LICENSE",
      "package/NOTICE",
      "package/README.md",
      "package/package.json",
      "package/dist/index.js",
      "package/dist/index.d.ts",
      "package/dist/constants.js",
      "package/dist/constants.d.ts",
      "package/dist/validate.js",
      "package/dist/validate.d.ts",
      "package/dist/scoper.js",
      "package/dist/scoper.d.ts",
      "package/dist/sql.js",
      "package/dist/sql.d.ts",
      "package/dist/schema-normalizer.js",
      "package/dist/schema-normalizer.d.ts",
      "package/dist/conformance.js",
      "package/dist/conformance.d.ts",
      "package/dist/privileges.js",
      "package/dist/privileges.d.ts",
      "package/docs/rust-scoping.md",
    ],
    smokeImports: [
      "dist/index.js",
      "dist/constants.js",
      "dist/validate.js",
      "dist/scoper.js",
      "dist/sql.js",
      "dist/schema-normalizer.js",
      "dist/conformance.js",
      "dist/privileges.js",
    ],
  },
];

const FORBIDDEN_PATTERNS = [
  /@archway-ai\//,
  /\/Users\//,
  /\/home\/[a-z0-9_-]+\//i,
  /archwayai\.io/,
  /workspace:/,
];

const workDir = mkdtempSync(join(tmpdir(), "archway-growth-kit-pack-"));

try {
  for (const pkg of PACKAGES) {
    const pkgDir = join(ROOT, pkg.dir);
    const out = execFileSync("pnpm", ["pack", "--pack-destination", workDir], {
      cwd: pkgDir,
      encoding: "utf8",
    }).trim();
    const tarball = out.split("\n").at(-1)?.trim();
    if (!tarball || !tarball.endsWith(".tgz")) {
      throw new Error(`Unexpected pnpm pack output for ${pkg.name}: ${out}`);
    }

    const entries = execFileSync("tar", ["-tzf", tarball], { encoding: "utf8" })
      .trim()
      .split("\n")
      .filter(Boolean);

    for (const required of pkg.requiredFiles) {
      if (!entries.includes(required)) {
        throw new Error(`${pkg.name}: missing required file in tarball: ${required}`);
      }
    }

    const extractDir = join(workDir, pkg.dir.replaceAll("/", "_"));
    execFileSync("mkdir", ["-p", extractDir]);
    execFileSync("tar", ["-xzf", tarball, "-C", extractDir]);

    const packedPkg = JSON.parse(readFileSync(join(extractDir, "package/package.json"), "utf8"));
    if (packedPkg.name !== pkg.name) {
      throw new Error(`Expected packed name ${pkg.name}, got ${packedPkg.name}`);
    }
    if (packedPkg.license !== "Apache-2.0") {
      throw new Error(`${pkg.name}: expected Apache-2.0 license`);
    }
    if (packedPkg.private) {
      throw new Error(`${pkg.name}: must not have private: true`);
    }

    for (const entry of entries) {
      const fullPath = join(extractDir, entry);
      if (!statSync(fullPath).isFile()) continue;
      const text = readFileSync(fullPath, "utf8");
      for (const pattern of FORBIDDEN_PATTERNS) {
        if (pattern.test(text)) {
          throw new Error(`${pkg.name}: forbidden pattern ${pattern} matched in ${entry}`);
        }
      }
    }

    const hasRuntimeDeps = Object.keys(packedPkg.dependencies ?? {}).length > 0;
    const pkgNodeModules = join(pkgDir, "node_modules");
    if (hasRuntimeDeps && existsSync(pkgNodeModules)) {
      symlinkSync(pkgNodeModules, join(extractDir, "package", "node_modules"));
    }

    for (const rel of pkg.smokeImports) {
      const mod = await import(pathToFileURL(join(extractDir, "package", rel)).href);
      if (Object.keys(mod).length === 0) {
        throw new Error(`${pkg.name}: smoke import ${rel} had no runtime exports`);
      }
    }

    if (pkg.name === "@archwayai/pg-scope") {
      const consumer = join(extractDir, "consumer");
      const scope = join(consumer, "node_modules", "@archwayai");
      mkdirSync(scope, { recursive: true });
      symlinkSync(join(extractDir, "package"), join(scope, "pg-scope"));
      symlinkSync(join(pkgNodeModules, "@types"), join(consumer, "node_modules", "@types"));
      writeFileSync(
        join(consumer, "check.mjs"),
        `import * as root from "@archwayai/pg-scope";
import * as subpath from "@archwayai/pg-scope/privileges";
for (const name of ["capturePrivilegeManifest", "formatPrivilegeManifest", "diffPrivilegeManifests", "assertPrivilegePosture", "PgPrivilegePostureError"]) {
  if (typeof root[name] !== "function" || root[name] !== subpath[name]) throw new Error("Missing or mismatched export: " + name);
}
`,
      );
      execFileSync(process.execPath, ["check.mjs"], { cwd: consumer });
      const privilegeTypes = [
        "PgQueryClient",
        "PgPrincipal",
        "PgAclFact",
        "PgAccessFact",
        "PgPrivilegeObject",
        "PgRoleFact",
        "PgMembershipFact",
        "PgImplicitMembershipFact",
        "PgRoleCheck",
        "PgColumnFact",
        "PgRelationFact",
        "PgPolicyFact",
        "PgRoutineFact",
        "PgPrivilegeCaptureOptions",
        "PgPrivilegeManifest",
        "PgExpectedObject",
        "PgExpectedRelation",
        "PgExpectedRoutine",
        "PgPrivilegeRequirements",
        "PgPrivilegeViolation",
        "PgPrivilegePostureError",
        "PgPrivilegeChange",
        "PgPrivilegeDiff",
      ];
      writeFileSync(
        join(consumer, "check.mts"),
        `import * as Root from "@archwayai/pg-scope";
import * as Sub from "@archwayai/pg-scope/privileges";
import type { PoolClient } from "pg";
type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
type Assert<T extends true> = T;
export type Checks = [${privilegeTypes.map((name) => `Assert<Equal<Root.${name}, Sub.${name}>>`).join(", ")}];
declare const client: PoolClient;
declare const requirements: Root.PgPrivilegeRequirements;
const options = { schemas: ["tenant"], roles: ["app"], runtimeRole: "app" };
const before: Root.PgPrivilegeManifest = await Root.capturePrivilegeManifest(client, options);
const after: Sub.PgPrivilegeManifest = await Sub.capturePrivilegeManifest(client, options);
const baseline: string = Root.formatPrivilegeManifest(before);
const current: string = Sub.formatPrivilegeManifest(after);
const rootDiff: Root.PgPrivilegeDiff = Root.diffPrivilegeManifests(before, after);
const subDiff: Sub.PgPrivilegeDiff = Sub.diffPrivilegeManifests(before, after);
Root.assertPrivilegePosture(before, requirements);
Sub.assertPrivilegePosture(after, requirements);
`,
      );
      execFileSync(
        join(pkgDir, "node_modules/.bin/tsc"),
        [
          "--noEmit",
          "--strict",
          "--target",
          "es2022",
          "--module",
          "nodenext",
          "--moduleResolution",
          "nodenext",
          "check.mts",
        ],
        { cwd: consumer, stdio: "pipe" },
      );
    }

    if (packedPkg.bin) {
      const binEntries =
        typeof packedPkg.bin === "string"
          ? [[packedPkg.name, packedPkg.bin]]
          : typeof packedPkg.bin === "object"
            ? Object.entries(packedPkg.bin)
            : [];
      for (const [binName, binRel] of binEntries) {
        const binFull = join(extractDir, "package", String(binRel));
        const binMode = statSync(binFull).mode;
        if ((binMode & 0o111) === 0) {
          throw new Error(
            `${pkg.name}: bin "${binName}" (${binRel}) is not executable (mode 0o${(binMode & 0o777).toString(8)}; expected 0o755)`,
          );
        }
        const firstLine = readFileSync(binFull, "utf8").split(/\r?\n/, 1)[0];
        if (firstLine !== "#!/usr/bin/env node") {
          throw new Error(
            `${pkg.name}: bin "${binName}" (${binRel}) must start with "#!/usr/bin/env node"`,
          );
        }
        const binOut = execFileSync(process.execPath, [binFull, "--version", "--json"], {
          encoding: "utf8",
        });
        const parsedBin = JSON.parse(binOut);
        if (parsedBin.schema_version !== "1" || parsedBin.version !== packedPkg.version) {
          throw new Error(`${pkg.name}: bin "${binName}" returned unexpected version envelope`);
        }
      }
    }

    console.log(
      `PASS ${pkg.name}@${packedPkg.version} (${entries.length} files, ${pkg.smokeImports.length} ESM imports verified)`,
    );
  }

  const releaseWorkflow = readFileSync(join(ROOT, ".github/workflows/release.yml"), "utf8");
  for (const pkg of PACKAGES) {
    const slug = pkg.dir.replace(/^packages\//, "");
    const optionPattern = new RegExp(`^\\s*-\\s+${slug}\\s*$`, "m");
    const publishPattern = new RegExp(`publish_one\\s+packages/${slug}(?:\\s|$)`);
    if (!optionPattern.test(releaseWorkflow) || !publishPattern.test(releaseWorkflow)) {
      throw new Error(
        `${pkg.name}: missing from .github/workflows/release.yml (expected workflow_dispatch option "${slug}" and "publish_one packages/${slug}")`,
      );
    }
  }
  console.log(
    `PASS .github/workflows/release.yml covers all ${PACKAGES.length} workspace packages`,
  );
} finally {
  rmSync(workDir, { recursive: true, force: true });
}

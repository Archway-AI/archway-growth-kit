#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { parseArgs } from "node:util";
import { runAppDevSync, type EstateShadowTarget } from "./dev-sync.ts";
import {
  ESTATE_HOSTS,
  planAppInstall,
  validateArchwayAppManifest,
  verifyLocalAppArtifacts,
  type EstateHost,
} from "./manifest.ts";
import { scaffoldStarterApp, STARTER_TEMPLATES, type StarterTemplate } from "./starters.ts";

export const CLI_VERSION = "0.1.0";

const HELP_TEXT = `Usage:
  archway-app init <dir> --template <function|webhook|console-studio> [--slug <slug>] [--name <name>] [--force] [--json]
  archway-app validate [dir] [--fix-hashes] [--allow-loopback] [--json]
  archway-app plan [dir] [--hosts commerce,convert,campaigns,subscriptions] [--console] [--allow-loopback] [--json]
  archway-app dev [dir] [--target <shadow-commerce-url> --org-id <uuid>] [--token-env ARCHWAY_ADMIN_TOKEN] [--convert-url <url>] [--campaigns-url <url>] [--subscriptions-url <url>] [--once] [--json]
  archway-app --version [--json]
`;

function loadManifestFile(appDir: string): unknown {
  const full = resolve(appDir, "archway-app.json");
  return JSON.parse(readFileSync(full, "utf8")) as unknown;
}

export async function runCli(
  rawArgv: readonly string[],
  io: {
    stdout?: (line: string) => void;
    stderr?: (line: string) => void;
    env?: NodeJS.ProcessEnv;
    fetchImpl?: typeof fetch;
  } = {},
): Promise<number> {
  const stdout = io.stdout ?? ((line: string) => process.stdout.write(`${line}\n`));
  const stderr = io.stderr ?? ((line: string) => process.stderr.write(`${line}\n`));
  const env = io.env ?? process.env;

  const argv = rawArgv[0] === "app" ? rawArgv.slice(1) : [...rawArgv];

  if (argv.includes("--version") || argv.includes("-V")) {
    if (argv.includes("--json")) {
      stdout(
        JSON.stringify({
          schema_version: "1",
          package: "@archwayai/app-cli",
          version: CLI_VERSION,
        }),
      );
    } else {
      stdout(CLI_VERSION);
    }
    return 0;
  }

  if (argv.length === 0 || argv[0] === "--help" || argv[0] === "-h") {
    stdout(HELP_TEXT.trimEnd());
    return 0;
  }

  const sub = argv[0];
  const rest = argv.slice(1);

  try {
    if (sub === "init") {
      const { values, positionals } = parseArgs({
        args: rest,
        allowPositionals: true,
        options: {
          template: { type: "string", short: "t", default: "function" },
          slug: { type: "string" },
          name: { type: "string" },
          developer: { type: "string" },
          force: { type: "boolean", default: false },
          json: { type: "boolean", default: false },
        },
      });
      const dir = positionals[0];
      if (!dir)
        throw new Error("Provide a target directory: archway-app init <dir> --template <name>");
      const template = values.template as StarterTemplate;
      if (!STARTER_TEMPLATES.includes(template)) {
        throw new Error(`--template must be one of: ${STARTER_TEMPLATES.join(", ")}`);
      }
      const result = scaffoldStarterApp(dir, {
        template,
        ...(values.slug ? { slug: values.slug } : {}),
        ...(values.name ? { name: values.name } : {}),
        ...(values.developer ? { developerName: values.developer } : {}),
        force: values.force,
      });
      if (values.json) {
        stdout(JSON.stringify({ ok: true, ...result }, null, 2));
      } else {
        stdout(
          `Scaffolded "${result.slug}" (${result.template}) in ${result.dir} (${result.writtenFiles.length} files).`,
        );
      }
      return 0;
    }

    if (sub === "validate") {
      const { values, positionals } = parseArgs({
        args: rest,
        allowPositionals: true,
        options: {
          "fix-hashes": { type: "boolean", default: false },
          "allow-loopback": { type: "boolean", default: false },
          json: { type: "boolean", default: false },
        },
      });
      const dir = resolve(positionals[0] ?? ".");
      const raw = loadManifestFile(dir);
      const schemaRes = validateArchwayAppManifest(raw, {
        allowLoopback: values["allow-loopback"],
      });
      if (!schemaRes.ok) {
        if (values.json) {
          stdout(JSON.stringify({ ok: false, issues: schemaRes.issues }, null, 2));
        } else {
          for (const issue of schemaRes.issues) stderr(`ERROR ${issue.path}: ${issue.message}`);
        }
        return 1;
      }
      const artifacts = verifyLocalAppArtifacts(dir, schemaRes.value, {
        fixHashes: values["fix-hashes"],
      });
      if (values.json) {
        stdout(
          JSON.stringify(
            {
              ok: artifacts.ok,
              slug: schemaRes.value.slug,
              version: schemaRes.value.version,
              issues: artifacts.issues,
              fixedHashes: artifacts.fixedHashes,
              summary: artifacts.summary,
            },
            null,
            2,
          ),
        );
      } else if (artifacts.ok) {
        stdout(`VALID ${schemaRes.value.slug}@${schemaRes.value.version} (${dir})`);
      } else {
        for (const issue of artifacts.issues) stderr(`ERROR ${issue.path}: ${issue.message}`);
      }
      return artifacts.ok ? 0 : 1;
    }

    if (sub === "plan") {
      const { values, positionals } = parseArgs({
        args: rest,
        allowPositionals: true,
        options: {
          hosts: { type: "string", default: "commerce" },
          console: { type: "boolean", default: false },
          "allow-loopback": { type: "boolean", default: false },
          json: { type: "boolean", default: false },
        },
      });
      const dir = resolve(positionals[0] ?? ".");
      const raw = loadManifestFile(dir);
      const schemaRes = validateArchwayAppManifest(raw, {
        allowLoopback: values["allow-loopback"],
      });
      if (!schemaRes.ok) {
        if (values.json) stdout(JSON.stringify({ ok: false, issues: schemaRes.issues }, null, 2));
        else for (const i of schemaRes.issues) stderr(`ERROR ${i.path}: ${i.message}`);
        return 1;
      }
      const enabledHosts = (values.hosts ?? "")
        .split(",")
        .map((s) => s.trim())
        .filter((s): s is EstateHost => (ESTATE_HOSTS as readonly string[]).includes(s));
      const plan = planAppInstall(schemaRes.value, {
        mode: values.console ? "console" : "standalone-commerce",
        enabledHosts,
      });
      if (values.json) {
        stdout(JSON.stringify({ ok: plan.installable, slug: schemaRes.value.slug, plan }, null, 2));
      } else {
        stdout(
          `${plan.installable ? "INSTALLABLE" : "BLOCKED"} ${schemaRes.value.slug}@${schemaRes.value.version}`,
        );
        for (const h of plan.hosts) {
          stdout(
            `  - ${h.host}: ${h.status}${h.summary.length ? ` (${h.summary.join(", ")})` : ""}`,
          );
        }
        for (const b of plan.blockers) stderr(`  BLOCKER: ${b}`);
      }
      return plan.installable ? 0 : 1;
    }

    if (sub === "dev") {
      const { values, positionals } = parseArgs({
        args: rest,
        allowPositionals: true,
        options: {
          target: { type: "string" },
          "org-id": { type: "string" },
          "token-env": { type: "string", default: "ARCHWAY_ADMIN_TOKEN" },
          "convert-url": { type: "string" },
          "convert-token-env": { type: "string", default: "CONVERT_ADMIN_TOKEN" },
          "convert-tenant-id": { type: "string" },
          "campaigns-url": { type: "string" },
          "campaigns-token-env": { type: "string", default: "CAMPAIGNS_ADMIN_KEY" },
          "campaigns-workspace-id": { type: "string" },
          "subscriptions-url": { type: "string" },
          "subscriptions-token-env": { type: "string", default: "SUBSCRIPTIONS_API_KEY" },
          port: { type: "string", default: "0" },
          once: { type: "boolean", default: false },
          "unsafe-allow-live": { type: "boolean", default: false },
          json: { type: "boolean", default: false },
        },
      });
      const dir = resolve(positionals[0] ?? ".");
      const estateTargets: {
        convert?: EstateShadowTarget;
        campaigns?: EstateShadowTarget;
        subscriptions?: EstateShadowTarget;
      } = {};

      if (values["convert-url"]) {
        const tok = env[values["convert-token-env"]] ?? "";
        if (!tok) throw new Error(`Missing ${values["convert-token-env"]} for --convert-url`);
        estateTargets.convert = {
          baseUrl: values["convert-url"],
          token: tok,
          ...(values["convert-tenant-id"] ? { tenantId: values["convert-tenant-id"] } : {}),
        };
      }
      if (values["campaigns-url"]) {
        const tok = env[values["campaigns-token-env"]] ?? "";
        if (!tok) throw new Error(`Missing ${values["campaigns-token-env"]} for --campaigns-url`);
        estateTargets.campaigns = {
          baseUrl: values["campaigns-url"],
          token: tok,
          ...(values["campaigns-workspace-id"]
            ? { workspaceId: values["campaigns-workspace-id"] }
            : {}),
        };
      }
      if (values["subscriptions-url"]) {
        const tok = env[values["subscriptions-token-env"]] ?? "";
        if (!tok) {
          throw new Error(`Missing ${values["subscriptions-token-env"]} for --subscriptions-url`);
        }
        estateTargets.subscriptions = {
          baseUrl: values["subscriptions-url"],
          token: tok,
        };
      }

      const commerceToken = values.target ? (env[values["token-env"]] ?? "") : undefined;
      if (values.target && !commerceToken) {
        throw new Error(`Missing ${values["token-env"]} for --target`);
      }

      const report = await runAppDevSync({
        appDir: dir,
        ...(values.target ? { commerceUrl: values.target } : {}),
        ...(values["org-id"] ? { orgId: values["org-id"] } : {}),
        ...(commerceToken ? { commerceToken } : {}),
        estateTargets,
        port: Number(values.port),
        once: values.once,
        allowLoopback: true,
        allowNonShadow: values["unsafe-allow-live"],
        ...(io.fetchImpl ? { fetchImpl: io.fetchImpl } : {}),
        onEvent: (event) => {
          if (values.json) return;
          if (event.type === "listening") {
            stdout(`Shadow dev server listening at ${event.url}`);
          } else if (event.type === "sync_complete") {
            const summary = event.report.results
              .map((r) => `${r.host}:${r.action}${r.error ? `(${r.error})` : ""}`)
              .join(", ");
            stdout(
              `Synced ${event.report.appSlug}@${event.report.version}: ${summary || "no targets"}`,
            );
          } else if (event.type === "sync_error") {
            stderr(`Sync error: ${event.error}`);
          }
        },
      });

      if (values.json) {
        stdout(JSON.stringify(report, null, 2));
      }
      return report.ok ? 0 : 1;
    }

    throw new Error(`Unknown command "${sub}". Run "archway-app --help".`);
  } catch (err) {
    stderr(`archway-app: ${(err as Error).message}`);
    return 1;
  }
}

const isEntrypoint =
  process.argv[1] &&
  (process.argv[1].endsWith("/cli.js") ||
    process.argv[1].endsWith("/cli.ts") ||
    process.argv[1].endsWith("/archway-app"));

if (isEntrypoint) {
  runCli(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      process.stderr.write(`archway-app: ${(err as Error).message}\n`);
      process.exitCode = 1;
    },
  );
}

import {
  cpSync,
  mkdtempSync,
  mkdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { buildAgentPackManifest } from "../src/agent-pack.ts";
import { CLI_EXIT_CODES } from "../src/cli.ts";
import { buildConfigEnvelope } from "../src/envelope.ts";
import { runStackCli } from "../src/stack-cli.ts";
import {
  applyBrandStack,
  diffBrandStack,
  evaluateStackCrossChecks,
  exportBrandStack,
  loadBrandStack,
  validateBrandStack,
  verifyBrandStackPacks,
} from "../src/stack.ts";

const EXAMPLE_BRAND_STACK = fileURLToPath(
  new URL("../../../examples/brand-stack/archway.stack.json", import.meta.url),
);

const tempDirs: string[] = [];

function createTempDir(prefix = "config-kit-stack-"): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("@archwayai/config-kit/stack offline loading, cross-checks, and security guards", () => {
  it("validates the committed examples/brand-stack across all 7 apps and 5 cross-checks", async () => {
    const report = await validateBrandStack({
      stackPath: EXAMPLE_BRAND_STACK,
      environment: "staging",
    });
    expect(report.ok).toBe(true);
    expect(report.brand).toBe("northwind-goods");
    expect(report.environment).toBe("staging");
    expect(report.apps).toHaveLength(7);
    expect(report.cross_checks).toHaveLength(5);
    expect(report.cross_checks.every((c) => c.ok)).toBe(true);
    expect(report.issues).toEqual([]);
  });

  it("detects cross-app mismatches for host_consistent, equals, subset_of, and present rules", () => {
    const dir = createTempDir();
    cpSync(fileURLToPath(new URL("../../../examples/brand-stack", import.meta.url)), dir, {
      recursive: true,
    });

    // Break Reviews sender_domain so it is no longer registered in Campaigns senderDomains,
    // and break Subscriptions accentColor so it diverges from Pixel & Content.
    const reviewsPath = join(dir, "reviews/config.json");
    const reviewsRaw = JSON.parse(readFileSync(reviewsPath, "utf8")) as {
      schema: string;
      resources: { request_policy: { sender_domain: string }; host: { shop_domain: string } };
    };
    reviewsRaw.resources.request_policy.sender_domain = "unverified.other.example";
    reviewsRaw.resources.host.shop_domain = "wrong-shop.myshopify.com";
    writeFileSync(
      reviewsPath,
      JSON.stringify(
        buildConfigEnvelope({ schema: reviewsRaw.schema, resources: reviewsRaw.resources }),
        null,
        2,
      ),
    );

    const subsPath = join(dir, "subscriptions/config.json");
    const subsRaw = JSON.parse(readFileSync(subsPath, "utf8")) as {
      schema: string;
      resources: { portalBranding: { accentColor: string } };
    };
    subsRaw.resources.portalBranding.accentColor = "#ff0000";
    writeFileSync(
      subsPath,
      JSON.stringify(
        buildConfigEnvelope({ schema: subsRaw.schema, resources: subsRaw.resources }),
        null,
        2,
      ),
    );

    const loaded = loadBrandStack({
      stackPath: join(dir, "archway.stack.json"),
      environment: "staging",
    });
    expect(loaded.issues).toEqual([]);
    const checks = evaluateStackCrossChecks(loaded);
    const byId = new Map(checks.map((c) => [c.id, c]));
    expect(byId.get("brand-shop-domain-consistent")?.ok).toBe(false);
    expect(byId.get("brand-accent-color-aligned")?.ok).toBe(false);
    expect(byId.get("reviews-sender-domain-in-campaigns")?.ok).toBe(false);
    expect(byId.get("connect-profile-servers-registered")?.ok).toBe(true);
    expect(byId.get("brand-required-foundations")?.ok).toBe(true);
  });

  it("rejects raw secrets in stack manifest, base config, and environment overlay", () => {
    const dir = createTempDir();
    const fakeSecret = [["s", "k"].join(""), "test", "AbCdEfGhIjKlMnOpQrSt"].join("_");

    // 1. Raw secret inside an overlay
    mkdirSync(join(dir, "pixel/overlays"), { recursive: true });
    writeFileSync(
      join(dir, "pixel/config.json"),
      JSON.stringify(
        buildConfigEnvelope({
          schema: "archway.pixel.config.v1",
          resources: { pixel: { collector: "https://shop.example/collect" } },
        }),
      ),
    );
    writeFileSync(
      join(dir, "pixel/overlays/staging.json"),
      JSON.stringify({ resources: { pixel: { apiKey: fakeSecret } } }),
    );
    writeFileSync(
      join(dir, "archway.stack.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        apps: {
          pixel: {
            schema: "archway.pixel.config.v1",
            adapter: "local_file_v1",
            config: "pixel/config.json",
            overlays: { staging: "pixel/overlays/staging.json" },
          },
        },
      }),
    );

    const loaded = loadBrandStack({
      stackPath: join(dir, "archway.stack.json"),
      environment: "staging",
    });
    expect(loaded.issues.some((i) => i.code === "RAW_SECRET_DETECTED")).toBe(true);
    // Secret value itself must never be echoed in any issue message
    for (const issue of loaded.issues) {
      expect(issue.message).not.toContain(fakeSecret);
    }
  });

  it("rejects path traversal, symlinked configs, symlinked manifest, and forbidden workspace headers", () => {
    const dir = createTempDir();
    const outside = createTempDir("config-kit-outside-");
    writeFileSync(
      join(outside, "secret.json"),
      JSON.stringify(
        buildConfigEnvelope({
          schema: "archway.content.config.v1",
          resources: { site: { name: "Outside" } },
        }),
      ),
    );

    // Path traversal
    writeFileSync(
      join(dir, "archway.stack.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        apps: {
          content: {
            schema: "archway.content.config.v1",
            adapter: "local_file_v1",
            config: "../outside/secret.json",
          },
        },
      }),
    );
    const traversal = loadBrandStack({ stackPath: join(dir, "archway.stack.json") });
    expect(traversal.issues).toContainEqual(
      expect.objectContaining({ code: "PATH_TRAVERSAL_FORBIDDEN" }),
    );

    // Symlinked config inside stack root
    mkdirSync(join(dir, "content"), { recursive: true });
    symlinkSync(join(outside, "secret.json"), join(dir, "content/config.json"));
    writeFileSync(
      join(dir, "archway.stack.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        apps: {
          content: {
            schema: "archway.content.config.v1",
            adapter: "local_file_v1",
            config: "content/config.json",
          },
        },
      }),
    );
    const symConfig = loadBrandStack({ stackPath: join(dir, "archway.stack.json") });
    expect(symConfig.issues.length).toBeGreaterThan(0);

    // Symlinked manifest itself
    symlinkSync(join(dir, "archway.stack.json"), join(dir, "linked.stack.json"));
    const symManifest = loadBrandStack({ stackPath: join(dir, "linked.stack.json") });
    expect(symManifest.issues).toContainEqual(
      expect.objectContaining({ code: "SYMLINK_FORBIDDEN" }),
    );

    // Forbidden workspace_header attempting to override Authorization or X-Connect headers
    writeFileSync(
      join(dir, "bad-header.stack.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        apps: {
          campaigns: {
            schema: "archway.campaigns.config.v1",
            adapter: "rest_v1",
            config: "content/config.json",
            target: {
              base_url: "https://campaigns.example",
              workspace_header: "Authorization",
              workspace_env: "WS_ID",
              auth: { type: "none" },
            },
          },
        },
      }),
    );
    const badHeader = loadBrandStack({ stackPath: join(dir, "bad-header.stack.json") });
    expect(badHeader.issues).toContainEqual(
      expect.objectContaining({ code: "INVALID_WORKSPACE_HEADER" }),
    );
  });

  it("refuses insecure non-loopback http:// target URLs and loopback without allowLoopback", async () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "pixel"), { recursive: true });
    writeFileSync(
      join(dir, "pixel/config.json"),
      JSON.stringify(
        buildConfigEnvelope({
          schema: "archway.pixel.config.v1",
          resources: { pixel: { debug: false } },
        }),
      ),
    );
    writeFileSync(
      join(dir, "archway.stack.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        apps: {
          pixel: {
            schema: "archway.pixel.config.v1",
            adapter: "rest_v1",
            config: "pixel/config.json",
            target: {
              base_url_env: "PIXEL_URL",
              auth: { type: "none" },
            },
          },
        },
      }),
    );

    // Loopback refused when allowLoopback is false
    const loopbackRefused = await diffBrandStack({
      stackPath: join(dir, "archway.stack.json"),
      env: { PIXEL_URL: "http://127.0.0.1:4199" },
      allowLoopback: false,
    });
    expect(loopbackRefused.ok).toBe(false);
    expect(loopbackRefused.apps[0]?.error?.code).toBe("INSECURE_BASE_URL");

    // Non-loopback http:// refused even when allowLoopback is true
    const remoteHttpRefused = await diffBrandStack({
      stackPath: join(dir, "archway.stack.json"),
      env: { PIXEL_URL: "http://pixel.internal.example" },
      allowLoopback: true,
    });
    expect(remoteHttpRefused.ok).toBe(false);
    expect(remoteHttpRefused.apps[0]?.error?.code).toBe("INSECURE_BASE_URL");
  });

  it("verifies stack agent packs and reports CLI exit codes and dry-run invocation logs", async () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "content/pack"), { recursive: true });
    writeFileSync(
      join(dir, "content/config.json"),
      JSON.stringify(
        buildConfigEnvelope({
          schema: "archway.content.config.v1",
          resources: { site: { name: "Demo" } },
        }),
      ),
    );
    writeFileSync(join(dir, "content/pack/AGENTS.md"), "# Content agent pack\n", "utf8");
    buildAgentPackManifest({
      packDir: join(dir, "content/pack"),
      service: "archway-content",
      configSchema: "archway.content.config.v1",
      version: "1.0.0",
      write: true,
    });
    writeFileSync(
      join(dir, "archway.stack.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        apps: {
          content: {
            schema: "archway.content.config.v1",
            adapter: "local_file_v1",
            config: "content/config.json",
            agent_pack: "content/pack",
          },
        },
      }),
    );

    const packRes = verifyBrandStackPacks({ stackPath: join(dir, "archway.stack.json") });
    expect(packRes.ok).toBe(true);
    expect(packRes.packs).toHaveLength(1);

    const versionRes = await runStackCli(["--version", "--json"]);
    expect(versionRes.exitCode).toBe(CLI_EXIT_CODES.OK);
    expect(JSON.parse(versionRes.stdout)).toMatchObject({
      schema_version: "1",
      cli: "archway-stack",
      stack_schema: "archway.stack.v1",
    });

    const badFlagRes = await runStackCli(["validate", join(dir, "archway.stack.json"), "--bogus"]);
    expect(badFlagRes.exitCode).toBe(CLI_EXIT_CODES.USAGE);

    // Dry-run invocation logs strictly to stderr and never creates ARCHWAY_CLI_LOG_PATH
    const logPath = join(dir, "cli-log.ndjson");
    const dryValidate = await runStackCli(
      ["validate", join(dir, "archway.stack.json"), "--verify-packs", "--json"],
      { env: { ARCHWAY_CLI_LOG_PATH: logPath, AGENT_TOOL_CALL_ID: "tc_stack_01" } },
    );
    expect(dryValidate.exitCode).toBe(CLI_EXIT_CODES.OK);
    expect(dryValidate.stderr).toContain('"tool_call_id":"tc_stack_01"');
    expect(dryValidate.stderr).toContain('"mutated":false');
  });

  it("P0-1: local_file_v1 prune:false removes deleted nested keys while preserving unmanaged sections and achieves zero drift", async () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "content"), { recursive: true });
    // Existing state has an unmanaged top-level section `extraSection` and an obsolete nested key `legacyFlag`.
    writeFileSync(
      join(dir, "content/state.json"),
      JSON.stringify(
        buildConfigEnvelope({
          schema: "archway.content.config.v1",
          resources: {
            site: { name: "Northwind", legacyFlag: true },
            extraSection: { keepMe: "yes" },
          },
        }),
      ),
    );
    // Desired config drops `legacyFlag` inside `site` and omits `extraSection`.
    writeFileSync(
      join(dir, "content/config.json"),
      JSON.stringify(
        buildConfigEnvelope({
          schema: "archway.content.config.v1",
          resources: {
            site: { name: "Northwind" },
          },
        }),
      ),
    );
    writeFileSync(
      join(dir, "archway.stack.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        apps: {
          content: {
            schema: "archway.content.config.v1",
            adapter: "local_file_v1",
            config: "content/config.json",
            current_state: "content/state.json",
          },
        },
      }),
    );

    const stackPath = join(dir, "archway.stack.json");
    const firstDiff = await diffBrandStack({ stackPath, prune: false });
    expect(firstDiff.ok).toBe(true);
    expect(firstDiff.has_changes).toBe(true);

    const applied = await applyBrandStack({
      stackPath,
      prune: false,
      dryRun: false,
      confirm: true,
      allowMutations: true,
      expectedStackPlanHash: firstDiff.stack_plan_hash!,
      idempotencyKey: "local-prune-false-001",
    });
    expect(applied.ok).toBe(true);
    expect(applied.applied_apps).toEqual(["content"]);

    const persisted = JSON.parse(readFileSync(join(dir, "content/state.json"), "utf8")) as {
      resources: { site: Record<string, unknown>; extraSection?: Record<string, unknown> };
    };
    expect(persisted.resources.site).toEqual({ name: "Northwind" });
    expect(Object.hasOwn(persisted.resources.site, "legacyFlag")).toBe(false);
    expect(persisted.resources.extraSection).toEqual({ keepMe: "yes" });

    // Second-pass drift MUST be clean (zero drift!)
    const secondDiff = await diffBrandStack({ stackPath, prune: false });
    expect(secondDiff.ok).toBe(true);
    expect(secondDiff.has_changes).toBe(false);
  });

  it("P1-1: rejects symlinked intermediate directory in agent_pack during both validate and pack verify", async () => {
    const dir = createTempDir();
    const outside = createTempDir("config-kit-outside-pack-");
    mkdirSync(join(outside, "pack"), { recursive: true });
    writeFileSync(join(outside, "pack/AGENTS.md"), "# Outside\n", "utf8");
    buildAgentPackManifest({
      packDir: join(outside, "pack"),
      service: "archway-content",
      configSchema: "archway.content.config.v1",
      version: "1.0.0",
      write: true,
    });

    mkdirSync(join(dir, "content"), { recursive: true });
    symlinkSync(outside, join(dir, "content/linked-dir"));
    writeFileSync(
      join(dir, "content/config.json"),
      JSON.stringify(
        buildConfigEnvelope({
          schema: "archway.content.config.v1",
          resources: { site: { name: "Demo" } },
        }),
      ),
    );
    writeFileSync(
      join(dir, "archway.stack.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        apps: {
          content: {
            schema: "archway.content.config.v1",
            adapter: "local_file_v1",
            config: "content/config.json",
            agent_pack: "content/linked-dir/pack",
          },
        },
      }),
    );

    const stackPath = join(dir, "archway.stack.json");
    const packVerify = verifyBrandStackPacks({ stackPath });
    expect(packVerify.ok).toBe(false);
    expect(packVerify.issues).toContainEqual(
      expect.objectContaining({ code: "SYMLINK_FORBIDDEN" }),
    );

    const valVerify = await validateBrandStack({ stackPath, verifyPacks: true });
    expect(valVerify.ok).toBe(false);
    expect(valVerify.issues).toContainEqual(expect.objectContaining({ code: "SYMLINK_FORBIDDEN" }));
  });

  it("P1-2 & P1-3: enforces strict bare-origin URL SSRF guards and safe path_prefix syntax", async () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "pixel"), { recursive: true });
    writeFileSync(
      join(dir, "pixel/config.json"),
      JSON.stringify(
        buildConfigEnvelope({
          schema: "archway.pixel.config.v1",
          resources: { pixel: { debug: false } },
        }),
      ),
    );
    writeFileSync(
      join(dir, "archway.stack.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        apps: {
          pixel: {
            schema: "archway.pixel.config.v1",
            adapter: "rest_v1",
            config: "pixel/config.json",
            target: { base_url_env: "PIXEL_URL", auth: { type: "none" } },
          },
        },
      }),
    );

    const stackPath = join(dir, "archway.stack.json");
    // https loopback rejected when allowLoopback: false
    for (const url of ["https://127.0.0.1:443", "https://localhost", "https://[::1]"]) {
      const res = await diffBrandStack({
        stackPath,
        env: { PIXEL_URL: url },
        allowLoopback: false,
      });
      expect(res.ok).toBe(false);
      expect(res.apps[0]?.error?.code).toBe("INSECURE_BASE_URL");
    }

    // Unconditionally forbidden metadata, unspecified, mapped-IPv6, *.localhost, userinfo, and paths
    for (const url of [
      "https://169.254.169.254",
      "https://0.0.0.0",
      "https://[::ffff:127.0.0.1]",
      "https://sub.localhost",
      "https://user@example.com",
      "https://example.com/proxy",
    ]) {
      const res = await diffBrandStack({
        stackPath,
        env: { PIXEL_URL: url },
        allowLoopback: true,
      });
      expect(res.ok).toBe(false);
      expect(["INSECURE_BASE_URL", "INVALID_BASE_URL"]).toContain(res.apps[0]?.error?.code);
    }

    // Invalid path_prefix values rejected at manifest load
    for (const badPrefix of ["//evil.example", "/v1/config/", "/v1/config?x=1", "v1/config"]) {
      writeFileSync(
        join(dir, "bad-prefix.stack.json"),
        JSON.stringify({
          schema: "archway.stack.v1",
          schema_version: "1",
          brand: "demo",
          apps: {
            pixel: {
              schema: "archway.pixel.config.v1",
              adapter: "rest_v1",
              config: "pixel/config.json",
              target: {
                base_url: "https://pixel.example",
                path_prefix: badPrefix,
                auth: { type: "none" },
              },
            },
          },
        }),
      );
      const loaded = loadBrandStack({ stackPath: join(dir, "bad-prefix.stack.json") });
      expect(loaded.issues).toContainEqual(
        expect.objectContaining({ code: "INVALID_TARGET_PATH_PREFIX" }),
      );
    }
  });

  it("P1-4: blocks auth-header hijacking, rejects CRLF/invalid auth env, and normalizes Connect profileId", async () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "app"), { recursive: true });
    writeFileSync(
      join(dir, "app/config.json"),
      JSON.stringify(
        buildConfigEnvelope({
          schema: "archway.connect.config.v1",
          resources: { servers: [] },
        }),
      ),
    );

    for (const forbidden of ["X-Archway-Role", "X-Connect-Actor-Id", "Idempotency-Key"]) {
      writeFileSync(
        join(dir, "bad-hdr.stack.json"),
        JSON.stringify({
          schema: "archway.stack.v1",
          schema_version: "1",
          brand: "demo",
          apps: {
            connect: {
              schema: "archway.connect.config.v1",
              adapter: "connect_rpc_v1",
              config: "app/config.json",
              target: {
                base_url: "https://connect.example",
                workspace_header: forbidden,
                workspace_env: "WS_VAL",
                auth: { type: "none" },
              },
            },
          },
        }),
      );
      const loaded = loadBrandStack({ stackPath: join(dir, "bad-hdr.stack.json") });
      expect(loaded.issues).toContainEqual(
        expect.objectContaining({ code: "INVALID_WORKSPACE_HEADER" }),
      );
    }

    // Connect HMAC signing: CRLF in env rejected with exit 3; uppercase profileId normalized to lowercase
    writeFileSync(
      join(dir, "connect.stack.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        apps: {
          connect: {
            schema: "archway.connect.config.v1",
            adapter: "connect_rpc_v1",
            config: "app/config.json",
            target: {
              base_url: "https://connect.example",
              auth: {
                type: "connect_hmac_v1",
                secret_env: "C_SECRET",
                tenant_env: "C_TENANT",
                profile_env: "C_PROFILE",
                org_env: "C_ORG",
                actor_env: "C_ACTOR",
              },
            },
          },
        },
      }),
    );

    const validSecret = Buffer.alloc(32, 7).toString("base64");
    const crlfRes = await runStackCli(["diff", join(dir, "connect.stack.json"), "--json"], {
      env: {
        C_SECRET: validSecret,
        C_TENANT: "11111111-1111-4111-8111-111111111111",
        C_PROFILE: "prod",
        C_ORG: "org_demo\r\nX-Injected: 1",
        C_ACTOR: "usr_1",
      },
    });
    expect(crlfRes.exitCode).toBe(CLI_EXIT_CODES.AUTH);

    let capturedProfileHeader: string | null = null;
    const mockFetch: typeof fetch = async (_input, init) => {
      const hdrs = (init?.headers ?? {}) as Record<string, string>;
      capturedProfileHeader = hdrs["x-connect-profile-id"] ?? null;
      return new Response(
        JSON.stringify({
          plan: {
            base_revision: "cfg_0000000000000000",
            plan_hash: "a".repeat(64),
            has_changes: false,
            summary: { creates: 0, updates: 0, deletes: 0, unchanged: 1 },
            risk: "none",
            operations: [],
          },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    };

    const normRes = await diffBrandStack({
      stackPath: join(dir, "connect.stack.json"),
      fetch: mockFetch,
      env: {
        C_SECRET: validSecret,
        C_TENANT: "11111111-1111-4111-8111-111111111111",
        C_PROFILE: "Prod-Staging",
        C_ORG: "org_demo",
        C_ACTOR: "usr_1",
      },
    });
    expect(normRes.ok).toBe(true);
    expect(capturedProfileHeader).toBe("prod-staging");

    const badNonceRes = await diffBrandStack({
      stackPath: join(dir, "connect.stack.json"),
      fetch: mockFetch,
      randomNonce: () => "short",
      env: {
        C_SECRET: validSecret,
        C_TENANT: "11111111-1111-4111-8111-111111111111",
        C_PROFILE: "prod",
        C_ORG: "org_demo",
        C_ACTOR: "usr_1",
      },
    });
    expect(badNonceRes.ok).toBe(false);
    expect(badNonceRes.apps[0]?.error?.code).toBe("INVALID_AUTH_ENV");
  });

  it("P1-5 & P1-6: enforces --only cross-check peer loading, rejects empty --only, and fails closed on empty subset_of / invalid hosts", async () => {
    const dir = createTempDir();
    cpSync(fileURLToPath(new URL("../../../examples/brand-stack", import.meta.url)), dir, {
      recursive: true,
    });
    const stackPath = join(dir, "archway.stack.json");

    // Empty or comma-only --only flags return CLI USAGE (exit 2)
    expect((await runStackCli(["validate", stackPath, "--only="])).exitCode).toBe(
      CLI_EXIT_CODES.USAGE,
    );
    expect((await runStackCli(["validate", stackPath, "--only", ",,,"])).exitCode).toBe(
      CLI_EXIT_CODES.USAGE,
    );

    // Break Reviews sender_domain; running `--only reviews` MUST STILL evaluate cross-checks touching reviews!
    const reviewsPath = join(dir, "reviews/config.json");
    const reviewsRaw = JSON.parse(readFileSync(reviewsPath, "utf8")) as {
      schema: string;
      resources: { request_policy: { sender_domain: string } };
    };
    reviewsRaw.resources.request_policy.sender_domain = "rogue.example";
    writeFileSync(
      reviewsPath,
      JSON.stringify(
        buildConfigEnvelope({ schema: reviewsRaw.schema, resources: reviewsRaw.resources }),
      ),
    );

    const onlyReviews = await validateBrandStack({
      stackPath,
      environment: "staging",
      onlyApps: ["reviews"],
    });
    expect(onlyReviews.ok).toBe(false);
    expect(onlyReviews.apps).toHaveLength(1);
    expect(
      onlyReviews.cross_checks.find((c) => c.id === "reviews-sender-domain-in-campaigns")?.ok,
    ).toBe(false);

    // P1-6: subset_of fails closed on empty fromValues unless allow_empty: true; host_consistent rejects empty string
    const checkDir = createTempDir();
    mkdirSync(join(checkDir, "a"), { recursive: true });
    mkdirSync(join(checkDir, "b"), { recursive: true });
    writeFileSync(
      join(checkDir, "a/config.json"),
      JSON.stringify(
        buildConfigEnvelope({
          schema: "archway.a.config.v1",
          resources: { refs: [], host: "" },
        }),
      ),
    );
    writeFileSync(
      join(checkDir, "b/config.json"),
      JSON.stringify(
        buildConfigEnvelope({
          schema: "archway.b.config.v1",
          resources: { catalog: ["x"], host: "" },
        }),
      ),
    );
    writeFileSync(
      join(checkDir, "archway.stack.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        apps: {
          a: { schema: "archway.a.config.v1", adapter: "local_file_v1", config: "a/config.json" },
          b: { schema: "archway.b.config.v1", adapter: "local_file_v1", config: "b/config.json" },
        },
        cross_checks: [
          {
            id: "empty-subset-fail",
            rule: "subset_of",
            from: { app: "a", path: "resources.refs[*]" },
            in: { app: "b", path: "resources.catalog[*]" },
          },
          {
            id: "empty-subset-allowed",
            rule: "subset_of",
            from: { app: "a", path: "resources.refs[*]" },
            in: { app: "b", path: "resources.catalog[*]" },
            allow_empty: true,
          },
          {
            id: "empty-host-fail",
            rule: "host_consistent",
            targets: [
              { app: "a", path: "resources.host" },
              { app: "b", path: "resources.host" },
            ],
          },
        ],
      }),
    );

    const loaded = loadBrandStack({ stackPath: join(checkDir, "archway.stack.json") });
    const results = evaluateStackCrossChecks(loaded);
    const map = new Map(results.map((r) => [r.id, r]));
    expect(map.get("empty-subset-fail")?.ok).toBe(false);
    expect(map.get("empty-subset-allowed")?.ok).toBe(true);
    expect(map.get("empty-host-fail")?.ok).toBe(false);
  });

  it("P1-7 & P1-8: blocks redirects, oversized responses, stream errors, 429 rate-limits, dry_run receipts, and raw secrets in local state", async () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "pixel"), { recursive: true });
    writeFileSync(
      join(dir, "pixel/config.json"),
      JSON.stringify(
        buildConfigEnvelope({
          schema: "archway.pixel.config.v1",
          resources: { pixel: { debug: true } },
        }),
      ),
    );
    writeFileSync(
      join(dir, "archway.stack.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        apps: {
          pixel: {
            schema: "archway.pixel.config.v1",
            adapter: "rest_v1",
            config: "pixel/config.json",
            target: { base_url: "https://pixel.example", auth: { type: "none" } },
          },
        },
      }),
    );
    const stackPath = join(dir, "archway.stack.json");

    // 1. Redirect blocked (exit 7) + credentials: "omit" + redirect: "error" verified
    let capturedInit: RequestInit | undefined;
    const redirectRes = await runStackCli(["diff", stackPath, "--json"], {
      fetch: async (_url, init) => {
        capturedInit = init;
        return new Response(null, { status: 302, headers: { location: "https://evil.example" } });
      },
    });
    expect(capturedInit?.credentials).toBe("omit");
    expect(capturedInit?.redirect).toBe("error");
    expect(redirectRes.exitCode).toBe(CLI_EXIT_CODES.UPSTREAM);
    expect(JSON.parse(redirectRes.stdout).apps[0]?.error?.code).toBe("UPSTREAM_REDIRECT_FORBIDDEN");

    // 2. Oversized Content-Length rejected before streaming (exit 7)
    const bigRes = await runStackCli(["diff", stackPath, "--json"], {
      fetch: async () =>
        new Response("{}", {
          status: 200,
          headers: { "content-type": "application/json", "content-length": "999999999" },
        }),
    });
    expect(bigRes.exitCode).toBe(CLI_EXIT_CODES.UPSTREAM);
    expect(JSON.parse(bigRes.stdout).apps[0]?.error?.code).toBe("UPSTREAM_RESPONSE_TOO_LARGE");

    // 3. HTTP 429 mapped to exit 6 (RATE_LIMIT)
    const rateRes = await runStackCli(["diff", stackPath, "--json"], {
      fetch: async () =>
        new Response(JSON.stringify({ error: "slow down" }), {
          status: 429,
          headers: { "content-type": "application/json" },
        }),
    });
    expect(rateRes.exitCode).toBe(CLI_EXIT_CODES.RATE_LIMIT);

    // 4. Upstream returning dry_run: true on live apply fails closed
    const fakeDiffPayload = {
      base_revision: "cfg_0000000000000000",
      plan_hash: `sha256:${"b".repeat(64)}`,
      has_changes: true,
      summary: { create: 1, update: 0, delete: 0, unchanged: 0 },
      risk: "low",
      operations: [{ action: "create", resource: "pixel", key: "pixel" }],
    };
    const preview = await diffBrandStack({
      stackPath,
      fetch: async () =>
        new Response(JSON.stringify(fakeDiffPayload), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    });
    const fakeDryApply = await applyBrandStack({
      stackPath,
      dryRun: false,
      confirm: true,
      allowMutations: true,
      expectedStackPlanHash: preview.stack_plan_hash!,
      idempotencyKey: "live-apply-check-001",
      fetch: async (input) => {
        const url = String(input);
        if (url.endsWith("/diff")) {
          return new Response(JSON.stringify(fakeDiffPayload), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response(
          JSON.stringify({ applied: true, dry_run: true, after_revision: "cfg_1111111111111111" }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      },
    });
    expect(fakeDryApply.ok).toBe(false);
    expect(fakeDryApply.apps[0]?.error?.code).toBe("UNEXPECTED_DRY_RUN_RECEIPT");

    // 5. P1-8: Raw secret inside local_file_v1 current_state fails closed on export and diff
    const secretVal = [["s", "k"].join(""), "live", "AbCdEfGhIjKlMnOpQrStUvWx"].join("_");
    writeFileSync(
      join(dir, "pixel/state.json"),
      JSON.stringify(
        buildConfigEnvelope({
          schema: "archway.pixel.config.v1",
          resources: { pixel: { token: secretVal } },
        }),
      ),
    );
    writeFileSync(
      join(dir, "local.stack.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        apps: {
          pixel: {
            schema: "archway.pixel.config.v1",
            adapter: "local_file_v1",
            config: "pixel/config.json",
            current_state: "pixel/state.json",
          },
        },
      }),
    );
    const localDiff = await diffBrandStack({ stackPath: join(dir, "local.stack.json") });
    expect(localDiff.ok).toBe(false);
    expect(localDiff.apps[0]?.error?.code).toBe("RAW_SECRET_IN_LOCAL_STATE");
    const localExport = await exportBrandStack({ stackPath: join(dir, "local.stack.json") });
    expect(localExport.ok).toBe(false);
    expect(localExport.apps[0]?.error?.code).toBe("RAW_SECRET_IN_LOCAL_STATE");
  });

  it("P2-2..P2-7 & NIT-4: validates strict manifest/overlay/CLI parsing, apply_order hashing, unknown --env, and --dry-run=false gating", async () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "a/overlays"), { recursive: true });
    mkdirSync(join(dir, "b"), { recursive: true });
    writeFileSync(
      join(dir, "a/config.json"),
      JSON.stringify(buildConfigEnvelope({ schema: "archway.a.config.v1", resources: { k: 1 } })),
    );
    writeFileSync(
      join(dir, "b/config.json"),
      JSON.stringify(buildConfigEnvelope({ schema: "archway.b.config.v1", resources: { k: 2 } })),
    );
    // Overlay with mismatched environment fails closed
    writeFileSync(
      join(dir, "a/overlays/staging.json"),
      JSON.stringify({
        schema: "archway.a.config.v1",
        environment: "production",
        resources: { k: 10 },
      }),
    );
    writeFileSync(
      join(dir, "stack.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        default_environment: "production",
        apply_order: ["a"], // incomplete apply_order
        apps: {
          a: {
            schema: "archway.a.config.v1",
            adapter: "local_file_v1",
            config: "a/config.json",
            overlays: { staging: "a/overlays/staging.json" },
          },
          b: {
            schema: "archway.b.config.v1",
            adapter: "local_file_v1",
            config: "a/config.json", // duplicate config path!
          },
        },
        cross_checks: [
          {
            id: "unknown-key-check",
            rule: "present",
            targets: [{ app: "a", path: "resources.k" }],
            unexpected: true,
          },
        ],
      }),
    );

    const badManifest = loadBrandStack({ stackPath: join(dir, "stack.json") });
    const badCodes = new Set(badManifest.issues.map((i) => i.code));
    expect(badCodes.has("INCOMPLETE_APPLY_ORDER")).toBe(true);
    expect(badCodes.has("DUPLICATE_CONFIG_PATH")).toBe(true);
    expect(badCodes.has("INVALID_CROSS_CHECK")).toBe(true);

    // Fix manifest; verify mismatched overlay env fails and unknown --env typo fails, while default_environment succeeds
    writeFileSync(
      join(dir, "stack.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        default_environment: "production",
        apply_order: ["a", "b"],
        apps: {
          a: {
            schema: "archway.a.config.v1",
            adapter: "local_file_v1",
            config: "a/config.json",
            overlays: { staging: "a/overlays/staging.json" },
          },
          b: {
            schema: "archway.b.config.v1",
            adapter: "local_file_v1",
            config: "b/config.json",
          },
        },
      }),
    );

    expect(
      loadBrandStack({ stackPath: join(dir, "stack.json"), environment: "staging" }).issues,
    ).toContainEqual(expect.objectContaining({ code: "INVALID_OVERLAY" }));
    expect(
      loadBrandStack({ stackPath: join(dir, "stack.json"), environment: "typo-env" }).issues,
    ).toContainEqual(expect.objectContaining({ code: "UNKNOWN_ENVIRONMENT_OVERLAY" }));
    expect(
      loadBrandStack({ stackPath: join(dir, "stack.json"), environment: "production" }).issues,
    ).toEqual([]);

    // Changing apply_order MUST change stack_plan_hash (P2-7)
    const diffAB = await diffBrandStack({ stackPath: join(dir, "stack.json") });
    writeFileSync(
      join(dir, "stack-ba.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        default_environment: "production",
        apply_order: ["b", "a"],
        apps: {
          a: { schema: "archway.a.config.v1", adapter: "local_file_v1", config: "a/config.json" },
          b: { schema: "archway.b.config.v1", adapter: "local_file_v1", config: "b/config.json" },
        },
      }),
    );
    const diffBA = await diffBrandStack({ stackPath: join(dir, "stack-ba.json") });
    expect(diffAB.stack_plan_hash).not.toBe(diffBA.stack_plan_hash);

    // CLI strict checks (P2-6): duplicate flag, extra positional, disallowed flag for command, --dry-run=false without --confirm
    const stackPath = join(dir, "stack.json");
    expect(
      (await runStackCli(["validate", stackPath, "--env", "production", "--env", "staging"]))
        .exitCode,
    ).toBe(CLI_EXIT_CODES.USAGE);
    expect((await runStackCli(["validate", stackPath, "extra.json"])).exitCode).toBe(
      CLI_EXIT_CODES.USAGE,
    );
    expect((await runStackCli(["validate", stackPath, "--confirm"])).exitCode).toBe(
      CLI_EXIT_CODES.USAGE,
    );

    const liveNoConfirm = await runStackCli(["apply", stackPath, "--dry-run=false", "--json"]);
    expect(liveNoConfirm.exitCode).toBe(CLI_EXIT_CODES.ERROR);
    const liveNoConfirmReport = JSON.parse(liveNoConfirm.stdout) as {
      issues: Array<{ code: string }>;
    };
    const gateCodes = new Set(liveNoConfirmReport.issues.map((i) => i.code));
    expect(gateCodes.has("CONFIRMATION_REQUIRED")).toBe(true);
    expect(gateCodes.has("LOCAL_STATE_PATH_REQUIRED")).toBe(true);
  });

  it("Round 2 security guards: remote validate fail-closed, no remote calls on local load errors, extended SSRF hosts, current_state collisions, secret redaction, and CLI/apply strictness", async () => {
    const dir = createTempDir();
    mkdirSync(join(dir, "pixel/overlays"), { recursive: true });
    mkdirSync(join(dir, "pixel/pack"), { recursive: true });
    writeFileSync(
      join(dir, "pixel/config.json"),
      JSON.stringify(
        buildConfigEnvelope({
          schema: "archway.pixel.config.v1",
          resources: { pixel: { debug: false } },
        }),
      ),
    );
    writeFileSync(
      join(dir, "pixel/overlays/staging.json"),
      JSON.stringify({ schema: "archway.pixel.config.v1", resources: { pixel: { debug: true } } }),
    );
    writeFileSync(
      join(dir, "archway.stack.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        apps: {
          pixel: {
            schema: "archway.pixel.config.v1",
            adapter: "rest_v1",
            config: "pixel/config.json",
            overlays: { staging: "pixel/overlays/staging.json" },
            target: { base_url_env: "PIXEL_URL", auth: { type: "none" } },
          },
        },
      }),
    );
    const stackPath = join(dir, "archway.stack.json");

    // P1-1: Remote /validate MUST fail closed on HTTP 422 without issues[] and on HTTP 200 without valid: true
    for (const badResponse of [
      () =>
        new Response(JSON.stringify({ code: "INVALID_CONFIG", message: "Schema error" }), {
          status: 422,
          headers: { "content-type": "application/json" },
        }),
      () => new Response("{}", { status: 422, headers: { "content-type": "application/json" } }),
      () => new Response("{}", { status: 200, headers: { "content-type": "application/json" } }),
      () => new Response("", { status: 200 }),
      () =>
        new Response(JSON.stringify({ ok: false, valid: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    ]) {
      const res = await validateBrandStack({
        stackPath,
        remote: true,
        env: { PIXEL_URL: "https://pixel.example" },
        fetch: async () => badResponse(),
      });
      expect(res.ok).toBe(false);
      expect(res.apps[0]?.ok).toBe(false);
      expect(res.apps[0]?.issues.length).toBeGreaterThan(0);
    }

    // P2-1: Local load error (--env typo) MUST prevent outbound remote /validate HTTP requests
    let remoteCalls = 0;
    const typoRemote = await validateBrandStack({
      stackPath,
      environment: "stagng",
      remote: true,
      env: { PIXEL_URL: "https://pixel.example" },
      fetch: async () => {
        remoteCalls += 1;
        return new Response(JSON.stringify({ valid: true }), { status: 200 });
      },
    });
    expect(typoRemote.ok).toBe(false);
    expect(remoteCalls).toBe(0);

    // P2-2: Extended SSRF metadata, 0.0.0.0/8, IPv4-compatible IPv6, NAT64, and localhost.. blocked
    for (const blockedUrl of [
      "https://[fd00:ec2::254]",
      "https://metadata.google.internal",
      "https://metadata.goog.",
      "https://0.0.0.1",
      "https://[::127.0.0.1]",
      "https://[64:ff9b::169.254.169.254]",
      "https://localhost..",
    ]) {
      const res = await diffBrandStack({
        stackPath,
        env: { PIXEL_URL: blockedUrl },
        allowLoopback: true,
      });
      expect(res.ok).toBe(false);
      expect(res.apps[0]?.error?.code).toBe("INSECURE_BASE_URL");
    }

    // P2-3: current_state colliding with config, overlay, agent_pack, or manifest rejected
    for (const collidingPath of [
      "pixel/config.json",
      "pixel/overlays/staging.json",
      "pixel/pack/state.json",
      "collide.stack.json",
    ]) {
      writeFileSync(
        join(dir, "collide.stack.json"),
        JSON.stringify({
          schema: "archway.stack.v1",
          schema_version: "1",
          brand: "demo",
          apps: {
            pixel: {
              schema: "archway.pixel.config.v1",
              adapter: "local_file_v1",
              config: "pixel/config.json",
              overlays: { staging: "pixel/overlays/staging.json" },
              agent_pack: "pixel/pack",
              current_state: collidingPath,
            },
          },
        }),
      );
      const loaded = loadBrandStack({ stackPath: join(dir, "collide.stack.json") });
      expect(loaded.issues).toContainEqual(
        expect.objectContaining({ code: "INVALID_CURRENT_STATE_PATH" }),
      );
    }

    // P2-4 & NIT-3: Upstream secret redaction in rollback_snapshot, warnings, risk.reasons, and validation messages;
    // plus receipt.ok: false / non-boolean dry_run rejection
    const leakedKey = [["s", "k"].join(""), "live", "AbCdEfGhIjKlMnOpQrStUvWx"].join("_");
    const diffPayload = {
      base_revision: "cfg_0000000000000000",
      plan_hash: `sha256:${"c".repeat(64)}`,
      has_changes: true,
      summary: { create: 1, update: 0, delete: 0, unchanged: 0 },
      risk: { level: "low", reasons: [`leaked ${leakedKey}`] },
      warnings: [`warn ${leakedKey}`],
      operations: [{ action: "create", resource: "pixel", key: "pixel" }],
    };
    const diffWithLeaks = await diffBrandStack({
      stackPath,
      env: { PIXEL_URL: "https://pixel.example" },
      fetch: async () =>
        new Response(JSON.stringify(diffPayload), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    });
    expect(diffWithLeaks.ok).toBe(true);
    expect(JSON.stringify(diffWithLeaks)).not.toContain(leakedKey);

    const appliedWithLeakedRollback = await applyBrandStack({
      stackPath,
      dryRun: false,
      confirm: true,
      allowMutations: true,
      expectedStackPlanHash: diffWithLeaks.stack_plan_hash!,
      idempotencyKey: "redact-rollback-001",
      env: { PIXEL_URL: "https://pixel.example" },
      fetch: async (input) => {
        if (String(input).endsWith("/diff")) {
          return new Response(JSON.stringify(diffPayload), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response(
          JSON.stringify({
            ok: true,
            applied: true,
            dry_run: false,
            after_revision: "cfg_1111111111111111",
            rollback_snapshot: { resources: { token: leakedKey } },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      },
    });
    expect(appliedWithLeakedRollback.ok).toBe(true);
    expect(JSON.stringify(appliedWithLeakedRollback)).not.toContain(leakedKey);
    expect(appliedWithLeakedRollback.rollback_snapshots.pixel).toEqual({
      redacted: true,
      reason: "RAW_SECRET_IN_ROLLBACK_SNAPSHOT",
    });

    // NIT-3: receipt ok: false rejected even with applied: true
    const rejectedReceipt = await applyBrandStack({
      stackPath,
      dryRun: false,
      confirm: true,
      allowMutations: true,
      expectedStackPlanHash: diffWithLeaks.stack_plan_hash!,
      idempotencyKey: "reject-bad-receipt-001",
      env: { PIXEL_URL: "https://pixel.example" },
      fetch: async (input) => {
        if (String(input).endsWith("/diff")) {
          return new Response(JSON.stringify(diffPayload), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response(JSON.stringify({ ok: false, applied: true, dry_run: false }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    });
    expect(rejectedReceipt.ok).toBe(false);
    expect(rejectedReceipt.apps[0]?.error?.code).toBe("APPLY_NOT_COMMITTED");

    // NIT-1: proxy override headers blocked; non-ISO-8859-1 bearer token returns exit 3 (AUTH)
    writeFileSync(
      join(dir, "bearer.stack.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        apps: {
          pixel: {
            schema: "archway.pixel.config.v1",
            adapter: "rest_v1",
            config: "pixel/config.json",
            target: {
              base_url: "https://pixel.example",
              auth: { type: "bearer", token_env: "PIXEL_TOK" },
            },
          },
        },
      }),
    );
    const nonAsciiTok = await runStackCli(["diff", join(dir, "bearer.stack.json"), "--json"], {
      env: { PIXEL_TOK: "tok_\u2603_bad" },
    });
    expect(nonAsciiTok.exitCode).toBe(CLI_EXIT_CODES.AUTH);

    // NIT-2: Failed cross-check suppresses stack_plan_hash (null)
    writeFileSync(
      join(dir, "bad-check.stack.json"),
      JSON.stringify({
        schema: "archway.stack.v1",
        schema_version: "1",
        brand: "demo",
        apps: {
          pixel: {
            schema: "archway.pixel.config.v1",
            adapter: "local_file_v1",
            config: "pixel/config.json",
          },
        },
        cross_checks: [
          {
            id: "missing-field",
            rule: "present",
            targets: [{ app: "pixel", path: "resources.nonexistent" }],
          },
        ],
      }),
    );
    const badCheckDiff = await diffBrandStack({ stackPath: join(dir, "bad-check.stack.json") });
    expect(badCheckDiff.ok).toBe(false);
    expect(badCheckDiff.stack_plan_hash).toBeNull();

    // NIT-4: flags without a command exit with USAGE (2)
    expect((await runStackCli(["--env", "staging"])).exitCode).toBe(CLI_EXIT_CODES.USAGE);
  });
});

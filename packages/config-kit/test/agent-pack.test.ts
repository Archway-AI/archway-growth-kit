import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  auditPermissionsPolicy,
  buildAgentPackManifest,
  verifyAgentPackManifest,
} from "../src/agent-pack.ts";
import { sha256Hex } from "../src/envelope.ts";

function fakeAwsKey(): string {
  return ["A", "K", "I", "A", "IOSFODNN7EXAMPLE"].join("");
}

const tempDirs: string[] = [];

function createTempPackDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "config-kit-pack-"));
  tempDirs.push(dir);
  return dir;
}

function seedValidPack(dir: string): void {
  mkdirSync(join(dir, "skills", "config-ops"), { recursive: true });
  writeFileSync(join(dir, "AGENTS.md"), "# Agent Pack\n", "utf8");
  writeFileSync(join(dir, "permissions.json"), '{"defaultPolicy":"deny"}\n', "utf8");
  writeFileSync(join(dir, "skills", "config-ops", "SKILL.md"), "# Skill\n", "utf8");
  buildAgentPackManifest({
    packDir: dir,
    service: "archway-demo",
    configSchema: "archway.demo.config.v1",
    version: "0.1.0",
    write: true,
  });
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("auditPermissionsPolicy", () => {
  const knownTools = [
    "app_config_export",
    "app_config_validate",
    "app_config_diff",
    "app_config_apply",
  ];
  const requiredApprovalTools = ["app_config_apply"];
  const knownCliCommands = ["config export", "config validate", "config diff", "config apply"];

  it("passes clean camelCase and snake_case default-deny permissions with clean mcpConfig", () => {
    const camelResult = auditPermissionsPolicy(
      {
        schema: "archway.permissions.v1",
        defaultPolicy: "deny",
        allow: ["app_config_export", "app_config_validate", "app_config_diff", "app_config_apply"],
        requireApproval: { app_config_apply: true },
        cliAllow: ["config export", "config diff"],
        limits: { forbidSelfApproval: true },
      },
      {
        knownTools,
        requiredApprovalTools,
        knownCliCommands,
        requireForbidSelfApproval: true,
        mcpConfig: {
          schema: "archway.mcp-wiring.v1",
          mcpServers: {
            app: {
              transport: "streamable-http",
              url: "https://mcp.example.com/sse?api_key=${ARCHWAY_API_KEY}",
              args: [
                "--api-key=${ARCHWAY_API_KEY}",
                "-H",
                "Authorization: Bearer ${ARCHWAY_API_TOKEN}",
              ],
              headers: {
                Authorization: "Bearer ${ARCHWAY_API_TOKEN}",
                "X-Tenant-Id": "${ARCHWAY_TENANT_ID}",
              },
              env: {
                ARCHWAY_TOKEN: "${ARCHWAY_TOKEN}",
              },
            },
          },
        },
      },
    );
    expect(camelResult.ok).toBe(true);
    expect(camelResult.checked_tools).toBe(4);
    expect(camelResult.checked_cli_commands).toBe(2);
    expect(camelResult.findings).toEqual([]);

    const snakeResult = auditPermissionsPolicy(
      {
        schema: "archway.permissions.v1",
        default_policy: "deny",
        allow: ["app_config_export", "app_config_validate", "app_config_diff"],
        approval_gates: {
          app_config_apply: {
            require_confirm: true,
            require_plan_hash: true,
          },
        },
      },
      { knownTools, requiredApprovalTools },
    );
    expect(snakeResult.ok).toBe(true);
    expect(snakeResult.findings).toEqual([]);
  });

  it("rejects non-deny default policy, duplicates, wildcards, unknown tools, non-enumerable defaultPolicy, and cross-key alias contradictions", () => {
    const res = auditPermissionsPolicy(
      {
        schema: "archway.permissions.v1",
        defaultPolicy: "allow",
        allow: ["*", "app_*", "app_secret_backdoor", "app_config_export", "app_config_export"],
        requireApproval: { app_config_apply: true },
        require_approval: { app_config_apply: false },
        approval_gates: {
          app_config_apply: { require_confirm: true, require_plan_hash: "true" },
        },
        cliAllow: ["config export"],
        cli_allow: ["config *", "config export", "config export"],
        limits: { forbidSelfApproval: true, forbid_self_approval: false },
      },
      {
        knownTools,
        requiredApprovalTools,
        knownCliCommands,
        requireForbidSelfApproval: true,
      },
    );

    expect(res.ok).toBe(false);
    const codes = new Set(res.findings.map((f) => f.code));
    expect(codes.has("DEFAULT_POLICY_NOT_DENY")).toBe(true);
    expect(codes.has("WILDCARD_ALLOW_FORBIDDEN")).toBe(true);
    expect(codes.has("DUPLICATE_TOOL_ENTRY")).toBe(true);
    expect(codes.has("UNKNOWN_TOOL")).toBe(true);
    expect(codes.has("INVALID_APPROVAL_GATE")).toBe(true);
    expect(codes.has("CONFLICTING_APPROVAL_GATE")).toBe(true);
    expect(codes.has("SELF_APPROVAL_FORBIDDEN")).toBe(true);
    expect(codes.has("CONFLICTING_CLI_ALLOW_LIST")).toBe(true);
    expect(codes.has("DUPLICATE_CLI_COMMAND")).toBe(true);

    // Non-plain limits: false must fail
    const badLimits = auditPermissionsPolicy(
      {
        defaultPolicy: "deny",
        allow: ["app_config_export"],
        requireApproval: { app_config_apply: true },
        limits: false,
      },
      { knownTools, requiredApprovalTools },
    );
    expect(badLimits.ok).toBe(false);
    expect(badLimits.findings.some((f) => f.code === "INVALID_LIMITS")).toBe(true);

    // Non-enumerable defaultPolicy must fail
    const nonEnumPolicy: Record<string, unknown> = {
      allow: ["app_config_export"],
      requireApproval: { app_config_apply: true },
    };
    Object.defineProperty(nonEnumPolicy, "defaultPolicy", {
      value: "deny",
      enumerable: false,
    });
    const nonEnumRes = auditPermissionsPolicy(nonEnumPolicy, {
      knownTools,
      requiredApprovalTools,
    });
    expect(nonEnumRes.ok).toBe(false);
    expect(nonEnumRes.findings.some((f) => f.code === "DEFAULT_POLICY_NOT_DENY")).toBe(true);

    // Cross-alias approval omission shadowing (present in requireApproval, omitted in approval_gates)
    const omittedAlias = auditPermissionsPolicy(
      {
        defaultPolicy: "deny",
        allow: ["app_config_export"],
        requireApproval: { app_config_apply: true },
        approval_gates: {},
      },
      { knownTools, requiredApprovalTools },
    );
    expect(omittedAlias.ok).toBe(false);
    expect(omittedAlias.findings).toContainEqual(
      expect.objectContaining({
        code: "CONFLICTING_APPROVAL_GATE",
        path: "permissions.requireApproval.app_config_apply",
      }),
    );

    const omittedNonRequiredAlias = auditPermissionsPolicy(
      {
        defaultPolicy: "deny",
        allow: ["app_config_export"],
        requireApproval: { app_config_apply: true, app_config_diff: true },
        approval_gates: { app_config_apply: { require_confirm: true } },
      },
      { knownTools, requiredApprovalTools },
    );
    expect(omittedNonRequiredAlias.ok).toBe(false);
    expect(omittedNonRequiredAlias.findings).toContainEqual(
      expect.objectContaining({
        code: "CONFLICTING_APPROVAL_GATE",
        path: "permissions.requireApproval.app_config_diff",
      }),
    );
  });

  it("rejects raw secrets, non-placeholder env/headers, array headers, secret CLI args, query-param secrets, and excessive depth in mcpConfig", () => {
    const res = auditPermissionsPolicy(
      {
        schema: "archway.permissions.v1",
        defaultPolicy: "deny",
        allow: ["app_config_export"],
        requireApproval: { app_config_apply: true },
      },
      {
        knownTools,
        requiredApprovalTools,
        mcpConfig: {
          mcpServers: {
            app: {
              url: "wss://:secretpass@mcp.example.com/ws?api_key=plain_query_secret",
              args: [
                "--api-key=literal_flag_secret",
                "--token",
                "literal_next_arg",
                "-H",
                "Authorization: Bearer literal_header_arg",
              ],
              env: {
                API_KEY: "literal-non-placeholder",
                AWS_KEY: fakeAwsKey(),
              },
              headers: ["Authorization: Bearer literal_array_header_12345"],
            },
          },
        },
      },
    );

    expect(res.ok).toBe(false);
    const codes = new Set(res.findings.map((f) => f.code));
    expect(codes.has("RAW_SECRET_IN_MCP")).toBe(true);
    expect(codes.has("MCP_ENV_PLACEHOLDER_REQUIRED")).toBe(true);
    expect(codes.has("MCP_HEADER_PLACEHOLDER_REQUIRED")).toBe(true);

    // Excessive nesting depth in mcpConfig must emit failure (never silently abort)
    let deepMcp: Record<string, unknown> = { url: "https://mcp.example.com" };
    for (let i = 0; i < 40; i += 1) {
      deepMcp = { nested: deepMcp };
    }
    const deepRes = auditPermissionsPolicy(
      {
        defaultPolicy: "deny",
        allow: ["app_config_export"],
        requireApproval: { app_config_apply: true },
      },
      { knownTools, requiredApprovalTools, mcpConfig: deepMcp },
    );
    expect(deepRes.ok).toBe(false);
    expect(deepRes.findings.some((f) => f.code === "INVALID_MCP_CONFIG")).toBe(true);

    // Prefixed secret CLI flags & prefixed query params in mcpConfig
    const prefixedBad = auditPermissionsPolicy(
      {
        defaultPolicy: "deny",
        allow: ["app_config_export"],
        requireApproval: { app_config_apply: true },
      },
      {
        knownTools,
        requiredApprovalTools,
        mcpConfig: {
          mcpServers: {
            app: {
              url: "https://mcp.example.com/sse?archway_api_key=plain_secret",
              args: [
                "--archway-api-key=plain_secret",
                "--stripe-secret-key",
                "plain_stripe_secret",
              ],
            },
          },
        },
      },
    );
    expect(prefixedBad.ok).toBe(false);
    expect(
      prefixedBad.findings.filter((f) => f.code === "RAW_SECRET_IN_MCP").length,
    ).toBeGreaterThanOrEqual(3);

    const prefixedOk = auditPermissionsPolicy(
      {
        defaultPolicy: "deny",
        allow: ["app_config_export"],
        requireApproval: { app_config_apply: true },
      },
      {
        knownTools,
        requiredApprovalTools,
        mcpConfig: {
          mcpServers: {
            app: {
              url: "https://mcp.example.com/sse?archway_api_key=${ARCHWAY_API_KEY}",
              args: [
                "--archway-api-key=${ARCHWAY_API_KEY}",
                "--stripe-secret-key",
                "${STRIPE_SECRET_KEY}",
              ],
            },
          },
        },
      },
    );
    expect(prefixedOk.ok).toBe(true);
  });
});

describe("agent pack manifest builder & verifier", () => {
  it("builds a deterministic manifest, rejects empty dirs, and verifies a clean pack directory", () => {
    const emptyDir = createTempPackDir();
    expect(() =>
      buildAgentPackManifest({
        packDir: emptyDir,
        service: "archway-demo",
        configSchema: "archway.demo.config.v1",
        version: "0.1.0",
      }),
    ).toThrow(/MISSING_MANIFEST_FILES/);

    const dir = createTempPackDir();
    seedValidPack(dir);

    const verified = verifyAgentPackManifest(dir, {
      expectedService: "archway-demo",
      expectedConfigSchema: "archway.demo.config.v1",
    });

    expect(verified.ok).toBe(true);
    expect(verified.checked_files).toBe(3);
    expect(verified.findings).toEqual([]);
    expect(Object.keys(verified.manifest?.files ?? {})).toEqual([
      "AGENTS.md",
      "permissions.json",
      "skills/config-ops/SKILL.md",
    ]);
  });

  it("fails on tampered bytes, missing files, undeclared files, unknown manifest keys, and missing version", () => {
    const dir = createTempPackDir();
    seedValidPack(dir);

    // Same-length tamper
    writeFileSync(join(dir, "AGENTS.md"), "# Agent PacX\n", "utf8");
    const sameLen = verifyAgentPackManifest(dir);
    expect(sameLen.ok).toBe(false);
    expect(sameLen.findings.some((f) => f.code === "CHECKSUM_MISMATCH")).toBe(true);

    // Different-length tamper
    writeFileSync(join(dir, "AGENTS.md"), "# Agent Pack modified\n", "utf8");
    const diffLen = verifyAgentPackManifest(dir);
    expect(diffLen.ok).toBe(false);
    expect(diffLen.findings.some((f) => f.code === "BYTE_SIZE_MISMATCH")).toBe(true);
    expect(diffLen.findings.some((f) => f.code === "CHECKSUM_MISMATCH")).toBe(true);

    // Restore valid pack, then test undeclared smuggled file and missing file
    seedValidPack(dir);
    writeFileSync(join(dir, "smuggled.js"), "console.log('extra');\n", "utf8");
    const smuggled = verifyAgentPackManifest(dir);
    expect(smuggled.ok).toBe(false);
    expect(smuggled.findings).toContainEqual(
      expect.objectContaining({ code: "UNDECLARED_PACK_FILE", path: "smuggled.js" }),
    );

    unlinkSync(join(dir, "smuggled.js"));
    unlinkSync(join(dir, "permissions.json"));
    const missing = verifyAgentPackManifest(dir);
    expect(missing.ok).toBe(false);
    expect(missing.findings).toContainEqual(
      expect.objectContaining({ code: "MISSING_PACK_FILE", path: "permissions.json" }),
    );

    // Reject unknown top-level keys and missing version
    seedValidPack(dir);
    const manifestPath = join(dir, "archway.manifest.json");
    const rawManifest = JSON.parse(readFileSync(manifestPath, "utf8")) as Record<string, unknown>;
    const { version: _omitted, ...withoutVersion } = rawManifest;
    writeFileSync(
      manifestPath,
      `${JSON.stringify({ ...withoutVersion, unexpected: true }, null, 2)}\n`,
      "utf8",
    );
    const badManifest = verifyAgentPackManifest(dir);
    expect(badManifest.ok).toBe(false);
    expect(badManifest.findings.some((f) => f.path.endsWith(".unexpected"))).toBe(true);
    expect(badManifest.findings.some((f) => f.path.endsWith(".version"))).toBe(true);
  });

  it("fails immediately on symlinks, enforces containment when requireNoSymlinks: false, and preserves actual no_symlinks value", () => {
    const dir = createTempPackDir();
    seedValidPack(dir);

    const outsideDir = createTempPackDir();
    const outsideFile = join(outsideDir, "outside.txt");
    writeFileSync(outsideFile, "outside\n", "utf8");

    symlinkSync(outsideFile, join(dir, "link.txt"));
    const withSymlink = verifyAgentPackManifest(dir);
    expect(withSymlink.ok).toBe(false);
    expect(withSymlink.checked_files).toBe(0);
    expect(withSymlink.findings).toHaveLength(1);
    expect(withSymlink.findings[0]).toMatchObject({
      code: "SYMLINK_FORBIDDEN",
      path: "link.txt",
    });

    // Even with requireNoSymlinks: false, an escaping symlink MUST fail with PATH_TRAVERSAL_FORBIDDEN!
    const escapedSymlink = verifyAgentPackManifest(dir, { requireNoSymlinks: false });
    expect(escapedSymlink.ok).toBe(false);
    expect(escapedSymlink.findings[0]).toMatchObject({
      code: "PATH_TRAVERSAL_FORBIDDEN",
      path: "link.txt",
    });
    unlinkSync(join(dir, "link.txt"));

    // Broken/dangling symlink with requireNoSymlinks: false returns structured finding (no throw)
    symlinkSync(join(dir, "nonexistent.txt"), join(dir, "broken.txt"));
    const brokenRes = verifyAgentPackManifest(dir, { requireNoSymlinks: false });
    expect(brokenRes.ok).toBe(false);
    expect(brokenRes.findings[0]).toMatchObject({
      code: "MISSING_PACK_FILE",
      path: "broken.txt",
    });
    unlinkSync(join(dir, "broken.txt"));

    // Internal symlink with requireNoSymlinks: false passes and preserves no_symlinks: false
    symlinkSync(join(dir, "AGENTS.md"), join(dir, "ALIAS.md"));
    const manifestPath = join(dir, "archway.manifest.json");
    const parsed = JSON.parse(readFileSync(manifestPath, "utf8")) as {
      no_symlinks: boolean;
      files: Record<string, { bytes: number; sha256: string }>;
    };
    const agentsBytes = readFileSync(join(dir, "AGENTS.md"));
    parsed.no_symlinks = false;
    parsed.files["ALIAS.md"] = {
      bytes: agentsBytes.byteLength,
      sha256: sha256Hex(agentsBytes),
    };
    writeFileSync(manifestPath, `${JSON.stringify(parsed, null, 2)}\n`, "utf8");
    const internalSymOk = verifyAgentPackManifest(dir, { requireNoSymlinks: false });
    expect(internalSymOk.ok).toBe(true);
    expect(internalSymOk.manifest?.no_symlinks).toBe(false);
    unlinkSync(join(dir, "ALIAS.md"));

    // Symlinked pack root fails immediately
    const symlinkedRoot = join(outsideDir, "pack-root-link");
    symlinkSync(dir, symlinkedRoot);
    const rootLinkResult = verifyAgentPackManifest(symlinkedRoot);
    expect(rootLinkResult.ok).toBe(false);
    expect(rootLinkResult.findings[0]?.code).toBe("SYMLINK_FORBIDDEN");
  });

  it("fails immediately on path traversal, Windows drive prefixes, control chars, and detects structured/unicode-escaped JSON secrets", () => {
    const dir = createTempPackDir();
    seedValidPack(dir);

    const manifestPath = join(dir, "archway.manifest.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as {
      files: Record<string, { bytes: number; sha256: string }>;
    };
    for (const badPath of ["../escape.txt", "C:/escape.txt", "bad\u0007name.md"]) {
      const copy = {
        ...manifest,
        files: { ...manifest.files, [badPath]: { bytes: 10, sha256: "a".repeat(64) } },
      };
      writeFileSync(manifestPath, `${JSON.stringify(copy, null, 2)}\n`, "utf8");
      const res = verifyAgentPackManifest(dir);
      expect(res.ok).toBe(false);
      expect(res.findings.some((f) => f.code === "PATH_TRAVERSAL_FORBIDDEN")).toBe(true);
    }

    // Structured JSON secret field AND \uXXXX-escaped AWS key inside a .json pack file
    seedValidPack(dir);
    const escapedAws = fakeAwsKey()
      .split("")
      .map((ch, idx) => (idx < 4 ? `\\u00${ch.charCodeAt(0).toString(16).padStart(2, "0")}` : ch))
      .join("");
    writeFileSync(
      join(dir, "config.json"),
      `{"apiKey":"plain-value","note":"${escapedAws}"}\n`,
      "utf8",
    );
    buildAgentPackManifest({
      packDir: dir,
      service: "archway-demo",
      configSchema: "archway.demo.config.v1",
      version: "0.1.0",
      write: true,
    });

    expect(verifyAgentPackManifest(dir).ok).toBe(true);
    const scanned = verifyAgentPackManifest(dir, { scanForSecrets: true });
    expect(scanned.ok).toBe(false);
    expect(scanned.findings).toContainEqual(
      expect.objectContaining({ code: "RAW_SECRET_IN_PACK_FILE", path: "config.json.apiKey" }),
    );
    expect(scanned.findings).toContainEqual(
      expect.objectContaining({ code: "RAW_SECRET_IN_PACK_FILE", path: "config.json.note" }),
    );

    // Case-variant manifest collision (ARCHWAY.MANIFEST.JSON) fails closed in both verify and build
    const caseDir = createTempPackDir();
    seedValidPack(caseDir);
    renameSync(join(caseDir, "archway.manifest.json"), join(caseDir, "ARCHWAY.MANIFEST.JSON"));
    const caseVerify = verifyAgentPackManifest(caseDir);
    expect(caseVerify.ok).toBe(false);
    expect(caseVerify.findings).toContainEqual(
      expect.objectContaining({ code: "INVALID_MANIFEST", path: "ARCHWAY.MANIFEST.JSON" }),
    );
    expect(() =>
      buildAgentPackManifest({
        packDir: caseDir,
        service: "archway-demo",
        configSchema: "archway.demo.config.v1",
        version: "0.1.0",
      }),
    ).toThrow(/INVALID_MANIFEST/);
  });

  it("supports compat: 'estate-v1' across all shipped Estate v1 manifest dialects while remaining fail-closed", () => {
    const content = Buffer.from("# Agent pack guide\n", "utf8");
    const contentSha = sha256Hex(content);

    // Dialect 1: archway.agent-pack.v1 without version field (subscriptions/campaigns/reviews/connect)
    const d1 = createTempPackDir();
    writeFileSync(join(d1, "AGENTS.md"), content);
    writeFileSync(
      join(d1, "archway.manifest.json"),
      JSON.stringify({
        schema: "archway.agent-pack.v1",
        service: "archway-subscriptions",
        config_schema: "archway.subscriptions.config.v1",
        no_symlinks: true,
        files: {
          "AGENTS.md": { bytes: content.byteLength, sha256: contentSha },
        },
      }),
    );
    expect(verifyAgentPackManifest(d1).ok).toBe(false);
    const d1Compat = verifyAgentPackManifest(d1, {
      compat: "estate-v1",
      expectedConfigSchema: "archway.subscriptions.config.v1",
    });
    expect(d1Compat.ok).toBe(true);
    expect(d1Compat.manifest?.service).toBe("archway-subscriptions");
    expect(d1Compat.manifest?.version).toBe("1");

    // Dialect 2: archway.agent_pack.v1 with string sha256:<hex> entries (pixel)
    const d2 = createTempPackDir();
    writeFileSync(join(d2, "AGENTS.md"), content);
    writeFileSync(
      join(d2, "archway.manifest.json"),
      JSON.stringify({
        schema: "archway.agent_pack.v1",
        package: "@archwayai/pixel-config",
        package_version: "0.1.0",
        config_schema: "archway.pixel.config.v1",
        files: {
          "AGENTS.md": `sha256:${contentSha}`,
        },
      }),
    );
    const d2Compat = verifyAgentPackManifest(d2, {
      compat: "estate-v1",
      expectedConfigSchema: "archway.pixel.config.v1",
    });
    expect(d2Compat.ok).toBe(true);
    expect(d2Compat.manifest?.service).toBe("@archwayai/pixel-config");
    expect(d2Compat.manifest?.files["AGENTS.md"]).toEqual({
      bytes: content.byteLength,
      sha256: contentSha,
    });

    // Dialect 3: archway.agent_pack.v1 with { bytes, sha256: "sha256:<hex>" } entries (connections)
    const d3 = createTempPackDir();
    writeFileSync(join(d3, "AGENTS.md"), content);
    writeFileSync(
      join(d3, "archway.manifest.json"),
      JSON.stringify({
        schema: "archway.agent_pack.v1",
        package: "@archwayai/connections-mcp",
        package_version: "0.2.0",
        config_schema: "archway.connections.config.v1",
        files: {
          "AGENTS.md": { bytes: content.byteLength, sha256: `sha256:${contentSha}` },
        },
      }),
    );
    const d3Compat = verifyAgentPackManifest(d3, {
      compat: "estate-v1",
      expectedConfigSchema: "archway.connections.config.v1",
    });
    expect(d3Compat.ok).toBe(true);

    // Tampering, symlinks, conflicting service/package, and undeclared files still fail closed in estate-v1 mode
    writeFileSync(join(d2, "AGENTS.md"), "tampered\n", "utf8");
    expect(verifyAgentPackManifest(d2, { compat: "estate-v1" }).ok).toBe(false);

    symlinkSync(join(d3, "AGENTS.md"), join(d3, "evil-link.md"));
    const symCheck = verifyAgentPackManifest(d3, { compat: "estate-v1" });
    expect(symCheck.ok).toBe(false);
    expect(symCheck.findings).toContainEqual(
      expect.objectContaining({ code: "SYMLINK_FORBIDDEN" }),
    );

    // P2-1: conflicting version vs package_version and non-string package_version fail closed
    const d4 = createTempPackDir();
    writeFileSync(join(d4, "AGENTS.md"), content);
    writeFileSync(
      join(d4, "archway.manifest.json"),
      JSON.stringify({
        schema: "archway.agent_pack.v1",
        service: "archway-demo",
        config_schema: "archway.demo.config.v1",
        version: "1.0.0",
        package_version: "2.0.0",
        files: { "AGENTS.md": `sha256:${contentSha}` },
      }),
    );
    const conflictingVer = verifyAgentPackManifest(d4, { compat: "estate-v1" });
    expect(conflictingVer.ok).toBe(false);
    expect(conflictingVer.findings).toContainEqual(
      expect.objectContaining({ code: "INVALID_MANIFEST", path: "archway.manifest.json.version" }),
    );

    writeFileSync(
      join(d4, "archway.manifest.json"),
      JSON.stringify({
        schema: "archway.agent_pack.v1",
        service: "archway-demo",
        config_schema: "archway.demo.config.v1",
        package_version: 123,
        files: { "AGENTS.md": `sha256:${contentSha}` },
      }),
    );
    const badPkgVer = verifyAgentPackManifest(d4, { compat: "estate-v1" });
    expect(badPkgVer.ok).toBe(false);
    expect(badPkgVer.findings).toContainEqual(
      expect.objectContaining({
        code: "INVALID_MANIFEST",
        path: "archway.manifest.json.package_version",
      }),
    );
  });
});

import { describe, expect, it } from "vitest";
import {
  BOOTSTRAP_SKILL_MAX_CHARS,
  BOOTSTRAP_SKILL_MAX_FRONTMATTER_KEYS,
  UNIFIED_BLOCK_AST_MCP_TOOLS,
  UNIFIED_BLOCK_AST_MCP_TOOL_NAMES,
  UNTRUSTED_DATA_NOTICE,
  coerceStructuredToolArgs,
  createSkillsToolHandler,
  getUnifiedMcpTool,
  renderBootstrapSkillMarkdown,
  validateUnifiedMcpToolArguments,
} from "../src/mcp.ts";

describe("unified MCP tool contracts, arg coercion, and dynamic skills helpers", () => {
  it("exposes all 7 unified MCP tools with strict annotations and UNTRUSTED_DATA_NOTICE", () => {
    expect(UNIFIED_BLOCK_AST_MCP_TOOL_NAMES).toEqual([
      "archway_manifest_get",
      "archway_document_get",
      "archway_document_patch_dry_run",
      "archway_document_patch_apply",
      "archway_document_publish",
      "archway_universal_module_list",
      "archway_skills_get",
    ]);
    expect(UNIFIED_BLOCK_AST_MCP_TOOLS).toHaveLength(7);
    expect(UNTRUSTED_DATA_NOTICE).toContain("UNTRUSTED DATA");
    expect(getUnifiedMcpTool("archway_document_patch_dry_run")?.annotations.readOnlyHint).toBe(
      true,
    );
    const applyTool = getUnifiedMcpTool("archway_document_patch_apply");
    expect(applyTool?.mode).toBe("draft_write");
    const applyProps = applyTool?.inputSchema["properties"] as
      Record<string, Record<string, unknown>> | undefined;
    expect(applyProps?.["patch"]?.["required"] as string[] | undefined).toContain(
      "expectedRevision",
    );
    expect(getUnifiedMcpTool("archway_document_publish")?.mode).toBe("governed_write");
    expect(getUnifiedMcpTool("archway_document_publish")?.annotations.destructiveHint).toBe(true);
    expect(getUnifiedMcpTool("archway_skills_get")?.annotations.readOnlyHint).toBe(true);
  });

  it("validates MCP arguments strictly, enforces CAS expectedRevision on apply, and supports single-level JSON-string coercion", () => {
    const patchObj = {
      schemaVersion: "archway-ast-patch/1",
      expectedRevision: 2,
      ops: [{ op: "update_section", sectionId: "sec_hero", propsPatch: { headline: "Hi" } }],
    };

    // Valid object patch
    const okApply = validateUnifiedMcpToolArguments("archway_document_patch_apply", {
      shopId: "shop_1",
      documentKind: "page",
      documentId: "landing_bfcm",
      idempotencyKey: "req_123",
      patch: patchObj,
    });
    expect(okApply.ok).toBe(true);

    // Missing expectedRevision on patch_apply fails closed
    const missingRev = validateUnifiedMcpToolArguments("archway_document_patch_apply", {
      shopId: "shop_1",
      documentKind: "page",
      documentId: "landing_bfcm",
      idempotencyKey: "req_123",
      patch: { schemaVersion: "archway-ast-patch/1", ops: patchObj.ops },
    });
    expect(missingRev.ok).toBe(false);

    // JSON-stringified patch coerced one level deep when coerceStructuredStrings is true
    const coercedApply = validateUnifiedMcpToolArguments(
      "archway_document_patch_apply",
      {
        shopId: "shop_1",
        documentKind: "page",
        documentId: "landing_bfcm",
        idempotencyKey: "req_124",
        patch: JSON.stringify(patchObj),
      },
      { coerceStructuredStrings: true },
    );
    expect(coercedApply.ok).toBe(true);

    // Coercion rejects prototype pollution, malformed JSON, and mismatched JSON shapes
    const pollutedCoerce = coerceStructuredToolArgs(
      { patch: '{"__proto__":{"polluted":true}}' },
      { patch: "object" },
    );
    expect(pollutedCoerce.ok).toBe(false);

    const badJsonCoerce = coerceStructuredToolArgs({ patch: "{bad" }, { patch: "object" });
    expect(badJsonCoerce.ok).toBe(false);

    const wrongKindCoerce = coerceStructuredToolArgs({ patch: "[1,2]" }, { patch: "object" });
    expect(wrongKindCoerce.ok).toBe(false);

    const arrayCoerce = coerceStructuredToolArgs({ items: '["a","b"]' }, { items: "array" });
    expect(arrayCoerce.ok).toBe(true);
    if (arrayCoerce.ok) {
      expect(arrayCoerce.coercedKeys).toEqual(["items"]);
      expect(arrayCoerce.value["items"]).toEqual(["a", "b"]);
    }
  });

  it("handles archway_skills_get list, exact fetch, not-found, and invalid-arg cases", () => {
    const handler = createSkillsToolHandler([
      {
        name: "archway-page-builder",
        description: "Edit Archway landing pages safely via surgical AST patches.",
        content: "# Page Builder\nAlways run dry_run before apply.",
      },
      {
        name: "archway-email-builder",
        description: "Edit Archway campaign email AST blocks.",
        content: "# Email Builder\nVerify Gmail 102 KiB clip budget.",
      },
    ]);

    const listRes = handler({});
    expect(listRes).toEqual({
      ok: true,
      mode: "list",
      skills: [
        {
          name: "archway-page-builder",
          description: "Edit Archway landing pages safely via surgical AST patches.",
        },
        { name: "archway-email-builder", description: "Edit Archway campaign email AST blocks." },
      ],
    });

    const getRes = handler({ name: "archway-page-builder" });
    expect(getRes.ok).toBe(true);
    if (getRes.ok && getRes.mode === "get") {
      expect(getRes.skill.content).toContain("Always run dry_run before apply.");
    }

    const missingRes = handler({ name: "unknown-skill" });
    expect(missingRes).toEqual({
      ok: false,
      error: "skill_not_found",
      message: 'Skill "unknown-skill" was not found.',
      availableSkills: ["archway-page-builder", "archway-email-builder"],
    });

    const badArgRes = handler({ name: "../escape" });
    expect(badArgRes.ok).toBe(false);
    if (!badArgRes.ok) {
      expect(badArgRes.error).toBe("invalid_arguments");
    }
  });

  it("renders a compact cross-client bootstrap SKILL.md under 1,536 chars and <= 6 frontmatter keys", () => {
    const md = renderBootstrapSkillMarkdown({
      name: "archway-convert",
      description: "Edit Archway storefront pages, offers, and campaign blocks via MCP.",
      connectorName: "archway-convert",
    });
    expect(md.length).toBeLessThanOrEqual(BOOTSTRAP_SKILL_MAX_CHARS);
    expect(md).toContain("archway_skills_get");
    expect(md).toContain("archway_manifest_get");
    expect(md).toContain("archway_document_patch_dry_run");

    const frontmatter = /^---\n([\s\S]*?)\n---/.exec(md)?.[1] ?? "";
    const keys = frontmatter.split("\n").filter(Boolean);
    expect(keys.length).toBeLessThanOrEqual(BOOTSTRAP_SKILL_MAX_FRONTMATTER_KEYS);

    expect(() =>
      renderBootstrapSkillMarkdown({
        name: "archway-convert",
        description: "x".repeat(BOOTSTRAP_SKILL_MAX_CHARS),
        connectorName: "archway-convert",
      }),
    ).toThrow(RangeError);
  });
});

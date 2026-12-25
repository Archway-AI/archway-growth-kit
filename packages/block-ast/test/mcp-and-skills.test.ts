import { describe, expect, it } from "vitest";
import {
  BOOTSTRAP_SKILL_MAX_CHARS,
  BOOTSTRAP_SKILL_MAX_FRONTMATTER_KEYS,
  UNIFIED_BLOCK_AST_MCP_TOOLS,
  UNIFIED_BLOCK_AST_MCP_TOOL_NAMES,
  UNTRUSTED_DATA_NOTICE,
  coerceMcpToolArgs,
  coerceStructuredToolArgs,
  createSkillsToolHandler,
  extractStructuredArgKindsFromJsonSchema,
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
      name: "sample-app",
      description: "Edit Archway storefront pages, offers, and campaign blocks via MCP.",
      connectorName: "sample-app",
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
        name: "sample-app",
        description: "x".repeat(BOOTSTRAP_SKILL_MAX_CHARS),
        connectorName: "sample-app",
      }),
    ).toThrow(RangeError);
  });

  it("supports schema-driven single-level input-side JSON coercion, never double-parsing, and accepts expectedStoreRevision CAS", () => {
    const inputSchema = {
      type: "object",
      properties: {
        patch: { type: "object" },
        tags: { anyOf: [{ type: "array", items: { type: "string" } }, { type: "null" }] },
        // Zod v4 transforming string schema (input-side is "string"): must NEVER be decoded!
        transformableJsonText: { type: "string" },
        unionStringOrObj: { anyOf: [{ type: "string" }, { type: "object" }] },
      },
    };

    expect(extractStructuredArgKindsFromJsonSchema(inputSchema)).toEqual({
      patch: "object",
      tags: "array",
    });

    const coerced = coerceMcpToolArgs(
      {
        patch: '{"a":1}',
        tags: '["vip","bfcm"]',
        transformableJsonText: '{"keepAsString":true}',
        unionStringOrObj: '{"alsoKeepAsString":true}',
      },
      inputSchema,
    );
    expect(coerced.ok).toBe(true);
    if (coerced.ok) {
      expect(coerced.coercedKeys).toEqual(["patch", "tags"]);
      expect(coerced.value["patch"]).toEqual({ a: 1 });
      expect(coerced.value["tags"]).toEqual(["vip", "bfcm"]);
      expect(coerced.value["transformableJsonText"]).toBe('{"keepAsString":true}');
      expect(coerced.value["unionStringOrObj"]).toBe('{"alsoKeepAsString":true}');
    }

    // Never double-parses a double-stringified JSON string!
    const doubleStringified = coerceMcpToolArgs(
      { patch: JSON.stringify(JSON.stringify({ a: 1 })) },
      inputSchema,
    );
    expect(doubleStringified.ok).toBe(false);
    if (!doubleStringified.ok) {
      expect(doubleStringified.errors[0]?.code).toBe("invalid_coerced_type");
    }

    // Rejects prototype pollution keys after JSON decode
    const protoPolluted = coerceMcpToolArgs(
      { patch: '{"__proto__":{"polluted":true}}' },
      inputSchema,
    );
    expect(protoPolluted.ok).toBe(false);

    // archway_document_patch_apply accepts expectedStoreRevision for CAS safety.
    const storeRevApply = validateUnifiedMcpToolArguments("archway_document_patch_apply", {
      shopId: "shop_1",
      documentKind: "page",
      documentId: "landing_bfcm",
      idempotencyKey: "req_store_rev",
      patch: {
        schemaVersion: "archway-ast-patch/1",
        expectedStoreRevision: "cfg_0123456789abcdef",
        ops: [{ op: "update_section", sectionId: "sec_hero", propsPatch: { headline: "Hi" } }],
      },
    });
    expect(storeRevApply.ok).toBe(true);

    // archway_manifest_get accepts themeAdapter: "archway_content_mdx".
    const contentManifestArgs = validateUnifiedMcpToolArguments("archway_manifest_get", {
      shopId: "shop_1",
      themeAdapter: "archway_content_mdx",
    });
    expect(contentManifestArgs.ok).toBe(true);

    // validateUnifiedMcpToolArguments forwards urlPolicy: "editorial" for #anchor, mailto:, and tel: mdxBody links.
    const editorialMdxPatchArgs = {
      shopId: "shop_1",
      documentKind: "page",
      documentId: "guide_buying",
      patch: {
        schemaVersion: "archway-ast-patch/1",
        expectedRevision: 1,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_body",
            blockId: "blk_p",
            mdxBody: [
              {
                kind: "paragraph",
                inline: [
                  { text: "FAQ", href: "#faq" },
                  { text: "Email", href: "mailto:help@example.com" },
                  { text: "Call", href: "tel:+15550109999" },
                ],
              },
            ],
          },
        ],
      },
    };
    expect(
      validateUnifiedMcpToolArguments("archway_document_patch_dry_run", editorialMdxPatchArgs).ok,
    ).toBe(false);
    expect(
      validateUnifiedMcpToolArguments("archway_document_patch_dry_run", editorialMdxPatchArgs, {
        urlPolicy: "editorial",
      }).ok,
    ).toBe(true);
    expect(
      validateUnifiedMcpToolArguments(
        "archway_document_patch_apply",
        { ...editorialMdxPatchArgs, idempotencyKey: "req_ed_1" },
        { urlPolicy: "editorial" },
      ).ok,
    ).toBe(true);

    // Untyped string const/enum and opaque ($ref, {}, allOf) union branches never mis-decode string inputs.
    const untypedStringUnionSchema = {
      type: "object",
      properties: {
        modeOrConfig: { anyOf: [{ const: "auto" }, { type: "object" }] },
        presetOrConfig: { oneOf: [{ enum: ["none", "inherit"] }, { type: "object" }] },
        refOrObject: { anyOf: [{ $ref: "#/$defs/ResourceId" }, { type: "object" }] },
        emptyOrObject: { anyOf: [{}, { type: "object" }] },
        allOfOrArray: { oneOf: [{ allOf: [{ minLength: 1 }] }, { type: "array" }] },
        strictObj: { anyOf: [{ type: "object" }, { type: "null" }] },
      },
    };
    expect(extractStructuredArgKindsFromJsonSchema(untypedStringUnionSchema)).toEqual({
      strictObj: "object",
    });
    const untypedCoerceRes = coerceMcpToolArgs(
      {
        modeOrConfig: "auto",
        presetOrConfig: "none",
        refOrObject: "auto",
        emptyOrObject: '{"a":1}',
        allOfOrArray: '{"a":1}',
        strictObj: '{"ok":true}',
      },
      untypedStringUnionSchema,
    );
    expect(untypedCoerceRes.ok).toBe(true);
    if (untypedCoerceRes.ok) {
      expect(untypedCoerceRes.coercedKeys).toEqual(["strictObj"]);
      expect(untypedCoerceRes.value["modeOrConfig"]).toBe("auto");
      expect(untypedCoerceRes.value["presetOrConfig"]).toBe("none");
      expect(untypedCoerceRes.value["refOrObject"]).toBe("auto");
      expect(untypedCoerceRes.value["emptyOrObject"]).toBe('{"a":1}');
      expect(untypedCoerceRes.value["allOfOrArray"]).toBe('{"a":1}');
      expect(untypedCoerceRes.value["strictObj"]).toEqual({ ok: true });
    }

    const structuredDirect = coerceStructuredToolArgs(
      {
        refOrObject: '{"a":1}',
        emptyOrObject: "auto",
        allOfOrArray: "auto",
      },
      untypedStringUnionSchema,
    );
    expect(structuredDirect.ok).toBe(true);
    if (structuredDirect.ok) {
      expect(structuredDirect.coercedKeys).toEqual([]);
      expect(structuredDirect.value["refOrObject"]).toBe('{"a":1}');
      expect(structuredDirect.value["emptyOrObject"]).toBe("auto");
      expect(structuredDirect.value["allOfOrArray"]).toBe("auto");
    }

    // Bare `{ type: "object" }` schema with no properties is treated as a JSON Schema, not a kind map.
    const emptySchemaCoerce = coerceStructuredToolArgs(
      { type: "not-json-string", other: "x" },
      { type: "object" },
    );
    expect(emptySchemaCoerce.ok).toBe(true);
    if (emptySchemaCoerce.ok) {
      expect(emptySchemaCoerce.coercedKeys).toEqual([]);
      expect(emptySchemaCoerce.value["type"]).toBe("not-json-string");
    }

    // No unified MCP tool inputSchema may use root-level anyOf, oneOf, or allOf (rejected by Claude API).
    for (const tool of UNIFIED_BLOCK_AST_MCP_TOOLS) {
      expect("anyOf" in tool.inputSchema, `${tool.name} root anyOf`).toBe(false);
      expect("oneOf" in tool.inputSchema, `${tool.name} root oneOf`).toBe(false);
      expect("allOf" in tool.inputSchema, `${tool.name} root allOf`).toBe(false);
    }

    // archway_manifest_get inputSchema advertises archway_content_mdx in themeAdapter enum.
    const manifestTool = getUnifiedMcpTool("archway_manifest_get");
    const themeAdapterEnum = ((
      manifestTool?.inputSchema["properties"] as Record<string, Record<string, unknown>>
    )?.["themeAdapter"]?.["enum"] ?? []) as string[];
    expect(themeAdapterEnum).toContain("archway_content_mdx");

    // Schema with propertyNames (e.g. z.record) is recognized as a JSON Schema, not a kind map.
    const recordSchemaCoerce = coerceStructuredToolArgs(
      { type: "not-json", a: "b" },
      { type: "object", propertyNames: { type: "string" } },
    );
    expect(recordSchemaCoerce.ok).toBe(true);

    // coerceMcpToolArgs coerces a structured object argument even when it is named "type".
    const typeNamedPropCoerce = coerceMcpToolArgs(
      { type: '{"mode":"compact"}' },
      { type: "object", properties: { type: { type: "object" } } },
    );
    expect(typeNamedPropCoerce.ok).toBe(true);
    if (typeNamedPropCoerce.ok) {
      expect(typeNamedPropCoerce.value["type"]).toEqual({ mode: "compact" });
      expect(typeNamedPropCoerce.coercedKeys).toEqual(["type"]);
    }

    // archway_document_publish accepts expectedStoreRevision alongside expectedRevision.
    expect(
      validateUnifiedMcpToolArguments("archway_document_publish", {
        shopId: "shop_1",
        documentKind: "page",
        documentId: "lp_1",
        expectedStoreRevision: "cfg_0123456789abcdef",
        approvalToken: "tok_approved_123",
      }).ok,
    ).toBe(true);
    expect(
      validateUnifiedMcpToolArguments("archway_document_publish", {
        shopId: "shop_1",
        documentKind: "page",
        documentId: "lp_1",
        approvalToken: "tok_approved_123",
      }).ok,
    ).toBe(false);
  });
});

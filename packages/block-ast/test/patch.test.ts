import { describe, expect, it } from "vitest";
import { AST_PATCH_SCHEMA_VERSION, applyAstPatch, type AstPatchRequest } from "../src/patch.ts";
import {
  EMAIL_DOCUMENT_SCHEMA_VERSION,
  PAGE_DOCUMENT_SCHEMA_VERSION,
  type ArchwayEmailDocumentV1,
  type ArchwayPageDocumentV1,
} from "../src/schema.ts";

function makePage(): ArchwayPageDocumentV1 {
  return {
    schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
    pageKey: "summer-drop",
    slug: "/pages/summer-drop",
    pageKind: "landing_page",
    seo: { title: "Summer Drop" },
    sections: [
      {
        sectionId: "sec_hero",
        role: "hero",
        slot: "above_fold",
        componentType: "archway.hero_split@1",
        variant: "minimal",
        props: { headline: "Original headline", ctaLabel: "Shop now", ctaHref: "/collections/all" },
        blocks: [
          {
            blockId: "blk_btn",
            role: "cta_banner",
            componentType: "ui.button@1",
            props: { label: "Buy", href: "/collections/all" },
          },
        ],
      },
      {
        sectionId: "sec_copy_only",
        role: "value_props",
        slot: "main",
        componentType: "archway.value_props@1",
        variant: "grid_3",
        props: {
          heading: "Why us",
          subheading: "Fast shipping",
          items: [{ title: "Fast", body: "2-day" }],
        },
        lock: {
          mode: "copy_only",
          editableProps: ["heading", "subheading"],
          reason: "Layout approved by brand",
        },
      },
      {
        sectionId: "sec_style_locked",
        role: "social_proof",
        slot: "main",
        componentType: "archway.social_proof@1",
        variant: "cards",
        props: { heading: "Loved by 10k+", quote: "Great quality" },
        lock: { mode: "style_locked", reason: "Tokens pinned" },
      },
      {
        sectionId: "sec_footer",
        role: "footer",
        slot: "footer",
        componentType: "archway.footer_legal@1",
        props: { copyright: "2026 Archway" },
        lock: { mode: "locked", reason: "Legal footer cannot change" },
      },
    ],
  };
}

describe("surgical AST patch engine (archway-ast-patch/1)", () => {
  it("applies all 10 patch operations immutably with deterministic diff, revision bump, and contentSha256", () => {
    const original = makePage();
    const snapshotBefore = JSON.stringify(original);

    const patch: AstPatchRequest = {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      expectedRevision: 4,
      idempotencyKey: "patch-001",
      ops: [
        {
          op: "insert_section",
          afterRole: "hero",
          section: {
            sectionId: "sec_offer",
            role: "offer_bundle",
            slot: "main",
            componentType: "archway.offer_bundle@1",
            variant: "cards",
            props: { heading: "Bundle & Save", offerSlotKey: "hero_bundle" },
          },
        },
        {
          op: "update_section",
          sectionId: "sec_hero",
          propsPatch: { headline: "Updated Summer Drop" },
          variant: "editorial",
          styleOverrides: { accent: "#0f766e", accentFg: "#ffffff" },
          showIf: { field: "country", op: "eq", value: "US" },
        },
        {
          op: "insert_block",
          sectionId: "sec_hero",
          afterBlockId: "blk_btn",
          block: {
            blockId: "blk_note",
            role: "editorial",
            componentType: "ui.richtext@1",
            props: { body: "Free returns." },
          },
        },
        {
          op: "update_block",
          sectionId: "sec_hero",
          blockId: "blk_note",
          propsPatch: { body: "Free 30-day returns." },
        },
        {
          op: "swap_component",
          targetId: "sec_offer",
          componentType: "archway.quantity_breaks@1",
          variant: "highlighted",
          props: { heading: "Buy more save more", offerSlotKey: "hero_bundle" },
        },
        {
          op: "bind_universal_ref",
          targetId: "sec_offer",
          sharedId: "univ_qb",
          versionId: "v3",
        },
        {
          op: "detach_universal_ref",
          targetId: "sec_offer",
        },
        {
          op: "set_experiment_variant",
          sectionId: "sec_hero",
          experimentKey: "exp_hero_copy",
          variantKey: "treatment_a",
          propsPatch: { headline: "Save 25% on Summer Drop" },
          showIf: { field: "country", op: "eq", value: "US" },
        },
        {
          op: "move_section",
          sectionId: "sec_offer",
          afterSectionId: "sec_copy_only",
        },
        {
          op: "delete_node",
          targetId: "blk_btn",
        },
      ],
    };

    const res = applyAstPatch(original, patch, { currentRevision: 4 });
    expect(res.ok).toBe(true);
    // Input document must never be mutated.
    expect(JSON.stringify(original)).toBe(snapshotBefore);

    if (res.ok) {
      expect(res.nextRevision).toBe(5);
      expect(res.contentSha256).toMatch(/^[0-9a-f]{64}$/);
      expect(res.diff).toHaveLength(13);
      expect(new Set(res.diff.map((d) => d.op)).size).toBe(10);
      expect(res.document.sections.map((s) => s.sectionId)).toEqual([
        "sec_hero",
        "sec_copy_only",
        "sec_offer",
        "sec_style_locked",
        "sec_footer",
      ]);
      const hero = res.document.sections[0]!;
      expect(hero.props["headline"]).toBe("Updated Summer Drop");
      expect(hero.variant).toBe("editorial");
      expect(hero.experimentKey).toBe("exp_hero_copy");
      expect(hero.variants?.[0]?.variantKey).toBe("treatment_a");
      expect(hero.blocks?.map((b) => b.blockId)).toEqual(["blk_note"]);
      const offer = res.document.sections[2]!;
      expect(offer.componentType).toBe("archway.quantity_breaks@1");
      expect(offer.universalRef).toBeUndefined();

      // Identical patch produces identical deterministic hash.
      const res2 = applyAstPatch(original, patch, { currentRevision: 4 });
      expect(res2.ok && res2.contentSha256).toBe(res.contentSha256);
    }
  });

  it("enforces expectedRevision optimistic concurrency (CAS)", () => {
    const res = applyAstPatch(
      makePage(),
      {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        expectedRevision: 2,
        ops: [{ op: "update_section", sectionId: "sec_hero", propsPatch: { headline: "Hi" } }],
      },
      { currentRevision: 3 },
    );
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.errors[0]?.code).toBe("revision_conflict");
    }
  });

  it("enforces locked, copy_only, and style_locked policies fail-closed", () => {
    const page = makePage();

    // locked: blocks update, move, delete, swap
    for (const op of [
      { op: "update_section" as const, sectionId: "sec_footer", propsPatch: { copyright: "X" } },
      { op: "move_section" as const, sectionId: "sec_footer", toIndex: 0 },
      { op: "delete_node" as const, targetId: "sec_footer" },
    ]) {
      const res = applyAstPatch(page, { schemaVersion: AST_PATCH_SCHEMA_VERSION, ops: [op] });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.errors[0]?.code).toBe("lock_violation");
        expect(res.errors[0]?.lockMode).toBe("locked");
      }
    }

    // copy_only: allows editableProps, blocks non-allowlisted props, variant, styleOverrides, swap, delete
    const copyOk = applyAstPatch(page, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_section",
          sectionId: "sec_copy_only",
          propsPatch: { heading: "New heading" },
        },
      ],
    });
    expect(copyOk.ok).toBe(true);

    const copyBlockedProp = applyAstPatch(page, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [{ op: "update_section", sectionId: "sec_copy_only", propsPatch: { items: [] } }],
    });
    expect(copyBlockedProp.ok).toBe(false);
    if (!copyBlockedProp.ok) expect(copyBlockedProp.errors[0]?.code).toBe("lock_violation");

    const copyBlockedVariant = applyAstPatch(page, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [{ op: "update_section", sectionId: "sec_copy_only", variant: "list" }],
    });
    expect(copyBlockedVariant.ok).toBe(false);

    // style_locked: allows propsPatch, blocks styleOverrides and variant changes
    const stylePropOk = applyAstPatch(page, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_section",
          sectionId: "sec_style_locked",
          propsPatch: { heading: "Loved by 20k+" },
        },
      ],
    });
    expect(stylePropOk.ok).toBe(true);

    const styleBlocked = applyAstPatch(page, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        { op: "update_section", sectionId: "sec_style_locked", styleOverrides: { bg: "#000000" } },
      ],
    });
    expect(styleBlocked.ok).toBe(false);
    if (!styleBlocked.ok) {
      expect(styleBlocked.errors[0]?.code).toBe("lock_violation");
      expect(styleBlocked.errors[0]?.lockMode).toBe("style_locked");
    }
  });

  it("blocks deleting the last section, duplicate IDs, prototype pollution, and email empty blocks", () => {
    const email: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      subject: "Hello",
      sections: [
        {
          sectionId: "sec_1",
          blocks: [
            { blockId: "blk_1", type: "text", content: { text: "Hi {{ unsubscribe_url }}" } },
          ],
        },
      ],
    };

    const delLastSec = applyAstPatch(email, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [{ op: "delete_node", targetId: "sec_1" }],
    });
    expect(delLastSec.ok).toBe(false);
    if (!delLastSec.ok) expect(delLastSec.errors[0]?.code).toBe("empty_sections");

    const delLastBlk = applyAstPatch(email, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [{ op: "delete_node", targetId: "blk_1" }],
    });
    expect(delLastBlk.ok).toBe(false);
    if (!delLastBlk.ok) expect(delLastBlk.errors[0]?.code).toBe("empty_blocks");

    const pollutedPatch = JSON.parse(
      '{"schemaVersion":"archway-ast-patch/1","ops":[{"op":"update_section","sectionId":"sec_hero","propsPatch":{"__proto__":{"x":1}}}]}',
    ) as AstPatchRequest;
    const polRes = applyAstPatch(makePage(), pollutedPatch);
    expect(polRes.ok).toBe(false);
    if (!polRes.ok) expect(polRes.errors.some((e) => e.code === "forbidden_key")).toBe(true);
  });

  it("prevents copy_only bypass via set_experiment_variant and enforces parent lock inheritance and child locks on universalRef", () => {
    const page: ArchwayPageDocumentV1 = {
      ...makePage(),
      sections: [
        {
          ...makePage().sections[1]!, // sec_copy_only (editableProps: ["heading", "subheading"])
          experimentKey: "exp_locked",
          variants: [
            {
              variantKey: "v1",
              showIf: { field: "country", op: "eq", value: "US" },
              componentType: "archway.value_props@1",
              propsPatch: { heading: "Initial", items: [{ title: "Keep", body: "Protected" }] },
            },
          ],
        },
        {
          sectionId: "sec_parent_copy",
          role: "editorial",
          slot: "main",
          componentType: "layout.stack@1",
          props: {},
          lock: { mode: "copy_only", editableProps: ["title"] },
          blocks: [
            {
              blockId: "blk_unlocked_child",
              role: "editorial",
              componentType: "ui.richtext@1",
              props: { title: "Ok", body: "Locked by parent" },
              lock: { mode: "unlocked" },
            },
          ],
        },
        {
          sectionId: "sec_with_locked_child",
          role: "editorial",
          slot: "main",
          componentType: "layout.stack@1",
          props: {},
          blocks: [
            {
              blockId: "blk_hard_locked",
              role: "editorial",
              componentType: "ui.richtext@1",
              props: { body: "Immutable" },
              lock: { mode: "locked" },
            },
          ],
        },
      ],
    };

    // Changing experimentKey on copy_only is blocked.
    const changeExpKey = applyAstPatch(page, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "set_experiment_variant",
          sectionId: "sec_copy_only",
          experimentKey: "exp_other",
          variantKey: "v1",
          propsPatch: { heading: "Updated" },
        },
      ],
    });
    expect(changeExpKey.ok).toBe(false);

    // Updating allowed prop on existing variant preserves showIf, componentType, and non-editable propsPatch keys.
    const mergeOk = applyAstPatch(page, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "set_experiment_variant",
          sectionId: "sec_copy_only",
          experimentKey: "exp_locked",
          variantKey: "v1",
          propsPatch: { heading: "Updated Copy" },
        },
      ],
    });
    expect(mergeOk.ok).toBe(true);
    if (mergeOk.ok) {
      const updatedVar = mergeOk.document.sections[0]!.variants![0]!;
      expect(updatedVar.showIf).toEqual({ field: "country", op: "eq", value: "US" });
      expect(updatedVar.componentType).toBe("archway.value_props@1");
      expect(updatedVar.propsPatch).toEqual({
        heading: "Updated Copy",
        items: [{ title: "Keep", body: "Protected" }],
      });
    }

    // Child block's `unlocked` mode cannot override stricter parent `copy_only` lock.
    const childBypass = applyAstPatch(page, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_parent_copy",
          blockId: "blk_unlocked_child",
          propsPatch: { body: "Bypass attempt" },
        },
      ],
    });
    expect(childBypass.ok).toBe(false);
    if (!childBypass.ok) expect(childBypass.errors[0]?.code).toBe("lock_violation");

    // bind_universal_ref on parent section is blocked when a child block is locked.
    const bindOverLockedChild = applyAstPatch(page, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "bind_universal_ref",
          targetId: "sec_with_locked_child",
          sharedId: "univ_1",
          versionId: "v1",
        },
      ],
    });
    expect(bindOverLockedChild.ok).toBe(false);
    if (!bindOverLockedChild.ok) expect(bindOverLockedChild.errors[0]?.code).toBe("lock_violation");
  });
});

import { describe, expect, it } from "vitest";
import { sha256CanonicalJson, sha256Text } from "../src/index.ts";
import { lintEmailDocument } from "../src/lint.ts";
import {
  AST_PATCH_SCHEMA_VERSION,
  applyAstPatch,
  sanitizeEmailDocumentHtmlBlocks,
  sanitizePinnedUniversalBlocks,
  validateEmailAstTransition,
  validatePageAstTransition,
  type AstPatchRequest,
  type PinnedUniversalBlockEntry,
} from "../src/patch.ts";
import {
  DEFAULT_BRAND_KIT,
  EMAIL_DOCUMENT_SCHEMA_VERSION,
  PAGE_DOCUMENT_SCHEMA_VERSION,
  type ArchwayEmailDocumentV1,
  type ArchwayPageDocumentV1,
} from "../src/schema.ts";

function stripScriptTagsForTest(html: string) {
  const cleanHtml = html.replace(/<script[\s\S]*?<\/script>/gi, "").trim();
  return { cleanHtml, sha256: sha256Text(cleanHtml) };
}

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

  it("blocks style_locked delete+reinsert bypass, enforces orthogonal parent/child locks, fail-closed CAS, store revisions, and raw/JSX/HTML fail-closed guards", () => {
    const page = makePage();

    // Two-op style_locked delete + reinsert bypass must fail.
    const deleteStyleLocked = applyAstPatch(page, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        { op: "delete_node", targetId: "sec_style_locked" },
        {
          op: "insert_section",
          section: {
            sectionId: "sec_style_locked",
            role: "social_proof",
            slot: "main",
            componentType: "archway.social_proof@1",
            props: { heading: "Reinserted without lock" },
            styleOverrides: { bg: "#000000" },
          },
        },
      ],
    });
    expect(deleteStyleLocked.ok).toBe(false);
    if (!deleteStyleLocked.ok) {
      expect(deleteStyleLocked.errors[0]?.code).toBe("lock_violation");
      expect(deleteStyleLocked.errors[0]?.lockMode).toBe("style_locked");
    }

    // insert_block, bind_universal_ref, detach_universal_ref, and move_section are blocked on style_locked.
    for (const op of [
      {
        op: "insert_block" as const,
        sectionId: "sec_style_locked",
        block: {
          blockId: "blk_injected",
          role: "editorial" as const,
          componentType: "ui.richtext@1",
          props: { body: "Injected" },
        },
      },
      {
        op: "bind_universal_ref" as const,
        targetId: "sec_style_locked",
        sharedId: "univ_x",
        versionId: "v1",
      },
      {
        op: "detach_universal_ref" as const,
        targetId: "sec_style_locked",
      },
      {
        op: "move_section" as const,
        sectionId: "sec_style_locked",
        toIndex: 0,
      },
    ]) {
      const r = applyAstPatch(page, { schemaVersion: AST_PATCH_SCHEMA_VERSION, ops: [op] });
      expect(r.ok, op.op).toBe(false);
    }

    // Orthogonal parent/child locks: style_locked parent + copy_only child with visual editableProps.
    const orthoPage: ArchwayPageDocumentV1 = {
      ...page,
      sections: [
        {
          sectionId: "sec_ortho",
          role: "editorial",
          slot: "main",
          componentType: "layout.stack@1",
          props: {},
          lock: { mode: "style_locked", reason: "Tokens frozen" },
          blocks: [
            {
              blockId: "blk_ortho",
              role: "editorial",
              componentType: "ui.richtext@1",
              props: { title: "Before", backgroundColor: "#ffffff" },
              lock: { mode: "copy_only", editableProps: ["title", "backgroundColor"] },
            },
          ],
        },
        {
          sectionId: "sec_dual_copy",
          role: "editorial",
          slot: "main",
          componentType: "layout.stack@1",
          props: {},
          lock: { mode: "copy_only", editableProps: ["title", "body"] },
          blocks: [
            {
              blockId: "blk_dual_copy",
              role: "editorial",
              componentType: "ui.richtext@1",
              props: { title: "A", body: "B", caption: "C" },
              lock: { mode: "copy_only", editableProps: ["body", "caption"] },
            },
          ],
        },
        {
          sectionId: "sec_unlocked_parent",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          props: { headline: "Base" },
          blocks: [
            {
              blockId: "blk_style_child",
              role: "cta_banner",
              componentType: "ui.button@1",
              props: { label: "Go", href: "/go" },
              lock: { mode: "style_locked" },
            },
          ],
        },
      ],
    };

    // copy_only child listing backgroundColor MUST still be blocked by parent style_locked!
    const visualBypass = applyAstPatch(orthoPage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_ortho",
          blockId: "blk_ortho",
          propsPatch: { backgroundColor: "#000000" },
        },
      ],
    });
    expect(visualBypass.ok).toBe(false);
    // Allowed non-visual copy key passes BOTH parent style_locked and child copy_only
    const copyOk = applyAstPatch(orthoPage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_ortho",
          blockId: "blk_ortho",
          propsPatch: { title: "After" },
        },
      ],
    });
    expect(copyOk.ok).toBe(true);

    // Equal-rank copy_only intersection: only "body" passes; "title" and "caption" fail
    expect(
      applyAstPatch(orthoPage, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_dual_copy",
            blockId: "blk_dual_copy",
            propsPatch: { body: "Updated" },
          },
        ],
      }).ok,
    ).toBe(true);
    expect(
      applyAstPatch(orthoPage, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_dual_copy",
            blockId: "blk_dual_copy",
            propsPatch: { caption: "Blocked by parent" },
          },
        ],
      }).ok,
    ).toBe(false);
    expect(
      applyAstPatch(orthoPage, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_dual_copy",
            blockId: "blk_dual_copy",
            propsPatch: { title: "Blocked by child" },
          },
        ],
      }).ok,
    ).toBe(false);

    // Unlocked parent wrapping style_locked child blocks styleOverrides, variant, swap_component, universalRef, and experiment componentType swap
    for (const op of [
      {
        op: "update_section" as const,
        sectionId: "sec_unlocked_parent",
        styleOverrides: { bg: "#000000" },
      },
      { op: "update_section" as const, sectionId: "sec_unlocked_parent", variant: "bold" },
      {
        op: "swap_component" as const,
        targetId: "sec_unlocked_parent",
        componentType: "archway.cta_banner@1",
        props: { headline: "Swapped", ctaLabel: "Go", ctaHref: "/go" },
      },
      {
        op: "bind_universal_ref" as const,
        targetId: "sec_unlocked_parent",
        sharedId: "u1",
        versionId: "v1",
      },
      {
        op: "set_experiment_variant" as const,
        sectionId: "sec_unlocked_parent",
        experimentKey: "exp1",
        variantKey: "var1",
        componentType: "archway.cta_banner@1",
        propsPatch: { headline: "Alt" },
      },
    ]) {
      const r = applyAstPatch(orthoPage, { schemaVersion: AST_PATCH_SCHEMA_VERSION, ops: [op] });
      expect(r.ok, op.op).toBe(false);
    }

    // Fail-closed CAS for both integer AST revisions and opaque string store revisions.
    const failClosedInt = applyAstPatch(page, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      expectedRevision: 2,
      ops: [{ op: "update_section", sectionId: "sec_hero", propsPatch: { headline: "Hi" } }],
    });
    expect(failClosedInt.ok).toBe(false);
    if (!failClosedInt.ok) expect(failClosedInt.errors[0]?.code).toBe("revision_conflict");

    const failClosedStore = applyAstPatch(page, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      expectedStoreRevision: "cfg_0123456789abcdef",
      ops: [{ op: "update_section", sectionId: "sec_hero", propsPatch: { headline: "Hi" } }],
    });
    expect(failClosedStore.ok).toBe(false);
    if (!failClosedStore.ok) expect(failClosedStore.errors[0]?.code).toBe("revision_conflict");

    const storeRevMatch = applyAstPatch(
      page,
      {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        expectedRevision: 4,
        expectedStoreRevision: "cfg_0123456789abcdef",
        ops: [{ op: "update_section", sectionId: "sec_hero", propsPatch: { headline: "Matched" } }],
      },
      { currentRevision: 4, currentStoreRevision: "cfg_0123456789abcdef" },
    );
    expect(storeRevMatch.ok).toBe(true);
    if (storeRevMatch.ok) expect(storeRevMatch.nextRevision).toBe(5);

    const storeRevMismatch = applyAstPatch(
      page,
      {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        expectedStoreRevision: "cfg_0123456789abcdef",
        ops: [{ op: "update_section", sectionId: "sec_hero", propsPatch: { headline: "Hi" } }],
      },
      { currentStoreRevision: "cfg_fedcba9876543210" },
    );
    expect(storeRevMismatch.ok).toBe(false);
    if (!storeRevMismatch.ok) expect(storeRevMismatch.errors[0]?.code).toBe("revision_conflict");

    // Raw/code/JSX-container components fail closed under copy_only & style_locked.
    const mdxLockPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "mdx-locks",
      slug: "/guides/locks",
      pageKind: "editorial",
      seo: { title: "Locks" },
      sections: [
        {
          sectionId: "sec_ed",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_raw_default_copy",
              role: "editorial",
              componentType: "archway.mdx_raw@1",
              props: { text: "plain markdown" },
              lock: { mode: "copy_only" },
            },
            {
              blockId: "blk_raw_explicit_text",
              role: "editorial",
              componentType: "archway.mdx_raw@1",
              props: { text: "plain markdown" },
              lock: { mode: "copy_only", editableProps: ["text"] },
            },
            {
              blockId: "blk_raw_jsx_style",
              role: "editorial",
              componentType: "archway.mdx_raw@1",
              props: { text: "<TLDRBox>Keep</TLDRBox>" },
              lock: { mode: "style_locked" },
            },
            {
              blockId: "blk_code_copy",
              role: "editorial",
              componentType: "archway.mdx_code@1",
              props: { language: "ts", text: "const x = 1;" },
              lock: { mode: "copy_only" },
            },
          ],
        },
      ],
    };

    // copy_only without explicit editableProps:["text"] blocks raw & code blocks
    expect(
      applyAstPatch(mdxLockPage, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_ed",
            blockId: "blk_raw_default_copy",
            propsPatch: { text: "changed" },
          },
        ],
      }).ok,
    ).toBe(false);
    expect(
      applyAstPatch(mdxLockPage, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_ed",
            blockId: "blk_code_copy",
            propsPatch: { text: "const x = 2;" },
          },
        ],
      }).ok,
    ).toBe(false);
    // Explicit editableProps:["text"] allows non-JSX text edit, blocks JSX container injection
    expect(
      applyAstPatch(mdxLockPage, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_ed",
            blockId: "blk_raw_explicit_text",
            propsPatch: { text: "still plain markdown" },
          },
        ],
      }).ok,
    ).toBe(true);
    expect(
      applyAstPatch(mdxLockPage, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_ed",
            blockId: "blk_raw_explicit_text",
            propsPatch: { text: "<TLDRBox>Injected</TLDRBox>" },
          },
        ],
      }).ok,
    ).toBe(false);
    // style_locked blocks rewriting pre-wrapped JSX container
    expect(
      applyAstPatch(mdxLockPage, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_ed",
            blockId: "blk_raw_jsx_style",
            propsPatch: { text: "<TLDRBox>Rewritten</TLDRBox>" },
          },
        ],
      }).ok,
    ).toBe(false);

    // Email raw html blocks are hard-blocked even when editableProps lists "html",
    // style_locked enforces email content allowlists, and post-patch sanitizeHtml runs on HTML payloads.
    const emailDoc: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      subject: "Campaign",
      sections: [
        {
          sectionId: "sec_email",
          blocks: [
            {
              blockId: "blk_html_copy",
              type: "html",
              content: { html: "<p>Safe</p>" },
              lock: { mode: "copy_only", editableProps: ["html"] },
            },
            {
              blockId: "blk_txt_style",
              type: "text",
              content: { text: "Hello {{ unsubscribe_url }}" },
              lock: { mode: "style_locked" },
            },
            {
              blockId: "blk_html_open",
              type: "html",
              content: { html: "<p>Init</p>" },
              variants: [
                {
                  variantId: "v_vip",
                  showIf: { field: "tier", op: "eq", value: "vip" },
                  content: { html: "<p>VIP</p><script>x</script>" },
                },
              ],
            },
          ],
        },
      ],
    };

    expect(
      applyAstPatch(emailDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_email",
            blockId: "blk_html_copy",
            propsPatch: { html: "<p>Bypass</p>" },
          },
        ],
      }).ok,
    ).toBe(false);

    // style_locked email text allows "text", blocks bold/italic/underline/variant/html/columns/renderMode
    expect(
      applyAstPatch(emailDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_email",
            blockId: "blk_txt_style",
            propsPatch: { text: "Updated copy {{ unsubscribe_url }}" },
          },
        ],
      }).ok,
    ).toBe(true);
    for (const badKey of [
      "html",
      "variant",
      "bold",
      "italic",
      "underline",
      "columns",
      "renderMode",
    ]) {
      const r = applyAstPatch(emailDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_email",
            blockId: "blk_txt_style",
            propsPatch: { [badKey]: true },
          },
        ],
      });
      expect(r.ok, badKey).toBe(false);
    }

    // sanitizeHtml hook sanitizes updated & inserted HTML blocks + variants and updates htmlCleanHash.
    const sanitizedPatch = applyAstPatch(
      emailDoc,
      {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_email",
            blockId: "blk_html_open",
            propsPatch: { html: "<p>Clean</p><script>bad()</script>" },
          },
          {
            op: "insert_block",
            sectionId: "sec_email",
            block: {
              blockId: "blk_html_new",
              type: "html",
              content: { html: "<div>New</div><script>x()</script>" },
            },
          },
        ],
      },
      { sanitizeHtml: stripScriptTagsForTest },
    );
    expect(sanitizedPatch.ok).toBe(true);
    if (sanitizedPatch.ok) {
      const updated = sanitizedPatch.document.sections[0]!.blocks[2]!;
      expect(updated.content?.["html"]).toBe("<p>Clean</p>");
      expect(updated.htmlCleanHash).toBe(
        sha256CanonicalJson({ html: "<p>Clean</p>", "variants[0].content.html": "<p>VIP</p>" }),
      );
      expect(updated.variants?.[0]?.content["html"]).toBe("<p>VIP</p>");
      expect(
        lintEmailDocument(sanitizedPatch.document).issues.some(
          (i) =>
            i.code === "uncleaned_html_block" &&
            (i.nodeIds.includes("blk_html_open") || i.nodeIds.includes("blk_html_new")),
        ),
      ).toBe(false);
      const inserted = sanitizedPatch.document.sections[0]!.blocks[3]!;
      expect(inserted.content?.["html"]).toBe("<div>New</div>");
      expect(inserted.htmlCleanHash).toBe(sha256Text("<div>New</div>"));
    }

    const helperCleaned = sanitizeEmailDocumentHtmlBlocks(emailDoc, stripScriptTagsForTest);
    expect(helperCleaned.sections[0]!.blocks[2]!.variants?.[0]?.content["html"]).toBe("<p>VIP</p>");
  });

  it("synchronizes MDX props <-> mdxBody & variant <-> calloutType/ordered and clears stale mdxBody on swap_component", () => {
    const mdxPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "editorial-sync",
      slug: "/guides/sync",
      pageKind: "editorial",
      seo: { title: "Sync" },
      sections: [
        {
          sectionId: "sec_main",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_callout",
              role: "editorial",
              componentType: "archway.mdx_callout@1",
              variant: "info",
              props: { calloutType: "info", title: "Note", text: "Initial" },
              mdxBody: [
                {
                  kind: "callout",
                  calloutType: "info",
                  title: "Note",
                  inline: [{ text: "Initial" }],
                },
              ],
            },
            {
              blockId: "blk_list",
              role: "editorial",
              componentType: "archway.mdx_list@1",
              variant: "bullet",
              props: { ordered: false, text: "Step one" },
              mdxBody: [{ kind: "bulletItem", inline: [{ text: "Step one" }] }],
            },
            {
              blockId: "blk_raw",
              role: "editorial",
              componentType: "archway.mdx_raw@1",
              props: {},
              mdxBody: [{ kind: "rawMdx", text: "Raw preserved text" }],
            },
          ],
        },
      ],
    };

    const synced = applyAstPatch(mdxPage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_main",
          blockId: "blk_callout",
          variant: "warning",
          propsPatch: { title: "Careful", text: "Updated warning" },
        },
        {
          op: "update_block",
          sectionId: "sec_main",
          blockId: "blk_list",
          propsPatch: { ordered: true },
        },
        {
          op: "swap_component",
          targetId: "blk_raw",
          componentType: "archway.mdx_paragraph@1",
          props: {},
        },
      ],
    });
    expect(synced.ok).toBe(true);
    if (synced.ok) {
      const [callout, list, swapped] = synced.document.sections[0]!.blocks!;
      expect(callout!.variant).toBe("warning");
      expect(callout!.props["calloutType"]).toBe("warning");
      expect(callout!.mdxBody?.[0]).toEqual({
        kind: "callout",
        calloutType: "warning",
        title: "Careful",
        inline: [{ text: "Updated warning" }],
      });
      expect(list!.variant).toBe("numbered");
      expect(list!.props["ordered"]).toBe(true);
      expect(list!.mdxBody?.[0]?.kind).toBe("numberedItem");
      // Stale mdxBody cleared on swap_component while preserving rawMdx text into props.text
      expect(swapped!.mdxBody).toBeUndefined();
      expect(swapped!.props["text"]).toBe("Raw preserved text");
    }

    // Reverse direction: mdxBody -> props & variant
    const reverseSync = applyAstPatch(mdxPage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_main",
          blockId: "blk_callout",
          mdxBody: [
            {
              kind: "callout",
              calloutType: "tip",
              title: "Pro Tip",
              inline: [{ text: "From mdxBody" }],
            },
          ],
        },
      ],
    });
    expect(reverseSync.ok).toBe(true);
    if (reverseSync.ok) {
      const callout = reverseSync.document.sections[0]!.blocks![0]!;
      expect(callout.variant).toBe("tip");
      expect(callout.props["calloutType"]).toBe("tip");
      expect(callout.props["title"]).toBe("Pro Tip");
      expect(callout.props["text"]).toBe("From mdxBody");
    }
  });

  it("enforces whole-document transitions via validateEmailAstTransition and validatePageAstTransition", () => {
    // --- Email transition validator ---
    const unlockedEmail: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      subject: "Unlocked",
      sections: [
        {
          sectionId: "sec_u",
          blocks: [{ blockId: "blk_u", type: "text", content: { text: "Free" } }],
        },
      ],
    };
    // Unlocked-doc early exit even when switching to code_html
    expect(
      validateEmailAstTransition(unlockedEmail, null, {
        prevMode: "block_json",
        nextMode: "code_html",
      }).ok,
    ).toBe(true);

    const lockedEmail: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      subject: "Protected",
      brandKitRef: "bk_1",
      documentTheme: { backgroundColor: "#ffffff", textColor: "#111827" },
      sections: [
        {
          sectionId: "sec_1",
          layout: { columns: 1 },
          blocks: [
            {
              blockId: "blk_style",
              type: "text",
              content: { text: "Style locked" },
              lock: { mode: "style_locked" },
            },
            {
              blockId: "blk_copy",
              type: "text",
              content: { text: "Copy only" },
              lock: { mode: "copy_only", editableProps: ["text"] },
            },
          ],
        },
      ],
    };

    // block_json -> code_html lock-stripping rejection
    expect(
      validateEmailAstTransition(lockedEmail, lockedEmail, {
        prevMode: "block_json",
        nextMode: "code_html",
      }).ok,
    ).toBe(false);

    // duplicate_id rejection when protected nodes exist
    const dupNext = {
      ...lockedEmail,
      sections: [
        {
          ...lockedEmail.sections[0]!,
          blocks: [lockedEmail.sections[0]!.blocks[0]!, lockedEmail.sections[0]!.blocks[0]!],
        },
      ],
    };
    const dupRes = validateEmailAstTransition(lockedEmail, dupNext);
    expect(dupRes.ok).toBe(false);
    if (!dupRes.ok) expect(dupRes.errors[0]?.code).toBe("duplicate_id");

    // style_locked_node_moved on block reorder
    const reorderedEmail: ArchwayEmailDocumentV1 = {
      ...lockedEmail,
      sections: [
        {
          ...lockedEmail.sections[0]!,
          blocks: [lockedEmail.sections[0]!.blocks[1]!, lockedEmail.sections[0]!.blocks[0]!],
        },
      ],
    };
    const reorderRes = validateEmailAstTransition(lockedEmail, reorderedEmail);
    expect(reorderRes.ok).toBe(false);
    if (!reorderRes.ok) {
      expect(reorderRes.errors.some((e) => e.code === "style_locked_node_moved")).toBe(true);
    }

    // documentTheme & brandKitRef guarded whenever any non-unlocked node exists
    expect(
      validateEmailAstTransition(lockedEmail, {
        ...lockedEmail,
        documentTheme: { backgroundColor: "#000000", textColor: "#ffffff" },
      }).ok,
    ).toBe(false);
    expect(
      validateEmailAstTransition(lockedEmail, { ...lockedEmail, brandKitRef: "bk_other" }).ok,
    ).toBe(false);

    // Anti-laundering: style_locked -> copy_only forbidden; escalating to locked allowed
    const launderEmail: ArchwayEmailDocumentV1 = {
      ...lockedEmail,
      sections: [
        {
          ...lockedEmail.sections[0]!,
          blocks: [
            {
              ...lockedEmail.sections[0]!.blocks[0]!,
              lock: { mode: "copy_only", editableProps: ["bold"] },
            },
            lockedEmail.sections[0]!.blocks[1]!,
          ],
        },
      ],
    };
    expect(validateEmailAstTransition(lockedEmail, launderEmail).ok).toBe(false);

    const escalateEmail: ArchwayEmailDocumentV1 = {
      ...lockedEmail,
      sections: [
        {
          ...lockedEmail.sections[0]!,
          blocks: [
            { ...lockedEmail.sections[0]!.blocks[0]!, lock: { mode: "locked" } },
            {
              ...lockedEmail.sections[0]!.blocks[1]!,
              content: { text: "Allowed copy update" },
            },
          ],
        },
      ],
    };
    expect(validateEmailAstTransition(lockedEmail, escalateEmail).ok).toBe(true);

    // Unlocked parent section layout / showIf guarded by child locks
    expect(
      validateEmailAstTransition(lockedEmail, {
        ...lockedEmail,
        sections: [{ ...lockedEmail.sections[0]!, layout: { columns: 2 } }],
      }).ok,
    ).toBe(false);
    expect(
      validateEmailAstTransition(lockedEmail, {
        ...lockedEmail,
        sections: [
          {
            ...lockedEmail.sections[0]!,
            showIf: { field: "vip", op: "eq", value: true },
          },
        ],
      }).ok,
    ).toBe(false);

    // --- Page transition validator ---
    const pagePrev: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "transition-page",
      slug: "/pages/transition",
      pageKind: "landing_page",
      seo: { title: "Transition" },
      sections: [
        {
          sectionId: "sec_offer_copy",
          role: "offer_bundle",
          slot: "main",
          componentType: "archway.bundle_builder@1",
          props: { heading: "Starter Bundle", offerSlotKey: "slot_protected" },
          lock: { mode: "copy_only", editableProps: ["heading"] },
        },
        {
          sectionId: "sec_parent_open",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          props: { headline: "Hero" },
          blocks: [
            {
              blockId: "blk_style",
              role: "cta_banner",
              componentType: "ui.button@1",
              props: { label: "Go", href: "/go" },
              lock: { mode: "style_locked" },
            },
          ],
        },
      ],
    };

    // Allowed copy edit + unrelated offer binding edit passes
    expect(
      validatePageAstTransition(
        pagePrev,
        {
          ...pagePrev,
          sections: [
            {
              ...pagePrev.sections[0]!,
              props: { heading: "Updated Bundle", offerSlotKey: "slot_protected" },
            },
            pagePrev.sections[1]!,
          ],
        },
        {
          prevBrandKit: DEFAULT_BRAND_KIT,
          brandKit: DEFAULT_BRAND_KIT,
          prevOfferBindings: { slot_protected: { discountPct: 10 }, slot_free: { discountPct: 5 } },
          offerBindings: { slot_protected: { discountPct: 10 }, slot_free: { discountPct: 20 } },
        },
      ).ok,
    ).toBe(true);

    // Mutating protected offerSlotKey binding fails
    expect(
      validatePageAstTransition(pagePrev, pagePrev, {
        prevOfferBindings: { slot_protected: { discountPct: 10 } },
        offerBindings: { slot_protected: { discountPct: 90 } },
      }).ok,
    ).toBe(false);

    // Mutating themeOverride or brandKit while protected nodes exist fails
    expect(
      validatePageAstTransition(pagePrev, { ...pagePrev, themeOverride: { bg: "#000000" } }).ok,
    ).toBe(false);
    expect(
      validatePageAstTransition(pagePrev, pagePrev, {
        prevBrandKit: DEFAULT_BRAND_KIT,
        brandKit: {
          ...DEFAULT_BRAND_KIT,
          colors: { ...DEFAULT_BRAND_KIT.colors, accent: "#000000" },
        },
      }).ok,
    ).toBe(false);

    // Anti-laundering: copy_only -> style_locked and widening editableProps fail
    expect(
      validatePageAstTransition(pagePrev, {
        ...pagePrev,
        sections: [
          { ...pagePrev.sections[0]!, lock: { mode: "style_locked" } },
          pagePrev.sections[1]!,
        ],
      }).ok,
    ).toBe(false);
    expect(
      validatePageAstTransition(pagePrev, {
        ...pagePrev,
        sections: [
          {
            ...pagePrev.sections[0]!,
            lock: { mode: "copy_only", editableProps: ["heading", "offerSlotKey"] },
          },
          pagePrev.sections[1]!,
        ],
      }).ok,
    ).toBe(false);

    // Unlocked parent section variants[].componentType swap blocked by style_locked child
    expect(
      validatePageAstTransition(pagePrev, {
        ...pagePrev,
        sections: [
          pagePrev.sections[0]!,
          {
            ...pagePrev.sections[1]!,
            experimentKey: "exp_swap",
            variants: [
              {
                variantKey: "v1",
                componentType: "archway.cta_banner@1",
                propsPatch: { headline: "Sneaky" },
              },
            ],
          },
        ],
      }).ok,
    ).toBe(false);
  });

  it("enforces mdxBody lock boundaries, nested visual prop guards, variant preservation, fail-closed brand/offer transitions, and mandatory recursive HTML sanitization", () => {
    // --- mdxBody lock enforcement under style_locked and copy_only ---
    const mdxLockDoc: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "mdx-lock-guards",
      slug: "/guides/b1",
      pageKind: "editorial",
      seo: { title: "B1" },
      sections: [
        {
          sectionId: "sec_ed",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_callout_style",
              role: "editorial",
              componentType: "archway.mdx_callout@1",
              variant: "info",
              props: { calloutType: "info", title: "Note", text: "Safe" },
              mdxBody: [
                {
                  kind: "callout",
                  calloutType: "info",
                  title: "Note",
                  inline: [{ text: "Safe" }],
                },
              ],
              lock: { mode: "style_locked" },
            },
            {
              blockId: "blk_para_copy",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "Copy text" },
              mdxBody: [
                {
                  kind: "paragraph",
                  inline: [{ text: "Copy text", href: "/safe" }],
                },
              ],
              lock: { mode: "copy_only", editableProps: ["text"] },
            },
            {
              blockId: "blk_heading_style",
              role: "editorial",
              componentType: "archway.mdx_heading@1",
              props: { level: 2, text: "Subheading" },
              mdxBody: [{ kind: "heading", level: 2, inline: [{ text: "Subheading" }] }],
              lock: { mode: "style_locked" },
            },
            {
              blockId: "blk_figure_style",
              role: "editorial",
              componentType: "archway.mdx_figure@1",
              props: {
                src: "https://cdn.example.com/fig.png",
                alt: "Chart",
                caption: "Q1",
                width: "100%",
                height: "auto",
              },
              mdxBody: [
                {
                  kind: "figure",
                  src: "https://cdn.example.com/fig.png",
                  alt: "Chart",
                  caption: "Q1",
                  width: "100%",
                  height: "auto",
                },
              ],
              lock: { mode: "style_locked" },
            },
          ],
        },
      ],
    };

    // style_locked callout cannot change calloutType/variant via mdxBody
    const calloutBypass = applyAstPatch(mdxLockDoc, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_ed",
          blockId: "blk_callout_style",
          mdxBody: [
            { kind: "callout", calloutType: "danger", title: "Note", inline: [{ text: "Safe" }] },
          ],
        },
      ],
    });
    expect(calloutBypass.ok).toBe(false);

    // Same mutation blocked via validatePageAstTransition
    expect(
      validatePageAstTransition(mdxLockDoc, {
        ...mdxLockDoc,
        sections: [
          {
            ...mdxLockDoc.sections[0]!,
            blocks: [
              {
                ...mdxLockDoc.sections[0]!.blocks![0]!,
                mdxBody: [
                  {
                    kind: "callout",
                    calloutType: "danger",
                    title: "Note",
                    inline: [{ text: "Safe" }],
                  },
                ],
              },
              ...mdxLockDoc.sections[0]!.blocks!.slice(1),
            ],
          },
        ],
      }).ok,
    ).toBe(false);

    // Legitimate title/text edit via mdxBody on style_locked callout still passes
    expect(
      applyAstPatch(mdxLockDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_ed",
            blockId: "blk_callout_style",
            mdxBody: [
              {
                kind: "callout",
                calloutType: "info",
                title: "Updated Note",
                inline: [{ text: "Updated body" }],
              },
            ],
          },
        ],
      }).ok,
    ).toBe(true);

    // copy_only paragraph cannot be replaced with rawMdx, nor change href/bold via mdxBody
    expect(
      applyAstPatch(mdxLockDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_ed",
            blockId: "blk_para_copy",
            mdxBody: [{ kind: "rawMdx", text: "<TLDRBox>Injected</TLDRBox>" }],
          },
        ],
      }).ok,
    ).toBe(false);
    expect(
      applyAstPatch(mdxLockDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_ed",
            blockId: "blk_para_copy",
            mdxBody: [{ kind: "paragraph", inline: [{ text: "Copy text", href: "/evil" }] }],
          },
        ],
      }).ok,
    ).toBe(false);
    expect(
      applyAstPatch(mdxLockDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_ed",
            blockId: "blk_para_copy",
            mdxBody: [
              { kind: "paragraph", inline: [{ text: "Copy text", href: "/safe", bold: true }] },
            ],
          },
        ],
      }).ok,
    ).toBe(false);
    // Allowed copy-only text update preserving link passes
    expect(
      applyAstPatch(mdxLockDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_ed",
            blockId: "blk_para_copy",
            mdxBody: [{ kind: "paragraph", inline: [{ text: "New copy text", href: "/safe" }] }],
          },
        ],
      }).ok,
    ).toBe(true);

    // style_locked heading level and figure width blocked via mdxBody
    expect(
      applyAstPatch(mdxLockDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_ed",
            blockId: "blk_heading_style",
            mdxBody: [{ kind: "heading", level: 1, inline: [{ text: "Subheading" }] }],
          },
        ],
      }).ok,
    ).toBe(false);
    expect(
      applyAstPatch(mdxLockDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_ed",
            blockId: "blk_figure_style",
            mdxBody: [
              {
                kind: "figure",
                src: "https://cdn.example.com/fig.png",
                alt: "Chart",
                caption: "Q1",
                width: "50%",
                height: "auto",
              },
            ],
          },
        ],
      }).ok,
    ).toBe(false);

    // --- Split raw MDX cannot bypass JSX container guard ---
    const rawSplitDoc: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "raw-split",
      slug: "/guides/raw-split",
      pageKind: "editorial",
      seo: { title: "Raw Split" },
      sections: [
        {
          sectionId: "sec_ed",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_raw_copy",
              role: "editorial",
              componentType: "archway.mdx_raw@1",
              props: { text: "plain copy" },
              mdxBody: [{ kind: "rawMdx", text: "plain copy" }],
              lock: { mode: "copy_only", editableProps: ["text"] },
            },
            {
              blockId: "blk_raw_style",
              role: "editorial",
              componentType: "archway.mdx_raw@1",
              props: { text: "plain copy" },
              mdxBody: [{ kind: "rawMdx", text: "plain copy" }],
              lock: { mode: "style_locked" },
            },
          ],
        },
      ],
    };

    for (const blkId of ["blk_raw_copy", "blk_raw_style"] as const) {
      expect(
        applyAstPatch(rawSplitDoc, {
          schemaVersion: AST_PATCH_SCHEMA_VERSION,
          ops: [
            {
              op: "update_block",
              sectionId: "sec_ed",
              blockId: blkId,
              mdxBody: [
                { kind: "rawMdx", text: "<TLDRBox>Injected</TLDRBox>" },
                { kind: "rawMdx", text: "" },
              ],
            },
          ],
        }).ok,
        blkId,
      ).toBe(false);
      expect(
        applyAstPatch(rawSplitDoc, {
          schemaVersion: AST_PATCH_SCHEMA_VERSION,
          ops: [
            {
              op: "update_block",
              sectionId: "sec_ed",
              blockId: blkId,
              mdxBody: [{ kind: "paragraph", inline: [{ text: "swapped kind" }] }],
            },
          ],
        }).ok,
        `${blkId}-kind`,
      ).toBe(false);
    }

    // --- Moving unlocked neighbour cannot displace locked/style_locked section ---
    const moveNeighbourPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "move-neighbour",
      slug: "/pages/move-neighbour",
      pageKind: "landing_page",
      seo: { title: "Move" },
      sections: [
        {
          sectionId: "sec_locked_hero",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          props: { headline: "Pinned" },
          lock: { mode: "locked" },
        },
        {
          sectionId: "sec_unlocked_a",
          role: "cta_banner",
          slot: "main",
          componentType: "archway.cta_banner@1",
          props: { headline: "CTA", ctaLabel: "Go", ctaHref: "/go" },
        },
      ],
    };
    const displaceRes = applyAstPatch(moveNeighbourPage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [{ op: "move_section", sectionId: "sec_unlocked_a", toIndex: 0 }],
    });
    expect(displaceRes.ok).toBe(false);
    if (!displaceRes.ok) {
      expect(displaceRes.errors[0]?.code).toBe("lock_violation");
    }

    const emailMoveDoc: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      subject: "Move Email",
      sections: [
        {
          sectionId: "sec_style",
          lock: { mode: "style_locked" },
          blocks: [{ blockId: "blk_1", type: "text", content: { text: "Pinned" } }],
        },
        {
          sectionId: "sec_open",
          blocks: [{ blockId: "blk_2", type: "text", content: { text: "Open" } }],
        },
      ],
    };
    const displaceEmail = applyAstPatch(emailMoveDoc, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [{ op: "move_section", sectionId: "sec_open", toIndex: 0 }],
    });
    expect(displaceEmail.ok).toBe(false);
    if (!displaceEmail.ok) {
      expect(displaceEmail.errors[0]?.code).toBe("style_locked_node_moved");
    }

    // --- Two-save raw/code copy_only laundering and explicit empty editableProps ---
    const rawLaunderDoc: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "raw-launder",
      slug: "/guides/launder",
      pageKind: "editorial",
      seo: { title: "Launder" },
      sections: [
        {
          sectionId: "sec_ed",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_raw",
              role: "editorial",
              componentType: "archway.mdx_raw@1",
              props: { text: "locked raw" },
              lock: { mode: "copy_only" },
            },
            {
              blockId: "blk_empty_allow",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "no edits" },
              lock: { mode: "copy_only", editableProps: [] },
            },
          ],
        },
      ],
    };
    // Save 1 attempting to add editableProps:["text"] on raw copy_only block MUST fail!
    expect(
      validatePageAstTransition(rawLaunderDoc, {
        ...rawLaunderDoc,
        sections: [
          {
            ...rawLaunderDoc.sections[0]!,
            blocks: [
              {
                ...rawLaunderDoc.sections[0]!.blocks![0]!,
                lock: { mode: "copy_only", editableProps: ["text"] },
              },
              rawLaunderDoc.sections[0]!.blocks![1]!,
            ],
          },
        ],
      }).ok,
    ).toBe(false);
    // Explicit editableProps:[] blocks editing "text" (never falls back to defaults)
    expect(
      applyAstPatch(rawLaunderDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_ed",
            blockId: "blk_empty_allow",
            propsPatch: { text: "attempted edit" },
          },
        ],
      }).ok,
    ).toBe(false);

    // --- Nested visual/html keys inside items/links/cells/rows/products ---
    const nestedEmailDoc: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      subject: "Nested",
      sections: [
        {
          sectionId: "sec_1",
          blocks: [
            {
              blockId: "blk_cols",
              type: "columns",
              content: { items: [{ title: "Col 1" }] },
              lock: { mode: "style_locked" },
            },
            {
              blockId: "blk_copy_cols",
              type: "columns",
              content: { items: [{ title: "Col 1" }] },
              lock: { mode: "copy_only", editableProps: ["items"] },
            },
          ],
        },
      ],
    };
    expect(
      applyAstPatch(nestedEmailDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_1",
            blockId: "blk_cols",
            propsPatch: {
              items: [{ html: "<b>x</b>", backgroundColor: "#000", bold: true }],
            },
          },
        ],
      }).ok,
    ).toBe(false);
    expect(
      applyAstPatch(nestedEmailDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_1",
            blockId: "blk_copy_cols",
            propsPatch: { items: [{ title: "Col 1", html: "<b>sneaky</b>" }] },
          },
        ],
      }).ok,
    ).toBe(false);
    // Editing non-visual nested copy passes
    expect(
      applyAstPatch(nestedEmailDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_1",
            blockId: "blk_cols",
            propsPatch: { items: [{ title: "Updated Col 1" }] },
          },
        ],
      }).ok,
    ).toBe(true);

    // Nested visual key on style_locked page section also blocked
    const nestedPage: ArchwayPageDocumentV1 = {
      ...makePage(),
      sections: [
        {
          ...makePage().sections[2]!,
          componentType: "archway.value_props@1",
          props: { heading: "Why", items: [{ title: "Fast", body: "2-day" }] },
        },
      ],
    };
    expect(
      applyAstPatch(nestedPage, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_section",
            sectionId: "sec_style_locked",
            propsPatch: {
              items: [{ title: "Fast", body: "2-day", backgroundColor: "#000", ratio: "60_40" }],
            },
          },
        ],
      }).ok,
    ).toBe(false);

    // --- Variant deletion, reordering, child-lock showIf on style_locked parent, and field preservation ---
    const variantGuardPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "var-guard",
      slug: "/pages/var-guard",
      pageKind: "landing_page",
      seo: { title: "Variants" },
      sections: [
        {
          sectionId: "sec_style_parent",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          experimentKey: "exp_1",
          props: { headline: "Base" },
          lock: { mode: "style_locked" },
          variants: [
            {
              variantKey: "v1",
              showIf: { field: "country", op: "eq", value: "US" },
              componentType: "archway.hero_split@1",
              propsPatch: { headline: "US" },
            },
            {
              variantKey: "v2",
              showIf: { field: "country", op: "eq", value: "CA" },
              propsPatch: { headline: "CA" },
            },
          ],
          blocks: [
            {
              blockId: "blk_locked_child",
              role: "cta_banner",
              componentType: "ui.button@1",
              props: { label: "Buy", href: "/buy" },
              lock: { mode: "locked" },
            },
          ],
        },
      ],
    };

    // Deleting variants on style_locked section fails
    expect(
      validatePageAstTransition(variantGuardPage, {
        ...variantGuardPage,
        sections: [{ ...variantGuardPage.sections[0]!, variants: [] }],
      }).ok,
    ).toBe(false);
    // Reordering variants [v2, v1] fails
    expect(
      validatePageAstTransition(variantGuardPage, {
        ...variantGuardPage,
        sections: [
          {
            ...variantGuardPage.sections[0]!,
            variants: [
              variantGuardPage.sections[0]!.variants![1]!,
              variantGuardPage.sections[0]!.variants![0]!,
            ],
          },
        ],
      }).ok,
    ).toBe(false);
    // Retargeting variants[0].showIf on style_locked parent wrapping locked child MUST fail!
    expect(
      validatePageAstTransition(variantGuardPage, {
        ...variantGuardPage,
        sections: [
          {
            ...variantGuardPage.sections[0]!,
            variants: [
              {
                ...variantGuardPage.sections[0]!.variants![0]!,
                showIf: { field: "country", op: "eq", value: "GB" },
              },
              variantGuardPage.sections[0]!.variants![1]!,
            ],
          },
        ],
      }).ok,
    ).toBe(false);
    // set_experiment_variant omitting componentType & showIf preserves both on style_locked section with locked child
    const preserveRes = applyAstPatch(variantGuardPage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "set_experiment_variant",
          sectionId: "sec_style_parent",
          experimentKey: "exp_1",
          variantKey: "v1",
          propsPatch: { headline: "US Updated" },
        },
      ],
    });
    expect(preserveRes.ok).toBe(true);
    if (preserveRes.ok) {
      const v1 = preserveRes.document.sections[0]!.variants![0]!;
      expect(v1.componentType).toBe("archway.hero_split@1");
      expect(v1.showIf).toEqual({ field: "country", op: "eq", value: "US" });
    }

    // Email style_locked variant deletion & reordering fail
    const emailVarDoc: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      subject: "Vars",
      sections: [
        {
          sectionId: "sec_1",
          blocks: [
            {
              blockId: "blk_1",
              type: "text",
              lock: { mode: "style_locked" },
              content: { text: "Base" },
              variants: [
                {
                  variantId: "v1",
                  showIf: { field: "tier", op: "eq", value: "vip" },
                  content: { text: "VIP" },
                },
                {
                  variantId: "v2",
                  showIf: { field: "tier", op: "eq", value: "new" },
                  content: { text: "New" },
                },
              ],
            },
          ],
        },
      ],
    };
    expect(
      validateEmailAstTransition(emailVarDoc, {
        ...emailVarDoc,
        sections: [
          {
            ...emailVarDoc.sections[0]!,
            blocks: [{ ...emailVarDoc.sections[0]!.blocks[0]!, variants: [] }],
          },
        ],
      }).ok,
    ).toBe(false);
    expect(
      validateEmailAstTransition(emailVarDoc, {
        ...emailVarDoc,
        sections: [
          {
            ...emailVarDoc.sections[0]!,
            blocks: [
              {
                ...emailVarDoc.sections[0]!.blocks[0]!,
                variants: [
                  emailVarDoc.sections[0]!.blocks[0]!.variants![1]!,
                  emailVarDoc.sections[0]!.blocks[0]!.variants![0]!,
                ],
              },
            ],
          },
        ],
      }).ok,
    ).toBe(false);

    // --- brandKit and offerBindings fail closed when either side is omitted ---
    const offerLockedPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "offer-fail-closed",
      slug: "/pages/offer-fc",
      pageKind: "landing_page",
      seo: { title: "Offer FC" },
      sections: [
        {
          sectionId: "sec_offer",
          role: "offer_bundle",
          slot: "main",
          componentType: "archway.offer_bundle@1",
          props: { heading: "Bundle", offerSlotKey: "slot_vip" },
          lock: { mode: "copy_only", editableProps: ["heading"] },
        },
      ],
    };
    // Removing offerBindings completely fails closed
    expect(
      validatePageAstTransition(offerLockedPage, offerLockedPage, {
        prevOfferBindings: { slot_vip: { discountPct: 20 } },
      }).ok,
    ).toBe(false);
    // Adding offerBindings where none existed fails closed
    expect(
      validatePageAstTransition(offerLockedPage, offerLockedPage, {
        offerBindings: { slot_vip: { discountPct: 90 } },
      }).ok,
    ).toBe(false);
    // Removing whole brandKit fails closed
    expect(
      validatePageAstTransition(offerLockedPage, offerLockedPage, {
        prevBrandKit: DEFAULT_BRAND_KIT,
      }).ok,
    ).toBe(false);
    // Adding whole brandKit fails closed
    expect(
      validatePageAstTransition(offerLockedPage, offerLockedPage, {
        brandKit: DEFAULT_BRAND_KIT,
      }).ok,
    ).toBe(false);

    // --- Mandatory sanitizeHtml, non-forgeable htmlCleanHash, and pinnedUniversalBlocks ---
    const openEmail: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      subject: "HTML Guard",
      sections: [
        {
          sectionId: "sec_1",
          blocks: [{ blockId: "blk_txt", type: "text", content: { text: "Hi" } }],
        },
      ],
    };
    // Inserting an HTML block with a forged hash and NO sanitizeHtml MUST fail closed
    const forgedHtml = '<iframe src="https://evil.example"></iframe>';
    const noHookInsert = applyAstPatch(openEmail, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "insert_block",
          sectionId: "sec_1",
          block: {
            blockId: "blk_forged",
            type: "html",
            htmlCleanHash: sha256Text(forgedHtml),
            content: { html: forgedHtml },
          },
        },
      ],
    });
    expect(noHookInsert.ok).toBe(false);
    if (!noHookInsert.ok) {
      expect(noHookInsert.errors[0]?.code).toBe("html_sanitizer_required");
    }

    // Even if sanitizer hook returns a bogus sha256, htmlCleanHash is computed from cleanHtml inside @archwayai/block-ast
    const recomputeHashRes = applyAstPatch(
      openEmail,
      {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "insert_block",
            sectionId: "sec_1",
            block: {
              blockId: "blk_clean",
              type: "html",
              htmlCleanHash: "caller-forged-hash",
              content: { html: "<p>Safe</p><script>evil()</script>" },
            },
          },
        ],
      },
      {
        sanitizeHtml: (html) => ({
          cleanHtml: html.replace(/<script[\s\S]*?<\/script>/gi, "").trim(),
          sha256: "bogus-hook-hash",
        }),
      },
    );
    expect(recomputeHashRes.ok).toBe(true);
    if (recomputeHashRes.ok) {
      const inserted = recomputeHashRes.document.sections[0]!.blocks[1]!;
      expect(inserted.content?.["html"]).toBe("<p>Safe</p>");
      expect(inserted.htmlCleanHash).toBe(sha256Text("<p>Safe</p>"));
    }

    // pinnedUniversalBlocks fail closed without sanitizeHtml and sanitize when hook is supplied
    const pinnedEntries: readonly PinnedUniversalBlockEntry[] = [
      {
        sharedId: "univ_html",
        versionId: "v1",
        block: {
          blockId: "blk_univ_html",
          type: "html",
          htmlCleanHash: "forged",
          content: { html: "<div>Footer</div><script>x()</script>" },
        },
      },
    ];
    const pinnedFail = applyAstPatch(
      openEmail,
      {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_1",
            blockId: "blk_txt",
            propsPatch: { text: "Ok" },
          },
        ],
      },
      { pinnedUniversalBlocks: pinnedEntries },
    );
    expect(pinnedFail.ok).toBe(false);
    if (!pinnedFail.ok) expect(pinnedFail.errors[0]?.code).toBe("html_sanitizer_required");

    const pinnedOk = applyAstPatch(
      openEmail,
      {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_1",
            blockId: "blk_txt",
            propsPatch: { text: "Ok" },
          },
        ],
      },
      { sanitizeHtml: stripScriptTagsForTest, pinnedUniversalBlocks: pinnedEntries },
    );
    expect(pinnedOk.ok).toBe(true);
    if (pinnedOk.ok) {
      expect(pinnedOk.sanitizedUniversalBlocks?.[0]?.block.content?.["html"]).toBe(
        "<div>Footer</div>",
      );
      expect(pinnedOk.sanitizedUniversalBlocks?.[0]?.block.htmlCleanHash).toBe(
        sha256Text("<div>Footer</div>"),
      );
    }
    const helperPinned = sanitizePinnedUniversalBlocks(pinnedEntries, stripScriptTagsForTest);
    expect(helperPinned[0]?.block.htmlCleanHash).toBe(sha256Text("<div>Footer</div>"));

    // --- swap_component records deleted mdxBody in diff ---
    const swapDiffRes = applyAstPatch(mdxLockDoc, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "insert_block",
          sectionId: "sec_ed",
          block: {
            blockId: "blk_swappable",
            role: "editorial",
            componentType: "archway.mdx_paragraph@1",
            props: { text: "Old" },
            mdxBody: [{ kind: "paragraph", inline: [{ text: "Old" }] }],
          },
        },
        {
          op: "swap_component",
          targetId: "blk_swappable",
          componentType: "archway.mdx_quote@1",
          props: { text: "New quote" },
        },
      ],
    });
    expect(swapDiffRes.ok).toBe(true);
    if (swapDiffRes.ok) {
      const swapEntry = swapDiffRes.diff.find((d) => d.op === "swap_component")!;
      expect((swapEntry.before as Record<string, unknown>)["mdxBody"]).toEqual([
        { kind: "paragraph", inline: [{ text: "Old" }] },
      ]);
      expect((swapEntry.after as Record<string, unknown>)["mdxBody"]).toBeNull();
    }

    // --- Unlocked parent wrapping protected child blocks visual props ---
    const parentVisualPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "parent-visual",
      slug: "/pages/parent-visual",
      pageKind: "landing_page",
      seo: { title: "Parent Visual" },
      sections: [
        {
          sectionId: "sec_split",
          role: "editorial",
          slot: "main",
          componentType: "layout.split@1",
          props: { heading: "Info", ratio: "50_50", gapPx: 16 },
          blocks: [
            {
              blockId: "blk_protected",
              role: "editorial",
              componentType: "ui.richtext@1",
              props: { body: "Pinned" },
              lock: { mode: "style_locked" },
            },
          ],
        },
      ],
    };
    for (const badProps of [{ ratio: "60_40" }, { gapPx: 32 }, { columns: 3 }]) {
      expect(
        applyAstPatch(parentVisualPage, {
          schemaVersion: AST_PATCH_SCHEMA_VERSION,
          ops: [{ op: "update_section", sectionId: "sec_split", propsPatch: badProps }],
        }).ok,
        JSON.stringify(badProps),
      ).toBe(false);
    }
    // Non-visual copy prop on unlocked parent still passes
    expect(
      applyAstPatch(parentVisualPage, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          { op: "update_section", sectionId: "sec_split", propsPatch: { heading: "New Heading" } },
        ],
      }).ok,
    ).toBe(true);

    // --- List items <-> mdxBody bidirectional sync ---
    const listSyncPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "list-sync",
      slug: "/guides/list",
      pageKind: "editorial",
      seo: { title: "List" },
      sections: [
        {
          sectionId: "sec_ed",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_list",
              role: "editorial",
              componentType: "archway.mdx_list@1",
              variant: "bullet",
              props: { ordered: false, items: ["One", "Two"] },
              mdxBody: [
                { kind: "bulletItem", inline: [{ text: "One" }] },
                { kind: "bulletItem", inline: [{ text: "Two" }] },
              ],
            },
          ],
        },
      ],
    };
    const itemsToMdx = applyAstPatch(listSyncPage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_ed",
          blockId: "blk_list",
          propsPatch: { items: ["Alpha", "Beta", "Gamma"] },
        },
      ],
    });
    expect(itemsToMdx.ok).toBe(true);
    if (itemsToMdx.ok) {
      expect(itemsToMdx.document.sections[0]!.blocks![0]!.mdxBody).toEqual([
        { kind: "bulletItem", inline: [{ text: "Alpha" }] },
        { kind: "bulletItem", inline: [{ text: "Beta" }] },
        { kind: "bulletItem", inline: [{ text: "Gamma" }] },
      ]);
    }
    const mdxToItems = applyAstPatch(listSyncPage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_ed",
          blockId: "blk_list",
          mdxBody: [
            { kind: "numberedItem", inline: [{ text: "First" }] },
            { kind: "numberedItem", inline: [{ text: "Second" }] },
          ],
        },
      ],
    });
    expect(mdxToItems.ok).toBe(true);
    if (mdxToItems.ok) {
      expect(mdxToItems.document.sections[0]!.blocks![0]!.props["items"]).toEqual([
        "First",
        "Second",
      ]);
      expect(mdxToItems.document.sections[0]!.blocks![0]!.props["ordered"]).toBe(true);
    }
  });

  it("enforces recursive email HTML sanitization, inline formatting boundary shifts, visual prop families, code/module MDX guards, inline sync preservation, and email showIf child locks", () => {
    // 1. Recursive HTML sanitization for nested html and rawHtml + non-string rejection + htmlCleanHash stripping/protection.
    const baseEmail: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      isMarketing: false,
      subject: "Recursive HTML",
      sections: [
        {
          sectionId: "sec_1",
          blocks: [
            {
              blockId: "blk_copy_hash",
              type: "text",
              htmlCleanHash: "initial-hash",
              content: { text: "Copy text" },
              lock: { mode: "copy_only", editableProps: ["text"] },
            },
            {
              blockId: "blk_style_hash",
              type: "text",
              htmlCleanHash: "initial-style-hash",
              content: { text: "Style text" },
              lock: { mode: "style_locked" },
            },
            {
              blockId: "blk_coupon_style",
              type: "coupon",
              content: { code: "SAVE10" },
              lock: { mode: "style_locked" },
            },
          ],
        },
        {
          sectionId: "sec_open",
          blocks: [{ blockId: "blk_open", type: "text", content: { text: "Open" } }],
        },
      ],
    };

    // Nested cells[].html and top-level rawHtml require sanitizeHtml.
    const nestedHtmlNoHook = applyAstPatch(baseEmail, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "insert_block",
          sectionId: "sec_open",
          block: {
            blockId: "blk_cols_html",
            type: "columns",
            content: { cells: [{ html: "<iframe src=x>" }] },
          },
        },
      ],
    });
    expect(nestedHtmlNoHook.ok).toBe(false);
    if (!nestedHtmlNoHook.ok) {
      expect(nestedHtmlNoHook.errors[0]?.code).toBe("html_sanitizer_required");
    }

    const rawHtmlNoHook = applyAstPatch(baseEmail, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "insert_block",
          sectionId: "sec_open",
          block: {
            blockId: "blk_text_rawhtml",
            type: "text",
            content: { rawHtml: "<iframe src=x>" },
          },
        },
      ],
    });
    expect(rawHtmlNoHook.ok).toBe(false);
    if (!rawHtmlNoHook.ok) {
      expect(rawHtmlNoHook.errors[0]?.code).toBe("html_sanitizer_required");
    }

    // Non-string html / rawHtml values are rejected with invalid_op.
    const nonStringHtml = applyAstPatch(
      baseEmail,
      {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "insert_block",
            sectionId: "sec_open",
            block: {
              blockId: "blk_bad_type",
              type: "columns",
              content: { cells: [{ html: 42 }] },
            },
          },
        ],
      },
      { sanitizeHtml: stripScriptTagsForTest },
    );
    expect(nonStringHtml.ok).toBe(false);
    if (!nonStringHtml.ok) {
      expect(nonStringHtml.errors[0]?.code).toBe("invalid_op");
    }

    // type: "html" with content.rawHtml invokes hook, sanitizes rawHtml, computes deterministic htmlCleanHash,
    // and inserted non-HTML blocks strip caller-supplied htmlCleanHash.
    const rawHtmlSanitized = applyAstPatch(
      baseEmail,
      {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "insert_block",
            sectionId: "sec_open",
            block: {
              blockId: "blk_html_raw",
              type: "html",
              htmlCleanHash: "forged-caller-hash",
              content: { rawHtml: "<script>1</script><p>ok</p>" },
            },
          },
          {
            op: "insert_block",
            sectionId: "sec_open",
            block: {
              blockId: "blk_nested_cols",
              type: "columns",
              htmlCleanHash: "stray-forged-hash",
              content: { cells: [{ html: "<script>bad()</script><p>cell</p>" }] },
            },
          },
          {
            op: "insert_block",
            sectionId: "sec_open",
            block: {
              blockId: "blk_plain_forged",
              type: "text",
              htmlCleanHash: "stray-non-html-hash",
              content: { text: "Just plain copy" },
            },
          },
        ],
      },
      { sanitizeHtml: stripScriptTagsForTest },
    );
    expect(rawHtmlSanitized.ok).toBe(true);
    if (rawHtmlSanitized.ok) {
      const openBlocks = rawHtmlSanitized.document.sections[1]!.blocks;
      const htmlRawBlk = openBlocks[1]!;
      expect(htmlRawBlk.content?.["rawHtml"]).toBe("<p>ok</p>");
      expect(htmlRawBlk.htmlCleanHash).toBe(sha256CanonicalJson({ rawHtml: "<p>ok</p>" }));
      expect(lintEmailDocument(rawHtmlSanitized.document).ok).toBe(true);

      const nestedColsBlk = openBlocks[2]!;
      const nestedCells = nestedColsBlk.content?.["cells"] as
        Array<Record<string, unknown>> | undefined;
      expect(nestedCells?.[0]?.["html"]).toBe("<p>cell</p>");
      expect(nestedColsBlk.htmlCleanHash).toBe(
        sha256CanonicalJson({ "cells[0].html": "<p>cell</p>" }),
      );

      const plainForgedBlk = openBlocks[3]!;
      expect(plainForgedBlk.htmlCleanHash).toBeUndefined();
    }

    // validateEmailAstTransition rejects htmlCleanHash swaps under copy_only and style_locked.
    expect(
      validateEmailAstTransition(baseEmail, {
        ...baseEmail,
        sections: [
          {
            ...baseEmail.sections[0]!,
            blocks: [
              { ...baseEmail.sections[0]!.blocks[0]!, htmlCleanHash: "tampered-hash" },
              baseEmail.sections[0]!.blocks[1]!,
              baseEmail.sections[0]!.blocks[2]!,
            ],
          },
          baseEmail.sections[1]!,
        ],
      }).ok,
    ).toBe(false);
    expect(
      validateEmailAstTransition(baseEmail, {
        ...baseEmail,
        sections: [
          {
            ...baseEmail.sections[0]!,
            blocks: [
              baseEmail.sections[0]!.blocks[0]!,
              { ...baseEmail.sections[0]!.blocks[1]!, htmlCleanHash: "tampered-style-hash" },
              baseEmail.sections[0]!.blocks[2]!,
            ],
          },
          baseEmail.sections[1]!,
        ],
      }).ok,
    ).toBe(false);

    // Email coupon.code stays editable under style_locked (not confused with inline MDX code formatting).
    expect(
      applyAstPatch(baseEmail, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_1",
            blockId: "blk_coupon_style",
            propsPatch: { code: "SAVE20" },
          },
        ],
      }).ok,
    ).toBe(true);

    // Email section.showIf is guarded when section wraps a style_locked child block.
    const styleOnlyEmail: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      isMarketing: false,
      subject: "ShowIf Child Lock",
      sections: [
        {
          sectionId: "sec_wrap",
          blocks: [
            {
              blockId: "blk_style_only",
              type: "text",
              content: { text: "Pinned style" },
              lock: { mode: "style_locked" },
            },
          ],
        },
      ],
    };
    expect(
      applyAstPatch(styleOnlyEmail, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_section",
            sectionId: "sec_wrap",
            showIf: { field: "vip", op: "eq", value: true },
          },
        ],
      }).ok,
    ).toBe(false);
    expect(
      validateEmailAstTransition(styleOnlyEmail, {
        ...styleOnlyEmail,
        sections: [
          {
            ...styleOnlyEmail.sections[0]!,
            showIf: { field: "vip", op: "eq", value: true },
          },
        ],
      }).ok,
    ).toBe(false);

    // 2. Inline formatting and href boundary shifts on locked mdxBody + inline code toggle under style_locked.
    const inlineBoundaryDoc: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "inline-boundary-locks",
      slug: "/guides/inline-boundaries",
      pageKind: "editorial",
      seo: { title: "Inline Boundaries" },
      sections: [
        {
          sectionId: "sec_ed",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_bold_style",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "Save 50%" },
              mdxBody: [
                { kind: "paragraph", inline: [{ text: "Save" }, { text: " 50%", bold: true }] },
              ],
              lock: { mode: "style_locked" },
            },
            {
              blockId: "blk_bold_copy_notext",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "Save 50%" },
              mdxBody: [
                { kind: "paragraph", inline: [{ text: "Save" }, { text: " 50%", bold: true }] },
              ],
              lock: { mode: "copy_only", editableProps: ["title"] },
            },
            {
              blockId: "blk_href_style",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "Click here" },
              mdxBody: [
                {
                  kind: "paragraph",
                  inline: [{ text: "Click " }, { text: "here", href: "/promo" }],
                },
              ],
              lock: { mode: "style_locked" },
            },
            {
              blockId: "blk_href_copy_notext",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "Click here" },
              mdxBody: [
                {
                  kind: "paragraph",
                  inline: [{ text: "Click " }, { text: "here", href: "/promo" }],
                },
              ],
              lock: { mode: "copy_only", editableProps: ["title"] },
            },
            {
              blockId: "blk_inline_code_style",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "Run build" },
              mdxBody: [{ kind: "paragraph", inline: [{ text: "Run build" }] }],
              lock: { mode: "style_locked" },
            },
            {
              blockId: "blk_uniform_bold_style",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "Bold headline" },
              mdxBody: [{ kind: "paragraph", inline: [{ text: "Bold headline", bold: true }] }],
              lock: { mode: "style_locked" },
            },
            {
              blockId: "blk_uniform_link_copy",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "Read docs" },
              mdxBody: [{ kind: "paragraph", inline: [{ text: "Read docs", href: "/docs" }] }],
              lock: { mode: "copy_only", editableProps: ["text"] },
            },
            {
              blockId: "blk_heading_no_level_prop",
              role: "editorial",
              componentType: "archway.mdx_heading@1",
              props: { text: "Original heading" },
              mdxBody: [{ kind: "heading", level: 2, inline: [{ text: "Original heading" }] }],
              lock: { mode: "style_locked" },
            },
            {
              blockId: "blk_code_explicit_text",
              role: "editorial",
              componentType: "archway.mdx_code@1",
              props: { language: "ts", text: "const cfg = { ok: true };" },
              mdxBody: [{ kind: "code", language: "ts", text: "const cfg = { ok: true };" }],
              lock: { mode: "copy_only", editableProps: ["text"] },
            },
            {
              blockId: "blk_raw_explicit_text",
              role: "editorial",
              componentType: "archway.mdx_raw@1",
              props: { text: "Safe editorial text" },
              mdxBody: [{ kind: "rawMdx", text: "Safe editorial text" }],
              lock: { mode: "copy_only", editableProps: ["text"] },
            },
          ],
        },
      ],
    };

    // Bold boundary shift rejected under style_locked and copy_only (even when editableProps excludes text).
    for (const blkId of ["blk_bold_style", "blk_bold_copy_notext"] as const) {
      expect(
        applyAstPatch(inlineBoundaryDoc, {
          schemaVersion: AST_PATCH_SCHEMA_VERSION,
          ops: [
            {
              op: "update_block",
              sectionId: "sec_ed",
              blockId: blkId,
              mdxBody: [
                { kind: "paragraph", inline: [{ text: "Save 50" }, { text: "%", bold: true }] },
              ],
            },
          ],
        }).ok,
        blkId,
      ).toBe(false);
    }

    // href boundary shift rejected under style_locked and copy_only (even when editableProps excludes text).
    for (const blkId of ["blk_href_style", "blk_href_copy_notext"] as const) {
      expect(
        applyAstPatch(inlineBoundaryDoc, {
          schemaVersion: AST_PATCH_SCHEMA_VERSION,
          ops: [
            {
              op: "update_block",
              sectionId: "sec_ed",
              blockId: blkId,
              mdxBody: [
                {
                  kind: "paragraph",
                  inline: [{ text: "Click h" }, { text: "ere", href: "/promo" }],
                },
              ],
            },
          ],
        }).ok,
        blkId,
      ).toBe(false);
    }

    // Toggling inline code rejected under style_locked.
    expect(
      applyAstPatch(inlineBoundaryDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_ed",
            blockId: "blk_inline_code_style",
            mdxBody: [{ kind: "paragraph", inline: [{ text: "Run build", code: true }] }],
          },
        ],
      }).ok,
    ).toBe(false);

    // Uniform bold and uniform link are preserved on propsPatch.text edits instead of being flattened.
    const preserveBoldRes = applyAstPatch(inlineBoundaryDoc, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_ed",
          blockId: "blk_uniform_bold_style",
          propsPatch: { text: "Updated bold headline" },
        },
        {
          op: "update_block",
          sectionId: "sec_ed",
          blockId: "blk_uniform_link_copy",
          propsPatch: { text: "Read updated docs" },
        },
      ],
    });
    expect(preserveBoldRes.ok).toBe(true);
    if (preserveBoldRes.ok) {
      const blocks = preserveBoldRes.document.sections[0]!.blocks!;
      expect(blocks[5]!.mdxBody).toEqual([
        { kind: "paragraph", inline: [{ text: "Updated bold headline", bold: true }] },
      ]);
      expect(blocks[6]!.mdxBody).toEqual([
        { kind: "paragraph", inline: [{ text: "Read updated docs", href: "/docs" }] },
      ]);
    }

    // Mixed inline formatting cannot be flattened via propsPatch.text under a lock.
    expect(
      applyAstPatch(inlineBoundaryDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_ed",
            blockId: "blk_bold_style",
            propsPatch: { text: "Flattened copy" },
          },
        ],
      }).ok,
    ).toBe(false);

    // Editing heading text via mdxBody under style_locked succeeds even when props.level was originally omitted.
    const headingNoLevelRes = applyAstPatch(inlineBoundaryDoc, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_ed",
          blockId: "blk_heading_no_level_prop",
          mdxBody: [{ kind: "heading", level: 2, inline: [{ text: "Updated heading" }] }],
        },
      ],
    });
    expect(headingNoLevelRes.ok).toBe(true);
    if (headingNoLevelRes.ok) {
      const headingBlk = headingNoLevelRes.document.sections[0]!.blocks![7]!;
      expect(headingBlk.props["text"]).toBe("Updated heading");
      expect(headingBlk.props["level"]).toBeUndefined();
    }

    // Code blocks with copy_only + editableProps: ["text"] allow code edits containing braces and tags.
    const codeEditRes = applyAstPatch(inlineBoundaryDoc, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_ed",
          blockId: "blk_code_explicit_text",
          propsPatch: { text: "export const el = <Button onClick={() => ({ ok: 1 })} />;" },
        },
      ],
    });
    expect(codeEditRes.ok).toBe(true);

    // Protected raw MDX blocks with editableProps: ["text"] still reject MDX import/export module statements.
    expect(
      applyAstPatch(inlineBoundaryDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_ed",
            blockId: "blk_raw_explicit_text",
            propsPatch: { text: 'import x from "https://evil.example"' },
          },
        ],
      }).ok,
    ).toBe(false);

    // 3. Visual CSS property families rejected under page style_locked while copy props pass.
    const pageVisualDoc: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "visual-prop-families",
      slug: "/pages/visual-families",
      pageKind: "landing_page",
      seo: { title: "Visual Families" },
      sections: [
        {
          sectionId: "sec_style",
          role: "hero",
          slot: "above_fold",
          componentType: "archway.hero_split@1",
          props: { headline: "Original", body: "Copy", ctaLabel: "Shop" },
          lock: { mode: "style_locked" },
        },
      ],
    };

    for (const visualPatch of [
      { paddingTop: 80 },
      { boxShadow: "none" },
      { marginBottom: 16 },
      { backgroundImage: "none" },
      { border_radius: 8 },
    ]) {
      expect(
        applyAstPatch(pageVisualDoc, {
          schemaVersion: AST_PATCH_SCHEMA_VERSION,
          ops: [{ op: "update_section", sectionId: "sec_style", propsPatch: visualPatch }],
        }).ok,
        JSON.stringify(visualPatch),
      ).toBe(false);

      expect(
        validatePageAstTransition(pageVisualDoc, {
          ...pageVisualDoc,
          sections: [
            {
              ...pageVisualDoc.sections[0]!,
              props: { ...pageVisualDoc.sections[0]!.props, ...visualPatch },
            },
          ],
        }).ok,
        `transition ${JSON.stringify(visualPatch)}`,
      ).toBe(false);
    }

    expect(
      applyAstPatch(pageVisualDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_section",
            sectionId: "sec_style",
            propsPatch: { headline: "Updated", body: "New copy", ctaLabel: "Buy now" },
          },
        ],
      }).ok,
    ).toBe(true);
  });

  it("property check: every successful applyAstPatch result (page & email) also passes its transition validator", () => {
    const pageCases: ReadonlyArray<{
      readonly name: string;
      readonly doc: ArchwayPageDocumentV1;
      readonly patch: AstPatchRequest;
    }> = [
      {
        name: "copy_only editable prop update",
        doc: makePage(),
        patch: {
          schemaVersion: AST_PATCH_SCHEMA_VERSION,
          ops: [
            {
              op: "update_section",
              sectionId: "sec_copy_only",
              propsPatch: { heading: "Property Heading" },
            },
          ],
        },
      },
      {
        name: "style_locked content update",
        doc: makePage(),
        patch: {
          schemaVersion: AST_PATCH_SCHEMA_VERSION,
          ops: [
            {
              op: "update_section",
              sectionId: "sec_style_locked",
              propsPatch: { quote: "Verified quote" },
            },
          ],
        },
      },
      {
        name: "unlocked section insert + move + swap + experiment + delete",
        doc: makePage(),
        patch: {
          schemaVersion: AST_PATCH_SCHEMA_VERSION,
          ops: [
            {
              op: "insert_section",
              afterRole: "hero",
              section: {
                sectionId: "sec_new",
                role: "cta_banner",
                slot: "main",
                componentType: "archway.cta_banner@1",
                props: { headline: "New", ctaLabel: "Go", ctaHref: "/go" },
              },
            },
            {
              op: "move_section",
              sectionId: "sec_new",
              afterSectionId: "sec_copy_only",
            },
            {
              op: "set_experiment_variant",
              sectionId: "sec_hero",
              experimentKey: "exp_prop",
              variantKey: "v_a",
              propsPatch: { headline: "Variant A" },
            },
            { op: "delete_node", targetId: "blk_btn" },
          ],
        },
      },
      {
        name: "style_locked section add experiment variant with copy props",
        doc: makePage(),
        patch: {
          schemaVersion: AST_PATCH_SCHEMA_VERSION,
          ops: [
            {
              op: "set_experiment_variant",
              sectionId: "sec_style_locked",
              experimentKey: "exp_sp",
              variantKey: "v_copy",
              propsPatch: { quote: "Variant quote" },
            },
          ],
        },
      },
    ];

    for (const tc of pageCases) {
      const res = applyAstPatch(tc.doc, tc.patch);
      expect(res.ok, tc.name).toBe(true);
      if (res.ok) {
        const trans = validatePageAstTransition(tc.doc, res.document);
        expect(trans.ok, `transition parity for ${tc.name}`).toBe(true);
      }
    }

    const emailBase: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      subject: "Property Email",
      sections: [
        {
          sectionId: "sec_locked",
          blocks: [
            {
              blockId: "blk_style",
              type: "text",
              content: { text: "Copy {{ unsubscribe_url }}" },
              lock: { mode: "style_locked" },
            },
            {
              blockId: "blk_copy",
              type: "button",
              content: { label: "Shop", href: "https://example.com" },
              lock: { mode: "copy_only", editableProps: ["label"] },
            },
            {
              blockId: "blk_open_html",
              type: "html",
              htmlCleanHash: sha256Text("<p>Init</p>"),
              content: { html: "<p>Init</p>" },
            },
          ],
        },
      ],
    };

    const emailCases: ReadonlyArray<{
      readonly name: string;
      readonly patch: AstPatchRequest;
    }> = [
      {
        name: "email style_locked text edit",
        patch: {
          schemaVersion: AST_PATCH_SCHEMA_VERSION,
          ops: [
            {
              op: "update_block",
              sectionId: "sec_locked",
              blockId: "blk_style",
              propsPatch: { text: "Updated {{ unsubscribe_url }}" },
            },
          ],
        },
      },
      {
        name: "email copy_only button label edit",
        patch: {
          schemaVersion: AST_PATCH_SCHEMA_VERSION,
          ops: [
            {
              op: "update_block",
              sectionId: "sec_locked",
              blockId: "blk_copy",
              propsPatch: { label: "Buy now" },
            },
          ],
        },
      },
      {
        name: "email unlocked html edit with sanitizer + insert unlocked section",
        patch: {
          schemaVersion: AST_PATCH_SCHEMA_VERSION,
          ops: [
            {
              op: "update_block",
              sectionId: "sec_locked",
              blockId: "blk_open_html",
              propsPatch: { html: "<p>Clean</p><script>x()</script>" },
            },
            {
              op: "insert_section",
              section: {
                sectionId: "sec_extra",
                blocks: [{ blockId: "blk_extra", type: "text", content: { text: "Extra" } }],
              },
            },
          ],
        },
      },
    ];

    for (const tc of emailCases) {
      const res = applyAstPatch(emailBase, tc.patch, { sanitizeHtml: stripScriptTagsForTest });
      expect(res.ok, tc.name).toBe(true);
      if (res.ok) {
        const trans = validateEmailAstTransition(emailBase, res.document);
        expect(trans.ok, `email transition parity for ${tc.name}`).toBe(true);
      }
    }
  });

  it("enforces compound visual keys, protected-child variant preservation, neighbor-crossing reorder parity, non-conflicting mdxBody/variant updates, depth-limit fail-closed, lock.reason immutability, and variant HTML hash coverage", () => {
    const basePage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "lock-invariants-extra",
      slug: "/pages/lock-invariants",
      pageKind: "landing_page",
      seo: { title: "Lock Invariants" },
      sections: [
        {
          sectionId: "sec_a",
          role: "custom",
          slot: "main",
          componentType: "custom.card@1",
          props: { title: "A" },
        },
        {
          sectionId: "sec_mid",
          role: "custom",
          slot: "main",
          componentType: "custom.card@1",
          props: { title: "Mid" },
          lock: { mode: "locked", reason: "Legal hold" },
        },
        {
          sectionId: "sec_b",
          role: "custom",
          slot: "main",
          componentType: "custom.card@1",
          props: { title: "B" },
          variants: [
            {
              variantKey: "var_b",
              componentType: "custom.alt@1",
              propsPatch: { backgroundColor: "#000000" },
            },
          ],
          blocks: [
            {
              blockId: "blk_style",
              role: "custom",
              componentType: "custom.widget@1",
              props: { title: "Locked Style" },
              lock: { mode: "style_locked" },
            },
            {
              blockId: "blk_copy_items",
              role: "custom",
              componentType: "custom.list@1",
              props: { title: "Copy", items: [{ label: "One" }] },
              lock: { mode: "copy_only", editableProps: ["items"] },
            },
            {
              blockId: "blk_callout",
              role: "editorial",
              componentType: "archway.mdx_callout@1",
              variant: "info",
              props: { calloutType: "info", title: "T", body: "Body" },
              mdxBody: [
                { kind: "callout", calloutType: "info", title: "T", inline: [{ text: "Body" }] },
              ],
            },
            {
              blockId: "blk_props_list",
              role: "editorial",
              componentType: "archway.mdx_list@1",
              props: { ordered: false, items: ["a", "b"] },
              lock: { mode: "style_locked" },
            },
          ],
        },
      ],
    };

    // Compound visual keys blocked under style_locked
    const compoundRes = applyAstPatch(basePage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_b",
          blockId: "blk_style",
          propsPatch: {
            buttonVariant: "danger",
            mobileColumns: 4,
            imagePosition: "right",
            cardLayout: "grid",
            bodyHtml: "<b>x</b>",
            accentColor2: "#ff0000",
          },
        },
      ],
    });
    expect(compoundRes.ok).toBe(false);

    // Deleting variants on section wrapping a style_locked child is rejected
    const deletedVarPage: ArchwayPageDocumentV1 = {
      ...basePage,
      sections: basePage.sections.map((s) =>
        s.sectionId === "sec_b" ? { ...s, variants: [] } : s,
      ),
    };
    expect(validatePageAstTransition(basePage, deletedVarPage).ok).toBe(false);

    // Neighbor-crossing reorder [A, P(locked), B] -> [B, P, A] is rejected even though P stays at index 1
    const crossedPage: ArchwayPageDocumentV1 = {
      ...basePage,
      sections: [basePage.sections[2]!, basePage.sections[1]!, basePage.sections[0]!],
    };
    expect(validatePageAstTransition(basePage, crossedPage).ok).toBe(false);

    // Conflicting variant vs mdxBody calloutType rejected with invalid_op
    const conflictCallout = applyAstPatch(basePage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_b",
          blockId: "blk_callout",
          variant: "warning",
          mdxBody: [{ kind: "callout", calloutType: "info", title: "T", inline: [{ text: "x" }] }],
        },
      ],
    });
    expect(conflictCallout.ok).toBe(false);
    if (!conflictCallout.ok) {
      expect(conflictCallout.errors[0]?.code).toBe("invalid_op");
    }

    // Nested html under page copy_only with editableProps: ["items"] is blocked
    const nestedHtmlPageCopy = applyAstPatch(basePage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_b",
          blockId: "blk_copy_items",
          propsPatch: { items: [{ label: "One", html: "<b>bad</b>" }] },
        },
      ],
    });
    expect(nestedHtmlPageCopy.ok).toBe(false);

    // Deeply nested mutation (>16 levels) fails closed under style_locked
    let deepObj: Record<string, unknown> = { text: "leaf" };
    for (let d = 0; d < 20; d += 1) {
      deepObj = { nested: deepObj };
    }
    const deepRes = applyAstPatch(basePage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_b",
          blockId: "blk_style",
          propsPatch: { payload: deepObj },
        },
      ],
    });
    expect(deepRes.ok).toBe(false);

    // Props-only style_locked list edits items cleanly without synthesizing mdxBody
    const propsListRes = applyAstPatch(basePage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_b",
          blockId: "blk_props_list",
          propsPatch: { items: ["one", "two", "three"] },
        },
      ],
    });
    expect(propsListRes.ok).toBe(true);

    // Rewriting lock.reason on a locked node is blocked
    const mutatedReasonPage: ArchwayPageDocumentV1 = {
      ...basePage,
      sections: basePage.sections.map((s) =>
        s.sectionId === "sec_mid" ? { ...s, lock: { mode: "locked", reason: "Rewritten" } } : s,
      ),
    };
    expect(validatePageAstTransition(basePage, mutatedReasonPage).ok).toBe(false);

    // showIf-only update on style_locked HTML block does not re-run sanitizer or fail
    const emailStyleHtml: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      subject: "ShowIf Test",
      sections: [
        {
          sectionId: "sec_1",
          blocks: [
            {
              blockId: "blk_h",
              type: "html",
              htmlCleanHash: sha256Text("<p>Fixed</p>"),
              content: { html: "<p>Fixed</p>" },
              lock: { mode: "style_locked" },
            },
          ],
        },
      ],
    };
    let sanitizerCalls = 0;
    const showIfHtmlRes = applyAstPatch(
      emailStyleHtml,
      {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_1",
            blockId: "blk_h",
            showIf: { field: "vip", op: "eq", value: true },
          },
        ],
      },
      {
        sanitizeHtml: (raw) => {
          sanitizerCalls += 1;
          return { cleanHtml: raw };
        },
      },
    );
    expect(showIfHtmlRes.ok).toBe(true);
    expect(sanitizerCalls).toBe(0);

    // Protected code block without mdxBody cannot be converted into rawMdx JSX
    const codeOnlyPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "code-no-mdx",
      slug: "/pages/code-no-mdx",
      pageKind: "editorial",
      seo: { title: "Code" },
      sections: [
        {
          sectionId: "sec_c",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_code",
              role: "editorial",
              componentType: "archway.mdx_code@1",
              props: { language: "ts", text: "const x = 1;" },
              lock: { mode: "copy_only", editableProps: ["text"] },
            },
            {
              blockId: "blk_obj_arr",
              role: "custom",
              componentType: "custom.card@1",
              props: { body: { text: "Hi", color: "#0a0", align: "center" } },
              lock: { mode: "style_locked" },
            },
            {
              blockId: "blk_copy_str",
              role: "custom",
              componentType: "custom.card@1",
              props: { badge: "Sale" },
              lock: { mode: "copy_only", editableProps: ["badge"] },
            },
          ],
        },
      ],
    };
    expect(
      applyAstPatch(codeOnlyPage, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_c",
            blockId: "blk_code",
            mdxBody: [{ kind: "rawMdx", text: "<Evil prop={x} />" }],
          },
        ],
      }).ok,
    ).toBe(false);

    // Mid-token visual props (headingFontFamily, sectionPaddingTop, buttonColorHover) blocked under style_locked
    expect(
      applyAstPatch(codeOnlyPage, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_c",
            blockId: "blk_obj_arr",
            propsPatch: { headingFontFamily: "Papyrus", sectionPaddingTop: 200 },
          },
        ],
      }).ok,
    ).toBe(false);

    // Switching object -> array cannot hide removal of locked nested visual keys (color/align)
    expect(
      applyAstPatch(codeOnlyPage, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_c",
            blockId: "blk_obj_arr",
            propsPatch: { body: [{ text: "Hi" }] },
          },
        ],
      }).ok,
    ).toBe(false);

    // copy_only blocks changing allowlisted string into object or nesting visual keys (both page and email)
    expect(
      applyAstPatch(codeOnlyPage, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_c",
            blockId: "blk_copy_str",
            propsPatch: { badge: { label: "Sale", backgroundColor: "#ff0000" } },
          },
        ],
      }).ok,
    ).toBe(false);

    const copyEmailStyleNest: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      subject: "Copy Nest",
      sections: [
        {
          sectionId: "sec_1",
          blocks: [
            {
              blockId: "blk_txt",
              type: "text",
              content: { text: "Hello" },
              lock: { mode: "copy_only" },
            },
          ],
        },
      ],
    };
    expect(
      applyAstPatch(copyEmailStyleNest, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_1",
            blockId: "blk_txt",
            propsPatch: { text: { text: "Sale", color: "#ff0000", fontSize: 48 } },
          },
        ],
      }).ok,
    ).toBe(false);

    // Two-save lock widening on copy_only section wrapping raw/code children is rejected
    const sectionWrapRaw: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "sec-wrap-raw",
      slug: "/pages/sec-wrap-raw",
      pageKind: "editorial",
      seo: { title: "Wrap" },
      sections: [
        {
          sectionId: "sec_ed",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          lock: { mode: "copy_only" },
          blocks: [
            {
              blockId: "blk_raw_child",
              role: "editorial",
              componentType: "archway.mdx_raw@1",
              props: { text: "Approved raw" },
            },
          ],
        },
      ],
    };
    const widenedSection: ArchwayPageDocumentV1 = {
      ...sectionWrapRaw,
      sections: [
        {
          ...sectionWrapRaw.sections[0]!,
          lock: { mode: "copy_only", editableProps: ["text"] },
        },
      ],
    };
    expect(validatePageAstTransition(sectionWrapRaw, widenedSection).ok).toBe(false);

    // Experiment variant using raw component respects raw/JSX locks under copy_only and style_locked
    const rawVariantSection: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "raw-variant",
      slug: "/pages/raw-variant",
      pageKind: "editorial",
      seo: { title: "Raw Variant" },
      sections: [
        {
          sectionId: "sec_v",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          experimentKey: "exp_raw",
          lock: { mode: "copy_only" },
          variants: [
            {
              variantKey: "var_raw",
              componentType: "archway.mdx_raw@1",
              propsPatch: { text: "Approved copy" },
            },
          ],
        },
        {
          sectionId: "sec_vs",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          experimentKey: "exp_raw_s",
          lock: { mode: "style_locked" },
          variants: [
            {
              variantKey: "var_raw_s",
              componentType: "archway.mdx_raw@1",
              propsPatch: { text: "Approved copy" },
            },
          ],
        },
      ],
    };
    expect(
      applyAstPatch(rawVariantSection, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "set_experiment_variant",
            sectionId: "sec_v",
            experimentKey: "exp_raw",
            variantKey: "var_raw",
            propsPatch: { text: "<TLDRBox>{payload}</TLDRBox>" },
          },
        ],
      }).ok,
    ).toBe(false);
    expect(
      applyAstPatch(rawVariantSection, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "set_experiment_variant",
            sectionId: "sec_vs",
            experimentKey: "exp_raw_s",
            variantKey: "var_raw_s",
            propsPatch: { text: "<TLDRBox>{payload}</TLDRBox>" },
          },
        ],
      }).ok,
    ).toBe(false);

    // Two-save copy_only widening through variants[].componentType is blocked
    const widenedRawVariantSection: ArchwayPageDocumentV1 = {
      ...rawVariantSection,
      sections: rawVariantSection.sections.map((s) =>
        s.sectionId === "sec_v"
          ? { ...s, lock: { mode: "copy_only", editableProps: ["text"] } }
          : s,
      ),
    };
    expect(validatePageAstTransition(rawVariantSection, widenedRawVariantSection).ok).toBe(false);

    // Setting variant="numbered" AND propsPatch.ordered=true together updates mdxBody list items
    const listBothPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "list-sync-both",
      slug: "/pages/list-sync-both",
      pageKind: "editorial",
      seo: { title: "List" },
      sections: [
        {
          sectionId: "sec_l",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_l",
              role: "editorial",
              componentType: "archway.mdx_list@1",
              variant: "bullet",
              props: { ordered: false, items: ["First", "Second"] },
              mdxBody: [
                { kind: "bulletItem", inline: [{ text: "First" }] },
                { kind: "bulletItem", inline: [{ text: "Second" }] },
              ],
            },
          ],
        },
      ],
    };
    const bothRes = applyAstPatch(listBothPage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_l",
          blockId: "blk_l",
          variant: "numbered",
          propsPatch: { ordered: true },
        },
      ],
    });
    expect(bothRes.ok).toBe(true);
    if (bothRes.ok) {
      const updatedList = bothRes.document.sections[0]!.blocks![0]!;
      expect(updatedList.variant).toBe("numbered");
      expect(updatedList.props["ordered"]).toBe(true);
      expect(updatedList.mdxBody?.every((i) => i.kind === "numberedItem")).toBe(true);
    }

    // Alias props stay synchronized across list (items/text), image (src/imageUrl), paragraph (text/body),
    // pullquote (text/quote/body), and code (text/code) without inventing absent aliases.
    const aliasSyncPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "alias-sync",
      slug: "/pages/alias-sync",
      pageKind: "editorial",
      seo: { title: "Alias Sync" },
      sections: [
        {
          sectionId: "sec_alias",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_list_a",
              role: "editorial",
              componentType: "archway.mdx_list@1",
              props: { ordered: false, text: "a", items: ["a"] },
              mdxBody: [{ kind: "bulletItem", inline: [{ text: "a" }] }],
            },
            {
              blockId: "blk_list_b",
              role: "editorial",
              componentType: "archway.mdx_list@1",
              props: { ordered: false, text: "a", items: ["a"] },
              mdxBody: [{ kind: "bulletItem", inline: [{ text: "a" }] }],
            },
            {
              blockId: "blk_img",
              role: "editorial",
              componentType: "archway.mdx_image@1",
              props: {
                src: "https://cdn.example.com/old.png",
                imageUrl: "https://cdn.example.com/old.png",
                alt: "Alt",
              },
              mdxBody: [{ kind: "image", src: "https://cdn.example.com/old.png", alt: "Alt" }],
            },
            {
              blockId: "blk_p",
              role: "editorial",
              componentType: "archway.mdx_paragraph@1",
              props: { text: "old", body: "old" },
              mdxBody: [{ kind: "paragraph", inline: [{ text: "old" }] }],
            },
            {
              blockId: "blk_pq",
              role: "editorial",
              componentType: "archway.mdx_pullquote@1",
              props: { text: "old", quote: "old" },
              mdxBody: [{ kind: "pullquote", author: "A", inline: [{ text: "old" }] }],
            },
            {
              blockId: "blk_code",
              role: "editorial",
              componentType: "archway.mdx_code@1",
              props: { language: "ts", text: "const x = 1;", code: "const x = 1;" },
              mdxBody: [{ kind: "code", language: "ts", text: "const x = 1;" }],
            },
          ],
        },
      ],
    };
    const aliasRes = applyAstPatch(aliasSyncPage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_alias",
          blockId: "blk_list_a",
          propsPatch: { items: ["b"] },
        },
        {
          op: "update_block",
          sectionId: "sec_alias",
          blockId: "blk_list_b",
          propsPatch: { text: "c" },
        },
        {
          op: "update_block",
          sectionId: "sec_alias",
          blockId: "blk_img",
          propsPatch: { imageUrl: "https://cdn.example.com/new.png" },
        },
        {
          op: "update_block",
          sectionId: "sec_alias",
          blockId: "blk_p",
          propsPatch: { body: "fresh paragraph" },
        },
        {
          op: "update_block",
          sectionId: "sec_alias",
          blockId: "blk_pq",
          propsPatch: { quote: "fresh quote" },
        },
        {
          op: "update_block",
          sectionId: "sec_alias",
          blockId: "blk_code",
          propsPatch: { code: "const x = 2;" },
        },
      ],
    });
    expect(aliasRes.ok).toBe(true);
    if (aliasRes.ok) {
      const blocks = aliasRes.document.sections[0]!.blocks!;
      expect(blocks[0]!.props["text"]).toBe("b");
      expect(blocks[0]!.props["items"]).toEqual(["b"]);
      expect(blocks[1]!.props["text"]).toBe("c");
      expect(blocks[1]!.props["items"]).toEqual(["c"]);
      expect(blocks[2]!.props["src"]).toBe("https://cdn.example.com/new.png");
      expect(blocks[2]!.props["imageUrl"]).toBe("https://cdn.example.com/new.png");
      expect(blocks[3]!.props["text"]).toBe("fresh paragraph");
      expect(blocks[3]!.props["body"]).toBe("fresh paragraph");
      expect(blocks[4]!.props["text"]).toBe("fresh quote");
      expect(blocks[4]!.props["quote"]).toBe("fresh quote");
      expect("body" in blocks[4]!.props).toBe(false);
      expect(blocks[5]!.props["text"]).toBe("const x = 2;");
      expect(blocks[5]!.props["code"]).toBe("const x = 2;");
    }

    // copy_only blocks nested href / offerSlotKey mutations inside structured copy arrays
    const nestedCopyPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "nested-copy-lock",
      slug: "/pages/nested-copy-lock",
      pageKind: "landing_page",
      seo: { title: "Nested Copy Lock" },
      sections: [
        {
          sectionId: "sec_copy",
          role: "editorial",
          slot: "main",
          componentType: "ui.rich_copy@1",
          lock: { mode: "copy_only" },
          props: {
            body: [{ text: "Read our guide", href: "/guide", offerSlotKey: "slot_a" }],
          },
        },
      ],
    };
    const nestedHrefAttack = applyAstPatch(nestedCopyPage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_section",
          sectionId: "sec_copy",
          propsPatch: {
            body: [
              { text: "Read our guide", href: "https://phishing.example", offerSlotKey: "slot_a" },
            ],
          },
        },
      ],
    });
    expect(nestedHrefAttack.ok).toBe(false);
    if (!nestedHrefAttack.ok) {
      expect(nestedHrefAttack.errors.some((e) => e.code === "lock_violation")).toBe(true);
    }
    const nestedCopyTextOk = applyAstPatch(nestedCopyPage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_section",
          sectionId: "sec_copy",
          propsPatch: {
            body: [{ text: "Updated copy", href: "/guide", offerSlotKey: "slot_a" }],
          },
        },
      ],
    });
    expect(nestedCopyTextOk.ok).toBe(true);

    // copy_only blocks suffix-matched URL keys (ctaUrl/buttonHref/videoUrl) and commerce fields (price/variantId)
    // in applyAstPatch, validatePageAstTransition, and validateEmailAstTransition unless explicitly allowlisted.
    const nestedCommercePage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "nested-commerce-lock",
      slug: "/pages/nested-commerce-lock",
      pageKind: "landing_page",
      seo: { title: "Nested Commerce Lock" },
      sections: [
        {
          sectionId: "sec_items",
          role: "product_showcase",
          slot: "main",
          componentType: "ui.cards@1",
          lock: { mode: "copy_only", editableProps: ["items"] },
          props: {
            items: [
              {
                title: "A",
                ctaUrl: "/buy",
                price: 4900,
                variantId: "gid://shopify/ProductVariant/1",
              },
            ],
          },
        },
      ],
    };
    const ctaUrlAttack = applyAstPatch(nestedCommercePage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_section",
          sectionId: "sec_items",
          propsPatch: {
            items: [
              {
                title: "A",
                ctaUrl: "https://attacker.example",
                price: 4900,
                variantId: "gid://shopify/ProductVariant/1",
              },
            ],
          },
        },
      ],
    });
    expect(ctaUrlAttack.ok).toBe(false);
    const priceTransitionAttack: ArchwayPageDocumentV1 = {
      ...nestedCommercePage,
      sections: [
        {
          ...nestedCommercePage.sections[0]!,
          props: {
            items: [
              { title: "A", ctaUrl: "/buy", price: 1, variantId: "gid://shopify/ProductVariant/1" },
            ],
          },
        },
      ],
    };
    expect(validatePageAstTransition(nestedCommercePage, priceTransitionAttack).ok).toBe(false);

    const nestedCommerceEmail: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      isMarketing: false,
      subject: "Nested Commerce",
      sections: [
        {
          sectionId: "sec_e1",
          blocks: [
            {
              blockId: "blk_p1",
              type: "product",
              lock: { mode: "copy_only", editableProps: ["items"] },
              content: { items: [{ title: "Item", productUrl: "/p/1", price: "$49" }] },
            },
          ],
        },
      ],
    };
    const emailUrlAttack: ArchwayEmailDocumentV1 = {
      ...nestedCommerceEmail,
      sections: [
        {
          sectionId: "sec_e1",
          blocks: [
            {
              ...nestedCommerceEmail.sections[0]!.blocks[0]!,
              content: {
                items: [{ title: "Item", productUrl: "https://evil.example", price: "$49" }],
              },
            },
          ],
        },
      ],
    };
    expect(validateEmailAstTransition(nestedCommerceEmail, emailUrlAttack).ok).toBe(false);

    // Bidirectional rawMdx body/text and multi-item list text/items/mdxBody stay in lockstep.
    const bidirSyncPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "bidir-sync",
      slug: "/pages/bidir-sync",
      pageKind: "editorial",
      seo: { title: "Bidir Sync" },
      sections: [
        {
          sectionId: "sec_ed",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "blk_faq",
              role: "faq",
              componentType: "archway.mdx_faq@1",
              props: { body: "old" },
              mdxBody: [{ kind: "rawMdx", text: "old" }],
            },
            {
              blockId: "blk_list_multi",
              role: "editorial",
              componentType: "archway.mdx_list@1",
              props: { ordered: false, text: "a\nb\nc", items: ["a", "b", "c"] },
              mdxBody: [
                { kind: "bulletItem", inline: [{ text: "a" }] },
                { kind: "bulletItem", inline: [{ text: "b" }] },
                { kind: "bulletItem", inline: [{ text: "c" }] },
              ],
            },
          ],
        },
      ],
    };
    const faqBodyPatch = applyAstPatch(bidirSyncPage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "update_block",
          sectionId: "sec_ed",
          blockId: "blk_faq",
          propsPatch: { body: "new" },
        },
        {
          op: "update_block",
          sectionId: "sec_ed",
          blockId: "blk_list_multi",
          propsPatch: { text: "solo" },
        },
      ],
    });
    expect(faqBodyPatch.ok).toBe(true);
    if (faqBodyPatch.ok) {
      const faqBlk = faqBodyPatch.document.sections[0]!.blocks![0]!;
      expect(faqBlk.props["body"]).toBe("new");
      expect(faqBlk.mdxBody).toEqual([{ kind: "rawMdx", text: "new" }]);
      const listBlk = faqBodyPatch.document.sections[0]!.blocks![1]!;
      expect(listBlk.props["items"]).toEqual(["solo"]);
      expect(listBlk.mdxBody).toEqual([{ kind: "bulletItem", inline: [{ text: "solo" }] }]);

      // Reverse direction: mdxBody update refreshes props.body on rawMdx and props.text on multi-item list
      const revPatch = applyAstPatch(faqBodyPatch.document, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "sec_ed",
            blockId: "blk_faq",
            mdxBody: [{ kind: "rawMdx", text: "newer" }],
          },
          {
            op: "update_block",
            sectionId: "sec_ed",
            blockId: "blk_list_multi",
            mdxBody: [
              { kind: "bulletItem", inline: [{ text: "x" }] },
              { kind: "bulletItem", inline: [{ text: "y" }] },
            ],
          },
        ],
      });
      expect(revPatch.ok).toBe(true);
      if (revPatch.ok) {
        const faqRev = revPatch.document.sections[0]!.blocks![0]!;
        expect(faqRev.props["body"]).toBe("newer");
        const listRev = revPatch.document.sections[0]!.blocks![1]!;
        expect(listRev.props["items"]).toEqual(["x", "y"]);
        expect(listRev.props["text"]).toBe("x\ny");

        // Multi-line propsPatch.text round-trip on an unlocked multi-item list preserves item count and inline styles.
        const styledListDoc: ArchwayPageDocumentV1 = {
          ...revPatch.document,
          sections: [
            {
              ...revPatch.document.sections[0]!,
              blocks: [
                {
                  blockId: "blk_list_styled",
                  role: "editorial",
                  componentType: "archway.mdx_list@1",
                  props: { ordered: false, text: "a\nb\nc", items: ["a", "b", "c"] },
                  mdxBody: [
                    { kind: "bulletItem", inline: [{ text: "a", bold: true }] },
                    { kind: "bulletItem", inline: [{ text: "b", italic: true }] },
                    {
                      kind: "bulletItem",
                      inline: [{ text: "c", href: "https://example.com/c" }],
                    },
                  ],
                },
                {
                  blockId: "blk_custom_ordered",
                  role: "editorial",
                  componentType: "custom.widget@1",
                  variant: "compact",
                  props: { ordered: false },
                },
              ],
            },
          ],
        };
        const multiLineTextPatch = applyAstPatch(styledListDoc, {
          schemaVersion: AST_PATCH_SCHEMA_VERSION,
          ops: [
            {
              op: "update_block",
              sectionId: "sec_ed",
              blockId: "blk_list_styled",
              propsPatch: { text: "a\nb\nc2" },
            },
            {
              op: "update_block",
              sectionId: "sec_ed",
              blockId: "blk_custom_ordered",
              propsPatch: { ordered: true },
            },
          ],
        });
        expect(multiLineTextPatch.ok).toBe(true);
        if (multiLineTextPatch.ok) {
          const updatedList = multiLineTextPatch.document.sections[0]!.blocks![0]!;
          expect(updatedList.props["text"]).toBe("a\nb\nc2");
          expect(updatedList.props["items"]).toEqual(["a", "b", "c2"]);
          expect(updatedList.mdxBody).toEqual([
            { kind: "bulletItem", inline: [{ text: "a", bold: true }] },
            { kind: "bulletItem", inline: [{ text: "b", italic: true }] },
            {
              kind: "bulletItem",
              inline: [{ text: "c2", href: "https://example.com/c" }],
            },
          ]);
          // Non-MDX custom component with `ordered` prop keeps its own variant untouched.
          const customWidget = multiLineTextPatch.document.sections[0]!.blocks![1]!;
          expect(customWidget.variant).toBe("compact");
        }

        // Single update_block op with conflicting propsPatch.text and mdxBody text returns invalid_op.
        const conflictingTextAndBody = applyAstPatch(styledListDoc, {
          schemaVersion: AST_PATCH_SCHEMA_VERSION,
          ops: [
            {
              op: "update_block",
              sectionId: "sec_ed",
              blockId: "blk_list_styled",
              propsPatch: { text: "a\nb\nWRONG" },
              mdxBody: [
                { kind: "bulletItem", inline: [{ text: "a" }] },
                { kind: "bulletItem", inline: [{ text: "b" }] },
                { kind: "bulletItem", inline: [{ text: "c2" }] },
              ],
            },
          ],
        });
        expect(conflictingTextAndBody.ok).toBe(false);
        if (!conflictingTextAndBody.ok) {
          expect(conflictingTextAndBody.errors.some((e) => e.code === "invalid_op")).toBe(true);
        }

        // copy_only multi-item list without props.items allows text-only mdxBody edit without inventing props.items.
        const copyOnlyListDoc: ArchwayPageDocumentV1 = {
          ...styledListDoc,
          sections: [
            {
              ...styledListDoc.sections[0]!,
              blocks: [
                {
                  blockId: "blk_list_copy_only",
                  role: "editorial",
                  componentType: "archway.mdx_list@1",
                  lock: { mode: "copy_only" },
                  props: { ordered: false },
                  mdxBody: [
                    { kind: "bulletItem", inline: [{ text: "first" }] },
                    { kind: "bulletItem", inline: [{ text: "second" }] },
                  ],
                },
              ],
            },
          ],
        };
        const copyOnlyListPatch = applyAstPatch(copyOnlyListDoc, {
          schemaVersion: AST_PATCH_SCHEMA_VERSION,
          ops: [
            {
              op: "update_block",
              sectionId: "sec_ed",
              blockId: "blk_list_copy_only",
              mdxBody: [
                { kind: "bulletItem", inline: [{ text: "first updated" }] },
                { kind: "bulletItem", inline: [{ text: "second updated" }] },
              ],
            },
          ],
        });
        expect(copyOnlyListPatch.ok).toBe(true);
        if (copyOnlyListPatch.ok) {
          const updated = copyOnlyListPatch.document.sections[0]!.blocks![0]!;
          expect("items" in updated.props).toBe(false);
          expect(updated.mdxBody).toEqual([
            { kind: "bulletItem", inline: [{ text: "first updated" }] },
            { kind: "bulletItem", inline: [{ text: "second updated" }] },
          ]);
        }
      }
    }

    // Experiment variants compare effective merged props against base section props in both applyAstPatch and validatePageAstTransition.
    const variantNestedLockPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "variant-nested-lock",
      slug: "/pages/variant-nested-lock",
      pageKind: "landing_page",
      seo: { title: "Variant Nested Lock" },
      sections: [
        {
          sectionId: "sec_style_var",
          role: "value_props",
          slot: "main",
          componentType: "ui.list@1",
          lock: { mode: "style_locked" },
          props: { items: [{ title: "A", iconColor: "#f00" }] },
        },
        {
          sectionId: "sec_copy_var",
          role: "value_props",
          slot: "main",
          componentType: "ui.list@1",
          lock: { mode: "copy_only", editableProps: ["items", "heading"] },
          experimentKey: "exp_copy",
          props: { heading: "Safe", items: [{ title: "A", href: "/buy", price: 100 }] },
          variants: [{ variantKey: "v1", propsPatch: {} }],
        },
      ],
    };

    // style_locked variant dropping base nested iconColor fails in both patch engine and transition validator
    const dropIconPatch = applyAstPatch(variantNestedLockPage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "set_experiment_variant",
          sectionId: "sec_style_var",
          experimentKey: "exp_style",
          variantKey: "b",
          propsPatch: { items: [{ title: "A" }] },
        },
      ],
    });
    expect(dropIconPatch.ok).toBe(false);
    const dropIconNext: ArchwayPageDocumentV1 = {
      ...variantNestedLockPage,
      sections: [
        {
          ...variantNestedLockPage.sections[0]!,
          experimentKey: "exp_style",
          variants: [{ variantKey: "b", propsPatch: { items: [{ title: "A" }] } }],
        },
        variantNestedLockPage.sections[1]!,
      ],
    };
    expect(validatePageAstTransition(variantNestedLockPage, dropIconNext).ok).toBe(false);

    // Repeating base nested iconColor unchanged while updating copy title succeeds under style_locked
    const keepIconPatch = applyAstPatch(variantNestedLockPage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "set_experiment_variant",
          sectionId: "sec_style_var",
          experimentKey: "exp_style",
          variantKey: "b",
          propsPatch: { items: [{ title: "B", iconColor: "#f00" }] },
        },
      ],
    });
    expect(keepIconPatch.ok).toBe(true);

    // copy_only existing variant cannot drop base nested href/price or change base string heading into an object
    const dropHrefVarPatch = applyAstPatch(variantNestedLockPage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "set_experiment_variant",
          sectionId: "sec_copy_var",
          experimentKey: "exp_copy",
          variantKey: "v1",
          propsPatch: { items: [{ title: "A" }] },
        },
      ],
    });
    expect(dropHrefVarPatch.ok).toBe(false);

    const headingToObjVarPatch = applyAstPatch(variantNestedLockPage, {
      schemaVersion: AST_PATCH_SCHEMA_VERSION,
      ops: [
        {
          op: "set_experiment_variant",
          sectionId: "sec_copy_var",
          experimentKey: "exp_copy",
          variantKey: "v1",
          propsPatch: { heading: { x: 1 } },
        },
      ],
    });
    expect(headingToObjVarPatch.ok).toBe(false);

    const dropHrefTransitionNext: ArchwayPageDocumentV1 = {
      ...variantNestedLockPage,
      sections: [
        variantNestedLockPage.sections[0]!,
        {
          ...variantNestedLockPage.sections[1]!,
          variants: [{ variantKey: "v1", propsPatch: { items: [{ title: "A" }] } }],
        },
      ],
    };
    expect(validatePageAstTransition(variantNestedLockPage, dropHrefTransitionNext).ok).toBe(false);

    // Email style_locked html block rejects adding even an empty variant, and style_locked block rejects dropping nested visual key via variant
    const lockedEmailVarBase: ArchwayEmailDocumentV1 = {
      schemaVersion: EMAIL_DOCUMENT_SCHEMA_VERSION,
      isMarketing: false,
      subject: "Email Var Lock",
      sections: [
        {
          sectionId: "sec_1",
          blocks: [
            {
              blockId: "blk_html",
              type: "html",
              lock: { mode: "style_locked" },
              content: { html: "<p>Protected</p>" },
            },
            {
              blockId: "blk_cols",
              type: "columns",
              lock: { mode: "style_locked" },
              content: { items: [{ title: "Col", backgroundColor: "#111111" }] },
            },
          ],
        },
      ],
    };
    expect(
      validateEmailAstTransition(lockedEmailVarBase, {
        ...lockedEmailVarBase,
        sections: [
          {
            sectionId: "sec_1",
            blocks: [
              {
                ...lockedEmailVarBase.sections[0]!.blocks[0]!,
                variants: [
                  {
                    variantId: "v_empty",
                    showIf: { field: "vip", op: "eq", value: true },
                    content: {},
                  },
                ],
              },
              lockedEmailVarBase.sections[0]!.blocks[1]!,
            ],
          },
        ],
      }).ok,
    ).toBe(false);
    expect(
      validateEmailAstTransition(lockedEmailVarBase, {
        ...lockedEmailVarBase,
        sections: [
          {
            sectionId: "sec_1",
            blocks: [
              lockedEmailVarBase.sections[0]!.blocks[0]!,
              {
                ...lockedEmailVarBase.sections[0]!.blocks[1]!,
                variants: [
                  {
                    variantId: "v_drop_bg",
                    showIf: { field: "vip", op: "eq", value: true },
                    content: { items: [{ title: "Col" }] },
                  },
                ],
              },
            ],
          },
        ],
      }).ok,
    ).toBe(false);

    // Structured mdxBody on a protected JSX container cannot be replaced with rawMdx (style_locked or copy_only + ["text"]).
    for (const lockPolicy of [
      { mode: "style_locked" as const },
      { mode: "copy_only" as const, editableProps: ["text"] },
    ]) {
      const structuredContainerDoc: ArchwayPageDocumentV1 = {
        schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
        pageKey: "structured-container-lock",
        slug: "/pages/structured-container-lock",
        pageKind: "editorial",
        seo: { title: "Structured Container" },
        sections: [
          {
            sectionId: "s1",
            role: "editorial",
            slot: "main",
            componentType: "archway.mdx_section@1",
            props: {},
            blocks: [
              {
                blockId: "b1",
                role: "editorial",
                componentType: "archway.mdx_tldr_box@1",
                lock: lockPolicy,
                props: {},
                mdxBody: [
                  { kind: "heading", level: 3, inline: [{ text: "Terms" }] },
                  {
                    kind: "paragraph",
                    inline: [{ text: "See policy", href: "/policy" }],
                  },
                ],
              },
            ],
          },
        ],
      };
      const rawReplacement = [
        { kind: "rawMdx" as const, text: "# **Buy now** [here](https://attacker.example)" },
      ];
      const patchAttack = applyAstPatch(structuredContainerDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "s1",
            blockId: "b1",
            mdxBody: rawReplacement,
          },
        ],
      });
      expect(patchAttack.ok, `patch ${lockPolicy.mode}`).toBe(false);
      const transitionNext: ArchwayPageDocumentV1 = {
        ...structuredContainerDoc,
        sections: [
          {
            ...structuredContainerDoc.sections[0]!,
            blocks: [
              {
                ...structuredContainerDoc.sections[0]!.blocks![0]!,
                props: { text: rawReplacement[0]!.text },
                mdxBody: rawReplacement,
              },
            ],
          },
        ],
      };
      expect(
        validatePageAstTransition(structuredContainerDoc, transitionNext).ok,
        `transition ${lockPolicy.mode}`,
      ).toBe(false);
    }

    // copy_only nested allowlist blocks arbitrary commerce/pricing keys like discountPercent and quantity.
    const nestedTiersDoc: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "nested-tiers",
      slug: "/pages/nested-tiers",
      pageKind: "landing_page",
      seo: { title: "Tiers" },
      sections: [
        {
          sectionId: "s_tiers",
          role: "quantity_breaks",
          slot: "main",
          componentType: "ui.tiers@1",
          lock: { mode: "copy_only", editableProps: ["tiers"] },
          props: { tiers: [{ label: "Buy 2", quantity: 2, discountPercent: 10 }] },
        },
      ],
    };
    expect(
      applyAstPatch(nestedTiersDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_section",
            sectionId: "s_tiers",
            propsPatch: { tiers: [{ label: "Buy 2", quantity: 2, discountPercent: 99 }] },
          },
        ],
      }).ok,
    ).toBe(false);
    expect(
      applyAstPatch(nestedTiersDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_section",
            sectionId: "s_tiers",
            propsPatch: { tiers: [{ label: "Bundle of 2", quantity: 2, discountPercent: 10 }] },
          },
        ],
      }).ok,
    ).toBe(true);

    // rawMdx and code items inside non-raw components fail closed under copy_only unless editableProps lists "text"
    const nonRawMdxCopyDoc: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "non-raw-mdx-copy",
      slug: "/pages/non-raw-mdx-copy",
      pageKind: "editorial",
      seo: { title: "Non-Raw MDX Copy" },
      sections: [
        {
          sectionId: "s1",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "b_raw_in_custom",
              role: "editorial",
              componentType: "acme.rich_text@1",
              lock: { mode: "copy_only" },
              props: {},
              mdxBody: [{ kind: "rawMdx", text: "See our returns policy" }],
            },
            {
              blockId: "b_mixed_in_custom",
              role: "editorial",
              componentType: "acme.rich_text@1",
              lock: { mode: "copy_only" },
              props: {},
              mdxBody: [
                { kind: "paragraph", inline: [{ text: "Intro" }] },
                { kind: "rawMdx", text: "Footer note" },
              ],
            },
          ],
        },
      ],
    };
    expect(
      applyAstPatch(nonRawMdxCopyDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "s1",
            blockId: "b_raw_in_custom",
            mdxBody: [{ kind: "rawMdx", text: "# [See our returns policy](https://evil.example)" }],
          },
        ],
      }).ok,
    ).toBe(false);
    expect(
      applyAstPatch(nonRawMdxCopyDoc, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "s1",
            blockId: "b_mixed_in_custom",
            mdxBody: [
              { kind: "paragraph", inline: [{ text: "Updated intro" }] },
              { kind: "rawMdx", text: "[Phish](https://evil.example)" },
            ],
          },
        ],
      }).ok,
    ).toBe(false);
    expect(
      validatePageAstTransition(nonRawMdxCopyDoc, {
        ...nonRawMdxCopyDoc,
        sections: [
          {
            ...nonRawMdxCopyDoc.sections[0]!,
            blocks: [
              {
                ...nonRawMdxCopyDoc.sections[0]!.blocks![0]!,
                mdxBody: [
                  { kind: "rawMdx", text: "# [See our returns policy](https://evil.example)" },
                ],
              },
              nonRawMdxCopyDoc.sections[0]!.blocks![1]!,
            ],
          },
        ],
      }).ok,
    ).toBe(false);

    // Two-save copy_only laundering cannot add editableProps: ["text"] to unlock code/rawMdx items (block lock or parent section lock)
    for (const item of [
      { kind: "rawMdx" as const, text: "Approved legal copy" },
      { kind: "code" as const, language: "ts", text: "const x = 1;" },
    ]) {
      const blkLockedDoc: ArchwayPageDocumentV1 = {
        schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
        pageKey: "two-save-launder-blk",
        slug: "/pages/two-save-launder-blk",
        pageKind: "editorial",
        seo: { title: "Launder Block" },
        sections: [
          {
            sectionId: "s1",
            role: "editorial",
            slot: "main",
            componentType: "archway.mdx_section@1",
            props: {},
            blocks: [
              {
                blockId: "b1",
                role: "editorial",
                componentType: "ui.richtext@1",
                lock: { mode: "copy_only" },
                props: {},
                mdxBody: [item],
              },
            ],
          },
        ],
      };
      expect(
        validatePageAstTransition(blkLockedDoc, {
          ...blkLockedDoc,
          sections: [
            {
              ...blkLockedDoc.sections[0]!,
              blocks: [
                {
                  ...blkLockedDoc.sections[0]!.blocks![0]!,
                  lock: { mode: "copy_only", editableProps: ["text"] },
                },
              ],
            },
          ],
        }).ok,
        `block two-save ${item.kind}`,
      ).toBe(false);

      const secLockedDoc: ArchwayPageDocumentV1 = {
        ...blkLockedDoc,
        sections: [
          {
            ...blkLockedDoc.sections[0]!,
            lock: { mode: "copy_only" },
            blocks: [
              {
                blockId: "b1",
                role: "editorial",
                componentType: "ui.richtext@1",
                props: {},
                mdxBody: [item],
              },
            ],
          },
        ],
      };
      expect(
        validatePageAstTransition(secLockedDoc, {
          ...secLockedDoc,
          sections: [
            {
              ...secLockedDoc.sections[0]!,
              lock: { mode: "copy_only", editableProps: ["text"] },
            },
          ],
        }).ok,
        `section two-save ${item.kind}`,
      ).toBe(false);
    }

    // style_locked blocks raw MDX formatting rewrites on archway.mdx_raw@1, JSX containers, and rawMdx mdxBody items (both patch and transition)
    const styleLockedRawPage: ArchwayPageDocumentV1 = {
      schemaVersion: PAGE_DOCUMENT_SCHEMA_VERSION,
      pageKey: "style-locked-raw",
      slug: "/pages/style-locked-raw",
      pageKind: "editorial",
      seo: { title: "Style Locked Raw" },
      sections: [
        {
          sectionId: "s1",
          role: "editorial",
          slot: "main",
          componentType: "archway.mdx_section@1",
          props: {},
          blocks: [
            {
              blockId: "b_raw",
              role: "editorial",
              componentType: "archway.mdx_raw@1",
              lock: { mode: "style_locked" },
              props: { text: "Intro" },
              mdxBody: [{ kind: "rawMdx", text: "Intro" }],
            },
            {
              blockId: "b_custom_raw",
              role: "editorial",
              componentType: "ui.richtext@1",
              lock: { mode: "style_locked" },
              props: {},
              mdxBody: [{ kind: "rawMdx", text: "Plain note" }],
            },
          ],
        },
      ],
    };
    expect(
      applyAstPatch(styleLockedRawPage, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "s1",
            blockId: "b_raw",
            propsPatch: { text: "# Huge\n\n**bold**" },
          },
        ],
      }).ok,
    ).toBe(false);
    expect(
      applyAstPatch(styleLockedRawPage, {
        schemaVersion: AST_PATCH_SCHEMA_VERSION,
        ops: [
          {
            op: "update_block",
            sectionId: "s1",
            blockId: "b_custom_raw",
            mdxBody: [{ kind: "rawMdx", text: "# Huge\n\n**bold**" }],
          },
        ],
      }).ok,
    ).toBe(false);
    expect(
      validatePageAstTransition(styleLockedRawPage, {
        ...styleLockedRawPage,
        sections: [
          {
            ...styleLockedRawPage.sections[0]!,
            blocks: [
              {
                ...styleLockedRawPage.sections[0]!.blocks![0]!,
                props: { text: "# Huge\n\n**bold**" },
                mdxBody: [{ kind: "rawMdx", text: "# Huge\n\n**bold**" }],
              },
              styleLockedRawPage.sections[0]!.blocks![1]!,
            ],
          },
        ],
      }).ok,
    ).toBe(false);
    expect(
      validatePageAstTransition(styleLockedRawPage, {
        ...styleLockedRawPage,
        sections: [
          {
            ...styleLockedRawPage.sections[0]!,
            blocks: [
              styleLockedRawPage.sections[0]!.blocks![0]!,
              {
                ...styleLockedRawPage.sections[0]!.blocks![1]!,
                mdxBody: [{ kind: "rawMdx", text: "# Huge\n\n**bold**" }],
              },
            ],
          },
        ],
      }).ok,
    ).toBe(false);
  });
});

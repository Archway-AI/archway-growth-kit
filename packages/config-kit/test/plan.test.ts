import { describe, expect, it } from "vitest";
import { buildConfigEnvelope, formatConfigRevision } from "../src/envelope.ts";
import {
  buildConfigDiffPlan,
  computeRequestFingerprint,
  CONFIG_DIFF_ACTIONS,
  CONFIG_RISK_LEVELS,
  hasConfigDiffChanges,
  summarizeConfigDiffOperations,
  type ConfigApplyReceipt,
  type ConfigDiffAction,
  type ConfigDiffOperation,
} from "../src/plan.ts";

describe("diff, risk, and apply receipt contracts", () => {
  it("builds deterministic diff plans, summaries, and apply receipts", () => {
    expect(CONFIG_DIFF_ACTIONS).toEqual(["create", "update", "delete", "unchanged"]);
    expect(CONFIG_RISK_LEVELS).toEqual(["none", "low", "medium", "high"]);

    const baseEnv = buildConfigEnvelope({
      schema: "archway.campaigns.config.v1",
      resources: { flows: [{ key: "welcome", enabled: false }] },
    });
    const desiredEnv = buildConfigEnvelope({
      schema: "archway.campaigns.config.v1",
      resources: {
        flows: [
          { key: "welcome", enabled: true },
          { key: "winback", enabled: false },
        ],
      },
    });

    const operations: ConfigDiffOperation[] = [
      {
        action: "update",
        path: "resources.flows[welcome]",
        resource: "flow",
        key: "welcome",
        before: { enabled: false },
        after: { enabled: true },
      },
      {
        action: "create",
        path: "resources.flows[winback]",
        resource: "flow",
        key: "winback",
        after: { enabled: false },
      },
      {
        action: "unchanged",
        path: "resources.defaults",
        resource: "settings",
        key: "defaults",
      },
    ];

    expect(summarizeConfigDiffOperations(operations)).toEqual({
      create: 1,
      update: 1,
      delete: 0,
      unchanged: 1,
    });
    expect(hasConfigDiffChanges(operations)).toBe(true);
    expect(hasConfigDiffChanges([{ action: "unchanged" }])).toBe(false);

    const plan = buildConfigDiffPlan({
      schema: desiredEnv.schema,
      base_revision: formatConfigRevision(baseEnv.content_sha256),
      base_content_sha256: baseEnv.content_sha256,
      desired_content_sha256: desiredEnv.content_sha256,
      prune: false,
      risk: {
        level: "medium",
        reasons: ["Enables welcome flow"],
      },
      operations,
    });

    expect(plan.has_changes).toBe(true);
    expect(plan.plan_hash).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(plan.summary).toEqual({ create: 1, update: 1, delete: 0, unchanged: 1 });

    const receipt: ConfigApplyReceipt<typeof desiredEnv.resources> = {
      ok: true,
      schema: desiredEnv.schema,
      schema_version: "1",
      receipt_id: "cfgrec_01",
      applied: true,
      dry_run: false,
      prune: false,
      idempotency_key: "deploy-2026-12-18",
      idempotent_replay: false,
      actor_id: "actor_owner",
      applied_at: "2026-12-18T00:00:00.000Z",
      plan_hash: plan.plan_hash,
      before_revision: plan.base_revision,
      before_content_sha256: baseEnv.content_sha256,
      after_revision: formatConfigRevision(desiredEnv.content_sha256),
      after_content_sha256: desiredEnv.content_sha256,
      summary: plan.summary,
      risk: plan.risk,
      operations: plan.operations,
      rollback_snapshot: baseEnv,
      effective_config: desiredEnv,
    };

    expect(receipt.effective_config.content_sha256).toBe(desiredEnv.content_sha256);
    expect(receipt.rollback_snapshot?.content_sha256).toBe(baseEnv.content_sha256);
  });

  it("rejects unknown diff actions fail-closed in summarizeConfigDiffOperations and hasConfigDiffChanges", () => {
    const invalidOps = [{ action: "destroy" as unknown as ConfigDiffAction }];
    expect(() => summarizeConfigDiffOperations(invalidOps)).toThrow(RangeError);
    expect(() => hasConfigDiffChanges(invalidOps)).toThrow(RangeError);
  });

  it("computes tenant- and option-isolated apply request fingerprints and validates runtime inputs", () => {
    const env = buildConfigEnvelope({
      schema: "archway.pixel.config.v1",
      resources: { enabled: true },
    });
    const baseInput = {
      workspaceId: "ws_alpha",
      desiredContentSha256: env.content_sha256,
      prune: false,
      expectedRevision: formatConfigRevision(env.content_sha256),
      planHash: `sha256:${env.content_sha256}`,
    };

    const fp1 = computeRequestFingerprint(baseInput);
    const fp2 = computeRequestFingerprint({ ...baseInput });
    const fpOtherTenant = computeRequestFingerprint({ ...baseInput, workspaceId: "ws_beta" });
    const fpWithPrune = computeRequestFingerprint({ ...baseInput, prune: true });
    const fpWithExtra = computeRequestFingerprint({
      ...baseInput,
      extra: { repinConnections: true },
    });

    expect(fp1).toMatch(/^[0-9a-f]{64}$/);
    expect(fp1).toBe(fp2);
    expect(fp1).not.toBe(fpOtherTenant);
    expect(fp1).not.toBe(fpWithPrune);
    expect(fp1).not.toBe(fpWithExtra);

    expect(() => computeRequestFingerprint({ ...baseInput, workspaceId: "   " })).toThrow(
      RangeError,
    );
    expect(() =>
      computeRequestFingerprint({ ...baseInput, desiredContentSha256: "short" }),
    ).toThrow(RangeError);
    expect(() =>
      computeRequestFingerprint({ ...baseInput, prune: "false" as unknown as boolean }),
    ).toThrow(TypeError);
    expect(() => computeRequestFingerprint({ ...baseInput, planHash: "not-a-hash" })).toThrow(
      RangeError,
    );
    expect(() =>
      computeRequestFingerprint({
        ...baseInput,
        extra: [] as unknown as Record<string, never>,
      }),
    ).toThrow(TypeError);
  });
});

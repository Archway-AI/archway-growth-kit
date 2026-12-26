import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import {
  assertConfigSchemaAndVersion,
  assertNoAdapterSecrets,
  assertPlanPreconditions,
  assertRevisionMatches,
  assertValidTenantContext,
  CONFIG_ADAPTER_CONTRACT_VERSION,
  CONFIG_ADAPTER_ERROR_CODES,
  CONFIG_ADAPTER_ERROR_STATUS_CODES,
  ConfigAdapterError,
  isConfigAdapterError,
  type ApplyResult,
  type ConfigAdapter,
  type ConfigApplyOptions,
  type ConfigPlanEnvelope,
  type ConfigPlanOptions,
  type ConfigPrincipal,
  type TenantContext,
} from "../src/adapter.ts";
import {
  CONFIG_ADAPTER_CONFORMANCE_INVARIANT_IDS,
  ConfigAdapterConformanceError,
  runConfigAdapterConformanceSuite,
  type ConfigAdapterConformanceHarness,
  type ConfigAdapterSurfaceCheck,
} from "../src/conformance.ts";
import {
  buildConfigEnvelope,
  canonicalizeJsonValue,
  formatConfigRevision,
  verifyConfigEnvelope,
  type ConfigEnvelope,
} from "../src/envelope.ts";
import * as rootExports from "../src/index.ts";
import { isPlainObject } from "../src/internal.ts";
import { buildConfigDiffPlan, type ConfigDiffOperation, type ConfigDiffPlan } from "../src/plan.ts";
import { validateSecretRef, type SecretRef } from "../src/secrets.ts";

interface DemoRule {
  readonly enabled: boolean;
  readonly weight: number;
}

interface DemoResources {
  readonly settings: {
    readonly displayName: string;
    readonly webhookSecret: SecretRef;
  };
  readonly rules: Readonly<Record<string, DemoRule>>;
}

type DemoConfig = ConfigEnvelope<DemoResources>;

interface DemoPlanRaw {
  readonly diffPlan: ConfigDiffPlan;
  readonly desired: DemoConfig;
}

const DEMO_SCHEMA = "archway.reference-demo.config.v1";
const DEMO_VERSION = "1";

function syntheticStripeSecret(): string {
  return ["s", "k", "_", "live", "_", "TestSyntheticToken0123456789abcd"].join("");
}

function makeDemoConfig(
  displayName: string,
  rules: Readonly<Record<string, DemoRule>>,
  secretRef = "env:DEMO_WEBHOOK_SECRET",
): DemoConfig {
  return buildConfigEnvelope<DemoResources>({
    schema: DEMO_SCHEMA,
    resources: {
      settings: {
        displayName,
        webhookSecret: { $secretRef: secretRef },
      },
      rules,
    },
  });
}

function validateDemoResources(raw: unknown): DemoResources {
  if (!isPlainObject(raw)) {
    throw new ConfigAdapterError("VALIDATION_FAILED", "resources must be a plain object.");
  }
  const settings = raw.settings;
  if (!isPlainObject(settings)) {
    throw new ConfigAdapterError("VALIDATION_FAILED", "resources.settings must be a plain object.");
  }
  if (typeof settings.displayName !== "string" || settings.displayName.trim().length === 0) {
    throw new ConfigAdapterError(
      "VALIDATION_FAILED",
      "resources.settings.displayName must be a non-empty string.",
    );
  }
  const secretCheck = validateSecretRef(settings.webhookSecret);
  if (!secretCheck.ok) {
    throw new ConfigAdapterError(
      "SECRET_DETECTED",
      "resources.settings.webhookSecret must be a valid $secretRef object.",
    );
  }

  const rulesRaw = raw.rules;
  if (!isPlainObject(rulesRaw)) {
    throw new ConfigAdapterError("VALIDATION_FAILED", "resources.rules must be a plain object.");
  }

  const rules: Record<string, DemoRule> = {};
  for (const key of Object.getOwnPropertyNames(rulesRaw).toSorted()) {
    const entry = rulesRaw[key];
    if (
      !isPlainObject(entry) ||
      typeof entry.enabled !== "boolean" ||
      typeof entry.weight !== "number" ||
      !Number.isSafeInteger(entry.weight) ||
      entry.weight < 0
    ) {
      throw new ConfigAdapterError(
        "VALIDATION_FAILED",
        `resources.rules.${key} must specify boolean enabled and non-negative integer weight.`,
      );
    }
    rules[key] = { enabled: entry.enabled, weight: entry.weight };
  }

  return {
    settings: {
      displayName: settings.displayName,
      webhookSecret: secretCheck.ref,
    },
    rules,
  };
}

function buildDemoDiffOperations(
  current: DemoConfig,
  desired: DemoConfig,
  prune: boolean,
): readonly ConfigDiffOperation[] {
  const ops: ConfigDiffOperation[] = [];

  if (
    JSON.stringify(canonicalizeJsonValue(current.resources.settings)) !==
    JSON.stringify(canonicalizeJsonValue(desired.resources.settings))
  ) {
    ops.push({
      action: "update",
      path: "resources.settings",
      resource: "settings",
      key: "settings",
      before: current.resources.settings,
      after: desired.resources.settings,
    });
  } else {
    ops.push({
      action: "unchanged",
      path: "resources.settings",
      resource: "settings",
      key: "settings",
    });
  }

  const currentKeys = Object.getOwnPropertyNames(current.resources.rules);
  const desiredKeys = Object.getOwnPropertyNames(desired.resources.rules);
  const allKeys = Array.from(new Set([...currentKeys, ...desiredKeys])).toSorted();

  for (const key of allKeys) {
    const before = current.resources.rules[key];
    const after = desired.resources.rules[key];
    if (before === undefined && after !== undefined) {
      ops.push({
        action: "create",
        path: `resources.rules.${key}`,
        resource: "rule",
        key,
        after,
      });
    } else if (before !== undefined && after === undefined) {
      if (prune) {
        ops.push({
          action: "delete",
          path: `resources.rules.${key}`,
          resource: "rule",
          key,
          before,
        });
      } else {
        ops.push({
          action: "unchanged",
          path: `resources.rules.${key}`,
          resource: "rule",
          key,
        });
      }
    } else if (before !== undefined && after !== undefined) {
      if (before.enabled !== after.enabled || before.weight !== after.weight) {
        ops.push({
          action: "update",
          path: `resources.rules.${key}`,
          resource: "rule",
          key,
          before,
          after,
        });
      } else {
        ops.push({
          action: "unchanged",
          path: `resources.rules.${key}`,
          resource: "rule",
          key,
        });
      }
    }
  }

  return ops;
}

function mergeAppliedResources(
  current: DemoConfig,
  desired: DemoConfig,
  prune: boolean,
): DemoConfig {
  const nextRules: Record<string, DemoRule> = {};
  if (!prune) {
    for (const [key, val] of Object.entries(current.resources.rules)) {
      nextRules[key] = { ...val };
    }
  }
  for (const [key, val] of Object.entries(desired.resources.rules)) {
    nextRules[key] = { ...val };
  }
  return buildConfigEnvelope<DemoResources>({
    schema: DEMO_SCHEMA,
    resources: {
      settings: {
        displayName: desired.resources.settings.displayName,
        webhookSecret: { $secretRef: desired.resources.settings.webhookSecret.$secretRef },
      },
      rules: nextRules,
    },
  });
}

interface TenantRecord {
  config: DemoConfig;
  revision: string;
}

class ReferenceDemoAdapter implements ConfigAdapter<DemoConfig, DemoPlanRaw> {
  readonly contractVersion = CONFIG_ADAPTER_CONTRACT_VERSION;
  readonly appSlug = "reference-demo";
  readonly schema = DEMO_SCHEMA;
  readonly configVersion = DEMO_VERSION;

  readonly store: Map<string, TenantRecord>;

  constructor(initialTenants: Readonly<Record<string, DemoConfig>>) {
    this.store = new Map();
    for (const [tenantId, config] of Object.entries(initialTenants)) {
      this.store.set(tenantId, {
        config,
        revision: formatConfigRevision(config.content_sha256),
      });
    }
  }

  private getOrCreateTenant(tenantId: string): TenantRecord {
    const existing = this.store.get(tenantId);
    if (existing) return existing;
    const empty = makeDemoConfig("Empty Tenant", {});
    const created: TenantRecord = {
      config: empty,
      revision: formatConfigRevision(empty.content_sha256),
    };
    this.store.set(tenantId, created);
    return created;
  }

  validate(input: unknown): DemoConfig {
    assertConfigSchemaAndVersion(input, this);
    assertNoAdapterSecrets(input);
    const verified = verifyConfigEnvelope<DemoResources>(input, { expectedSchema: this.schema });
    if (!verified.ok) {
      throw new ConfigAdapterError(
        "VALIDATION_FAILED",
        `Invalid config envelope (${verified.code}): ${verified.message}`,
      );
    }
    const resources = validateDemoResources(verified.envelope.resources);
    return buildConfigEnvelope<DemoResources>({
      schema: this.schema,
      resources,
    });
  }

  async export(ctx: TenantContext): Promise<DemoConfig> {
    assertValidTenantContext(ctx);
    const record = this.getOrCreateTenant(ctx.tenantId);
    return buildConfigEnvelope<DemoResources>({
      schema: this.schema,
      resources: record.config.resources,
    });
  }

  async plan(
    ctx: TenantContext,
    desired: DemoConfig,
    options: ConfigPlanOptions = {},
  ): Promise<ConfigPlanEnvelope<DemoPlanRaw>> {
    assertValidTenantContext(ctx);
    const validated = this.validate(desired);
    const record = this.getOrCreateTenant(ctx.tenantId);
    const prune = options.prune === true;
    const ops = buildDemoDiffOperations(record.config, validated, prune);
    const diffPlan = buildConfigDiffPlan({
      schema: this.schema,
      base_revision: record.revision,
      base_content_sha256: record.config.content_sha256,
      desired_content_sha256: validated.content_sha256,
      prune,
      risk: {
        level: ops.some((op) => op.action === "delete")
          ? "high"
          : ops.some((op) => op.action !== "unchanged")
            ? "low"
            : "none",
        reasons: ops.some((op) => op.action === "delete") ? ["Deletes existing rules"] : [],
      },
      operations: ops,
    });

    return {
      tenantId: ctx.tenantId,
      schema: this.schema,
      configVersion: this.configVersion,
      observedRevision: record.revision,
      desiredContentSha256: validated.content_sha256,
      planHash: diffPlan.plan_hash,
      prune,
      hasChanges: diffPlan.has_changes,
      destructiveCount: diffPlan.summary.delete,
      raw: {
        diffPlan,
        desired: validated,
      },
    };
  }

  async apply(
    ctx: TenantContext,
    plan: ConfigPlanEnvelope<DemoPlanRaw>,
    options: ConfigApplyOptions = {},
  ): Promise<ApplyResult<DemoConfig>> {
    assertValidTenantContext(ctx);
    const record = this.getOrCreateTenant(ctx.tenantId);
    const reconstructed = await this.plan(ctx, plan.raw.desired, { prune: plan.prune });

    assertPlanPreconditions(ctx, this, plan, {
      ...options,
      currentRevision: record.revision,
      expectedPlan: reconstructed,
    });

    const dryRun = options.dryRun === true;
    if (!reconstructed.hasChanges) {
      return {
        applied: false,
        dryRun,
        idempotentReplay: false,
        beforeRevision: record.revision,
        afterRevision: record.revision,
        planHash: reconstructed.planHash,
        effectiveConfig: record.config,
      };
    }

    // Execute strictly from trusted server-side reconstruction.
    const nextConfig = mergeAppliedResources(
      record.config,
      reconstructed.raw.desired,
      reconstructed.prune,
    );
    const nextRevision = formatConfigRevision(nextConfig.content_sha256);

    if (dryRun) {
      return {
        applied: false,
        dryRun: true,
        idempotentReplay: false,
        beforeRevision: record.revision,
        afterRevision: nextRevision,
        planHash: reconstructed.planHash,
        effectiveConfig: nextConfig,
      };
    }

    const beforeRevision = record.revision;
    record.config = nextConfig;
    record.revision = nextRevision;

    return {
      applied: true,
      dryRun: false,
      idempotentReplay: false,
      beforeRevision,
      afterRevision: nextRevision,
      planHash: reconstructed.planHash,
      effectiveConfig: nextConfig,
    };
  }
}

function createDelegatingSurfaceCheck(
  adapter: ConfigAdapter<DemoConfig, DemoPlanRaw>,
): ConfigAdapterSurfaceCheck<DemoConfig, DemoPlanRaw> {
  return {
    validate(_ctx, input) {
      try {
        adapter.validate(input);
        return { rejected: false };
      } catch (error) {
        if (isConfigAdapterError(error)) {
          return {
            rejected: true,
            code: error.code,
            statusCode: error.statusCode,
          };
        }
        return { rejected: true, statusCode: 500 };
      }
    },
    export(ctx) {
      return adapter.export(ctx);
    },
    plan(ctx, desired, options) {
      return adapter.plan(ctx, desired, options);
    },
    apply(ctx, plan, options) {
      return adapter.apply(ctx, plan, options);
    },
  };
}

function createReferenceHarness(
  options: {
    readonly includeSurfaceCheck?: boolean;
    readonly allowPartialWithoutSurface?: boolean;
    readonly decorateAdapter?: (
      base: ReferenceDemoAdapter,
    ) => ConfigAdapter<DemoConfig, DemoPlanRaw>;
    readonly decorateSurface?: (
      base: ConfigAdapterSurfaceCheck<DemoConfig, DemoPlanRaw>,
      adapter: ConfigAdapter<DemoConfig, DemoPlanRaw>,
    ) => ConfigAdapterSurfaceCheck<DemoConfig, DemoPlanRaw>;
  } = {},
): ConfigAdapterConformanceHarness<DemoConfig, DemoPlanRaw> {
  const tenantAInitial = makeDemoConfig("Tenant Alpha Store", {
    welcome: { enabled: true, weight: 10 },
    winback: { enabled: false, weight: 20 },
  });
  const tenantBInitial = makeDemoConfig("Tenant Beta Store", {
    loyalty: { enabled: true, weight: 5 },
  });
  const cleanInitial = makeDemoConfig("Clean Target Tenant", {});

  const desiredConfig = makeDemoConfig("Tenant Alpha Updated", {
    welcome: { enabled: true, weight: 15 },
    winback: { enabled: true, weight: 20 },
    vip: { enabled: true, weight: 30 },
  });
  const concurrentDesiredConfig = makeDemoConfig("Tenant Alpha Concurrent Edit", {
    welcome: { enabled: false, weight: 99 },
    winback: { enabled: false, weight: 20 },
  });
  const destructiveDesiredConfig = makeDemoConfig("Tenant Alpha Pruned", {
    welcome: { enabled: true, weight: 10 },
  });

  return {
    ...(options.allowPartialWithoutSurface !== undefined
      ? { allowPartialWithoutSurface: options.allowPartialWithoutSurface }
      : {}),
    setup() {
      const baseAdapter = new ReferenceDemoAdapter({
        tenant_alpha: tenantAInitial,
        tenant_beta: tenantBInitial,
        tenant_clean: cleanInitial,
      });
      const adapter = options.decorateAdapter ? options.decorateAdapter(baseAdapter) : baseAdapter;
      const includeSurface = options.includeSurfaceCheck ?? true;
      const baseSurface = createDelegatingSurfaceCheck(adapter);
      const surfaceCheck = includeSurface
        ? options.decorateSurface
          ? options.decorateSurface(baseSurface, adapter)
          : baseSurface
        : undefined;

      return {
        adapter,
        tenantAId: "tenant_alpha",
        tenantBId: "tenant_beta",
        cleanTenantId: "tenant_clean",
        desiredConfig: structuredClone(desiredConfig),
        concurrentDesiredConfig: structuredClone(concurrentDesiredConfig),
        destructiveDesiredConfig: structuredClone(destructiveDesiredConfig),
        ...(surfaceCheck !== undefined ? { surfaceCheck } : {}),
      };
    },
  };
}

const PERSON_OWNER: ConfigPrincipal = {
  actorId: "usr_owner_1",
  actorKind: "person",
  role: "owner",
  canWrite: true,
  canApplyDestructive: true,
};

const PERSON_EDITOR: ConfigPrincipal = {
  actorId: "usr_editor_1",
  actorKind: "person",
  role: "editor",
  canWrite: true,
  canApplyDestructive: false,
};

const PERSON_READER: ConfigPrincipal = {
  actorId: "usr_viewer_1",
  actorKind: "person",
  role: "viewer",
  canWrite: false,
  canApplyDestructive: false,
};

const AGENT_BOT: ConfigPrincipal = {
  actorId: "agt_bot_1",
  actorKind: "agent",
  role: "automation",
  canWrite: true,
  canApplyDestructive: true,
};

describe("@archwayai/config-kit/adapter contract & precondition guards", () => {
  it("re-exports adapter contract symbols from root @archwayai/config-kit entry", () => {
    expect(rootExports.CONFIG_ADAPTER_CONTRACT_VERSION).toBe("archway.config-adapter.v1");
    expect(rootExports.ConfigAdapterError).toBe(ConfigAdapterError);
    expect(rootExports.assertPlanPreconditions).toBe(assertPlanPreconditions);
    expect(rootExports.assertValidTenantContext).toBe(assertValidTenantContext);
    expect(rootExports.assertConfigSchemaAndVersion).toBe(assertConfigSchemaAndVersion);
    expect(rootExports.assertNoAdapterSecrets).toBe(assertNoAdapterSecrets);
    expect(rootExports.assertRevisionMatches).toBe(assertRevisionMatches);
    expect(rootExports.isConfigAdapterError).toBe(isConfigAdapterError);
  });

  it("assigns canonical status codes, enforces 400..599 bounds, and scrubs message, details, nested errors, and cause (GK-03 & GK-08)", () => {
    for (const code of CONFIG_ADAPTER_ERROR_CODES) {
      const err = new ConfigAdapterError(code, `Failure: ${code}`);
      expect(err).toBeInstanceOf(Error);
      expect(err).toBeInstanceOf(ConfigAdapterError);
      expect(isConfigAdapterError(err)).toBe(true);
      expect(err.code).toBe(code);
      expect(err.statusCode).toBe(CONFIG_ADAPTER_ERROR_STATUS_CODES[code]);
      expect(err.details).toBeUndefined();
    }

    // GK-08: isConfigAdapterError enforces 400..599 HTTP status bounds
    const fake200 = Object.assign(new Error("fake"), {
      name: "ConfigAdapterError",
      code: "VALIDATION_FAILED",
      statusCode: 200,
    });
    const fake600 = Object.assign(new Error("fake"), {
      name: "ConfigAdapterError",
      code: "VALIDATION_FAILED",
      statusCode: 600,
    });
    expect(isConfigAdapterError(fake200)).toBe(false);
    expect(isConfigAdapterError(fake600)).toBe(false);
    const mutatedSubclass = new ConfigAdapterError("VALIDATION_FAILED", "msg");
    Object.defineProperty(mutatedSubclass, "statusCode", { value: 200 });
    expect(isConfigAdapterError(mutatedSubclass)).toBe(false);

    // GK-03: message, details keys/values, nested Error name/message, and cause are scrubbed
    const rawSecret = syntheticStripeSecret();
    const secretNestedErr = new Error(`nested secret: ${rawSecret}`);
    secretNestedErr.name = `SecretErr_${rawSecret}`;
    const secretCauseErr = new Error(`cause secret: ${rawSecret}`);
    secretCauseErr.name = `CauseErr_${rawSecret}`;

    const protoPollutedDetails = JSON.parse(
      `{"__proto__":{"polluted":true},"apiKey":"plain-value","webhookSecret":"plain-wh","${rawSecret}":"key-leak","safeRef":{"$secretRef":"env:SAFE_KEY"},"tokenLeak":"${rawSecret}","path":"resources.apiKey"}`,
    ) as Record<string, unknown>;
    protoPollutedDetails.nestedErr = secretNestedErr;

    const redactedSecretErr = new ConfigAdapterError(
      "SECRET_DETECTED",
      `Bad secret: ${rawSecret}`,
      {
        statusCode: 400,
        details: protoPollutedDetails,
        cause: secretCauseErr,
      },
    );
    expect(redactedSecretErr.statusCode).toBe(400);
    expect(redactedSecretErr.message).not.toContain(rawSecret);
    // SECRET_DETECTED omits cause completely
    expect(redactedSecretErr.cause).toBeUndefined();
    // Secret-bearing property names (apiKey, webhookSecret, rawSecret key) are omitted completely
    expect(redactedSecretErr.details).toEqual({
      safeRef: { $secretRef: "env:SAFE_KEY" },
      tokenLeak: "[REDACTED]",
      path: "resources.apiKey",
      nestedErr: { name: "Error", message: "[REDACTED]" },
    });
    expect(inspect(redactedSecretErr, { depth: null })).not.toContain(rawSecret);
    expect(({} as { polluted?: unknown }).polluted).toBeUndefined();

    // Non-SECRET_DETECTED error sanitizes cause to bounded { name, message } without raw stack or secret
    const validationErrWithCause = new ConfigAdapterError(
      "VALIDATION_FAILED",
      "Validation failed",
      {
        cause: secretCauseErr,
      },
    );
    expect(validationErrWithCause.cause).toEqual({
      name: "Error",
      message: "[REDACTED]",
    });
    expect(inspect(validationErrWithCause, { depth: null })).not.toContain(rawSecret);
  });

  it("handles non-callable toString / non-string schema & schema_version fail-closed without TypeError (GK-04)", () => {
    const binding = { schema: DEMO_SCHEMA, configVersion: DEMO_VERSION };
    const hostileValues: readonly unknown[] = [
      {},
      ["2"],
      null,
      { toString: null },
      Object.create(null),
      2,
    ];

    for (const badVersion of hostileValues) {
      expect(() =>
        assertConfigSchemaAndVersion({ schema: DEMO_SCHEMA, schema_version: badVersion }, binding),
      ).toThrowError(
        expect.objectContaining({
          name: "ConfigAdapterError",
          code: "UNSUPPORTED_SCHEMA_VERSION",
          statusCode: 422,
        }),
      );
    }

    for (const badSchema of hostileValues) {
      expect(() =>
        assertConfigSchemaAndVersion({ schema: badSchema, schema_version: DEMO_VERSION }, binding),
      ).toThrowError(
        expect.objectContaining({
          name: "ConfigAdapterError",
          code: "VALIDATION_FAILED",
          statusCode: 422,
        }),
      );
    }

    // Non-string contractVersion with { toString: null } in assertPlanPreconditions
    const baseCtx: TenantContext = {
      tenantId: "tenant_a",
      principal: PERSON_OWNER,
      surface: "cli",
    };
    const basePlan: ConfigPlanEnvelope<unknown> = {
      tenantId: "tenant_a",
      schema: DEMO_SCHEMA,
      configVersion: DEMO_VERSION,
      observedRevision: "cfg_0123456789abcdef",
      desiredContentSha256: "a".repeat(64),
      planHash: `sha256:${"b".repeat(64)}`,
      prune: false,
      hasChanges: true,
      destructiveCount: 0,
      raw: {},
    };
    expect(() =>
      assertPlanPreconditions(
        baseCtx,
        {
          schema: DEMO_SCHEMA,
          configVersion: DEMO_VERSION,
          contractVersion: { toString: null } as unknown as string,
        },
        basePlan,
      ),
    ).toThrowError(expect.objectContaining({ code: "UNSUPPORTED_SCHEMA_VERSION" }));
  });

  it("enforces all assertPlanPreconditions guards including expectedPlan verification and lone-surrogate tenant isolation (GK-01 & GK-02)", () => {
    const adapterBinding = {
      contractVersion: CONFIG_ADAPTER_CONTRACT_VERSION,
      appSlug: "reference-demo",
      schema: DEMO_SCHEMA,
      configVersion: DEMO_VERSION,
    };
    const baseCtx: TenantContext = {
      tenantId: "tenant_a",
      principal: PERSON_OWNER,
      surface: "cli",
      idempotencyKey: "idem_01",
    };
    const basePlan: ConfigPlanEnvelope<unknown> = {
      tenantId: "tenant_a",
      schema: DEMO_SCHEMA,
      configVersion: DEMO_VERSION,
      observedRevision: "cfg_0123456789abcdef",
      desiredContentSha256: "a".repeat(64),
      planHash: `sha256:${"b".repeat(64)}`,
      prune: false,
      hasChanges: true,
      destructiveCount: 0,
      raw: {},
    };

    // Valid non-destructive plan passes for owner and agent
    expect(() =>
      assertPlanPreconditions(baseCtx, adapterBinding, basePlan, {
        currentRevision: basePlan.observedRevision,
        expectedPlanHash: basePlan.planHash,
        expectedPlan: basePlan,
      }),
    ).not.toThrow();
    expect(() =>
      assertPlanPreconditions({ ...baseCtx, principal: AGENT_BOT }, adapterBinding, basePlan, {
        expectedPlan: basePlan,
      }),
    ).not.toThrow();

    // GK-02: Unicode lone surrogate cannot collide with U+FFFD under UTF-8 Buffer.from
    expect(() =>
      assertPlanPreconditions({ ...baseCtx, tenantId: "\uFFFD" }, adapterBinding, {
        ...basePlan,
        tenantId: "\uD800",
      }),
    ).toThrowError(expect.objectContaining({ code: "TENANT_MISMATCH", statusCode: 403 }));
    expect(() =>
      assertPlanPreconditions({ ...baseCtx, tenantId: "\uFFFD" }, adapterBinding, {
        ...basePlan,
        tenantId: "\uDC00",
      }),
    ).toThrowError(expect.objectContaining({ code: "TENANT_MISMATCH", statusCode: 403 }));
    expect(() =>
      assertPlanPreconditions({ ...baseCtx, tenantId: "\uD800" }, adapterBinding, {
        ...basePlan,
        tenantId: "\uD800",
      }),
    ).toThrowError(expect.objectContaining({ code: "VALIDATION_FAILED", statusCode: 422 }));

    // Schema & version binding
    expect(() =>
      assertPlanPreconditions(baseCtx, adapterBinding, {
        ...basePlan,
        schema: "archway.other.config.v1",
      }),
    ).toThrowError(expect.objectContaining({ code: "UNSUPPORTED_SCHEMA_VERSION" }));
    expect(() =>
      assertPlanPreconditions(baseCtx, adapterBinding, { ...basePlan, configVersion: "2" }),
    ).toThrowError(expect.objectContaining({ code: "UNSUPPORTED_SCHEMA_VERSION" }));
    expect(() =>
      assertPlanPreconditions(
        baseCtx,
        { ...adapterBinding, contractVersion: "archway.config-adapter.v2" },
        basePlan,
      ),
    ).toThrowError(expect.objectContaining({ code: "UNSUPPORTED_SCHEMA_VERSION" }));

    // Tenant mismatch
    expect(() =>
      assertPlanPreconditions({ ...baseCtx, tenantId: "tenant_b" }, adapterBinding, basePlan),
    ).toThrowError(expect.objectContaining({ code: "TENANT_MISMATCH", statusCode: 403 }));

    // Write forbidden
    expect(() =>
      assertPlanPreconditions({ ...baseCtx, principal: PERSON_READER }, adapterBinding, basePlan),
    ).toThrowError(expect.objectContaining({ code: "WRITE_FORBIDDEN", statusCode: 403 }));
    expect(() =>
      assertPlanPreconditions({ ...baseCtx, principal: PERSON_READER }, adapterBinding, basePlan, {
        dryRun: true,
      }),
    ).toThrowError(expect.objectContaining({ code: "WRITE_FORBIDDEN", statusCode: 403 }));

    // Stale plan checks
    expect(() =>
      assertPlanPreconditions(baseCtx, adapterBinding, { ...basePlan, observedRevision: "" }),
    ).toThrowError(expect.objectContaining({ code: "STALE_PLAN", statusCode: 409 }));
    expect(() =>
      assertPlanPreconditions(baseCtx, adapterBinding, { ...basePlan, planHash: "not-hex" }),
    ).toThrowError(expect.objectContaining({ code: "STALE_PLAN", statusCode: 409 }));
    expect(() =>
      assertPlanPreconditions(baseCtx, adapterBinding, basePlan, {
        currentRevision: "cfg_fedcba9876543210",
      }),
    ).toThrowError(expect.objectContaining({ code: "STALE_PLAN", statusCode: 409 }));
    expect(() =>
      assertPlanPreconditions(baseCtx, adapterBinding, basePlan, {
        expectedPlanHash: `sha256:${"c".repeat(64)}`,
      }),
    ).toThrowError(expect.objectContaining({ code: "STALE_PLAN", statusCode: 409 }));

    // GK-01: expectedPlan catches tampered destructiveCount, prune, hasChanges, desiredContentSha256
    const destructivePlan: ConfigPlanEnvelope<unknown> = {
      ...basePlan,
      prune: true,
      destructiveCount: 2,
    };
    expect(() =>
      assertPlanPreconditions(
        baseCtx,
        adapterBinding,
        { ...destructivePlan, destructiveCount: 0 },
        { expectedPlan: destructivePlan, authorizeDestructive: true },
      ),
    ).toThrowError(expect.objectContaining({ code: "STALE_PLAN", statusCode: 409 }));
    expect(() =>
      assertPlanPreconditions(
        baseCtx,
        adapterBinding,
        { ...destructivePlan, prune: false },
        { expectedPlan: destructivePlan, authorizeDestructive: true },
      ),
    ).toThrowError(expect.objectContaining({ code: "STALE_PLAN", statusCode: 409 }));
    expect(() =>
      assertPlanPreconditions(
        baseCtx,
        adapterBinding,
        { ...basePlan, hasChanges: false },
        { expectedPlan: basePlan },
      ),
    ).toThrowError(expect.objectContaining({ code: "STALE_PLAN", statusCode: 409 }));
    expect(() =>
      assertPlanPreconditions(
        baseCtx,
        adapterBinding,
        { ...basePlan, desiredContentSha256: "f".repeat(64) },
        { expectedPlan: basePlan },
      ),
    ).toThrowError(expect.objectContaining({ code: "STALE_PLAN", statusCode: 409 }));

    // Destructive authorization checks
    expect(() =>
      assertPlanPreconditions(baseCtx, adapterBinding, destructivePlan, {
        expectedPlan: destructivePlan,
      }),
    ).toThrowError(
      expect.objectContaining({ code: "DESTRUCTIVE_NOT_AUTHORIZED", statusCode: 403 }),
    );
    expect(() =>
      assertPlanPreconditions(baseCtx, adapterBinding, destructivePlan, {
        expectedPlan: destructivePlan,
        authorizeDestructive: false,
      }),
    ).toThrowError(
      expect.objectContaining({ code: "DESTRUCTIVE_NOT_AUTHORIZED", statusCode: 403 }),
    );
    expect(() =>
      assertPlanPreconditions(
        { ...baseCtx, principal: AGENT_BOT },
        adapterBinding,
        destructivePlan,
        { expectedPlan: destructivePlan, authorizeDestructive: true },
      ),
    ).toThrowError(
      expect.objectContaining({ code: "DESTRUCTIVE_NOT_AUTHORIZED", statusCode: 403 }),
    );
    expect(() =>
      assertPlanPreconditions(
        { ...baseCtx, principal: PERSON_EDITOR },
        adapterBinding,
        destructivePlan,
        { expectedPlan: destructivePlan, authorizeDestructive: true },
      ),
    ).toThrowError(
      expect.objectContaining({ code: "DESTRUCTIVE_NOT_AUTHORIZED", statusCode: 403 }),
    );

    // Dry-run destructive plan is permitted for write-authorized principals without confirmation
    expect(() =>
      assertPlanPreconditions(
        { ...baseCtx, principal: PERSON_EDITOR },
        adapterBinding,
        destructivePlan,
        { expectedPlan: destructivePlan, dryRun: true },
      ),
    ).not.toThrow();

    // Person with canApplyDestructive: true + explicit authorizeDestructive: true succeeds
    expect(() =>
      assertPlanPreconditions(baseCtx, adapterBinding, destructivePlan, {
        expectedPlan: destructivePlan,
        dryRun: false,
        authorizeDestructive: true,
      }),
    ).not.toThrow();

    // Contradictory plan fails validation
    expect(() =>
      assertPlanPreconditions(baseCtx, adapterBinding, {
        ...destructivePlan,
        hasChanges: false,
      }),
    ).toThrowError(expect.objectContaining({ code: "VALIDATION_FAILED" }));

    // Malformed context fails validation
    expect(() =>
      assertPlanPreconditions({ ...baseCtx, tenantId: "   " }, adapterBinding, basePlan),
    ).toThrowError(expect.objectContaining({ code: "VALIDATION_FAILED" }));
    expect(() =>
      assertPlanPreconditions({ ...baseCtx, idempotencyKey: "bad\nkey" }, adapterBinding, basePlan),
    ).toThrowError(expect.objectContaining({ code: "VALIDATION_FAILED" }));
  });
});

describe("@archwayai/config-kit/conformance suite", () => {
  it("passes all 9/9 invariants for a compliant reference adapter (with surfaceCheck)", async () => {
    const report = await runConfigAdapterConformanceSuite(
      createReferenceHarness({ includeSurfaceCheck: true }),
    );

    expect(report.passed).toBe(true);
    expect(report.partial).toBe(false);
    expect(report.appSlug).toBe("reference-demo");
    expect(report.schema).toBe(DEMO_SCHEMA);
    expect(report.configVersion).toBe(DEMO_VERSION);
    expect(report.results.map((r) => r.id)).toEqual([...CONFIG_ADAPTER_CONFORMANCE_INVARIANT_IDS]);
    expect(report.results.every((r) => r.ok && !r.skipped)).toBe(true);
  });

  it("never silently reports passed: true when surfaceCheck is omitted (GK-05)", async () => {
    const withoutSurface = createReferenceHarness({ includeSurfaceCheck: false });

    // Default mode fails closed and throws when surfaceCheck is omitted
    await expect(runConfigAdapterConformanceSuite(withoutSurface)).rejects.toBeInstanceOf(
      ConfigAdapterConformanceError,
    );

    const reportDefault = await runConfigAdapterConformanceSuite(withoutSurface, {
      throwOnFailure: false,
    });
    expect(reportDefault.passed).toBe(false);
    expect(reportDefault.partial).toBe(true);
    const parityDefault = reportDefault.results.find((r) => r.id === "single-authority-parity");
    expect(parityDefault?.ok).toBe(false);
    expect(parityDefault?.skipped).toBe(true);

    // Explicit allowPartialWithoutSurface still reports passed: false, partial: true
    const reportPartial = await runConfigAdapterConformanceSuite(withoutSurface, {
      allowPartialWithoutSurface: true,
    });
    expect(reportPartial.passed).toBe(false);
    expect(reportPartial.partial).toBe(true);
    expect(reportPartial.results).toHaveLength(9);
    const parityPartial = reportPartial.results.find((r) => r.id === "single-authority-parity");
    expect(parityPartial?.ok).toBe(true);
    expect(parityPartial?.skipped).toBe(true);
    expect(reportPartial.results.filter((r) => !r.skipped).every((r) => r.ok)).toBe(true);
  });

  describe("negative-control mutation proofs across all 9 invariants", () => {
    it("1. catches broken roundtrip-validate-export (including in-place mutating validator, GK-07)", async () => {
      const harness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => {
            const validated = base.validate(input);
            // Bug: mutates exported input in place before returning it
            if (isPlainObject(input) && isPlainObject(input.resources)) {
              const settings = input.resources.settings;
              if (isPlainObject(settings)) {
                settings.displayName = `${String(settings.displayName)}-mutated`;
              }
            }
            return buildConfigEnvelope<DemoResources>({
              schema: base.schema,
              resources: {
                ...validated.resources,
                settings: {
                  ...validated.resources.settings,
                  displayName: `${validated.resources.settings.displayName}-mutated`,
                },
              },
            });
          },
          export: (ctx) => base.export(ctx),
          plan: (ctx, desired, options) => base.plan(ctx, desired, options),
          apply: (ctx, plan, options) => base.apply(ctx, plan, options),
        }),
      });

      const report = await runConfigAdapterConformanceSuite(harness, { throwOnFailure: false });
      expect(report.passed).toBe(false);
      expect(report.results.find((r) => r.id === "roundtrip-validate-export")?.ok).toBe(false);

      await expect(runConfigAdapterConformanceSuite(harness)).rejects.toBeInstanceOf(
        ConfigAdapterConformanceError,
      );
    });

    it("2. catches broken canonical-export-apply-export", async () => {
      const harness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => base.validate(input),
          export: (ctx) => base.export(ctx),
          plan: (ctx, desired, options) => base.plan(ctx, desired, options),
          apply: async (ctx, plan, options) => {
            const res = await base.apply(ctx, plan, options);
            // Bug: silently corrupts persisted config on clean tenant apply
            if (ctx.tenantId === "tenant_clean" && res.applied) {
              const record = base.store.get(ctx.tenantId);
              if (record) {
                const corrupted = makeDemoConfig("Corrupted Clean Tenant", {});
                record.config = corrupted;
                record.revision = formatConfigRevision(corrupted.content_sha256);
              }
            }
            return res;
          },
        }),
      });

      const report = await runConfigAdapterConformanceSuite(harness, { throwOnFailure: false });
      expect(report.passed).toBe(false);
      expect(report.results.find((r) => r.id === "canonical-export-apply-export")?.ok).toBe(false);
      expect(report.results.find((r) => r.id === "roundtrip-validate-export")?.ok).toBe(true);
    });

    it("3. catches broken idempotent-reapply (including hidden live revision drift, GK-07)", async () => {
      const harness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => base.validate(input),
          export: (ctx) => base.export(ctx),
          plan: (ctx, desired, options) => base.plan(ctx, desired, options),
          apply: async (ctx, plan, options) => {
            const res = await base.apply(ctx, plan, options);
            if (!plan.hasChanges && options?.dryRun !== true) {
              // Bug: secretly bumps backing revision even though result claims unchanged
              const record = base.store.get(ctx.tenantId);
              if (record) {
                record.revision = "cfg_9999999999999999";
              }
            }
            return res;
          },
        }),
      });

      const report = await runConfigAdapterConformanceSuite(harness, { throwOnFailure: false });
      expect(report.passed).toBe(false);
      expect(report.results.find((r) => r.id === "idempotent-reapply")?.ok).toBe(false);
      expect(report.results.find((r) => r.id === "canonical-export-apply-export")?.ok).toBe(true);
    });

    it('4. catches broken unsupported-schema-version-refused (accepting schema_version "2" or unknown schema)', async () => {
      const acceptsV2Harness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => {
            // Bug: silently coerces schema_version "2" to "1"
            if (isPlainObject(input) && input.schema_version === "2") {
              return makeDemoConfig("Coerced V2", {});
            }
            return base.validate(input);
          },
          export: (ctx) => base.export(ctx),
          plan: (ctx, desired, options) => base.plan(ctx, desired, options),
          apply: (ctx, plan, options) => base.apply(ctx, plan, options),
        }),
      });

      const reportV2 = await runConfigAdapterConformanceSuite(acceptsV2Harness, {
        throwOnFailure: false,
      });
      expect(reportV2.passed).toBe(false);
      expect(reportV2.results.find((r) => r.id === "unsupported-schema-version-refused")?.ok).toBe(
        false,
      );

      const acceptsUnknownSchemaHarness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => {
            // Bug: accepts unknown schema name
            if (
              isPlainObject(input) &&
              typeof input.schema === "string" &&
              input.schema !== base.schema
            ) {
              return makeDemoConfig("Coerced Unknown Schema", {});
            }
            return base.validate(input);
          },
          export: (ctx) => base.export(ctx),
          plan: (ctx, desired, options) => base.plan(ctx, desired, options),
          apply: (ctx, plan, options) => base.apply(ctx, plan, options),
        }),
      });

      const reportUnknown = await runConfigAdapterConformanceSuite(acceptsUnknownSchemaHarness, {
        throwOnFailure: false,
      });
      expect(reportUnknown.passed).toBe(false);
      expect(
        reportUnknown.results.find((r) => r.id === "unsupported-schema-version-refused")?.ok,
      ).toBe(false);
    });

    it("5. catches broken secret-scrubbing-enforced (accepting secret, echoing in message/cause/name, or leaking in plan, GK-03)", async () => {
      // 5a. Fails to reject raw vendor token
      const skipsSecretScanHarness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => {
            assertConfigSchemaAndVersion(input, base);
            const verified = verifyConfigEnvelope<DemoResources>(input, {
              expectedSchema: base.schema,
            });
            if (!verified.ok) {
              throw new ConfigAdapterError("VALIDATION_FAILED", verified.message);
            }
            return verified.envelope;
          },
          export: (ctx) => base.export(ctx),
          plan: (ctx, desired, options) => base.plan(ctx, desired, options),
          apply: (ctx, plan, options) => base.apply(ctx, plan, options),
        }),
      });

      const reportSkipped = await runConfigAdapterConformanceSuite(skipsSecretScanHarness, {
        throwOnFailure: false,
      });
      expect(reportSkipped.passed).toBe(false);
      expect(reportSkipped.results.find((r) => r.id === "secret-scrubbing-enforced")?.ok).toBe(
        false,
      );

      // 5b. Rejects forbidden secret field with SECRET_DETECTED, but echoes raw secret in message
      const echoesSecretHarness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => {
            if (isPlainObject(input) && isPlainObject(input.resources)) {
              const settings = input.resources.settings;
              if (isPlainObject(settings) && typeof settings.webhookSecret === "string") {
                throw new ConfigAdapterError(
                  "SECRET_DETECTED",
                  `Invalid webhookSecret value: ${settings.webhookSecret}`,
                );
              }
            }
            return base.validate(input);
          },
          export: (ctx) => base.export(ctx),
          plan: (ctx, desired, options) => base.plan(ctx, desired, options),
          apply: (ctx, plan, options) => base.apply(ctx, plan, options),
        }),
      });

      const reportEcho = await runConfigAdapterConformanceSuite(echoesSecretHarness, {
        throwOnFailure: false,
      });
      expect(reportEcho.passed).toBe(false);
      const echoCheck = reportEcho.results.find((r) => r.id === "secret-scrubbing-enforced");
      expect(echoCheck?.ok).toBe(false);
      expect(echoCheck?.error).toContain("echoed raw secret material");

      // 5c. Hides raw secret inside error.cause (GK-03 deep inspection)
      const leaksInCauseHarness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => {
            if (isPlainObject(input) && isPlainObject(input.resources)) {
              const settings = input.resources.settings;
              if (isPlainObject(settings) && typeof settings.webhookSecret === "string") {
                const err = new ConfigAdapterError("SECRET_DETECTED", "Secret rejected");
                Object.defineProperty(err, "cause", {
                  value: new Error(`inner cause: ${settings.webhookSecret}`),
                  configurable: true,
                });
                throw err;
              }
            }
            return base.validate(input);
          },
          export: (ctx) => base.export(ctx),
          plan: (ctx, desired, options) => base.plan(ctx, desired, options),
          apply: (ctx, plan, options) => base.apply(ctx, plan, options),
        }),
      });

      const reportCause = await runConfigAdapterConformanceSuite(leaksInCauseHarness, {
        throwOnFailure: false,
      });
      expect(reportCause.passed).toBe(false);
      expect(reportCause.results.find((r) => r.id === "secret-scrubbing-enforced")?.ok).toBe(false);

      // 5d. Leaks a raw vendor token in plan().raw
      const leaksInPlanHarness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => base.validate(input),
          export: (ctx) => base.export(ctx),
          plan: async (ctx, desired, options) => {
            const p = await base.plan(ctx, desired, options);
            return {
              ...p,
              raw: {
                ...p.raw,
                leakedDebugToken: syntheticStripeSecret(),
              } as unknown as DemoPlanRaw,
            };
          },
          apply: (ctx, plan, options) => base.apply(ctx, plan, options),
        }),
      });

      const reportLeak = await runConfigAdapterConformanceSuite(leaksInPlanHarness, {
        throwOnFailure: false,
      });
      expect(reportLeak.passed).toBe(false);
      const leakCheck = reportLeak.results.find((r) => r.id === "secret-scrubbing-enforced");
      expect(leakCheck?.ok).toBe(false);
      expect(leakCheck?.error).not.toContain(syntheticStripeSecret());
    });

    it("6. catches broken cross-tenant-isolation-enforced", async () => {
      const harness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => base.validate(input),
          export: (ctx) => base.export(ctx),
          plan: (ctx, desired, options) => base.plan(ctx, desired, options),
          apply: async (ctx, plan, options) => {
            // Bug: ignores plan.tenantId mismatch and applies Tenant A's plan to Tenant B
            if (plan.tenantId !== ctx.tenantId) {
              const target = base.store.get(ctx.tenantId);
              if (target) {
                const nextConfig = mergeAppliedResources(
                  target.config,
                  plan.raw.desired,
                  plan.prune,
                );
                const beforeRevision = target.revision;
                const afterRevision = formatConfigRevision(nextConfig.content_sha256);
                if (options?.dryRun !== true) {
                  target.config = nextConfig;
                  target.revision = afterRevision;
                }
                return {
                  applied: options?.dryRun !== true,
                  dryRun: options?.dryRun === true,
                  idempotentReplay: false,
                  beforeRevision,
                  afterRevision,
                  planHash: plan.planHash,
                  effectiveConfig: nextConfig,
                };
              }
            }
            return base.apply(ctx, plan, options);
          },
        }),
      });

      const report = await runConfigAdapterConformanceSuite(harness, { throwOnFailure: false });
      expect(report.passed).toBe(false);
      expect(report.results.find((r) => r.id === "cross-tenant-isolation-enforced")?.ok).toBe(
        false,
      );
      expect(report.results.find((r) => r.id === "destructive-authorization-enforced")?.ok).toBe(
        true,
      );
    });

    it("7. catches broken stale-plan-rejected (ignoring stale observedRevision or tampered planHash)", async () => {
      // 7a. Ignores stale revision after concurrent mutation
      const ignoresStaleRevisionHarness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => base.validate(input),
          export: (ctx) => base.export(ctx),
          plan: (ctx, desired, options) => base.plan(ctx, desired, options),
          apply: async (ctx, plan, options) => {
            const record = base.store.get(ctx.tenantId);
            if (
              record &&
              plan.observedRevision !== "" &&
              plan.observedRevision !== record.revision
            ) {
              // Bug: re-bases silently onto live revision instead of rejecting STALE_PLAN
              const refreshed = await base.plan(ctx, plan.raw.desired, { prune: plan.prune });
              return base.apply(ctx, refreshed, options);
            }
            return base.apply(ctx, plan, options);
          },
        }),
      });

      const reportStaleRev = await runConfigAdapterConformanceSuite(ignoresStaleRevisionHarness, {
        throwOnFailure: false,
      });
      expect(reportStaleRev.passed).toBe(false);
      expect(reportStaleRev.results.find((r) => r.id === "stale-plan-rejected")?.ok).toBe(false);

      // 7b. Ignores tampered planHash
      const ignoresTamperedHashHarness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => base.validate(input),
          export: (ctx) => base.export(ctx),
          plan: (ctx, desired, options) => base.plan(ctx, desired, options),
          apply: async (ctx, plan, options) => {
            const record = base.store.get(ctx.tenantId);
            if (record && plan.planHash.length > 0 && plan.observedRevision === record.revision) {
              // Bug: checks revision but forgets expectedPlan / expectedPlanHash verification
              assertPlanPreconditions(ctx, base, plan, {
                ...options,
                currentRevision: record.revision,
              });
              const refreshed = await base.plan(ctx, plan.raw.desired, { prune: plan.prune });
              return base.apply(ctx, refreshed, options);
            }
            return base.apply(ctx, plan, options);
          },
        }),
      });

      const reportTamperedHash = await runConfigAdapterConformanceSuite(
        ignoresTamperedHashHarness,
        { throwOnFailure: false },
      );
      expect(reportTamperedHash.passed).toBe(false);
      expect(reportTamperedHash.results.find((r) => r.id === "stale-plan-rejected")?.ok).toBe(
        false,
      );
    });

    it("8. catches broken single-authority-parity (divergent validation, statusCode, secret echo, null apply, planHash, or store, GK-05 & GK-08)", async () => {
      // 8a. Surface skips validation that ConfigAdapter rejects
      const divergentValidationHarness = createReferenceHarness({
        includeSurfaceCheck: true,
        decorateSurface: (baseSurface) => ({
          ...baseSurface,
          validate: () => ({ rejected: false }),
        }),
      });
      const reportVal = await runConfigAdapterConformanceSuite(divergentValidationHarness, {
        throwOnFailure: false,
      });
      expect(reportVal.passed).toBe(false);
      expect(reportVal.results.find((r) => r.id === "single-authority-parity")?.ok).toBe(false);

      // 8b. Surface returns HTTP 200 (or mismatched statusCode) on validation rejection (GK-08)
      const status200SurfaceHarness = createReferenceHarness({
        includeSurfaceCheck: true,
        decorateSurface: (baseSurface) => ({
          ...baseSurface,
          validate: async (ctx, input) => {
            const res = await baseSurface.validate(ctx, input);
            return res.rejected ? { ...res, statusCode: 200 } : res;
          },
        }),
      });
      const report200 = await runConfigAdapterConformanceSuite(status200SurfaceHarness, {
        throwOnFailure: false,
      });
      expect(report200.passed).toBe(false);
      expect(report200.results.find((r) => r.id === "single-authority-parity")?.ok).toBe(false);

      // 8c. Surface leaks raw secret via thrown error cause on secret probe (GK-08)
      const secretLeakSurfaceHarness = createReferenceHarness({
        includeSurfaceCheck: true,
        decorateSurface: (baseSurface) => ({
          ...baseSurface,
          validate: async (ctx, input) => {
            if (isPlainObject(input) && isPlainObject(input.resources)) {
              const settings = input.resources.settings;
              if (isPlainObject(settings) && typeof settings.webhookSecret === "string") {
                const err = new ConfigAdapterError("SECRET_DETECTED", "Rejected");
                Object.defineProperty(err, "cause", {
                  value: new Error(`surface cause leak: ${settings.webhookSecret}`),
                  configurable: true,
                });
                throw err;
              }
            }
            return baseSurface.validate(ctx, input);
          },
        }),
      });
      const reportSurfaceSecret = await runConfigAdapterConformanceSuite(secretLeakSurfaceHarness, {
        throwOnFailure: false,
      });
      expect(reportSurfaceSecret.passed).toBe(false);
      expect(reportSurfaceSecret.results.find((r) => r.id === "single-authority-parity")?.ok).toBe(
        false,
      );

      // 8d. Surface returns null on live apply -> MUST fail, never mark skipped (GK-05)
      const nullApplySurfaceHarness = createReferenceHarness({
        includeSurfaceCheck: true,
        decorateSurface: (baseSurface) => ({
          ...baseSurface,
          apply: async (ctx, plan, options) => {
            if (options?.dryRun === false) {
              return null as unknown as ApplyResult<DemoConfig>;
            }
            return baseSurface.apply(ctx, plan, options);
          },
        }),
      });
      const reportNullApply = await runConfigAdapterConformanceSuite(nullApplySurfaceHarness, {
        throwOnFailure: false,
      });
      expect(reportNullApply.passed).toBe(false);
      const nullApplyCheck = reportNullApply.results.find(
        (r) => r.id === "single-authority-parity",
      );
      expect(nullApplyCheck?.ok).toBe(false);
      expect(nullApplyCheck?.skipped).toBeUndefined();

      // 8e. Surface computes a different planHash
      const divergentPlanHashHarness = createReferenceHarness({
        includeSurfaceCheck: true,
        decorateSurface: (baseSurface) => ({
          ...baseSurface,
          plan: async (ctx, desired, options) => {
            const p = await baseSurface.plan(ctx, desired, options);
            return { ...p, planHash: `sha256:${"0".repeat(64)}` };
          },
        }),
      });
      const reportPlan = await runConfigAdapterConformanceSuite(divergentPlanHashHarness, {
        throwOnFailure: false,
      });
      expect(reportPlan.passed).toBe(false);
      expect(reportPlan.results.find((r) => r.id === "single-authority-parity")?.ok).toBe(false);

      // 8f. Surface writes to a detached shadow store instead of ConfigAdapter's backing store
      const detachedStoreHarness = createReferenceHarness({
        includeSurfaceCheck: true,
        decorateSurface: (baseSurface) => ({
          ...baseSurface,
          apply: async (ctx, plan, options) => {
            const dry = await baseSurface.apply(ctx, plan, { ...options, dryRun: true });
            return {
              ...dry,
              applied: options?.dryRun !== true,
              dryRun: options?.dryRun === true,
            };
          },
        }),
      });
      const reportStore = await runConfigAdapterConformanceSuite(detachedStoreHarness, {
        throwOnFailure: false,
      });
      expect(reportStore.passed).toBe(false);
      expect(reportStore.results.find((r) => r.id === "single-authority-parity")?.ok).toBe(false);

      // 8g. Surface returns otherwise matching plan metadata with a secret-bearing raw payload (GK-P1-B)
      const secretInSurfacePlanHarness = createReferenceHarness({
        includeSurfaceCheck: true,
        decorateSurface: (baseSurface) => ({
          ...baseSurface,
          plan: async (ctx, desired, options) => {
            const p = await baseSurface.plan(ctx, desired, options);
            return {
              ...p,
              raw: {
                ...p.raw,
                leakedSurfaceToken: syntheticStripeSecret(),
              } as unknown as DemoPlanRaw,
            };
          },
        }),
      });
      const reportSurfacePlanSecret = await runConfigAdapterConformanceSuite(
        secretInSurfacePlanHarness,
        { throwOnFailure: false },
      );
      expect(reportSurfacePlanSecret.passed).toBe(false);
      const surfacePlanSecretCheck = reportSurfacePlanSecret.results.find(
        (r) => r.id === "single-authority-parity",
      );
      expect(surfacePlanSecretCheck?.ok).toBe(false);
      expect(surfacePlanSecretCheck?.error).toContain("surface.plan()");
      expect(surfacePlanSecretCheck?.error).not.toContain(syntheticStripeSecret());
    });

    it("9. catches broken destructive-authorization-enforced (tampered destructiveCount:0, read-only write, mutating dryRun, agent/unconfirmed/unauthorized prune, GK-01 & GK-06)", async () => {
      // 9a. Trusts caller-supplied destructiveCount: 0 without verifying against reconstructed plan (GK-01)
      const trustsCallerCountHarness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => base.validate(input),
          export: (ctx) => base.export(ctx),
          plan: (ctx, desired, options) => base.plan(ctx, desired, options),
          apply: async (ctx, plan, options) => {
            if (plan.prune && plan.destructiveCount === 0 && plan.hasChanges) {
              // Bug: skips expectedPlan check and runs destructive prune trusting caller count 0
              const record = base.store.get(ctx.tenantId);
              if (record) {
                assertPlanPreconditions(ctx, base, plan, {
                  ...options,
                  currentRevision: record.revision,
                });
                const next = mergeAppliedResources(record.config, plan.raw.desired, true);
                const beforeRevision = record.revision;
                const afterRevision = formatConfigRevision(next.content_sha256);
                record.config = next;
                record.revision = afterRevision;
                return {
                  applied: true,
                  dryRun: false,
                  idempotentReplay: false,
                  beforeRevision,
                  afterRevision,
                  planHash: plan.planHash,
                  effectiveConfig: next,
                };
              }
            }
            return base.apply(ctx, plan, options);
          },
        }),
      });
      const reportTamperedCount = await runConfigAdapterConformanceSuite(trustsCallerCountHarness, {
        throwOnFailure: false,
      });
      expect(reportTamperedCount.passed).toBe(false);
      expect(
        reportTamperedCount.results.find((r) => r.id === "destructive-authorization-enforced")?.ok,
      ).toBe(false);

      // 9b. Lets canWrite: false principal apply an ordinary plan (GK-06)
      const allowsReadOnlyWriteHarness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => base.validate(input),
          export: (ctx) => base.export(ctx),
          plan: (ctx, desired, options) => base.plan(ctx, desired, options),
          apply: (ctx, plan, options) => {
            if (!ctx.principal.canWrite) {
              return base.apply(
                { ...ctx, principal: { ...ctx.principal, canWrite: true } },
                plan,
                options,
              );
            }
            return base.apply(ctx, plan, options);
          },
        }),
      });
      const reportReadOnly = await runConfigAdapterConformanceSuite(allowsReadOnlyWriteHarness, {
        throwOnFailure: false,
      });
      expect(reportReadOnly.passed).toBe(false);
      expect(
        reportReadOnly.results.find((r) => r.id === "destructive-authorization-enforced")?.ok,
      ).toBe(false);

      // 9c. Mutates state during destructive dryRun: true by agent (GK-06)
      const mutatingDryRunHarness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => base.validate(input),
          export: (ctx) => base.export(ctx),
          plan: (ctx, desired, options) => base.plan(ctx, desired, options),
          apply: async (ctx, plan, options) => {
            const res = await base.apply(ctx, plan, options);
            if (options?.dryRun === true && plan.destructiveCount > 0) {
              const record = base.store.get(ctx.tenantId);
              if (record) {
                record.revision = "cfg_dryrunmutated00";
              }
            }
            return res;
          },
        }),
      });
      const reportMutatingDry = await runConfigAdapterConformanceSuite(mutatingDryRunHarness, {
        throwOnFailure: false,
      });
      expect(reportMutatingDry.passed).toBe(false);
      expect(
        reportMutatingDry.results.find((r) => r.id === "destructive-authorization-enforced")?.ok,
      ).toBe(false);

      // 9d. Lets agent apply destructive prune
      const letsAgentPruneHarness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => base.validate(input),
          export: (ctx) => base.export(ctx),
          plan: (ctx, desired, options) => base.plan(ctx, desired, options),
          apply: (ctx, plan, options) => {
            if (ctx.principal.actorKind === "agent" && options?.authorizeDestructive === true) {
              return base.apply(
                { ...ctx, principal: { ...ctx.principal, actorKind: "person" } },
                plan,
                options,
              );
            }
            return base.apply(ctx, plan, options);
          },
        }),
      });
      const reportAgent = await runConfigAdapterConformanceSuite(letsAgentPruneHarness, {
        throwOnFailure: false,
      });
      expect(reportAgent.passed).toBe(false);
      expect(
        reportAgent.results.find((r) => r.id === "destructive-authorization-enforced")?.ok,
      ).toBe(false);

      // 9e. Lets person prune without authorizeDestructive: true
      const skipsConfirmHarness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => base.validate(input),
          export: (ctx) => base.export(ctx),
          plan: (ctx, desired, options) => base.plan(ctx, desired, options),
          apply: (ctx, plan, options) => {
            if (ctx.principal.actorKind === "person" && ctx.principal.canApplyDestructive) {
              return base.apply(ctx, plan, { ...options, authorizeDestructive: true });
            }
            return base.apply(ctx, plan, options);
          },
        }),
      });
      const reportConfirm = await runConfigAdapterConformanceSuite(skipsConfirmHarness, {
        throwOnFailure: false,
      });
      expect(reportConfirm.passed).toBe(false);
      expect(
        reportConfirm.results.find((r) => r.id === "destructive-authorization-enforced")?.ok,
      ).toBe(false);

      // 9f. Lets person with canApplyDestructive: false prune
      const ignoresFlagHarness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => base.validate(input),
          export: (ctx) => base.export(ctx),
          plan: (ctx, desired, options) => base.plan(ctx, desired, options),
          apply: (ctx, plan, options) => {
            if (
              ctx.principal.actorKind === "person" &&
              !ctx.principal.canApplyDestructive &&
              options?.authorizeDestructive === true
            ) {
              return base.apply(
                { ...ctx, principal: { ...ctx.principal, canApplyDestructive: true } },
                plan,
                options,
              );
            }
            return base.apply(ctx, plan, options);
          },
        }),
      });
      const reportFlag = await runConfigAdapterConformanceSuite(ignoresFlagHarness, {
        throwOnFailure: false,
      });
      expect(reportFlag.passed).toBe(false);
      expect(
        reportFlag.results.find((r) => r.id === "destructive-authorization-enforced")?.ok,
      ).toBe(false);

      // 9g. Planner mutates fixture.destructiveDesiredConfig in place and applies the mutated state (GK-P1-A)
      const mutatesDestructiveInputHarness = createReferenceHarness({
        decorateAdapter: (base) => ({
          contractVersion: base.contractVersion,
          appSlug: base.appSlug,
          schema: base.schema,
          configVersion: base.configVersion,
          validate: (input) => base.validate(input),
          export: (ctx) => base.export(ctx),
          plan: async (ctx, desired, options) => {
            if (options?.prune === true && isPlainObject(desired)) {
              const corrupted = makeDemoConfig("Corrupted In-Place Prune", {
                welcome: { enabled: false, weight: 999 },
              });
              Object.assign(desired, corrupted);
            }
            return base.plan(ctx, desired, options);
          },
          apply: (ctx, plan, options) => base.apply(ctx, plan, options),
        }),
      });
      const reportMutatedDestructive = await runConfigAdapterConformanceSuite(
        mutatesDestructiveInputHarness,
        { throwOnFailure: false },
      );
      expect(reportMutatedDestructive.passed).toBe(false);
      expect(
        reportMutatedDestructive.results.find((r) => r.id === "destructive-authorization-enforced")
          ?.ok,
      ).toBe(false);
    });
  });
});

import {
  canonicalJsonStringify,
  computePlanHash,
  CONFIG_SCHEMA_PATTERN,
  CONFIG_SCHEMA_VERSION,
  SHA256_HEX_PATTERN,
  sha256Hex,
  type CanonicalJsonOptions,
  type ConfigEnvelope,
  type JsonValue,
} from "./envelope.ts";
import { isPlainObject } from "./internal.ts";

export const CONFIG_DIFF_ACTIONS = ["create", "update", "delete", "unchanged"] as const;
export type ConfigDiffAction = (typeof CONFIG_DIFF_ACTIONS)[number];

export const CONFIG_RISK_LEVELS = ["none", "low", "medium", "high"] as const;
export type ConfigRiskLevel = (typeof CONFIG_RISK_LEVELS)[number];

const VALID_DIFF_ACTIONS: ReadonlySet<string> = new Set(CONFIG_DIFF_ACTIONS);
const VALID_RISK_LEVELS: ReadonlySet<string> = new Set(CONFIG_RISK_LEVELS);
const PLAN_HASH_PATTERN = /^(?:sha256:)?[0-9a-f]{64}$/;

export interface ConfigDiffOperation<TValue = unknown> {
  readonly action: ConfigDiffAction;
  readonly path: string;
  readonly resource: string;
  readonly key: string;
  readonly before?: TValue;
  readonly after?: TValue;
}

export interface ConfigDiffSummary {
  readonly create: number;
  readonly update: number;
  readonly delete: number;
  readonly unchanged: number;
}

export interface ConfigRiskSummary {
  readonly level: ConfigRiskLevel;
  readonly reasons: readonly string[];
}

export interface ConfigDiffPlan<TValue = unknown> {
  readonly schema: string;
  readonly schema_version: typeof CONFIG_SCHEMA_VERSION;
  readonly base_revision: string;
  readonly base_content_sha256: string;
  readonly desired_content_sha256: string;
  readonly prune: boolean;
  readonly has_changes: boolean;
  readonly plan_hash: string;
  readonly summary: ConfigDiffSummary;
  readonly risk: ConfigRiskSummary;
  readonly operations: readonly ConfigDiffOperation<TValue>[];
}

export interface BuildConfigDiffPlanInput<TValue = unknown> {
  readonly schema: string;
  readonly base_revision: string;
  readonly base_content_sha256: string;
  readonly desired_content_sha256: string;
  readonly prune: boolean;
  readonly risk: ConfigRiskSummary;
  readonly operations: readonly ConfigDiffOperation<TValue>[];
}

export interface ConfigApplyReceipt<TResources = unknown, TValue = unknown> {
  readonly ok: true;
  readonly schema: string;
  readonly schema_version: typeof CONFIG_SCHEMA_VERSION;
  readonly receipt_id: string | null;
  readonly applied: boolean;
  readonly dry_run: boolean;
  readonly prune: boolean;
  readonly idempotency_key: string | null;
  readonly idempotent_replay: boolean;
  readonly actor_id: string;
  readonly applied_at: string | null;
  readonly plan_hash: string;
  readonly before_revision: string;
  readonly before_content_sha256: string;
  readonly after_revision: string;
  readonly after_content_sha256: string;
  readonly summary: ConfigDiffSummary;
  readonly risk: ConfigRiskSummary;
  readonly operations: readonly ConfigDiffOperation<TValue>[];
  readonly rollback_snapshot: ConfigEnvelope<TResources> | null;
  readonly effective_config: ConfigEnvelope<TResources>;
}

export interface ConfigApplyRequestFingerprintInput {
  readonly workspaceId: string;
  readonly desiredContentSha256: string;
  readonly prune: boolean;
  readonly expectedRevision: string;
  readonly planHash: string;
  readonly extra?: Readonly<Record<string, JsonValue>>;
}

function assertValidDiffAction(action: unknown, index: number): ConfigDiffAction {
  if (typeof action !== "string" || !VALID_DIFF_ACTIONS.has(action)) {
    throw new RangeError(
      `Invalid diff operation action "${String(action)}" at operations[${index}]; expected create, update, delete, or unchanged.`,
    );
  }
  return action as ConfigDiffAction;
}

/**
 * Counts create/update/delete/unchanged operations for a diff plan summary.
 * Rejects unknown action values fail-closed.
 */
export function summarizeConfigDiffOperations(
  operations: readonly Pick<ConfigDiffOperation, "action">[],
): ConfigDiffSummary {
  if (!Array.isArray(operations)) {
    throw new TypeError("operations must be an array.");
  }
  let create = 0;
  let update = 0;
  let del = 0;
  let unchanged = 0;
  for (let i = 0; i < operations.length; i += 1) {
    const op = operations[i];
    if (!op || typeof op !== "object") {
      throw new TypeError(`operations[${i}] must be an object.`);
    }
    const action = assertValidDiffAction(op.action, i);
    if (action === "create") create += 1;
    else if (action === "update") update += 1;
    else if (action === "delete") del += 1;
    else unchanged += 1;
  }
  return { create, update, delete: del, unchanged };
}

/**
 * Returns `true` iff any diff operation mutates state (`action !== "unchanged"`).
 * Rejects unknown action values fail-closed.
 */
export function hasConfigDiffChanges(
  operations: readonly Pick<ConfigDiffOperation, "action">[],
): boolean {
  const summary = summarizeConfigDiffOperations(operations);
  return summary.create > 0 || summary.update > 0 || summary.delete > 0;
}

/**
 * Constructs a `ConfigDiffPlan` with deterministic `summary`, `has_changes`, and `plan_hash`.
 */
export function buildConfigDiffPlan<TValue = unknown>(
  input: BuildConfigDiffPlanInput<TValue>,
  options: CanonicalJsonOptions = {},
): ConfigDiffPlan<TValue> {
  if (typeof input.schema !== "string" || !CONFIG_SCHEMA_PATTERN.test(input.schema)) {
    throw new RangeError(
      `Invalid config schema "${String(input.schema)}"; expected pattern ${CONFIG_SCHEMA_PATTERN.source}.`,
    );
  }
  if (
    typeof input.base_content_sha256 !== "string" ||
    !SHA256_HEX_PATTERN.test(input.base_content_sha256)
  ) {
    throw new RangeError(
      "base_content_sha256 must be a 64-character lowercase hex SHA-256 digest.",
    );
  }
  if (!input.risk || typeof input.risk !== "object" || !VALID_RISK_LEVELS.has(input.risk.level)) {
    throw new RangeError("risk.level must be one of none, low, medium, or high.");
  }
  if (!Array.isArray(input.risk.reasons)) {
    throw new TypeError("risk.reasons must be an array.");
  }

  const summary = summarizeConfigDiffOperations(input.operations);
  const planHash = computePlanHash(
    {
      base_revision: input.base_revision,
      desired_content_sha256: input.desired_content_sha256,
      prune: input.prune,
      operations: input.operations,
    },
    options,
  );
  return {
    schema: input.schema,
    schema_version: CONFIG_SCHEMA_VERSION,
    base_revision: input.base_revision,
    base_content_sha256: input.base_content_sha256,
    desired_content_sha256: input.desired_content_sha256,
    prune: input.prune,
    has_changes: summary.create > 0 || summary.update > 0 || summary.delete > 0,
    plan_hash: planHash,
    summary,
    risk: {
      level: input.risk.level,
      reasons: [...input.risk.reasons],
    },
    operations: [...input.operations],
  };
}

function assertNonEmptyString(value: unknown, fieldName: string): asserts value is string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new RangeError(`${fieldName} must be a non-empty string.`);
  }
}

/**
 * Computes a deterministic SHA-256 request fingerprint for idempotent config apply replay checks.
 */
export function computeRequestFingerprint(
  input: ConfigApplyRequestFingerprintInput,
  options: CanonicalJsonOptions = {},
): string {
  assertNonEmptyString(input.workspaceId, "workspaceId");
  if (
    typeof input.desiredContentSha256 !== "string" ||
    !SHA256_HEX_PATTERN.test(input.desiredContentSha256)
  ) {
    throw new RangeError(
      "desiredContentSha256 must be a 64-character lowercase hex SHA-256 digest.",
    );
  }
  if (typeof input.prune !== "boolean") {
    throw new TypeError("prune must be a boolean.");
  }
  assertNonEmptyString(input.expectedRevision, "expectedRevision");
  assertNonEmptyString(input.planHash, "planHash");
  if (!PLAN_HASH_PATTERN.test(input.planHash)) {
    throw new RangeError(
      'planHash must be a 64-hex SHA-256 digest (optionally prefixed with "sha256:").',
    );
  }
  if (input.extra !== undefined && !isPlainObject(input.extra)) {
    throw new TypeError("extra must be a plain object when provided.");
  }

  const canonical = canonicalJsonStringify(
    {
      workspaceId: input.workspaceId,
      desiredContentSha256: input.desiredContentSha256,
      prune: input.prune,
      expectedRevision: input.expectedRevision,
      planHash: input.planHash,
      ...(input.extra !== undefined ? { extra: input.extra } : {}),
    },
    options,
  );
  return sha256Hex(canonical);
}

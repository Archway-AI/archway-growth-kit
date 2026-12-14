// Config-driven Temporal adapter seam and dual-runtime WorkflowPort factory.
import { PostgresWorkflowRunner, type PostgresWorkflowRunnerOptions } from "./postgres-runner.ts";
import {
  snapshotAndValidateIdsOnlyPayload,
  type StartWorkflowRequest,
  type StartWorkflowResult,
  type WorkflowPort,
  type WorkflowRunRecord,
  type WorkflowStatus,
} from "./types.ts";

/** Minimal structural subset of `@temporalio/client`'s WorkflowClient so Temporal stays an optional cloud dependency. */
export interface TemporalWorkflowDescriptionLike {
  readonly type: string;
  readonly status: { readonly name: string };
  readonly startTime: Date;
  readonly closeTime?: Date;
  readonly memo?: Readonly<Record<string, unknown>>;
  readonly input?: Readonly<Record<string, unknown>>;
  readonly errorMessage?: string | null;
}

export interface TemporalWorkflowHandleLike {
  readonly workflowId: string;
  signal(signalName: string, payload?: unknown): Promise<void>;
  cancel(): Promise<void>;
  describe(): Promise<TemporalWorkflowDescriptionLike>;
  result(): Promise<unknown>;
}

export type TemporalWorkflowIdReusePolicy =
  "ALLOW_DUPLICATE" | "ALLOW_DUPLICATE_FAILED_ONLY" | "REJECT_DUPLICATE" | "TERMINATE_IF_RUNNING";

export interface TemporalClientLike {
  start(
    workflowType: string,
    options: {
      readonly workflowId: string;
      readonly taskQueue: string;
      readonly args: readonly unknown[];
      readonly memo?: Readonly<Record<string, unknown>>;
      readonly startDelay?: number;
      readonly workflowIdReusePolicy?: TemporalWorkflowIdReusePolicy;
    },
  ): Promise<{ readonly workflowId: string }>;
  getHandle(workflowId: string): TemporalWorkflowHandleLike;
}

export interface TemporalWorkflowPortOptions {
  readonly client: TemporalClientLike;
  readonly taskQueue: string;
  readonly now?: () => Date;
  /** Max in-memory fallback metadata entries retained for mocks that omit memo on describe(). Default: 1024. */
  readonly maxCachedRuns?: number;
}

interface StartedRunMetadata {
  readonly workflowName: string;
  readonly workspaceId: string;
  readonly idempotencyKey: string;
  readonly input: Record<string, unknown>;
}

const isPlainRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const isWorkflowNotFoundError = (err: unknown): boolean =>
  err instanceof Error && err.name === "WorkflowNotFoundError";

function mapTemporalStatus(name: string): WorkflowStatus {
  switch (name.toUpperCase()) {
    case "RUNNING":
      return "running";
    case "COMPLETED":
      return "completed";
    case "CANCELLED":
    case "TERMINATED":
      return "cancelled";
    case "FAILED":
    case "TIMED_OUT":
      return "failed";
    default:
      return "running";
  }
}

/**
 * Injectively encodes `(workspaceId, idempotencyKey)` into an unambiguous Temporal workflow ID.
 * Uses base64url components separated by `.` (outside the base64url alphabet) so arbitrary IDs
 * containing `:` or `.` (e.g. `("a:b", "c")` vs `("a", "b:c")`) can never alias across workspaces.
 */
export function encodeTemporalWorkflowId(workspaceId: string, idempotencyKey: string): string {
  const ws = Buffer.from(workspaceId, "utf8").toString("base64url");
  const key = Buffer.from(idempotencyKey, "utf8").toString("base64url");
  return `wf_${ws}.${key}`;
}

/** Decodes an unambiguous Temporal workflow ID produced by `encodeTemporalWorkflowId`. */
export function decodeTemporalWorkflowId(
  workflowId: string,
): { readonly workspaceId: string; readonly idempotencyKey: string } | null {
  if (!workflowId.startsWith("wf_")) return null;
  const body = workflowId.slice(3);
  const dotIndex = body.indexOf(".");
  if (dotIndex === -1 || body.indexOf(".", dotIndex + 1) !== -1) return null;
  const wsEncoded = body.slice(0, dotIndex);
  const keyEncoded = body.slice(dotIndex + 1);
  if (!/^[A-Za-z0-9_-]*$/.test(wsEncoded) || !/^[A-Za-z0-9_-]*$/.test(keyEncoded)) {
    return null;
  }
  const workspaceId = Buffer.from(wsEncoded, "base64url").toString("utf8");
  const idempotencyKey = Buffer.from(keyEncoded, "base64url").toString("utf8");
  if (encodeTemporalWorkflowId(workspaceId, idempotencyKey) !== workflowId) {
    return null;
  }
  return { workspaceId, idempotencyKey };
}

const DEFAULT_MAX_CACHED_RUNS = 1024;

function isTerminalWorkflowStatus(status: WorkflowStatus): boolean {
  return (
    status === "completed" ||
    status === "failed" ||
    status === "cancelled" ||
    status === "unknown_interrupted"
  );
}

export class TemporalWorkflowPort implements WorkflowPort {
  private readonly client: TemporalClientLike;
  private readonly taskQueue: string;
  private readonly now: () => Date;
  private readonly maxCachedRuns: number;
  private readonly startedMeta = new Map<string, StartedRunMetadata>();

  constructor(options: TemporalWorkflowPortOptions) {
    this.client = options.client;
    this.taskQueue = options.taskQueue;
    this.now = options.now ?? (() => new Date());
    this.maxCachedRuns = Math.max(0, Math.floor(options.maxCachedRuns ?? DEFAULT_MAX_CACHED_RUNS));
  }

  private rememberStartedMeta(workflowId: string, meta: StartedRunMetadata): void {
    if (this.maxCachedRuns <= 0) return;
    if (this.startedMeta.has(workflowId)) {
      this.startedMeta.delete(workflowId);
    } else if (this.startedMeta.size >= this.maxCachedRuns) {
      const oldestKey = this.startedMeta.keys().next().value;
      if (oldestKey !== undefined) {
        this.startedMeta.delete(oldestKey);
      }
    }
    this.startedMeta.set(workflowId, meta);
  }

  async start<P extends Record<string, unknown>>(
    request: StartWorkflowRequest<P>,
  ): Promise<StartWorkflowResult> {
    const { snapshot, json } = snapshotAndValidateIdsOnlyPayload(request.input, "workflow.input");
    const workflowId = encodeTemporalWorkflowId(request.workspaceId, request.idempotencyKey);
    const delayMs = request.runAt ? Math.max(0, request.runAt.getTime() - this.now().getTime()) : 0;
    try {
      const handle = await this.client.start(request.workflowName, {
        workflowId,
        taskQueue: this.taskQueue,
        args: [snapshot],
        workflowIdReusePolicy: "REJECT_DUPLICATE",
        memo: {
          workflowName: request.workflowName,
          workspaceId: request.workspaceId,
          idempotencyKey: request.idempotencyKey,
          input: JSON.parse(json) as Record<string, unknown>,
        },
        ...(delayMs > 0 ? { startDelay: delayMs } : {}),
      });
      this.rememberStartedMeta(handle.workflowId, {
        workflowName: request.workflowName,
        workspaceId: request.workspaceId,
        idempotencyKey: request.idempotencyKey,
        input: JSON.parse(json) as Record<string, unknown>,
      });
      return { runId: handle.workflowId, created: true };
    } catch (err) {
      const name = err instanceof Error ? err.name : "";
      if (name === "WorkflowExecutionAlreadyStartedError") {
        return { runId: workflowId, created: false };
      }
      throw err;
    }
  }

  async signal(
    runId: string,
    signalName: string,
    payload: Record<string, unknown> = {},
  ): Promise<boolean> {
    const { snapshot } = snapshotAndValidateIdsOnlyPayload(
      payload,
      `workflow.signal.${signalName}`,
    );
    try {
      await this.client.getHandle(runId).signal(signalName, snapshot);
      return true;
    } catch (err) {
      if (isWorkflowNotFoundError(err)) {
        this.startedMeta.delete(runId);
        return false;
      }
      throw err;
    }
  }

  async cancel(runId: string): Promise<boolean> {
    try {
      await this.client.getHandle(runId).cancel();
      this.startedMeta.delete(runId);
      return true;
    } catch (err) {
      if (isWorkflowNotFoundError(err)) {
        this.startedMeta.delete(runId);
        return false;
      }
      throw err;
    }
  }

  async getRun(runId: string): Promise<WorkflowRunRecord | null> {
    const handle = this.client.getHandle(runId);
    let desc: TemporalWorkflowDescriptionLike;
    try {
      desc = await handle.describe();
    } catch (err) {
      if (isWorkflowNotFoundError(err)) {
        this.startedMeta.delete(runId);
        return null;
      }
      throw err;
    }

    const cached = this.startedMeta.get(runId);
    const memo = desc.memo;
    const decoded = decodeTemporalWorkflowId(runId);
    const fallbackWorkspaceId = decoded?.workspaceId ?? "";
    const fallbackIdempotencyKey = decoded?.idempotencyKey ?? "";

    const workspaceId =
      typeof memo?.workspaceId === "string" && memo.workspaceId.length > 0
        ? memo.workspaceId
        : (cached?.workspaceId ?? fallbackWorkspaceId);
    const idempotencyKey =
      typeof memo?.idempotencyKey === "string" && memo.idempotencyKey.length > 0
        ? memo.idempotencyKey
        : (cached?.idempotencyKey ?? fallbackIdempotencyKey);
    const workflowName =
      desc.type.length > 0
        ? desc.type
        : typeof memo?.workflowName === "string" && memo.workflowName.length > 0
          ? memo.workflowName
          : (cached?.workflowName ?? "");
    const input: Record<string, unknown> = isPlainRecord(desc.input)
      ? { ...desc.input }
      : isPlainRecord(memo?.input)
        ? { ...memo.input }
        : cached
          ? { ...cached.input }
          : {};

    const status = mapTemporalStatus(desc.status.name);
    let output: unknown = null;
    let errorMessage: string | null = desc.errorMessage ?? null;

    if (status === "completed") {
      const rawOutput = await handle.result();
      output = rawOutput === undefined ? null : rawOutput;
      errorMessage = null;
    } else if (status === "failed" && errorMessage === null) {
      try {
        await handle.result();
      } catch (err) {
        errorMessage = err instanceof Error ? err.message : String(err);
      }
    }

    if (isTerminalWorkflowStatus(status)) {
      this.startedMeta.delete(runId);
    }

    return {
      runId,
      workspaceId,
      workflowName,
      idempotencyKey,
      status,
      input,
      output,
      errorMessage,
      wakeAt: null,
      waitingSignal: null,
      leaseOwner: null,
      leaseExpiresAt: null,
      createdAt: desc.startTime,
      updatedAt: desc.closeTime ?? desc.startTime,
    };
  }
}

export type WorkflowRuntimeConfig =
  | ({ readonly runtime: "postgres" } & PostgresWorkflowRunnerOptions)
  | ({ readonly runtime: "temporal" } & TemporalWorkflowPortOptions);

/** Single factory switching between zero-infra Postgres 18 (local OSS) and Temporal (cloud/prod) via config. */
export function createWorkflowPort(config: WorkflowRuntimeConfig): WorkflowPort {
  if (config.runtime === "temporal") {
    return new TemporalWorkflowPort(config);
  }
  return new PostgresWorkflowRunner(config);
}

// Postgres 18 SKIP LOCKED durable workflow runner implementing WorkflowPort.
import { randomUUID } from "node:crypto";
import {
  InterruptedSideEffectError,
  InvalidStepResultError,
  UnacknowledgedSideEffectError,
  normalizeJsonStepResult,
  snapshotAndValidateIdsOnlyPayload,
  type SqlClient,
  type SqlQueryResult,
  type StartWorkflowRequest,
  type StartWorkflowResult,
  type StepOptions,
  type StepStatus,
  type WorkflowHandler,
  type WorkflowPort,
  type WorkflowRunRecord,
  type WorkflowStatus,
  type WorkflowStepContext,
} from "./types.ts";

class SuspendRunSignal extends Error {
  readonly kind: "sleep" | "signal";
  readonly wakeAt: Date | null;
  readonly signalName: string | null;
  readonly observedSignalSeq: number | null;

  constructor(
    kind: "sleep" | "signal",
    wakeAt: Date | null,
    signalName: string | null,
    observedSignalSeq: number | null = null,
  ) {
    super(`workflow suspended (${kind})`);
    this.name = "SuspendRunSignal";
    this.kind = kind;
    this.wakeAt = wakeAt;
    this.signalName = signalName;
    this.observedSignalSeq = observedSignalSeq;
  }
}

class RetryStepSignal extends Error {
  readonly stepId: string;
  readonly errorMessage: string;
  readonly attempt: number;
  readonly maxAttempts: number;

  constructor(stepId: string, errorMessage: string, attempt: number, maxAttempts: number) {
    super(`step "${stepId}" attempt ${attempt}/${maxAttempts} failed; requeueing: ${errorMessage}`);
    this.name = "RetryStepSignal";
    this.stepId = stepId;
    this.errorMessage = errorMessage;
    this.attempt = attempt;
    this.maxAttempts = maxAttempts;
  }
}

class LostLeaseError extends Error {
  readonly runId: string;

  constructor(runId: string) {
    super(`Worker lost active lease or workflow run "${runId}" is no longer running.`);
    this.name = "LostLeaseError";
    this.runId = runId;
  }
}

export interface PostgresWorkflowRunnerOptions {
  readonly sql: SqlClient;
  readonly leaseDurationMs?: number;
  /** Interval for active lease renewal while a handler executes. Default: floor(leaseDurationMs / 3). Set 0 to disable. */
  readonly leaseRenewalIntervalMs?: number;
  readonly now?: () => Date;
  readonly newId?: () => string;
}

interface RawRunRow extends Record<string, unknown> {
  run_id: string;
  workspace_id: string;
  workflow_name: string;
  idempotency_key: string;
  status: WorkflowStatus;
  input_json: Record<string, unknown>;
  output_json: unknown;
  error_message: string | null;
  wake_at: string | Date | null;
  waiting_signal: string | null;
  signal_seq?: string | number;
  lease_owner: string | null;
  claim_token?: string | null;
  lease_expires_at: string | Date | null;
  created_at: string | Date;
  updated_at: string | Date;
}

interface RawStepWithLeaseRow extends Record<string, unknown> {
  lease_valid: boolean;
  step_id: string | null;
  side_effect: boolean | null;
  status: StepStatus | null;
  attempts: number | null;
  output_json: unknown;
  error_message: string | null;
}

interface RawConsumeSignalRow extends Record<string, unknown> {
  lease_valid: boolean;
  signal_seq: string | number | null;
  consumed_count: string | number;
  payload_json: unknown;
}

interface RawTimeoutStepRow extends Record<string, unknown> {
  lease_valid: boolean;
  signal_seq: string | number | null;
  timed_out_count: string | number;
}

const toDate = (v: string | Date | null | undefined): Date | null =>
  v == null ? null : v instanceof Date ? v : new Date(v);

function mapRunRow(row: RawRunRow): WorkflowRunRecord {
  return {
    runId: row.run_id,
    workspaceId: row.workspace_id,
    workflowName: row.workflow_name,
    idempotencyKey: row.idempotency_key,
    status: row.status,
    input: row.input_json ?? {},
    output: row.output_json ?? null,
    errorMessage: row.error_message,
    wakeAt: toDate(row.wake_at),
    waitingSignal: row.waiting_signal,
    leaseOwner: row.lease_owner,
    leaseExpiresAt: toDate(row.lease_expires_at),
    createdAt: toDate(row.created_at) ?? new Date(0),
    updatedAt: toDate(row.updated_at) ?? new Date(0),
  };
}

export class PostgresWorkflowRunner implements WorkflowPort {
  private readonly sql: SqlClient;
  private readonly leaseDurationMs: number;
  private readonly leaseRenewalIntervalMs: number;
  private readonly now: () => Date;
  private readonly newId: () => string;
  private readonly handlers = new Map<string, WorkflowHandler<Record<string, unknown>, unknown>>();

  constructor(options: PostgresWorkflowRunnerOptions) {
    this.sql = options.sql;
    this.leaseDurationMs = Math.max(1, options.leaseDurationMs ?? 30_000);
    this.leaseRenewalIntervalMs =
      options.leaseRenewalIntervalMs !== undefined
        ? Math.max(0, options.leaseRenewalIntervalMs)
        : Math.max(10, Math.floor(this.leaseDurationMs / 3));
    this.now = options.now ?? (() => new Date());
    this.newId = options.newId ?? randomUUID;
  }

  register<P extends Record<string, unknown>, R = unknown>(
    workflowName: string,
    handler: WorkflowHandler<P, R>,
  ): void {
    this.handlers.set(workflowName, handler as WorkflowHandler<Record<string, unknown>, unknown>);
  }

  async start<P extends Record<string, unknown>>(
    request: StartWorkflowRequest<P>,
  ): Promise<StartWorkflowResult> {
    const { json: inputJson } = snapshotAndValidateIdsOnlyPayload(request.input, "workflow.input");
    const runId = this.newId();
    const now = this.now();
    const status: WorkflowStatus =
      request.runAt && request.runAt.getTime() > now.getTime() ? "sleeping" : "queued";
    const wakeAt = status === "sleeping" ? request.runAt!.toISOString() : null;

    const inserted = await this.sql.query<{ run_id: string }>(
      `INSERT INTO workflow_runs (
        run_id, workspace_id, workflow_name, idempotency_key, status,
        input_json, wake_at, created_at, updated_at
      ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $8)
      ON CONFLICT (workspace_id, idempotency_key) DO NOTHING
      RETURNING run_id`,
      [
        runId,
        request.workspaceId,
        request.workflowName,
        request.idempotencyKey,
        status,
        inputJson,
        wakeAt,
        now.toISOString(),
      ],
    );

    if (inserted.rows[0]) {
      return { runId: inserted.rows[0].run_id, created: true };
    }

    const existing = await this.sql.query<{ run_id: string }>(
      `SELECT run_id FROM workflow_runs WHERE workspace_id = $1 AND idempotency_key = $2`,
      [request.workspaceId, request.idempotencyKey],
    );
    const existingId = existing.rows[0]?.run_id;
    if (!existingId) {
      throw new Error(
        `Failed to resolve workflow run for idempotencyKey="${request.idempotencyKey}"`,
      );
    }
    return { runId: existingId, created: false };
  }

  async signal(
    runId: string,
    signalName: string,
    payload: Record<string, unknown> = {},
  ): Promise<boolean> {
    const { json: payloadJson } = snapshotAndValidateIdsOnlyPayload(
      payload,
      `workflow.signal.${signalName}`,
    );
    const now = this.now().toISOString();

    // Atomically lock the run row, bump signal_seq, wake waiting_signal runs, and insert the signal.
    const res = await this.sql.query<{ signal_id: string | number }>(
      `WITH updated_run AS (
         UPDATE workflow_runs
         SET signal_seq = signal_seq + 1,
             status = CASE
               WHEN status = 'waiting_signal' AND waiting_signal = $2::text THEN 'queued'
               ELSE status
             END,
             waiting_signal = CASE
               WHEN status = 'waiting_signal' AND waiting_signal = $2::text THEN NULL
               ELSE waiting_signal
             END,
             wake_at = CASE
               WHEN status = 'waiting_signal' AND waiting_signal = $2::text THEN NULL
               ELSE wake_at
             END,
             updated_at = $4::timestamptz
         WHERE run_id = $1
           AND status IN ('queued', 'running', 'sleeping', 'waiting_signal')
         RETURNING run_id
       )
       INSERT INTO workflow_signals (run_id, signal_name, payload_json, created_at)
       SELECT u.run_id, $2::text, $3::jsonb, $4::timestamptz
       FROM updated_run u
       RETURNING signal_id`,
      [runId, signalName, payloadJson, now],
    );
    return res.rows.length > 0;
  }

  async cancel(runId: string, reason = "cancelled"): Promise<boolean> {
    const now = this.now().toISOString();
    const res = await this.sql.query<{ run_id: string }>(
      `UPDATE workflow_runs
       SET status = 'cancelled', error_message = $2,
           lease_owner = NULL, claim_token = NULL, lease_expires_at = NULL,
           wake_at = NULL, waiting_signal = NULL, updated_at = $3
       WHERE run_id = $1 AND status IN ('queued', 'running', 'sleeping', 'waiting_signal')
       RETURNING run_id`,
      [runId, reason, now],
    );
    return res.rows.length > 0;
  }

  async getRun(runId: string): Promise<WorkflowRunRecord | null> {
    const res = await this.sql.query<RawRunRow>(`SELECT * FROM workflow_runs WHERE run_id = $1`, [
      runId,
    ]);
    return res.rows[0] ? mapRunRow(res.rows[0]) : null;
  }

  /** Re-queues running workflows whose worker lease has expired (crash recovery). */
  async reclaimExpiredLeases(): Promise<number> {
    const now = this.now().toISOString();
    const res = await this.sql.query<{ run_id: string }>(
      `UPDATE workflow_runs
       SET status = 'queued', lease_owner = NULL, claim_token = NULL, lease_expires_at = NULL, updated_at = $1
       WHERE status = 'running' AND lease_expires_at IS NOT NULL AND lease_expires_at <= $1
       RETURNING run_id`,
      [now],
    );
    return res.rows.length;
  }

  private async renewLease(runId: string, workerId: string, claimToken: string): Promise<boolean> {
    const now = this.now();
    const nowIso = now.toISOString();
    const nextExpiresIso = new Date(now.getTime() + this.leaseDurationMs).toISOString();
    const res = await this.sql.query<{ run_id: string }>(
      `UPDATE workflow_runs
       SET lease_expires_at = $4::timestamptz, updated_at = $5::timestamptz
       WHERE run_id = $1
         AND status = 'running'
         AND lease_owner = $2
         AND claim_token = $3
         AND (lease_expires_at IS NULL OR lease_expires_at > $5::timestamptz)
       RETURNING run_id`,
      [runId, workerId, claimToken, nextExpiresIso, nowIso],
    );
    return res.rows.length > 0;
  }

  /** Claims at most one claimable run with FOR UPDATE SKIP LOCKED and executes until completion, suspension, retry, or error. */
  async claimAndProcessOne(workerId: string): Promise<WorkflowRunRecord | null> {
    if (this.handlers.size === 0) return null;
    const registeredWorkflowNames = [...this.handlers.keys()];
    const now = this.now();
    const nowIso = now.toISOString();
    const claimToken = this.newId();
    const leaseExpiresIso = new Date(now.getTime() + this.leaseDurationMs).toISOString();

    const claimed = await this.sql.query<RawRunRow>(
      `WITH candidate AS (
         SELECT run_id FROM workflow_runs
         WHERE workflow_name = ANY($5::text[])
           AND (
             status = 'queued'
             OR (status = 'sleeping' AND wake_at IS NOT NULL AND wake_at <= $1)
             OR (status = 'waiting_signal' AND wake_at IS NOT NULL AND wake_at <= $1)
           )
         ORDER BY created_at ASC
         FOR UPDATE SKIP LOCKED
         LIMIT 1
       )
       UPDATE workflow_runs r
       SET status = 'running', lease_owner = $2, claim_token = $3, lease_expires_at = $4, updated_at = $1
       FROM candidate
       WHERE r.run_id = candidate.run_id
       RETURNING r.*`,
      [nowIso, workerId, claimToken, leaseExpiresIso, registeredWorkflowNames],
    );

    const row = claimed.rows[0];
    if (!row) return null;

    const run = mapRunRow(row);
    const handler = this.handlers.get(run.workflowName);
    if (!handler) {
      return this.markFailed(
        run.runId,
        workerId,
        claimToken,
        `No handler registered for workflow "${run.workflowName}"`,
      );
    }

    let stopped = false;
    let renewalTimer: ReturnType<typeof setTimeout> | null = null;
    let activeRenewal: Promise<void> | null = null;

    const scheduleRenewal = (): void => {
      if (stopped || this.leaseRenewalIntervalMs <= 0) return;
      renewalTimer = setTimeout(() => {
        renewalTimer = null;
        if (stopped) return;
        activeRenewal = this.renewLease(run.runId, workerId, claimToken)
          .then((renewed) => {
            if (renewed && !stopped) {
              scheduleRenewal();
            }
          })
          .catch(() => {
            if (!stopped) scheduleRenewal();
          });
      }, this.leaseRenewalIntervalMs);
      renewalTimer.unref?.();
    };

    const stopRenewal = async (): Promise<void> => {
      stopped = true;
      if (renewalTimer) {
        clearTimeout(renewalTimer);
        renewalTimer = null;
      }
      if (activeRenewal) {
        await activeRenewal.catch(() => {});
        activeRenewal = null;
      }
    };

    const ctx = this.createStepContext(run, workerId, claimToken);
    scheduleRenewal();
    try {
      const output = await handler(run.input, ctx);
      const { serialized: serializedOutput } = normalizeJsonStepResult(output, "$output");
      await stopRenewal();
      const updated = await this.sql.query<RawRunRow>(
        `UPDATE workflow_runs
         SET status = 'completed', output_json = $2::jsonb, error_message = NULL,
             lease_owner = NULL, claim_token = NULL, lease_expires_at = NULL,
             wake_at = NULL, waiting_signal = NULL, updated_at = $3::timestamptz
         WHERE run_id = $1
           AND status = 'running'
           AND lease_owner = $4
           AND claim_token = $5
           AND (lease_expires_at IS NULL OR lease_expires_at > $3::timestamptz)
         RETURNING *`,
        [run.runId, serializedOutput, this.now().toISOString(), workerId, claimToken],
      );
      return updated.rows[0] ? mapRunRow(updated.rows[0]) : await this.getRun(run.runId);
    } catch (err) {
      await stopRenewal();
      if (err instanceof LostLeaseError) {
        return await this.getRun(run.runId);
      }
      if (err instanceof RetryStepSignal) {
        const updated = await this.sql.query<RawRunRow>(
          `UPDATE workflow_runs
           SET status = 'queued', error_message = $2,
               lease_owner = NULL, claim_token = NULL, lease_expires_at = NULL,
               wake_at = NULL, waiting_signal = NULL, updated_at = $3::timestamptz
           WHERE run_id = $1
             AND status = 'running'
             AND lease_owner = $4
             AND claim_token = $5
             AND (lease_expires_at IS NULL OR lease_expires_at > $3::timestamptz)
           RETURNING *`,
          [run.runId, err.errorMessage, this.now().toISOString(), workerId, claimToken],
        );
        return updated.rows[0] ? mapRunRow(updated.rows[0]) : await this.getRun(run.runId);
      }
      if (err instanceof SuspendRunSignal) {
        if (err.kind === "signal") {
          const updated = await this.sql.query<RawRunRow>(
            `UPDATE workflow_runs
             SET status = CASE WHEN signal_seq = $7::bigint THEN 'waiting_signal' ELSE 'queued' END,
                 wake_at = CASE WHEN signal_seq = $7::bigint THEN $2::timestamptz ELSE NULL END,
                 waiting_signal = CASE WHEN signal_seq = $7::bigint THEN $3::text ELSE NULL END,
                 lease_owner = NULL, claim_token = NULL, lease_expires_at = NULL,
                 updated_at = $4::timestamptz
             WHERE run_id = $1
               AND status = 'running'
               AND lease_owner = $5
               AND claim_token = $6
               AND (lease_expires_at IS NULL OR lease_expires_at > $4::timestamptz)
             RETURNING *`,
            [
              run.runId,
              err.wakeAt ? err.wakeAt.toISOString() : null,
              err.signalName,
              this.now().toISOString(),
              workerId,
              claimToken,
              err.observedSignalSeq ?? 0,
            ],
          );
          return updated.rows[0] ? mapRunRow(updated.rows[0]) : await this.getRun(run.runId);
        }
        const updated = await this.sql.query<RawRunRow>(
          `UPDATE workflow_runs
           SET status = 'sleeping', wake_at = $2::timestamptz, waiting_signal = NULL,
               lease_owner = NULL, claim_token = NULL, lease_expires_at = NULL,
               updated_at = $3::timestamptz
           WHERE run_id = $1
             AND status = 'running'
             AND lease_owner = $4
             AND claim_token = $5
             AND (lease_expires_at IS NULL OR lease_expires_at > $3::timestamptz)
           RETURNING *`,
          [
            run.runId,
            err.wakeAt ? err.wakeAt.toISOString() : null,
            this.now().toISOString(),
            workerId,
            claimToken,
          ],
        );
        return updated.rows[0] ? mapRunRow(updated.rows[0]) : await this.getRun(run.runId);
      }
      if (
        err instanceof InterruptedSideEffectError ||
        err instanceof UnacknowledgedSideEffectError
      ) {
        const updated = await this.sql.query<RawRunRow>(
          `UPDATE workflow_runs
           SET status = 'unknown_interrupted', error_message = $2,
               lease_owner = NULL, claim_token = NULL, lease_expires_at = NULL,
               wake_at = NULL, waiting_signal = NULL, updated_at = $3::timestamptz
           WHERE run_id = $1
             AND status = 'running'
             AND lease_owner = $4
             AND claim_token = $5
             AND (lease_expires_at IS NULL OR lease_expires_at > $3::timestamptz)
           RETURNING *`,
          [run.runId, err.message, this.now().toISOString(), workerId, claimToken],
        );
        return updated.rows[0] ? mapRunRow(updated.rows[0]) : await this.getRun(run.runId);
      }
      const message = err instanceof Error ? err.message : String(err);
      return this.markFailed(run.runId, workerId, claimToken, message);
    } finally {
      await stopRenewal();
    }
  }

  /** Processes all currently due runs until none remain claimable. */
  async runUntilIdle(workerId: string, maxRuns = 100): Promise<WorkflowRunRecord[]> {
    const processed: WorkflowRunRecord[] = [];
    for (let i = 0; i < maxRuns; i++) {
      const next = await this.claimAndProcessOne(workerId);
      if (!next) break;
      processed.push(next);
    }
    return processed;
  }

  private async markFailed(
    runId: string,
    workerId: string,
    claimToken: string,
    message: string,
  ): Promise<WorkflowRunRecord | null> {
    const updated = await this.sql.query<RawRunRow>(
      `UPDATE workflow_runs
       SET status = 'failed', error_message = $2,
           lease_owner = NULL, claim_token = NULL, lease_expires_at = NULL,
           wake_at = NULL, waiting_signal = NULL, updated_at = $3::timestamptz
       WHERE run_id = $1
         AND status = 'running'
         AND lease_owner = $4
         AND claim_token = $5
         AND (lease_expires_at IS NULL OR lease_expires_at > $3::timestamptz)
       RETURNING *`,
      [runId, message, this.now().toISOString(), workerId, claimToken],
    );
    return updated.rows[0] ? mapRunRow(updated.rows[0]) : await this.getRun(runId);
  }

  private async readStepWithLeaseCheck(
    runId: string,
    stepId: string,
    workerId: string,
    claimToken: string,
    nowIso: string,
  ): Promise<{
    readonly step_id: string;
    readonly side_effect: boolean;
    readonly status: StepStatus;
    readonly attempts: number;
    readonly output_json: unknown;
    readonly error_message: string | null;
  } | null> {
    const res = await this.sql.query<RawStepWithLeaseRow>(
      `SELECT
         EXISTS (
           SELECT 1 FROM workflow_runs
           WHERE run_id = $1
             AND status = 'running'
             AND lease_owner = $3
             AND claim_token = $4
             AND (lease_expires_at IS NULL OR lease_expires_at > $5::timestamptz)
         ) AS lease_valid,
         s.step_id,
         s.side_effect,
         s.status,
         s.attempts,
         s.output_json,
         s.error_message
       FROM (SELECT 1) AS _anchor
       LEFT JOIN workflow_steps s
         ON s.run_id = $1 AND s.step_id = $2`,
      [runId, stepId, workerId, claimToken, nowIso],
    );
    const row = res.rows[0];
    if (!row || !row.lease_valid) {
      throw new LostLeaseError(runId);
    }
    if (row.step_id === null || row.status === null) {
      return null;
    }
    return {
      step_id: row.step_id,
      side_effect: Boolean(row.side_effect),
      status: row.status,
      attempts: Number(row.attempts ?? 1),
      output_json: row.output_json,
      error_message: row.error_message,
    };
  }

  private createStepContext(
    run: WorkflowRunRecord,
    workerId: string,
    claimToken: string,
  ): WorkflowStepContext {
    return {
      runId: run.runId,
      workspaceId: run.workspaceId,

      step: async <T>(
        stepId: string,
        fn: () => Promise<T>,
        options: StepOptions = {},
      ): Promise<T> => {
        const sideEffect = options.sideEffect === true;
        const maxAttempts = sideEffect ? 1 : Math.max(1, Math.floor(options.maxAttempts ?? 3));
        const checkNowIso = this.now().toISOString();

        const existing = await this.readStepWithLeaseCheck(
          run.runId,
          stepId,
          workerId,
          claimToken,
          checkNowIso,
        );

        let currentAttempt: number;
        if (existing) {
          if (existing.status === "completed") {
            return existing.output_json as T;
          }
          if (existing.status === "unknown") {
            throw new InterruptedSideEffectError(run.runId, stepId);
          }
          if (existing.status === "started" && (existing.side_effect || sideEffect)) {
            // Prior worker crashed mid-side-effect: never auto-retry; mark unknown and halt.
            const marked = await this.sql.query<{ step_id: string }>(
              `WITH locked_run AS MATERIALIZED (
                 SELECT run_id FROM workflow_runs
                 WHERE run_id = $1
                   AND status = 'running'
                   AND lease_owner = $4
                   AND claim_token = $5
                   AND (lease_expires_at IS NULL OR lease_expires_at > $3::timestamptz)
                 FOR UPDATE
               )
               UPDATE workflow_steps
               SET status = 'unknown', completed_at = $3::timestamptz
               FROM locked_run lr
               WHERE workflow_steps.run_id = lr.run_id AND workflow_steps.step_id = $2
               RETURNING workflow_steps.step_id`,
              [run.runId, stepId, this.now().toISOString(), workerId, claimToken],
            );
            if (marked.rows.length === 0) {
              throw new LostLeaseError(run.runId);
            }
            throw new InterruptedSideEffectError(run.runId, stepId);
          }
          if (existing.attempts >= maxAttempts) {
            throw new Error(
              existing.error_message ?? `Step "${stepId}" exhausted ${maxAttempts} attempts`,
            );
          }
          const bumped = await this.sql.query<{ attempts: number }>(
            `WITH locked_run AS MATERIALIZED (
               SELECT run_id FROM workflow_runs
               WHERE run_id = $1
                 AND status = 'running'
                 AND lease_owner = $4
                 AND claim_token = $5
                 AND (lease_expires_at IS NULL OR lease_expires_at > $3::timestamptz)
               FOR UPDATE
             )
             UPDATE workflow_steps
             SET status = 'started', attempts = workflow_steps.attempts + 1, started_at = $3::timestamptz
             FROM locked_run lr
             WHERE workflow_steps.run_id = lr.run_id AND workflow_steps.step_id = $2
             RETURNING workflow_steps.attempts`,
            [run.runId, stepId, this.now().toISOString(), workerId, claimToken],
          );
          if (!bumped.rows[0]) {
            throw new LostLeaseError(run.runId);
          }
          currentAttempt = Number(bumped.rows[0].attempts);
        } else {
          const started = await this.sql.query<{ attempts: number }>(
            `WITH locked_run AS MATERIALIZED (
               SELECT run_id FROM workflow_runs
               WHERE run_id = $1
                 AND status = 'running'
                 AND lease_owner = $5
                 AND claim_token = $6
                 AND (lease_expires_at IS NULL OR lease_expires_at > $4::timestamptz)
               FOR UPDATE
             )
             INSERT INTO workflow_steps (run_id, step_id, side_effect, status, attempts, started_at)
             SELECT lr.run_id, $2, $3, 'started', 1, $4::timestamptz
             FROM locked_run lr
             RETURNING attempts`,
            [run.runId, stepId, sideEffect, this.now().toISOString(), workerId, claimToken],
          );
          if (!started.rows[0]) {
            throw new LostLeaseError(run.runId);
          }
          currentAttempt = Number(started.rows[0].attempts);
        }

        let rawResult: T;
        try {
          rawResult = await fn();
        } catch (err) {
          if (
            err instanceof LostLeaseError ||
            err instanceof SuspendRunSignal ||
            err instanceof RetryStepSignal ||
            err instanceof InterruptedSideEffectError ||
            err instanceof UnacknowledgedSideEffectError
          ) {
            throw err;
          }
          const msg = err instanceof Error ? err.message : String(err);
          const failed = await this.sql.query<{ step_id: string }>(
            `WITH locked_run AS MATERIALIZED (
               SELECT run_id FROM workflow_runs
               WHERE run_id = $1
                 AND status = 'running'
                 AND lease_owner = $5
                 AND claim_token = $6
                 AND (lease_expires_at IS NULL OR lease_expires_at > $4::timestamptz)
               FOR UPDATE
             )
             UPDATE workflow_steps
             SET status = 'failed', error_message = $3, completed_at = $4::timestamptz
             FROM locked_run lr
             WHERE workflow_steps.run_id = lr.run_id AND workflow_steps.step_id = $2
             RETURNING workflow_steps.step_id`,
            [run.runId, stepId, msg, this.now().toISOString(), workerId, claimToken],
          );
          if (failed.rows.length === 0) {
            throw new LostLeaseError(run.runId);
          }
          if (!sideEffect && currentAttempt < maxAttempts) {
            throw new RetryStepSignal(stepId, msg, currentAttempt, maxAttempts);
          }
          throw err;
        }

        let serialized: string;
        let normalized: T;
        try {
          const norm = normalizeJsonStepResult(rawResult, stepId);
          serialized = norm.serialized;
          normalized = norm.normalized;
        } catch (err) {
          if (sideEffect) {
            // The side-effect callback already completed; do not pretend it cleanly failed.
            throw new UnacknowledgedSideEffectError(run.runId, stepId, err);
          }
          const msg = err instanceof Error ? err.message : String(err);
          const failed = await this.sql.query<{ step_id: string }>(
            `WITH locked_run AS MATERIALIZED (
               SELECT run_id FROM workflow_runs
               WHERE run_id = $1
                 AND status = 'running'
                 AND lease_owner = $5
                 AND claim_token = $6
                 AND (lease_expires_at IS NULL OR lease_expires_at > $4::timestamptz)
               FOR UPDATE
             )
             UPDATE workflow_steps
             SET status = 'failed', error_message = $3, completed_at = $4::timestamptz
             FROM locked_run lr
             WHERE workflow_steps.run_id = lr.run_id AND workflow_steps.step_id = $2
             RETURNING workflow_steps.step_id`,
            [run.runId, stepId, msg, this.now().toISOString(), workerId, claimToken],
          );
          if (failed.rows.length === 0) {
            throw new LostLeaseError(run.runId);
          }
          if (!(err instanceof InvalidStepResultError) && currentAttempt < maxAttempts) {
            throw new RetryStepSignal(stepId, msg, currentAttempt, maxAttempts);
          }
          throw err;
        }

        let completed: SqlQueryResult<{ step_id: string }>;
        try {
          completed = await this.sql.query<{ step_id: string }>(
            `WITH locked_run AS MATERIALIZED (
               SELECT run_id FROM workflow_runs
               WHERE run_id = $1
                 AND status = 'running'
                 AND lease_owner = $5
                 AND claim_token = $6
                 AND (lease_expires_at IS NULL OR lease_expires_at > $4::timestamptz)
               FOR UPDATE
             )
             UPDATE workflow_steps
             SET status = 'completed', output_json = $3::jsonb, error_message = NULL, completed_at = $4::timestamptz
             FROM locked_run lr
             WHERE workflow_steps.run_id = lr.run_id AND workflow_steps.step_id = $2
             RETURNING workflow_steps.step_id`,
            [run.runId, stepId, serialized, this.now().toISOString(), workerId, claimToken],
          );
        } catch (err) {
          if (sideEffect) {
            // The external side effect succeeded, and the completion checkpoint may even have
            // committed before the error; leave workflow_steps intact and halt as unknown_interrupted.
            throw new UnacknowledgedSideEffectError(run.runId, stepId, err);
          }
          throw err;
        }
        if (completed.rows.length === 0) {
          throw new LostLeaseError(run.runId);
        }
        return normalized;
      },

      sleep: async (stepId: string, durationMs: number): Promise<void> => {
        const now = this.now();
        const nowIso = now.toISOString();
        const existing = await this.readStepWithLeaseCheck(
          run.runId,
          stepId,
          workerId,
          claimToken,
          nowIso,
        );
        if (existing?.status === "completed") return;

        let wakeAtIso: string;
        if (
          existing?.status === "started" &&
          existing.output_json &&
          typeof existing.output_json === "object" &&
          "wakeAt" in (existing.output_json as Record<string, unknown>)
        ) {
          wakeAtIso = String((existing.output_json as { wakeAt: string }).wakeAt);
        } else {
          wakeAtIso = new Date(now.getTime() + Math.max(0, durationMs)).toISOString();
          const upserted = await this.sql.query<{ step_id: string }>(
            `WITH locked_run AS MATERIALIZED (
               SELECT run_id FROM workflow_runs
               WHERE run_id = $1
                 AND status = 'running'
                 AND lease_owner = $5
                 AND claim_token = $6
                 AND (lease_expires_at IS NULL OR lease_expires_at > $4::timestamptz)
               FOR UPDATE
             )
             INSERT INTO workflow_steps (run_id, step_id, side_effect, status, attempts, output_json, started_at)
             SELECT lr.run_id, $2, false, 'started', 1, $3::jsonb, $4::timestamptz
             FROM locked_run lr
             ON CONFLICT (run_id, step_id) DO UPDATE
               SET output_json = EXCLUDED.output_json, status = 'started'
             RETURNING step_id`,
            [
              run.runId,
              stepId,
              JSON.stringify({ wakeAt: wakeAtIso }),
              nowIso,
              workerId,
              claimToken,
            ],
          );
          if (upserted.rows.length === 0) {
            throw new LostLeaseError(run.runId);
          }
        }

        if (Date.parse(wakeAtIso) <= now.getTime()) {
          const done = await this.sql.query<{ step_id: string }>(
            `WITH locked_run AS MATERIALIZED (
               SELECT run_id FROM workflow_runs
               WHERE run_id = $1
                 AND status = 'running'
                 AND lease_owner = $4
                 AND claim_token = $5
                 AND (lease_expires_at IS NULL OR lease_expires_at > $3::timestamptz)
               FOR UPDATE
             )
             UPDATE workflow_steps
             SET status = 'completed', completed_at = $3::timestamptz
             FROM locked_run lr
             WHERE workflow_steps.run_id = lr.run_id AND workflow_steps.step_id = $2
             RETURNING workflow_steps.step_id`,
            [run.runId, stepId, nowIso, workerId, claimToken],
          );
          if (done.rows.length === 0) {
            throw new LostLeaseError(run.runId);
          }
          return;
        }
        throw new SuspendRunSignal("sleep", new Date(wakeAtIso), null, null);
      },

      waitForSignal: async <T = Record<string, unknown>>(
        stepId: string,
        signalName: string,
        timeoutMs?: number,
      ): Promise<T | null> => {
        const now = this.now();
        const nowIso = now.toISOString();
        const existing = await this.readStepWithLeaseCheck(
          run.runId,
          stepId,
          workerId,
          claimToken,
          nowIso,
        );
        if (existing?.status === "completed") {
          return existing.output_json as T | null;
        }

        const persistedTimeoutRaw =
          existing?.status === "started" &&
          existing.output_json &&
          typeof existing.output_json === "object" &&
          "timeoutAt" in (existing.output_json as Record<string, unknown>)
            ? (existing.output_json as { timeoutAt?: unknown }).timeoutAt
            : null;
        const parsedTimeout =
          typeof persistedTimeoutRaw === "string" && persistedTimeoutRaw.length > 0
            ? new Date(persistedTimeoutRaw)
            : null;
        const persistedTimeoutAt =
          parsedTimeout && !Number.isNaN(parsedTimeout.getTime()) ? parsedTimeout : null;
        const initialTimeoutAt =
          persistedTimeoutAt === null && timeoutMs !== undefined
            ? new Date(now.getTime() + Math.max(0, timeoutMs))
            : null;
        const effectiveDeadline = persistedTimeoutAt ?? initialTimeoutAt;
        const effectiveDeadlineIso = effectiveDeadline ? effectiveDeadline.toISOString() : null;

        const maxTimeoutRetries = 8;
        let observedSignalSeq = 0;
        let deadlinePersisted = persistedTimeoutAt !== null;

        for (let attempt = 0; attempt < maxTimeoutRetries; attempt++) {
          // Atomically verify lease, snapshot signal_seq from the SAME non-locking MVCC snapshot
          // as the workflow_signals scan (avoiding READ COMMITTED EPQ returning a post-signal
          // signal_seq while the signal scan still misses the newly inserted signal), consume the
          // oldest eligible matching signal, and checkpoint.
          const consumeNowIso = this.now().toISOString();
          const sigRes = await this.sql.query<RawConsumeSignalRow>(
            `WITH owned AS MATERIALIZED (
               SELECT run_id
               FROM workflow_runs
               WHERE run_id = $1
                 AND status = 'running'
                 AND lease_owner = $5
                 AND claim_token = $6
                 AND (lease_expires_at IS NULL OR lease_expires_at > $4::timestamptz)
               FOR UPDATE
             ),
             snapshot_run AS MATERIALIZED (
               SELECT signal_seq
               FROM workflow_runs
               WHERE run_id = $1
             ),
             consumed AS (
               UPDATE workflow_signals
               SET consumed_at = $4::timestamptz
               WHERE signal_id = (
                 SELECT s.signal_id
                 FROM workflow_signals s
                 JOIN owned o ON o.run_id = s.run_id
                 WHERE s.run_id = $1
                   AND s.signal_name = $3
                   AND s.consumed_at IS NULL
                   AND ($7::timestamptz IS NULL OR s.created_at <= $7::timestamptz)
                 ORDER BY s.signal_id ASC
                 FOR UPDATE SKIP LOCKED
                 LIMIT 1
               )
               RETURNING signal_id, payload_json
             ),
             checkpointed AS (
               INSERT INTO workflow_steps (
                 run_id, step_id, side_effect, status, attempts, output_json, started_at, completed_at
               )
               SELECT $1, $2, false, 'completed', 1, c.payload_json, $4::timestamptz, $4::timestamptz
               FROM consumed c
               ON CONFLICT (run_id, step_id) DO UPDATE
                 SET status = 'completed',
                     output_json = EXCLUDED.output_json,
                     error_message = NULL,
                     completed_at = EXCLUDED.completed_at
               RETURNING output_json
             )
             SELECT
               EXISTS (SELECT 1 FROM owned) AS lease_valid,
               (SELECT signal_seq FROM snapshot_run LIMIT 1) AS signal_seq,
               (SELECT count(*)::int FROM consumed) AS consumed_count,
               (SELECT output_json FROM checkpointed LIMIT 1) AS payload_json`,
            [
              run.runId,
              stepId,
              signalName,
              consumeNowIso,
              workerId,
              claimToken,
              effectiveDeadlineIso,
            ],
          );
          const sigRow = sigRes.rows[0];
          if (!sigRow || !sigRow.lease_valid) {
            throw new LostLeaseError(run.runId);
          }
          if (Number(sigRow.consumed_count) > 0) {
            return sigRow.payload_json as T;
          }
          observedSignalSeq = Number(sigRow.signal_seq ?? 0);

          const postCheckNow = this.now();
          const postCheckNowIso = postCheckNow.toISOString();

          if (effectiveDeadline && effectiveDeadline.getTime() <= postCheckNow.getTime()) {
            // Serialize timeout finalization with signal() by locking workflow_runs FOR UPDATE
            // and requiring signal_seq = observedSignalSeq. If signal() committed concurrently,
            // do NOT checkpoint null; loop to retry consumption with a fresh MVCC snapshot.
            const timedOut = await this.sql.query<RawTimeoutStepRow>(
              `WITH locked_run AS MATERIALIZED (
                 SELECT run_id, signal_seq
                 FROM workflow_runs
                 WHERE run_id = $1
                   AND status = 'running'
                   AND lease_owner = $4
                   AND claim_token = $5
                   AND (lease_expires_at IS NULL OR lease_expires_at > $3::timestamptz)
                 FOR UPDATE
               ),
               timed_out AS (
                 INSERT INTO workflow_steps (
                   run_id, step_id, side_effect, status, attempts, output_json, started_at, completed_at
                 )
                 SELECT r.run_id, $2, false, 'completed', 1, 'null'::jsonb, $3::timestamptz, $3::timestamptz
                 FROM locked_run r
                 WHERE r.signal_seq = $6::bigint
                 ON CONFLICT (run_id, step_id) DO UPDATE
                   SET status = 'completed',
                       output_json = 'null'::jsonb,
                       error_message = NULL,
                       completed_at = EXCLUDED.completed_at
                 RETURNING step_id
               )
               SELECT
                 EXISTS (SELECT 1 FROM locked_run) AS lease_valid,
                 (SELECT signal_seq FROM locked_run LIMIT 1) AS signal_seq,
                 (SELECT count(*)::int FROM timed_out) AS timed_out_count`,
              [run.runId, stepId, postCheckNowIso, workerId, claimToken, observedSignalSeq],
            );
            const toRow = timedOut.rows[0];
            if (!toRow || !toRow.lease_valid) {
              throw new LostLeaseError(run.runId);
            }
            if (Number(toRow.timed_out_count) > 0) {
              return null;
            }
            // signal_seq changed before timeout locked the run; retry consumption with a fresh snapshot.
            continue;
          }

          if (!deadlinePersisted) {
            const upserted = await this.sql.query<{ step_id: string }>(
              `WITH locked_run AS MATERIALIZED (
                 SELECT run_id FROM workflow_runs
                 WHERE run_id = $1
                   AND status = 'running'
                   AND lease_owner = $5
                   AND claim_token = $6
                   AND (lease_expires_at IS NULL OR lease_expires_at > $4::timestamptz)
                 FOR UPDATE
               )
               INSERT INTO workflow_steps (run_id, step_id, side_effect, status, attempts, output_json, started_at)
               SELECT lr.run_id, $2, false, 'started', 1, $3::jsonb, $4::timestamptz
               FROM locked_run lr
               ON CONFLICT (run_id, step_id) DO UPDATE
                 SET output_json = EXCLUDED.output_json, status = 'started'
               RETURNING step_id`,
              [
                run.runId,
                stepId,
                JSON.stringify({ signalName, timeoutAt: effectiveDeadlineIso }),
                postCheckNowIso,
                workerId,
                claimToken,
              ],
            );
            if (upserted.rows.length === 0) {
              throw new LostLeaseError(run.runId);
            }
            deadlinePersisted = true;
          }

          throw new SuspendRunSignal("signal", effectiveDeadline, signalName, observedSignalSeq);
        }

        if (!deadlinePersisted) {
          const fallbackNowIso = this.now().toISOString();
          const upserted = await this.sql.query<{ step_id: string }>(
            `WITH locked_run AS MATERIALIZED (
               SELECT run_id FROM workflow_runs
               WHERE run_id = $1
                 AND status = 'running'
                 AND lease_owner = $5
                 AND claim_token = $6
                 AND (lease_expires_at IS NULL OR lease_expires_at > $4::timestamptz)
               FOR UPDATE
             )
             INSERT INTO workflow_steps (run_id, step_id, side_effect, status, attempts, output_json, started_at)
             SELECT lr.run_id, $2, false, 'started', 1, $3::jsonb, $4::timestamptz
             FROM locked_run lr
             ON CONFLICT (run_id, step_id) DO UPDATE
               SET output_json = EXCLUDED.output_json, status = 'started'
             RETURNING step_id`,
            [
              run.runId,
              stepId,
              JSON.stringify({ signalName, timeoutAt: effectiveDeadlineIso }),
              fallbackNowIso,
              workerId,
              claimToken,
            ],
          );
          if (upserted.rows.length === 0) {
            throw new LostLeaseError(run.runId);
          }
        }
        throw new SuspendRunSignal("signal", effectiveDeadline, signalName, observedSignalSeq);
      },
    };
  }
}

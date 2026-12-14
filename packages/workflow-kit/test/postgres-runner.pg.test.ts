import { Client } from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  PostgresWorkflowRunner,
  WORKFLOW_KIT_MIGRATION_SQL,
  type SqlClient,
  type SqlQueryResult,
} from "../src/index.ts";

const DATABASE_URL = process.env.DATABASE_URL;

async function waitForBlockingPid(
  observer: Client,
  blockerPid: number,
  blockedPid: number,
  timeoutMs = 5_000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = await observer.query<{ is_blocked: boolean }>(
      `SELECT $1::int = ANY(pg_blocking_pids($2::int)) AS is_blocked`,
      [blockerPid, blockedPid],
    );
    if (res.rows[0]?.is_blocked === true) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(
    `Timed out waiting for worker pid ${blockedPid} to block on signal pid ${blockerPid}`,
  );
}

function wrapClientWithHook(
  client: Client,
  onBeforeQuery: (sql: string, params: readonly unknown[]) => Promise<void> | void,
): SqlClient {
  return {
    async query<R extends Record<string, unknown> = Record<string, unknown>>(
      sql: string,
      params?: readonly unknown[],
    ): Promise<SqlQueryResult<R>> {
      const normalized = sql.replace(/\s+/g, " ").trim();
      await onBeforeQuery(normalized, params ?? []);
      const res = await client.query<R>(sql, params ? [...params] : undefined);
      return { rows: res.rows, rowCount: res.rowCount };
    },
  };
}

describe.runIf(Boolean(DATABASE_URL))(
  "@archwayai/workflow-kit real PostgreSQL READ COMMITTED concurrency",
  () => {
    let adminClient!: Client;
    let workerClient!: Client;
    let signalClient!: Client;
    let observerClient!: Client;
    let workerPid = 0;
    let signalPid = 0;

    beforeAll(async () => {
      adminClient = new Client({ connectionString: DATABASE_URL });
      workerClient = new Client({ connectionString: DATABASE_URL });
      signalClient = new Client({ connectionString: DATABASE_URL });
      observerClient = new Client({ connectionString: DATABASE_URL });
      await Promise.all([
        adminClient.connect(),
        workerClient.connect(),
        signalClient.connect(),
        observerClient.connect(),
      ]);
      await adminClient.query(WORKFLOW_KIT_MIGRATION_SQL);
      const wPidRes = await workerClient.query<{ pid: number }>("SELECT pg_backend_pid() AS pid");
      const sPidRes = await signalClient.query<{ pid: number }>("SELECT pg_backend_pid() AS pid");
      workerPid = Number(wPidRes.rows[0]?.pid);
      signalPid = Number(sPidRes.rows[0]?.pid);
    });

    beforeEach(async () => {
      await adminClient.query("TRUNCATE workflow_signals, workflow_steps, workflow_runs CASCADE");
    });

    afterAll(async () => {
      await Promise.all([
        adminClient?.end(),
        workerClient?.end(),
        signalClient?.end(),
        observerClient?.end(),
      ]);
    });

    it("never loses a wakeup when waitForSignal overlaps an uncommitted READ COMMITTED signal() transaction", async () => {
      let clockMs = Date.parse("2026-12-13T12:00:00.000Z");
      let injected = false;
      let signalTxOpen = false;
      let commitTask: Promise<void> = Promise.resolve();

      const signalRunner = new PostgresWorkflowRunner({
        sql: signalClient,
        leaseRenewalIntervalMs: 0,
        now: () => new Date(clockMs),
      });

      let targetRunId = "";
      const hookedWorkerSql = wrapClientWithHook(workerClient, async (sql) => {
        if (
          !injected &&
          sql.includes("UPDATE workflow_signals") &&
          sql.includes("INSERT INTO workflow_steps")
        ) {
          injected = true;
          // Open a real READ COMMITTED transaction on signalClient that locks workflow_runs,
          // bumps signal_seq 0 -> 1, and inserts the signal — WITHOUT committing yet!
          await signalClient.query("BEGIN");
          signalTxOpen = true;
          const delivered = await signalRunner.signal(targetRunId, "approved", {
            approvedBy: "overlap_no_timeout",
          });
          expect(delivered).toBe(true);

          // Wait until PostgreSQL reports workerClient is actively blocked on signalClient's row lock
          // (proving workerClient already took its pre-commit READ COMMITTED snapshot), then COMMIT!
          commitTask = waitForBlockingPid(observerClient, signalPid, workerPid).then(async () => {
            await signalClient.query("COMMIT");
            signalTxOpen = false;
          });
        }
      });

      const workerRunner = new PostgresWorkflowRunner({
        sql: hookedWorkerSql,
        leaseRenewalIntervalMs: 0,
        now: () => new Date(clockMs),
      });
      workerRunner.register("pg_overlap_no_timeout", async (_input, ctx) => {
        // No timeout: a lost wakeup here leaves the run stuck in waiting_signal forever!
        const sig = await ctx.waitForSignal<{ approvedBy: string }>("wait_approval", "approved");
        return { approvedBy: sig?.approvedBy ?? "missing" };
      });

      const started = await workerRunner.start({
        workspaceId: "ws_pg_1",
        workflowName: "pg_overlap_no_timeout",
        idempotencyKey: "overlap_1",
        input: { orderId: "ord_pg_1" },
      });
      targetRunId = started.runId;

      try {
        const turn1 = await workerRunner.claimAndProcessOne("pg_worker_1");
        expect(injected).toBe(true);
        await commitTask;

        // Because signal_seq was read from the same non-locking snapshot as the signal scan (0),
        // while the committed row now has signal_seq = 1, the suspend UPDATE MUST keep the run
        // "queued" instead of parking it indefinitely in "waiting_signal"!
        expect(turn1?.status).toBe("queued");

        const turn2 = await workerRunner.claimAndProcessOne("pg_worker_2");
        expect(turn2?.status).toBe("completed");
        expect(turn2?.output).toEqual({ approvedBy: "overlap_no_timeout" });
      } finally {
        await commitTask.catch(() => {});
        if (signalTxOpen) {
          await signalClient.query("ROLLBACK").catch(() => {});
        }
      }
    });

    it("never checkpoints a false timeout when a timely READ COMMITTED signal() overlaps waitForSignal, and still times out on late overlapping signals", async () => {
      // Sub-case A: Timely overlapping signal (created_at <= deadline) MUST be delivered.
      let clockMs = Date.parse("2026-12-13T12:00:00.000Z");
      const deadlineMs = clockMs + 60_000;
      let shouldInject = false;
      let injected = false;
      let signalTxOpen = false;
      let commitTask: Promise<void> = Promise.resolve();

      let signalClockMs = deadlineMs - 5_000; // Timely signal: created_at is 5s BEFORE deadline!
      const signalRunner = new PostgresWorkflowRunner({
        sql: signalClient,
        leaseRenewalIntervalMs: 0,
        now: () => new Date(signalClockMs),
      });

      let targetRunId = "";
      const hookedWorkerSql = wrapClientWithHook(workerClient, async (sql) => {
        if (
          shouldInject &&
          !injected &&
          sql.includes("UPDATE workflow_signals") &&
          sql.includes("INSERT INTO workflow_steps")
        ) {
          injected = true;
          await signalClient.query("BEGIN");
          signalTxOpen = true;
          const delivered = await signalRunner.signal(targetRunId, "approved", {
            approvedBy: "overlap_timely_before_deadline",
          });
          expect(delivered).toBe(true);

          commitTask = waitForBlockingPid(observerClient, signalPid, workerPid).then(async () => {
            await signalClient.query("COMMIT");
            signalTxOpen = false;
          });
        }
      });

      const workerRunner = new PostgresWorkflowRunner({
        sql: hookedWorkerSql,
        leaseRenewalIntervalMs: 0,
        now: () => new Date(clockMs),
      });
      workerRunner.register("pg_overlap_timeout", async (_input, ctx) => {
        const sig = await ctx.waitForSignal<{ approvedBy: string }>(
          "wait_approval",
          "approved",
          60_000,
        );
        return sig ? { timedOut: false, approvedBy: sig.approvedBy } : { timedOut: true };
      });

      const started = await workerRunner.start({
        workspaceId: "ws_pg_1",
        workflowName: "pg_overlap_timeout",
        idempotencyKey: "overlap_timeout_timely",
        input: { orderId: "ord_pg_2" },
      });
      targetRunId = started.runId;

      try {
        // Turn 1: persists timeoutAt = t0 + 60s and parks in waiting_signal.
        const turn1 = await workerRunner.claimAndProcessOne("pg_worker_1");
        expect(turn1?.status).toBe("waiting_signal");

        // Advance past deadline so Turn 2 enters timeout finalization after its first empty scan.
        clockMs = deadlineMs + 1_000;
        shouldInject = true;

        const turn2 = await workerRunner.claimAndProcessOne("pg_worker_1");
        expect(injected).toBe(true);
        await commitTask;

        // Timeout finalization MUST see signal_seq (1) != observedSignalSeq (0), retry consumption
        // under a fresh snapshot, and deliver the timely signal instead of checkpointing null!
        expect(turn2?.status).toBe("completed");
        expect(turn2?.output).toEqual({
          timedOut: false,
          approvedBy: "overlap_timely_before_deadline",
        });

        // Sub-case B: Late overlapping signal (created_at > deadline) retries once, ignores the late
        // signal, observes updated signal_seq = 1, and cleanly checkpoints timeout (null)!
        clockMs = Date.parse("2026-12-13T13:00:00.000Z");
        const lateDeadlineMs = clockMs + 60_000;
        shouldInject = false;
        injected = false;
        commitTask = Promise.resolve();

        const lateStarted = await workerRunner.start({
          workspaceId: "ws_pg_1",
          workflowName: "pg_overlap_timeout",
          idempotencyKey: "overlap_timeout_late",
          input: { orderId: "ord_pg_3" },
        });
        targetRunId = lateStarted.runId;

        const lateTurn1 = await workerRunner.claimAndProcessOne("pg_worker_1");
        expect(lateTurn1?.status).toBe("waiting_signal");

        clockMs = lateDeadlineMs + 5_000;
        signalClockMs = lateDeadlineMs + 2_000; // Late signal: created_at is AFTER deadline!
        shouldInject = true;

        const lateTurn2 = await workerRunner.claimAndProcessOne("pg_worker_1");
        expect(injected).toBe(true);
        await commitTask;

        expect(lateTurn2?.status).toBe("completed");
        expect(lateTurn2?.output).toEqual({ timedOut: true });
        const unconsumed = await adminClient.query<{ consumed_at: string | null }>(
          "SELECT consumed_at FROM workflow_signals WHERE run_id = $1",
          [lateStarted.runId],
        );
        expect(unconsumed.rows).toHaveLength(1);
        expect(unconsumed.rows[0]?.consumed_at).toBeNull();
      } finally {
        await commitTask.catch(() => {});
        if (signalTxOpen) {
          await signalClient.query("ROLLBACK").catch(() => {});
        }
      }
    });

    it("executes full PostgresWorkflowRunner lifecycle (start, step replay, sleep, signal, cancel) against real PostgreSQL 18", async () => {
      let clockMs = Date.parse("2026-12-13T14:00:00.000Z");
      const runner = new PostgresWorkflowRunner({
        sql: workerClient,
        leaseRenewalIntervalMs: 0,
        now: () => new Date(clockMs),
      });

      let stepCalls = 0;
      runner.register<{ batchId: string }, { batchId: string; code: string }>(
        "pg_e2e_lifecycle",
        async (input, ctx) => {
          const prepared = await ctx.step("prepare", async () => {
            stepCalls += 1;
            return { batchId: input.batchId };
          });
          await ctx.sleep("nap", 10_000);
          const sig = await ctx.waitForSignal<{ code: string }>("wait_code", "go", 60_000);
          if (!sig) throw new Error("unexpected timeout");
          return { batchId: prepared.batchId, code: sig.code };
        },
      );

      const started = await runner.start({
        workspaceId: "ws_pg_e2e",
        workflowName: "pg_e2e_lifecycle",
        idempotencyKey: "e2e_1",
        input: { batchId: "b_42" },
      });
      expect(started.created).toBe(true);
      expect(
        await runner.start({
          workspaceId: "ws_pg_e2e",
          workflowName: "pg_e2e_lifecycle",
          idempotencyKey: "e2e_1",
          input: { batchId: "b_42" },
        }),
      ).toEqual({ runId: started.runId, created: false });

      expect((await runner.claimAndProcessOne("w1"))?.status).toBe("sleeping");
      expect(stepCalls).toBe(1);

      clockMs += 15_000;
      expect((await runner.claimAndProcessOne("w1"))?.status).toBe("waiting_signal");
      expect(stepCalls).toBe(1);

      expect(await runner.signal(started.runId, "go", { code: "ok_pg18" })).toBe(true);
      const done = await runner.claimAndProcessOne("w2");
      expect(done?.status).toBe("completed");
      expect(done?.output).toEqual({ batchId: "b_42", code: "ok_pg18" });
      expect(stepCalls).toBe(1);
    });
  },
);

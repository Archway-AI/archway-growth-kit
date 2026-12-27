import { describe, expect, it } from "vitest";
import {
  ARCHWAY_SYSTEM_SCOPE_GUC,
  ARCHWAY_USER_GUC,
  ARCHWAY_WORKSPACE_GUC,
  createPgScope,
  isPgScopeNestingError,
  isPgScopeValidationError,
  runDetachedFromScope,
  type PgClientLike,
  type PgPoolLike,
  type PgQueryResultLike,
} from "../src/index.ts";

const WS_A = "11111111-1111-4111-8111-111111111111";
const WS_B = "22222222-2222-4222-8222-222222222222";

interface QueryLogEntry {
  readonly clientId: number;
  readonly sql: string;
  readonly values: readonly unknown[];
}

interface MockClientState {
  readonly id: number;
  released: boolean;
  releasedWithError: Error | boolean | undefined;
  readonly gucs: Map<string, string>;
  readonly savepointStack: Array<{ readonly name: string; readonly snapshot: Map<string, string> }>;
  inTx: boolean;
}

function createMockPool(options?: {
  readonly failOnSql?: (sql: string, clientId: number, callCount: number) => Error | undefined;
}) {
  let nextClientId = 1;
  let queryCounter = 0;
  const clients: MockClientState[] = [];
  const log: QueryLogEntry[] = [];

  const pool: PgPoolLike<PgClientLike> = {
    async connect(): Promise<PgClientLike> {
      const state: MockClientState = {
        id: nextClientId++,
        released: false,
        releasedWithError: undefined,
        gucs: new Map(),
        savepointStack: [],
        inTx: false,
      };
      clients.push(state);

      return {
        async query<Row extends Record<string, unknown> = Record<string, unknown>>(
          text: string,
          values: unknown[] = [],
        ): Promise<PgQueryResultLike<Row>> {
          queryCounter += 1;
          log.push({ clientId: state.id, sql: text, values: [...values] });

          const injectedErr = options?.failOnSql?.(text, state.id, queryCounter);
          if (injectedErr) {
            throw injectedErr;
          }

          if (text === "BEGIN" || text === "BEGIN READ ONLY") {
            state.inTx = true;
            return { rows: [], rowCount: 0 };
          }
          if (text === "COMMIT" || text === "ROLLBACK") {
            state.inTx = false;
            state.gucs.clear();
            state.savepointStack.length = 0;
            return { rows: [], rowCount: 0 };
          }
          if (text.startsWith("SAVEPOINT ")) {
            const name = text.slice("SAVEPOINT ".length).trim();
            state.savepointStack.push({ name, snapshot: new Map(state.gucs) });
            return { rows: [], rowCount: 0 };
          }
          if (text.startsWith("RELEASE SAVEPOINT ")) {
            const name = text.slice("RELEASE SAVEPOINT ".length).trim();
            const idx = state.savepointStack.findIndex((sp) => sp.name === name);
            if (idx >= 0) {
              state.savepointStack.splice(idx);
            }
            return { rows: [], rowCount: 0 };
          }
          if (text.startsWith("ROLLBACK TO SAVEPOINT ")) {
            const name = text.slice("ROLLBACK TO SAVEPOINT ".length).trim();
            const idx = state.savepointStack.findIndex((sp) => sp.name === name);
            if (idx >= 0) {
              const target = state.savepointStack[idx];
              state.gucs.clear();
              for (const [k, v] of target?.snapshot ?? []) {
                state.gucs.set(k, v);
              }
              state.savepointStack.splice(idx + 1);
            }
            return { rows: [], rowCount: 0 };
          }
          if (text.includes("pg_catalog.set_config(")) {
            for (let i = 0; i < values.length; i += 2) {
              const k = String(values[i]);
              const v = String(values[i + 1] ?? "");
              state.gucs.set(k, v);
            }
            return { rows: [{} as Row], rowCount: 1 };
          }
          if (text.includes("pg_catalog.current_setting(")) {
            const row: Record<string, unknown> = {};
            for (let i = 0; i < values.length; i += 1) {
              const k = String(values[i]);
              row[`v${i}`] = state.gucs.get(k) ?? "";
            }
            return { rows: [row as Row], rowCount: 1 };
          }

          return { rows: [], rowCount: 0 };
        },
        release(err?: Error | boolean): void {
          state.released = true;
          state.releasedWithError = err;
        },
      };
    },
  };

  return { pool, clients, log };
}

describe("createPgScope transaction-local ALS scoper", () => {
  it("awaits BEGIN [READ ONLY] + transaction-local set_config BEFORE invoking callback and writes optional legacyGuc", async () => {
    const { pool, clients, log } = createMockPool();
    const scoper = createPgScope({
      pool,
      legacyGuc: "archway.workspace_id",
      legacySystemScopeGuc: "archway.system_scope",
    });

    const events: string[] = [];
    const value = await scoper.withScope(
      WS_A,
      async (ctx) => {
        events.push(`callback:${log.length}`);
        expect(ctx.mode).toBe("tenant");
        expect(ctx.scopeId).toBe(WS_A);
        expect(ctx.userId).toBe("usr_42");
        expect(ctx.readOnly).toBe(true);
        expect(ctx.depth).toBe(0);
        expect(scoper.getCurrentScope()?.scopeId).toBe(WS_A);
        await ctx.client.query("SELECT 1");
        return "ok";
      },
      { readOnly: true, userId: "usr_42" },
    );

    expect(value).toBe("ok");
    expect(events).toEqual(["callback:2"]);
    expect(log[0]?.sql).toBe("BEGIN READ ONLY");
    expect(log[1]?.sql).toContain("pg_catalog.set_config");
    expect(log[1]?.values).toEqual([
      ARCHWAY_WORKSPACE_GUC,
      WS_A,
      "archway.workspace_id",
      WS_A,
      ARCHWAY_USER_GUC,
      "usr_42",
      ARCHWAY_SYSTEM_SCOPE_GUC,
      "",
      "archway.system_scope",
      "",
    ]);
    expect(log[2]?.sql).toBe("SELECT 1");
    expect(log[3]?.sql).toBe("COMMIT");
    expect(clients).toHaveLength(1);
    expect(clients[0]?.released).toBe(true);
    expect(clients[0]?.releasedWithError).toBeUndefined();
    expect(scoper.getCurrentScope()).toBeUndefined();
  });

  it("validates scopeId and config before checking out any pool connection", async () => {
    const { pool, clients } = createMockPool();
    expect(() =>
      createPgScope({ pool, guc: "app.workspace_id", legacyGuc: "app.workspace_id" }),
    ).toThrow();
    expect(() => createPgScope({ pool, guc: "invalid;sql" })).toThrow();

    const scoper = createPgScope({ pool });
    await expect(scoper.withScope("NOT-A-UUID", async () => "x")).rejects.toSatisfy(
      (err: unknown) => isPgScopeValidationError(err) && err.code === "INVALID_UUID_SCOPE_ID",
    );
    expect(clients).toHaveLength(0);
  });

  it("reuses the active transaction via SAVEPOINT on same-scope nesting and rolls back only the inner savepoint on failure", async () => {
    const { pool, clients, log } = createMockPool();
    const scoper = createPgScope({ pool });

    await scoper.withScope(WS_A, async ({ client }) => {
      await client.query("INSERT outer_before");
      await expect(
        scoper.withScope(WS_A, async (inner) => {
          expect(inner.depth).toBe(1);
          await inner.client.query("INSERT inner_fail");
          throw new Error("inner boom");
        }),
      ).rejects.toThrow("inner boom");

      await scoper.withScope(WS_A, async (inner2) => {
        expect(inner2.depth).toBe(1);
        await inner2.client.query("INSERT inner_ok");
      });
      await client.query("INSERT outer_after");
    });

    expect(clients).toHaveLength(1);
    expect(clients[0]?.releasedWithError).toBeUndefined();
    expect(log.map((entry) => entry.sql)).toEqual([
      "BEGIN",
      expect.stringContaining("set_config"),
      "INSERT outer_before",
      "SAVEPOINT archway_sp_1",
      "INSERT inner_fail",
      "ROLLBACK TO SAVEPOINT archway_sp_1",
      "RELEASE SAVEPOINT archway_sp_1",
      "SAVEPOINT archway_sp_2",
      "INSERT inner_ok",
      "RELEASE SAVEPOINT archway_sp_2",
      "INSERT outer_after",
      "COMMIT",
    ]);
  });

  it("fails closed on cross-scope nesting (A -> B, read-write inside read-only, tenant -> system, system -> tenant) unless { isolated: true }", async () => {
    const { pool, clients } = createMockPool();
    const scoper = createPgScope({ pool });

    await scoper.withScope(WS_A, async () => {
      // Cross-workspace rejected
      await expect(scoper.withScope(WS_B, async () => "bad")).rejects.toSatisfy(
        (err: unknown) => isPgScopeNestingError(err) && err.code === "CROSS_SCOPE_NESTING",
      );

      // Tenant -> system rejected
      await expect(scoper.withSystemScope(async () => "bad")).rejects.toSatisfy(
        (err: unknown) => isPgScopeNestingError(err) && err.code === "CROSS_SCOPE_NESTING",
      );

      // Isolated cross-workspace succeeds on a second checked-out client
      const isolatedResult = await scoper.withScope(
        WS_B,
        async (ctx) => {
          expect(ctx.scopeId).toBe(WS_B);
          expect(ctx.depth).toBe(0);
          return "isolated-b";
        },
        { isolated: true },
      );
      expect(isolatedResult).toBe("isolated-b");
    });

    // Read-write inside read-only rejected
    await scoper.withScope(
      WS_A,
      async () => {
        await expect(scoper.withScope(WS_A, async () => "write")).rejects.toSatisfy(
          (err: unknown) => isPgScopeNestingError(err) && err.code === "READ_ONLY_ESCALATION",
        );

        // Nested readOnly: true succeeds via savepoint
        const nestedRo = await scoper.withScope(WS_A, async () => "ro-ok", { readOnly: true });
        expect(nestedRo).toBe("ro-ok");

        // Isolated read-write succeeds on a fresh client
        const isoRw = await scoper.withScope(WS_A, async () => "iso-rw", { isolated: true });
        expect(isoRw).toBe("iso-rw");
      },
      { readOnly: true },
    );

    // System -> tenant without savepoint switch rejected
    await scoper.withSystemScope(async () => {
      await expect(scoper.withScope(WS_A, async () => "bad")).rejects.toSatisfy(
        (err: unknown) => isPgScopeNestingError(err) && err.code === "CROSS_SCOPE_NESTING",
      );
    });

    expect(clients.every((c) => c.released && c.releasedWithError === undefined)).toBe(true);
  });

  it("withSavepointScopeSwitch reads prior GUCs in a separate SELECT BEFORE mutating and unconditionally restores ALL empty GUCs before RELEASE SAVEPOINT", async () => {
    const { pool, clients, log } = createMockPool();

    // Disabled by default
    const disabledScoper = createPgScope({ pool });
    await expect(disabledScoper.withUnscopedTransaction(async () => "nope")).rejects.toSatisfy(
      (err: unknown) => isPgScopeNestingError(err) && err.code === "SAVEPOINT_SWITCH_DISABLED",
    );

    const scoper = createPgScope({
      pool,
      legacyGuc: "archway.workspace_id",
      allowSavepointScopeSwitch: true,
    });

    await scoper.withUnscopedTransaction(async () => {
      await scoper.withSavepointScopeSwitch({ mode: "tenant", scopeId: WS_A }, async (ctx) => {
        expect(ctx.mode).toBe("tenant");
        expect(ctx.scopeId).toBe(WS_A);
        expect(ctx.depth).toBe(1);
        await ctx.client.query("SELECT scoped_work");
      });
    });

    const sqls = log.map((e) => e.sql);
    const spIdx = sqls.indexOf("SAVEPOINT archway_sp_1");
    const readIdx = spIdx + 1;
    const applyIdx = spIdx + 2;
    const workIdx = spIdx + 3;
    const restoreIdx = spIdx + 4;
    const releaseIdx = spIdx + 5;

    // Crucial Astra 6.3 invariant #1: read prior GUCs in a SEPARATE SELECT BEFORE set_config
    expect(sqls[readIdx]).toContain("pg_catalog.current_setting");
    expect(sqls[readIdx]).not.toContain("set_config");
    expect(sqls[applyIdx]).toContain("pg_catalog.set_config");
    expect(sqls[applyIdx]).not.toContain("current_setting");
    expect(sqls[workIdx]).toBe("SELECT scoped_work");

    // Crucial Astra 6.3 invariant #2: UNCONDITIONALLY restore ALL empty GUCs ('') BEFORE RELEASE SAVEPOINT
    expect(sqls[restoreIdx]).toContain("pg_catalog.set_config");
    expect(log[restoreIdx]?.values).toEqual([
      ARCHWAY_WORKSPACE_GUC,
      "",
      "archway.workspace_id",
      "",
      ARCHWAY_USER_GUC,
      "",
      ARCHWAY_SYSTEM_SCOPE_GUC,
      "",
    ]);
    expect(sqls[releaseIdx]).toBe("RELEASE SAVEPOINT archway_sp_1");
    expect(clients[0]?.releasedWithError).toBeUndefined();
  });

  it("rejects concurrent sibling savepoint switches on the same PostgreSQL connection", async () => {
    const { pool } = createMockPool();
    const scoper = createPgScope({ pool, allowSavepointScopeSwitch: true });

    await scoper.withSystemScope(async () => {
      let releaseFirst!: () => void;
      const firstGate = new Promise<void>((resolve) => {
        releaseFirst = resolve;
      });
      let firstEntered!: () => void;
      const firstStarted = new Promise<void>((resolve) => {
        firstEntered = resolve;
      });

      const p1 = scoper.withSavepointScopeSwitch({ mode: "tenant", scopeId: WS_A }, async () => {
        firstEntered();
        await firstGate;
      });

      await firstStarted;
      await expect(
        scoper.withSavepointScopeSwitch({ mode: "tenant", scopeId: WS_B }, async () => "race"),
      ).rejects.toSatisfy(
        (err: unknown) => isPgScopeNestingError(err) && err.code === "CONCURRENT_SAVEPOINT_SWITCH",
      );

      releaseFirst();
      await p1;
    });
  });

  it("detaches post-commit callbacks via runDetachedFromScope and rejects closed-scope reuse", async () => {
    const { pool } = createMockPool();
    const scoper = createPgScope({ pool });

    let capturedCallback: (() => Promise<void>) | undefined;
    let detachedCallback: (() => Promise<void>) | undefined;

    await scoper.withScope(WS_A, async () => {
      // Simulate accidentally capturing the ALS context (like a raw setTimeout/microtask)
      capturedCallback = AsyncLocalStorageBindCapture(async () => {
        await scoper.withScope(WS_A, async () => undefined);
      });

      // Properly detached callback starts a fresh scope cleanly after outer commit
      detachedCallback = runDetachedFromScope(() => async () => {
        expect(scoper.getCurrentScope()).toBeUndefined();
        await scoper.withScope(WS_A, async (ctx) => {
          expect(ctx.depth).toBe(0);
        });
      });
    });

    await expect(capturedCallback?.()).rejects.toSatisfy(
      (err: unknown) => isPgScopeNestingError(err) && err.code === "SCOPE_ALREADY_CLOSED",
    );
    await expect(detachedCallback?.()).resolves.toBeUndefined();
  });

  it("destroys (poisons) the checked-out client on BEGIN, scope binding, ROLLBACK, COMMIT, or savepoint recovery failures", async () => {
    // 1. Failure on BEGIN
    {
      const { pool, clients } = createMockPool({
        failOnSql: (sql) => (sql === "BEGIN" ? new Error("begin failed") : undefined),
      });
      const scoper = createPgScope({ pool });
      await expect(scoper.withScope(WS_A, async () => "x")).rejects.toThrow("begin failed");
      expect(clients[0]?.released).toBe(true);
      expect(clients[0]?.releasedWithError).toBeInstanceOf(Error);
    }

    // 2. Failure on set_config scope binding
    {
      const { pool, clients } = createMockPool({
        failOnSql: (sql) =>
          sql.includes("set_config") ? new Error("set_config failed") : undefined,
      });
      const scoper = createPgScope({ pool });
      await expect(scoper.withScope(WS_A, async () => "x")).rejects.toThrow("set_config failed");
      expect(clients[0]?.released).toBe(true);
      expect(clients[0]?.releasedWithError).toBeInstanceOf(Error);
    }

    // 3. Failure on ROLLBACK after callback throws
    {
      const { pool, clients } = createMockPool({
        failOnSql: (sql) => (sql === "ROLLBACK" ? new Error("rollback socket dead") : undefined),
      });
      const scoper = createPgScope({ pool });
      await expect(
        scoper.withScope(WS_A, async () => {
          throw new Error("app error");
        }),
      ).rejects.toThrow("app error");
      expect(clients[0]?.released).toBe(true);
      expect(clients[0]?.releasedWithError).toBeInstanceOf(Error);
    }

    // 4. Failure on ROLLBACK TO SAVEPOINT marks outer tx poisoned and destroys client
    {
      const { pool, clients } = createMockPool({
        failOnSql: (sql) =>
          sql.startsWith("ROLLBACK TO SAVEPOINT") ? new Error("sp rollback failed") : undefined,
      });
      const scoper = createPgScope({ pool });
      await expect(
        scoper.withScope(WS_A, async () => {
          await scoper
            .withScope(WS_A, async () => {
              throw new Error("inner err");
            })
            .catch(() => undefined);
        }),
      ).rejects.toThrow("sp rollback failed");
      expect(clients[0]?.released).toBe(true);
      expect(clients[0]?.releasedWithError).toBeInstanceOf(Error);
    }

    // 5. Normal callback failure with clean ROLLBACK returns clean client to pool (no poisoning!)
    {
      const { pool, clients } = createMockPool();
      const scoper = createPgScope({ pool });
      await expect(
        scoper.withScope(WS_A, async () => {
          throw new Error("ordinary domain error");
        }),
      ).rejects.toThrow("ordinary domain error");
      expect(clients[0]?.released).toBe(true);
      expect(clients[0]?.releasedWithError).toBeUndefined();
    }
  });
});

function AsyncLocalStorageBindCapture<T>(fn: () => Promise<T>): () => Promise<T> {
  // Captures the current ALS execution context cleanly via AsyncResource-equivalent promise chain.
  const trigger: { resolve?: () => void } = {};
  const gate = new Promise<void>((resolve) => {
    trigger.resolve = resolve;
  });
  const bound = gate.then(() => fn());
  // Prevent unhandled rejection before the test awaits the returned thunk.
  bound.catch(() => undefined);
  return () => {
    trigger.resolve?.();
    return bound;
  };
}

import { AsyncLocalStorage } from "node:async_hooks";
import {
  ARCHWAY_SYSTEM_SCOPE_ENABLED_VALUE,
  ARCHWAY_SYSTEM_SCOPE_GUC,
  ARCHWAY_USER_GUC,
  ARCHWAY_WORKSPACE_GUC,
  type ScopeIdKind,
} from "./constants.ts";
import { PgScopeValidationError, validateGucName, validateScopeId } from "./validate.ts";

export interface PgQueryResultLike<Row = Record<string, unknown>> {
  readonly rows: readonly Row[];
  readonly rowCount?: number | null;
}

export interface PgClientLike {
  query<Row extends Record<string, unknown> = Record<string, unknown>>(
    text: string,
    values?: unknown[],
  ): Promise<PgQueryResultLike<Row>>;
  release(err?: Error | boolean): void;
}

export interface PgPoolLike<Client extends PgClientLike = PgClientLike> {
  connect(): Promise<Client>;
}

export type PgScopeMode = "tenant" | "system" | "unscoped";

export type PgScopeNestingErrorCode =
  | "CROSS_SCOPE_NESTING"
  | "READ_ONLY_ESCALATION"
  | "SAVEPOINT_SWITCH_DISABLED"
  | "CONCURRENT_SAVEPOINT_SWITCH"
  | "NO_ACTIVE_SCOPE"
  | "SCOPE_ALREADY_CLOSED"
  | "SCOPE_POISONED";

export class PgScopeNestingError extends Error {
  readonly code: PgScopeNestingErrorCode;

  constructor(code: PgScopeNestingErrorCode, message: string) {
    super(message);
    this.name = "PgScopeNestingError";
    this.code = code;
  }
}

export function isPgScopeNestingError(error: unknown): error is PgScopeNestingError {
  return error instanceof PgScopeNestingError;
}

export interface PgActiveScope {
  readonly mode: PgScopeMode;
  readonly scopeId: string | null;
  readonly userId: string | null;
  readonly readOnly: boolean;
  readonly depth: number;
  readonly guc: string;
}

export interface PgScopeContext<Client extends PgClientLike = PgClientLike> extends PgActiveScope {
  readonly client: Client;
}

export interface CreatePgScopeOptions<Client extends PgClientLike = PgClientLike> {
  readonly pool: PgPoolLike<Client>;
  /** Canonical tenant scope GUC (default: `"app.workspace_id"`). */
  readonly guc?: string;
  /** Optional transitional legacy tenant GUC written identically in the same transaction. */
  readonly legacyGuc?: string;
  /** Validation mode for tenant scope IDs (default: `"uuid"`). */
  readonly idKind?: ScopeIdKind;
  /** Optional user context GUC (default: `"app.user_id"`). */
  readonly userGuc?: string;
  /** Validation mode for optional `userId` values (default: `"text"`). */
  readonly userIdKind?: ScopeIdKind;
  /** Canonical system scope GUC (default: `"app.system_scope"`). */
  readonly systemScopeGuc?: string;
  /** Optional transitional legacy system scope GUC cleared/set identically with `systemScopeGuc`. */
  readonly legacySystemScopeGuc?: string;
  /**
   * Explicitly enables privileged `withSavepointScopeSwitch` and `withUnscopedTransaction`.
   * Defaults to `false` (fail-closed).
   */
  readonly allowSavepointScopeSwitch?: boolean;
}

export interface WithScopeOptions {
  /** Execute the transaction with `BEGIN READ ONLY`. */
  readonly readOnly?: boolean;
  /**
   * Explicitly check out a separate connection and transaction instead of reusing or rejecting
   * an active enclosing scope.
   */
  readonly isolated?: boolean;
  /** Optional authenticated user ID bound transaction-locally to `userGuc`. */
  readonly userId?: string;
}

export interface WithSystemScopeOptions {
  /** Execute the transaction with `BEGIN READ ONLY`. */
  readonly readOnly?: boolean;
  /**
   * Explicitly check out a separate connection and transaction instead of reusing or rejecting
   * an active enclosing scope.
   */
  readonly isolated?: boolean;
}

export interface WithUnscopedTransactionOptions {
  /** Execute the transaction with `BEGIN READ ONLY`. */
  readonly readOnly?: boolean;
  /** Always check out a separate connection (default `true` when already inside a scope). */
  readonly isolated?: boolean;
}

export type SavepointScopeSwitchTarget =
  | {
      readonly mode: "tenant";
      readonly scopeId: string;
      readonly userId?: string;
    }
  | {
      readonly mode: "system";
    };

export interface PgScoper<Client extends PgClientLike = PgClientLike> {
  readonly guc: string;
  readonly legacyGuc: string | null;
  readonly userGuc: string;
  readonly systemScopeGuc: string;
  readonly legacySystemScopeGuc: string | null;
  readonly idKind: ScopeIdKind;
  readonly userIdKind: ScopeIdKind;
  withScope<T>(
    scopeId: string,
    fn: (ctx: PgScopeContext<Client>) => Promise<T>,
    options?: WithScopeOptions,
  ): Promise<T>;
  withSystemScope<T>(
    fn: (ctx: PgScopeContext<Client>) => Promise<T>,
    options?: WithSystemScopeOptions,
  ): Promise<T>;
  withUnscopedTransaction<T>(
    fn: (ctx: PgScopeContext<Client>) => Promise<T>,
    options?: WithUnscopedTransactionOptions,
  ): Promise<T>;
  withSavepointScopeSwitch<T>(
    target: SavepointScopeSwitchTarget,
    fn: (ctx: PgScopeContext<Client>) => Promise<T>,
  ): Promise<T>;
  getCurrentScope(): PgActiveScope | undefined;
  requireCurrentScope(): PgActiveScope;
  runDetachedFromScope<T>(fn: () => T): T;
}

interface SharedTxHandle<Client extends PgClientLike = PgClientLike> {
  readonly client: Client;
  readonly txReadOnly: boolean;
  savepointSeq: number;
  closed: boolean;
  poisoned: boolean;
  poisonError: Error | undefined;
  activeToken: symbol;
}

interface InternalScopeFrame<Client extends PgClientLike = PgClientLike> {
  readonly handle: SharedTxHandle<Client>;
  readonly token: symbol;
  readonly mode: PgScopeMode;
  readonly scopeId: string | null;
  readonly userId: string | null;
  readonly readOnly: boolean;
  readonly depth: number;
  readonly guc: string;
}

type ScopeStoreMap = ReadonlyMap<symbol, InternalScopeFrame<PgClientLike>>;

const EMPTY_SCOPE_MAP: ScopeStoreMap = new Map();
const scopeStorage = new AsyncLocalStorage<ScopeStoreMap>();

/**
 * Detaches `fn` from all active PostgreSQL scope transactions in `AsyncLocalStorage`.
 * Use for post-commit hooks, fire-and-forget work, or background tasks so detached callbacks
 * never inherit an enclosing or soon-to-be-closed transaction state.
 */
export function runDetachedFromScope<T>(fn: () => T): T {
  return scopeStorage.run(EMPTY_SCOPE_MAP, fn);
}

function toError(value: unknown): Error {
  if (value instanceof Error) {
    return value;
  }
  return new Error(typeof value === "string" ? value : "Unknown PostgreSQL scope error");
}

function buildSetConfigSql(entries: readonly (readonly [string, string])[]): {
  readonly text: string;
  readonly values: unknown[];
} {
  const exprs: string[] = [];
  const values: unknown[] = [];
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (!entry) continue;
    const keyIdx = i * 2 + 1;
    const valIdx = i * 2 + 2;
    exprs.push(`pg_catalog.set_config($${keyIdx}, $${valIdx}, true)`);
    values.push(entry[0], entry[1]);
  }
  return {
    text: `SELECT ${exprs.join(", ")}`,
    values,
  };
}

function buildReadCurrentSettingsSql(gucNames: readonly string[]): {
  readonly text: string;
  readonly values: unknown[];
} {
  const exprs: string[] = [];
  const values: unknown[] = [];
  for (let i = 0; i < gucNames.length; i += 1) {
    const name = gucNames[i];
    if (name === undefined) continue;
    exprs.push(`COALESCE(pg_catalog.current_setting($${i + 1}, true), '') AS v${i}`);
    values.push(name);
  }
  return {
    text: `SELECT ${exprs.join(", ")}`,
    values,
  };
}

function toPublicScope(frame: InternalScopeFrame<PgClientLike>): PgActiveScope {
  return Object.freeze({
    mode: frame.mode,
    scopeId: frame.scopeId,
    userId: frame.userId,
    readOnly: frame.readOnly,
    depth: frame.depth,
    guc: frame.guc,
  });
}

function toScopeContext<Client extends PgClientLike>(
  frame: InternalScopeFrame<Client>,
): PgScopeContext<Client> {
  return Object.freeze({
    client: frame.handle.client,
    mode: frame.mode,
    scopeId: frame.scopeId,
    userId: frame.userId,
    readOnly: frame.readOnly,
    depth: frame.depth,
    guc: frame.guc,
  });
}

function nextScopeMap(
  scoperKey: symbol,
  frame: InternalScopeFrame<PgClientLike>,
): ReadonlyMap<symbol, InternalScopeFrame<PgClientLike>> {
  const current = scopeStorage.getStore();
  const next = new Map<symbol, InternalScopeFrame<PgClientLike>>(current ?? undefined);
  next.set(scoperKey, frame);
  return next;
}

function assertUniqueGucs(gucs: readonly (readonly [string, string])[]): void {
  const seen = new Map<string, string>();
  for (const [field, name] of gucs) {
    const prior = seen.get(name);
    if (prior !== undefined) {
      throw new PgScopeValidationError(
        "INVALID_GUC_NAME",
        field,
        `${field} ("${name}") must be distinct from ${prior}.`,
      );
    }
    seen.set(name, field);
  }
}

export function createPgScope<Client extends PgClientLike = PgClientLike>(
  options: CreatePgScopeOptions<Client>,
): PgScoper<Client> {
  const guc = validateGucName(options.guc ?? ARCHWAY_WORKSPACE_GUC, "guc");
  const legacyGuc =
    options.legacyGuc !== undefined ? validateGucName(options.legacyGuc, "legacyGuc") : null;
  const userGuc = validateGucName(options.userGuc ?? ARCHWAY_USER_GUC, "userGuc");
  const systemScopeGuc = validateGucName(
    options.systemScopeGuc ?? ARCHWAY_SYSTEM_SCOPE_GUC,
    "systemScopeGuc",
  );
  const legacySystemScopeGuc =
    options.legacySystemScopeGuc !== undefined
      ? validateGucName(options.legacySystemScopeGuc, "legacySystemScopeGuc")
      : null;

  const configuredGucs: Array<readonly [string, string]> = [
    ["guc", guc],
    ["userGuc", userGuc],
    ["systemScopeGuc", systemScopeGuc],
  ];
  if (legacyGuc !== null) configuredGucs.push(["legacyGuc", legacyGuc]);
  if (legacySystemScopeGuc !== null) {
    configuredGucs.push(["legacySystemScopeGuc", legacySystemScopeGuc]);
  }
  assertUniqueGucs(configuredGucs);

  const idKind: ScopeIdKind = options.idKind ?? "uuid";
  const userIdKind: ScopeIdKind = options.userIdKind ?? "text";
  const allowSavepointScopeSwitch = options.allowSavepointScopeSwitch === true;
  const scoperKey = Symbol(`@archwayai/pg-scope:${guc}`);

  const managedGucNames: readonly string[] = Object.freeze([
    guc,
    ...(legacyGuc !== null ? [legacyGuc] : []),
    userGuc,
    systemScopeGuc,
    ...(legacySystemScopeGuc !== null ? [legacySystemScopeGuc] : []),
  ]);

  function buildTargetEntries(
    mode: PgScopeMode,
    scopeId: string | null,
    userId: string | null,
  ): readonly (readonly [string, string])[] {
    const tenantVal = mode === "tenant" && scopeId !== null ? scopeId : "";
    const userVal = mode === "tenant" && userId !== null ? userId : "";
    const sysVal = mode === "system" ? ARCHWAY_SYSTEM_SCOPE_ENABLED_VALUE : "";

    const entries: Array<readonly [string, string]> = [[guc, tenantVal]];
    if (legacyGuc !== null) {
      entries.push([legacyGuc, tenantVal]);
    }
    entries.push([userGuc, userVal]);
    entries.push([systemScopeGuc, sysVal]);
    if (legacySystemScopeGuc !== null) {
      entries.push([legacySystemScopeGuc, sysVal]);
    }
    return entries;
  }

  function getActiveFrame(): InternalScopeFrame<Client> | undefined {
    const store = scopeStorage.getStore();
    return store?.get(scoperKey) as InternalScopeFrame<Client> | undefined;
  }

  function assertUsableFrame(frame: InternalScopeFrame<Client>): void {
    if (frame.handle.closed) {
      throw new PgScopeNestingError(
        "SCOPE_ALREADY_CLOSED",
        "Enclosing PostgreSQL scope transaction is already closed. Use runDetachedFromScope() for post-commit callbacks or pass { isolated: true }.",
      );
    }
    if (frame.handle.poisoned) {
      throw new PgScopeNestingError(
        "SCOPE_POISONED",
        "Enclosing PostgreSQL scope transaction is poisoned after an earlier transaction or savepoint failure.",
      );
    }
  }

  async function runFreshTransaction<T>(
    mode: PgScopeMode,
    scopeId: string | null,
    userId: string | null,
    readOnly: boolean,
    fn: (ctx: PgScopeContext<Client>) => Promise<T>,
  ): Promise<T> {
    const client = await options.pool.connect();
    const rootToken = Symbol("pg-scope-tx");
    const handle: SharedTxHandle<Client> = {
      client,
      txReadOnly: readOnly,
      savepointSeq: 0,
      closed: false,
      poisoned: false,
      poisonError: undefined,
      activeToken: rootToken,
    };

    let txStarted = false;
    let setupCompleted = false;

    try {
      await client.query(readOnly ? "BEGIN READ ONLY" : "BEGIN");
      txStarted = true;

      const setSql = buildSetConfigSql(buildTargetEntries(mode, scopeId, userId));
      await client.query(setSql.text, setSql.values);
      setupCompleted = true;

      const frame: InternalScopeFrame<Client> = {
        handle,
        token: rootToken,
        mode,
        scopeId,
        userId,
        readOnly,
        depth: 0,
        guc,
      };

      const result = await scopeStorage.run(nextScopeMap(scoperKey, frame), () =>
        fn(toScopeContext(frame)),
      );

      if (handle.poisoned) {
        throw (
          handle.poisonError ??
          new PgScopeNestingError(
            "SCOPE_POISONED",
            "PostgreSQL transaction was poisoned during a nested savepoint operation and cannot commit.",
          )
        );
      }

      try {
        await client.query("COMMIT");
      } catch (commitErr) {
        const err = toError(commitErr);
        handle.poisoned = true;
        handle.poisonError = err;
        throw err;
      }

      return result;
    } catch (err) {
      if (!setupCompleted) {
        // Any failure during BEGIN or scope GUC binding MUST destroy the client so uncertain
        // transaction state can never return to the pool.
        const errObj = toError(err);
        handle.poisoned = true;
        handle.poisonError = errObj;
        if (txStarted) {
          await client.query("ROLLBACK").catch(() => undefined);
        }
        throw err;
      }

      if (!handle.poisoned) {
        try {
          await client.query("ROLLBACK");
        } catch (rollbackErr) {
          handle.poisoned = true;
          handle.poisonError = toError(rollbackErr);
        }
      } else {
        // Best-effort rollback before destroying the poisoned client.
        await client.query("ROLLBACK").catch(() => undefined);
      }
      throw err;
    } finally {
      handle.closed = true;
      if (handle.poisoned) {
        client.release(handle.poisonError ?? new Error("PostgreSQL scope client poisoned"));
      } else {
        client.release();
      }
    }
  }

  async function runSameScopeSavepoint<T>(
    parent: InternalScopeFrame<Client>,
    readOnly: boolean,
    fn: (ctx: PgScopeContext<Client>) => Promise<T>,
  ): Promise<T> {
    const spName = `archway_sp_${++parent.handle.savepointSeq}`;
    const childToken = Symbol(spName);
    const prevToken = parent.handle.activeToken;

    if (prevToken !== parent.token) {
      throw new PgScopeNestingError(
        "CONCURRENT_SAVEPOINT_SWITCH",
        "Cannot nest a savepoint concurrently while a sibling savepoint is active on the same PostgreSQL connection.",
      );
    }

    try {
      await parent.handle.client.query(`SAVEPOINT ${spName}`);
    } catch (spErr) {
      parent.handle.poisoned = true;
      parent.handle.poisonError = toError(spErr);
      throw spErr;
    }

    parent.handle.activeToken = childToken;

    const childFrame: InternalScopeFrame<Client> = {
      handle: parent.handle,
      token: childToken,
      mode: parent.mode,
      scopeId: parent.scopeId,
      userId: parent.userId,
      readOnly: parent.readOnly || readOnly,
      depth: parent.depth + 1,
      guc: parent.guc,
    };

    try {
      const result = await scopeStorage.run(nextScopeMap(scoperKey, childFrame), () =>
        fn(toScopeContext(childFrame)),
      );
      if (parent.handle.poisoned) {
        throw (
          parent.handle.poisonError ??
          new PgScopeNestingError(
            "SCOPE_POISONED",
            "PostgreSQL transaction was poisoned inside nested savepoint.",
          )
        );
      }
      try {
        await parent.handle.client.query(`RELEASE SAVEPOINT ${spName}`);
      } catch (releaseErr) {
        parent.handle.poisoned = true;
        parent.handle.poisonError = toError(releaseErr);
        throw releaseErr;
      }
      return result;
    } catch (err) {
      if (!parent.handle.poisoned) {
        try {
          await parent.handle.client.query(`ROLLBACK TO SAVEPOINT ${spName}`);
          await parent.handle.client.query(`RELEASE SAVEPOINT ${spName}`);
        } catch (rollbackErr) {
          parent.handle.poisoned = true;
          parent.handle.poisonError = toError(rollbackErr);
        }
      }
      throw err;
    } finally {
      if (parent.handle.activeToken === childToken) {
        parent.handle.activeToken = prevToken;
      }
    }
  }

  async function withScope<T>(
    rawScopeId: string,
    fn: (ctx: PgScopeContext<Client>) => Promise<T>,
    scopeOptions: WithScopeOptions = {},
  ): Promise<T> {
    const scopeId = validateScopeId(idKind, rawScopeId, "scopeId");
    const validatedUserId =
      scopeOptions.userId !== undefined
        ? validateScopeId(userIdKind, scopeOptions.userId, "userId")
        : undefined;
    const requestedReadOnly = scopeOptions.readOnly === true;

    if (scopeOptions.isolated === true) {
      return runFreshTransaction("tenant", scopeId, validatedUserId ?? null, requestedReadOnly, fn);
    }

    const active = getActiveFrame();
    if (!active) {
      return runFreshTransaction("tenant", scopeId, validatedUserId ?? null, requestedReadOnly, fn);
    }

    assertUsableFrame(active);

    if (active.mode !== "tenant") {
      throw new PgScopeNestingError(
        "CROSS_SCOPE_NESTING",
        `Cannot nest tenant scope inside active "${active.mode}" transaction. Use withSavepointScopeSwitch() or pass { isolated: true }.`,
      );
    }

    if (active.scopeId !== scopeId) {
      throw new PgScopeNestingError(
        "CROSS_SCOPE_NESTING",
        `Cannot nest different tenant scope inside an active tenant transaction. Pass { isolated: true } for a separate transaction.`,
      );
    }

    if (validatedUserId !== undefined && validatedUserId !== active.userId) {
      throw new PgScopeNestingError(
        "CROSS_SCOPE_NESTING",
        "Cannot switch userId inside an active tenant transaction. Pass { isolated: true } for a separate transaction.",
      );
    }

    if (active.readOnly && !requestedReadOnly) {
      throw new PgScopeNestingError(
        "READ_ONLY_ESCALATION",
        "Cannot nest a read-write scope inside an active READ ONLY transaction. Pass { isolated: true } for a separate transaction.",
      );
    }

    return runSameScopeSavepoint(active, requestedReadOnly, fn);
  }

  async function withSystemScope<T>(
    fn: (ctx: PgScopeContext<Client>) => Promise<T>,
    scopeOptions: WithSystemScopeOptions = {},
  ): Promise<T> {
    const requestedReadOnly = scopeOptions.readOnly === true;

    if (scopeOptions.isolated === true) {
      return runFreshTransaction("system", null, null, requestedReadOnly, fn);
    }

    const active = getActiveFrame();
    if (!active) {
      return runFreshTransaction("system", null, null, requestedReadOnly, fn);
    }

    assertUsableFrame(active);

    if (active.mode !== "system") {
      throw new PgScopeNestingError(
        "CROSS_SCOPE_NESTING",
        `Cannot escalate from active "${active.mode}" transaction to system scope. Pass { isolated: true } for a separate transaction.`,
      );
    }

    if (active.readOnly && !requestedReadOnly) {
      throw new PgScopeNestingError(
        "READ_ONLY_ESCALATION",
        "Cannot nest a read-write system scope inside an active READ ONLY system transaction. Pass { isolated: true } for a separate transaction.",
      );
    }

    return runSameScopeSavepoint(active, requestedReadOnly, fn);
  }

  async function withUnscopedTransaction<T>(
    fn: (ctx: PgScopeContext<Client>) => Promise<T>,
    txOptions: WithUnscopedTransactionOptions = {},
  ): Promise<T> {
    if (!allowSavepointScopeSwitch) {
      throw new PgScopeNestingError(
        "SAVEPOINT_SWITCH_DISABLED",
        "withUnscopedTransaction() requires createPgScope({ allowSavepointScopeSwitch: true }).",
      );
    }
    const active = getActiveFrame();
    if (active && txOptions.isolated === false) {
      throw new PgScopeNestingError(
        "CROSS_SCOPE_NESTING",
        `Cannot open an unscoped transaction inside an active "${active.mode}" transaction without isolation.`,
      );
    }
    return runFreshTransaction("unscoped", null, null, txOptions.readOnly === true, fn);
  }

  async function withSavepointScopeSwitch<T>(
    target: SavepointScopeSwitchTarget,
    fn: (ctx: PgScopeContext<Client>) => Promise<T>,
  ): Promise<T> {
    if (!allowSavepointScopeSwitch) {
      throw new PgScopeNestingError(
        "SAVEPOINT_SWITCH_DISABLED",
        "withSavepointScopeSwitch() requires createPgScope({ allowSavepointScopeSwitch: true }).",
      );
    }

    const targetScopeId =
      target.mode === "tenant" ? validateScopeId(idKind, target.scopeId, "scopeId") : null;
    const targetUserId =
      target.mode === "tenant" && target.userId !== undefined
        ? validateScopeId(userIdKind, target.userId, "userId")
        : null;

    const parent = getActiveFrame();
    if (!parent) {
      throw new PgScopeNestingError(
        "NO_ACTIVE_SCOPE",
        "withSavepointScopeSwitch() requires an active enclosing transaction.",
      );
    }

    assertUsableFrame(parent);

    if (parent.handle.activeToken !== parent.token) {
      throw new PgScopeNestingError(
        "CONCURRENT_SAVEPOINT_SWITCH",
        "Cannot execute concurrent savepoint scope switches on the same PostgreSQL connection.",
      );
    }

    const client = parent.handle.client;
    const spName = `archway_sp_${++parent.handle.savepointSeq}`;
    const childToken = Symbol(spName);
    const prevToken = parent.handle.activeToken;

    try {
      await client.query(`SAVEPOINT ${spName}`);
    } catch (spErr) {
      parent.handle.poisoned = true;
      parent.handle.poisonError = toError(spErr);
      throw spErr;
    }

    parent.handle.activeToken = childToken;

    try {
      // Step 1: Read EVERY managed GUC in a SEPARATE SELECT statement BEFORE mutating any GUC.
      // PostgreSQL does not guarantee evaluation order within a single SELECT target list.
      const readSql = buildReadCurrentSettingsSql(managedGucNames);
      const priorRes = await client.query<Record<string, unknown>>(readSql.text, readSql.values);
      const priorRow = priorRes.rows[0];
      if (!priorRow) {
        throw new Error("PostgreSQL failed to return prior GUC settings before savepoint switch.");
      }

      const priorEntries: Array<readonly [string, string]> = [];
      for (let i = 0; i < managedGucNames.length; i += 1) {
        const gucName = managedGucNames[i];
        if (gucName === undefined) continue;
        const rawVal = priorRow[`v${i}`];
        const priorVal = typeof rawVal === "string" ? rawVal : "";
        priorEntries.push([gucName, priorVal]);
      }

      // Step 2: Apply target GUCs in a separate statement AFTER reading prior values.
      const applySql = buildSetConfigSql(
        buildTargetEntries(target.mode, targetScopeId, targetUserId),
      );
      await client.query(applySql.text, applySql.values);

      const childFrame: InternalScopeFrame<Client> = {
        handle: parent.handle,
        token: childToken,
        mode: target.mode,
        scopeId: targetScopeId,
        userId: targetUserId,
        readOnly: parent.readOnly,
        depth: parent.depth + 1,
        guc,
      };

      const result = await scopeStorage.run(nextScopeMap(scoperKey, childFrame), () =>
        fn(toScopeContext(childFrame)),
      );

      if (parent.handle.poisoned) {
        throw (
          parent.handle.poisonError ??
          new PgScopeNestingError(
            "SCOPE_POISONED",
            "PostgreSQL transaction was poisoned inside savepoint scope switch.",
          )
        );
      }

      // Step 3: Unconditionally restore ALL prior GUC values (INCLUDING empty strings '')
      // BEFORE RELEASE SAVEPOINT so inner SET LOCAL settings never leak into the outer tx.
      const restoreSql = buildSetConfigSql(priorEntries);
      try {
        await client.query(restoreSql.text, restoreSql.values);
        await client.query(`RELEASE SAVEPOINT ${spName}`);
      } catch (restoreErr) {
        parent.handle.poisoned = true;
        parent.handle.poisonError = toError(restoreErr);
        throw restoreErr;
      }

      return result;
    } catch (err) {
      if (!parent.handle.poisoned) {
        try {
          await client.query(`ROLLBACK TO SAVEPOINT ${spName}`);
          await client.query(`RELEASE SAVEPOINT ${spName}`);
        } catch (rollbackErr) {
          parent.handle.poisoned = true;
          parent.handle.poisonError = toError(rollbackErr);
        }
      }
      throw err;
    } finally {
      if (parent.handle.activeToken === childToken) {
        parent.handle.activeToken = prevToken;
      }
    }
  }

  function getCurrentScope(): PgActiveScope | undefined {
    const active = getActiveFrame();
    if (!active || active.handle.closed) {
      return undefined;
    }
    return toPublicScope(active);
  }

  function requireCurrentScope(): PgActiveScope {
    const active = getActiveFrame();
    if (!active) {
      throw new PgScopeNestingError("NO_ACTIVE_SCOPE", "No active PostgreSQL scope in context.");
    }
    assertUsableFrame(active);
    return toPublicScope(active);
  }

  return Object.freeze({
    guc,
    legacyGuc,
    userGuc,
    systemScopeGuc,
    legacySystemScopeGuc,
    idKind,
    userIdKind,
    withScope,
    withSystemScope,
    withUnscopedTransaction,
    withSavepointScopeSwitch,
    getCurrentScope,
    requireCurrentScope,
    runDetachedFromScope,
  });
}

import { describe, expect, it } from "vitest";
import { registerTransitionTests } from "@archwayai/host-kit/testing";
import {
  ForbiddenPayloadError,
  InterruptedSideEffectError,
  InvalidStepResultError,
  PostgresWorkflowRunner,
  TemporalWorkflowPort,
  UnacknowledgedSideEffectError,
  WORKFLOW_KIT_MIGRATION_SQL,
  WORKFLOW_RUN_SPEC,
  assertIdsOnlyPayload,
  createWorkflowPort,
  decodeTemporalWorkflowId,
  encodeTemporalWorkflowId,
  snapshotAndValidateIdsOnlyPayload,
  type SqlClient,
  type SqlQueryResult,
  type TemporalClientLike,
} from "../src/index.ts";

registerTransitionTests({ describe, it, expect }, WORKFLOW_RUN_SPEC);

/** Faithful in-memory SQL interpreter for the exact queries issued by PostgresWorkflowRunner (fast deterministic CI). */
class InMemoryWorkflowSql implements SqlClient {
  readonly runs = new Map<string, Record<string, unknown>>();
  readonly steps = new Map<string, Record<string, unknown>>();
  readonly signals: Array<Record<string, unknown>> = [];
  readonly queryLog: string[] = [];
  onBeforeQuery?: (sql: string, params: readonly unknown[]) => Promise<void> | void;
  private nextSignalId = 1;

  private isLeaseValid(
    runId: string,
    workerId: string,
    claimToken: string,
    nowIso: string,
  ): boolean {
    const r = this.runs.get(runId);
    if (!r) return false;
    if (r.status !== "running") return false;
    if (r.lease_owner !== workerId) return false;
    if (r.claim_token !== claimToken) return false;
    if (r.lease_expires_at && Date.parse(String(r.lease_expires_at)) <= Date.parse(nowIso)) {
      return false;
    }
    return true;
  }

  async query<R extends Record<string, unknown> = Record<string, unknown>>(
    rawSql: string,
    params: readonly unknown[] = [],
  ): Promise<SqlQueryResult<R>> {
    const sql = rawSql.replace(/\s+/g, " ").trim();
    this.queryLog.push(sql);
    if (this.onBeforeQuery) {
      await this.onBeforeQuery(sql, params);
    }

    if (sql.startsWith("INSERT INTO workflow_runs")) {
      const [runId, workspaceId, workflowName, idempotencyKey, status, inputJson, wakeAt, nowIso] =
        params;
      for (const existing of this.runs.values()) {
        if (existing.workspace_id === workspaceId && existing.idempotency_key === idempotencyKey) {
          return { rows: [], rowCount: 0 };
        }
      }
      this.runs.set(String(runId), {
        run_id: String(runId),
        workspace_id: String(workspaceId),
        workflow_name: String(workflowName),
        idempotency_key: String(idempotencyKey),
        status: String(status),
        input_json: JSON.parse(String(inputJson)),
        output_json: null,
        error_message: null,
        wake_at: wakeAt ?? null,
        waiting_signal: null,
        signal_seq: 0,
        lease_owner: null,
        claim_token: null,
        lease_expires_at: null,
        created_at: String(nowIso),
        updated_at: String(nowIso),
      });
      return { rows: [{ run_id: String(runId) } as unknown as R], rowCount: 1 };
    }

    if (sql.startsWith("SELECT run_id FROM workflow_runs WHERE workspace_id = $1")) {
      const [workspaceId, idempotencyKey] = params;
      for (const r of this.runs.values()) {
        if (r.workspace_id === workspaceId && r.idempotency_key === idempotencyKey) {
          return { rows: [{ run_id: r.run_id } as unknown as R], rowCount: 1 };
        }
      }
      return { rows: [], rowCount: 0 };
    }

    if (sql.startsWith("SELECT * FROM workflow_runs WHERE run_id = $1")) {
      const r = this.runs.get(String(params[0]));
      return { rows: r ? [{ ...r } as unknown as R] : [], rowCount: r ? 1 : 0 };
    }

    if (sql.startsWith("WITH updated_run AS")) {
      const [runId, signalName, payloadJson, nowIso] = params;
      const r = this.runs.get(String(runId));
      if (!r || !["queued", "running", "sleeping", "waiting_signal"].includes(String(r.status))) {
        return { rows: [], rowCount: 0 };
      }
      r.signal_seq = Number(r.signal_seq ?? 0) + 1;
      if (r.status === "waiting_signal" && r.waiting_signal === String(signalName)) {
        r.status = "queued";
        r.waiting_signal = null;
        r.wake_at = null;
      }
      r.updated_at = String(nowIso);
      const signalId = this.nextSignalId++;
      this.signals.push({
        signal_id: signalId,
        run_id: String(runId),
        signal_name: String(signalName),
        payload_json: JSON.parse(String(payloadJson)),
        consumed_at: null,
        created_at: String(nowIso),
      });
      return { rows: [{ signal_id: signalId } as unknown as R], rowCount: 1 };
    }

    if (sql.includes("SET status = 'cancelled'")) {
      const [runId, reason, nowIso] = params;
      const r = this.runs.get(String(runId));
      if (r && ["queued", "running", "sleeping", "waiting_signal"].includes(String(r.status))) {
        r.status = "cancelled";
        r.error_message = String(reason);
        r.lease_owner = null;
        r.claim_token = null;
        r.lease_expires_at = null;
        r.wake_at = null;
        r.waiting_signal = null;
        r.updated_at = String(nowIso);
        return { rows: [{ run_id: r.run_id } as unknown as R], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    }

    if (sql.includes("WHERE status = 'running' AND lease_expires_at IS NOT NULL")) {
      const nowMs = Date.parse(String(params[0]));
      const reclaimed: R[] = [];
      for (const r of this.runs.values()) {
        if (
          r.status === "running" &&
          r.lease_expires_at &&
          Date.parse(String(r.lease_expires_at)) <= nowMs
        ) {
          r.status = "queued";
          r.lease_owner = null;
          r.claim_token = null;
          r.lease_expires_at = null;
          r.updated_at = String(params[0]);
          reclaimed.push({ run_id: r.run_id } as unknown as R);
        }
      }
      return { rows: reclaimed, rowCount: reclaimed.length };
    }

    if (sql.startsWith("UPDATE workflow_runs SET lease_expires_at = $4::timestamptz")) {
      const [runId, workerId, claimToken, nextExpiresIso, nowIso] = params;
      if (!this.isLeaseValid(String(runId), String(workerId), String(claimToken), String(nowIso))) {
        return { rows: [], rowCount: 0 };
      }
      const r = this.runs.get(String(runId))!;
      r.lease_expires_at = String(nextExpiresIso);
      r.updated_at = String(nowIso);
      return { rows: [{ run_id: r.run_id } as unknown as R], rowCount: 1 };
    }

    if (sql.startsWith("WITH candidate AS")) {
      const [nowIso, workerId, claimToken, leaseExpiresIso, workflowNames] = params;
      const allowedNames = Array.isArray(workflowNames) ? new Set(workflowNames.map(String)) : null;
      const nowMs = Date.parse(String(nowIso));
      const candidates = [...this.runs.values()]
        .filter((r) => {
          if (allowedNames && !allowedNames.has(String(r.workflow_name))) return false;
          if (r.status === "queued") return true;
          if ((r.status === "sleeping" || r.status === "waiting_signal") && r.wake_at) {
            return Date.parse(String(r.wake_at)) <= nowMs;
          }
          return false;
        })
        .toSorted((a, b) => Date.parse(String(a.created_at)) - Date.parse(String(b.created_at)));
      const hit = candidates[0];
      if (!hit) return { rows: [], rowCount: 0 };
      hit.status = "running";
      hit.lease_owner = String(workerId);
      hit.claim_token = String(claimToken);
      hit.lease_expires_at = String(leaseExpiresIso);
      hit.updated_at = String(nowIso);
      return { rows: [{ ...hit } as unknown as R], rowCount: 1 };
    }

    if (sql.includes("SET status = 'completed', output_json = $2::jsonb")) {
      const [runId, outputJson, nowIso, workerId, claimToken] = params;
      if (!this.isLeaseValid(String(runId), String(workerId), String(claimToken), String(nowIso))) {
        return { rows: [], rowCount: 0 };
      }
      const r = this.runs.get(String(runId))!;
      r.status = "completed";
      r.output_json = JSON.parse(String(outputJson));
      r.error_message = null;
      r.lease_owner = null;
      r.claim_token = null;
      r.lease_expires_at = null;
      r.wake_at = null;
      r.waiting_signal = null;
      r.updated_at = String(nowIso);
      return { rows: [{ ...r } as unknown as R], rowCount: 1 };
    }

    if (sql.includes("SET status = 'queued', error_message = $2")) {
      const [runId, errorMessage, nowIso, workerId, claimToken] = params;
      if (!this.isLeaseValid(String(runId), String(workerId), String(claimToken), String(nowIso))) {
        return { rows: [], rowCount: 0 };
      }
      const r = this.runs.get(String(runId))!;
      r.status = "queued";
      r.error_message = String(errorMessage);
      r.lease_owner = null;
      r.claim_token = null;
      r.lease_expires_at = null;
      r.wake_at = null;
      r.waiting_signal = null;
      r.updated_at = String(nowIso);
      return { rows: [{ ...r } as unknown as R], rowCount: 1 };
    }

    if (sql.includes("SET status = CASE WHEN signal_seq = $7::bigint")) {
      const [runId, wakeAt, waitingSignal, nowIso, workerId, claimToken, observedSignalSeq] =
        params;
      if (!this.isLeaseValid(String(runId), String(workerId), String(claimToken), String(nowIso))) {
        return { rows: [], rowCount: 0 };
      }
      const r = this.runs.get(String(runId))!;
      const unchanged = Number(r.signal_seq ?? 0) === Number(observedSignalSeq);
      r.status = unchanged ? "waiting_signal" : "queued";
      r.wake_at = unchanged ? (wakeAt ?? null) : null;
      r.waiting_signal = unchanged ? (waitingSignal ?? null) : null;
      r.lease_owner = null;
      r.claim_token = null;
      r.lease_expires_at = null;
      r.updated_at = String(nowIso);
      return { rows: [{ ...r } as unknown as R], rowCount: 1 };
    }

    if (sql.includes("SET status = 'sleeping', wake_at = $2::timestamptz")) {
      const [runId, wakeAt, nowIso, workerId, claimToken] = params;
      if (!this.isLeaseValid(String(runId), String(workerId), String(claimToken), String(nowIso))) {
        return { rows: [], rowCount: 0 };
      }
      const r = this.runs.get(String(runId))!;
      r.status = "sleeping";
      r.wake_at = wakeAt ?? null;
      r.waiting_signal = null;
      r.lease_owner = null;
      r.claim_token = null;
      r.lease_expires_at = null;
      r.updated_at = String(nowIso);
      return { rows: [{ ...r } as unknown as R], rowCount: 1 };
    }

    if (sql.includes("SET status = 'unknown_interrupted'")) {
      const [runId, message, nowIso, workerId, claimToken] = params;
      if (!this.isLeaseValid(String(runId), String(workerId), String(claimToken), String(nowIso))) {
        return { rows: [], rowCount: 0 };
      }
      const r = this.runs.get(String(runId))!;
      r.status = "unknown_interrupted";
      r.error_message = String(message);
      r.lease_owner = null;
      r.claim_token = null;
      r.lease_expires_at = null;
      r.wake_at = null;
      r.waiting_signal = null;
      r.updated_at = String(nowIso);
      return { rows: [{ ...r } as unknown as R], rowCount: 1 };
    }

    if (sql.includes("SET status = 'failed', error_message = $2")) {
      const [runId, message, nowIso, workerId, claimToken] = params;
      if (!this.isLeaseValid(String(runId), String(workerId), String(claimToken), String(nowIso))) {
        return { rows: [], rowCount: 0 };
      }
      const r = this.runs.get(String(runId))!;
      r.status = "failed";
      r.error_message = String(message);
      r.lease_owner = null;
      r.claim_token = null;
      r.lease_expires_at = null;
      r.wake_at = null;
      r.waiting_signal = null;
      r.updated_at = String(nowIso);
      return { rows: [{ ...r } as unknown as R], rowCount: 1 };
    }

    if (sql.startsWith("SELECT EXISTS ( SELECT 1 FROM workflow_runs")) {
      const [runId, stepId, workerId, claimToken, nowIso] = params;
      const leaseValid = this.isLeaseValid(
        String(runId),
        String(workerId),
        String(claimToken),
        String(nowIso),
      );
      const s = this.steps.get(`${String(runId)}:${String(stepId)}`);
      return {
        rows: [
          {
            lease_valid: leaseValid,
            step_id: s ? s.step_id : null,
            side_effect: s ? s.side_effect : null,
            status: s ? s.status : null,
            attempts: s ? s.attempts : null,
            output_json: s ? structuredClone(s.output_json) : null,
            error_message: s ? s.error_message : null,
          } as unknown as R,
        ],
        rowCount: 1,
      };
    }

    if (sql.startsWith("WITH owned AS")) {
      const [runId, stepId, signalName, nowIso, workerId, claimToken, deadlineIso] = params;
      const leaseValid = this.isLeaseValid(
        String(runId),
        String(workerId),
        String(claimToken),
        String(nowIso),
      );
      if (!leaseValid) {
        return {
          rows: [
            {
              lease_valid: false,
              signal_seq: null,
              consumed_count: 0,
              payload_json: null,
            } as unknown as R,
          ],
          rowCount: 1,
        };
      }
      const r = this.runs.get(String(runId))!;
      const deadlineMs =
        typeof deadlineIso === "string" && deadlineIso.length > 0 ? Date.parse(deadlineIso) : null;
      const hit = this.signals.find(
        (s) =>
          s.run_id === runId &&
          s.signal_name === signalName &&
          s.consumed_at === null &&
          (deadlineMs === null || Date.parse(String(s.created_at)) <= deadlineMs),
      );
      if (!hit) {
        return {
          rows: [
            {
              lease_valid: true,
              signal_seq: Number(r.signal_seq ?? 0),
              consumed_count: 0,
              payload_json: null,
            } as unknown as R,
          ],
          rowCount: 1,
        };
      }
      // Atomic commit of signal consumption AND completed step checkpoint.
      hit.consumed_at = String(nowIso);
      const payloadCopy = structuredClone(hit.payload_json);
      this.steps.set(`${String(runId)}:${String(stepId)}`, {
        run_id: String(runId),
        step_id: String(stepId),
        side_effect: false,
        status: "completed",
        attempts: 1,
        output_json: payloadCopy,
        error_message: null,
        started_at: String(nowIso),
        completed_at: String(nowIso),
      });
      return {
        rows: [
          {
            lease_valid: true,
            signal_seq: Number(r.signal_seq ?? 0),
            consumed_count: 1,
            payload_json: structuredClone(payloadCopy),
          } as unknown as R,
        ],
        rowCount: 1,
      };
    }

    if (sql.startsWith("WITH locked_run AS") && sql.includes("timed_out AS")) {
      const [runId, stepId, nowIso, workerId, claimToken, expectedSignalSeq] = params;
      const leaseValid = this.isLeaseValid(
        String(runId),
        String(workerId),
        String(claimToken),
        String(nowIso),
      );
      if (!leaseValid) {
        return {
          rows: [
            {
              lease_valid: false,
              signal_seq: null,
              timed_out_count: 0,
            } as unknown as R,
          ],
          rowCount: 1,
        };
      }
      const r = this.runs.get(String(runId))!;
      const currentSeq = Number(r.signal_seq ?? 0);
      if (currentSeq !== Number(expectedSignalSeq)) {
        return {
          rows: [
            {
              lease_valid: true,
              signal_seq: currentSeq,
              timed_out_count: 0,
            } as unknown as R,
          ],
          rowCount: 1,
        };
      }
      this.steps.set(`${String(runId)}:${String(stepId)}`, {
        run_id: String(runId),
        step_id: String(stepId),
        side_effect: false,
        status: "completed",
        attempts: 1,
        output_json: null,
        error_message: null,
        started_at: String(nowIso),
        completed_at: String(nowIso),
      });
      return {
        rows: [
          {
            lease_valid: true,
            signal_seq: currentSeq,
            timed_out_count: 1,
          } as unknown as R,
        ],
        rowCount: 1,
      };
    }

    if (sql.includes("INSERT INTO workflow_steps")) {
      if (sql.includes("SELECT lr.run_id, $2, $3, 'started', 1")) {
        const [runId, stepId, sideEffect, nowIso, workerId, claimToken] = params;
        if (
          !this.isLeaseValid(String(runId), String(workerId), String(claimToken), String(nowIso))
        ) {
          return { rows: [], rowCount: 0 };
        }
        this.steps.set(`${String(runId)}:${String(stepId)}`, {
          run_id: String(runId),
          step_id: String(stepId),
          side_effect: Boolean(sideEffect),
          status: "started",
          attempts: 1,
          output_json: null,
          error_message: null,
          started_at: String(nowIso),
          completed_at: null,
        });
        return { rows: [{ attempts: 1 } as unknown as R], rowCount: 1 };
      }
      const [runId, stepId, outputJson, nowIso, workerId, claimToken] = params;
      if (!this.isLeaseValid(String(runId), String(workerId), String(claimToken), String(nowIso))) {
        return { rows: [], rowCount: 0 };
      }
      this.steps.set(`${String(runId)}:${String(stepId)}`, {
        run_id: String(runId),
        step_id: String(stepId),
        side_effect: false,
        status: "started",
        attempts: 1,
        output_json: JSON.parse(String(outputJson)),
        error_message: null,
        started_at: String(nowIso),
        completed_at: null,
      });
      return { rows: [{ step_id: String(stepId) } as unknown as R], rowCount: 1 };
    }

    if (sql.includes("UPDATE workflow_steps SET status = 'unknown'")) {
      const [runId, stepId, nowIso, workerId, claimToken] = params;
      if (!this.isLeaseValid(String(runId), String(workerId), String(claimToken), String(nowIso))) {
        return { rows: [], rowCount: 0 };
      }
      const s = this.steps.get(`${String(runId)}:${String(stepId)}`);
      if (!s) return { rows: [], rowCount: 0 };
      s.status = "unknown";
      s.completed_at = String(nowIso);
      return { rows: [{ step_id: String(stepId) } as unknown as R], rowCount: 1 };
    }

    if (
      sql.includes(
        "UPDATE workflow_steps SET status = 'started', attempts = workflow_steps.attempts + 1",
      )
    ) {
      const [runId, stepId, nowIso, workerId, claimToken] = params;
      if (!this.isLeaseValid(String(runId), String(workerId), String(claimToken), String(nowIso))) {
        return { rows: [], rowCount: 0 };
      }
      const s = this.steps.get(`${String(runId)}:${String(stepId)}`);
      if (!s) return { rows: [], rowCount: 0 };
      s.status = "started";
      s.attempts = Number(s.attempts) + 1;
      s.started_at = String(nowIso);
      return { rows: [{ attempts: s.attempts } as unknown as R], rowCount: 1 };
    }

    if (sql.includes("UPDATE workflow_steps SET status = 'completed', output_json = $3::jsonb")) {
      const [runId, stepId, outputJson, nowIso, workerId, claimToken] = params;
      if (!this.isLeaseValid(String(runId), String(workerId), String(claimToken), String(nowIso))) {
        return { rows: [], rowCount: 0 };
      }
      const s = this.steps.get(`${String(runId)}:${String(stepId)}`);
      if (!s) return { rows: [], rowCount: 0 };
      s.status = "completed";
      s.output_json = JSON.parse(String(outputJson));
      s.error_message = null;
      s.completed_at = String(nowIso);
      return { rows: [{ step_id: String(stepId) } as unknown as R], rowCount: 1 };
    }

    if (
      sql.includes("UPDATE workflow_steps SET status = 'completed', output_json = 'null'::jsonb")
    ) {
      const [runId, stepId, nowIso, workerId, claimToken] = params;
      if (!this.isLeaseValid(String(runId), String(workerId), String(claimToken), String(nowIso))) {
        return { rows: [], rowCount: 0 };
      }
      const s = this.steps.get(`${String(runId)}:${String(stepId)}`);
      if (!s) return { rows: [], rowCount: 0 };
      s.status = "completed";
      s.output_json = null;
      s.completed_at = String(nowIso);
      return { rows: [{ step_id: String(stepId) } as unknown as R], rowCount: 1 };
    }

    if (
      sql.includes("UPDATE workflow_steps SET status = 'completed', completed_at = $3::timestamptz")
    ) {
      const [runId, stepId, nowIso, workerId, claimToken] = params;
      if (!this.isLeaseValid(String(runId), String(workerId), String(claimToken), String(nowIso))) {
        return { rows: [], rowCount: 0 };
      }
      const s = this.steps.get(`${String(runId)}:${String(stepId)}`);
      if (!s) return { rows: [], rowCount: 0 };
      s.status = "completed";
      s.completed_at = String(nowIso);
      return { rows: [{ step_id: String(stepId) } as unknown as R], rowCount: 1 };
    }

    if (sql.includes("UPDATE workflow_steps SET status = 'failed'")) {
      const [runId, stepId, errorMsg, nowIso, workerId, claimToken] = params;
      if (!this.isLeaseValid(String(runId), String(workerId), String(claimToken), String(nowIso))) {
        return { rows: [], rowCount: 0 };
      }
      const s = this.steps.get(`${String(runId)}:${String(stepId)}`);
      if (!s) return { rows: [], rowCount: 0 };
      s.status = "failed";
      s.error_message = String(errorMsg);
      s.completed_at = String(nowIso);
      return { rows: [{ step_id: String(stepId) } as unknown as R], rowCount: 1 };
    }

    throw new Error(`Unhandled SQL in InMemoryWorkflowSql: ${sql}`);
  }
}

describe("@archwayai/workflow-kit", () => {
  it("enforces IDs-only payloads, normalizes camelCase/acronym keys, and fails closed past max depth", () => {
    expect(() =>
      assertIdsOnlyPayload({
        campaignId: "cmp_1",
        batchSeq: 2,
        profileIds: ["p_1", "p_2"],
        orderId: "ord_1",
        customerId: "cust_1",
        workspaceId: "ws_1",
        idempotencyKey: "idem_1",
        tenantKey: "commerce:prod:shop1",
        templateKey: "tpl_key_1",
        correlationKey: "corr_1",
        emailTemplateId: "tpl_1",
        emailHmac: "deadbeef",
        emailHash: "cafebabe",
        unsubscribeTokenHash: "f00dbabe",
        billingAddressId: "addr_1",
        emailId: "em_1",
        hasEmail: true,
        hasPhone: true,
        emailVerified: true,
        emailCount: 3,
        emailSubscribed: true,
        ipAllowlistId: "acl_1",
      }),
    ).not.toThrow();

    for (const bad of [
      { email: "ada@example.com" },
      { emailAddress: "ada@example.com" },
      { EmailAddress: "ada@example.com" },
      { "email-address": "ada@example.com" },
      { toEmail: "ada@example.com" },
      { to_email: "ada@example.com" },
      { toemail: "ada@example.com" },
      { fromEmail: "news@acme.example" },
      { recipientEmail: "ada@example.com" },
      { senderEmail: "news@acme.example" },
      { customerEmail: "ada@example.com" },
      { userEmail: "ada@example.com" },
      { contactEmail: "ada@example.com" },
      { replyTo: "support@acme.example" },
      { replyToEmail: "support@acme.example" },
      { billingEmail: "billing@example.com" },
      { ownerEmailAddress: "owner@example.com" },
      { customerPhone: "+15550100100" },
      { customerphone: "+15550100100" },
      { billingAddress: "100 Congress Ave" },
      { shippingAddress: "200 Market St" },
      { homeStreet: "123 Elm St" },
      { clientSecret: "cs_live_123" },
      { apiSecret: "as_live_123" },
      { webhookSecret: "whsec_abc" },
      { authToken: "tok_auth" },
      { bearerToken: "tok_bearer" },
      { userPassword: "pw_123" },
      { accountPassword: "pw_456" },
      { taxId: "12-3456789" },
      { customerTaxId: "12-3456789" },
      { ssnId: "123-45-6789" },
      { cardNumber: "4111111111111111" },
      { nested: { phone_number: "+15550100100" } },
      { nested: { phoneNumber: "+15550100100" } },
      { nested: { customerPhoneNumber: "+15550100100" } },
      { items: [{ api_key: "sk_live_123" }] },
      { items: [{ apiKey: "sk_live_123" }] },
      { items: [{ APIKey: "sk_live_123" }] },
      { auth: { accessToken: "tok_abc" } },
      { auth: { refreshToken: "tok_ref" } },
      { auth: { pushToken: "tok_push" } },
      { client: { ipAddress: "198.51.100.1" } },
      { client: { IPAddress: "198.51.100.1" } },
      { person: { firstName: "Ada" } },
      { person: { lastName: "Lovelace" } },
      { person: { fullName: "Ada Lovelace" } },
      { render: { compiled_html: "<p>secret</p>" } },
      { render: { compiledHTML: "<p>secret</p>" } },
      { msg: { messageBody: "hello" } },
    ]) {
      expect(() => assertIdsOnlyPayload(bad)).toThrow(ForbiddenPayloadError);
    }

    // Payloads nested beyond depth 8 MUST fail closed (never silently pass an unchecked subtree).
    const deepPii = {
      l1: {
        l2: { l3: { l4: { l5: { l6: { l7: { l8: { l9: { email: "leak@example.com" } } } } } } } },
      },
    };
    expect(() => assertIdsOnlyPayload(deepPii)).toThrow(ForbiddenPayloadError);

    const deepSafe = {
      l1: { l2: { l3: { l4: { l5: { l6: { l7: { l8: { l9: { safeId: "1" } } } } } } } } },
    };
    expect(() => assertIdsOnlyPayload(deepSafe)).toThrow(ForbiddenPayloadError);

    // Depth 8 with primitive leaf is still checked and allowed.
    const atLimit = {
      l1: { l2: { l3: { l4: { l5: { l6: { l7: { l8: { safeId: "ok" } } } } } } } },
    };
    expect(() => assertIdsOnlyPayload(atLimit)).not.toThrow();

    // Circular structures also fail closed cleanly via depth limit.
    const circular: Record<string, unknown> = { safeId: "1" };
    circular.self = circular;
    expect(() => assertIdsOnlyPayload(circular)).toThrow(ForbiddenPayloadError);
  });

  it("replays completed steps across sleep and waitForSignal without re-executing work", async () => {
    let clockMs = Date.parse("2026-12-11T12:00:00.000Z");
    const sql = new InMemoryWorkflowSql();
    const runner = new PostgresWorkflowRunner({
      sql,
      now: () => new Date(clockMs),
    });

    const executions: string[] = [];
    runner.register<{ campaignId: string }, { sentBatches: number; approvedBy: string }>(
      "campaign_fanout",
      async (input, ctx) => {
        const count = await ctx.step("snapshot_batches", async () => {
          executions.push(`snapshot:${input.campaignId}`);
          return 3;
        });
        await ctx.sleep("wait_window", 60_000);
        const approval = await ctx.waitForSignal<{ receiptId: string }>(
          "wait_base_approval",
          "base_approved",
          300_000,
        );
        if (!approval) throw new Error("approval timed out");
        await ctx.step(
          "dispatch_batch_1",
          async () => {
            executions.push(`dispatch:${approval.receiptId}`);
            return { ok: true };
          },
          { sideEffect: true },
        );
        return { sentBatches: count, approvedBy: approval.receiptId };
      },
    );

    const started = await runner.start({
      workspaceId: "ws_1",
      workflowName: "campaign_fanout",
      idempotencyKey: "cmp_99",
      input: { campaignId: "cmp_99" },
    });
    expect(started.created).toBe(true);

    // Duplicate start is idempotent.
    const dup = await runner.start({
      workspaceId: "ws_1",
      workflowName: "campaign_fanout",
      idempotencyKey: "cmp_99",
      input: { campaignId: "cmp_99" },
    });
    expect(dup).toEqual({ runId: started.runId, created: false });

    // First turn runs snapshot then suspends in sleep.
    const turn1 = await runner.claimAndProcessOne("w1");
    expect(turn1?.status).toBe("sleeping");
    expect(executions).toEqual(["snapshot:cmp_99"]);

    // Before sleep expires, nothing is claimable.
    clockMs += 30_000;
    expect(await runner.claimAndProcessOne("w1")).toBeNull();

    // Advance past sleep -> wakes, replays snapshot from cache, suspends waiting_signal.
    clockMs += 35_000;
    const turn2 = await runner.claimAndProcessOne("w1");
    expect(turn2?.status).toBe("waiting_signal");
    expect(turn2?.waitingSignal).toBe("base_approved");
    expect(executions).toEqual(["snapshot:cmp_99"]);

    // Deliver approval signal -> wakes and completes; signal consumption & checkpoint happen in one atomic query.
    expect(await runner.signal(started.runId, "base_approved", { receiptId: "rcpt_42" })).toBe(
      true,
    );
    const queryCountBeforeTurn3 = sql.queryLog.length;
    const turn3 = await runner.claimAndProcessOne("w2");
    expect(turn3?.status).toBe("completed");
    expect(turn3?.output).toEqual({ sentBatches: 3, approvedBy: "rcpt_42" });
    expect(executions).toEqual(["snapshot:cmp_99", "dispatch:rcpt_42"]);

    // Verify signal consumption and completed-step checkpoint were committed in ONE atomic CTE statement.
    const turn3Queries = sql.queryLog.slice(queryCountBeforeTurn3);
    const atomicConsumeQueries = turn3Queries.filter(
      (q) => q.includes("UPDATE workflow_signals") && q.includes("INSERT INTO workflow_steps"),
    );
    expect(atomicConsumeQueries).toHaveLength(1);
  });

  it("marks interrupted side-effect steps as unknown_interrupted and never auto-retries them", async () => {
    let clockMs = Date.parse("2026-12-11T12:00:00.000Z");
    const sql = new InMemoryWorkflowSql();
    const runner = new PostgresWorkflowRunner({
      sql,
      leaseDurationMs: 10_000,
      now: () => new Date(clockMs),
    });

    let externalSends = 0;
    runner.register("send_batch", async (_input, ctx) => {
      await ctx.step(
        "call_ses",
        async () => {
          externalSends += 1;
          return { ok: true };
        },
        { sideEffect: true },
      );
      return { done: true };
    });

    const { runId } = await runner.start({
      workspaceId: "ws_1",
      workflowName: "send_batch",
      idempotencyKey: "batch_crash_1",
      input: { batchId: "b_1" },
    });

    // Simulate worker 1 dying right after persisting step status='started' before completion!
    const runRow = sql.runs.get(runId)!;
    runRow.status = "running";
    runRow.lease_owner = "dead_worker";
    runRow.claim_token = "dead_claim_token";
    runRow.lease_expires_at = new Date(clockMs + 10_000).toISOString();
    sql.steps.set(`${runId}:call_ses`, {
      run_id: runId,
      step_id: "call_ses",
      side_effect: true,
      status: "started",
      attempts: 1,
      output_json: null,
      error_message: null,
      started_at: new Date(clockMs).toISOString(),
      completed_at: null,
    });

    clockMs += 15_000;
    expect(await runner.reclaimExpiredLeases()).toBe(1);

    const recovered = await runner.claimAndProcessOne("worker_2");
    expect(recovered?.status).toBe("unknown_interrupted");
    expect(externalSends).toBe(0);
    expect(sql.steps.get(`${runId}:call_ses`)?.status).toBe("unknown");
  });

  it("renews active leases for long-running handlers and fences stale owners with unique claim tokens", async () => {
    // Part 1: active lease renewal prevents healthy long-running handler from being reclaimed.
    const sqlRenew = new InMemoryWorkflowSql();
    const runnerRenew = new PostgresWorkflowRunner({
      sql: sqlRenew,
      leaseDurationMs: 80,
      leaseRenewalIntervalMs: 25,
    });

    let reclaimedMidRun = -1;
    runnerRenew.register("long_job", async (_input, ctx) => {
      await ctx.step("slow_work", async () => {
        await new Promise((r) => setTimeout(r, 140));
        reclaimedMidRun = await runnerRenew.reclaimExpiredLeases();
        return { ok: true };
      });
      return { finished: true };
    });

    await runnerRenew.start({
      workspaceId: "ws_1",
      workflowName: "long_job",
      idempotencyKey: "long_1",
      input: { jobId: "1" },
    });
    const completed = await runnerRenew.claimAndProcessOne("w_healthy");
    expect(reclaimedMidRun).toBe(0);
    expect(completed?.status).toBe("completed");
    expect(completed?.output).toEqual({ finished: true });

    const renewalQueries = sqlRenew.queryLog.filter((q) =>
      q.startsWith("UPDATE workflow_runs SET lease_expires_at = $4::timestamptz"),
    );
    expect(renewalQueries.length).toBeGreaterThanOrEqual(2);

    // Verify timer stopped after completion (no further renewals).
    const countAfterDone = renewalQueries.length;
    await new Promise((r) => setTimeout(r, 70));
    const countLater = sqlRenew.queryLog.filter((q) =>
      q.startsWith("UPDATE workflow_runs SET lease_expires_at = $4::timestamptz"),
    ).length;
    expect(countLater).toBe(countAfterDone);

    // Part 2: claim-token fencing blocks an expired worker from mutating steps or completing a reclaimed run.
    let clockMs = Date.parse("2026-12-11T12:00:00.000Z");
    const sqlFence = new InMemoryWorkflowSql();
    const runnerFence = new PostgresWorkflowRunner({
      sql: sqlFence,
      leaseDurationMs: 10_000,
      leaseRenewalIntervalMs: 0, // disable timer to deterministically simulate a stalled worker
      now: () => new Date(clockMs),
    });

    let releaseWorker1!: () => void;
    const worker1Gate = new Promise<void>((resolve) => {
      releaseWorker1 = resolve;
    });
    let worker1EnteredStepA!: () => void;
    const worker1AtStepA = new Promise<void>((resolve) => {
      worker1EnteredStepA = resolve;
    });
    const stepBRuns: string[] = [];
    let attemptNum = 0;

    runnerFence.register("fenced_job", async (_input, ctx) => {
      const myAttempt = ++attemptNum;
      const aVal = await ctx.step("step_a", async () => {
        if (myAttempt === 1) {
          worker1EnteredStepA();
          await worker1Gate;
          return { from: "stale_worker_1" };
        }
        return { from: "fresh_worker_2" };
      });
      await ctx.step("step_b", async () => {
        stepBRuns.push(aVal.from);
        return { ok: true };
      });
      return { winner: aVal.from };
    });

    const { runId } = await runnerFence.start({
      workspaceId: "ws_1",
      workflowName: "fenced_job",
      idempotencyKey: "fence_1",
      input: { jobId: "f1" },
    });

    const w1Promise = runnerFence.claimAndProcessOne("w1");
    await worker1AtStepA;

    // Worker 1 stalls past its lease -> reclaimed -> Worker 2 claims with a new claim_token and completes!
    clockMs += 15_000;
    expect(await runnerFence.reclaimExpiredLeases()).toBe(1);
    const w2Res = await runnerFence.claimAndProcessOne("w2");
    expect(w2Res?.status).toBe("completed");
    expect(w2Res?.output).toEqual({ winner: "fresh_worker_2" });

    // Now stale Worker 1 resumes: its writes MUST be fenced out!
    releaseWorker1();
    const w1Res = await w1Promise;
    expect(w1Res?.status).toBe("completed");
    expect(w1Res?.output).toEqual({ winner: "fresh_worker_2" });
    expect(stepBRuns).toEqual(["fresh_worker_2"]);
    expect(sqlFence.steps.get(`${runId}:step_a`)?.output_json).toEqual({ from: "fresh_worker_2" });
  });

  it("never loses a signal arriving between waitForSignal's empty read and the suspend update", async () => {
    let clockMs = Date.parse("2026-12-11T12:00:00.000Z");
    const sql = new InMemoryWorkflowSql();
    const runner = new PostgresWorkflowRunner({
      sql,
      leaseRenewalIntervalMs: 0,
      now: () => new Date(clockMs),
    });

    runner.register("signal_race", async (_input, ctx) => {
      // No timeout: a lost signal here would stall the workflow forever!
      const sig = await ctx.waitForSignal<{ approvedBy: string }>("wait_approval", "approved");
      return { approvedBy: sig?.approvedBy ?? "missing" };
    });

    const { runId } = await runner.start({
      workspaceId: "ws_1",
      workflowName: "signal_race",
      idempotencyKey: "sig_race_1",
      input: { orderId: "o_1" },
    });

    // Inject the exact race: deliver signal() right BEFORE the suspend UPDATE executes!
    let injected = false;
    sql.onBeforeQuery = async (query) => {
      if (!injected && query.includes("SET status = CASE WHEN signal_seq = $7::bigint")) {
        injected = true;
        expect(await runner.signal(runId, "approved", { approvedBy: "admin_1" })).toBe(true);
      }
    };

    const turn1 = await runner.claimAndProcessOne("w1");
    expect(injected).toBe(true);
    // Because signal_seq changed before suspend committed, the run MUST stay queued (NOT waiting_signal).
    expect(turn1?.status).toBe("queued");

    // Next worker claim immediately consumes the buffered signal and finishes.
    const turn2 = await runner.claimAndProcessOne("w2");
    expect(turn2?.status).toBe("completed");
    expect(turn2?.output).toEqual({ approvedBy: "admin_1" });
  });

  it("stops cancelled runs before starting subsequent callbacks and never overwrites cancelled with failed or unknown_interrupted", async () => {
    const sql = new InMemoryWorkflowSql();
    const runner = new PostgresWorkflowRunner({ sql, leaseRenewalIntervalMs: 0 });

    // Case 1: cancel() during step A prevents side-effect step B from executing.
    let stepBExecuted = false;
    let releaseStepA!: () => void;
    const gateA = new Promise<void>((r) => {
      releaseStepA = r;
    });
    let atStepA!: () => void;
    const enteredStepA = new Promise<void>((r) => {
      atStepA = r;
    });

    runner.register("cancel_mid_run", async (_input, ctx) => {
      await ctx.step("step_a", async () => {
        atStepA();
        await gateA;
        return { a: 1 };
      });
      await ctx.step(
        "step_b_send_email",
        async () => {
          stepBExecuted = true;
          return { sent: true };
        },
        { sideEffect: true },
      );
      return { ok: true };
    });

    const { runId: runId1 } = await runner.start({
      workspaceId: "ws_1",
      workflowName: "cancel_mid_run",
      idempotencyKey: "cancel_1",
      input: { jobId: "c1" },
    });

    const p1 = runner.claimAndProcessOne("w1");
    await enteredStepA;
    expect(await runner.cancel(runId1, "user_cancelled")).toBe(true);
    releaseStepA();
    const res1 = await p1;
    expect(stepBExecuted).toBe(false);
    expect(res1?.status).toBe("cancelled");
    expect(res1?.errorMessage).toBe("user_cancelled");

    // Case 2: cancel() while step A is awaiting and step A subsequently rejects MUST keep cancelled (NOT failed).
    let releaseReject!: () => void;
    const gateReject = new Promise<void>((r) => {
      releaseReject = r;
    });
    let atReject!: () => void;
    const enteredReject = new Promise<void>((r) => {
      atReject = r;
    });

    runner.register("cancel_then_throw", async (_input, ctx) => {
      await ctx.step("failing_step", async () => {
        atReject();
        await gateReject;
        throw new Error("downstream exploded");
      });
      return { ok: true };
    });

    const { runId: runId2 } = await runner.start({
      workspaceId: "ws_1",
      workflowName: "cancel_then_throw",
      idempotencyKey: "cancel_2",
      input: { jobId: "c2" },
    });

    const p2 = runner.claimAndProcessOne("w1");
    await enteredReject;
    expect(await runner.cancel(runId2, "operator_cancelled")).toBe(true);
    releaseReject();
    const res2 = await p2;
    expect(res2?.status).toBe("cancelled");
    expect(res2?.errorMessage).toBe("operator_cancelled");

    // Case 3: cancel() while handler encounters an interrupted side effect MUST keep cancelled (NOT unknown_interrupted).
    let releaseInterrupt!: () => void;
    const gateInterrupt = new Promise<void>((r) => {
      releaseInterrupt = r;
    });
    let atInterrupt!: () => void;
    const enteredInterrupt = new Promise<void>((r) => {
      atInterrupt = r;
    });

    runner.register("cancel_before_interrupt", async (_input, ctx) => {
      atInterrupt();
      await gateInterrupt;
      await ctx.step("already_unknown", async () => ({ ok: true }), { sideEffect: true });
      return { ok: true };
    });

    const { runId: runId3 } = await runner.start({
      workspaceId: "ws_1",
      workflowName: "cancel_before_interrupt",
      idempotencyKey: "cancel_3",
      input: { jobId: "c3" },
    });
    sql.steps.set(`${runId3}:already_unknown`, {
      run_id: runId3,
      step_id: "already_unknown",
      side_effect: true,
      status: "unknown",
      attempts: 1,
      output_json: null,
      error_message: null,
      started_at: new Date().toISOString(),
      completed_at: new Date().toISOString(),
    });

    const p3 = runner.claimAndProcessOne("w1");
    await enteredInterrupt;
    expect(await runner.cancel(runId3, "cancelled_before_interrupt")).toBe(true);
    releaseInterrupt();
    const res3 = await p3;
    expect(res3?.status).toBe("cancelled");
    expect(res3?.errorMessage).toBe("cancelled_before_interrupt");
  });

  it("retries non-side-effect idempotent steps up to maxAttempts before permanently failing, while never retrying sideEffect steps", async () => {
    const sql = new InMemoryWorkflowSql();
    const runner = new PostgresWorkflowRunner({ sql, leaseRenewalIntervalMs: 0 });

    // Flaky idempotent step succeeds on attempt 3 of default maxAttempts (3).
    let flakyCalls = 0;
    runner.register("flaky_ok", async (_input, ctx) => {
      const value = await ctx.step("fetch_remote", async () => {
        flakyCalls += 1;
        if (flakyCalls < 3) throw new Error(`transient_err_${flakyCalls}`);
        return { attempt: flakyCalls };
      });
      return value;
    });

    const { runId: okId } = await runner.start({
      workspaceId: "ws_1",
      workflowName: "flaky_ok",
      idempotencyKey: "retry_ok_1",
      input: { jobId: "r1" },
    });

    const t1 = await runner.claimAndProcessOne("w1");
    expect(t1?.status).toBe("queued");
    const t2 = await runner.claimAndProcessOne("w1");
    expect(t2?.status).toBe("queued");
    const t3 = await runner.claimAndProcessOne("w1");
    expect(t3?.status).toBe("completed");
    expect(t3?.output).toEqual({ attempt: 3 });
    expect(flakyCalls).toBe(3);
    expect(sql.steps.get(`${okId}:fetch_remote`)?.attempts).toBe(3);

    // Exhausted idempotent step with custom maxAttempts: 2 fails permanently after 2 attempts.
    let alwaysFailCalls = 0;
    runner.register("always_fail", async (_input, ctx) => {
      await ctx.step(
        "doomed",
        async () => {
          alwaysFailCalls += 1;
          throw new Error(`boom_${alwaysFailCalls}`);
        },
        { maxAttempts: 2 },
      );
      return { ok: true };
    });

    const { runId: failId } = await runner.start({
      workspaceId: "ws_1",
      workflowName: "always_fail",
      idempotencyKey: "retry_fail_1",
      input: { jobId: "r2" },
    });
    const history = await runner.runUntilIdle("w1");
    expect(history.map((r) => r.status)).toEqual(["queued", "failed"]);
    expect(alwaysFailCalls).toBe(2);
    expect((await runner.getRun(failId))?.errorMessage).toBe("boom_2");

    // Side-effect step NEVER retries even when maxAttempts is supplied.
    let sideEffectCalls = 0;
    runner.register("side_effect_fail", async (_input, ctx) => {
      await ctx.step(
        "charge_card",
        async () => {
          sideEffectCalls += 1;
          throw new Error("gateway_500");
        },
        { sideEffect: true, maxAttempts: 5 },
      );
      return { ok: true };
    });
    await runner.start({
      workspaceId: "ws_1",
      workflowName: "side_effect_fail",
      idempotencyKey: "se_fail_1",
      input: { jobId: "r3" },
    });
    const seRes = await runner.claimAndProcessOne("w1");
    expect(seRes?.status).toBe("failed");
    expect(sideEffectCalls).toBe(1);
  });

  it("enforces JSON-safe step result parity across first execution and replay", async () => {
    let clockMs = Date.parse("2026-12-11T12:00:00.000Z");
    const sql = new InMemoryWorkflowSql();
    const runner = new PostgresWorkflowRunner({
      sql,
      leaseRenewalIntervalMs: 0,
      now: () => new Date(clockMs),
    });

    const observedVoid: unknown[] = [];
    const observedObj: unknown[] = [];
    runner.register("parity_check", async (_input, ctx) => {
      const voidVal = await ctx.step("void_step", async () => {
        // intentionally returns undefined
      });
      observedVoid.push(voidVal);

      const objVal = await ctx.step("obj_step", async () => ({
        count: 5,
        omitted: undefined,
      }));
      observedObj.push(objVal);

      await ctx.sleep("pause", 10_000);
      return { voidVal, objVal };
    });

    await runner.start({
      workspaceId: "ws_1",
      workflowName: "parity_check",
      idempotencyKey: "parity_1",
      input: { jobId: "p1" },
    });

    const turn1 = await runner.claimAndProcessOne("w1");
    expect(turn1?.status).toBe("sleeping");
    clockMs += 15_000;
    const turn2 = await runner.claimAndProcessOne("w1");
    expect(turn2?.status).toBe("completed");

    // Both first execution and replay saw identical null for void step and identical JSON-normalized object!
    expect(observedVoid).toEqual([null, null]);
    expect(observedObj).toEqual([{ count: 5 }, { count: 5 }]);
    expect(Object.hasOwn(observedObj[0] as object, "omitted")).toBe(false);
    expect(Object.hasOwn(observedObj[1] as object, "omitted")).toBe(false);

    // Non-JSON step outputs (Date, NaN, BigInt, Map) fail immediately with InvalidStepResultError without retrying.
    for (const [name, badFactory] of [
      ["date", async () => new Date("2026-12-11T00:00:00Z")],
      ["nan", async () => Number.NaN],
      ["bigint", async () => 42n],
      ["map", async () => new Map([["a", 1]])],
    ] as const) {
      let calls = 0;
      runner.register(`bad_${name}`, async (_input, ctx) => {
        await ctx.step("produce", async () => {
          calls += 1;
          return badFactory();
        });
        return { ok: true };
      });
      await runner.start({
        workspaceId: "ws_1",
        workflowName: `bad_${name}`,
        idempotencyKey: `bad_${name}_1`,
        input: { jobId: name },
      });
      const res = await runner.claimAndProcessOne("w1");
      expect(res?.status).toBe("failed");
      expect(res?.errorMessage).toContain("is not JSON-safe");
      expect(calls).toBe(1);
    }

    // Exported error class check
    expect(new InvalidStepResultError("step.x", "bad")).toBeInstanceOf(Error);
  });

  it("switches seamlessly to TemporalWorkflowPort via createWorkflowPort and returns real workflowName, input, and output", async () => {
    const calls: string[] = [];
    const executions = new Map<
      string,
      {
        workflowType: string;
        status: string;
        startTime: Date;
        closeTime?: Date;
        memo?: Readonly<Record<string, unknown>>;
        args: readonly unknown[];
        resultValue?: unknown;
        resultError?: Error;
      }
    >();

    const dupWorkflowId = encodeTemporalWorkflowId("ws_1", "dup");
    const job1WorkflowId = encodeTemporalWorkflowId("ws_1", "job_1");
    const fakeTemporal: TemporalClientLike = {
      async start(workflowType, options) {
        calls.push(`start:${workflowType}:${options.workflowId}:${options.taskQueue}`);
        if (options.workflowId === dupWorkflowId) {
          const e = new Error("already started");
          e.name = "WorkflowExecutionAlreadyStartedError";
          throw e;
        }
        executions.set(options.workflowId, {
          workflowType,
          status: "RUNNING",
          startTime: new Date("2026-12-11T12:00:00Z"),
          ...(options.memo ? { memo: options.memo } : {}),
          args: options.args,
        });
        return { workflowId: options.workflowId };
      },
      getHandle(workflowId) {
        return {
          workflowId,
          async signal(name) {
            calls.push(`signal:${workflowId}:${name}`);
          },
          async cancel() {
            calls.push(`cancel:${workflowId}`);
            const ex = executions.get(workflowId);
            if (ex) {
              ex.status = "CANCELLED";
              ex.closeTime = new Date("2026-12-11T12:05:00Z");
            }
          },
          async describe() {
            const ex = executions.get(workflowId);
            if (!ex) {
              const e = new Error(`Workflow "${workflowId}" not found`);
              e.name = "WorkflowNotFoundError";
              throw e;
            }
            return {
              type: ex.workflowType,
              status: { name: ex.status },
              startTime: ex.startTime,
              ...(ex.closeTime ? { closeTime: ex.closeTime } : {}),
              ...(ex.memo ? { memo: ex.memo } : {}),
            };
          },
          async result() {
            const ex = executions.get(workflowId);
            if (!ex) {
              const e = new Error(`Workflow "${workflowId}" not found`);
              e.name = "WorkflowNotFoundError";
              throw e;
            }
            if (ex.resultError) throw ex.resultError;
            return ex.resultValue;
          },
        };
      },
    };

    const port = createWorkflowPort({
      runtime: "temporal",
      client: fakeTemporal,
      taskQueue: "archway-campaigns",
    });
    expect(port).toBeInstanceOf(TemporalWorkflowPort);

    const res = await port.start({
      workspaceId: "ws_1",
      workflowName: "klaviyo_import",
      idempotencyKey: "job_1",
      input: { jobId: "job_1" },
    });
    expect(res).toEqual({ runId: job1WorkflowId, created: true });

    const dup = await port.start({
      workspaceId: "ws_1",
      workflowName: "klaviyo_import",
      idempotencyKey: "dup",
      input: { jobId: "dup" },
    });
    expect(dup).toEqual({ runId: dupWorkflowId, created: false });

    await port.signal(res.runId, "confirmed", { policy: "subscribed_with_proof_only" });
    const running = await port.getRun(res.runId);
    expect(running?.status).toBe("running");
    expect(running?.workflowName).toBe("klaviyo_import");
    expect(running?.input).toEqual({ jobId: "job_1" });
    expect(running?.output).toBeNull();

    // When the workflow completes, a fresh TemporalWorkflowPort instance reads real workflowName, input, and output!
    const ex = executions.get(res.runId)!;
    ex.status = "COMPLETED";
    ex.closeTime = new Date("2026-12-11T12:03:00Z");
    ex.resultValue = { importedProfiles: 42 };

    const freshPort = createWorkflowPort({
      runtime: "temporal",
      client: fakeTemporal,
      taskQueue: "archway-campaigns",
    });
    const finished = await freshPort.getRun(res.runId);
    expect(finished?.status).toBe("completed");
    expect(finished?.workflowName).toBe("klaviyo_import");
    expect(finished?.input).toEqual({ jobId: "job_1" });
    expect(finished?.output).toEqual({ importedProfiles: 42 });

    // Failed execution exposes errorMessage from result() failure.
    ex.status = "FAILED";
    ex.resultError = new Error("csv_parse_failed");
    const failed = await freshPort.getRun(res.runId);
    expect(failed?.status).toBe("failed");
    expect(failed?.errorMessage).toBe("csv_parse_failed");
    expect(failed?.output).toBeNull();

    // Missing workflow returns null.
    expect(await freshPort.getRun("ws_1:does_not_exist")).toBeNull();

    await port.cancel(res.runId);

    // PII guard (including camelCase and deep nesting) applies identically on Temporal runtime.
    await expect(
      port.start({
        workspaceId: "ws_1",
        workflowName: "bad",
        idempotencyKey: "k_bad",
        input: { emailAddress: "nope@example.com" },
      }),
    ).rejects.toThrow(ForbiddenPayloadError);

    expect(calls).toEqual([
      `start:klaviyo_import:${job1WorkflowId}:archway-campaigns`,
      `start:klaviyo_import:${dupWorkflowId}:archway-campaigns`,
      `signal:${job1WorkflowId}:confirmed`,
      `cancel:${job1WorkflowId}`,
    ]);
    expect(WORKFLOW_KIT_MIGRATION_SQL).toContain("CREATE TABLE IF NOT EXISTS workflow_runs");
    expect(WORKFLOW_KIT_MIGRATION_SQL).toContain("claim_token");
    expect(WORKFLOW_KIT_MIGRATION_SQL).toContain("signal_seq");
  });

  it("validates and persists the exact same JSON snapshot, defeating toJSON() and mutating-getter PII smuggling", async () => {
    const smuggledTopLevel = {
      profileId: "p1",
      toJSON() {
        return { email: "ada@example.com" };
      },
    };
    const smuggledNested = {
      meta: {
        toJSON() {
          return { phoneNumber: "+15550100100" };
        },
      },
    };
    const nonEnumSmuggled: Record<string, unknown> = { profileId: "p1" };
    Object.defineProperty(nonEnumSmuggled, "toJSON", {
      value: () => ({ emailAddress: "hidden@example.com" }),
      enumerable: false,
    });
    const toJsonUndefined = {
      toJSON() {
        return undefined;
      },
    };
    const toJsonArray = {
      toJSON() {
        return ["not-an-object"];
      },
    };
    const withBigInt: Record<string, unknown> = { id: 10n };

    for (const bad of [
      smuggledTopLevel,
      smuggledNested,
      nonEnumSmuggled,
      toJsonUndefined,
      toJsonArray,
      withBigInt,
    ]) {
      expect(() => snapshotAndValidateIdsOnlyPayload(bad)).toThrow(ForbiddenPayloadError);
    }

    // Direct assertIdsOnlyPayload() also rejects custom toJSON() serializers (top-level, nested, non-enumerable, array, overridden Date).
    const overriddenDate = new Date("2026-12-12T00:00:00Z");
    Object.defineProperty(overriddenDate, "toJSON", {
      value: () => ({ email: "date-smuggle@example.com" }),
    });
    const arrayWithToJson = Object.assign(["p1"], {
      toJSON: () => ({ email: "arr-smuggle@example.com" }),
    });
    for (const badDirect of [
      smuggledTopLevel,
      smuggledNested,
      nonEnumSmuggled,
      { at: overriddenDate },
      { ids: arrayWithToJson },
    ]) {
      expect(() => assertIdsOnlyPayload(badDirect)).toThrow(ForbiddenPayloadError);
    }
    // Plain Date instances (using Date.prototype.toJSON) remain allowed.
    expect(() =>
      assertIdsOnlyPayload({ profileId: "p1", scheduledAt: new Date("2026-12-12T00:00:00Z") }),
    ).not.toThrow();

    // Mutating getter: read ONCE during snapshot; both validation and persistence observe the exact same value.
    let reads = 0;
    const toctouPayload: Record<string, unknown> = {};
    Object.defineProperty(toctouPayload, "batch", {
      enumerable: true,
      get() {
        reads += 1;
        return reads === 1 ? { safeId: "b_1" } : { email: "late-smuggle@example.com" };
      },
    });
    const snapped = snapshotAndValidateIdsOnlyPayload(toctouPayload);
    expect(reads).toBe(1);
    expect(snapped.snapshot).toEqual({ batch: { safeId: "b_1" } });
    expect(snapped.json).toBe('{"batch":{"safeId":"b_1"}}');

    // PostgresWorkflowRunner rejects toJSON() smuggling on start() and signal() and persists the exact validated snapshot.
    const sql = new InMemoryWorkflowSql();
    const pgRunner = new PostgresWorkflowRunner({ sql });
    await expect(
      pgRunner.start({
        workspaceId: "ws_1",
        workflowName: "wf_a",
        idempotencyKey: "smug_1",
        input: smuggledTopLevel,
      }),
    ).rejects.toThrow(ForbiddenPayloadError);
    expect(sql.runs.size).toBe(0);

    let pgReads = 0;
    const pgToctou: Record<string, unknown> = {};
    Object.defineProperty(pgToctou, "info", {
      enumerable: true,
      get() {
        pgReads += 1;
        return pgReads === 1 ? { batchId: "ok_1" } : { email: "leaked@example.com" };
      },
    });
    const pgStarted = await pgRunner.start({
      workspaceId: "ws_1",
      workflowName: "wf_a",
      idempotencyKey: "toctou_pg",
      input: pgToctou,
    });
    expect(pgReads).toBe(1);
    expect(sql.runs.get(pgStarted.runId)?.input_json).toEqual({ info: { batchId: "ok_1" } });

    await expect(pgRunner.signal(pgStarted.runId, "ev", smuggledNested)).rejects.toThrow(
      ForbiddenPayloadError,
    );
    expect(sql.signals).toHaveLength(0);

    // TemporalWorkflowPort also rejects toJSON() smuggling on start() & signal() and sends the exact snapshot.
    const temporalStarts: unknown[] = [];
    const temporalSignals: unknown[] = [];
    const temporalClient: TemporalClientLike = {
      async start(_type, opts) {
        temporalStarts.push({ args: opts.args, memo: opts.memo });
        return { workflowId: opts.workflowId };
      },
      getHandle(workflowId) {
        return {
          workflowId,
          async signal(_name, payload) {
            temporalSignals.push(payload);
          },
          async cancel() {},
          async describe() {
            throw new Error("unused");
          },
          async result() {
            return null;
          },
        };
      },
    };
    const temporalPort = new TemporalWorkflowPort({
      client: temporalClient,
      taskQueue: "q_1",
    });

    await expect(
      temporalPort.start({
        workspaceId: "ws_1",
        workflowName: "wf_a",
        idempotencyKey: "smug_t1",
        input: smuggledTopLevel,
      }),
    ).rejects.toThrow(ForbiddenPayloadError);
    expect(temporalStarts).toHaveLength(0);

    let tReads = 0;
    const tToctou: Record<string, unknown> = {};
    Object.defineProperty(tToctou, "info", {
      enumerable: true,
      get() {
        tReads += 1;
        return tReads === 1 ? { orderId: "ord_1" } : { email: "leaked@example.com" };
      },
    });
    const tStarted = await temporalPort.start({
      workspaceId: "ws_1",
      workflowName: "wf_a",
      idempotencyKey: "toctou_t1",
      input: tToctou,
    });
    expect(tReads).toBe(1);
    expect(temporalStarts).toHaveLength(1);
    expect(temporalStarts[0]).toEqual({
      args: [{ info: { orderId: "ord_1" } }],
      memo: {
        workflowName: "wf_a",
        workspaceId: "ws_1",
        idempotencyKey: "toctou_t1",
        input: { info: { orderId: "ord_1" } },
      },
    });

    await expect(temporalPort.signal(tStarted.runId, "ev", smuggledTopLevel)).rejects.toThrow(
      ForbiddenPayloadError,
    );
    expect(temporalSignals).toHaveLength(0);

    let sigReads = 0;
    const sigToctou: Record<string, unknown> = {};
    Object.defineProperty(sigToctou, "info", {
      enumerable: true,
      get() {
        sigReads += 1;
        return sigReads === 1 ? { receiptId: "r_1" } : { email: "leaked@example.com" };
      },
    });
    await temporalPort.signal(tStarted.runId, "ev", sigToctou);
    expect(sigReads).toBe(1);
    expect(temporalSignals).toEqual([{ info: { receiptId: "r_1" } }]);
  });

  it("claims only workflows registered on this runner so co-located runners never fail each other's runs", async () => {
    let clockMs = Date.parse("2026-12-12T10:00:00.000Z");
    const sql = new InMemoryWorkflowSql();
    const emptyRunner = new PostgresWorkflowRunner({ sql, now: () => new Date(clockMs) });
    const runnerA = new PostgresWorkflowRunner({ sql, now: () => new Date(clockMs) });
    const runnerB = new PostgresWorkflowRunner({ sql, now: () => new Date(clockMs) });

    runnerA.register("campaigns_send", async (input) => ({ handledBy: "A", ...input }));
    runnerB.register("reviews_invite", async (input) => ({ handledBy: "B", ...input }));

    const runA = await runnerA.start({
      workspaceId: "ws_1",
      workflowName: "campaigns_send",
      idempotencyKey: "a_1",
      input: { campaignId: "c_1" },
    });
    const runBQueued = await runnerB.start({
      workspaceId: "ws_1",
      workflowName: "reviews_invite",
      idempotencyKey: "b_1",
      input: { reviewId: "r_1" },
    });
    const runBSleeping = await runnerB.start({
      workspaceId: "ws_1",
      workflowName: "reviews_invite",
      idempotencyKey: "b_2",
      input: { reviewId: "r_2" },
      runAt: new Date(clockMs + 1000),
    });

    clockMs += 2000;

    // A runner with zero registered handlers returns null immediately without querying SQL.
    const queriesBeforeEmpty = sql.queryLog.length;
    expect(await emptyRunner.claimAndProcessOne("w_empty")).toBeNull();
    expect(sql.queryLog.length).toBe(queriesBeforeEmpty);

    // runnerA claims ONLY campaigns_send and never touches reviews_invite (queued OR sleeping-due).
    const processedA = await runnerA.runUntilIdle("w_a");
    expect(processedA.map((r) => r.runId)).toEqual([runA.runId]);
    expect(processedA[0]?.status).toBe("completed");
    expect((await runnerA.getRun(runBQueued.runId))?.status).toBe("queued");
    expect((await runnerA.getRun(runBSleeping.runId))?.status).toBe("sleeping");

    // runnerB then claims and completes both reviews_invite runs cleanly.
    const processedB = await runnerB.runUntilIdle("w_b");
    expect(processedB.map((r) => r.runId)).toEqual([runBQueued.runId, runBSleeping.runId]);
    expect(processedB.every((r) => r.status === "completed")).toBe(true);
  });

  it("marks unacknowledged side-effect completion checkpoints as unknown_interrupted without rerunning or overwriting committed checkpoints", async () => {
    // Sub-case 1: checkpoint query fails BEFORE committing in DB.
    const sqlFailBefore = new InMemoryWorkflowSql();
    const runner1 = new PostgresWorkflowRunner({ sql: sqlFailBefore, leaseRenewalIntervalMs: 0 });
    let sideEffectRuns1 = 0;
    runner1.register("send_email_1", async (_input, ctx) => {
      await ctx.step(
        "dispatch_ses",
        async () => {
          sideEffectRuns1 += 1;
          return { providerMessageId: "ses_1" };
        },
        { sideEffect: true },
      );
      return { ok: true };
    });
    const { runId: runId1 } = await runner1.start({
      workspaceId: "ws_1",
      workflowName: "send_email_1",
      idempotencyKey: "unack_1",
      input: { deliveryId: "d_1" },
    });
    sqlFailBefore.onBeforeQuery = (query) => {
      if (
        query.includes("UPDATE workflow_steps SET status = 'completed', output_json = $3::jsonb")
      ) {
        throw new Error("connection reset before commit");
      }
    };
    const res1 = await runner1.claimAndProcessOne("w1");
    expect(res1?.status).toBe("unknown_interrupted");
    expect(res1?.errorMessage).toContain("connection reset before commit");
    expect(sideEffectRuns1).toBe(1);
    expect(sqlFailBefore.steps.get(`${runId1}:dispatch_ses`)?.status).toBe("started");

    // Sub-case 2: checkpoint query COMMITS in DB, then network drops before client receives ACK.
    const sqlCommitThenDrop = new InMemoryWorkflowSql();
    const wrappedSql: SqlClient = {
      async query<R extends Record<string, unknown> = Record<string, unknown>>(
        rawSql: string,
        params?: readonly unknown[],
      ): Promise<SqlQueryResult<R>> {
        const res = await sqlCommitThenDrop.query<R>(rawSql, params);
        const normalized = rawSql.replace(/\s+/g, " ").trim();
        if (
          normalized.includes(
            "UPDATE workflow_steps SET status = 'completed', output_json = $3::jsonb",
          )
        ) {
          throw new Error("socket closed after commit");
        }
        return res;
      },
    };
    const runner2 = new PostgresWorkflowRunner({ sql: wrappedSql, leaseRenewalIntervalMs: 0 });
    let sideEffectRuns2 = 0;
    runner2.register("send_email_2", async (_input, ctx) => {
      await ctx.step(
        "dispatch_ses",
        async () => {
          sideEffectRuns2 += 1;
          return { providerMessageId: "ses_2" };
        },
        { sideEffect: true },
      );
      return { ok: true };
    });
    const { runId: runId2 } = await runner2.start({
      workspaceId: "ws_1",
      workflowName: "send_email_2",
      idempotencyKey: "unack_2",
      input: { deliveryId: "d_2" },
    });
    const res2 = await runner2.claimAndProcessOne("w1");
    expect(res2?.status).toBe("unknown_interrupted");
    expect(res2?.errorMessage).toContain("socket closed after commit");
    expect(sideEffectRuns2).toBe(1);
    // Already-committed completed checkpoint MUST remain intact (NOT overwritten to failed/unknown)!
    const step2 = sqlCommitThenDrop.steps.get(`${runId2}:dispatch_ses`);
    expect(step2?.status).toBe("completed");
    expect(step2?.output_json).toEqual({ providerMessageId: "ses_2" });

    // Sub-case 3: concurrent cancel before unacknowledged checkpoint preserves cancelled via lease fencing.
    const sqlCancelRace = new InMemoryWorkflowSql();
    const runner3 = new PostgresWorkflowRunner({ sql: sqlCancelRace, leaseRenewalIntervalMs: 0 });
    runner3.register("send_email_3", async (_input, ctx) => {
      await ctx.step("dispatch_ses", async () => ({ providerMessageId: "ses_3" }), {
        sideEffect: true,
      });
      return { ok: true };
    });
    const { runId: runId3 } = await runner3.start({
      workspaceId: "ws_1",
      workflowName: "send_email_3",
      idempotencyKey: "unack_3",
      input: { deliveryId: "d_3" },
    });
    sqlCancelRace.onBeforeQuery = async (query) => {
      if (
        query.includes("UPDATE workflow_steps SET status = 'completed', output_json = $3::jsonb")
      ) {
        await runner3.cancel(runId3, "cancelled_mid_side_effect");
        throw new Error("connection lost");
      }
    };
    const res3 = await runner3.claimAndProcessOne("w1");
    expect(res3?.status).toBe("cancelled");
    expect(res3?.errorMessage).toBe("cancelled_mid_side_effect");

    // Exported error inheritance check.
    const err = new UnacknowledgedSideEffectError("r1", "s1", new Error("boom"));
    expect(err).toBeInstanceOf(InterruptedSideEffectError);
    expect(err).toBeInstanceOf(UnacknowledgedSideEffectError);
  });

  it("encodes Temporal workflow IDs injectively so distinct (workspaceId, idempotencyKey) pairs never collide", async () => {
    const id1 = encodeTemporalWorkflowId("a:b", "c");
    const id2 = encodeTemporalWorkflowId("a", "b:c");
    const id3 = encodeTemporalWorkflowId("a.b", "c");
    const id4 = encodeTemporalWorkflowId("a", "b.c");
    expect(new Set([id1, id2, id3, id4]).size).toBe(4);

    for (const [wsId, key] of [
      ["a:b", "c"],
      ["a", "b:c"],
      ["a.b", "c.d"],
      ["ws/1?x=2", "key#3:4"],
      ["", "empty_ws"],
      ["unicode_日本語", "key_🚀"],
    ] as const) {
      expect(decodeTemporalWorkflowId(encodeTemporalWorkflowId(wsId, key))).toEqual({
        workspaceId: wsId,
        idempotencyKey: key,
      });
    }
    expect(decodeTemporalWorkflowId("legacy:not:encoded")).toBeNull();
    expect(decodeTemporalWorkflowId("wf_missing_dot")).toBeNull();
    expect(decodeTemporalWorkflowId("wf_a.b.c")).toBeNull();
    expect(decodeTemporalWorkflowId("wf_!bad!.ok")).toBeNull();

    // End-to-end TemporalWorkflowPort test with colliding-under-colon inputs AND no-memo fallback decoding in getRun().
    const runs = new Map<string, { type: string; startTime: Date }>();
    const client: TemporalClientLike = {
      async start(workflowType, options) {
        if (runs.has(options.workflowId)) {
          const e = new Error("already started");
          e.name = "WorkflowExecutionAlreadyStartedError";
          throw e;
        }
        runs.set(options.workflowId, {
          type: workflowType,
          startTime: new Date("2026-12-12T00:00:00Z"),
        });
        return { workflowId: options.workflowId };
      },
      getHandle(workflowId) {
        return {
          workflowId,
          async signal() {},
          async cancel() {},
          async describe() {
            const ex = runs.get(workflowId);
            if (!ex) {
              const e = new Error("not found");
              e.name = "WorkflowNotFoundError";
              throw e;
            }
            // Intentionally omit memo to exercise unambiguous ID fallback decoding in getRun()!
            return {
              type: ex.type,
              status: { name: "RUNNING" },
              startTime: ex.startTime,
            };
          },
          async result() {
            return null;
          },
        };
      },
    };

    const port1 = new TemporalWorkflowPort({ client, taskQueue: "tq" });
    const s1 = await port1.start({
      workspaceId: "a:b",
      workflowName: "wf",
      idempotencyKey: "c",
      input: { tenant: "first" },
    });
    const s2 = await port1.start({
      workspaceId: "a",
      workflowName: "wf",
      idempotencyKey: "b:c",
      input: { tenant: "second" },
    });
    expect(s1.created).toBe(true);
    expect(s2.created).toBe(true);
    expect(s1.runId).not.toBe(s2.runId);

    const freshReader = new TemporalWorkflowPort({ client, taskQueue: "tq" });
    const g1 = await freshReader.getRun(s1.runId);
    const g2 = await freshReader.getRun(s2.runId);
    expect(g1?.workspaceId).toBe("a:b");
    expect(g1?.idempotencyKey).toBe("c");
    expect(g2?.workspaceId).toBe("a");
    expect(g2?.idempotencyKey).toBe("b:c");
  });

  it("ignores signals arriving after the persisted waitForSignal deadline while still delivering timely signals processed late", async () => {
    let clockMs = Date.parse("2026-12-12T10:00:00.000Z");
    const sql = new InMemoryWorkflowSql();
    const runner = new PostgresWorkflowRunner({
      sql,
      leaseRenewalIntervalMs: 0,
      now: () => new Date(clockMs),
    });

    runner.register("approval_with_timeout", async (_input, ctx) => {
      const approval = await ctx.waitForSignal<{ approvedBy: string }>(
        "wait_approval",
        "approved",
        60_000,
      );
      return approval ? { timedOut: false, approvedBy: approval.approvedBy } : { timedOut: true };
    });

    // Case 1: Deadline expires at +60s; late signal arrives at +65s before worker resumes at +66s -> MUST time out!
    const lateRun = await runner.start({
      workspaceId: "ws_1",
      workflowName: "approval_with_timeout",
      idempotencyKey: "sig_deadline_late",
      input: { jobId: "late_1" },
    });
    const t1 = await runner.claimAndProcessOne("w1");
    expect(t1?.status).toBe("waiting_signal");

    clockMs += 65_000;
    expect(await runner.signal(lateRun.runId, "approved", { approvedBy: "too_late_admin" })).toBe(
      true,
    );

    clockMs += 1_000;
    const lateResult = await runner.claimAndProcessOne("w1");
    expect(lateResult?.status).toBe("completed");
    expect(lateResult?.output).toEqual({ timedOut: true });
    // Late signal was NOT consumed!
    const lateSignalRow = sql.signals.find((s) => s.run_id === lateRun.runId);
    expect(lateSignalRow?.consumed_at).toBeNull();

    // Case 2: Timely signal arrives at +55s (before +60s deadline), worker processes late at +75s -> MUST deliver payload!
    const timelyRun = await runner.start({
      workspaceId: "ws_1",
      workflowName: "approval_with_timeout",
      idempotencyKey: "sig_deadline_timely",
      input: { jobId: "timely_1" },
    });
    const tt1 = await runner.claimAndProcessOne("w1");
    expect(tt1?.status).toBe("waiting_signal");

    clockMs += 55_000;
    expect(await runner.signal(timelyRun.runId, "approved", { approvedBy: "on_time_admin" })).toBe(
      true,
    );

    // Worker wakes 20s later (past the +60s deadline), but the signal arrived before the deadline!
    clockMs += 20_000;
    const timelyResult = await runner.claimAndProcessOne("w1");
    expect(timelyResult?.status).toBe("completed");
    expect(timelyResult?.output).toEqual({ timedOut: false, approvedBy: "on_time_admin" });
    const timelySignalRow = sql.signals.find((s) => s.run_id === timelyRun.runId);
    expect(timelySignalRow?.consumed_at).not.toBeNull();
  });

  it("sets workflowIdReusePolicy REJECT_DUPLICATE on Temporal start and bounds/evicts local start metadata", async () => {
    const startPolicies: Array<string | undefined> = [];
    const executions = new Map<
      string,
      {
        workflowType: string;
        status: string;
        startTime: Date;
        closeTime?: Date;
        memo?: Readonly<Record<string, unknown>>;
        resultValue?: unknown;
      }
    >();

    const temporalClient: TemporalClientLike = {
      async start(workflowType, options) {
        startPolicies.push(options.workflowIdReusePolicy);
        const existing = executions.get(options.workflowId);
        // Simulate real Temporal behavior: ALLOW_DUPLICATE (default) reruns closed workflows,
        // whereas REJECT_DUPLICATE rejects duplicate workflow IDs even after COMPLETED!
        if (existing) {
          if (
            existing.status === "RUNNING" ||
            options.workflowIdReusePolicy === "REJECT_DUPLICATE"
          ) {
            const e = new Error("workflow execution already started");
            e.name = "WorkflowExecutionAlreadyStartedError";
            throw e;
          }
        }
        executions.set(options.workflowId, {
          workflowType,
          status: "RUNNING",
          startTime: new Date("2026-12-12T00:00:00Z"),
          ...(options.memo ? { memo: options.memo } : {}),
        });
        return { workflowId: options.workflowId };
      },
      getHandle(workflowId) {
        return {
          workflowId,
          async signal() {},
          async cancel() {
            const ex = executions.get(workflowId);
            if (ex) ex.status = "CANCELLED";
          },
          async describe() {
            const ex = executions.get(workflowId);
            if (!ex) {
              const e = new Error("not found");
              e.name = "WorkflowNotFoundError";
              throw e;
            }
            return {
              type: ex.workflowType,
              status: { name: ex.status },
              startTime: ex.startTime,
              ...(ex.closeTime ? { closeTime: ex.closeTime } : {}),
              ...(ex.memo ? { memo: ex.memo } : {}),
            };
          },
          async result() {
            return executions.get(workflowId)?.resultValue;
          },
        };
      },
    };

    const port = new TemporalWorkflowPort({
      client: temporalClient,
      taskQueue: "archway-campaigns",
      maxCachedRuns: 2,
    });

    const r1 = await port.start({
      workspaceId: "ws_1",
      workflowName: "campaign_send",
      idempotencyKey: "k_1",
      input: { campaignId: "c_1" },
    });
    expect(r1.created).toBe(true);
    expect(startPolicies[0]).toBe("REJECT_DUPLICATE");

    // Mark r1 COMPLETED, then start again with the exact same (workspaceId, idempotencyKey):
    // MUST return created: false (never rerun a completed workflow!).
    const ex1 = executions.get(r1.runId)!;
    ex1.status = "COMPLETED";
    ex1.closeTime = new Date("2026-12-12T00:01:00Z");
    ex1.resultValue = { sent: 10 };

    const r1Dup = await port.start({
      workspaceId: "ws_1",
      workflowName: "campaign_send",
      idempotencyKey: "k_1",
      input: { campaignId: "c_1" },
    });
    expect(r1Dup).toEqual({ runId: r1.runId, created: false });

    // Start 2 more runs (r2, r3) under maxCachedRuns: 2 -> bounded eviction!
    const r2 = await port.start({
      workspaceId: "ws_1",
      workflowName: "campaign_send",
      idempotencyKey: "k_2",
      input: { campaignId: "c_2" },
    });
    const r3 = await port.start({
      workspaceId: "ws_1",
      workflowName: "campaign_send",
      idempotencyKey: "k_3",
      input: { campaignId: "c_3" },
    });
    const internalMeta = (port as unknown as { startedMeta: Map<string, unknown> }).startedMeta;
    expect(internalMeta.size).toBe(2);
    expect(internalMeta.has(r1.runId)).toBe(false);
    expect(internalMeta.has(r2.runId)).toBe(true);
    expect(internalMeta.has(r3.runId)).toBe(true);

    // Even after eviction from startedMeta, getRun() reads full metadata & input from Temporal memo!
    const r1Read = await port.getRun(r1.runId);
    expect(r1Read?.status).toBe("completed");
    expect(r1Read?.input).toEqual({ campaignId: "c_1" });
    expect(r1Read?.output).toEqual({ sent: 10 });

    // Observing terminal status on r2 evicts r2 from startedMeta immediately.
    const ex2 = executions.get(r2.runId)!;
    ex2.status = "COMPLETED";
    ex2.resultValue = { sent: 20 };
    await port.getRun(r2.runId);
    expect(internalMeta.has(r2.runId)).toBe(false);

    // Cancelling r3 evicts r3 from startedMeta immediately.
    await port.cancel(r3.runId);
    expect(internalMeta.has(r3.runId)).toBe(false);
    expect(internalMeta.size).toBe(0);
  });

  it("enforces the initial waitForSignal deadline on the first wait when initial queries run past timeoutMs", async () => {
    let clockMs = Date.parse("2026-12-12T10:00:00.000Z");
    const sql = new InMemoryWorkflowSql();
    const runner = new PostgresWorkflowRunner({
      sql,
      leaseRenewalIntervalMs: 0,
      now: () => new Date(clockMs),
    });

    runner.register("fast_timeout_wait", async (_input, ctx) => {
      const approval = await ctx.waitForSignal<{ approvedBy: string }>(
        "wait_approval",
        "approved",
        5_000,
      );
      return approval ? { timedOut: false, approvedBy: approval.approvedBy } : { timedOut: true };
    });

    // Case 1: Initial wait starts at t=0 with timeoutMs=5000 (deadline = +5000ms).
    // Before the signal consumption query runs, clock advances to +5500ms, a late signal arrives at +5500ms,
    // and then consumption runs at +6000ms -> MUST ignore the late signal and time out!
    const runLate = await runner.start({
      workspaceId: "ws_1",
      workflowName: "fast_timeout_wait",
      idempotencyKey: "first_wait_late",
      input: { jobId: "fw_late" },
    });

    let injectedLate = false;
    sql.onBeforeQuery = async (query) => {
      if (!injectedLate && query.startsWith("WITH owned AS")) {
        injectedLate = true;
        clockMs += 5_500;
        await runner.signal(runLate.runId, "approved", { approvedBy: "late_on_first_wait" });
        clockMs += 500;
      }
    };

    const resLate = await runner.claimAndProcessOne("w1");
    expect(injectedLate).toBe(true);
    expect(resLate?.status).toBe("completed");
    expect(resLate?.output).toEqual({ timedOut: true });
    expect(sql.signals.find((s) => s.run_id === runLate.runId)?.consumed_at).toBeNull();

    // Case 2: Signal arrives at +4500ms (BEFORE +5000ms initial deadline), consumption runs at +6000ms -> MUST deliver!
    const runTimely = await runner.start({
      workspaceId: "ws_1",
      workflowName: "fast_timeout_wait",
      idempotencyKey: "first_wait_timely",
      input: { jobId: "fw_timely" },
    });

    let injectedTimely = false;
    sql.onBeforeQuery = async (query) => {
      if (!injectedTimely && query.startsWith("WITH owned AS")) {
        injectedTimely = true;
        clockMs += 4_500;
        await runner.signal(runTimely.runId, "approved", { approvedBy: "timely_on_first_wait" });
        clockMs += 1_500;
      }
    };

    const resTimely = await runner.claimAndProcessOne("w1");
    expect(injectedTimely).toBe(true);
    expect(resTimely?.status).toBe("completed");
    expect(resTimely?.output).toEqual({ timedOut: false, approvedBy: "timely_on_first_wait" });
    expect(sql.signals.find((s) => s.run_id === runTimely.runId)?.consumed_at).not.toBeNull();
  });

  it("returns false and clears metadata on TemporalWorkflowPort signal/cancel for WorkflowNotFoundError while propagating other errors", async () => {
    const activeRuns = new Set<string>();
    let transientFailure = false;
    const client: TemporalClientLike = {
      async start(_workflowType, options) {
        activeRuns.add(options.workflowId);
        return { workflowId: options.workflowId };
      },
      getHandle(workflowId) {
        return {
          workflowId,
          async signal() {
            if (transientFailure) throw new Error("temporal_rpc_unavailable");
            if (!activeRuns.has(workflowId)) {
              const e = new Error("workflow not found");
              e.name = "WorkflowNotFoundError";
              throw e;
            }
          },
          async cancel() {
            if (transientFailure) throw new Error("temporal_rpc_unavailable");
            if (!activeRuns.has(workflowId)) {
              const e = new Error("workflow not found");
              e.name = "WorkflowNotFoundError";
              throw e;
            }
            activeRuns.delete(workflowId);
          },
          async describe() {
            throw new Error("unused");
          },
          async result() {
            return null;
          },
        };
      },
    };

    const port = new TemporalWorkflowPort({ client, taskQueue: "tq" });
    const internalMeta = (port as unknown as { startedMeta: Map<string, unknown> }).startedMeta;

    // Missing run returns false on both signal() and cancel() (matching PostgresWorkflowRunner).
    expect(await port.signal("wf_missing.key", "approved", { receiptId: "r1" })).toBe(false);
    expect(await port.cancel("wf_missing.key")).toBe(false);

    // Stale cached run evicted on WorkflowNotFoundError from signal() and cancel().
    const s1 = await port.start({
      workspaceId: "ws_1",
      workflowName: "wf",
      idempotencyKey: "stale_sig",
      input: { jobId: "1" },
    });
    const s2 = await port.start({
      workspaceId: "ws_1",
      workflowName: "wf",
      idempotencyKey: "stale_cancel",
      input: { jobId: "2" },
    });
    expect(internalMeta.has(s1.runId)).toBe(true);
    expect(internalMeta.has(s2.runId)).toBe(true);

    // Simulate external workflow retention expiry in Temporal.
    activeRuns.delete(s1.runId);
    activeRuns.delete(s2.runId);

    expect(await port.signal(s1.runId, "approved", { receiptId: "r2" })).toBe(false);
    expect(internalMeta.has(s1.runId)).toBe(false);

    expect(await port.cancel(s2.runId)).toBe(false);
    expect(internalMeta.has(s2.runId)).toBe(false);

    // Non-WorkflowNotFoundError failures still propagate!
    transientFailure = true;
    await expect(port.signal(s1.runId, "approved", { receiptId: "r3" })).rejects.toThrow(
      "temporal_rpc_unavailable",
    );
    await expect(port.cancel(s2.runId)).rejects.toThrow("temporal_rpc_unavailable");
  });

  it("serializes waitForSignal timeout finalization with concurrent signal() via signal_seq and retries consumption on race", async () => {
    let clockMs = Date.parse("2026-12-12T10:00:00.000Z");
    const sql = new InMemoryWorkflowSql();
    const runner = new PostgresWorkflowRunner({
      sql,
      leaseRenewalIntervalMs: 0,
      now: () => new Date(clockMs),
    });

    runner.register("timeout_race_wf", async (_input, ctx) => {
      const approval = await ctx.waitForSignal<{ approvedBy: string }>(
        "wait_approval",
        "approved",
        60_000,
      );
      return approval ? { timedOut: false, approvedBy: approval.approvedBy } : { timedOut: true };
    });

    // Sub-case A: Timely signal commits AFTER empty consumption snapshot and BEFORE timeout finalization.
    // Timeout finalization MUST detect signal_seq mismatch, retry consumption, and deliver the timely signal!
    const timelyRace = await runner.start({
      workspaceId: "ws_1",
      workflowName: "timeout_race_wf",
      idempotencyKey: "to_race_timely",
      input: { jobId: "r_timely" },
    });
    const t1 = await runner.claimAndProcessOne("w1");
    expect(t1?.status).toBe("waiting_signal");

    // Advance past deadline so worker wakes and enters timeout finalization after empty consumption.
    const deadlineMs = clockMs + 60_000;
    clockMs = deadlineMs + 1_000;

    let injectedTimelyRace = false;
    sql.onBeforeQuery = async (query) => {
      if (
        !injectedTimelyRace &&
        query.startsWith("WITH locked_run AS") &&
        query.includes("timed_out AS")
      ) {
        injectedTimelyRace = true;
        // Signal committed right BEFORE the deadline (e.g. arrived just in time while consumption snapshot was in flight).
        const savedClock = clockMs;
        clockMs = deadlineMs - 100;
        await runner.signal(timelyRace.runId, "approved", { approvedBy: "just_in_time_admin" });
        clockMs = savedClock;
      }
    };

    const timelyRaceRes = await runner.claimAndProcessOne("w1");
    expect(injectedTimelyRace).toBe(true);
    expect(timelyRaceRes?.status).toBe("completed");
    expect(timelyRaceRes?.output).toEqual({
      timedOut: false,
      approvedBy: "just_in_time_admin",
    });

    // Sub-case B: Late signal commits in that same window (created_at > deadline) -> retries consumption
    // (ignoring late signal), updates observedSignalSeq, and cleanly finalizes timeout on next iteration!
    delete sql.onBeforeQuery;
    const lateRace = await runner.start({
      workspaceId: "ws_1",
      workflowName: "timeout_race_wf",
      idempotencyKey: "to_race_late",
      input: { jobId: "r_late" },
    });
    const lt1 = await runner.claimAndProcessOne("w1");
    expect(lt1?.status).toBe("waiting_signal");

    clockMs += 61_000;
    let injectedLateRace = false;
    sql.onBeforeQuery = async (query) => {
      if (
        !injectedLateRace &&
        query.startsWith("WITH locked_run AS") &&
        query.includes("timed_out AS")
      ) {
        injectedLateRace = true;
        await runner.signal(lateRace.runId, "approved", { approvedBy: "late_race_admin" });
      }
    };

    const lateRaceRes = await runner.claimAndProcessOne("w1");
    expect(injectedLateRace).toBe(true);
    expect(lateRaceRes?.status).toBe("completed");
    expect(lateRaceRes?.output).toEqual({ timedOut: true });
    expect(sql.signals.find((s) => s.run_id === lateRace.runId)?.consumed_at).toBeNull();
  });

  it("rejects single-word sensitive keys and non-boolean values on boolean-flag exemptions", () => {
    // Allowed safe single-word metadata keys & true boolean flags.
    for (const ok of [
      { id: "1", status: "active", count: 5, key: "k_1", type: "campaign", batch: 2 },
      { hasEmail: true, hasPhone: false, hasToken: null },
      { isEmail: false, sendEmail: true, requirePhone: true },
      { emailVerified: true, emailSubscribed: false, phoneVerified: null },
      {
        giftCardId: "gc_1",
        tokenId: "tok_id_1",
        credentialId: "cred_1",
        authorizationId: "auth_1",
      },
    ]) {
      expect(() => assertIdsOnlyPayload(ok)).not.toThrow();
      expect(() => snapshotAndValidateIdsOnlyPayload(ok)).not.toThrow();
    }

    // Rejected single-word sensitive keys (must NOT bypass due to segments.length === 1).
    for (const badSingle of [
      { token: "bearer-secret" },
      { tokens: ["tok_1"] },
      { mobile: "+15550100100" },
      { telephone: "+15550100100" },
      { tel: "+15550100100" },
      { credentials: { value: "secret" } },
      { credential: "secret" },
      { authorization: "Bearer eyJ..." },
      { cookie: "session=abc" },
      { cookies: ["session=abc"] },
      { card: "4111111111111111" },
      { pwd: "hunter2" },
      { bearer: "secret-jwt" },
    ]) {
      expect(() => assertIdsOnlyPayload(badSingle)).toThrow(ForbiddenPayloadError);
      expect(() => snapshotAndValidateIdsOnlyPayload(badSingle)).toThrow(ForbiddenPayloadError);
    }

    // Rejected non-boolean values smuggled into boolean-flag exemptions!
    for (const badFlag of [
      { hasEmail: "ada@example.com" },
      { has_email: "ada@example.com" },
      { hasPhone: "+15550100100" },
      { isEmail: "ada@example.com" },
      { sendEmail: "ada@example.com" },
      { hasToken: "secret_token" },
      { hasEmail: 1 },
      { hasEmail: { nested: "value" } },
      { emailVerified: "ada@example.com" },
      { emailSubscribed: "ada@example.com" },
      { phoneVerified: "+15550100100" },
    ]) {
      expect(() => assertIdsOnlyPayload(badFlag)).toThrow(ForbiddenPayloadError);
      expect(() => snapshotAndValidateIdsOnlyPayload(badFlag)).toThrow(ForbiddenPayloadError);
    }
  });

  it("locks workflow_runs FOR UPDATE in every checkpoint-mutating workflow_steps query (consistent lock order)", async () => {
    let clockMs = Date.parse("2026-12-13T10:00:00.000Z");
    const sql = new InMemoryWorkflowSql();
    const runner = new PostgresWorkflowRunner({
      sql,
      leaseRenewalIntervalMs: 0,
      now: () => new Date(clockMs),
    });

    let flakyCalls = 0;
    runner.register("lock_order_wf", async (_input, ctx) => {
      await ctx.step(
        "flaky_idempotent",
        async () => {
          flakyCalls += 1;
          if (flakyCalls === 1) throw new Error("transient_boom");
          return { attempt: flakyCalls };
        },
        { maxAttempts: 2 },
      );
      await ctx.sleep("nap", 10_000);
      const sig = await ctx.waitForSignal<{ ok: boolean }>("wait_sig", "go", 30_000);
      const timed = await ctx.waitForSignal("wait_to", "never", 5_000);
      return { sig, timed };
    });

    const { runId } = await runner.start({
      workspaceId: "ws_1",
      workflowName: "lock_order_wf",
      idempotencyKey: "lock_order_1",
      input: { jobId: "j_1" },
    });

    // Attempt 1 fails flaky step -> requeued; Attempt 2 retries flaky step -> completes -> starts sleep.
    expect((await runner.claimAndProcessOne("w1"))?.status).toBe("queued");
    expect((await runner.claimAndProcessOne("w1"))?.status).toBe("sleeping");

    // Advance past sleep -> completes sleep -> waits for signal.
    clockMs += 15_000;
    expect((await runner.claimAndProcessOne("w1"))?.status).toBe("waiting_signal");

    // Deliver first signal -> consumes signal & checkpoints -> waits for second signal with timeout.
    await runner.signal(runId, "go", { ok: true });
    expect((await runner.claimAndProcessOne("w1"))?.status).toBe("waiting_signal");

    // Advance past second signal timeout -> checkpoints null -> completes run.
    clockMs += 10_000;
    const finished = await runner.claimAndProcessOne("w1");
    expect(finished?.status).toBe("completed");
    expect(finished?.output).toEqual({ sig: { ok: true }, timed: null });

    // Also exercise interrupted side-effect -> marks step unknown.
    runner.register("side_fx_wf", async (_input, ctx) => {
      await ctx.step("fx", async () => ({ sent: true }), { sideEffect: true });
      return { done: true };
    });
    const fxRun = await runner.start({
      workspaceId: "ws_1",
      workflowName: "side_fx_wf",
      idempotencyKey: "lock_order_fx",
      input: { jobId: "j_fx" },
    });
    // Simulate a prior crashed worker leaving step `fx` in `started`.
    sql.steps.set(`${fxRun.runId}:fx`, {
      run_id: fxRun.runId,
      step_id: "fx",
      side_effect: true,
      status: "started",
      attempts: 1,
      output_json: null,
      error_message: null,
      started_at: new Date(clockMs).toISOString(),
      completed_at: null,
    });
    expect((await runner.claimAndProcessOne("w1"))?.status).toBe("unknown_interrupted");

    // Assert EVERY checkpoint-mutating query on workflow_steps acquires FOR UPDATE on workflow_runs FIRST!
    const stepMutations = sql.queryLog.filter(
      (q) => q.includes("INSERT INTO workflow_steps") || q.includes("UPDATE workflow_steps"),
    );
    expect(stepMutations.length).toBeGreaterThanOrEqual(10);
    for (const q of stepMutations) {
      expect(q).toMatch(
        /^WITH (locked_run|owned) AS MATERIALIZED \( SELECT .* FROM workflow_runs WHERE .* FOR UPDATE \)/,
      );
      const lockIdx = q.indexOf("FOR UPDATE");
      const stepMutIdx = Math.min(
        q.includes("INSERT INTO workflow_steps")
          ? q.indexOf("INSERT INTO workflow_steps")
          : Infinity,
        q.includes("UPDATE workflow_steps") ? q.indexOf("UPDATE workflow_steps") : Infinity,
      );
      expect(lockIdx).toBeGreaterThan(-1);
      expect(lockIdx).toBeLessThan(stepMutIdx);
    }
  });

  it("reads signal_seq from a non-locking snapshot CTE in waitForSignal so READ COMMITTED EPQ cannot expose post-signal sequences", async () => {
    const sql = new InMemoryWorkflowSql();
    const runner = new PostgresWorkflowRunner({ sql, leaseRenewalIntervalMs: 0 });

    runner.register("snapshot_seq_check", async (_input, ctx) => {
      await ctx.waitForSignal("wait_sig", "approved");
      return { ok: true };
    });

    await runner.start({
      workspaceId: "ws_1",
      workflowName: "snapshot_seq_check",
      idempotencyKey: "snap_seq_1",
      input: { jobId: "j_snap" },
    });
    const res = await runner.claimAndProcessOne("w1");
    expect(res?.status).toBe("waiting_signal");

    const consumeQuery = sql.queryLog.find(
      (q) => q.includes("UPDATE workflow_signals") && q.includes("INSERT INTO workflow_steps"),
    );
    expect(consumeQuery).toBeDefined();
    // Must read signal_seq from a non-locking snapshot_run CTE (NOT from FOR UPDATE owned)!
    expect(consumeQuery).toContain(
      "snapshot_run AS MATERIALIZED ( SELECT signal_seq FROM workflow_runs WHERE run_id = $1 )",
    );
    expect(consumeQuery).toContain("(SELECT signal_seq FROM snapshot_run LIMIT 1) AS signal_seq");
    expect(consumeQuery).not.toContain("(SELECT signal_seq FROM owned LIMIT 1)");
  });

  it("rejects plain-text message keys, plural PII aliases, and prefixed multi-segment compound PII suffixes while preserving safe IDs", () => {
    // Safe identifier & metadata forms MUST continue to pass both validation entrypoints.
    for (const safe of [
      { textId: "txt_1", textIds: ["txt_1", "txt_2"], textTemplateId: "tpl_1", textHash: "abc" },
      { hasText: true, hasTextNull: null, context: "campaign_send", workflowContext: "ctx_1" },
      {
        emailIds: ["em_1", "em_2"],
        customerEmailIds: ["em_3"],
        emailHashes: ["h1"],
        emailHmacs: ["m1"],
        phoneIds: ["ph_1"],
        phoneNumberIds: ["pn_1"],
        addressIds: ["addr_1"],
        billingAddressIds: ["addr_2"],
        cardIds: ["card_1"],
        apiKeyIds: ["key_1"],
      },
      { hasEmails: true, emailsCount: 4, hasAddresses: false },
      { dateOfBirthId: "dob_1", dateOfBirthVerified: true, customerDateOfBirthVerified: true },
    ]) {
      expect(() => assertIdsOnlyPayload(safe)).not.toThrow();
      expect(() => snapshotAndValidateIdsOnlyPayload(safe)).not.toThrow();
    }

    // Thread 4: plain-text message body keys (bare, prefixed, plural, concatenated, non-boolean flag) MUST fail.
    for (const badText of [
      { text: "Hi Ada, ada@example.com" },
      { messageText: "private message" },
      { message_text: "private message" },
      { messagetext: "private message" },
      { plainText: "private message" },
      { plaintext: "private message" },
      { bodyText: "private message" },
      { emailText: "private message" },
      { replyText: "private message" },
      { texts: ["private message"] },
      { messageTexts: ["private message"] },
      { bodies: ["private body"] },
      { hasText: "Hi Ada" },
      { textVerified: "Hi Ada" },
    ]) {
      expect(() => assertIdsOnlyPayload(badText)).toThrow(ForbiddenPayloadError);
      expect(() => snapshotAndValidateIdsOnlyPayload(badText)).toThrow(ForbiddenPayloadError);
    }

    // Thread 5: plural PII aliases (bare, prefixed, concatenated, non-boolean flag) MUST fail.
    for (const badPlural of [
      { emails: ["ada@example.com"] },
      { customerEmails: ["ada@example.com"] },
      { recipient_emails: ["ada@example.com"] },
      { emailAddresses: ["ada@example.com"] },
      { email_addresses: ["ada@example.com"] },
      { emailaddresses: ["ada@example.com"] },
      { customerEmailAddresses: ["ada@example.com"] },
      { customeremailaddresses: ["ada@example.com"] },
      { phoneNumbers: ["+15550100100"] },
      { phone_numbers: ["+15550100100"] },
      { phonenumbers: ["+15550100100"] },
      { billingPhoneNumbers: ["+15550100100"] },
      { phones: ["+15550100100"] },
      { customerPhones: ["+15550100100"] },
      { addresses: ["100 Congress Ave"] },
      { billingAddresses: ["100 Congress Ave"] },
      { shipping_addresses: ["200 Market St"] },
      { shippingaddresses: ["200 Market St"] },
      { ipAddresses: ["198.51.100.1"] },
      { cardNumbers: ["4111111111111111"] },
      { hasEmails: ["ada@example.com"] },
    ]) {
      expect(() => assertIdsOnlyPayload(badPlural)).toThrow(ForbiddenPayloadError);
      expect(() => snapshotAndValidateIdsOnlyPayload(badPlural)).toThrow(ForbiddenPayloadError);
    }

    // Thread 6: complete multi-segment compound suffixes (3+ segments with prefixes) MUST fail.
    for (const badCompound of [
      { dateOfBirth: "1990-01-02" },
      { customerDateOfBirth: "1990-01-02" },
      { billing_date_of_birth: "1990-01-02" },
      { primaryCustomerDateOfBirth: "1990-01-02" },
      { customerdateofbirth: "1990-01-02" },
      { customerDatesOfBirth: ["1990-01-02"] },
      { customerSocialSecurityNumber: "123-45-6789" },
      { billing_social_security_number: "123-45-6789" },
      { customerSocialSecurity: "123-45-6789" },
      { customerDateOfBirthVerified: "1990-01-02" },
      { emailAddressVerified: "ada@example.com" },
    ]) {
      expect(() => assertIdsOnlyPayload(badCompound)).toThrow(ForbiddenPayloadError);
      expect(() => snapshotAndValidateIdsOnlyPayload(badCompound)).toThrow(ForbiddenPayloadError);
    }
  });
});

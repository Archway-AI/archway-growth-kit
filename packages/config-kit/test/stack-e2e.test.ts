import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { CLI_EXIT_CODES } from "../src/cli.ts";
import {
  buildConfigEnvelope,
  canonicalJsonStringify,
  sha256Hex,
  type ConfigEnvelope,
  type JsonObject,
} from "../src/envelope.ts";
import { runStackCli } from "../src/stack-cli.ts";
import type { StackApplyReport, StackDiffReport, StackExportReport } from "../src/stack.ts";

const EXAMPLE_BRAND_DIR = fileURLToPath(new URL("../../../examples/brand-stack", import.meta.url));

const activeServers: Server[] = [];
const tempDirs: string[] = [];

function createTempDir(prefix = "config-kit-stack-e2e-"): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

async function listen(server: Server): Promise<string> {
  activeServers.push(server);
  await new Promise<void>((resolvePromise) => {
    server.listen(0, "127.0.0.1", () => resolvePromise());
  });
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("Failed to bind loopback server");
  return `http://127.0.0.1:${addr.port}`;
}

async function readBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk);
  }
  return Buffer.concat(chunks);
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): void {
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(JSON.stringify(body));
}

afterEach(async () => {
  while (activeServers.length > 0) {
    const srv = activeServers.pop();
    if (srv) {
      await new Promise<void>((resolvePromise) => srv.close(() => resolvePromise()));
    }
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

interface MockAppState {
  envelope: ConfigEnvelope<JsonObject>;
  applyCalls: number;
  receipts: Map<string, { readonly status: number; readonly body: unknown }>;
  injectConflictOnce: boolean;
  rejectValidate: boolean;
}

function makeInitialState(schema: string, resources: JsonObject): MockAppState {
  return {
    envelope: buildConfigEnvelope({ schema, resources }),
    applyCalls: 0,
    receipts: new Map(),
    injectConflictOnce: false,
    rejectValidate: false,
  };
}

function computeSimpleDiff(
  current: ConfigEnvelope<JsonObject>,
  desired: ConfigEnvelope<JsonObject>,
  prefixPlanHash: boolean,
  revisionMode: "cfg" | "sha256",
) {
  const baseRevision =
    revisionMode === "cfg"
      ? `cfg_${current.content_sha256.slice(0, 16)}`
      : `sha256:${current.content_sha256}`;
  const curKeys = new Set(Object.keys(current.resources));
  const desKeys = new Set(Object.keys(desired.resources));
  const all = [...new Set([...curKeys, ...desKeys])].toSorted();
  const ops: Array<{ resource: string; key: string; action: "create" | "update" | "unchanged" }> =
    [];
  let create = 0;
  let update = 0;
  let unchanged = 0;
  for (const k of all) {
    if (!curKeys.has(k)) {
      create += 1;
      ops.push({ resource: k, key: k, action: "create" });
    } else if (!desKeys.has(k)) {
      unchanged += 1;
      ops.push({ resource: k, key: k, action: "unchanged" });
    } else if (
      canonicalJsonStringify(current.resources[k]!) ===
      canonicalJsonStringify(desired.resources[k]!)
    ) {
      unchanged += 1;
      ops.push({ resource: k, key: k, action: "unchanged" });
    } else {
      update += 1;
      ops.push({ resource: k, key: k, action: "update" });
    }
  }
  const rawHash = sha256Hex(
    canonicalJsonStringify({ baseRevision, desired: desired.content_sha256, ops }),
  );
  return {
    baseRevision,
    ops,
    create,
    update,
    delete: 0,
    unchanged,
    hasChanges: create + update > 0,
    planHash: prefixPlanHash ? `sha256:${rawHash}` : rawHash,
  };
}

describe("7-app Northwind Goods multi-wire-dialect end-to-end brand stack proof", () => {
  it("runs validate, drift, dry-run, live apply, zero-drift check, round-trip export, and fail-stop recovery across all 7 real Estate dialects", async () => {
    const stackDir = createTempDir();
    cpSync(EXAMPLE_BRAND_DIR, stackDir, { recursive: true });
    const stackPath = join(stackDir, "archway.stack.json");

    const connectSecretRaw = randomBytes(32).toString("base64");
    const connectSecretBuf = Buffer.from(connectSecretRaw, "base64");
    const connectTenantId = "11111111-1111-4111-8111-111111111111";
    const connectProfile = "northwind-staging";
    const connectOrgId = "org_northwind";
    const connectActorId = "user_operator_1";
    const seenConnectNonces = new Set<string>();

    const reviewsHmacSecret = "reviews-s2s-test-hmac-secret-32-bytes-minimum";
    const reviewsTenantId = "22222222-2222-4222-8222-222222222222";
    const reviewsActorId = "usr_reviews_lead";

    const connectionsWorkspace = "northwind-ws";
    const connectionsToken = "connections-bearer-test-token-value";
    const subscriptionsToken = "subscriptions-bearer-test-token-value";
    const campaignsWorkspaceId = "33333333-3333-4333-8333-333333333333";
    const campaignsToken = "campaigns-bearer-test-token-value";

    const states = {
      connect: makeInitialState("archway.connect.config.v1", { servers: [], profiles: [] }),
      pixel: makeInitialState("archway.pixel.config.v1", {
        cmp: { enabled: false },
        pixel: { debug: false },
      }),
      connections: makeInitialState("archway.connections.config.v1", {
        sources: [],
        destinations: [],
      }),
      subscriptions: makeInitialState("archway.subscriptions.config.v1", {
        storePolicy: { chargeHourLocal: 6 },
      }),
      campaigns: makeInitialState("archway.campaigns.config.v1", {
        tenantKey: "northwind-goods:old",
      }),
      reviews: makeInitialState("archway.reviews.config.v1", {
        publish_policy: { decision_sla_hours: 72 },
      }),
    };

    const applyOrderObserved: string[] = [];

    // 1. Connect RPC server (/api/admin/connect/config, HMAC-v1 + nonce replay + camelCase + raw 64-hex plan_hash)
    const connectUrl = await listen(
      createServer(async (req, res) => {
        const rawBody = await readBody(req);
        const ts = req.headers["x-connect-admin-timestamp"];
        const nonce = req.headers["x-connect-admin-nonce"];
        const sig = req.headers["x-connect-admin-signature"];
        const tenant = req.headers["x-connect-tenant-id"];
        const profile = req.headers["x-connect-profile-id"];
        const org = req.headers["x-connect-org-id"];
        const actor = req.headers["x-connect-actor-id"];
        if (
          typeof ts !== "string" ||
          typeof nonce !== "string" ||
          typeof sig !== "string" ||
          tenant !== connectTenantId ||
          profile !== connectProfile ||
          org !== connectOrgId ||
          actor !== connectActorId
        ) {
          return sendJson(res, 401, { error: "unauthorized" });
        }
        if (seenConnectNonces.has(nonce)) {
          return sendJson(res, 401, { error: "replayed_nonce" });
        }
        seenConnectNonces.add(nonce);

        const signingString = [
          "v1",
          (req.method ?? "GET").toUpperCase(),
          req.url ?? "/",
          ts,
          nonce,
          tenant,
          profile,
          org,
          actor,
          createHash("sha256").update(rawBody).digest("hex"),
        ].join("\n");
        const expectedSig = `v1=${createHmac("sha256", connectSecretBuf).update(signingString, "utf8").digest("hex")}`;
        if (!timingSafeEqual(Buffer.from(expectedSig), Buffer.from(sig))) {
          return sendJson(res, 401, { error: "bad_signature" });
        }

        const st = states.connect;
        const curRev = `cfg_${st.envelope.content_sha256.slice(0, 16)}`;
        if (req.method === "GET") {
          return sendJson(
            res,
            200,
            {
              ok: true,
              revision: curRev,
              config: st.envelope,
              exported_at: new Date().toISOString(),
            },
            { etag: `"${curRev}"` },
          );
        }
        const body = JSON.parse(rawBody.toString("utf8")) as Record<string, unknown>;
        if (body.action === "validate") {
          return sendJson(res, 200, { ok: true, valid: true, errors: [], warnings: [] });
        }
        const desired = buildConfigEnvelope<JsonObject>({
          schema: "archway.connect.config.v1",
          resources: (body.config as ConfigEnvelope<JsonObject>).resources,
        });
        const diff = computeSimpleDiff(st.envelope, desired, false, "cfg");
        if (body.action === "diff") {
          return sendJson(res, 200, {
            ok: true,
            plan: {
              schema: "archway.connect.config.v1",
              schema_version: "1",
              base_revision: diff.baseRevision,
              plan_hash: diff.planHash,
              has_changes: diff.hasChanges,
              summary: {
                creates: diff.create,
                updates: diff.update,
                deletes: diff.delete,
                unchanged: diff.unchanged,
                unmanaged: 0,
              },
              risk: { level: diff.hasChanges ? "medium" : "none", destructive: false, reasons: [] },
              operations: diff.ops.map((o) => ({
                resource_type: o.resource,
                key: o.key,
                action: o.action,
              })),
              warnings: [],
            },
          });
        }
        if (body.action === "apply") {
          // Strict camelCase enforcement
          if (
            typeof body.idempotencyKey !== "string" ||
            typeof body.expectedRevision !== "string" ||
            typeof body.planHash !== "string"
          ) {
            return sendJson(res, 400, {
              code: "APPLY_PRECONDITION_REQUIRED",
              error: "missing camelCase preconditions",
            });
          }
          const prior = st.receipts.get(body.idempotencyKey);
          if (prior) {
            return sendJson(res, prior.status, {
              ...(prior.body as Record<string, unknown>),
              idempotent_replay: true,
            });
          }
          if (body.expectedRevision !== diff.baseRevision) {
            return sendJson(res, 409, { code: "REVISION_CONFLICT", error: "revision conflict" });
          }
          if (body.planHash !== diff.planHash) {
            return sendJson(res, 409, { code: "PLAN_HASH_CONFLICT", error: "plan hash conflict" });
          }
          const prev = st.envelope;
          st.envelope = desired;
          st.applyCalls += 1;
          applyOrderObserved.push("connect");
          const afterRev = `cfg_${desired.content_sha256.slice(0, 16)}`;
          const receipt = {
            ok: true,
            applied: true,
            dry_run: false,
            idempotent_replay: false,
            before_revision: diff.baseRevision,
            after_revision: afterRev,
            rollback_snapshot: prev,
            effective_config: desired,
          };
          st.receipts.set(body.idempotencyKey, { status: 200, body: receipt });
          return sendJson(res, 200, receipt);
        }
        return sendJson(res, 400, { error: "unknown_action" });
      }),
    );

    // 2. Pixel server (no auth, unquoted ETag, `changes`, `current_revision`, `previous_revision`/`revision`)
    const pixelUrl = await listen(
      createServer(async (req, res) => {
        const rawBody = await readBody(req);
        const st = states.pixel;
        const curRev = `sha256:${st.envelope.content_sha256}`;
        if (req.method === "GET" && req.url === "/v1/config/export") {
          return sendJson(
            res,
            200,
            { revision: curRev, content_sha256: st.envelope.content_sha256, config: st.envelope },
            { etag: curRev },
          );
        }
        const body = JSON.parse(rawBody.toString("utf8")) as Record<string, unknown>;
        if (req.url === "/v1/config/validate") {
          return sendJson(res, 200, { valid: true, issues: [], warnings: [] });
        }
        const desired = buildConfigEnvelope<JsonObject>({
          schema: "archway.pixel.config.v1",
          resources: (body.config as ConfigEnvelope<JsonObject>).resources,
        });
        const diff = computeSimpleDiff(st.envelope, desired, true, "sha256");
        if (req.url === "/v1/config/diff") {
          return sendJson(res, 200, {
            schema: "archway.pixel.config.v1",
            current_revision: diff.baseRevision,
            desired_revision: `sha256:${desired.content_sha256}`,
            plan_hash: diff.planHash,
            prune: Boolean(body.prune),
            has_changes: diff.hasChanges,
            summary: {
              create: diff.create,
              update: diff.update,
              delete: diff.delete,
              unchanged: diff.unchanged,
            },
            risk: { level: "low", reasons: [] },
            changes: diff.ops,
          });
        }
        if (req.url === "/v1/config/apply") {
          const idem = req.headers["idempotency-key"];
          if (typeof idem === "string" && st.receipts.has(idem)) {
            const prior = st.receipts.get(idem)!;
            return sendJson(res, prior.status, {
              ...(prior.body as Record<string, unknown>),
              idempotent_replay: true,
            });
          }
          const prev = st.envelope;
          st.envelope = desired;
          st.applyCalls += 1;
          applyOrderObserved.push("pixel");
          const afterRev = `sha256:${desired.content_sha256}`;
          const receipt = {
            schema: "archway.pixel.config.v1",
            dry_run: false,
            applied: true,
            previous_revision: diff.baseRevision,
            revision: afterRev,
            config: desired,
            rollback_snapshot: prev,
            idempotent_replay: false,
          };
          if (typeof idem === "string") st.receipts.set(idem, { status: 200, body: receipt });
          return sendJson(res, 200, receipt, { etag: afterRev });
        }
        return sendJson(res, 404, { error: "not_found" });
      }),
    );

    // 3. Connections server (Bearer + X-Archway-Workspace, `current_revision` + `changes` + `ok: true`)
    const connectionsUrl = await listen(
      createServer(async (req, res) => {
        if (
          req.headers.authorization !== `Bearer ${connectionsToken}` ||
          req.headers["x-archway-workspace"] !== connectionsWorkspace
        ) {
          return sendJson(res, 401, { error: "unauthorized" });
        }
        const rawBody = await readBody(req);
        const st = states.connections;
        const curRev = `sha256:${st.envelope.content_sha256}`;
        if (req.method === "GET" && req.url === "/v1/config/export") {
          return sendJson(
            res,
            200,
            {
              schema: "archway.connections.config.v1",
              schema_version: "1",
              revision: curRev,
              content_sha256: st.envelope.content_sha256,
              config: st.envelope,
              cdp_enabled: false,
            },
            { etag: `"${curRev}"` },
          );
        }
        const body = JSON.parse(rawBody.toString("utf8")) as Record<string, unknown>;
        if (req.url === "/v1/config/validate") {
          return sendJson(res, 200, { valid: true, issues: [], warnings: [] });
        }
        const desired = buildConfigEnvelope<JsonObject>({
          schema: "archway.connections.config.v1",
          resources: (body.config as ConfigEnvelope<JsonObject>).resources,
        });
        const diff = computeSimpleDiff(st.envelope, desired, true, "sha256");
        if (req.url === "/v1/config/diff") {
          return sendJson(res, 200, {
            ok: true,
            schema: "archway.connections.config.v1",
            current_revision: diff.baseRevision,
            plan_hash: diff.planHash,
            has_changes: diff.hasChanges,
            summary: {
              create: diff.create,
              update: diff.update,
              delete: diff.delete,
              unchanged: diff.unchanged,
            },
            risk: { level: "low", reasons: [] },
            changes: diff.ops,
          });
        }
        if (req.url === "/v1/config/apply") {
          const idem = req.headers["idempotency-key"];
          if (typeof idem === "string" && st.receipts.has(idem)) {
            const prior = st.receipts.get(idem)!;
            return sendJson(res, prior.status, {
              ...(prior.body as Record<string, unknown>),
              idempotent_replay: true,
            });
          }
          const prev = st.envelope;
          st.envelope = desired;
          st.applyCalls += 1;
          applyOrderObserved.push("connections");
          const afterRev = `sha256:${desired.content_sha256}`;
          const receipt = {
            ok: true,
            applied: true,
            dry_run: false,
            idempotent_replay: false,
            previous_revision: diff.baseRevision,
            revision: afterRev,
            rollback_snapshot: prev,
            config: desired,
          };
          if (typeof idem === "string") st.receipts.set(idem, { status: 200, body: receipt });
          return sendJson(res, 200, receipt);
        }
        return sendJson(res, 404, { error: "not_found" });
      }),
    );

    // 4. Subscriptions server (Bearer, FLAT export, string risk, plural summary, raw 64-hex plan_hash, 412 conflict, X-Idempotent-Replayed header)
    const subscriptionsUrl = await listen(
      createServer(async (req, res) => {
        if (req.headers.authorization !== `Bearer ${subscriptionsToken}`) {
          return sendJson(res, 401, { error: "unauthorized" });
        }
        const rawBody = await readBody(req);
        const st = states.subscriptions;
        const curRev = `cfg_${st.envelope.content_sha256.slice(0, 16)}`;
        if (req.method === "GET" && req.url === "/v1/config/export") {
          return sendJson(
            res,
            200,
            {
              schema: st.envelope.schema,
              schema_version: st.envelope.schema_version,
              revision: curRev,
              content_sha256: st.envelope.content_sha256,
              exported_at: new Date().toISOString(),
              resources: st.envelope.resources,
              host_links: [],
            },
            { etag: `"${curRev}"` },
          );
        }
        const body = JSON.parse(rawBody.toString("utf8")) as Record<string, unknown>;
        if (req.url === "/v1/config/validate") {
          return sendJson(res, 200, { valid: true, errors: [], warnings: [] });
        }
        const desired = buildConfigEnvelope<JsonObject>({
          schema: "archway.subscriptions.config.v1",
          resources: (body.config as ConfigEnvelope<JsonObject>).resources,
        });
        const diff = computeSimpleDiff(st.envelope, desired, false, "cfg");
        if (req.url === "/v1/config/diff") {
          return sendJson(res, 200, {
            schema: "archway.subscriptions.config.v1",
            schema_version: "1",
            base_revision: diff.baseRevision,
            plan_hash: diff.planHash,
            has_changes: diff.hasChanges,
            risk: diff.hasChanges ? "medium" : "none",
            summary: {
              creates: diff.create,
              updates: diff.update,
              deletes: diff.delete,
              unchanged: diff.unchanged,
            },
            operations: diff.ops,
            warnings: [],
          });
        }
        if (req.url === "/v1/config/apply") {
          if (st.injectConflictOnce) {
            st.injectConflictOnce = false;
            return sendJson(res, 412, {
              code: "CONFIG_REVISION_MISMATCH",
              message: "Simulated concurrent modification on subscriptions.",
            });
          }
          const idem = req.headers["idempotency-key"];
          if (typeof idem === "string" && st.receipts.has(idem)) {
            const prior = st.receipts.get(idem)!;
            return sendJson(res, prior.status, prior.body, { "x-idempotent-replayed": "true" });
          }
          const prev = st.envelope;
          st.envelope = desired;
          st.applyCalls += 1;
          applyOrderObserved.push("subscriptions");
          const afterRev = `cfg_${desired.content_sha256.slice(0, 16)}`;
          const receipt = {
            applied: true,
            dry_run: false,
            prune: false,
            plan_hash: diff.planHash,
            before_revision: diff.baseRevision,
            after_revision: afterRev,
            rollback_snapshot: prev,
          };
          if (typeof idem === "string") st.receipts.set(idem, { status: 200, body: receipt });
          return sendJson(res, 200, receipt, { etag: `"${afterRev}"` });
        }
        return sendJson(res, 404, { error: "not_found" });
      }),
    );

    // 5. Campaigns server (Bearer + X-Archway-Workspace-Id, 422 validate, nested { ok, plan } and { ok, receipt })
    const campaignsUrl = await listen(
      createServer(async (req, res) => {
        if (
          req.headers.authorization !== `Bearer ${campaignsToken}` ||
          req.headers["x-archway-workspace-id"] !== campaignsWorkspaceId
        ) {
          return sendJson(res, 401, { error: "unauthorized" });
        }
        const rawBody = await readBody(req);
        const st = states.campaigns;
        const curRev = `cfg_${st.envelope.content_sha256.slice(0, 16)}`;
        if (req.method === "GET" && req.url === "/v1/config/export") {
          return sendJson(
            res,
            200,
            {
              ok: true,
              revision: curRev,
              config: st.envelope,
              exported_at: new Date().toISOString(),
            },
            { etag: `"${curRev}"` },
          );
        }
        const body = JSON.parse(rawBody.toString("utf8")) as Record<string, unknown>;
        if (req.url === "/v1/config/validate") {
          if (st.rejectValidate) {
            return sendJson(res, 422, {
              ok: false,
              valid: false,
              errors: [
                {
                  code: "DOMAIN_INVALID",
                  path: "resources.senderDomains",
                  message: "Invalid sender domain",
                },
              ],
              issues: [
                {
                  code: "DOMAIN_INVALID",
                  path: "resources.senderDomains",
                  message: "Invalid sender domain",
                },
              ],
              warnings: [],
            });
          }
          return sendJson(res, 200, {
            ok: true,
            valid: true,
            errors: [],
            issues: [],
            warnings: [],
          });
        }
        const desired = buildConfigEnvelope<JsonObject>({
          schema: "archway.campaigns.config.v1",
          resources: (body.config as ConfigEnvelope<JsonObject>).resources,
        });
        const diff = computeSimpleDiff(st.envelope, desired, true, "cfg");
        if (req.url === "/v1/config/diff") {
          return sendJson(res, 200, {
            ok: true,
            plan: {
              schema: "archway.campaigns.config.v1",
              base_revision: diff.baseRevision,
              plan_hash: diff.planHash,
              has_changes: diff.hasChanges,
              summary: {
                create: diff.create,
                update: diff.update,
                delete: diff.delete,
                unchanged: diff.unchanged,
              },
              risk: { level: "low", destructive: false, reasons: [] },
              operations: diff.ops,
              warnings: [],
            },
          });
        }
        if (req.url === "/v1/config/apply") {
          const idem = req.headers["idempotency-key"];
          if (typeof idem === "string" && st.receipts.has(idem)) {
            const prior = st.receipts.get(idem)!;
            return sendJson(res, prior.status, {
              ok: true,
              receipt: {
                ...(prior.body as { receipt: Record<string, unknown> }).receipt,
                idempotent_replay: true,
              },
            });
          }
          const prev = st.envelope;
          st.envelope = desired;
          st.applyCalls += 1;
          applyOrderObserved.push("campaigns");
          const afterRev = `cfg_${desired.content_sha256.slice(0, 16)}`;
          const payload = {
            ok: true,
            receipt: {
              applied: true,
              dry_run: false,
              idempotent_replay: false,
              before_revision: diff.baseRevision,
              after_revision: afterRev,
              rollback_snapshot: prev,
            },
          };
          if (typeof idem === "string") st.receipts.set(idem, { status: 200, body: payload });
          return sendJson(res, 200, payload);
        }
        return sendJson(res, 404, { error: "not_found" });
      }),
    );

    // 6. Reviews server (S2S HMAC mutually exclusive with Authorization)
    const reviewsUrl = await listen(
      createServer(async (req, res) => {
        if (req.headers.authorization !== undefined) {
          return sendJson(res, 401, { error: "auth_headers_mutually_exclusive" });
        }
        const rawBody = await readBody(req);
        const sig = req.headers["x-archway-admin-signature"];
        const ts = req.headers["x-archway-timestamp"];
        const tenant = req.headers["x-archway-tenant"];
        const actor = req.headers["x-archway-actor"];
        const actorKind = req.headers["x-archway-actor-kind"] ?? "person";
        const role = req.headers["x-archway-role"];
        if (
          typeof sig !== "string" ||
          typeof ts !== "string" ||
          tenant !== reviewsTenantId ||
          actor !== reviewsActorId ||
          actorKind !== "person" ||
          role !== "lead"
        ) {
          return sendJson(res, 401, { error: "unauthorized" });
        }
        const canonical = [
          ts,
          (req.method ?? "GET").toUpperCase(),
          req.url ?? "/",
          tenant,
          actor,
          actorKind,
          role,
          createHash("sha256").update(rawBody).digest("hex"),
        ].join("\n");
        const expected = `v1=${createHmac("sha256", reviewsHmacSecret).update(canonical, "utf8").digest("hex")}`;
        if (!timingSafeEqual(Buffer.from(expected), Buffer.from(sig))) {
          return sendJson(res, 401, { error: "bad_hmac" });
        }

        const st = states.reviews;
        const curRev = `cfg_${st.envelope.content_sha256.slice(0, 16)}`;
        if (req.method === "GET" && req.url === "/v1/config/export") {
          return sendJson(
            res,
            200,
            { revision: curRev, content_sha256: st.envelope.content_sha256, config: st.envelope },
            { etag: `"${curRev}"` },
          );
        }
        const body = JSON.parse(rawBody.toString("utf8")) as Record<string, unknown>;
        if (req.url === "/v1/config/validate") {
          return sendJson(res, 200, { valid: true, issues: [], warnings: [] });
        }
        const desired = buildConfigEnvelope<JsonObject>({
          schema: "archway.reviews.config.v1",
          resources: (body.config as ConfigEnvelope<JsonObject>).resources,
        });
        const diff = computeSimpleDiff(st.envelope, desired, true, "cfg");
        if (req.url === "/v1/config/diff") {
          return sendJson(res, 200, {
            schema: "archway.reviews.config.v1",
            base_revision: diff.baseRevision,
            plan_hash: diff.planHash,
            has_changes: diff.hasChanges,
            summary: {
              create: diff.create,
              update: diff.update,
              delete: diff.delete,
              unchanged: diff.unchanged,
            },
            risk: { level: "low", reasons: [] },
            operations: diff.ops,
          });
        }
        if (req.url === "/v1/config/apply") {
          const idem = req.headers["idempotency-key"];
          if (typeof idem === "string" && st.receipts.has(idem)) {
            const prior = st.receipts.get(idem)!;
            return sendJson(res, prior.status, {
              ...(prior.body as Record<string, unknown>),
              idempotent_replay: true,
            });
          }
          const prev = st.envelope;
          st.envelope = desired;
          st.applyCalls += 1;
          applyOrderObserved.push("reviews");
          const afterRev = `cfg_${desired.content_sha256.slice(0, 16)}`;
          const receipt = {
            applied: true,
            dry_run: false,
            idempotent_replay: false,
            revision: afterRev,
            before_revision: diff.baseRevision,
            after_revision: afterRev,
            rollback_snapshot: prev,
            config: desired,
          };
          if (typeof idem === "string") st.receipts.set(idem, { status: 200, body: receipt });
          return sendJson(res, 200, receipt);
        }
        return sendJson(res, 404, { error: "not_found" });
      }),
    );

    const env: Record<string, string> = {
      NORTHWIND_CONNECT_URL: connectUrl,
      NORTHWIND_CONNECT_ADMIN_SECRET: connectSecretRaw,
      NORTHWIND_CONNECT_TENANT_ID: connectTenantId,
      NORTHWIND_CONNECT_PROFILE: connectProfile,
      NORTHWIND_CONNECT_ORG_ID: connectOrgId,
      NORTHWIND_CONNECT_ACTOR_ID: connectActorId,
      NORTHWIND_PIXEL_URL: pixelUrl,
      NORTHWIND_CONNECTIONS_URL: connectionsUrl,
      NORTHWIND_CONNECTIONS_WORKSPACE: connectionsWorkspace,
      NORTHWIND_CONNECTIONS_ADMIN_KEY: connectionsToken,
      NORTHWIND_SUBSCRIPTIONS_URL: subscriptionsUrl,
      NORTHWIND_SUBSCRIPTIONS_API_KEY: subscriptionsToken,
      NORTHWIND_CAMPAIGNS_URL: campaignsUrl,
      NORTHWIND_CAMPAIGNS_WORKSPACE_ID: campaignsWorkspaceId,
      NORTHWIND_CAMPAIGNS_ADMIN_KEY: campaignsToken,
      NORTHWIND_REVIEWS_URL: reviewsUrl,
      NORTHWIND_REVIEWS_HMAC_SECRET: reviewsHmacSecret,
      NORTHWIND_REVIEWS_TENANT_ID: reviewsTenantId,
      NORTHWIND_REVIEWS_ACTOR_ID: reviewsActorId,
    };

    // Step 1: Remote validate across all 7 apps (passing) + 422 failure handling
    const valOk = await runStackCli(
      ["validate", stackPath, "--env", "staging", "--remote", "--allow-loopback", "--json"],
      { env },
    );
    expect(valOk.exitCode).toBe(CLI_EXIT_CODES.OK);

    states.campaigns.rejectValidate = true;
    const valFail = await runStackCli(
      ["validate", stackPath, "--env", "staging", "--remote", "--allow-loopback", "--json"],
      { env },
    );
    expect(valFail.exitCode).toBe(CLI_EXIT_CODES.ERROR);
    states.campaigns.rejectValidate = false;

    // Step 2: Drift detects changes across all 7 apps (exit 2) and yields deterministic stack_plan_hash
    const drift1 = await runStackCli(
      ["drift", stackPath, "--env", "staging", "--allow-loopback", "--json"],
      { env },
    );
    expect(drift1.exitCode).toBe(CLI_EXIT_CODES.DRIFT);
    const diffReport1 = JSON.parse(drift1.stdout) as StackDiffReport;
    expect(diffReport1.ok).toBe(true);
    expect(diffReport1.has_changes).toBe(true);
    expect(diffReport1.stack_plan_hash).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(diffReport1.apps).toHaveLength(7);
    expect(diffReport1.apps.every((a) => a.ok && a.has_changes)).toBe(true);

    // Step 3: Default apply is dry-run with zero mutations
    const dryApply = await runStackCli(
      ["apply", stackPath, "--env", "staging", "--allow-loopback", "--json"],
      { env },
    );
    expect(dryApply.exitCode).toBe(CLI_EXIT_CODES.OK);
    expect(applyOrderObserved).toEqual([]);

    // Step 4: Safety gates reject missing mutation env or stale stack plan hash
    const missingEnvGate = await runStackCli(
      [
        "apply",
        stackPath,
        "--env",
        "staging",
        "--confirm",
        "--stack-plan-hash",
        diffReport1.stack_plan_hash!,
        "--idempotency-key",
        "deploy-nw-001",
        "--allow-loopback",
        "--json",
      ],
      { env },
    );
    expect(missingEnvGate.exitCode).toBe(CLI_EXIT_CODES.ERROR);

    const staleHash = await runStackCli(
      [
        "apply",
        stackPath,
        "--env",
        "staging",
        "--confirm",
        "--stack-plan-hash",
        `sha256:${"0".repeat(64)}`,
        "--idempotency-key",
        "deploy-nw-001",
        "--allow-loopback",
        "--json",
      ],
      { env: { ...env, ARCHWAY_STACK_ALLOW_MUTATIONS: "1" } },
    );
    expect(staleHash.exitCode).toBe(CLI_EXIT_CODES.CONFLICT);
    expect(applyOrderObserved).toEqual([]);

    // Step 5: Live apply succeeds across all 7 apps in declared apply_order
    const liveEnv = { ...env, ARCHWAY_STACK_ALLOW_MUTATIONS: "1" };
    const liveApply = await runStackCli(
      [
        "apply",
        stackPath,
        "--env",
        "staging",
        "--confirm",
        "--stack-plan-hash",
        diffReport1.stack_plan_hash!,
        "--idempotency-key",
        "deploy-nw-001",
        "--allow-loopback",
        "--json",
      ],
      { env: liveEnv },
    );
    expect(liveApply.exitCode).toBe(CLI_EXIT_CODES.OK);
    const applyReport = JSON.parse(liveApply.stdout) as StackApplyReport;
    expect(applyReport.ok).toBe(true);
    expect(applyReport.applied).toBe(true);
    expect(applyReport.applied_apps).toEqual([
      "connect",
      "pixel",
      "connections",
      "subscriptions",
      "campaigns",
      "reviews",
      "content",
    ]);
    expect(applyOrderObserved).toEqual([
      "connect",
      "pixel",
      "connections",
      "subscriptions",
      "campaigns",
      "reviews",
    ]);
    expect(Object.keys(applyReport.rollback_snapshots)).toHaveLength(7);

    // Step 6: Second-pass drift returns exit 0 (zero drift across all 7 apps!)
    const drift2 = await runStackCli(
      ["drift", stackPath, "--env", "staging", "--allow-loopback", "--json"],
      { env },
    );
    expect(drift2.exitCode).toBe(CLI_EXIT_CODES.OK);
    const diffReport2 = JSON.parse(drift2.stdout) as StackDiffReport;
    expect(diffReport2.has_changes).toBe(false);
    expect(diffReport2.apps.every((a) => !a.has_changes)).toBe(true);

    // Step 7: Export writes canonical configs matching every desired staging SHA-256
    const exportDir = createTempDir("config-kit-stack-export-");
    const exportRes = await runStackCli(
      [
        "export",
        stackPath,
        "--env",
        "staging",
        "--out-dir",
        exportDir,
        "--allow-loopback",
        "--json",
      ],
      { env },
    );
    expect(exportRes.exitCode).toBe(CLI_EXIT_CODES.OK);
    const exportReport = JSON.parse(exportRes.stdout) as StackExportReport;
    expect(exportReport.ok).toBe(true);
    for (let i = 0; i < diffReport1.apps.length; i += 1) {
      expect(exportReport.apps[i]?.content_sha256).toBe(
        diffReport1.apps[i]?.desired_content_sha256,
      );
      expect(exportReport.apps[i]?.written_path).toBeTruthy();
    }

    // Step 8: Fail-stop partial apply + safe recovery when app #4 (subscriptions) returns HTTP 412
    const editStagingOverlay = (rel: string, mutate: (obj: Record<string, unknown>) => void) => {
      const full = join(stackDir, rel);
      const parsed = JSON.parse(readFileSync(full, "utf8")) as Record<string, unknown>;
      mutate(parsed);
      writeFileSync(full, `${JSON.stringify(parsed, null, 2)}\n`, "utf8");
    };
    editStagingOverlay("pixel/overlays/staging.json", (o) => {
      ((o.resources as Record<string, unknown>).pixel as Record<string, unknown>).batchSize = 40;
    });
    editStagingOverlay("subscriptions/overlays/staging.json", (o) => {
      (
        (o.resources as Record<string, unknown>).storePolicy as Record<string, unknown>
      ).chargeHourLocal = 11;
    });
    editStagingOverlay("campaigns/overlays/staging.json", (o) => {
      (
        (o.resources as Record<string, unknown>).testSendSettings as Record<string, unknown>
      ).maxPerHour = 25;
    });

    const partialDiff = await runStackCli(
      ["diff", stackPath, "--env", "staging", "--allow-loopback", "--json"],
      { env },
    );
    expect(partialDiff.exitCode).toBe(CLI_EXIT_CODES.DRIFT);
    const partialDiffReport = JSON.parse(partialDiff.stdout) as StackDiffReport;

    states.subscriptions.injectConflictOnce = true;
    const partialApply = await runStackCli(
      [
        "apply",
        stackPath,
        "--env",
        "staging",
        "--confirm",
        "--stack-plan-hash",
        partialDiffReport.stack_plan_hash!,
        "--idempotency-key",
        "deploy-nw-002",
        "--allow-loopback",
        "--json",
      ],
      { env: liveEnv },
    );
    expect(partialApply.exitCode).toBe(CLI_EXIT_CODES.PARTIAL_SUCCESS);
    const partialReport = JSON.parse(partialApply.stdout) as StackApplyReport;
    expect(partialReport.ok).toBe(false);
    expect(partialReport.applied_apps).toEqual(["pixel"]);
    expect(partialReport.failed_app).toBe("subscriptions");
    expect(partialReport.skipped_apps).toEqual(["campaigns", "reviews", "content"]);
    expect(partialReport.rollback_snapshots).toHaveProperty("pixel");

    // Re-plan and recover cleanly with the same root idempotency key: pixel stays unchanged, remaining apply cleanly
    const recoveryDiff = await runStackCli(
      ["diff", stackPath, "--env", "staging", "--allow-loopback", "--json"],
      { env },
    );
    expect(recoveryDiff.exitCode).toBe(CLI_EXIT_CODES.DRIFT);
    const recoveryDiffReport = JSON.parse(recoveryDiff.stdout) as StackDiffReport;

    const pixelAppliesBeforeRecovery = states.pixel.applyCalls;
    const recoveryApply = await runStackCli(
      [
        "apply",
        stackPath,
        "--env",
        "staging",
        "--confirm",
        "--stack-plan-hash",
        recoveryDiffReport.stack_plan_hash!,
        "--idempotency-key",
        "deploy-nw-002",
        "--allow-loopback",
        "--json",
      ],
      { env: liveEnv },
    );
    expect(recoveryApply.exitCode).toBe(CLI_EXIT_CODES.OK);
    const recoveryReport = JSON.parse(recoveryApply.stdout) as StackApplyReport;
    expect(recoveryReport.applied_apps).toEqual(["subscriptions", "campaigns"]);
    expect(recoveryReport.unchanged_apps).toContain("pixel");
    expect(states.pixel.applyCalls).toBe(pixelAppliesBeforeRecovery);

    // Final drift check across all 7 apps -> exit 0!
    const finalDrift = await runStackCli(
      ["drift", stackPath, "--env", "staging", "--allow-loopback", "--json"],
      { env },
    );
    expect(finalDrift.exitCode).toBe(CLI_EXIT_CODES.OK);
  });
});

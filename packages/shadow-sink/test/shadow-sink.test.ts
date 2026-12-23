import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  MemoryShadowSinkStore,
  PostgresShadowSinkStore,
  SHADOW_SINK_CLI_VERSION,
  SHADOW_SINK_MIGRATION_SQL,
  createShadowSinkServer,
  escapeHtml,
  resolveShadowSinkCliConfig,
  runShadowSinkCli,
  scrubShadowSinkHeaders,
  type QueryExecutor,
  type ShadowSinkEvent,
  type ShadowSinkServer,
} from "../src/index.ts";

const PKG_ROOT = resolve(import.meta.dirname, "..");

function makeTestEvent(id: string): ShadowSinkEvent {
  return {
    id,
    receivedAt: "2026-12-23T00:00:00.000Z",
    app: "campaigns",
    store: null,
    channel: "event",
    provider: "events",
    topic: "t",
    recipient: null,
    subject: null,
    idempotencyKey: null,
    method: "POST",
    path: "/events",
    headers: {},
    payload: {},
  };
}

describe("@archwayai/shadow-sink", () => {
  const activeServers: ShadowSinkServer[] = [];

  afterEach(async () => {
    while (activeServers.length > 0) {
      const srv = activeServers.pop();
      await srv?.close();
    }
  });

  async function startServer(
    opts?: Parameters<typeof createShadowSinkServer>[0],
  ): Promise<{ readonly sink: ShadowSinkServer; readonly url: string }> {
    const sink = createShadowSinkServer(opts);
    activeServers.push(sink);
    const bound = await sink.listen(0, "127.0.0.1");
    return { sink, url: bound.url };
  }

  it("declares zero runtime dependencies and keeps SQL migration file synced with SHADOW_SINK_MIGRATION_SQL", () => {
    const pkg = JSON.parse(readFileSync(resolve(PKG_ROOT, "package.json"), "utf8")) as {
      dependencies?: Record<string, string>;
      license?: string;
    };
    expect(pkg.dependencies).toBeUndefined();
    expect(pkg.license).toBe("Apache-2.0");

    const diskSql = readFileSync(resolve(PKG_ROOT, "sql/0001_shadow_sink_events.sql"), "utf8");
    expect(diskSql.trim()).toBe(SHADOW_SINK_MIGRATION_SQL.trim());
  });

  it("serves /health and /ready and captures all drop-in provider endpoints with realistic receipts", async () => {
    const callbacks: ShadowSinkEvent[] = [];
    const { url } = await startServer({
      feedbackCallback: (event) => {
        callbacks.push(event);
      },
    });

    // Health & readiness
    const health = await fetch(`${url}/health`);
    expect(health.status).toBe(200);
    expect(await health.json()).toEqual({
      ok: true,
      service: "archway-shadow-sink",
      mode: "shadow",
      liveActions: false,
    });

    const ready = await fetch(`${url}/ready`);
    expect(ready.status).toBe(200);
    expect(await ready.json()).toEqual({ ok: true, ready: true, mode: "shadow" });

    // Resend single email
    const resendRes = await fetch(`${url}/resend/emails`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer re_super_secret_should_be_scrubbed",
        "idempotency-key": "idem-mail-1",
        "x-archway-app": "campaigns",
        "x-archway-store": "acme.myshopify.com",
      },
      body: JSON.stringify({
        from: "Acme <news@acme.example>",
        to: ["buyer@example.com"],
        subject: "Shadow Hello",
        html: "<p>Hello</p>",
        text: "Hello",
      }),
    });
    expect(resendRes.status).toBe(200);
    const resendBody = (await resendRes.json()) as { id: string };
    expect(resendBody.id).toMatch(/^shdw_mail_/);

    // Resend batch emails
    const batchRes = await fetch(`${url}/resend/emails/batch`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-archway-app": "reviews" },
      body: JSON.stringify([
        { from: "a@acme.example", to: "one@example.com", subject: "Review 1" },
        { from: "a@acme.example", to: "two@example.com", subject: "Review 2" },
      ]),
    });
    expect(batchRes.status).toBe(200);
    const batchBody = (await batchRes.json()) as { data: Array<{ id: string }> };
    expect(batchBody.data).toHaveLength(2);
    expect(batchBody.data[0]?.id).toMatch(/^shdw_mail_/);
    expect(batchBody.data[1]?.id).toMatch(/^shdw_mail_/);

    // AWS SES v2 & /ses
    const sesV2Res = await fetch(`${url}/ses/v2/email/outbound-emails`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-archway-app": "campaigns" },
      body: JSON.stringify({
        FromEmailAddress: "news@acme.example",
        Destination: { ToAddresses: ["ses-buyer@example.com"] },
        Content: {
          Simple: {
            Subject: { Data: "SES v2 Subject" },
            Body: { Text: { Data: "Plain" }, Html: { Data: "<p>Html</p>" } },
          },
        },
      }),
    });
    expect(sesV2Res.status).toBe(200);
    const sesV2Body = (await sesV2Res.json()) as { MessageId: string };
    expect(sesV2Body.MessageId).toMatch(/^shdw_ses_/);

    const sesFallbackRes = await fetch(`${url}/ses`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "Destination.ToAddresses.member.1=ses-v1%40example.com&Message.Subject.Data=SESv1",
    });
    expect(sesFallbackRes.status).toBe(200);
    expect(((await sesFallbackRes.json()) as { MessageId: string }).MessageId).toMatch(
      /^shdw_ses_/,
    );

    // Twilio SMS (form-urlencoded) & WhatsApp (JSON)
    const smsRes = await fetch(`${url}/twilio/2010-04-01/Accounts/AC_TEST_123/Messages.json`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        authorization: "Basic dGVzdDpzZWNyZXQ=",
        "x-archway-app": "helpdesk",
      },
      body: "To=%2B15551234567&From=%2B15550001111&Body=Order+shipped",
    });
    expect(smsRes.status).toBe(201);
    const smsBody = (await smsRes.json()) as { sid: string; status: string };
    expect(smsBody.sid).toMatch(/^SM_shdw_/);
    expect(smsBody.status).toBe("queued");

    const waRes = await fetch(`${url}/twilio/2010-04-01/Accounts/AC_TEST_123/Messages.json`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-archway-app": "helpdesk" },
      body: JSON.stringify({
        To: "whatsapp:+15559876543",
        From: "whatsapp:+15550001111",
        Body: "WhatsApp update",
      }),
    });
    expect(waRes.status).toBe(201);
    expect(((await waRes.json()) as { sid: string }).sid).toMatch(/^SM_shdw_/);

    // Meta social reply
    const metaRes = await fetch(`${url}/meta/v21.0/page_99/messages`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-archway-app": "helpdesk" },
      body: JSON.stringify({
        recipient: { id: "psid_77" },
        message: { text: "Thanks for reaching out!" },
      }),
    });
    expect(metaRes.status).toBe(200);
    const metaBody = (await metaRes.json()) as { message_id: string };
    expect(metaBody.message_id).toMatch(/^shdw_meta_/);

    // Shopify GraphQL mutation capture
    const gqlRes = await fetch(`${url}/shopify-mutation`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        shop: "acme.myshopify.com",
        app: "subscriptions",
        operationName: "ProductUpdate",
        query: "mutation ProductUpdate { productUpdate { product { id } } }",
        variables: { id: "gid://shopify/Product/1" },
      }),
    });
    expect(gqlRes.status).toBe(200);
    const gqlBody = (await gqlRes.json()) as {
      data: Record<string, unknown>;
      extensions: { shadowSink: boolean; receiptId: string };
    };
    expect(gqlBody.data).toEqual({});
    expect(gqlBody.extensions.shadowSink).toBe(true);
    expect(gqlBody.extensions.receiptId).toMatch(/^shdw_gql_/);

    // Arbitrary webhook & generic events (scrubbing auth headers, preserving Idempotency-Key)
    const whRes = await fetch(`${url}/webhook/print/book.dispatch`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "idempotency-key": "print-job-42",
        authorization: "Bearer must-strip",
        "x-api-key": "must-strip-too",
        "x-archway-store": "acme.myshopify.com",
      },
      body: JSON.stringify({ orderId: "ord_42", copies: 2 }),
    });
    expect(whRes.status).toBe(200);
    const whBody = (await whRes.json()) as {
      ok: boolean;
      shadow: boolean;
      receiptId: string;
      simulated: { status: string; app: string; topic: string };
    };
    expect(whBody).toMatchObject({
      ok: true,
      shadow: true,
      simulated: { status: "accepted", app: "print", topic: "book.dispatch" },
    });
    expect(whBody.receiptId).toMatch(/^shdw_evt_/);

    const evtRes = await fetch(`${url}/events`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ app: "flows", topic: "flow.triggered", store: "beta.myshopify.com" }),
    });
    expect(evtRes.status).toBe(200);
    expect(((await evtRes.json()) as { receiptId: string }).receiptId).toMatch(/^shdw_evt_/);

    // Callback received all 11 events
    expect(callbacks).toHaveLength(11);

    // Verify header scrubbing & Idempotency-Key preservation on stored webhook event
    const fetchedWh = await fetch(`${url}/v1/events/${whBody.receiptId}`);
    expect(fetchedWh.status).toBe(200);
    const fetchedWhJson = (await fetchedWh.json()) as { event: ShadowSinkEvent };
    expect(fetchedWhJson.event.idempotencyKey).toBe("print-job-42");
    expect(fetchedWhJson.event.headers["idempotency-key"]).toBe("print-job-42");
    expect(fetchedWhJson.event.headers["authorization"]).toBeUndefined();
    expect(fetchedWhJson.event.headers["x-api-key"]).toBeUndefined();

    // Filtering via /v1/events
    const byApp = (await (await fetch(`${url}/v1/events?app=helpdesk`)).json()) as {
      events: ShadowSinkEvent[];
      count: number;
    };
    expect(byApp.count).toBe(3);
    expect(byApp.events.map((e) => e.channel).toSorted()).toEqual(["sms", "social", "whatsapp"]);

    const byStore = (await (
      await fetch(`${url}/v1/events?store=acme.myshopify.com&channel=shopify_mutation`)
    ).json()) as { events: ShadowSinkEvent[]; count: number };
    expect(byStore.count).toBe(1);
    expect(byStore.events[0]?.topic).toBe("ProductUpdate");

    const byRecipient = (await (
      await fetch(`${url}/v1/events?recipient=BUYER@EXAMPLE.COM&limit=5`)
    ).json()) as { events: ShadowSinkEvent[]; count: number };
    expect(byRecipient.count).toBe(1);
    expect(byRecipient.events[0]?.id).toBe(resendBody.id);

    // Stats via /v1/stats
    const stats = (await (await fetch(`${url}/v1/stats`)).json()) as {
      total: number;
      byApp: Record<string, number>;
      byChannel: Record<string, number>;
      byStore: Record<string, number>;
    };
    expect(stats.total).toBe(11);
    expect(stats.byApp["campaigns"]).toBe(2);
    expect(stats.byApp["helpdesk"]).toBe(3);
    expect(stats.byChannel["email"]).toBe(5);
    expect(stats.byChannel["shopify_mutation"]).toBe(1);
    expect(stats.byStore["acme.myshopify.com"]).toBe(3);
  });

  it("enforces timing-safe authToken on admin/query endpoints while allowing drop-in capture", async () => {
    const token = "shadow-admin-secret-token-xyz";
    const { url } = await startServer({ authToken: token });

    // Capture still works with third-party SDK Authorization header (which gets scrubbed!)
    const cap = await fetch(`${url}/resend/emails`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer re_dummy_sdk_key",
      },
      body: JSON.stringify({ to: "a@example.com", subject: "Captured" }),
    });
    expect(cap.status).toBe(200);
    const { id } = (await cap.json()) as { id: string };

    // Unauthenticated & wrong-token requests to admin/query endpoints fail closed with 401
    for (const path of ["/", "/v1/events", `/v1/events/${id}`, "/v1/stats"]) {
      expect((await fetch(`${url}${path}`)).status).toBe(401);
      expect(
        (
          await fetch(`${url}${path}`, {
            headers: { authorization: "Bearer wrong-token" },
          })
        ).status,
      ).toBe(401);
    }

    // Valid Bearer or X-Shadow-Sink-Token succeeds
    const okBearer = await fetch(`${url}/v1/events`, {
      headers: { authorization: `Bearer ${token}` },
    });
    expect(okBearer.status).toBe(200);
    expect(((await okBearer.json()) as { count: number }).count).toBe(1);

    const okHeader = await fetch(`${url}/v1/stats`, {
      headers: { "x-shadow-sink-token": token },
    });
    expect(okHeader.status).toBe(200);
    expect(((await okHeader.json()) as { total: number }).total).toBe(1);
  });

  it("renders strictly HTML-escaped Shadow Outbox Inspector UI immune to XSS", async () => {
    const { url } = await startServer();
    const xssPayload = '<script>alert("xss")</script><img src=x onerror=alert(1)>';

    await fetch(`${url}/resend/emails`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-archway-app": `app-${xssPayload}`,
        "x-archway-store": `store-${xssPayload}`,
      },
      body: JSON.stringify({
        to: `victim+${xssPayload}@example.com`,
        subject: `Subject ${xssPayload}`,
        html: `<b>Hello</b>${xssPayload}`,
        text: `Plain ${xssPayload}`,
      }),
    });

    const res = await fetch(`${url}/?app=${encodeURIComponent(`app-${xssPayload}`)}`);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/html");
    expect(res.headers.get("content-security-policy")).toContain("default-src 'none'");
    expect(res.headers.get("x-frame-options")).toBe("DENY");

    const html = await res.text();
    expect(html).toContain("SHADOW SOAK — ZERO LIVE ACTIONS");
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain(escapeHtml(xssPayload));
  });

  it("scrubs sensitive headers while preserving Idempotency-Key", () => {
    const scrubbed = scrubShadowSinkHeaders({
      authorization: "Bearer top-secret",
      "proxy-authorization": "Basic abc",
      cookie: "sid=secret",
      "x-api-key": "k_123",
      "x-shopify-access-token": "shpat_redacted",
      "x-custom-secret": "nope",
      "idempotency-key": "idem_keep_me",
      "x-idempotency-key": "idem_keep_me_2",
      "content-type": "application/json",
      "x-archway-app": "campaigns",
    });
    expect(scrubbed).toEqual({
      "idempotency-key": "idem_keep_me",
      "x-idempotency-key": "idem_keep_me_2",
      "content-type": "application/json",
      "x-archway-app": "campaigns",
    });
  });

  it("evicts oldest events in MemoryShadowSinkStore when maxEvents is reached", async () => {
    const store = new MemoryShadowSinkStore({ maxEvents: 2 });
    await store.append(makeTestEvent("e1"));
    await store.append(makeTestEvent("e2"));
    await store.append(makeTestEvent("e3"));
    expect(await store.getById("e1")).toBeNull();
    expect((await store.list()).map((e) => e.id)).toEqual(["e3", "e2"]);
  });

  it("supports PostgresShadowSinkStore against a minimal injectable QueryExecutor", async () => {
    const calls: Array<{ readonly text: string; readonly params?: readonly unknown[] }> = [];
    const rows = new Map<string, Record<string, unknown>>();

    const fakeSql: QueryExecutor = {
      async query<Row extends Record<string, unknown>>(
        text: string,
        params?: readonly unknown[],
      ): Promise<{ readonly rows: readonly Row[] }> {
        calls.push({ text, ...(params ? { params } : {}) });
        if (text.includes("CREATE TABLE IF NOT EXISTS")) {
          return { rows: [] };
        }
        if (text.startsWith("INSERT INTO")) {
          const row: Record<string, unknown> = {
            id: params?.[0],
            received_at: params?.[1],
            app: params?.[2],
            store: params?.[3],
            channel: params?.[4],
            provider: params?.[5],
            topic: params?.[6],
            recipient: params?.[7],
            subject: params?.[8],
            idempotency_key: params?.[9],
            method: params?.[10],
            path: params?.[11],
            headers_json: JSON.parse(String(params?.[12] ?? "{}")),
            payload_json: JSON.parse(String(params?.[13] ?? "null")),
          };
          rows.set(String(row["id"]), row);
          return { rows: [row as Row] };
        }
        if (text.includes("WHERE id = $1")) {
          const hit = rows.get(String(params?.[0]));
          return { rows: hit ? [hit as Row] : [] };
        }
        if (text.includes("COUNT(*)::bigint AS total")) {
          return { rows: [{ total: String(rows.size) } as unknown as Row] };
        }
        if (text.includes("GROUP BY app")) {
          return { rows: [{ bucket: "campaigns", count: "1" } as unknown as Row] };
        }
        if (text.includes("GROUP BY channel")) {
          return { rows: [{ bucket: "email", count: "1" } as unknown as Row] };
        }
        if (text.includes("GROUP BY store")) {
          return { rows: [{ bucket: "acme.myshopify.com", count: "1" } as unknown as Row] };
        }
        return { rows: [...rows.values()] as Row[] };
      },
    };

    const pgStore = new PostgresShadowSinkStore({ sql: fakeSql });
    await pgStore.migrate();
    const saved = await pgStore.append({
      id: "shdw_mail_pg1",
      receivedAt: "2026-12-23T12:00:00.000Z",
      app: "campaigns",
      store: "acme.myshopify.com",
      channel: "email",
      provider: "resend",
      topic: "email.send",
      recipient: "buyer@example.com",
      subject: "Hello PG",
      idempotencyKey: "k1",
      method: "POST",
      path: "/resend/emails",
      headers: { "idempotency-key": "k1" },
      payload: { subject: "Hello PG" },
    });
    expect(saved.id).toBe("shdw_mail_pg1");
    expect((await pgStore.getById("shdw_mail_pg1"))?.subject).toBe("Hello PG");
    expect(
      (await pgStore.list({ app: "campaigns", store: "acme.myshopify.com", limit: 10 })).length,
    ).toBe(1);
    const listQuery = calls.find((c) => c.text.includes("ORDER BY received_at DESC"));
    expect(listQuery?.text).toContain("app = $1");
    expect(listQuery?.text).toContain("store = $2");
    expect(listQuery?.params).toEqual(["campaigns", "acme.myshopify.com", 10]);

    const stats = await pgStore.stats();
    expect(stats).toEqual({
      total: 1,
      byApp: { campaigns: 1 },
      byChannel: { email: 1 },
      byStore: { "acme.myshopify.com": 1 },
    });
  });

  it("handles CLI --version --json, env parsing, and ephemeral startup banner without leaking secrets", async () => {
    const outChunks: string[] = [];
    const verRes = await runShadowSinkCli(["--version", "--json"], {
      stdout: { write: (chunk) => outChunks.push(chunk) },
    });
    expect(verRes.exitCode).toBe(0);
    expect(JSON.parse(outChunks.join(""))).toEqual({
      schema_version: "1",
      version: SHADOW_SINK_CLI_VERSION,
      name: "@archwayai/shadow-sink",
    });

    const cfg = resolveShadowSinkCliConfig({
      SHADOW_SINK_PORT: "4299",
      SHADOW_SINK_HOST: "0.0.0.0",
      SHADOW_SINK_AUTH_TOKEN: "top-secret-tok",
    });
    expect(cfg).toEqual({
      port: 4299,
      host: "0.0.0.0",
      authToken: "top-secret-tok",
    });
    expect(() => resolveShadowSinkCliConfig({ SHADOW_SINK_PORT: "99999" })).toThrow(
      /SHADOW_SINK_PORT/,
    );

    const startOut: string[] = [];
    const started = await runShadowSinkCli([], {
      env: {
        SHADOW_SINK_PORT: "0",
        SHADOW_SINK_HOST: "127.0.0.1",
        SHADOW_SINK_AUTH_TOKEN: "must-never-appear-in-banner",
      },
      stdout: { write: (chunk) => startOut.push(chunk) },
    });
    try {
      expect(started.exitCode).toBe(0);
      expect(started.url).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
      const banner = startOut.join("");
      expect(banner).toContain("SHADOW SOAK — ZERO LIVE ACTIONS");
      expect(banner).toContain("auth:  enabled");
      expect(banner).not.toContain("must-never-appear-in-banner");
    } finally {
      await started.close?.();
    }
  });
});

import { afterEach, describe, expect, it } from "vitest";
import {
  InMemorySuppressionStore,
  InMemoryTenantDeliverabilityStore,
  UnifiedSenderService,
  WebhookSinkMailProvider,
  deriveWorkspaceEmailHmac,
  deriveWorkspaceHmacKey,
  mintUnsubscribeToken,
  type MailProvider,
} from "../src/index.ts";
import { createShadowSinkServer, type ShadowSinkServer } from "../../shadow-sink/src/index.ts";

describe("WebhookSinkMailProvider", () => {
  const activeServers: ShadowSinkServer[] = [];
  const secret = "workspace-hmac-secret-at-least-32-chars";
  const ws = "11111111-1111-4111-8111-111111111111";

  afterEach(async () => {
    while (activeServers.length > 0) {
      const srv = activeServers.pop();
      await srv?.close();
    }
  });

  async function startSink(authToken?: string) {
    const sink = createShadowSinkServer(authToken ? { authToken } : {});
    activeServers.push(sink);
    const bound = await sink.listen(0, "127.0.0.1");
    return { sink, url: bound.url };
  }

  it("forwards single and batched emails to a live ephemeral shadow sink with Idempotency-Key and zero in-memory retention", async () => {
    const { sink, url } = await startSink("sink-admin-token");
    const provider: MailProvider = new WebhookSinkMailProvider({
      sinkUrl: url,
      app: "campaigns",
      store: "acme.myshopify.com",
      authToken: "sink-admin-token",
    });

    // Works safely in NODE_ENV=production and retains nothing in memory.
    expect("sent" in provider).toBe(false);

    const suppressions = new InMemorySuppressionStore();
    const deliverability = new InMemoryTenantDeliverabilityStore();
    deliverability.seed(ws, {
      status: "active",
      physicalPostalAddress: "100 Congress Ave, Austin TX",
    });

    const sender = new UnifiedSenderService({
      hmacSecret: secret,
      suppressions,
      deliverability,
      marketingProvider: provider,
      transactionalProvider: provider,
      defaultUnsubscribeBaseUrl: "https://unsub.acme.example",
    });

    const wsKey = deriveWorkspaceHmacKey(secret, ws);
    const token = mintUnsubscribeToken(
      { workspaceId: ws, emailHmac: deriveWorkspaceEmailHmac(secret, ws, "buyer@example.com") },
      wsKey,
    );

    const single = await sender.send({
      idempotencyKey: "camp:shadow:1",
      workspaceId: ws,
      tenantKey: "shopify:acme",
      stream: "marketing",
      toEmail: "buyer@example.com",
      fromName: "Acme",
      fromEmail: "news@acme.example",
      replyTo: "support@acme.example",
      subject: "Shadow Soak Campaign",
      html: "<p>Hello shadow</p>",
      text: "Hello shadow",
      unsubscribeToken: token,
      hasMarketingConsent: true,
      metadata: { sourceApp: "campaigns", campaignId: "cmp_shadow" },
    });

    expect(single.ok).toBe(true);
    expect(single.status).toBe("sent");
    expect(single.providerMessageId).toMatch(/^shdw_mail_/);

    const capturedSingle = await sink.store.getById(single.providerMessageId!);
    expect(capturedSingle).not.toBeNull();
    expect(capturedSingle?.app).toBe("campaigns");
    expect(capturedSingle?.store).toBe("acme.myshopify.com");
    expect(capturedSingle?.recipient).toBe("buyer@example.com");
    expect(capturedSingle?.subject).toBe("Shadow Soak Campaign");
    expect(capturedSingle?.idempotencyKey).toBe(`${ws}:camp:shadow:1`);
    expect(capturedSingle?.headers["idempotency-key"]).toBe(`${ws}:camp:shadow:1`);
    expect(capturedSingle?.headers["authorization"]).toBeUndefined();

    // Batch send via /resend/emails/batch
    const batchResults = await sender.sendBatch([
      {
        idempotencyKey: "tx:shadow:1",
        workspaceId: ws,
        tenantKey: "shopify:acme",
        stream: "transactional",
        toEmail: "one@example.com",
        fromName: "Acme",
        fromEmail: "orders@acme.example",
        subject: "Receipt 1",
        html: "<p>1</p>",
        text: "1",
        metadata: { sourceApp: "campaigns" },
      },
      {
        idempotencyKey: "tx:shadow:2",
        workspaceId: ws,
        tenantKey: "shopify:acme",
        stream: "transactional",
        toEmail: "two@example.com",
        fromName: "Acme",
        fromEmail: "orders@acme.example",
        subject: "Receipt 2",
        html: "<p>2</p>",
        text: "2",
        metadata: { sourceApp: "campaigns" },
      },
    ]);

    expect(batchResults).toHaveLength(2);
    expect(batchResults[0]?.ok && batchResults[0].result.providerMessageId).toMatch(/^shdw_mail_/);
    expect(batchResults[1]?.ok && batchResults[1].result.providerMessageId).toMatch(/^shdw_mail_/);

    const stats = await sink.store.stats();
    expect(stats.total).toBe(3);
    expect(stats.byApp["campaigns"]).toBe(3);
  });

  it("supports webhook endpoint mode (/webhook/:app/email) and fails cleanly on non-2xx responses", async () => {
    const { sink, url } = await startSink();
    const webhookProvider = new WebhookSinkMailProvider({
      sinkUrl: `${url}/`,
      app: "helpdesk",
      store: "beta.myshopify.com",
      endpoint: "webhook",
    });

    const sent = await webhookProvider.sendRaw({
      workspaceId: ws,
      tenantKey: "shopify:beta",
      toEmail: "customer@example.com",
      fromName: "Support",
      fromEmail: "help@beta.example",
      subject: "Ticket #42",
      html: "<p>We are on it</p>",
      text: "We are on it",
      headers: { "X-Ticket": "42" },
      idempotencyKey: "cx:42",
    });
    expect(sent.providerMessageId).toMatch(/^shdw_evt_/);
    const saved = await sink.store.getById(sent.providerMessageId);
    expect(saved?.path).toBe("/webhook/helpdesk/email");
    expect(saved?.channel).toBe("email");
    expect(saved?.app).toBe("helpdesk");
    expect(saved?.store).toBe("beta.myshopify.com");

    const failingProvider = new WebhookSinkMailProvider({
      sinkUrl: url,
      app: "helpdesk",
      fetch: async () => new Response(JSON.stringify({ error: "boom" }), { status: 503 }),
    });
    await expect(
      failingProvider.sendRaw({
        workspaceId: ws,
        tenantKey: "shopify:beta",
        toEmail: "customer@example.com",
        fromName: "Support",
        fromEmail: "help@beta.example",
        subject: "Fail",
        html: "<p>x</p>",
        text: "x",
        headers: {},
        idempotencyKey: "cx:fail",
      }),
    ).rejects.toThrow(/HTTP 503/);
  });

  it("validates constructor options", () => {
    expect(
      () => new WebhookSinkMailProvider({ sinkUrl: "ftp://bad.example", app: "campaigns" }),
    ).toThrow(/http or https/);
    expect(
      () => new WebhookSinkMailProvider({ sinkUrl: "http://127.0.0.1:4190", app: "  " }),
    ).toThrow(/non-empty app/);
  });
});

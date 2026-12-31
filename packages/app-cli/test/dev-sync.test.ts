import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runAppDevSync, scaffoldStarterApp } from "../src/index.ts";

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  return JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
}

describe("archway-app dev Shadow sync", () => {
  const orgId = "11111111-1111-4111-8111-111111111111";
  let isShadowStore = true;
  let installedApp: { id: string; handle: string; manifestSha256: string } | null = null;
  const estateCalls: Array<{ host: string; action: string; appSlug: string; planHash?: string }> =
    [];

  let mockServer: ReturnType<typeof createServer>;
  let mockBaseUrl = "";

  beforeAll(async () => {
    mockServer = createServer(async (req: IncomingMessage, res: ServerResponse) => {
      const url = req.url ?? "/";
      const json = (status: number, body: unknown) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(body));
      };

      if (req.method === "GET" && url === `/admin/v1/orgs/${orgId}/shop`) {
        return json(200, {
          shop: {
            orgId,
            name: isShadowStore ? "Fieldwork Goods (Shadow)" : "Fieldwork Goods Live",
            isShadow: isShadowStore,
          },
        });
      }

      if (req.method === "GET" && url === `/admin/v1/orgs/${orgId}/apps`) {
        return json(200, { apps: installedApp ? [installedApp] : [] });
      }

      if (req.method === "POST" && url === `/admin/v1/orgs/${orgId}/apps/inspect-source`) {
        const body = await readJson(req);
        // Actually fetch the local artifact server's archway-app.json to verify loopback serving works!
        const upstream = await fetch(String(body.source));
        if (!upstream.ok) return json(502, { error: "Failed to fetch local manifest" });
        const manifest = (await upstream.json()) as { slug: string };
        return json(200, {
          plan: { installable: true, blockers: [] },
          diffHash: "a".repeat(64),
          manifest,
        });
      }

      if (req.method === "POST" && url === `/admin/v1/orgs/${orgId}/apps/install-source`) {
        const body = await readJson(req);
        const upstream = await fetch(String(body.source));
        const manifest = (await upstream.json()) as { slug: string };
        installedApp = {
          id: "22222222-2222-4222-8222-222222222222",
          handle: manifest.slug,
          manifestSha256: String(body.expectedManifestSha256 ?? ""),
        };
        return json(201, { app: installedApp });
      }

      if (
        req.method === "POST" &&
        installedApp &&
        url === `/admin/v1/orgs/${orgId}/apps/${installedApp.id}/upgrade-source`
      ) {
        const body = await readJson(req);
        installedApp.manifestSha256 = String(body.expectedManifestSha256 ?? "");
        return json(200, { app: installedApp });
      }

      // Estate host extension endpoints (/convert/v1/extensions/*, /campaigns/v1/extensions/*, /subscriptions/v1/extensions/*)
      const extMatch =
        /^\/(convert|campaigns|subscriptions)\/v1\/extensions\/(inspect|apply)$/.exec(url);
      if (req.method === "POST" && extMatch) {
        const host = extMatch[1]!;
        const action = extMatch[2]!;
        const body = await readJson(req);
        const planHash = "b".repeat(64);
        estateCalls.push({
          host,
          action,
          appSlug: String(body.appSlug),
          ...(typeof body.expectedPlanHash === "string" ? { planHash: body.expectedPlanHash } : {}),
        });
        if (action === "inspect") {
          return json(200, {
            ok: true,
            schema: "archway.extension.v1",
            host,
            appSlug: body.appSlug,
            installable: true,
            blockers: [],
            planHash,
          });
        }
        return json(200, {
          ok: true,
          schema: "archway.extension.v1",
          host,
          appSlug: body.appSlug,
          planHash,
          applied: { added: [`${host}:demo`], updated: [], removed: [] },
        });
      }

      return json(404, { error: `Unhandled ${req.method} ${url}` });
    });

    await new Promise<void>((resolveReady) => mockServer.listen(0, "127.0.0.1", resolveReady));
    const addr = mockServer.address() as AddressInfo;
    mockBaseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolveClose) => mockServer.close(() => resolveClose()));
  });

  it("blocks non-Shadow stores when allowLoopback is false", async () => {
    const dir = mkdtempSync(join(tmpdir(), "archway-dev-fence-"));
    try {
      scaffoldStarterApp(dir, { template: "webhook", slug: "northwind-sync" });
      isShadowStore = false;
      await expect(
        runAppDevSync({
          appDir: dir,
          commerceUrl: mockBaseUrl,
          orgId,
          commerceToken: "cmst_test",
          allowLoopback: false,
          once: true,
        }),
      ).rejects.toThrow(/non-Shadow/i);
    } finally {
      isShadowStore = true;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("installs on first Shadow sync, fans out to Estate hosts, and upgrades on subsequent edit", async () => {
    const dir = mkdtempSync(join(tmpdir(), "archway-dev-sync-"));
    try {
      installedApp = null;
      estateCalls.length = 0;
      scaffoldStarterApp(dir, { template: "webhook", slug: "northwind-sync" });

      const first = await runAppDevSync({
        appDir: dir,
        commerceUrl: mockBaseUrl,
        orgId,
        commerceToken: "cmst_test",
        estateTargets: {
          convert: { baseUrl: `${mockBaseUrl}/convert`, token: "cvt_test" },
          campaigns: { baseUrl: `${mockBaseUrl}/campaigns`, token: "cmp_test", workspaceId: orgId },
        },
        once: true,
      });

      expect(first.ok).toBe(true);
      expect(first.results.find((r) => r.host === "commerce")?.action).toBe("installed");
      expect(first.results.find((r) => r.host === "convert")?.action).toBe("applied");
      expect(first.results.find((r) => r.host === "campaigns")?.action).toBe("applied");
      expect(
        estateCalls.filter((c) => c.action === "apply").every((c) => c.planHash === "b".repeat(64)),
      ).toBe(true);

      // Edit manifest description & re-sync -> upgrades cleanly!
      const manifestPath = join(dir, "archway-app.json");
      const raw = JSON.parse(readFileSync(manifestPath, "utf8")) as { description: string };
      raw.description = "Updated during local Shadow dev sync.";
      writeFileSync(manifestPath, `${JSON.stringify(raw, null, 2)}\n`);

      const second = await runAppDevSync({
        appDir: dir,
        commerceUrl: mockBaseUrl,
        orgId,
        commerceToken: "cmst_test",
        once: true,
      });
      expect(second.ok).toBe(true);
      expect(second.results.find((r) => r.host === "commerce")?.action).toBe("upgraded");
      expect(second.manifestSha256).not.toBe(first.manifestSha256);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

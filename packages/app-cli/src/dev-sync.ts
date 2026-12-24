import { existsSync, readFileSync, statSync, watch } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { resolve, sep } from "node:path";
import {
  ARTIFACT_CAPS,
  sha256Hex,
  validateArchwayAppManifest,
  verifyLocalAppArtifacts,
  type ArchwayAppManifest,
  type GenericHostExtensionSpec,
} from "./manifest.ts";

export interface EstateShadowTarget {
  baseUrl: string;
  token: string;
  tenantId?: string;
  workspaceId?: string;
}

export interface DevSyncOptions {
  appDir: string;
  commerceUrl?: string;
  orgId?: string;
  commerceToken?: string;
  estateTargets?: {
    convert?: EstateShadowTarget;
    campaigns?: EstateShadowTarget;
    subscriptions?: EstateShadowTarget;
  };
  port?: number;
  allowLoopback?: boolean;
  allowNonShadow?: boolean;
  once?: boolean;
  debounceMs?: number;
  fetchImpl?: typeof fetch;
  onEvent?: (event: DevSyncEvent) => void;
  signal?: AbortSignal;
}

export interface DevSyncHostResult {
  host: "commerce" | "convert" | "campaigns" | "subscriptions";
  action: "installed" | "upgraded" | "applied" | "skipped" | "error";
  appId?: string;
  planHash?: string;
  diffSummary?: string[];
  error?: string;
}

export interface DevSyncReport {
  ok: boolean;
  appSlug: string;
  version: string;
  manifestSha256: string;
  localManifestUrl: string;
  results: DevSyncHostResult[];
}

export type DevSyncEvent =
  | { type: "listening"; url: string }
  | { type: "sync_start"; reason: string }
  | { type: "sync_complete"; report: DevSyncReport }
  | { type: "sync_error"; error: string };

interface LocalArtifactServer {
  baseUrl: string;
  manifestUrl: string;
  getManifestSnapshot: () => {
    manifest: ArchwayAppManifest;
    manifestJson: string;
    manifestSha256: string;
  };
  close: () => Promise<void>;
}

function isLoopbackUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    return (
      u.hostname === "127.0.0.1" ||
      u.hostname === "localhost" ||
      u.hostname === "[::1]" ||
      u.hostname === "::1"
    );
  } catch {
    return false;
  }
}

function safePathInDir(rootDir: string, rel: string): string | null {
  const clean = rel.replace(/^\/+/, "");
  if (!clean || clean.includes("..") || clean.includes("\\")) return null;
  const full = resolve(rootDir, clean);
  if (full !== rootDir && !full.startsWith(rootDir + sep)) return null;
  return full;
}

function buildFreshManifestSnapshot(
  appDir: string,
  allowLoopback: boolean,
): { manifest: ArchwayAppManifest; manifestJson: string; manifestSha256: string } {
  const manifestPath = resolve(appDir, "archway-app.json");
  if (!existsSync(manifestPath)) {
    throw new Error(`Missing archway-app.json in ${appDir}`);
  }
  const rawObj = JSON.parse(readFileSync(manifestPath, "utf8")) as Record<string, unknown>;
  const extObj = rawObj.extends as Record<string, unknown> | undefined;
  const commerceObj = extObj?.commerce as Record<string, unknown> | undefined;

  // Recompute live SHA-256 hashes for .wasm and pixel files in memory so Shadow dev sync
  // never stalls waiting for manual hash updates on every save.
  if (Array.isArray(commerceObj?.functions)) {
    for (const fn of commerceObj.functions) {
      if (
        fn &&
        typeof fn === "object" &&
        typeof (fn as Record<string, unknown>).wasm === "string"
      ) {
        const wasmRel = (fn as Record<string, unknown>).wasm as string;
        const full = safePathInDir(appDir, wasmRel);
        if (full && existsSync(full) && statSync(full).isFile()) {
          (fn as Record<string, unknown>).sha256 = sha256Hex(readFileSync(full));
        }
      }
    }
  }
  if (Array.isArray(commerceObj?.pixels)) {
    for (const px of commerceObj.pixels) {
      if (
        px &&
        typeof px === "object" &&
        typeof (px as Record<string, unknown>).source === "string"
      ) {
        const srcRel = (px as Record<string, unknown>).source as string;
        const full = safePathInDir(appDir, srcRel);
        if (full && existsSync(full) && statSync(full).isFile()) {
          (px as Record<string, unknown>).sha256 = sha256Hex(readFileSync(full));
        }
      }
    }
  }

  const validated = validateArchwayAppManifest(rawObj, { allowLoopback });
  if (!validated.ok) {
    const details = validated.issues.map((i) => `${i.path}: ${i.message}`).join("; ");
    throw new Error(`Invalid archway-app.json: ${details}`);
  }
  const artifactCheck = verifyLocalAppArtifacts(appDir, validated.value);
  if (!artifactCheck.ok) {
    const details = artifactCheck.issues.map((i) => `${i.path}: ${i.message}`).join("; ");
    throw new Error(`Artifact verification failed: ${details}`);
  }
  const manifestJson = `${JSON.stringify(rawObj, null, 2)}\n`;
  return {
    manifest: validated.value,
    manifestJson,
    manifestSha256: sha256Hex(manifestJson),
  };
}

async function startLocalArtifactServer(
  appDir: string,
  port: number,
  allowLoopback: boolean,
): Promise<LocalArtifactServer> {
  const root = resolve(appDir);
  const server: Server = createServer((req, res) => {
    const urlPath = (req.url ?? "/").split("?")[0] ?? "/";
    if (urlPath === "/archway-app.json") {
      try {
        const snap = buildFreshManifestSnapshot(root, allowLoopback);
        res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
        res.end(snap.manifestJson);
      } catch (err) {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: (err as Error).message }));
      }
      return;
    }
    const target = safePathInDir(root, decodeURIComponent(urlPath));
    if (!target || !existsSync(target) || !statSync(target).isFile()) {
      res.writeHead(404, { "content-type": "text/plain" });
      res.end("Not found");
      return;
    }
    const bytes = readFileSync(target);
    const contentType = target.endsWith(".wasm")
      ? "application/wasm"
      : target.endsWith(".json")
        ? "application/json; charset=utf-8"
        : "text/plain; charset=utf-8";
    res.writeHead(200, { "content-type": contentType });
    res.end(bytes);
  });

  await new Promise<void>((resolveReady, rejectReady) => {
    server.once("error", rejectReady);
    server.listen(port, "127.0.0.1", () => {
      server.off("error", rejectReady);
      resolveReady();
    });
  });

  const addr = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    manifestUrl: `${baseUrl}/archway-app.json`,
    getManifestSnapshot: () => buildFreshManifestSnapshot(root, allowLoopback),
    close: () =>
      new Promise<void>((resolveClose, rejectClose) => {
        server.close((err) => (err ? rejectClose(err) : resolveClose()));
      }),
  };
}

async function assertShadowSafetyFence(
  commerceUrl: string,
  orgId: string,
  token: string,
  opts: { allowLoopback: boolean; allowNonShadow: boolean; fetchImpl: typeof fetch },
): Promise<void> {
  if (opts.allowNonShadow) return;
  const cleanBase = commerceUrl.replace(/\/+$/, "");
  const res = await opts.fetchImpl(`${cleanBase}/admin/v1/orgs/${orgId}/shop`, {
    method: "GET",
    headers: { authorization: `Bearer ${token}`, accept: "application/json" },
  });
  if (res.ok) {
    const body = (await res.json()) as Record<string, unknown>;
    const shop = (body.shop as Record<string, unknown> | undefined) ?? body;
    const isShadow =
      shop.isShadow === true ||
      shop.is_shadow === true ||
      shop.shadow === true ||
      shop.environment === "shadow" ||
      (typeof shop.name === "string" && /\bshadow\b/i.test(shop.name));
    if (isShadow) return;
    if (opts.allowLoopback && isLoopbackUrl(cleanBase)) return;
    throw new Error(
      `Refusing to run dev sync against non-Shadow store "${String(shop.name ?? orgId)}" at ${cleanBase}. Target a Shadow store or pass --unsafe-allow-live.`,
    );
  }
  if (opts.allowLoopback && isLoopbackUrl(cleanBase)) return;
  throw new Error(
    `Shadow safety fence could not verify target store at ${cleanBase} (HTTP ${res.status}). Refusing dev sync.`,
  );
}

async function syncCommerceTarget(
  manifest: ArchwayAppManifest,
  manifestUrl: string,
  manifestSha256: string,
  commerceUrl: string,
  orgId: string,
  token: string,
  fetchImpl: typeof fetch,
): Promise<DevSyncHostResult> {
  if (!manifest.extends.commerce) {
    return { host: "commerce", action: "skipped" };
  }
  const cleanBase = commerceUrl.replace(/\/+$/, "");
  const headers = {
    authorization: `Bearer ${token}`,
    "content-type": "application/json",
    accept: "application/json",
  };

  // Find if app slug is already installed
  const listRes = await fetchImpl(`${cleanBase}/admin/v1/orgs/${orgId}/apps`, {
    method: "GET",
    headers,
  });
  if (!listRes.ok) {
    return {
      host: "commerce",
      action: "error",
      error: `Failed to list Commerce apps (HTTP ${listRes.status})`,
    };
  }
  const listJson = (await listRes.json()) as {
    apps?: Array<{ id: string; handle?: string; installation?: unknown }>;
  };
  const existing = (listJson.apps ?? []).find((a) => a.handle === manifest.slug);

  const inspectRes = await fetchImpl(`${cleanBase}/admin/v1/orgs/${orgId}/apps/inspect-source`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      source: manifestUrl,
      ...(existing ? { appId: existing.id } : {}),
    }),
  });
  const inspectBody = (await inspectRes.json()) as Record<string, unknown>;
  if (!inspectRes.ok) {
    return {
      host: "commerce",
      action: "error",
      error: `Commerce inspect failed (${inspectRes.status}): ${String(inspectBody.error ?? "unknown")}`,
    };
  }

  const plan = inspectBody.plan as { installable?: boolean; blockers?: string[] } | undefined;
  if (plan && plan.installable === false) {
    return {
      host: "commerce",
      action: "error",
      error: `Commerce blockers: ${(plan.blockers ?? []).join("; ")}`,
    };
  }

  if (!existing) {
    const installRes = await fetchImpl(`${cleanBase}/admin/v1/orgs/${orgId}/apps/install-source`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        source: manifestUrl,
        expectedManifestSha256: manifestSha256,
      }),
    });
    const installBody = (await installRes.json()) as Record<string, unknown>;
    if (!installRes.ok) {
      return {
        host: "commerce",
        action: "error",
        error: `Commerce install failed (${installRes.status}): ${String(installBody.error ?? "unknown")}`,
      };
    }
    const app = installBody.app as { id?: string } | undefined;
    return {
      host: "commerce",
      action: "installed",
      ...(app?.id ? { appId: app.id } : {}),
    };
  }

  const diffHash = typeof inspectBody.diffHash === "string" ? inspectBody.diffHash : undefined;
  const upgradeRes = await fetchImpl(
    `${cleanBase}/admin/v1/orgs/${orgId}/apps/${existing.id}/upgrade-source`,
    {
      method: "POST",
      headers,
      body: JSON.stringify({
        source: manifestUrl,
        expectedManifestSha256: manifestSha256,
        ...(diffHash ? { acknowledgeDiffHash: diffHash } : {}),
      }),
    },
  );
  const upgradeBody = (await upgradeRes.json()) as Record<string, unknown>;
  if (!upgradeRes.ok) {
    return {
      host: "commerce",
      action: "error",
      error: `Commerce upgrade failed (${upgradeRes.status}): ${String(upgradeBody.error ?? "unknown")}`,
    };
  }
  return {
    host: "commerce",
    action: "upgraded",
    appId: existing.id,
  };
}

function loadHostFragments(
  appDir: string,
  spec: GenericHostExtensionSpec,
): Array<{ path: string; content: Record<string, unknown> }> {
  const fragments: Array<{ path: string; content: Record<string, unknown> }> = [];
  for (const rel of spec.configFragments ?? []) {
    const full = safePathInDir(appDir, rel);
    if (!full || !existsSync(full)) {
      throw new Error(`Missing config fragment "${rel}"`);
    }
    const raw = readFileSync(full);
    if (raw.byteLength > ARTIFACT_CAPS.configFragmentBytes) {
      throw new Error(
        `Config fragment "${rel}" exceeds ${ARTIFACT_CAPS.configFragmentBytes} byte cap`,
      );
    }
    const parsed: unknown = JSON.parse(raw.toString("utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error(`Config fragment "${rel}" must be a JSON object`);
    }
    fragments.push({ path: rel, content: parsed as Record<string, unknown> });
  }
  return fragments;
}

async function syncEstateHost(
  host: "convert" | "campaigns" | "subscriptions",
  appDir: string,
  manifest: ArchwayAppManifest,
  manifestSha256: string,
  target: EstateShadowTarget,
  fetchImpl: typeof fetch,
): Promise<DevSyncHostResult> {
  const spec = manifest.extends[host];
  if (!spec) return { host, action: "skipped" };

  const cleanBase = target.baseUrl.replace(/\/+$/, "");
  const headers: Record<string, string> = {
    authorization: `Bearer ${target.token}`,
    "content-type": "application/json",
    accept: "application/json",
  };
  if (target.workspaceId) headers["x-archway-workspace-id"] = target.workspaceId;

  const payload = {
    ...(target.tenantId ? { tenantId: target.tenantId } : {}),
    appSlug: manifest.slug,
    version: manifest.version,
    pinnedSha: null,
    manifestSha256,
    extension: {
      required: spec.required,
      ...(spec.events ? { events: spec.events } : {}),
      ...(spec.webhooks ? { webhooks: spec.webhooks } : {}),
      ...(spec.portalLinks ? { portalLinks: spec.portalLinks } : {}),
      ...(spec.beforeChargeHook !== undefined ? { beforeChargeHook: spec.beforeChargeHook } : {}),
      configFragments: loadHostFragments(appDir, spec),
    },
  };

  const inspectRes = await fetchImpl(`${cleanBase}/v1/extensions/inspect`, {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
  });
  const inspectBody = (await inspectRes.json()) as Record<string, unknown>;
  if (!inspectRes.ok) {
    return {
      host,
      action: "error",
      error: `${host} inspect failed (${inspectRes.status}): ${String(inspectBody.error ?? "unknown")}`,
    };
  }
  if (inspectBody.installable === false) {
    const blockers = Array.isArray(inspectBody.blockers)
      ? inspectBody.blockers.map(String)
      : ["Not installable"];
    return { host, action: "error", error: `${host} blockers: ${blockers.join("; ")}` };
  }

  const planHash = typeof inspectBody.planHash === "string" ? inspectBody.planHash : undefined;
  const applyRes = await fetchImpl(`${cleanBase}/v1/extensions/apply`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      ...payload,
      ...(planHash ? { expectedPlanHash: planHash } : {}),
    }),
  });
  const applyBody = (await applyRes.json()) as Record<string, unknown>;
  if (!applyRes.ok) {
    return {
      host,
      action: "error",
      error: `${host} apply failed (${applyRes.status}): ${String(applyBody.error ?? "unknown")}`,
    };
  }
  const applied = applyBody.applied as
    { added?: string[]; updated?: string[]; removed?: string[] } | undefined;
  const diffSummary = [
    ...(applied?.added ?? []).map((k) => `+${k}`),
    ...(applied?.updated ?? []).map((k) => `~${k}`),
    ...(applied?.removed ?? []).map((k) => `-${k}`),
  ];
  return {
    host,
    action: "applied",
    ...(planHash ? { planHash } : {}),
    diffSummary,
  };
}

export async function runAppDevSync(options: DevSyncOptions): Promise<DevSyncReport> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const allowLoopback = options.allowLoopback ?? true;
  const allowNonShadow = options.allowNonShadow ?? false;
  const appDir = resolve(options.appDir);

  if (options.commerceUrl) {
    if (!options.orgId || !options.commerceToken) {
      throw new Error("Commerce Shadow sync requires both --org-id and a staff/admin token");
    }
    await assertShadowSafetyFence(options.commerceUrl, options.orgId, options.commerceToken, {
      allowLoopback,
      allowNonShadow,
      fetchImpl,
    });
  }

  const artifactServer = await startLocalArtifactServer(appDir, options.port ?? 0, allowLoopback);
  options.onEvent?.({ type: "listening", url: artifactServer.manifestUrl });

  const executeOnce = async (reason: string): Promise<DevSyncReport> => {
    options.onEvent?.({ type: "sync_start", reason });
    const snap = artifactServer.getManifestSnapshot();
    const results: DevSyncHostResult[] = [];

    if (options.commerceUrl && options.orgId && options.commerceToken) {
      results.push(
        await syncCommerceTarget(
          snap.manifest,
          artifactServer.manifestUrl,
          snap.manifestSha256,
          options.commerceUrl,
          options.orgId,
          options.commerceToken,
          fetchImpl,
        ),
      );
    }

    for (const host of ["convert", "campaigns", "subscriptions"] as const) {
      const target = options.estateTargets?.[host];
      if (!target) continue;
      results.push(
        await syncEstateHost(host, appDir, snap.manifest, snap.manifestSha256, target, fetchImpl),
      );
    }

    const report: DevSyncReport = {
      ok: results.every((r) => r.action !== "error"),
      appSlug: snap.manifest.slug,
      version: snap.manifest.version,
      manifestSha256: snap.manifestSha256,
      localManifestUrl: artifactServer.manifestUrl,
      results,
    };
    options.onEvent?.({ type: "sync_complete", report });
    return report;
  };

  try {
    const initialReport = await executeOnce("initial");
    if (options.once) {
      return initialReport;
    }

    const debounceMs = options.debounceMs ?? 250;
    let timer: NodeJS.Timeout | null = null;
    let lastReport = initialReport;
    const watcher = watch(appDir, { recursive: true }, (_eventType, filename) => {
      if (!filename || filename.startsWith(".git") || filename.includes("node_modules")) return;
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        void executeOnce(`file:${filename}`)
          .then((r) => {
            lastReport = r;
          })
          .catch((err) => {
            options.onEvent?.({ type: "sync_error", error: (err as Error).message });
          });
      }, debounceMs);
    });

    await new Promise<void>((resolveDone) => {
      const finish = () => {
        if (timer) clearTimeout(timer);
        watcher.close();
        resolveDone();
      };
      if (options.signal?.aborted) {
        finish();
        return;
      }
      options.signal?.addEventListener("abort", finish, { once: true });
      process.once("SIGINT", finish);
      process.once("SIGTERM", finish);
    });

    return lastReport;
  } finally {
    await artifactServer.close();
  }
}

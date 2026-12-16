import { afterEach, describe, expect, it, onTestFinished } from "vitest";
import {
  clearOidcSession,
  completeOidcCallback,
  createConsoleOidcBrowserClient,
  getActiveOidcSession,
  isStandaloneOidcContext,
  oidcSessionHeaders,
  setActiveOidcTenantId,
  startOidcLogin,
} from "../src/console-browser/index.ts";
import { OidcJwksVerifier } from "../src/console-oidc/index.ts";
import { createLoopbackOidcIdp } from "../src/testing/index.ts";

const TENANT_ID = "01940000-0000-7000-8000-000000000901";

function installFakeWindow(origin: string, embedded = false): Map<string, string> {
  const backing = new Map<string, string>();
  const storage: Storage = {
    get length() {
      return backing.size;
    },
    clear: () => backing.clear(),
    getItem: (key) => backing.get(key) ?? null,
    key: (index) => [...backing.keys()][index] ?? null,
    removeItem: (key) => {
      backing.delete(key);
    },
    setItem: (key, value) => {
      backing.set(key, String(value));
    },
  };
  const win: Record<string, unknown> = {
    location: new URL(origin),
    sessionStorage: storage,
  };
  win["self"] = win;
  win["top"] = embedded ? {} : win;
  Object.defineProperty(globalThis, "window", { value: win, configurable: true, writable: true });
  return backing;
}

afterEach(() => {
  clearOidcSession();
  Reflect.deleteProperty(globalThis, "window");
});

describe("@archwayai/host-kit/console-browser", () => {
  it("completes standalone PKCE S256 login against loopback IdP and verifies the issued JWT", async () => {
    const idp = await createLoopbackOidcIdp();
    onTestFinished(() => idp.close());
    installFakeWindow(idp.issuer);

    const client = createConsoleOidcBrowserClient({
      apiUrl: "http://127.0.0.1:3820",
      storagePrefix: "reviews_admin_oidc",
    });
    expect(client.isStandalone()).toBe(true);

    const authUrl = await client.startLogin({
      issuerUrl: idp.issuer,
      clientId: idp.clientId,
      redirectUri: `${idp.issuer}/auth/callback`,
      resource: idp.audience,
      returnTo: "/settings?tab=sso",
    });

    const authResponse = await fetch(authUrl, { redirect: "manual" });
    expect(authResponse.status).toBe(302);
    const callbackUrl = new URL(authResponse.headers.get("location") ?? "");

    const completed = await client.completeCallback({
      code: callbackUrl.searchParams.get("code") ?? "",
      state: callbackUrl.searchParams.get("state") ?? "",
      expectedClient: { issuerUrl: idp.issuer, clientId: idp.clientId },
    });

    expect(completed.returnTo).toBe("/settings?tab=sso");
    expect(completed.session.claims.email).toBe("local@example.invalid");

    const verifier = new OidcJwksVerifier({
      issuer: idp.issuer,
      audience: idp.audience,
      allowLocalHttp: true,
    });
    expect(await verifier.verify(completed.session.accessToken)).not.toBeNull();

    client.setActiveTenantId(TENANT_ID);
    const headers = client.sessionHeaders("http://127.0.0.1:3820/", TENANT_ID);
    expect(headers).toEqual({
      Authorization: `Bearer ${completed.session.accessToken}`,
      "X-Tenant-Id": TENANT_ID,
    });

    expect(() => client.sessionHeaders("https://wrong-api.example.invalid", TENANT_ID)).toThrow(
      /configured API/i,
    );

    client.clearSession();
    expect(client.getActiveSession()).toBeNull();
  });

  it("blocks embedded iframe contexts, mismatched state/nonce, and unsafe returnTo paths", async () => {
    const idp = await createLoopbackOidcIdp();
    onTestFinished(() => idp.close());

    installFakeWindow(idp.issuer, true);
    expect(isStandaloneOidcContext()).toBe(false);
    expect(getActiveOidcSession()).toBeNull();
    await expect(
      startOidcLogin({
        issuerUrl: idp.issuer,
        clientId: idp.clientId,
        redirectUri: `${idp.issuer}/auth/callback`,
      }),
    ).rejects.toThrow(/standalone/i);

    installFakeWindow(idp.issuer, false);
    const authUrl = await startOidcLogin({
      issuerUrl: idp.issuer,
      clientId: idp.clientId,
      redirectUri: `${idp.issuer}/auth/callback`,
      returnTo: "//evil.example/steal",
    });

    const authResponse = await fetch(authUrl, { redirect: "manual" });
    const callbackUrl = new URL(authResponse.headers.get("location") ?? "");

    await expect(
      completeOidcCallback({
        code: callbackUrl.searchParams.get("code") ?? "",
        state: "wrong-state",
      }),
    ).rejects.toThrow(/state/i);

    idp.state.wrongNonce = true;
    await expect(
      completeOidcCallback({
        code: callbackUrl.searchParams.get("code") ?? "",
        state: callbackUrl.searchParams.get("state") ?? "",
      }),
    ).rejects.toThrow(/nonce/i);

    idp.state.wrongNonce = false;
    const retryAuth = await startOidcLogin({
      issuerUrl: idp.issuer,
      clientId: idp.clientId,
      redirectUri: `${idp.issuer}/auth/callback`,
      returnTo: "//evil.example/steal",
    });
    const retryRes = await fetch(retryAuth, { redirect: "manual" });
    const retryCb = new URL(retryRes.headers.get("location") ?? "");
    const okResult = await completeOidcCallback({
      code: retryCb.searchParams.get("code") ?? "",
      state: retryCb.searchParams.get("state") ?? "",
    });
    expect(okResult.returnTo).toBe("/");

    setActiveOidcTenantId(TENANT_ID);
    expect(
      oidcSessionHeaders({
        apiUrl: idp.issuer,
        tenantId: TENANT_ID,
      })["X-Tenant-Id"],
    ).toBe(TENANT_ID);
  });
});

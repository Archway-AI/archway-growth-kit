import { createHmac } from "node:crypto";
import { describe, expect, it, onTestFinished } from "vitest";
import {
  composeSessionResolvers,
  createOidcSessionResolver,
  OidcJwksVerifier,
  type OidcTenantBinding,
} from "../src/console-oidc/index.ts";
import { createLoopbackOidcIdp } from "../src/testing/index.ts";

const TENANT_A = "01940000-0000-7000-8000-000000000481";
const TENANT_B = "01940000-0000-7000-8000-000000000482";
const ORG_A = "00000000-0000-4000-8000-000000000481";
const ORG_B = "00000000-0000-4000-8000-000000000482";
const encodeJson = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");

describe("@archwayai/host-kit/console-oidc", () => {
  it("verifies RS256, ES256, EdDSA, RFC 9068 iat-only tokens, and rejects tampered/invalid claims", async () => {
    const idp = await createLoopbackOidcIdp({ defaultOrgId: ORG_A });
    onTestFinished(() => idp.close());

    let clock = new Date();
    const verifier = new OidcJwksVerifier({
      issuer: idp.issuer,
      audience: idp.audience,
      allowLocalHttp: true,
      now: () => clock,
    });

    for (const key of [idp.keys.rsa, idp.keys.ec, idp.keys.ed]) {
      const claims = await verifier.verify(idp.issue({ role: "admin" }, key));
      expect(claims).toMatchObject({ subject: "person-test", orgId: ORG_A, role: "admin" });
    }

    const iatOnly = idp.issue({ nbf: undefined, iat: Math.floor(Date.now() / 1000) - 5 });
    expect(await verifier.verify(iatOnly)).not.toBeNull();

    expect(await verifier.verify(idp.issue({ nbf: undefined, iat: undefined }))).toBeNull();
    expect(
      await verifier.verify(idp.issue({ exp: Math.floor(Date.now() / 1000) - 60 })),
    ).toBeNull();
    expect(await verifier.verify(idp.issue({ aud: "https://other.example.invalid" }))).toBeNull();
    expect(await verifier.verify(idp.issue({ iss: "https://evil.example.invalid" }))).toBeNull();

    const hsHeader = encodeJson({ alg: "HS256", kid: idp.keys.rsa.kid });
    const hsPayload = encodeJson({
      iss: idp.issuer,
      aud: idp.audience,
      sub: "u1",
      org_id: ORG_A,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 300,
    });
    const hsSig = createHmac("sha256", "secret")
      .update(`${hsHeader}.${hsPayload}`)
      .digest("base64url");
    expect(await verifier.verify(`${hsHeader}.${hsPayload}.${hsSig}`)).toBeNull();

    const rotated = idp.createSigningKey("RS256");
    idp.state.keys = [...idp.state.keys, rotated.jwk];
    clock = new Date(clock.getTime() + 31_000);
    expect(await verifier.verify(idp.issue({ sub: "rotated-user" }, rotated))).toMatchObject({
      subject: "rotated-user",
    });
  });

  it("falls back to openid-configuration and enforces JWKS redirect, size, and origin guards", async () => {
    const idp = await createLoopbackOidcIdp({ defaultOrgId: ORG_A });
    onTestFinished(() => idp.close());

    idp.state.metadataStatus = 404;
    const fallbackVerifier = new OidcJwksVerifier({
      issuer: idp.issuer,
      audience: idp.audience,
      allowLocalHttp: true,
    });
    expect(await fallbackVerifier.verify(idp.issue())).not.toBeNull();
    expect(idp.state.metadataRequests).toBe(1);
    expect(idp.state.fallbackRequests).toBe(1);

    idp.state.metadataStatus = 200;
    idp.state.jwksStatus = 302;
    const redirectVerifier = new OidcJwksVerifier({
      issuer: idp.issuer,
      audience: idp.audience,
      allowLocalHttp: true,
    });
    expect(await redirectVerifier.verify(idp.issue())).toBeNull();

    idp.state.jwksStatus = 200;
    idp.state.oversized = true;
    const sizeVerifier = new OidcJwksVerifier({
      issuer: idp.issuer,
      audience: idp.audience,
      allowLocalHttp: true,
    });
    expect(await sizeVerifier.verify(idp.issue())).toBeNull();

    idp.state.oversized = false;
    idp.state.alternateJwks = "https://other-origin.example.invalid/.well-known/jwks.json";
    const originVerifier = new OidcJwksVerifier({
      issuer: idp.issuer,
      audience: idp.audience,
      allowLocalHttp: true,
    });
    expect(await originVerifier.verify(idp.issue())).toBeNull();
  });

  it("binds org_id to active tenant, maps roles fail-closed, and composes resolvers", async () => {
    const idp = await createLoopbackOidcIdp({ defaultOrgId: ORG_A });
    onTestFinished(() => idp.close());

    const tenants = new Map<string, OidcTenantBinding>([
      [
        TENANT_A,
        { id: TENANT_A, baseOrgId: ORG_A, baseWorkspaceId: "ws-a", installState: "active" },
      ],
      [
        TENANT_B,
        { id: TENANT_B, baseOrgId: ORG_B, baseWorkspaceId: "ws-b", installState: "active" },
      ],
    ]);

    const verifier = new OidcJwksVerifier({
      issuer: idp.issuer,
      audience: idp.audience,
      allowLocalHttp: true,
    });

    const oidcResolver = createOidcSessionResolver({
      verifier,
      getTenantById: async (id) => tenants.get(id) ?? null,
      resolveTenantsByOrgId: async (orgId) =>
        [...tenants.values()].filter((t) => t.baseOrgId === orgId),
      writeScope: "reviews:write",
    });

    const ownerPrincipal = await oidcResolver.resolve({
      kind: "oidc_bearer",
      token: idp.issue({ role: "owner" }),
      tenantIdHeader: TENANT_A,
    });
    expect(ownerPrincipal).toEqual({
      baseOrgId: ORG_A,
      baseWorkspaceId: "ws-a",
      tenantId: TENANT_A,
      actorKind: "person",
      actorId: "person-test",
      role: "owner",
      canProposeWrites: true,
    });

    const crossOrg = await oidcResolver.resolve({
      kind: "oidc_bearer",
      token: idp.issue({ role: "owner" }),
      tenantIdHeader: TENANT_B,
    });
    expect(crossOrg).toBeNull();

    const scopedWrite = await oidcResolver.resolve({
      kind: "oidc_bearer",
      token: idp.issue({ scope: "openid reviews:write" }),
    });
    expect(scopedWrite?.role).toBe("admin");
    expect(scopedWrite?.canProposeWrites).toBe(true);

    const conflictingRoles = await oidcResolver.resolve({
      kind: "oidc_bearer",
      token: idp.issue({ role: "owner", org_role: "viewer" }),
      tenantIdHeader: TENANT_A,
    });
    expect(conflictingRoles?.role).toBe("unmapped_readonly");
    expect(conflictingRoles?.canProposeWrites).toBe(false);

    const composed = composeSessionResolvers(undefined, oidcResolver);
    expect(
      (
        await composed.resolve({
          kind: "oidc_bearer",
          token: idp.issue({ role: "member" }),
          tenantIdHeader: TENANT_A,
        })
      )?.role,
    ).toBe("viewer");
  });
});

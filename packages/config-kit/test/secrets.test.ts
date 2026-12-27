import { describe, expect, it } from "vitest";
import {
  assertNoRawSecrets,
  isForbiddenSecretFieldName,
  isSecretRefObject,
  RawSecretError,
  scanForRawSecrets,
  scanStringForRawSecrets,
  SECRET_REF_SCHEMES,
  validateSecretRef,
} from "../src/secrets.ts";

function fakeAwsKey(): string {
  return ["A", "K", "I", "A", "IOSFODNN7EXAMPLE"].join("");
}

function fakePemBlock(): string {
  return [
    ["-----", "BEGIN "].join("") + "PRIVATE KEY-----",
    "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA",
    ["-----", "END "].join("") + "PRIVATE KEY-----",
  ].join("\n");
}

function fakeJwt(): string {
  const seg = ["ey", "J", "hbGciOiJIUzI1NiJ9"].join("");
  const payload = ["ey", "J", "zdWIiOiIxMjM0NTY3ODkwIn0"].join("");
  return `${seg}.${payload}.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c`;
}

function fakeStripeKey(): string {
  return ["s", "k", "_", "live", "_", "99887766554433221100aabb"].join("");
}

function fakeProviderSkKey(): string {
  return ["s", "k", "-", "proj", "-", "a1B2c3D4e5F6g7H8i9J0"].join("");
}

function fakeGithubPat(): string {
  return ["g", "hp", "_", "a1B2c3D4e5F6g7H8i9J0k1L2"].join("");
}

function fakeShopifyToken(): string {
  return ["shp", "at", "_", "0123456789abcdef0123456789abcdef"].join("");
}

function fakeSlackToken(): string {
  return ["x", "ox", "b", "-", "1234567890-abcdefghij"].join("");
}

describe("secret reference validation", () => {
  it("accepts all built-in schemes and valid identifiers", () => {
    for (const scheme of SECRET_REF_SCHEMES) {
      const ref = { $secretRef: `${scheme}:prod/service_key-01.v1` };
      expect(isSecretRefObject(ref)).toBe(true);
      const result = validateSecretRef(ref);
      expect(result).toEqual({
        ok: true,
        scheme,
        identifier: "prod/service_key-01.v1",
        ref,
      });
    }
  });

  it("rejects malformed objects, disallowed schemes, control chars, traversal, and raw tokens inside $secretRef", () => {
    expect(isSecretRefObject({ $secretRef: "env:OK", extra: true })).toBe(false);
    expect(isSecretRefObject({ $secretRef: 123 })).toBe(false);
    expect(isSecretRefObject(null)).toBe(false);

    expect(validateSecretRef({ $secretRef: "env:OK", extra: 1 })).toMatchObject({
      ok: false,
      code: "INVALID_SECRET_REF_OBJECT",
    });
    expect(validateSecretRef({ $secretRef: "file:/etc/passwd" })).toMatchObject({
      ok: false,
      code: "DISALLOWED_SECRET_REF_SCHEME",
    });
    expect(
      validateSecretRef({ $secretRef: "vault:prod/key" }, { allowedSchemes: ["env", "custody"] }),
    ).toMatchObject({
      ok: false,
      code: "DISALLOWED_SECRET_REF_SCHEME",
    });
    expect(validateSecretRef({ $secretRef: "env:HAS SPACE" })).toMatchObject({
      ok: false,
      code: "INVALID_SECRET_REF_SYNTAX",
    });
    expect(validateSecretRef({ $secretRef: "env:BAD\u0085CTRL" })).toMatchObject({
      ok: false,
      code: "INVALID_SECRET_REF_SYNTAX",
    });
    expect(validateSecretRef({ $secretRef: "env:BAD\u2028SEP" })).toMatchObject({
      ok: false,
      code: "INVALID_SECRET_REF_SYNTAX",
    });
    expect(validateSecretRef({ $secretRef: "env:../escape" })).toMatchObject({
      ok: false,
      code: "INVALID_SECRET_REF_SYNTAX",
    });
    expect(validateSecretRef({ $secretRef: `env:${"A".repeat(129)}` })).toMatchObject({
      ok: false,
      code: "INVALID_SECRET_REF_SYNTAX",
    });
    expect(validateSecretRef({ $secretRef: `env:${fakeAwsKey()}` })).toMatchObject({
      ok: false,
      code: "RAW_SECRET_IN_REF",
    });
    expect(validateSecretRef({ $secretRef: `custody:prod/${fakeProviderSkKey()}` })).toMatchObject({
      ok: false,
      code: "RAW_SECRET_IN_REF",
    });
  });
});

describe("raw secret scanning & assertion", () => {
  it("permits valid $secretRef objects (and $secretRef arrays) on secret-bearing fields, structured OAuth authorization blocks, and safe prose strings", () => {
    const safeConfig = {
      apiKey: { $secretRef: "env:ARCHWAY_API_KEY" },
      apiKeys: [],
      signingSecrets: [
        { $secretRef: "env:ARCHWAY_SIGNING_CURRENT" },
        { $secretRef: "custody:shop/signing_next" },
        null,
      ],
      webhookSecret: { $secretRef: "custody:shop/webhook_secret" },
      signingSecret: null,
      authorization: {
        type: "oauth2",
        issuer: "https://auth.example.com",
        clientSecret: { $secretRef: "custody:oauth/client_secret" },
      },
      passwordResetUrl: "https://shop.example/reset-password",
      oauthClientSecretRef: { $secretRef: "connect:github/client_secret" },
      notes: "Bearer authentication is enforced by Console OAuth 2.1.",
    };

    expect(scanForRawSecrets(safeConfig)).toEqual([]);
    expect(() => assertNoRawSecrets(safeConfig)).not.toThrow();
  });

  it("flags forbidden secret-bearing fields holding plaintext strings, arrays, numbers, or nested objects", () => {
    expect(isForbiddenSecretFieldName("apiKey")).toBe(true);
    expect(isForbiddenSecretFieldName("api.key")).toBe(true);
    expect(isForbiddenSecretFieldName("api key")).toBe(true);
    expect(isForbiddenSecretFieldName("apiToken")).toBe(true);
    expect(isForbiddenSecretFieldName("hmacSecret")).toBe(true);
    expect(isForbiddenSecretFieldName("jwt_secret")).toBe(true);
    expect(isForbiddenSecretFieldName("passphrase")).toBe(true);
    expect(isForbiddenSecretFieldName("authorization")).toBe(true);
    expect(isForbiddenSecretFieldName("webhook_secret")).toBe(true);
    expect(isForbiddenSecretFieldName("storefrontAccessToken")).toBe(true);
    expect(isForbiddenSecretFieldName("oauthClientSecretRef")).toBe(false);
    expect(isForbiddenSecretFieldName("passwordResetUrl")).toBe(false);

    const findings = scanForRawSecrets({
      apiKey: "plain-text-key",
      apiKeys: ["k1", "k2"],
      signingSecrets: [{ $secretRef: "env:OK_KEY" }, { raw: "abc" }, "raw-secret"],
      hmacSecret: { value: "nested-secret" },
      passphrase: 123456,
      authorization: {
        type: "oauth2",
        clientSecret: "plain-nested-oauth-secret",
      },
      nested: {
        client_secret: "not-a-ref",
        privateKey: "some-key-material",
        signingSecret: "plain-signing-secret",
        password: "not-allowed-in-config",
      },
    });

    const fieldPaths = new Set(
      findings.filter((f) => f.code === "FORBIDDEN_SECRET_FIELD").map((f) => f.path),
    );
    expect(fieldPaths).toEqual(
      new Set([
        "apiKey",
        "apiKeys[0]",
        "apiKeys[1]",
        "authorization.clientSecret",
        "hmacSecret",
        "passphrase",
        "signingSecrets[1]",
        "signingSecrets[2]",
        "nested.client_secret",
        "nested.password",
        "nested.privateKey",
        "nested.signingSecret",
      ]),
    );
  });

  it("rejects malformed/hybrid $secretRef objects AND scans their sibling properties", () => {
    const hybrid = {
      token: {
        $secretRef: "env:VALID_REF",
        smuggledApiKey: "plain-sibling",
        leaked: fakeAwsKey(),
      },
      nonStringRef: {
        $secretRef: { nested: fakeStripeKey() },
      },
    };

    const findings = scanForRawSecrets(hybrid);
    expect(findings).toContainEqual(
      expect.objectContaining({ path: "token", code: "INVALID_SECRET_REF" }),
    );
    expect(findings).toContainEqual(
      expect.objectContaining({ path: "token.smuggledApiKey", code: "FORBIDDEN_SECRET_FIELD" }),
    );
    expect(findings).toContainEqual(
      expect.objectContaining({ path: "token.leaked", code: "RAW_SECRET_TOKEN" }),
    );
    expect(findings).toContainEqual(
      expect.objectContaining({ path: "nonStringRef", code: "INVALID_SECRET_REF" }),
    );
    expect(findings).toContainEqual(
      expect.objectContaining({ path: "nonStringRef.$secretRef.nested", code: "RAW_SECRET_TOKEN" }),
    );
  });

  it("flags forbidden prototype-pollution subtrees, non-plain objects, and enforces maxValues DAG budget", () => {
    const poisoned = JSON.parse(
      `{"__proto__":{"apiKey":"leaked","aws":"${fakeAwsKey()}"}}`,
    ) as unknown;
    const poisonedFindings = scanForRawSecrets(poisoned);
    expect(poisonedFindings.some((f) => f.code === "FORBIDDEN_KEY")).toBe(true);
    expect(poisonedFindings.some((f) => f.code === "FORBIDDEN_SECRET_FIELD")).toBe(true);
    expect(poisonedFindings.some((f) => f.code === "RAW_SECRET_TOKEN")).toBe(true);

    const nonPlainFindings = scanForRawSecrets({ when: new Date(), map: new Map() });
    expect(nonPlainFindings.map((f) => f.code)).toEqual(["NON_PLAIN_OBJECT", "NON_PLAIN_OBJECT"]);

    // DAG amplification cap
    let dag: Record<string, unknown> = { leaf: "ok" };
    for (let i = 0; i < 12; i += 1) {
      dag = { a: dag, b: dag };
    }
    const capped = scanForRawSecrets(dag, { maxValues: 50 });
    expect(capped).toContainEqual(expect.objectContaining({ code: "MAX_VALUES_EXCEEDED" }));
  });

  it("detects dynamically constructed raw secret patterns across URI schemes and multi-URL strings without leaking secrets in errors", () => {
    const samples: Record<string, string> = {
      aws: fakeAwsKey(),
      pem: fakePemBlock(),
      jwt: fakeJwt(),
      stripe: fakeStripeKey(),
      providerSk: fakeProviderSkKey(),
      github: fakeGithubPat(),
      shopify: fakeShopifyToken(),
      slack: fakeSlackToken(),
      authHeader: "Authorization: Bearer token_value_9876543210",
      httpsCreds: "https://operator:plainpass123@api.example.com/v1",
      emptyUserHttpsCreds: "https://:plainpass123@api.example.com/v1",
      wssCreds: "wss://user:secretpass@socket.example.com/feed",
      postgresCreds: "postgres://admin:dbsecret@db.example.com:5432/app",
      redisCreds: "redis://:cachepass@redis.example.com:6379/0",
    };

    for (const [label, secretValue] of Object.entries(samples)) {
      const findings = scanForRawSecrets({ description: `leaked ${secretValue}` });
      expect(findings.length, `expected finding for ${label}`).toBeGreaterThan(0);
      expect(findings[0]?.code).toBe("RAW_SECRET_TOKEN");

      try {
        assertNoRawSecrets({ description: secretValue });
        throw new Error(`Expected RawSecretError for ${label}`);
      } catch (err) {
        expect(err).toBeInstanceOf(RawSecretError);
        expect((err as RawSecretError).message).not.toContain(secretValue);
      }
    }

    // Multi-URL string: first URL uses placeholder, second leaks plaintext credentials
    const multiUrl =
      "primary=https://user:${PASS}@ok.example.com backup=https://user:plaintextpass@bad.example.com";
    const multiFindings = scanForRawSecrets({ note: multiUrl }, { allowEnvPlaceholders: true });
    expect(multiFindings).toContainEqual(
      expect.objectContaining({ path: "note", code: "RAW_SECRET_TOKEN" }),
    );
  });

  it("permits ${ENV_VAR} placeholders only when allowEnvPlaceholders is enabled", () => {
    const doc = {
      apiKey: "${ARCHWAY_API_KEY}",
      authorization: "Bearer ${ARCHWAY_API_TOKEN}",
    };
    expect(scanForRawSecrets(doc).length).toBeGreaterThan(0);
    expect(scanForRawSecrets(doc, { allowEnvPlaceholders: true })).toEqual([]);
  });
});

describe("secret values next to other text", () => {
  const token = (first: string) =>
    [`${["ey", "J"].join("")}${first}`, `${["ey", "J"].join("")}bbbbbbbb`, "cccccccc"].join(".");
  const key = (middle: string) => [["-----", "BEGIN"].join(""), "PRIVATE KEY-----"].join(middle);
  const address = (before: string, credentials: string) =>
    `${before}${["https:", "", `${credentials}@db.example`].join("/")}`;

  it.each([
    [`see x.${token("aaaaaaaa")} now`, "jwt_token"],
    [`a${token("aaaaaaaa")}`, null],
    [token("aaaa"), null],
    [key(" "), "pem_private_key"],
    [key(" RSA "), "pem_private_key"],
    [key("\nEC\n"), "pem_private_key"],
    [key(""), null],
    [key(" rsa "), null],
    [address("", "user:pass"), "url_embedded_credentials"],
    [[`x${"1".repeat(40)}:`, "", "user:pass@db.example"].join("/"), "url_embedded_credentials"],
    [address("a+b.", ":pass"), "url_embedded_credentials"],
    [address("", "user"), null],
  ])("%j gives %s", (text, rule) => {
    expect(scanStringForRawSecrets(text)).toBe(rule);
  });

  it("permits an address with a placeholder, and finds the real one after it", () => {
    const placeholder = address("DB_", "user:${PASS}");
    const scan = (text: string) => scanStringForRawSecrets(text, { allowEnvPlaceholders: true });
    expect(scan(address("", "user:${PASS}"))).toBeNull();
    expect(scan(`${placeholder},${address("", "user:pass")}`)).toBe("url_embedded_credentials");
  });
});

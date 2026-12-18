import { describe, expect, it } from "vitest";
import {
  buildConfigEnvelope,
  CanonicalJsonError,
  canonicalizeJsonValue,
  canonicalJsonStringify,
  computeConfigContentSha256,
  computePlanHash,
  formatConfigRevision,
  mergeConfigOverlay,
  sha256Hex,
  verifyConfigEnvelope,
} from "../src/envelope.ts";

describe("canonical JSON & hashing", () => {
  it("sorts object keys deterministically across arbitrary nesting and omits undefined keys", () => {
    const a = {
      z: 1,
      a: {
        d: "hello",
        b: undefined,
        a: [true, null, { y: 2, x: 1 }],
      },
      m: undefined,
    };
    const b = {
      a: {
        a: [true, null, { x: 1, y: 2 }],
        d: "hello",
      },
      z: 1,
    };

    expect(canonicalJsonStringify(a)).toBe(canonicalJsonStringify(b));
    expect(canonicalJsonStringify(a)).toBe(
      '{"a":{"a":[true,null,{"x":1,"y":2}],"d":"hello"},"z":1}',
    );
    expect(canonicalizeJsonValue(a)).toEqual(canonicalizeJsonValue(b));
  });

  it("orders numeric-looking keys by UTF-16 code units (RFC 8785)", () => {
    const input = { "2": "two", "10": "ten", a: "letter", "1": "one" };
    expect(canonicalJsonStringify(input)).toBe('{"1":"one","10":"ten","2":"two","a":"letter"}');
  });

  it("normalizes -0 to 0, accepts null-prototype objects, and allows shared non-cyclic object references", () => {
    const nullProto = Object.assign(Object.create(null) as Record<string, unknown>, {
      b: 2,
      a: -0,
    });
    const doc = { second: nullProto, first: nullProto };
    expect(canonicalJsonStringify(doc)).toBe('{"first":{"a":0,"b":2},"second":{"a":0,"b":2}}');
  });

  it("rejects prototype-pollution keys (__proto__, constructor, prototype)", () => {
    const protoPayload = JSON.parse('{"__proto__":{"polluted":true}}') as unknown;
    const constructorPayload = { nested: { constructor: { prototype: {} } } };
    const prototypePayload = { items: [{ prototype: "bad" }] };

    for (const payload of [protoPayload, constructorPayload, prototypePayload]) {
      expect(() => canonicalizeJsonValue(payload)).toThrow(CanonicalJsonError);
      expect(() => canonicalJsonStringify(payload)).toThrow(CanonicalJsonError);
      try {
        canonicalJsonStringify(payload);
      } catch (err) {
        expect((err as CanonicalJsonError).code).toBe("FORBIDDEN_KEY");
      }
    }
  });

  it("rejects circular references, excessive depth, non-finite numbers, lone surrogates, and getters", () => {
    const cyclic: Record<string, unknown> = { a: 1 };
    cyclic.self = cyclic;
    expect(() => canonicalJsonStringify(cyclic)).toThrow(CanonicalJsonError);
    try {
      canonicalJsonStringify(cyclic);
    } catch (err) {
      expect((err as CanonicalJsonError).code).toBe("CIRCULAR_REFERENCE");
    }

    let deep: Record<string, unknown> = { leaf: true };
    for (let i = 0; i < 10; i += 1) {
      deep = { next: deep };
    }
    expect(() => canonicalJsonStringify(deep, { maxDepth: 5 })).toThrow(CanonicalJsonError);
    try {
      canonicalJsonStringify(deep, { maxDepth: 5 });
    } catch (err) {
      expect((err as CanonicalJsonError).code).toBe("MAX_DEPTH_EXCEEDED");
    }

    const withGetter = {};
    Object.defineProperty(withGetter, "x", {
      enumerable: true,
      get() {
        return 1;
      },
    });
    expect(() => canonicalizeJsonValue(withGetter)).toThrow(CanonicalJsonError);

    expect(() => canonicalJsonStringify({ n: Number.NaN })).toThrow(CanonicalJsonError);
    expect(() => canonicalJsonStringify({ n: Number.POSITIVE_INFINITY })).toThrow(
      CanonicalJsonError,
    );
    expect(() => canonicalJsonStringify([1, undefined, 3])).toThrow(CanonicalJsonError);
    expect(() => canonicalJsonStringify({ bad: "\ud800" })).toThrow(CanonicalJsonError);
    expect(() => canonicalJsonStringify(new Date())).toThrow(CanonicalJsonError);
  });

  it("enforces maxValues and maxBytes budgets identically in canonicalizeJsonValue and canonicalJsonStringify, and rejects invalid limits", () => {
    expect(() => canonicalizeJsonValue([1, 2, 3, 4], { maxValues: 3 })).toThrow(CanonicalJsonError);
    expect(() => canonicalJsonStringify([1, 2, 3, 4], { maxValues: 3 })).toThrow(
      CanonicalJsonError,
    );

    const large = { text: "a".repeat(200) };
    expect(() => canonicalizeJsonValue(large, { maxBytes: 64 })).toThrow(CanonicalJsonError);
    expect(() => canonicalJsonStringify(large, { maxBytes: 64 })).toThrow(CanonicalJsonError);

    for (const badLimit of [Number.NaN, 0, -1, 1.5, Number.POSITIVE_INFINITY]) {
      expect(() => canonicalizeJsonValue({}, { maxBytes: badLimit })).toThrow(RangeError);
      expect(() => canonicalJsonStringify({}, { maxDepth: badLimit })).toThrow(RangeError);
      expect(() => canonicalJsonStringify({}, { maxValues: badLimit })).toThrow(RangeError);
    }
  });
});

describe("config envelope & revision helpers", () => {
  it("builds and verifies a canonical config envelope independent of key order", () => {
    const envA = buildConfigEnvelope({
      schema: "archway.subscriptions.config.v1",
      resources: {
        portal: { skipLimit: 3, allowPause: true },
        dunning: { maxRetries: 4, extra: undefined },
      },
    });
    const envB = buildConfigEnvelope({
      schema: "archway.subscriptions.config.v1",
      resources: {
        dunning: { maxRetries: 4 },
        portal: { allowPause: true, skipLimit: 3 },
      },
    });

    expect(envA.content_sha256).toBe(envB.content_sha256);
    expect(envA.content_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(computeConfigContentSha256(envA)).toBe(envA.content_sha256);
    expect(
      computeConfigContentSha256({
        ...envA,
        content_sha256: "0".repeat(64),
      } as typeof envA),
    ).toBe(envA.content_sha256);
    expect(formatConfigRevision(envA.content_sha256)).toBe(
      `cfg_${envA.content_sha256.slice(0, 16)}`,
    );
    expect(formatConfigRevision(envA.content_sha256, "rev_")).toBe(
      `rev_${envA.content_sha256.slice(0, 16)}`,
    );

    const verified = verifyConfigEnvelope(envA, {
      expectedSchema: "archway.subscriptions.config.v1",
    });
    expect(verified.ok).toBe(true);
    if (verified.ok) {
      expect(verified.revision).toBe(`cfg_${envA.content_sha256.slice(0, 16)}`);
      expect(verified.content_sha256).toBe(envA.content_sha256);
      expect(verified.envelope).toEqual(envB);
    }
  });

  it("rejects malformed schema hyphens, mismatched schemas, tampered hashes, and invalid envelopes", () => {
    expect(() =>
      buildConfigEnvelope({ schema: "archway.growth-kit.config.v1", resources: {} }),
    ).not.toThrow();
    for (const badSchema of [
      "archway.-bad.config.v1",
      "archway.bad-.config.v1",
      "archway.bad--name.config.v1",
      "archway.Bad.config.v1",
    ]) {
      expect(() => buildConfigEnvelope({ schema: badSchema, resources: {} })).toThrow(RangeError);
    }

    const valid = buildConfigEnvelope({
      schema: "archway.pixel.config.v1",
      resources: { enabled: true },
    });

    const schemaMismatch = verifyConfigEnvelope(valid, {
      expectedSchema: "archway.connect.config.v1",
    });
    expect(schemaMismatch).toMatchObject({ ok: false, code: "SCHEMA_MISMATCH" });

    const badSchemaPattern = verifyConfigEnvelope({
      ...valid,
      schema: "archway.pixel--v2.config.v1",
    });
    expect(badSchemaPattern).toMatchObject({ ok: false, code: "SCHEMA_MISMATCH" });

    const tampered = {
      ...valid,
      resources: { enabled: false },
    };
    const hashMismatch = verifyConfigEnvelope(tampered);
    expect(hashMismatch).toMatchObject({ ok: false, code: "HASH_MISMATCH" });
    if (!hashMismatch.ok) {
      expect(hashMismatch.expected_sha256).toBe(valid.content_sha256);
      expect(hashMismatch.actual_sha256).not.toBe(valid.content_sha256);
    }

    expect(verifyConfigEnvelope(null)).toMatchObject({ ok: false, code: "INVALID_ENVELOPE" });
    expect(verifyConfigEnvelope({ ...valid, schema_version: "2" })).toMatchObject({
      ok: false,
      code: "INVALID_ENVELOPE",
    });
    expect(verifyConfigEnvelope({ ...valid, content_sha256: "not-hex" })).toMatchObject({
      ok: false,
      code: "INVALID_ENVELOPE",
    });
    expect(verifyConfigEnvelope({ ...valid, unexpected: true })).toMatchObject({
      ok: false,
      code: "INVALID_ENVELOPE",
    });
    expect(
      verifyConfigEnvelope({
        ...valid,
        resources: JSON.parse('{"__proto__":{"polluted":true}}') as unknown,
      }),
    ).toMatchObject({
      ok: false,
      code: "INVALID_ENVELOPE",
    });
  });

  it("computes deterministic sha256:-prefixed plan hashes and validates runtime types", () => {
    const baseRevision = formatConfigRevision(sha256Hex("base"));
    const desiredSha = sha256Hex("desired");
    const hash1 = computePlanHash({
      base_revision: baseRevision,
      desired_content_sha256: desiredSha,
      prune: false,
      operations: [{ key: "k1", action: "update", after: { b: 2, a: 1 } }],
    });
    const hash2 = computePlanHash({
      base_revision: baseRevision,
      desired_content_sha256: desiredSha,
      prune: false,
      operations: [{ action: "update", after: { a: 1, b: 2 }, key: "k1" }],
    });
    const hashWithPrune = computePlanHash({
      base_revision: baseRevision,
      desired_content_sha256: desiredSha,
      prune: true,
      operations: [{ key: "k1", action: "update", after: { b: 2, a: 1 } }],
    });

    expect(hash1).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(hash1).toBe(hash2);
    expect(hash1).not.toBe(hashWithPrune);

    expect(() =>
      computePlanHash({
        base_revision: " ",
        desired_content_sha256: desiredSha,
        prune: false,
        operations: [],
      }),
    ).toThrow(RangeError);
    expect(() =>
      computePlanHash({
        base_revision: baseRevision,
        desired_content_sha256: "not-a-sha",
        prune: false,
        operations: [],
      }),
    ).toThrow(RangeError);
    expect(() =>
      computePlanHash({
        base_revision: baseRevision,
        desired_content_sha256: desiredSha,
        prune: "false" as unknown as boolean,
        operations: [],
      }),
    ).toThrow(TypeError);
    expect(() =>
      computePlanHash({
        base_revision: baseRevision,
        desired_content_sha256: desiredSha,
        prune: false,
        operations: {} as unknown as readonly unknown[],
      }),
    ).toThrow(TypeError);
  });
});

describe("mergeConfigOverlay", () => {
  it("deep-merges plain objects, atomically replaces arrays and $secretRef objects (including undefined-stripped refs), and never mutates inputs", () => {
    const base = {
      retryLimit: 3,
      nested: { a: 1, b: -0 },
      tags: ["a", "b"],
      token: { $secretRef: "env:DEV_TOKEN" },
      legacySecretObj: { host: "dev.example", port: 443 },
      optionalUrl: "https://dev.example",
    };
    const overlay = {
      nested: { b: 20, c: 30 },
      tags: ["prod"],
      token: { $secretRef: "custody:prod/token", ignored: undefined },
      legacySecretObj: { $secretRef: "vault:prod/creds" },
      optionalUrl: null,
      ignored: undefined,
    };

    const merged = mergeConfigOverlay(base, overlay) as Record<string, unknown>;
    expect(merged).toEqual({
      retryLimit: 3,
      nested: { a: 1, b: 20, c: 30 },
      tags: ["prod"],
      token: { $secretRef: "custody:prod/token" },
      legacySecretObj: { $secretRef: "vault:prod/creds" },
      optionalUrl: null,
    });

    // Never deep-merges into an existing $secretRef leaf when overlay replaces it with a plain object.
    const replacedRef = mergeConfigOverlay(
      { cred: { $secretRef: "env:OLD_KEY", ignored: undefined } },
      { cred: { mode: "disabled" } },
    );
    expect(replacedRef).toEqual({ cred: { mode: "disabled" } });

    // Original base object was not mutated.
    expect(base.nested).toEqual({ a: 1, b: -0 });
    expect(base.tags).toEqual(["a", "b"]);
  });

  it("rejects hybrid/malformed $secretRef objects, sparse/getter arrays, non-JSON primitives, prototype pollution, and DAG amplification", () => {
    expect(() =>
      mergeConfigOverlay({ token: { a: 1 } }, { token: { $secretRef: "env:PROD", extra: "bad" } }),
    ).toThrow(CanonicalJsonError);
    expect(() =>
      mergeConfigOverlay({ token: { $secretRef: "env:DEV", extra: "bad" } }, { token: { a: 1 } }),
    ).toThrow(CanonicalJsonError);
    expect(() => mergeConfigOverlay({ token: { $secretRef: 42 } }, {})).toThrow(CanonicalJsonError);

    // Sparse array & undefined element & array with extra __proto__ property
    // eslint-disable-next-line no-sparse-arrays
    const sparse = [1, , 3];
    expect(() => mergeConfigOverlay({ arr: sparse }, {})).toThrow(CanonicalJsonError);
    expect(() => mergeConfigOverlay({ arr: [1, undefined] }, {})).toThrow(CanonicalJsonError);

    const poisonedArray: unknown[] = [1, 2];
    Object.defineProperty(poisonedArray, "__proto__", {
      value: { polluted: true },
      enumerable: true,
    });
    expect(() => mergeConfigOverlay({ arr: poisonedArray }, {})).toThrow(CanonicalJsonError);

    // Non-JSON primitives & lone surrogates
    expect(() => mergeConfigOverlay({ n: Number.NaN }, {})).toThrow(CanonicalJsonError);
    expect(() => mergeConfigOverlay({ big: 10n }, {})).toThrow(CanonicalJsonError);
    expect(() => mergeConfigOverlay({ bad: "\ud800" }, {})).toThrow(CanonicalJsonError);
    expect(Object.is((mergeConfigOverlay({ z: -0 }, {}) as { z: number }).z, 0)).toBe(true);

    // Enforces maxDepth when right-hand $secretRef replaces a primitive at maxDepth
    try {
      mergeConfigOverlay(
        { a: { b: "primitive" } },
        { a: { b: { $secretRef: "env:PROD" } } },
        { maxDepth: 2 },
      );
      throw new Error("Expected MAX_DEPTH_EXCEEDED");
    } catch (err) {
      expect(err).toBeInstanceOf(CanonicalJsonError);
      expect((err as CanonicalJsonError).code).toBe("MAX_DEPTH_EXCEEDED");
    }

    // DAG amplification cap
    let dag: Record<string, unknown> = { leaf: 1 };
    for (let i = 0; i < 12; i += 1) {
      dag = { a: dag, b: dag };
    }
    expect(() => mergeConfigOverlay(dag, {}, { maxValues: 50 })).toThrow(CanonicalJsonError);

    // Prototype pollution on unmerged branches
    const maliciousOverlay = JSON.parse(
      '{"freshBranch":{"__proto__":{"polluted":true}}}',
    ) as unknown;
    expect(() => mergeConfigOverlay({ safe: true }, maliciousOverlay)).toThrow(CanonicalJsonError);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();

    const maliciousBase = JSON.parse('{"untouched":{"constructor":{"bad":1}}}') as unknown;
    expect(() => mergeConfigOverlay(maliciousBase, { other: 2 })).toThrow(CanonicalJsonError);
  });
});

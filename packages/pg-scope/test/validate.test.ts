import { describe, expect, it } from "vitest";
import {
  ARCHWAY_CANONICAL_GUCS,
  ARCHWAY_ORG_GUC,
  ARCHWAY_SYSTEM_SCOPE_GUC,
  ARCHWAY_USER_GUC,
  ARCHWAY_WORKSPACE_GUC,
  isPgScopeValidationError,
  isValidGucName,
  isValidPgIdentifier,
  isValidTextOrgId,
  isValidUuidScopeId,
  quotePgIdentifier,
  quotePgLiteral,
  validateGucName,
  validatePgIdentifier,
  validateScopeId,
  validateTextOrgId,
  validateTextScopeRegexPattern,
  validateUuidScopeId,
} from "../src/index.ts";

describe("constants and strict identity validation", () => {
  it("exports canonical Archway GUC constants", () => {
    expect(ARCHWAY_ORG_GUC).toBe("app.org_id");
    expect(ARCHWAY_WORKSPACE_GUC).toBe("app.workspace_id");
    expect(ARCHWAY_USER_GUC).toBe("app.user_id");
    expect(ARCHWAY_SYSTEM_SCOPE_GUC).toBe("app.system_scope");
    expect(ARCHWAY_CANONICAL_GUCS).toEqual({
      orgId: "app.org_id",
      workspaceId: "app.workspace_id",
      userId: "app.user_id",
      systemScope: "app.system_scope",
    });
    expect(Object.isFrozen(ARCHWAY_CANONICAL_GUCS)).toBe(true);
  });

  it("accepts strict lowercase UUIDs and rejects uppercase, whitespace, blank, and malformed values", () => {
    const valid = "0195c1e4-8b2a-7c3d-9e4f-123456789abc";
    expect(validateUuidScopeId(valid)).toBe(valid);
    expect(isValidUuidScopeId(valid)).toBe(true);
    expect(validateScopeId("uuid", valid)).toBe(valid);

    const invalidCases: unknown[] = [
      "",
      "   ",
      ` ${valid}`,
      `${valid} `,
      `${valid}\n`,
      valid.toUpperCase(),
      `{${valid}}`,
      "0195c1e4-8b2a-7c3d-9e4f-123456789abg",
      "0195c1e48b2a7c3d9e4f123456789abc",
      "not-a-uuid",
      "0195c1e4-8b2a-7c3d-9e4f-123456789abc'; DROP TABLE users;--",
      null,
      undefined,
      42,
      {},
    ];

    for (const candidate of invalidCases) {
      expect(isValidUuidScopeId(candidate), `expected invalid: ${String(candidate)}`).toBe(false);
      expect(() => validateUuidScopeId(candidate, "workspaceId")).toThrowError(
        /workspaceId must be a strict lowercase UUID/,
      );
      try {
        validateUuidScopeId(candidate, "workspaceId");
      } catch (err) {
        expect(isPgScopeValidationError(err)).toBe(true);
        if (isPgScopeValidationError(err)) {
          expect(err.code).toBe("INVALID_UUID_SCOPE_ID");
          expect(err.field).toBe("workspaceId");
        }
      }
    }
  });

  it("accepts strict text org IDs and rejects whitespace, control chars, punctuation, and >128 length", () => {
    for (const valid of ["a", "org_2abcXYZ-123", "A".repeat(128)]) {
      expect(validateTextOrgId(valid)).toBe(valid);
      expect(isValidTextOrgId(valid)).toBe(true);
      expect(validateScopeId("text", valid)).toBe(valid);
    }

    const invalidCases: unknown[] = [
      "",
      " ",
      " org_1",
      "org_1 ",
      "org 1",
      "org\t1",
      "org\n1",
      "org\0_1",
      "org.1",
      "org/1",
      "org'1",
      "org;DROP",
      "A".repeat(129),
      null,
      undefined,
      123,
    ];

    for (const candidate of invalidCases) {
      expect(isValidTextOrgId(candidate), `expected invalid: ${String(candidate)}`).toBe(false);
      try {
        validateTextOrgId(candidate, "orgId");
        expect.unreachable("should have thrown");
      } catch (err) {
        expect(isPgScopeValidationError(err)).toBe(true);
        if (isPgScopeValidationError(err)) {
          expect(err.code).toBe("INVALID_TEXT_ORG_ID");
        }
      }
    }
  });

  it("strictly validates two-part GUC identifiers against SQL injection and length overflow", () => {
    for (const valid of [
      "app.org_id",
      "app.workspace_id",
      "archway.workspace_id",
      "a.b",
      `${"a".repeat(63)}.${"b".repeat(63)}`,
    ]) {
      expect(validateGucName(valid)).toBe(valid);
      expect(isValidGucName(valid)).toBe(true);
    }

    const invalidCases: unknown[] = [
      "",
      "workspace_id",
      "app.",
      ".workspace_id",
      "app.workspace.id",
      "App.workspace_id",
      "app.Workspace_id",
      "1app.workspace_id",
      "app.1workspace",
      "app.workspace-id",
      "app.workspace_id; DROP TABLE x",
      "app.workspace_id'",
      " app.workspace_id",
      `${"a".repeat(64)}.b`,
      `a.${"b".repeat(64)}`,
      null,
    ];

    for (const candidate of invalidCases) {
      expect(isValidGucName(candidate), `expected invalid GUC: ${String(candidate)}`).toBe(false);
      expect(() => validateGucName(candidate)).toThrowError(/INVALID_GUC_NAME|must match/);
    }
  });

  it("strictly validates PostgreSQL identifiers, quotes safely, and guards regex patterns", () => {
    expect(validatePgIdentifier("public")).toBe("public");
    expect(validatePgIdentifier("_internal_1")).toBe("_internal_1");
    expect(quotePgIdentifier("archway_app")).toBe('"archway_app"');
    expect(quotePgLiteral("a'b")).toBe("'a''b'");
    expect(validateTextScopeRegexPattern("^[A-Za-z0-9_-]{1,128}$")).toBe("^[A-Za-z0-9_-]{1,128}$");

    for (const bad of ["", "Public", "1table", "a-b", 'a"b', "a.b", "a;DROP", "a".repeat(64)]) {
      expect(isValidPgIdentifier(bad)).toBe(false);
      expect(() => validatePgIdentifier(bad)).toThrow();
    }

    for (const badPattern of ["", "a'b", "a\nb", "a\0b", "a".repeat(257)]) {
      expect(() => validateTextScopeRegexPattern(badPattern)).toThrow();
    }
  });
});

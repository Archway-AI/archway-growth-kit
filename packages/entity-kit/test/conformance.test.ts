import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import schema from "../selection.schema.json" with { type: "json" };
import { parseResolvedSelection } from "../src/index.ts";
import { strings, vectors } from "./vectors.ts";

describe("selection wire format", () => {
  it("allows strict Unicode decoders to read the entire exported suite", () => {
    const script = fileURLToPath(new URL("./vectors.ts", import.meta.url));
    const output = execFileSync(process.execPath, [script], { encoding: "utf8" });
    const cases: unknown = JSON.parse(output, (_, value: unknown) => {
      if (typeof value === "string" && /[\ud800-\udfff]/u.test(value)) {
        throw new Error("Unpaired surrogate in outer JSON");
      }
      return value;
    });
    expect(cases).toEqual(vectors);
  });

  it("reserves schema-only acceptance for mixed scope and repeated identities", () => {
    const acceptedBySchemaOnly = vectors.filter((v) => v.schemaValid && !v.parserValid);
    expect(acceptedBySchemaOnly.map((v) => v.name).sort()).toEqual([
      "duplicate-new-revision",
      "mixed-app",
      "mixed-binding",
      "mixed-kind",
    ]);
    expect(vectors.some((v) => v.parserValid && !v.schemaValid)).toBe(false);
  });

  it.each(vectors)("$name", ({ inputJson, parserValid }) => {
    const payload: unknown = JSON.parse(inputJson);
    if (parserValid) {
      expect(parseResolvedSelection(payload)).toStrictEqual(payload);
    } else {
      expect(() => parseResolvedSelection(payload)).toThrow(TypeError);
    }
  });

  it("publishes the v1 item and string limits", () => {
    expect(schema.properties.schema.const).toBe("archway.entity-selection.v1");
    expect(schema.properties.items).toMatchObject({
      minItems: 1,
      maxItems: 1000,
      uniqueItems: true,
    });
    const token = { $ref: "#/$defs/Opaque" };
    expect(schema.$defs.PinnedEntity.properties.revision).toEqual(token);
    expect(schema.$defs.EntityRef.properties).toEqual({
      app: token,
      binding: token,
      kind: token,
      id: token,
    });
    expect(schema.$defs.Opaque).toMatchObject({ type: "string", minLength: 1, maxLength: 256 });
  });

  it.each(strings)("applies the schema's Unicode constraints to %s", (_, value, valid) => {
    const opaque = schema.$defs.Opaque;
    const length = [...value].length;
    const inRange = length >= opaque.minLength && length <= opaque.maxLength;
    expect(inRange && !new RegExp(opaque.not.pattern, "u").test(value)).toBe(valid);
  });
});

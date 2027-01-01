import { describe, expect, it } from "vitest";
import schema from "../selection.schema.json" with { type: "json" };
import { parseResolvedSelection } from "../src/index.ts";
import { strings, vectors } from "./vectors.ts";

describe("selection wire format", () => {
  it.each(vectors)("$name", ({ input, parserValid }) => {
    const payload: unknown = JSON.parse(JSON.stringify(input));
    if (parserValid) {
      expect(parseResolvedSelection(payload)).toStrictEqual(input);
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

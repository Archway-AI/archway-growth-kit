import { expectTypeOf, it } from "vitest";
import type { InstallGrant } from "../src/oauth/index.ts";
import type { Secret } from "../src/secret.ts";

it("the install result carries no token field", () => {
  expectTypeOf<InstallGrant>().not.toHaveProperty("accessToken");
  expectTypeOf<InstallGrant>().not.toHaveProperty("refreshToken");
  expectTypeOf<InstallGrant>().not.toHaveProperty("token");
  expectTypeOf<InstallGrant[keyof InstallGrant]>().not.toExtend<Secret>();
});

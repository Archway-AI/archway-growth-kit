import { describe, it } from "vitest";
import { createFakeWorld, hostSuite } from "../src/testing/index.ts";

// The portability spike's seven tests and the replay check, run against the fake of each host.
for (const kind of ["shopify", "commerce"] as const) {
  describe(`two-host suite on ${kind}`, () => {
    for (const check of hostSuite(kind, createFakeWorld))
      it(`${check.id}: ${check.title}`, check.run);
  });
}

import { spawnSync } from "node:child_process";
import { expect, it } from "vitest";

const script = "packages/entity-kit/examples/compare.mjs";
const saved = "packages/entity-kit/examples/selections/saved.json";
const live = "packages/entity-kit/examples/selections/live.json";
const invalid = "packages/entity-kit/test/invalid.json";
const ref = (id: string) => ({ app: "commerce", binding: "demo", kind: "product", id });

function run(...args: string[]) {
  const result = spawnSync(process.execPath, [script, ...args], {
    cwd: new URL("../../../", import.meta.url),
    encoding: "utf8",
  });
  if (result.error) throw result.error;
  return result;
}

it("shows a runnable command from the repository root", () => {
  const result = run("--help");
  expect(result.status).toBe(0);
  expect(result.stdout).toContain(`node ${script} ${saved} ${live}`);
  expect(result.stderr).toBe("");
});

for (const flags of [[], ["--check"]]) {
  const mode = flags[0] ?? "default";
  it(`${mode} reports changes from saved to live`, () => {
    const result = run(...flags, saved, live);
    expect(result.status).toBe(flags.length ? 2 : 0);
    expect(JSON.parse(result.stdout)).toEqual({
      status: "changed",
      added: [ref("pack")],
      removed: [ref("lamp")],
      revised: [ref("mug")],
    });
    expect(result.stderr).toBe("");
  });

  it(`${mode} succeeds when the selections match`, () => {
    const result = run(...flags, saved, saved);
    expect(result.status).toBe(0);
    expect(JSON.parse(result.stdout)).toEqual({ status: "match" });
    expect(result.stderr).toBe("");
  });
}

it.each([
  ["missing argument", [saved], /Usage/],
  ["unknown option", ["--private-example", live], /Usage/],
  ["missing file", ["private-example.json", live], /read the saved/],
  ["directory", [saved, "."], /live.*local file/],
  ["malformed JSON", [saved, script], /live.*JSON/],
  ["invalid saved", [invalid, live], /saved.*items\[0\]\.revision/],
  ["invalid live", ["--check", saved, invalid], /live.*items\[0\]\.revision/],
])("%s reports an error without echoing input", (_label, args, message) => {
  const result = run(...args);
  expect(result.status).toBe(1);
  expect(result.stdout).toBe("");
  expect(result.stderr).toMatch(message);
  expect(result.stderr).not.toMatch(/private-example|invalid\.json|compare\.mjs:|import \{/);
});

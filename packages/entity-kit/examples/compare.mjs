import { readFileSync, statSync } from "node:fs";
import { compareSelection, parseResolvedSelection } from "../src/index.ts";

const command = "node packages/entity-kit/examples/compare.mjs";
const samples = "packages/entity-kit/examples/selections";
const usage = `Usage: ${command} [--check] SAVED.json LIVE.json`;

function fail(message) {
  console.error(message);
  process.exit(1);
}

function readSelection(path, side) {
  let bytes;
  try {
    if (!statSync(path).isFile()) fail(`${side} input must be a local file.`);
    bytes = readFileSync(path);
  } catch {
    fail(`Cannot read the ${side} file.`);
  }

  let value;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    fail(`The ${side} file must contain valid UTF-8 JSON.`);
  }

  try {
    return parseResolvedSelection(value);
  } catch (error) {
    fail(`Invalid ${side} selection at ${error.message}.`);
  }
}

const args = process.argv.slice(2);
if (args.length === 1 && ["--help", "-h"].includes(args[0])) {
  console.log(`${usage}

Compare two local archway.entity-selection.v1 files with Node.js 24.11+.
Each file must contain 1 to 1,000 unique items. No files change.

Print JSON to stdout with status "match" or "changed". A change lists
added, removed and revised references, including their identifiers.

Exit 0 on success or 1 for invalid arguments or input.
With --check, exit 2 on changes and print the same JSON.

Try this from the repository root
  ${command} ${samples}/saved.json ${samples}/live.json`);
} else {
  const check = args[0] === "--check";
  if (check) args.shift();
  if (args.length !== 2 || args.some((path) => path.startsWith("-"))) fail(usage);

  const saved = readSelection(args[0], "saved");
  const live = readSelection(args[1], "live");
  const diff = compareSelection(saved, live);
  console.log(JSON.stringify(diff));
  if (check && diff.status === "changed") process.exitCode = 2;
}

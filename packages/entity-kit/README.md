# Entity selections

A merchandiser reviews twelve products. Tomorrow, one changes and a thirteenth meets the filter. A client needs to show the difference before anyone acts on the draft.

## Try the comparison

From the repository root, run this with Node.js 24.11 or newer. It needs no install, account, network or database.

```sh
node packages/entity-kit/examples/selection.mjs --summary
```

The [example](examples/selection.mjs) proposes two promotions from synthetic inventory and metrics, then simulates a second read. Compass now qualifies for the query. It stays outside the draft. Field mug changed after the draft was prepared, so review its proposed discount again.

Omit `--summary` for JSON. The draft records the original recommendations. Check the comparison before relying on them.

The example proposes a discount when stock exceeds twice the last 30 days of sales, margin is at least 30%, conversion is below 2%, reviews are positive and no offer is active. These thresholds are illustrative. Rates and discounts use basis points.

When no metrics row was returned, `metricsStatus` is `"absent"` and the fields are omitted. On a `"present"` row, an unknown value is `null`, a measured zero is `0` and a known empty offer list is `[]`.

| JSON path                                   | What to check                                                                      |
| ------------------------------------------- | ---------------------------------------------------------------------------------- |
| `draft.recommendations`                     | Twelve rows. Field mug and Headlamp qualify for a draft 10% discount.              |
| `liveQuery.newMatches`                      | Compass, `prod_135`, joined the live query.                                        |
| `comparison.added` and `comparison.removed` | Both empty. The saved selection still has its original members.                    |
| `comparison.revised`                        | The reference for Field mug, `prod_123`.                                           |
| `expected.items` and `current.items`        | Match the reference in each snapshot to see the revision change from `18` to `19`. |

The example has no write path. This experimental workspace package has no npm release.

## Compare your own files

Use two complete, authorized snapshots in the [selection format](selection.schema.json). Use regular files, each with one JSON object containing 1–1,000 items. Empty selections are invalid. Run the [comparison script](examples/compare.mjs) from the repository root with Node.js 24.11 or newer. It reads local files and needs no install.

```sh
node packages/entity-kit/examples/compare.mjs \
  packages/entity-kit/examples/selections/saved.json \
  packages/entity-kit/examples/selections/live.json
```

The [saved](examples/selections/saved.json) and [live](examples/selections/live.json) files have the same number of items. The result identifies `pack` as added, `lamp` as removed and `mug` as revised. Check the snapshots for the two revisions. Reordering the same items alone produces a match.

For a CI check, put `--check` before the paths. Both modes write the same JSON to standard output. The result includes record identifiers. Keep it out of public logs if those identifiers are sensitive.

| Result                                              | Default exit code | With `--check` |
| --------------------------------------------------- | ----------------- | -------------- |
| Same references and revisions                       | 0                 | 0              |
| Added, removed or revised records                   | 0                 | 2              |
| Bad arguments, unreadable file or invalid selection | 1                 | 1              |

Treat a read error separately from a change. Errors go to standard error. The comparator cannot tell whether either read was partial or whether access changed. A match alone never authorizes execution.

## Use the offline browser

Run this command from the repository root with Node.js 24.11 or later. It needs no install. Node may print an experimental warning for its TypeScript stripping API.

```sh
node packages/entity-kit/examples/browser/build.mjs
```

Open the printed `selection-diff.html` file in a modern browser. You can move the single file to another computer. It includes the comparison code and synthetic data. It needs no server.

1. Select **Headlamp drops out**. The live query has twelve products again. Compass joined, Headlamp left and Field mug changed revision. The saved selection stays fixed.
2. Turn all three switches off to see a match. Choose **Include unchanged** to inspect every record.
3. Choose **Compare your JSON**. Paste two complete snapshots or load the example pair to reproduce the command-line result. Unapplied edits disable exports until you compare or discard them.
4. **Save diff** downloads the same result format as the CLI. The file contains record identifiers. It omits revision values. Keep your original snapshots for those values.

The page keeps edits in memory. It sends no data to a service. Keep credentials and sensitive data out of the examples. A missing record could indicate a partial read or a change of access. A match cannot authorize a write.

### Repeat the browser checks

```sh
node packages/entity-kit/examples/browser/check.mjs
```

Open the separate `check.html` file at a wide and narrow window size. Reload after resizing. Look for **PASS** in the title and the list of completed checks. It uses the same page with a synthetic test runner that checks the download contents in memory. The ordinary comparison file excludes that runner.

## Keep a query separate from a decision

Use an owner's paginated read to populate a view. Resolve the user's chosen rows into a snapshot. A client may save the query for a dashboard. It must keep a pending decision tied to the exact snapshot.

```json
{
  "schema": "archway.entity-selection.v1",
  "items": [
    {
      "ref": {
        "app": "commerce",
        "binding": "binding_store_17",
        "kind": "product",
        "id": "prod_123"
      },
      "revision": "18"
    }
  ]
}
```

- `parseEntityRef(value)` returns a frozen copy of a reference. Every field is part of its identity. Keep owner IDs and revisions as opaque strings, including leading zeros. Use 1–256 Unicode scalar values, with no ASCII controls or DEL. Reject outer whitespace as defined by JavaScript `trim()`. U+0085 is allowed, even at the edges. Some languages trim it.
- `parseResolvedSelection(value)` copies and deeply freezes 1–1,000 revision-pinned items. Each selection covers one application, binding and kind. Use separate selections for separate owners. The upper bound limits the scope of a single review.
- `compareSelection(expected, current)` validates both arguments. A change returns full references in `added`, `removed` and `revised`. Compare these as sets. Their order depends on the input. Input errors throw `TypeError` with a field path. Parse each input separately when you need to identify which read failed.

For decoded JSON, parse each snapshot at the client boundary. Both parsers and the comparator are exported from the package root.

```ts
const before = parseResolvedSelection(savedPayload);
const after = parseResolvedSelection(currentPayload);
const difference = compareSelection(before, after);
if (difference.status === "changed") {
  console.log(difference.added, difference.removed, difference.revised);
}
```

Stop on a failed, partial or empty read. Even if the owner confirms every record was deleted, this version cannot represent an empty selection. Discard the stale proposal and surface the owner's result.

[JSON Schema](selection.schema.json) describes the wire format. Enable Unicode-aware regular expressions so that valid surrogate pairs count as one character. Other runtimes must additionally check that all items share the first item's app, binding and kind and that each ID occurs once, even across revisions. Keep this projection separate from existing app manifests.

## Before a write

Resolve bindings on the server against the current installation, environment, organization, store and actor. Check access before reading, sharing, previewing and executing. Keep credentials in their owner's custody. Neither a reference nor a matching comparison grants authority. A schema version, timestamp or preview digest cannot substitute for the owner's concurrency token.

The owner must validate the exact operation, parameters, actor, current permissions, approval, expiry and revisions at commit time. Refresh the plan if the selection or business inputs changed. Persist an idempotency key and reconcile an unknown outcome with the owner before attempting a replay. This library only compares selections. It cannot perform atomic writes, authorize an action or bind its parameters.

## Check the package

```sh
pnpm install --frozen-lockfile --ignore-scripts
pnpm --filter @archwayai/entity-kit build
pnpm --filter @archwayai/entity-kit typecheck
pnpm --filter @archwayai/entity-kit test
```

## Check another client

From the repository root, export the [test cases](test/vectors.ts) as JSON. The command works before installing workspace dependencies.

```sh
node packages/entity-kit/test/vectors.ts
```

Each case stores its selection as JSON text in `inputJson`. Decode it separately so that invalid Unicode in a negative case cannot prevent a client from loading the rest of the suite. A decoder that rejects an unpaired surrogate can count that case as rejected at both stages. Never substitute replacement characters.

Validate the decoded selection against the schema and compare the result with `schemaValid`. Then enforce the scope and uniqueness rules and compare with `parserValid`. The schema alone accepts a change of app, binding or kind within a selection. It also accepts the same ID with two revisions. A conforming client rejects all four cases.

The [Python example](test/conformance.py) needs Python 3 and a `jsonschema` installation with Draft 2020-12 support. The normal TypeScript tests run without Python.

```sh
node packages/entity-kit/test/vectors.ts | python3 -B packages/entity-kit/test/conformance.py
```

# Entity selections

A merchandiser reviews twelve products. Tomorrow, one changes and a thirteenth meets the filter. A client needs to show the difference before anyone acts on the draft.

## Try the comparison

Run this in a fresh checkout using Node.js 24.11 or newer. It needs no install, account, network or database.

```sh
node packages/entity-kit/examples/selection.mjs
```

The [example](examples/selection.mjs) prints JSON. It combines synthetic inventory and metrics, proposes two promotions in memory and simulates a second read. Its illustrative rule uses a conservative combination of stock, margin, conversion, sentiment and existing offers. When no metrics row was returned, `metricsStatus` is `"absent"` and the fields are omitted. On a `"present"` row, an unknown value is `null`, a measured zero is `0` and a known empty offer list is `[]`. Rates and discounts are in basis points.

| Inspect                      | Expected result                                                                 |
| ---------------------------- | ------------------------------------------------------------------------------- |
| `draft.recommendations`      | Twelve rows. Field mug and Headlamp qualify for a draft 10% discount.           |
| `liveQuery.comparison.added` | The newly eligible Compass, `prod_135`.                                         |
| `comparison.added`           | Empty. Rechecking the draft reads only its original identities.                 |
| `comparison.revised`         | Field mug, `prod_123`, changed from revision `18` to `19`. Refresh the preview. |

The example has no write path. This experimental workspace package has no npm release.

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

- `parseEntityRef(value)` returns a frozen copy of a reference. Every field is part of its identity. Keep owner IDs and revisions as opaque strings, including leading zeros. Use 1–256 Unicode scalar values, without outer whitespace, ASCII controls or DEL.
- `parseResolvedSelection(value)` copies and deeply freezes 1–1,000 revision-pinned items. Each selection covers one application, binding and kind. Use separate selections for separate owners. The upper bound limits the scope of a single review.
- `compareSelection(expected, current)` validates both arguments. Order is irrelevant. A change returns full references in `added`, `removed` and `revised`. Input errors throw `TypeError` with a field path. A failed, partial or empty read must stop the caller until it can obtain a complete authorized result.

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

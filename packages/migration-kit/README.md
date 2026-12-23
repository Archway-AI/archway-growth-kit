# @archwayai/migration-kit

Zero-dependency Apache-2.0 primitives and CLI (`archway-migration-load`) for the universal Two-Speed Migration backfill contract (`archway.migration.v1`).

## What it provides

- **Strict `archway.migration.v1` contract types and runtime validator (`@archwayai/migration-kit/contract`)**: Discriminated TypeScript union (`MigrationRecordV1`) and strict Draft 2020-12 runtime validator (`validateMigrationRecord`, `isMigrationRecordV1`) across all six canonical entities:
  - `order` (`shopify`)
  - `customer` (`shopify`, `klaviyo`)
  - `event` (`klaviyo`)
  - `subscription` (`recharge`)
  - `ticket` (`gorgias`)
  - `review` (`okendo`)
- **NDJSON buffered & streaming parsers (`@archwayai/migration-kit/ndjson`)**: `parseMigrationNdjson` and `parseMigrationNdjsonStream` with UTF-8 chunk boundary safety, CRLF/LF and BOM handling, line-number error reporting, and zero PII leakage in error messages.
- **Idempotency keys & monotonic watermarks (`@archwayai/migration-kit/watermark`)**:
  - `canonicalMigrationKey(sourceSystem, externalId)` -> `<source_system>:<external_id>`
  - `canonicalMigrationMessageId(sourceSystem, entityType, externalId)` -> `canonical:<source_system>:<entity_type>:<external_id>`
  - `parseMigrationTimestampMs(value)` -> deterministic UTC epoch milliseconds for RFC 3339 / ISO-8601 and BigQuery / PostgreSQL / DuckDB SQL timestamps (`2026-10-01 12:34:56+00`, `2026-10-01T12:34:56Z`, etc.) with real calendar-date validation.
  - `shouldApplyByWatermark(existingUpdatedAt, incomingUpdatedAt)` -> protects newer Fast-Start API and live webhook records from being overwritten by older or equal-timestamp historical `dlt`/`dbt` backfills.
- **Chunked NDJSON HTTP loader & CLI (`@archwayai/migration-kit/loader`, `@archwayai/migration-kit/cli`)**:
  - `loadCanonicalNdjsonToEndpoint` validates every record, validates `http:`/`https:` destination URLs fail-closed (rejecting invalid schemes and embedded credentials), chunks valid records into `application/x-ndjson` POST batches, and supports offline `--dry-run`.
  - `archway-migration-load` CLI streams files without printing secrets or PII.

## CLI Usage

```bash
# Offline validation and batch planning (zero network requests, no token required)
archway-migration-load \
  --file ./export-orders.ndjson \
  --endpoint https://ingest.example.test/v1/import/canonical-ndjson \
  --batch-size 500 \
  --dry-run

# Live batched import with Bearer token read from an environment variable
MIGRATION_TOKEN="..." archway-migration-load \
  --file ./export-orders.ndjson \
  --endpoint https://ingest.example.test/v1/import/canonical-ndjson \
  --batch-size 500 \
  --token-env MIGRATION_TOKEN
```

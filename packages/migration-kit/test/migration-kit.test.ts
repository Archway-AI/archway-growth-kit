import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingHttpHeaders, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  MIGRATION_CLI_HELP,
  MIGRATION_CLI_SCHEMA_VERSION,
  MIGRATION_CLI_VERSION,
  MIGRATION_CONTRACT_VERSION,
  MIGRATION_ENTITY_REQUIRED_FIELDS,
  MIGRATION_ENTITY_SOURCE_SYSTEMS,
  MIGRATION_ENTITY_TYPES,
  MIGRATION_TIMESTAMP_RE,
  MigrationLoadHttpError,
  MigrationNdjsonError,
  canonicalMigrationKey,
  canonicalMigrationMessageId,
  isMigrationRecordV1,
  loadCanonicalNdjsonToEndpoint,
  parseMigrationNdjson,
  parseMigrationNdjsonStream,
  parseMigrationTimestampMs,
  runMigrationLoadCli,
  shouldApplyByWatermark,
  validateMigrationEndpointUrl,
  validateMigrationRecord,
  type MigrationCustomerRecordV1,
  type MigrationEventRecordV1,
  type MigrationOrderRecordV1,
  type MigrationRecordV1,
  type MigrationReviewRecordV1,
  type MigrationSubscriptionRecordV1,
  type MigrationTicketRecordV1,
} from "../src/index.ts";

const PKG_ROOT = resolve(import.meta.dirname, "..");

function makeOrder(overrides: Partial<MigrationOrderRecordV1> = {}): MigrationOrderRecordV1 {
  return {
    contract_version: "archway.migration.v1",
    entity_type: "order",
    source_system: "shopify",
    external_id: "ord-1001",
    source_updated_at: "2026-10-01 12:34:56+00",
    source_created_at: "2026-10-01T12:00:00Z",
    is_deleted: false,
    order_number: 1001,
    order_name: "#1001",
    customer_external_id: "cust-501",
    email: "buyer@northwind-goods.test",
    currency: "USD",
    subtotal_minor: 8500,
    tax_minor: 680,
    shipping_minor: 500,
    discount_minor: 200,
    total_minor: 9480,
    financial_status: "paid",
    fulfillment_status: "fulfilled",
    cancelled_at: null,
    closed_at: "2026-10-02 09:15:00.250000+00:00",
    tags: "vip,repeat",
    note: "Leave at side porch",
    payload_json: '{"shop":"northwind-goods.myshopify.com","gateway":"shopify_payments"}',
    ...overrides,
  };
}

function makeCustomer(
  overrides: Partial<MigrationCustomerRecordV1> = {},
): MigrationCustomerRecordV1 {
  return {
    contract_version: "archway.migration.v1",
    entity_type: "customer",
    source_system: "shopify",
    external_id: "cust-501",
    source_updated_at: "2026-10-01T12:34:56Z",
    source_created_at: "2025-04-12 08:00:00",
    is_deleted: false,
    email: "alex.rivera@northwind-goods.test",
    phone: "+15550100101",
    first_name: "Alex",
    last_name: "Rivera",
    accepts_email_marketing: true,
    accepts_sms_marketing: false,
    orders_count: 4,
    total_spent_minor: 32500,
    currency: "USD",
    tags: "vip",
    default_address_json: { city: "Portland", region: "OR", country: "US" },
    payload_json: '{"verified_email":true}',
    ...overrides,
  };
}

function makeEvent(overrides: Partial<MigrationEventRecordV1> = {}): MigrationEventRecordV1 {
  return {
    contract_version: "archway.migration.v1",
    entity_type: "event",
    source_system: "klaviyo",
    external_id: "evt-9001",
    source_updated_at: "2026-10-01 12:34:56.123456+00:00",
    source_created_at: "2026-10-01T12:34:56Z",
    is_deleted: false,
    event_name: "Placed Order",
    metric_external_id: "metric-placed-order",
    person_external_id: "profile-77",
    campaign_external_id: "camp-fall-launch",
    flow_external_id: null,
    flow_message_external_id: null,
    occurred_at: "2026-10-01T12:34:55Z",
    value_amount: "94.80",
    properties_json: '{"channel":"email","brand":"acme-outdoor"}',
    ...overrides,
  };
}

function makeSubscription(
  overrides: Partial<MigrationSubscriptionRecordV1> = {},
): MigrationSubscriptionRecordV1 {
  return {
    contract_version: "archway.migration.v1",
    entity_type: "subscription",
    source_system: "recharge",
    external_id: "sub-3001",
    source_updated_at: "2026-10-03 18:00:00+00",
    source_created_at: "2026-01-15T10:00:00Z",
    is_deleted: false,
    customer_external_id: "rc-cust-88",
    address_external_id: "rc-addr-99",
    email: "subscriber@pinecrest-roasters.test",
    status: "active",
    sku: "ROAST-WHOLE-12OZ",
    product_title: "Summit Blend Coffee",
    variant_title: "12oz Whole Bean",
    quantity: 2,
    price_minor: 3600,
    currency: "USD",
    charge_interval_frequency: 30,
    order_interval_unit: "day",
    next_charge_scheduled_at: "2026-11-02 14:00:00+00",
    cancelled_at: null,
    cancellation_reason: null,
    payload_json: { recharge_plan: "monthly" },
    ...overrides,
  };
}

function makeTicket(overrides: Partial<MigrationTicketRecordV1> = {}): MigrationTicketRecordV1 {
  return {
    contract_version: "archway.migration.v1",
    entity_type: "ticket",
    source_system: "gorgias",
    external_id: "tkt-4401",
    source_updated_at: "2026-10-04T15:22:10Z",
    source_created_at: "2026-10-04T14:00:00Z",
    is_deleted: false,
    customer_external_id: "gorgias-cust-12",
    customer_email: "care-customer@acme-outdoor.test",
    subject: "Exchange size for Trail Jacket",
    channel: "email",
    status: "closed",
    priority: "normal",
    assignee_email: "agent@acme-outdoor.test",
    tags_json: '["exchange","jacket"]',
    closed_at: "2026-10-04 15:22:00+00",
    last_message_at: "2026-10-04T15:20:00Z",
    payload_json: '{"satisfaction_score":5}',
    ...overrides,
  };
}

function makeReview(overrides: Partial<MigrationReviewRecordV1> = {}): MigrationReviewRecordV1 {
  return {
    contract_version: "archway.migration.v1",
    entity_type: "review",
    source_system: "okendo",
    external_id: "rev-8801",
    source_updated_at: "2026-10-05 09:30:00+00",
    source_created_at: "2026-10-05T09:00:00Z",
    is_deleted: false,
    product_external_id: "prod-trail-pack",
    product_name: "Alpine 28L Daypack",
    reviewer_display_name: "José M.",
    reviewer_email: "reviewer@acme-outdoor.test",
    rating: 5,
    title: "Built for rainy ridges",
    body: "Kept every layer dry on a 14-mile loop.",
    status: "approved",
    sentiment: "positive",
    verified_buyer: true,
    tags_json: ["waterproof", "hiking"],
    payload_json: '{"helpful_votes":7}',
    ...overrides,
  };
}

interface CapturedRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: IncomingHttpHeaders;
  readonly body: string;
}

function captureIo() {
  let stdoutText = "";
  let stderrText = "";
  return {
    stdout: {
      write(chunk: string) {
        stdoutText += chunk;
      },
    },
    stderr: {
      write(chunk: string) {
        stderrText += chunk;
      },
    },
    getStdout: () => stdoutText,
    getStderr: () => stderrText,
  };
}

async function* emptyStream(): AsyncGenerator<string> {
  // yields nothing
}

describe("@archwayai/migration-kit", () => {
  const activeServers: Server[] = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (activeServers.length > 0) {
      const server = activeServers.pop();
      if (server) {
        await new Promise<void>((res, rej) => {
          server.close((err) => (err ? rej(err) : res()));
        });
      }
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir) {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  function makeTempDir(): string {
    const dir = mkdtempSync(join(tmpdir(), "archway-migration-kit-test-"));
    tempDirs.push(dir);
    return dir;
  }

  async function startCaptureServer(
    statusForBatch?: (batchNumber: number) => number,
  ): Promise<{ readonly url: string; readonly requests: CapturedRequest[] }> {
    const requests: CapturedRequest[] = [];
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        requests.push({
          method: req.method ?? "",
          url: req.url ?? "",
          headers: req.headers,
          body,
        });
        const status = statusForBatch ? statusForBatch(requests.length) : 200;
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: status >= 200 && status < 300, batch: requests.length }));
      });
    });
    activeServers.push(server);
    await new Promise<void>((res) => server.listen(0, "127.0.0.1", () => res()));
    const address = server.address();
    if (!address || typeof address === "string") {
      throw new Error("Unexpected server address");
    }
    return {
      url: `http://127.0.0.1:${address.port}/v1/import/canonical-ndjson`,
      requests,
    };
  }

  it("declares zero runtime dependencies and stays 100% synced with contracts/archway-migration-v1.schema.json", () => {
    const pkg = JSON.parse(readFileSync(resolve(PKG_ROOT, "package.json"), "utf8")) as {
      name: string;
      version: string;
      license: string;
      dependencies?: Record<string, string>;
      bin?: Record<string, string>;
    };
    expect(pkg.name).toBe("@archwayai/migration-kit");
    expect(pkg.version).toBe(MIGRATION_CLI_VERSION);
    expect(pkg.license).toBe("Apache-2.0");
    expect(pkg.dependencies).toBeUndefined();
    expect(pkg.bin).toEqual({ "archway-migration-load": "./dist/cli.js" });

    const schema = JSON.parse(
      readFileSync(resolve(PKG_ROOT, "contracts/archway-migration-v1.schema.json"), "utf8"),
    ) as {
      $defs: Record<
        string,
        {
          pattern?: string;
          additionalProperties?: boolean;
          required?: string[];
          properties?: Record<string, { const?: string; enum?: string[] }>;
        }
      >;
    };

    expect(MIGRATION_TIMESTAMP_RE.source).toBe(schema.$defs["nullableTimestamp"]?.pattern);

    const defKeyByEntity = {
      order: "orderRecord",
      customer: "customerRecord",
      event: "eventRecord",
      subscription: "subscriptionRecord",
      ticket: "ticketRecord",
      review: "reviewRecord",
    } as const;

    for (const entityType of MIGRATION_ENTITY_TYPES) {
      const def = schema.$defs[defKeyByEntity[entityType]];
      expect(def).toBeDefined();
      expect(def?.additionalProperties).toBe(false);
      expect(def?.properties?.["contract_version"]?.const).toBe(MIGRATION_CONTRACT_VERSION);
      expect(def?.properties?.["entity_type"]?.const).toBe(entityType);

      const expectedRequired = (def?.required ?? []).toSorted();
      const actualRequired = MIGRATION_ENTITY_REQUIRED_FIELDS[entityType].toSorted();
      expect(actualRequired).toEqual(expectedRequired);
      expect(Object.keys(def?.properties ?? {}).toSorted()).toEqual(expectedRequired);

      const sourceProp = def?.properties?.["source_system"];
      const expectedSources = sourceProp?.enum ?? (sourceProp?.const ? [sourceProp.const] : []);
      expect([...MIGRATION_ENTITY_SOURCE_SYSTEMS[entityType]]).toEqual(expectedSources);
    }
  });

  it("validates all 6 entity types including SQL timestamps, decimal numbers, and JSON strings/objects/arrays", () => {
    const validRecords: MigrationRecordV1[] = [
      makeOrder(),
      makeOrder({ payload_json: { source: "shopify" }, cancelled_at: "2026-10-03 10:00:00-04:00" }),
      makeCustomer({ source_system: "shopify" }),
      makeCustomer({
        source_system: "klaviyo",
        external_id: "klav-prof-1",
        default_address_json: '{"country":"US"}',
        payload_json: { lists: ["newsletter"] },
      }),
      makeEvent({ value_amount: 49.95, properties_json: { sku: "BOOT-10" } }),
      makeEvent({ value_amount: "-12.50" }),
      makeEvent({ value_amount: "1.5e2" }),
      makeEvent({ value_amount: null }),
      makeSubscription(),
      makeTicket(),
      makeTicket({ tags_json: ["priority", "vip"], payload_json: { reopen_count: 1 } }),
      makeReview(),
      makeReview({ tags_json: '["verified","outdoor"]', payload_json: { media_count: 2 } }),
    ];

    for (const record of validRecords) {
      const result = validateMigrationRecord(record);
      expect(result.ok).toBe(true);
      expect(isMigrationRecordV1(record)).toBe(true);
      if (result.ok) {
        expect(result.value).toEqual(record);
      }
    }

    // All nullable fields set to null must validate cleanly.
    const minimalOrder = makeOrder({
      source_updated_at: null,
      source_created_at: null,
      order_number: null,
      order_name: null,
      customer_external_id: null,
      email: null,
      currency: null,
      subtotal_minor: null,
      tax_minor: null,
      shipping_minor: null,
      discount_minor: null,
      total_minor: null,
      financial_status: null,
      fulfillment_status: null,
      cancelled_at: null,
      closed_at: null,
      tags: null,
      note: null,
      payload_json: null,
    });
    expect(validateMigrationRecord(minimalOrder).ok).toBe(true);
  });

  it("strictly rejects schema violations without leaking field values or PII", () => {
    expect(validateMigrationRecord(null).ok).toBe(false);
    expect(validateMigrationRecord([]).ok).toBe(false);
    expect(validateMigrationRecord("raw").ok).toBe(false);
    expect(validateMigrationRecord(new Date()).ok).toBe(false);

    // Wrong contract_version
    const badVersion = validateMigrationRecord({
      ...makeOrder(),
      contract_version: "archway.migration.v2",
    });
    expect(badVersion.ok).toBe(false);

    // Unknown entity_type
    const badEntity = validateMigrationRecord({ ...makeOrder(), entity_type: "invoice" });
    expect(badEntity.ok).toBe(false);

    // Mismatched entity_type + source_system pairings
    const mismatchedPairs = [
      { ...makeOrder(), source_system: "klaviyo" },
      { ...makeCustomer(), source_system: "recharge" },
      { ...makeEvent(), source_system: "shopify" },
      { ...makeSubscription(), source_system: "shopify" },
      { ...makeTicket(), source_system: "shopify" },
      { ...makeReview(), source_system: "gorgias" },
    ];
    for (const bad of mismatchedPairs) {
      expect(validateMigrationRecord(bad).ok).toBe(false);
    }

    // Empty / whitespace external_id
    expect(validateMigrationRecord(makeOrder({ external_id: "" })).ok).toBe(false);
    expect(validateMigrationRecord(makeOrder({ external_id: "   " })).ok).toBe(false);

    // Missing required field
    const missingNote = { ...makeOrder() } as Record<string, unknown>;
    delete missingNote["note"];
    expect(validateMigrationRecord(missingNote).ok).toBe(false);

    // Extra unknown field (additionalProperties: false) & __proto__ own key
    expect(validateMigrationRecord({ ...makeOrder(), extra_key: true }).ok).toBe(false);
    const protoPolluted = JSON.parse(
      `${JSON.stringify(makeOrder()).slice(0, -1)},"__proto__":{"polluted":true}}`,
    ) as unknown;
    expect(validateMigrationRecord(protoPolluted).ok).toBe(false);

    // Non-integer for nullableInteger
    expect(validateMigrationRecord(makeOrder({ order_number: 12.5 })).ok).toBe(false);
    expect(validateMigrationRecord(makeOrder({ total_minor: Number.NaN })).ok).toBe(false);
    expect(validateMigrationRecord(makeOrder({ total_minor: Number.POSITIVE_INFINITY })).ok).toBe(
      false,
    );
    expect(validateMigrationRecord({ ...makeReview(), rating: "5" }).ok).toBe(false);

    // Invalid nullableNumber
    expect(validateMigrationRecord({ ...makeEvent(), value_amount: true }).ok).toBe(false);
    expect(validateMigrationRecord({ ...makeEvent(), value_amount: Number.NaN }).ok).toBe(false);
    expect(validateMigrationRecord({ ...makeEvent(), value_amount: "not-a-decimal" }).ok).toBe(
      false,
    );
    expect(validateMigrationRecord({ ...makeEvent(), value_amount: "" }).ok).toBe(false);

    // Invalid boolean
    expect(validateMigrationRecord({ ...makeOrder(), is_deleted: "false" }).ok).toBe(false);
    expect(validateMigrationRecord({ ...makeReview(), verified_buyer: 1 }).ok).toBe(false);

    // Array passed to nullableJsonObject (both live array and JSON array string)
    expect(
      validateMigrationRecord({ ...makeOrder(), payload_json: ["not", "an", "object"] }).ok,
    ).toBe(false);
    expect(validateMigrationRecord({ ...makeCustomer(), default_address_json: [] }).ok).toBe(false);
    expect(
      validateMigrationRecord({ ...makeEvent(), properties_json: '["array-string"]' }).ok,
    ).toBe(false);
    expect(validateMigrationRecord({ ...makeOrder(), payload_json: "{malformed" }).ok).toBe(false);

    // Object passed to nullableJsonArray (both live object and JSON object string)
    expect(validateMigrationRecord({ ...makeTicket(), tags_json: { tag: "vip" } }).ok).toBe(false);
    expect(validateMigrationRecord({ ...makeReview(), tags_json: '{"tag":"vip"}' }).ok).toBe(false);
    expect(validateMigrationRecord({ ...makeReview(), tags_json: "[malformed" }).ok).toBe(false);

    // Invalid timestamps (regex mismatch + impossible calendar dates)
    const badTimestamps = [
      "2026-13-01T00:00:00Z",
      "2026-10-32 00:00:00+00",
      "2026-02-29T00:00:00Z",
      "2026-04-31T00:00:00Z",
      "2026-10-01T24:00:00Z",
      "2026-10-01T12:60:00Z",
      "2026-10-01T12:00:60Z",
      "2026-10-01T12:00:00+25:00",
      "2026-10-01",
      "not-a-date",
    ];
    for (const badTs of badTimestamps) {
      expect(validateMigrationRecord(makeOrder({ source_updated_at: badTs })).ok).toBe(false);
    }

    // PII values must never appear in validation error messages
    const piiSentinel = "secret-pii-customer@northwind-goods.test";
    const piiErr = validateMigrationRecord({
      ...makeCustomer(),
      email: [piiSentinel],
    });
    expect(piiErr.ok).toBe(false);
    if (!piiErr.ok) {
      expect(piiErr.errors.join(" ")).not.toContain(piiSentinel);
    }
  });

  it("computes deterministic canonical keys, parses UTC timestamps, and enforces monotonic watermarks", () => {
    expect(canonicalMigrationKey("shopify", "ord-1001")).toBe("shopify:ord-1001");
    expect(canonicalMigrationKey(" shopify ", " gid://shopify/Order/9001 ")).toBe(
      "shopify:gid://shopify/Order/9001",
    );
    expect(canonicalMigrationMessageId("klaviyo", "event", "evt-9001")).toBe(
      "canonical:klaviyo:event:evt-9001",
    );

    expect(() => canonicalMigrationKey("", "ord-1")).toThrow(RangeError);
    expect(() => canonicalMigrationKey("shopify", "   ")).toThrow(RangeError);
    expect(() => canonicalMigrationKey("shop:ify", "ord-1")).toThrow(RangeError);
    expect(() => canonicalMigrationKey("shopify", "bad\nid")).toThrow(RangeError);
    expect(() => canonicalMigrationMessageId("shopify", "ord:er", "1")).toThrow(RangeError);

    // Timestamp equivalence across RFC 3339, BigQuery, Postgres, DuckDB, and timezone offsets
    const expectedBase = Date.UTC(2026, 9, 1, 12, 34, 56, 0);
    expect(parseMigrationTimestampMs("2026-10-01T12:34:56Z")).toBe(expectedBase);
    expect(parseMigrationTimestampMs("2026-10-01 12:34:56+00")).toBe(expectedBase);
    expect(parseMigrationTimestampMs("2026-10-01 12:34:56+00:00")).toBe(expectedBase);
    expect(parseMigrationTimestampMs("2026-10-01 12:34:56")).toBe(expectedBase);
    expect(parseMigrationTimestampMs("2026-10-01T14:34:56+02:00")).toBe(expectedBase);
    expect(parseMigrationTimestampMs("2026-10-01T07:34:56-0500")).toBe(expectedBase);
    expect(parseMigrationTimestampMs("2026-10-01 08:34:56-04")).toBe(expectedBase);
    expect(parseMigrationTimestampMs("2026-10-01 12:34:56.123456+00:00")).toBe(
      Date.UTC(2026, 9, 1, 12, 34, 56, 123),
    );
    expect(parseMigrationTimestampMs("2026-10-01T12:34:56.5Z")).toBe(
      Date.UTC(2026, 9, 1, 12, 34, 56, 500),
    );
    expect(parseMigrationTimestampMs("2024-02-29T00:00:00Z")).toBe(Date.UTC(2024, 1, 29, 0, 0, 0));
    expect(parseMigrationTimestampMs("2026-02-29T00:00:00Z")).toBeNull();
    expect(parseMigrationTimestampMs("2026-13-01T00:00:00Z")).toBeNull();
    expect(parseMigrationTimestampMs("2026-10-32T00:00:00Z")).toBeNull();
    expect(parseMigrationTimestampMs(new Date(expectedBase))).toBe(expectedBase);
    expect(parseMigrationTimestampMs(new Date("invalid"))).toBeNull();
    expect(parseMigrationTimestampMs(expectedBase)).toBe(expectedBase);
    expect(parseMigrationTimestampMs(Number.NaN)).toBeNull();
    expect(parseMigrationTimestampMs(null)).toBeNull();
    expect(parseMigrationTimestampMs(undefined)).toBeNull();

    // Monotonic watermark conflict resolution
    // Older historical backfill must NOT overwrite newer Fast-Start API / webhook record
    expect(shouldApplyByWatermark("2026-10-01T12:34:56Z", "2026-10-01 12:34:55+00")).toBe(false);

    // Equal timestamps (even across formats/offsets) -> deterministic idempotent no-op
    expect(shouldApplyByWatermark("2026-10-01T12:34:56Z", "2026-10-01 12:34:56+00")).toBe(false);
    expect(shouldApplyByWatermark("2026-10-01T12:34:56Z", "2026-10-01T14:34:56+02:00")).toBe(false);

    // Newer incoming record applies
    expect(shouldApplyByWatermark("2026-10-01 12:34:56+00", "2026-10-01T12:34:57Z")).toBe(true);
    expect(
      shouldApplyByWatermark(new Date("2026-10-01T12:34:56Z"), Date.UTC(2026, 9, 1, 12, 34, 57)),
    ).toBe(true);

    // Missing existing watermark -> apply (both timestamped and timeless incoming)
    expect(shouldApplyByWatermark(null, "2026-10-01T12:34:56Z")).toBe(true);
    expect(shouldApplyByWatermark(undefined, "2026-10-01 12:34:56+00")).toBe(true);
    expect(shouldApplyByWatermark(null, null)).toBe(true);
    expect(shouldApplyByWatermark(undefined, undefined)).toBe(true);

    // Timeless backfill must NOT clobber an existing timestamped record
    expect(shouldApplyByWatermark("2026-10-01T12:34:56Z", null)).toBe(false);
    expect(shouldApplyByWatermark("2026-10-01T12:34:56Z", undefined)).toBe(false);

    // Unparseable non-null timestamps fail closed
    expect(shouldApplyByWatermark(null, "2026-13-99T00:00:00Z")).toBe(false);
    expect(shouldApplyByWatermark("2026-13-99T00:00:00Z", "2026-10-01T12:34:56Z")).toBe(false);
    expect(shouldApplyByWatermark("2026-10-01T12:34:56Z", "invalid")).toBe(false);
  });

  it("parses buffered and arbitrarily chunked UTF-8 NDJSON streams with accurate line numbers", async () => {
    const order = makeOrder();
    const review = makeReview({
      reviewer_display_name: "José 🏔️",
      body: "Trail tested in café rain — 100% dry.",
    });

    const ndjson = [
      `\uFEFF${JSON.stringify(order)}`,
      "",
      '{"broken_json": "pii-value@northwind.test"',
      JSON.stringify({ ...makeEvent(), source_system: "shopify" }),
      "   ",
      JSON.stringify(review),
    ].join("\r\n");

    // Buffered parse preserves valid lines and records exact line errors without echoing raw PII
    const parsed = parseMigrationNdjson(ndjson);
    expect(parsed.totalLines).toBe(6);
    expect(parsed.blankLines).toBe(2);
    expect(parsed.records).toEqual([order, review]);
    expect(parsed.errors).toHaveLength(2);
    expect(parsed.errors[0]?.line).toBe(3);
    expect(parsed.errors[0]?.kind).toBe("json_parse_error");
    expect(parsed.errors[0]?.errors.join(" ")).not.toContain("pii-value@northwind.test");
    expect(parsed.errors[1]?.line).toBe(4);
    expect(parsed.errors[1]?.kind).toBe("schema_validation_error");

    // Strict mode throws on first bad line
    expect(() => parseMigrationNdjson(ndjson, { strict: true })).toThrow(MigrationNdjsonError);

    // Streaming parse across tiny 5-byte chunks splitting multi-byte UTF-8 and \r\n boundaries
    const fullBytes = Buffer.from(ndjson, "utf8");
    async function* chunkedBytes(): AsyncGenerator<Uint8Array> {
      for (let offset = 0; offset < fullBytes.length; offset += 5) {
        yield fullBytes.subarray(offset, Math.min(offset + 5, fullBytes.length));
      }
    }

    const streamRecords: MigrationRecordV1[] = [];
    const streamErrors: { line: number; kind: string }[] = [];
    for await (const event of parseMigrationNdjsonStream(chunkedBytes())) {
      if (event.ok) {
        streamRecords.push(event.record);
      } else {
        streamErrors.push({ line: event.line, kind: event.error.kind });
      }
    }

    expect(streamRecords).toEqual([order, review]);
    expect(streamErrors).toEqual([
      { line: 3, kind: "json_parse_error" },
      { line: 4, kind: "schema_validation_error" },
    ]);

    // Enforces maxLineBytes on streaming lines
    async function* oversizedStream(): AsyncGenerator<string> {
      yield `${JSON.stringify(order)}\n`;
      yield `${JSON.stringify(review)}\n`;
    }
    const overEvents = [];
    for await (const event of parseMigrationNdjsonStream(oversizedStream(), { maxLineBytes: 64 })) {
      overEvents.push(event);
    }
    expect(overEvents).toHaveLength(2);
    expect(overEvents[0]?.ok).toBe(false);
    if (overEvents[0] && !overEvents[0].ok) {
      expect(overEvents[0].error.kind).toBe("line_too_large");
    }
  });

  it("validates endpoint URLs fail-closed and loads chunked NDJSON batches over HTTP", async () => {
    // Fail-closed URL validation
    expect(validateMigrationEndpointUrl("https://ingest.example.test/v1/import").protocol).toBe(
      "https:",
    );
    expect(validateMigrationEndpointUrl("http://127.0.0.1:4200/v1/import").protocol).toBe("http:");
    for (const badUrl of [
      "",
      "not-a-url",
      "file:///etc/passwd",
      "ftp://example.test/import",
      "javascript:alert(1)",
      "https://user:pass@example.test/import",
      "https://user@example.test/import",
      "https://@example.test/import",
      " https://example.test/import ",
      "https://example.test/import\r\nX-Injected: 1",
    ]) {
      expect(() => validateMigrationEndpointUrl(badUrl)).toThrow(RangeError);
    }

    // Live chunked HTTP delivery against an ephemeral local node:http server
    const { url, requests } = await startCaptureServer();
    const records: MigrationRecordV1[] = [
      makeOrder({ external_id: "ord-1" }),
      makeCustomer({ external_id: "cust-1" }),
      makeEvent({ external_id: "evt-1" }),
      makeSubscription({ external_id: "sub-1" }),
      makeTicket({ external_id: "tkt-1" }),
    ];

    const secretToken = "archway_test_bearer_token_987654";
    async function* recordStream(): AsyncGenerator<string> {
      for (const r of records) {
        yield `${JSON.stringify(r)}\n`;
      }
    }

    const batchEvents: { batchIndex: number; recordCount: number; status: number | null }[] = [];
    const loadResult = await loadCanonicalNdjsonToEndpoint({
      input: recordStream(),
      endpoint: url,
      batchSize: 2,
      token: secretToken,
      onBatch: (b) => {
        batchEvents.push({
          batchIndex: b.batchIndex,
          recordCount: b.recordCount,
          status: b.status,
        });
      },
    });

    expect(loadResult.ok).toBe(true);
    expect(loadResult.dryRun).toBe(false);
    expect(loadResult.validRecords).toBe(5);
    expect(loadResult.invalidRecords).toBe(0);
    expect(loadResult.batchesPlanned).toBe(3);
    expect(loadResult.batchesSent).toBe(3);
    expect(loadResult.recordsSent).toBe(5);
    expect(loadResult.entityCounts).toEqual({
      order: 1,
      customer: 1,
      event: 1,
      subscription: 1,
      ticket: 1,
    });
    expect(batchEvents).toEqual([
      { batchIndex: 1, recordCount: 2, status: 200 },
      { batchIndex: 2, recordCount: 2, status: 200 },
      { batchIndex: 3, recordCount: 1, status: 200 },
    ]);

    expect(requests).toHaveLength(3);
    expect(requests[0]?.method).toBe("POST");
    expect(requests[0]?.headers["content-type"]).toBe("application/x-ndjson");
    expect(requests[0]?.headers["authorization"]).toBe(`Bearer ${secretToken}`);
    expect(requests[0]?.headers["x-archway-migration-contract"]).toBe(MIGRATION_CONTRACT_VERSION);
    expect(requests[0]?.headers["x-archway-migration-batch"]).toBe("1");
    expect(requests[0]?.headers["x-archway-migration-batch-size"]).toBe("2");

    const receivedRecords = requests.flatMap((req) =>
      req.body
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as MigrationRecordV1),
    );
    expect(receivedRecords).toEqual(records);

    // Non-2xx failure throws MigrationLoadHttpError without exposing token or PII
    const failing = await startCaptureServer((batch) => (batch === 2 ? 503 : 200));
    async function* failingStream(): AsyncGenerator<string> {
      for (const r of records) {
        yield `${JSON.stringify(r)}\n`;
      }
    }
    let caughtError: unknown;
    try {
      await loadCanonicalNdjsonToEndpoint({
        input: failingStream(),
        endpoint: failing.url,
        batchSize: 2,
        token: secretToken,
      });
    } catch (err) {
      caughtError = err;
    }
    expect(caughtError).toBeInstanceOf(MigrationLoadHttpError);
    if (caughtError instanceof MigrationLoadHttpError) {
      expect(caughtError.status).toBe(503);
      expect(caughtError.batchIndex).toBe(2);
      expect(caughtError.batchSize).toBe(2);
      expect(caughtError.message).not.toContain(secretToken);
      expect(caughtError.message).not.toContain("buyer@northwind-goods.test");
    }

    // Offline dry-run makes zero network requests
    let fetchCalls = 0;
    async function* dryStream(): AsyncGenerator<string> {
      yield `${JSON.stringify(makeOrder())}\n`;
      yield `${JSON.stringify(makeReview())}\n`;
    }
    const dryRes = await loadCanonicalNdjsonToEndpoint({
      input: dryStream(),
      endpoint: "https://offline.example.test/v1/import/canonical-ndjson",
      batchSize: 1,
      dryRun: true,
      fetchImpl: async () => {
        fetchCalls += 1;
        throw new Error("Should never be called in dryRun mode");
      },
    });
    expect(fetchCalls).toBe(0);
    expect(dryRes.ok).toBe(true);
    expect(dryRes.dryRun).toBe(true);
    expect(dryRes.validRecords).toBe(2);
    expect(dryRes.batchesPlanned).toBe(2);
    expect(dryRes.batchesSent).toBe(0);
    expect(dryRes.recordsSent).toBe(0);
  });

  it("supports CLI --version --json, --help, offline --dry-run, live loading, and never leaks secrets or PII", async () => {
    // --version --json
    const versionIo = captureIo();
    const versionRes = await runMigrationLoadCli(["--version", "--json"], versionIo);
    expect(versionRes.exitCode).toBe(0);
    expect(JSON.parse(versionIo.getStdout())).toEqual({
      schema_version: MIGRATION_CLI_SCHEMA_VERSION,
      name: "@archwayai/migration-kit",
      version: MIGRATION_CLI_VERSION,
      contractVersion: MIGRATION_CONTRACT_VERSION,
    });

    // --help
    const helpIo = captureIo();
    const helpRes = await runMigrationLoadCli(["--help"], helpIo);
    expect(helpRes.exitCode).toBe(0);
    expect(helpIo.getStdout()).toBe(MIGRATION_CLI_HELP);

    // Prepare NDJSON file on disk containing realistic PII fields
    const dir = makeTempDir();
    const cleanFile = join(dir, "clean.ndjson");
    const dirtyFile = join(dir, "dirty.ndjson");
    const piiEmail = "private.buyer@northwind-goods.test";
    const piiName = "Morgan Trailblazer";
    const piiBody = "Private review body text that must never be printed.";

    writeFileSync(
      cleanFile,
      [
        JSON.stringify(makeOrder({ email: piiEmail })),
        JSON.stringify(
          makeReview({ reviewer_display_name: piiName, reviewer_email: piiEmail, body: piiBody }),
        ),
        JSON.stringify(makeSubscription({ email: piiEmail })),
      ].join("\n") + "\n",
      "utf8",
    );

    writeFileSync(
      dirtyFile,
      [
        JSON.stringify(makeOrder({ email: piiEmail })),
        '{"not_json": "private.buyer@northwind-goods.test"',
      ].join("\n") + "\n",
      "utf8",
    );

    // --dry-run succeeds offline even when --token-env is unset, and hides query secrets + PII
    const dryIo = captureIo();
    const dryRes = await runMigrationLoadCli(
      [
        "--file",
        cleanFile,
        "--endpoint",
        "https://offline.example.test/v1/import/canonical-ndjson?api_key=query_secret_xyz",
        "--batch-size",
        "2",
        "--token-env",
        "UNSET_MIGRATION_TOKEN",
        "--dry-run",
        "--json",
      ],
      {
        ...dryIo,
        env: {},
        fetchImpl: async () => {
          throw new Error("dry-run must never call fetch");
        },
      },
    );
    expect(dryRes.exitCode).toBe(0);
    const dryOut = dryIo.getStdout();
    expect(dryOut).not.toContain("query_secret_xyz");
    expect(dryOut).not.toContain(piiEmail);
    expect(dryOut).not.toContain(piiName);
    expect(dryOut).not.toContain(piiBody);
    const dryJson = JSON.parse(dryOut) as Record<string, unknown>;
    expect(dryJson["ok"]).toBe(true);
    expect(dryJson["dryRun"]).toBe(true);
    expect(dryJson["validRecords"]).toBe(3);
    expect(dryJson["invalidRecords"]).toBe(0);
    expect(dryJson["batchesPlanned"]).toBe(2);
    expect(dryJson["batchesSent"]).toBe(0);
    expect(dryJson["endpoint"]).toBe("https://offline.example.test/v1/import/canonical-ndjson");

    // --dry-run with invalid lines returns exitCode 1 and leaks zero PII
    const dirtyIo = captureIo();
    const dirtyRes = await runMigrationLoadCli(
      [
        "--file",
        dirtyFile,
        "--endpoint",
        "https://offline.example.test/v1/import/canonical-ndjson",
        "--dry-run",
      ],
      { ...dirtyIo, env: {} },
    );
    expect(dirtyRes.exitCode).toBe(1);
    expect(dirtyIo.getStdout() + dirtyIo.getStderr()).not.toContain(piiEmail);

    // Live CLI load sends Bearer token from --token-env without ever printing token or PII
    const { url, requests } = await startCaptureServer();
    const secretToken = "super_secret_migration_token_value_12345";
    const liveIo = captureIo();
    const liveRes = await runMigrationLoadCli(
      [
        "--file",
        cleanFile,
        "--endpoint",
        url,
        "--batch-size",
        "2",
        "--token-env",
        "MIGRATION_LOAD_TOKEN",
      ],
      {
        ...liveIo,
        env: { MIGRATION_LOAD_TOKEN: secretToken },
      },
    );
    expect(liveRes.exitCode).toBe(0);
    expect(requests).toHaveLength(2);
    expect(requests[0]?.headers["authorization"]).toBe(`Bearer ${secretToken}`);
    const combinedLiveOut = liveIo.getStdout() + liveIo.getStderr();
    expect(combinedLiveOut).not.toContain(secretToken);
    expect(combinedLiveOut).not.toContain(piiEmail);
    expect(combinedLiveOut).not.toContain(piiName);
    expect(combinedLiveOut).not.toContain(piiBody);

    // Fail-closed CLI argument errors return exitCode 2
    const badEndpointIo = captureIo();
    const badEndpointRes = await runMigrationLoadCli(
      ["--file", cleanFile, "--endpoint", "https://user:pass@example.test/import", "--dry-run"],
      badEndpointIo,
    );
    expect(badEndpointRes.exitCode).toBe(2);
    expect(badEndpointIo.getStderr()).not.toContain("pass");

    const missingTokenIo = captureIo();
    const missingTokenRes = await runMigrationLoadCli(
      ["--file", cleanFile, "--endpoint", url, "--token-env", "MISSING_VAR"],
      { ...missingTokenIo, env: {} },
    );
    expect(missingTokenRes.exitCode).toBe(2);

    const badBatchIo = captureIo();
    expect(
      (
        await runMigrationLoadCli(
          ["--file", cleanFile, "--endpoint", url, "--batch-size", "0", "--dry-run"],
          badBatchIo,
        )
      ).exitCode,
    ).toBe(2);

    const unknownFlagIo = captureIo();
    expect((await runMigrationLoadCli(["--bogus-flag"], unknownFlagIo)).exitCode).toBe(2);

    const badEnvNameIo = captureIo();
    expect(
      (
        await runMigrationLoadCli(
          ["--file", cleanFile, "--endpoint", url, "--token-env", "BAD-ENV", "--dry-run"],
          badEnvNameIo,
        )
      ).exitCode,
    ).toBe(2);

    const strictDirtyIo = captureIo();
    expect(
      (
        await runMigrationLoadCli(
          ["--file", dirtyFile, "--endpoint", url, "--dry-run", "--strict"],
          strictDirtyIo,
        )
      ).exitCode,
    ).toBe(1);

    const missingFileIo = captureIo();
    expect(
      (
        await runMigrationLoadCli(
          ["--file", join(dir, "does-not-exist.ndjson"), "--endpoint", url, "--dry-run"],
          missingFileIo,
        )
      ).exitCode,
    ).toBe(1);
  });

  it("handles empty NDJSON inputs, loader option validation, and compiled CLI binary execution", async () => {
    expect(parseMigrationNdjson("")).toEqual({
      records: [],
      errors: [],
      totalLines: 0,
      blankLines: 0,
    });
    expect(parseMigrationNdjson("\n  \r\n")).toEqual({
      records: [],
      errors: [],
      totalLines: 2,
      blankLines: 2,
    });

    await expect(
      loadCanonicalNdjsonToEndpoint({
        endpoint: "https://example.test/import",
      }),
    ).rejects.toThrow(RangeError);

    await expect(
      loadCanonicalNdjsonToEndpoint({
        filePath: "/tmp/a.ndjson",
        input: emptyStream(),
        endpoint: "https://example.test/import",
      }),
    ).rejects.toThrow(RangeError);

    await expect(
      loadCanonicalNdjsonToEndpoint({
        input: emptyStream(),
        endpoint: "https://example.test/import",
        batchSize: 0,
        dryRun: true,
      }),
    ).rejects.toThrow(RangeError);

    await expect(
      loadCanonicalNdjsonToEndpoint({
        input: emptyStream(),
        endpoint: "https://example.test/import",
        headers: { Authorization: "Bearer override" },
        dryRun: true,
      }),
    ).rejects.toThrow(RangeError);

    // Execute compiled dist/cli.js directly if built (always true in pnpm verify)
    const compiledCli = resolve(PKG_ROOT, "dist/cli.js");
    if (existsSync(compiledCli)) {
      const dir = makeTempDir();
      const sampleFile = join(dir, "sample.ndjson");
      writeFileSync(sampleFile, `${JSON.stringify(makeOrder())}\n`, "utf8");

      const verOut = execFileSync(process.execPath, [compiledCli, "--version", "--json"], {
        encoding: "utf8",
      });
      expect(JSON.parse(verOut)).toEqual({
        schema_version: MIGRATION_CLI_SCHEMA_VERSION,
        name: "@archwayai/migration-kit",
        version: MIGRATION_CLI_VERSION,
        contractVersion: MIGRATION_CONTRACT_VERSION,
      });

      const dryOut = execFileSync(
        process.execPath,
        [
          compiledCli,
          "--file",
          sampleFile,
          "--endpoint",
          "https://offline.example.test/v1/import/canonical-ndjson",
          "--dry-run",
          "--json",
        ],
        { encoding: "utf8" },
      );
      const parsedDry = JSON.parse(dryOut) as Record<string, unknown>;
      expect(parsedDry["ok"]).toBe(true);
      expect(parsedDry["validRecords"]).toBe(1);
      expect(parsedDry["batchesPlanned"]).toBe(1);
      expect(parsedDry["batchesSent"]).toBe(0);
    }
  });
});

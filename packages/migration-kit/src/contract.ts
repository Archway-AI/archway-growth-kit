// Exact TypeScript types and strict Draft 2020-12 runtime validator for `archway.migration.v1`.
import { hasControlCharacters, parseMigrationTimestampMs } from "./watermark.ts";

export const MIGRATION_CONTRACT_VERSION = "archway.migration.v1" as const;

export const MIGRATION_ENTITY_TYPES = [
  "order",
  "customer",
  "event",
  "subscription",
  "ticket",
  "review",
] as const;

export type MigrationEntityType = (typeof MIGRATION_ENTITY_TYPES)[number];

export const MIGRATION_SOURCE_SYSTEMS = [
  "shopify",
  "klaviyo",
  "recharge",
  "gorgias",
  "okendo",
] as const;

export type MigrationSourceSystem = (typeof MIGRATION_SOURCE_SYSTEMS)[number];

export const MIGRATION_ENTITY_SOURCE_SYSTEMS = {
  order: ["shopify"],
  customer: ["shopify", "klaviyo"],
  event: ["klaviyo"],
  subscription: ["recharge"],
  ticket: ["gorgias"],
  review: ["okendo"],
} as const satisfies Readonly<Record<MigrationEntityType, readonly MigrationSourceSystem[]>>;

export type NullableString = string | null;
export type NullableInteger = number | null;
export type NullableNumber = number | string | null;
export type NullableBoolean = boolean | null;
export type NullableTimestamp = string | null;
export type NullableJsonObject = string | Readonly<Record<string, unknown>> | null;
export type NullableJsonArray = string | readonly unknown[] | null;

export interface MigrationRecordEnvelope {
  readonly contract_version: typeof MIGRATION_CONTRACT_VERSION;
  readonly entity_type: MigrationEntityType;
  readonly source_system: MigrationSourceSystem;
  readonly external_id: string;
  readonly source_updated_at: NullableTimestamp;
  readonly source_created_at: NullableTimestamp;
  readonly is_deleted: boolean;
}

export interface MigrationOrderRecordV1 extends MigrationRecordEnvelope {
  readonly entity_type: "order";
  readonly source_system: "shopify";
  readonly order_number: NullableInteger;
  readonly order_name: NullableString;
  readonly customer_external_id: NullableString;
  readonly email: NullableString;
  readonly currency: NullableString;
  readonly subtotal_minor: NullableInteger;
  readonly tax_minor: NullableInteger;
  readonly shipping_minor: NullableInteger;
  readonly discount_minor: NullableInteger;
  readonly total_minor: NullableInteger;
  readonly financial_status: NullableString;
  readonly fulfillment_status: NullableString;
  readonly cancelled_at: NullableTimestamp;
  readonly closed_at: NullableTimestamp;
  readonly tags: NullableString;
  readonly note: NullableString;
  readonly payload_json: NullableJsonObject;
}

export interface MigrationCustomerRecordV1 extends MigrationRecordEnvelope {
  readonly entity_type: "customer";
  readonly source_system: "shopify" | "klaviyo";
  readonly email: NullableString;
  readonly phone: NullableString;
  readonly first_name: NullableString;
  readonly last_name: NullableString;
  readonly accepts_email_marketing: NullableBoolean;
  readonly accepts_sms_marketing: NullableBoolean;
  readonly orders_count: NullableInteger;
  readonly total_spent_minor: NullableInteger;
  readonly currency: NullableString;
  readonly tags: NullableString;
  readonly default_address_json: NullableJsonObject;
  readonly payload_json: NullableJsonObject;
}

export interface MigrationEventRecordV1 extends MigrationRecordEnvelope {
  readonly entity_type: "event";
  readonly source_system: "klaviyo";
  readonly event_name: NullableString;
  readonly metric_external_id: NullableString;
  readonly person_external_id: NullableString;
  readonly campaign_external_id: NullableString;
  readonly flow_external_id: NullableString;
  readonly flow_message_external_id: NullableString;
  readonly occurred_at: NullableTimestamp;
  readonly value_amount: NullableNumber;
  readonly properties_json: NullableJsonObject;
}

export interface MigrationSubscriptionRecordV1 extends MigrationRecordEnvelope {
  readonly entity_type: "subscription";
  readonly source_system: "recharge";
  readonly customer_external_id: NullableString;
  readonly address_external_id: NullableString;
  readonly email: NullableString;
  readonly status: NullableString;
  readonly sku: NullableString;
  readonly product_title: NullableString;
  readonly variant_title: NullableString;
  readonly quantity: NullableInteger;
  readonly price_minor: NullableInteger;
  readonly currency: NullableString;
  readonly charge_interval_frequency: NullableInteger;
  readonly order_interval_unit: NullableString;
  readonly next_charge_scheduled_at: NullableTimestamp;
  readonly cancelled_at: NullableTimestamp;
  readonly cancellation_reason: NullableString;
  readonly payload_json: NullableJsonObject;
}

export interface MigrationTicketRecordV1 extends MigrationRecordEnvelope {
  readonly entity_type: "ticket";
  readonly source_system: "gorgias";
  readonly customer_external_id: NullableString;
  readonly customer_email: NullableString;
  readonly subject: NullableString;
  readonly channel: NullableString;
  readonly status: NullableString;
  readonly priority: NullableString;
  readonly assignee_email: NullableString;
  readonly tags_json: NullableJsonArray;
  readonly closed_at: NullableTimestamp;
  readonly last_message_at: NullableTimestamp;
  readonly payload_json: NullableJsonObject;
}

export interface MigrationReviewRecordV1 extends MigrationRecordEnvelope {
  readonly entity_type: "review";
  readonly source_system: "okendo";
  readonly product_external_id: NullableString;
  readonly product_name: NullableString;
  readonly reviewer_display_name: NullableString;
  readonly reviewer_email: NullableString;
  readonly rating: NullableInteger;
  readonly title: NullableString;
  readonly body: NullableString;
  readonly status: NullableString;
  readonly sentiment: NullableString;
  readonly verified_buyer: NullableBoolean;
  readonly tags_json: NullableJsonArray;
  readonly payload_json: NullableJsonObject;
}

export type MigrationRecordV1 =
  | MigrationOrderRecordV1
  | MigrationCustomerRecordV1
  | MigrationEventRecordV1
  | MigrationSubscriptionRecordV1
  | MigrationTicketRecordV1
  | MigrationReviewRecordV1;

export type MigrationValidationResult =
  | { readonly ok: true; readonly value: MigrationRecordV1 }
  | { readonly ok: false; readonly errors: readonly string[] };

type FieldKind =
  | "nullableString"
  | "nullableInteger"
  | "nullableNumber"
  | "nullableBoolean"
  | "nullableTimestamp"
  | "nullableJsonObject"
  | "nullableJsonArray";

const ENVELOPE_FIELDS = [
  "contract_version",
  "entity_type",
  "source_system",
  "external_id",
  "source_updated_at",
  "source_created_at",
  "is_deleted",
] as const;

const ENTITY_FIELD_SPECS: Readonly<
  Record<MigrationEntityType, Readonly<Record<string, FieldKind>>>
> = {
  order: {
    order_number: "nullableInteger",
    order_name: "nullableString",
    customer_external_id: "nullableString",
    email: "nullableString",
    currency: "nullableString",
    subtotal_minor: "nullableInteger",
    tax_minor: "nullableInteger",
    shipping_minor: "nullableInteger",
    discount_minor: "nullableInteger",
    total_minor: "nullableInteger",
    financial_status: "nullableString",
    fulfillment_status: "nullableString",
    cancelled_at: "nullableTimestamp",
    closed_at: "nullableTimestamp",
    tags: "nullableString",
    note: "nullableString",
    payload_json: "nullableJsonObject",
  },
  customer: {
    email: "nullableString",
    phone: "nullableString",
    first_name: "nullableString",
    last_name: "nullableString",
    accepts_email_marketing: "nullableBoolean",
    accepts_sms_marketing: "nullableBoolean",
    orders_count: "nullableInteger",
    total_spent_minor: "nullableInteger",
    currency: "nullableString",
    tags: "nullableString",
    default_address_json: "nullableJsonObject",
    payload_json: "nullableJsonObject",
  },
  event: {
    event_name: "nullableString",
    metric_external_id: "nullableString",
    person_external_id: "nullableString",
    campaign_external_id: "nullableString",
    flow_external_id: "nullableString",
    flow_message_external_id: "nullableString",
    occurred_at: "nullableTimestamp",
    value_amount: "nullableNumber",
    properties_json: "nullableJsonObject",
  },
  subscription: {
    customer_external_id: "nullableString",
    address_external_id: "nullableString",
    email: "nullableString",
    status: "nullableString",
    sku: "nullableString",
    product_title: "nullableString",
    variant_title: "nullableString",
    quantity: "nullableInteger",
    price_minor: "nullableInteger",
    currency: "nullableString",
    charge_interval_frequency: "nullableInteger",
    order_interval_unit: "nullableString",
    next_charge_scheduled_at: "nullableTimestamp",
    cancelled_at: "nullableTimestamp",
    cancellation_reason: "nullableString",
    payload_json: "nullableJsonObject",
  },
  ticket: {
    customer_external_id: "nullableString",
    customer_email: "nullableString",
    subject: "nullableString",
    channel: "nullableString",
    status: "nullableString",
    priority: "nullableString",
    assignee_email: "nullableString",
    tags_json: "nullableJsonArray",
    closed_at: "nullableTimestamp",
    last_message_at: "nullableTimestamp",
    payload_json: "nullableJsonObject",
  },
  review: {
    product_external_id: "nullableString",
    product_name: "nullableString",
    reviewer_display_name: "nullableString",
    reviewer_email: "nullableString",
    rating: "nullableInteger",
    title: "nullableString",
    body: "nullableString",
    status: "nullableString",
    sentiment: "nullableString",
    verified_buyer: "nullableBoolean",
    tags_json: "nullableJsonArray",
    payload_json: "nullableJsonObject",
  },
};

export const MIGRATION_ENTITY_REQUIRED_FIELDS: Readonly<
  Record<MigrationEntityType, readonly string[]>
> = {
  order: [...ENVELOPE_FIELDS, ...Object.keys(ENTITY_FIELD_SPECS.order)],
  customer: [...ENVELOPE_FIELDS, ...Object.keys(ENTITY_FIELD_SPECS.customer)],
  event: [...ENVELOPE_FIELDS, ...Object.keys(ENTITY_FIELD_SPECS.event)],
  subscription: [...ENVELOPE_FIELDS, ...Object.keys(ENTITY_FIELD_SPECS.subscription)],
  ticket: [...ENVELOPE_FIELDS, ...Object.keys(ENTITY_FIELD_SPECS.ticket)],
  review: [...ENVELOPE_FIELDS, ...Object.keys(ENTITY_FIELD_SPECS.review)],
};

const ENTITY_ALLOWED_KEY_SETS: Readonly<Record<MigrationEntityType, ReadonlySet<string>>> = {
  order: new Set(MIGRATION_ENTITY_REQUIRED_FIELDS.order),
  customer: new Set(MIGRATION_ENTITY_REQUIRED_FIELDS.customer),
  event: new Set(MIGRATION_ENTITY_REQUIRED_FIELDS.event),
  subscription: new Set(MIGRATION_ENTITY_REQUIRED_FIELDS.subscription),
  ticket: new Set(MIGRATION_ENTITY_REQUIRED_FIELDS.ticket),
  review: new Set(MIGRATION_ENTITY_REQUIRED_FIELDS.review),
};

const DECIMAL_NUMBER_STRING_RE = /^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$/;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

function hasOwn(obj: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function isEntityType(value: unknown): value is MigrationEntityType {
  return typeof value === "string" && (MIGRATION_ENTITY_TYPES as readonly string[]).includes(value);
}

function formatSafeKeyLabel(key: string): string {
  const truncated = key.length > 64 ? `${key.slice(0, 64)}...` : key;
  return hasControlCharacters(truncated) ? "<invalid-key>" : truncated;
}

function validateField(key: string, value: unknown, kind: FieldKind, errors: string[]): void {
  switch (kind) {
    case "nullableString":
      if (value !== null && typeof value !== "string") {
        errors.push(`Field '${key}' must be a string or null.`);
      }
      return;
    case "nullableInteger":
      if (value !== null && (typeof value !== "number" || !Number.isInteger(value))) {
        errors.push(`Field '${key}' must be an integer or null.`);
      }
      return;
    case "nullableNumber":
      if (value === null) {
        return;
      }
      if (typeof value === "number") {
        if (!Number.isFinite(value)) {
          errors.push(`Field '${key}' must be a finite number, decimal string, or null.`);
        }
        return;
      }
      if (typeof value === "string") {
        if (!DECIMAL_NUMBER_STRING_RE.test(value)) {
          errors.push(`Field '${key}' must be a finite number, decimal string, or null.`);
        }
        return;
      }
      errors.push(`Field '${key}' must be a finite number, decimal string, or null.`);
      return;
    case "nullableBoolean":
      if (value !== null && typeof value !== "boolean") {
        errors.push(`Field '${key}' must be a boolean or null.`);
      }
      return;
    case "nullableTimestamp":
      if (value === null) {
        return;
      }
      if (typeof value !== "string" || parseMigrationTimestampMs(value) === null) {
        errors.push(`Field '${key}' must be a valid RFC 3339 or SQL UTC timestamp string or null.`);
      }
      return;
    case "nullableJsonObject":
      if (value === null || isPlainObject(value)) {
        return;
      }
      if (typeof value === "string") {
        try {
          const parsed: unknown = JSON.parse(value);
          if (isPlainObject(parsed)) {
            return;
          }
        } catch {
          // Fall through to structured error without echoing input content.
        }
      }
      errors.push(`Field '${key}' must be a JSON object, JSON object string, or null.`);
      return;
    case "nullableJsonArray":
      if (value === null || Array.isArray(value)) {
        return;
      }
      if (typeof value === "string") {
        try {
          const parsed: unknown = JSON.parse(value);
          if (Array.isArray(parsed)) {
            return;
          }
        } catch {
          // Fall through to structured error without echoing input content.
        }
      }
      errors.push(`Field '${key}' must be a JSON array, JSON array string, or null.`);
      return;
  }
}

/**
 * Strictly validates an unknown input value against the `archway.migration.v1`
 * Draft 2020-12 JSON Schema (`additionalProperties: false`, all required fields present,
 * exact entity/source pairings, and calendar-valid UTC timestamps).
 *
 * Validation error messages never echo raw field values so PII is never leaked.
 */
export function validateMigrationRecord(input: unknown): MigrationValidationResult {
  if (!isPlainObject(input)) {
    return {
      ok: false,
      errors: ["Migration record must be a plain JSON object."],
    };
  }

  const errors: string[] = [];

  if (!hasOwn(input, "contract_version")) {
    errors.push("Missing required field 'contract_version'.");
  } else if (input["contract_version"] !== MIGRATION_CONTRACT_VERSION) {
    errors.push(`Field 'contract_version' must equal '${MIGRATION_CONTRACT_VERSION}'.`);
  }

  const rawEntityType = hasOwn(input, "entity_type") ? input["entity_type"] : undefined;
  if (!hasOwn(input, "entity_type")) {
    errors.push("Missing required field 'entity_type'.");
  } else if (!isEntityType(rawEntityType)) {
    errors.push(`Field 'entity_type' must be one of: ${MIGRATION_ENTITY_TYPES.join(", ")}.`);
  }

  if (!hasOwn(input, "source_system")) {
    errors.push("Missing required field 'source_system'.");
  } else if (typeof input["source_system"] !== "string") {
    errors.push("Field 'source_system' must be a string.");
  } else if (isEntityType(rawEntityType)) {
    const allowedSources = MIGRATION_ENTITY_SOURCE_SYSTEMS[rawEntityType] as readonly string[];
    if (!allowedSources.includes(input["source_system"])) {
      errors.push(
        `Field 'source_system' for entity_type '${rawEntityType}' must be one of: ${allowedSources.join(", ")}.`,
      );
    }
  } else if (!(MIGRATION_SOURCE_SYSTEMS as readonly string[]).includes(input["source_system"])) {
    errors.push(`Field 'source_system' must be one of: ${MIGRATION_SOURCE_SYSTEMS.join(", ")}.`);
  }

  if (!hasOwn(input, "external_id")) {
    errors.push("Missing required field 'external_id'.");
  } else {
    const extId = input["external_id"];
    if (typeof extId !== "string" || extId.trim().length === 0) {
      errors.push("Field 'external_id' must be a non-empty string.");
    }
  }

  if (!hasOwn(input, "source_updated_at")) {
    errors.push("Missing required field 'source_updated_at'.");
  } else {
    validateField("source_updated_at", input["source_updated_at"], "nullableTimestamp", errors);
  }

  if (!hasOwn(input, "source_created_at")) {
    errors.push("Missing required field 'source_created_at'.");
  } else {
    validateField("source_created_at", input["source_created_at"], "nullableTimestamp", errors);
  }

  if (!hasOwn(input, "is_deleted")) {
    errors.push("Missing required field 'is_deleted'.");
  } else if (typeof input["is_deleted"] !== "boolean") {
    errors.push("Field 'is_deleted' must be a boolean.");
  }

  if (!isEntityType(rawEntityType)) {
    return { ok: false, errors };
  }

  const fieldSpecs = ENTITY_FIELD_SPECS[rawEntityType];
  const allowedKeys = ENTITY_ALLOWED_KEY_SETS[rawEntityType];

  for (const [fieldName, fieldKind] of Object.entries(fieldSpecs)) {
    if (!hasOwn(input, fieldName)) {
      errors.push(`Missing required field '${fieldName}'.`);
    } else {
      validateField(fieldName, input[fieldName], fieldKind, errors);
    }
  }

  for (const key of Object.keys(input)) {
    if (!allowedKeys.has(key)) {
      errors.push(
        `Unexpected property '${formatSafeKeyLabel(key)}' is not allowed for entity_type '${rawEntityType}'.`,
      );
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  // Return a clean own-property copy restricted strictly to validated schema keys.
  const copy: Record<string, unknown> = {};
  for (const key of MIGRATION_ENTITY_REQUIRED_FIELDS[rawEntityType]) {
    copy[key] = input[key];
  }

  return {
    ok: true,
    value: copy as unknown as MigrationRecordV1,
  };
}

/** Type guard returning true when `input` strictly conforms to `archway.migration.v1`. */
export function isMigrationRecordV1(input: unknown): input is MigrationRecordV1 {
  return validateMigrationRecord(input).ok;
}

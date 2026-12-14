// Core types, IDs-only PII guard, and WorkflowPort contract for @archwayai/workflow-kit.

export type WorkflowStatus =
  | "queued"
  | "running"
  | "sleeping"
  | "waiting_signal"
  | "completed"
  | "failed"
  | "cancelled"
  | "unknown_interrupted";

export type StepStatus = "started" | "completed" | "failed" | "unknown";

export interface StartWorkflowRequest<P extends Record<string, unknown> = Record<string, unknown>> {
  readonly workspaceId: string;
  readonly workflowName: string;
  readonly idempotencyKey: string;
  readonly input: P;
  readonly runAt?: Date;
}

export interface StartWorkflowResult {
  readonly runId: string;
  readonly created: boolean;
}

export interface WorkflowRunRecord {
  readonly runId: string;
  readonly workspaceId: string;
  readonly workflowName: string;
  readonly idempotencyKey: string;
  readonly status: WorkflowStatus;
  readonly input: Record<string, unknown>;
  readonly output: unknown;
  readonly errorMessage: string | null;
  readonly wakeAt: Date | null;
  readonly waitingSignal: string | null;
  readonly leaseOwner: string | null;
  readonly leaseExpiresAt: Date | null;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface StepOptions {
  /**
   * Set true for external side effects (sending email/SMS/webhook, issuing coupons).
   * If the worker crashes mid-step before recording completion, recovery transitions the step
   * to `unknown` and halts the run as `unknown_interrupted` instead of auto-retrying.
   */
  readonly sideEffect?: boolean;
  /** Max attempts for non-side-effect (idempotent) steps. Ignored when sideEffect is true. Default: 3. */
  readonly maxAttempts?: number;
}

export interface WorkflowStepContext {
  readonly runId: string;
  readonly workspaceId: string;
  /**
   * Executes or replays a durable step.
   * Return values must be JSON-safe (primitives, plain objects, arrays); top-level `undefined`
   * (e.g. `void` steps) normalizes to `null` identically across first execution and replay.
   * Non-JSON values (`Date`, `Map`, `Set`, `BigInt`, `NaN`/`Infinity`, functions, symbols,
   * circular references) throw `InvalidStepResultError`.
   */
  step<T>(stepId: string, fn: () => Promise<T>, options?: StepOptions): Promise<T>;
  sleep(stepId: string, durationMs: number): Promise<void>;
  waitForSignal<T = Record<string, unknown>>(
    stepId: string,
    signalName: string,
    timeoutMs?: number,
  ): Promise<T | null>;
}

export type WorkflowHandler<
  P extends Record<string, unknown> = Record<string, unknown>,
  R = unknown,
> = (input: P, ctx: WorkflowStepContext) => Promise<R>;

export interface WorkflowPort {
  start<P extends Record<string, unknown>>(
    request: StartWorkflowRequest<P>,
  ): Promise<StartWorkflowResult>;
  signal(runId: string, signalName: string, payload?: Record<string, unknown>): Promise<boolean>;
  cancel(runId: string, reason?: string): Promise<boolean>;
  getRun(runId: string): Promise<WorkflowRunRecord | null>;
}

/** Structural SQL client interface satisfied directly by `pg.Pool` and `pg.Client`. */
export interface SqlQueryResult<R extends Record<string, unknown> = Record<string, unknown>> {
  readonly rows: readonly R[];
  readonly rowCount: number | null;
}

export interface SqlClient {
  query<R extends Record<string, unknown> = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<SqlQueryResult<R>>;
}

export class ForbiddenPayloadError extends Error {
  readonly forbiddenPath: string;

  constructor(path: string, reason?: string) {
    super(
      reason ??
        `Workflow payload rejected at "${path}": workflow inputs and signals must carry IDs and metadata only (no PII, secrets, or message bodies).`,
    );
    this.name = "ForbiddenPayloadError";
    this.forbiddenPath = path;
  }
}

export class InvalidStepResultError extends Error {
  readonly resultPath: string;

  constructor(path: string, detail: string) {
    super(`Step result rejected at "${path}": ${detail}`);
    this.name = "InvalidStepResultError";
    this.resultPath = path;
  }
}

export class InterruptedSideEffectError extends Error {
  readonly runId: string;
  readonly stepId: string;

  constructor(runId: string, stepId: string, message?: string) {
    super(
      message ??
        `Side-effect step "${stepId}" on workflow run "${runId}" was interrupted mid-execution; marked unknown and will not auto-retry.`,
    );
    this.name = "InterruptedSideEffectError";
    this.runId = runId;
    this.stepId = stepId;
  }
}

export class UnacknowledgedSideEffectError extends InterruptedSideEffectError {
  readonly causeError: unknown;

  constructor(runId: string, stepId: string, cause?: unknown) {
    const detail =
      cause instanceof Error
        ? cause.message
        : cause !== undefined
          ? String(cause)
          : "checkpoint acknowledgment failed";
    super(
      runId,
      stepId,
      `Side-effect step "${stepId}" on workflow run "${runId}" completed its callback, but checkpoint persistence was unacknowledged (${detail}); marked unknown_interrupted without retrying.`,
    );
    this.name = "UnacknowledgedSideEffectError";
    this.causeError = cause;
  }
}

const MAX_PAYLOAD_DEPTH = 8;

const FORBIDDEN_PAYLOAD_KEYS = new Set([
  "email",
  "emails",
  "email_address",
  "emailaddress",
  "email_addresses",
  "emailaddresses",
  "to_email",
  "toemail",
  "from_email",
  "fromemail",
  "recipient_email",
  "recipientemail",
  "sender_email",
  "senderemail",
  "customer_email",
  "customeremail",
  "user_email",
  "useremail",
  "contact_email",
  "contactemail",
  "reply_to",
  "replyto",
  "reply_to_email",
  "replytoemail",
  "phone",
  "phones",
  "phone_number",
  "phonenumber",
  "phone_numbers",
  "phonenumbers",
  "first_name",
  "firstname",
  "last_name",
  "lastname",
  "full_name",
  "fullname",
  "address",
  "addresses",
  "street",
  "streets",
  "postal_code",
  "postalcode",
  "postal_codes",
  "postalcodes",
  "zip_code",
  "zipcode",
  "zip_codes",
  "zipcodes",
  "ip",
  "ips",
  "ip_address",
  "ipaddress",
  "ip_addresses",
  "ipaddresses",
  "password",
  "passwords",
  "passwd",
  "passphrase",
  "secret",
  "secrets",
  "api_key",
  "apikey",
  "private_key",
  "privatekey",
  "secret_key",
  "secretkey",
  "signing_key",
  "signingkey",
  "encryption_key",
  "encryptionkey",
  "master_key",
  "masterkey",
  "access_token",
  "accesstoken",
  "refresh_token",
  "refreshtoken",
  "push_token",
  "pushtoken",
  "auth_token",
  "authtoken",
  "bearer_token",
  "bearertoken",
  "session_token",
  "sessiontoken",
  "id_token",
  "idtoken",
  "csrf_token",
  "csrftoken",
  "unsubscribe_token",
  "unsubscribetoken",
  "tax_id",
  "taxid",
  "tax_ids",
  "taxids",
  "ssn",
  "ssns",
  "ssn_id",
  "ssnid",
  "ssn_ids",
  "ssnids",
  "social_security",
  "social_security_number",
  "social_security_numbers",
  "card_number",
  "cardnumber",
  "card_numbers",
  "cardnumbers",
  "credit_card",
  "creditcard",
  "credit_cards",
  "creditcards",
  "cvv",
  "cvc",
  "bank_account",
  "bankaccount",
  "bank_accounts",
  "bankaccounts",
  "routing_number",
  "routingnumber",
  "routing_numbers",
  "routingnumbers",
  "date_of_birth",
  "dateofbirth",
  "dates_of_birth",
  "datesofbirth",
  "birth_date",
  "birthdate",
  "birth_dates",
  "birthdates",
  "html",
  "compiled_html",
  "compiledhtml",
  "body",
  "bodies",
  "message_body",
  "messagebody",
  "message_bodies",
  "messagebodies",
  "text",
  "texts",
  "message_text",
  "messagetext",
  "plain_text",
  "plaintext",
]);

const SAFE_BOOLEAN_PREFIXES = new Set([
  "has",
  "is",
  "can",
  "should",
  "require",
  "requires",
  "allow",
  "allows",
  "enable",
  "enabled",
  "send",
  "use",
]);

const SENSITIVE_SUFFIX_SEGMENTS = new Set([
  "email",
  "emails",
  "phone",
  "phones",
  "mobile",
  "mobiles",
  "telephone",
  "telephones",
  "tel",
  "address",
  "addresses",
  "street",
  "streets",
  "password",
  "passwords",
  "passwd",
  "passphrase",
  "pwd",
  "secret",
  "secrets",
  "token",
  "tokens",
  "credential",
  "credentials",
  "authorization",
  "cookie",
  "cookies",
  "card",
  "cards",
  "cvv",
  "cvc",
  "bearer",
  "html",
  "body",
  "bodies",
  "text",
  "texts",
  "ssn",
  "ssns",
  "ip",
  "ips",
]);

const SENSITIVE_BOOLEAN_SUFFIXES = new Set([
  "verified",
  "subscribed",
  "confirmed",
  "enabled",
  "present",
  "valid",
]);

const SENSITIVE_COMPOUND_SUFFIXES = new Set([
  "first_name",
  "first_names",
  "last_name",
  "last_names",
  "full_name",
  "full_names",
  "given_name",
  "given_names",
  "family_name",
  "family_names",
  "middle_name",
  "middle_names",
  "maiden_name",
  "maiden_names",
  "customer_name",
  "customer_names",
  "recipient_name",
  "recipient_names",
  "contact_name",
  "contact_names",
  "billing_name",
  "billing_names",
  "shipping_name",
  "shipping_names",
  "cardholder_name",
  "cardholder_names",
  "phone_number",
  "phone_numbers",
  "mobile_number",
  "mobile_numbers",
  "card_number",
  "card_numbers",
  "account_number",
  "account_numbers",
  "routing_number",
  "routing_numbers",
  "tax_id",
  "tax_ids",
  "ssn_id",
  "ssn_ids",
  "social_security",
  "social_security_number",
  "social_security_numbers",
  "credit_card",
  "credit_cards",
  "bank_account",
  "bank_accounts",
  "postal_code",
  "postal_codes",
  "zip_code",
  "zip_codes",
  "date_of_birth",
  "dates_of_birth",
  "birth_date",
  "birth_dates",
  "email_address",
  "email_addresses",
  "reply_to",
  "ip_address",
  "ip_addresses",
  "api_key",
  "api_keys",
  "private_key",
  "private_keys",
  "secret_key",
  "secret_keys",
  "signing_key",
  "signing_keys",
  "encryption_key",
  "encryption_keys",
  "master_key",
  "master_keys",
  "access_key",
  "access_keys",
  "auth_key",
  "auth_keys",
  "hmac_key",
  "hmac_keys",
  "webhook_key",
  "webhook_keys",
]);

const MAX_COMPOUND_SUFFIX_SEGMENTS = Math.max(
  2,
  ...[...SENSITIVE_COMPOUND_SUFFIXES].map((entry) => entry.split("_").length),
);

const SENSITIVE_CONCAT_SUFFIXES = [
  "emailaddress",
  "emailaddresses",
  "phonenumber",
  "phonenumbers",
  "mobilenumber",
  "mobilenumbers",
  "cardnumber",
  "cardnumbers",
  "billingaddress",
  "billingaddresses",
  "shippingaddress",
  "shippingaddresses",
  "homeaddress",
  "homeaddresses",
  "streetaddress",
  "streetaddresses",
  "postaladdress",
  "postaladdresses",
  "mailingaddress",
  "mailingaddresses",
  "ipaddress",
  "ipaddresses",
  "customeremails",
  "recipientemails",
  "useremails",
  "contactemails",
  "clientsecret",
  "apisecret",
  "webhooksecret",
  "hmacsecret",
  "signingsecret",
  "appsecret",
  "userpassword",
  "accountpassword",
  "accesstoken",
  "refreshtoken",
  "authtoken",
  "bearertoken",
  "pushtoken",
  "sessiontoken",
  "unsubscribetoken",
  "customerphone",
  "customerphones",
  "billingphone",
  "billingphones",
  "shippingphone",
  "shippingphones",
  "userphone",
  "userphones",
  "contactphone",
  "contactphones",
  "privatekey",
  "secretkey",
  "signingkey",
  "encryptionkey",
  "masterkey",
  "apikey",
  "homestreet",
  "billingstreet",
  "shippingstreet",
  "firstname",
  "lastname",
  "fullname",
  "dateofbirth",
  "datesofbirth",
  "birthdate",
  "birthdates",
  "socialsecurity",
  "socialsecuritynumber",
  "socialsecuritynumbers",
  "messagetext",
  "plaintext",
  "bodytext",
  "emailtext",
  "smstext",
  "replytext",
  "messagebody",
  "emailbody",
  "compiledhtml",
] as const;

function isBooleanFlagValue(value: unknown): boolean {
  return value === null || value === undefined || typeof value === "boolean";
}

function hasSensitiveCompoundSuffix(segments: readonly string[]): boolean {
  const maxLen = Math.min(segments.length, MAX_COMPOUND_SUFFIX_SEGMENTS);
  for (let suffixLen = 2; suffixLen <= maxLen; suffixLen++) {
    if (SENSITIVE_COMPOUND_SUFFIXES.has(segments.slice(-suffixLen).join("_"))) {
      return true;
    }
  }
  return false;
}

function isForbiddenPayloadKey(normalized: string, value: unknown): boolean {
  if (FORBIDDEN_PAYLOAD_KEYS.has(normalized)) return true;
  const segments = normalized.split("_").filter((s) => s.length > 0);
  if (segments.length === 1) {
    if (SENSITIVE_SUFFIX_SEGMENTS.has(segments[0]!)) {
      return true;
    }
  } else if (segments.length >= 2) {
    const first = segments[0]!;
    const prev = segments.at(-2)!;
    const last = segments.at(-1)!;
    if (hasSensitiveCompoundSuffix(segments)) {
      return true;
    }
    if (SENSITIVE_SUFFIX_SEGMENTS.has(last)) {
      // Allow two-word boolean/action flags like `has_email`, `has_phone`, `is_email`, `send_email`
      // ONLY when the value is a boolean (or null/undefined), never when carrying PII/secret values.
      if (segments.length === 2 && SAFE_BOOLEAN_PREFIXES.has(first) && isBooleanFlagValue(value)) {
        return false;
      }
      return true;
    }
    if (
      SENSITIVE_BOOLEAN_SUFFIXES.has(last) &&
      !isBooleanFlagValue(value) &&
      (SENSITIVE_SUFFIX_SEGMENTS.has(prev) || hasSensitiveCompoundSuffix(segments.slice(0, -1)))
    ) {
      return true;
    }
  }
  for (const suffix of SENSITIVE_CONCAT_SUFFIXES) {
    if (normalized.endsWith(suffix)) {
      return true;
    }
  }
  return false;
}

function normalizePayloadKey(key: string): string {
  return key
    .trim()
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[\s\-./]+/g, "_")
    .replace(/_+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toLowerCase();
}

/**
 * Recursively verifies that a workflow input or signal payload contains IDs and metadata only.
 * Fails closed on payloads nested deeper than `MAX_PAYLOAD_DEPTH` (8) and normalizes
 * camelCase / PascalCase / acronym / separator variants before checking the denylist.
 */
export function assertIdsOnlyPayload(value: unknown, path = "payload", depth = 0): void {
  if (value === null || value === undefined || typeof value !== "object") return;
  if (depth > MAX_PAYLOAD_DEPTH) {
    throw new ForbiddenPayloadError(
      path,
      `Workflow payload rejected at "${path}": exceeds maximum supported nesting depth of ${MAX_PAYLOAD_DEPTH}.`,
    );
  }
  const maybeToJson = (value as { toJSON?: unknown }).toJSON;
  if (typeof maybeToJson === "function" && maybeToJson !== Date.prototype.toJSON) {
    throw new ForbiddenPayloadError(
      path,
      `Workflow payload rejected at "${path}": custom toJSON() serializers are not allowed in IDs-only payloads.`,
    );
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      assertIdsOnlyPayload(value[i], `${path}[${i}]`, depth + 1);
    }
    return;
  }
  for (const [key, nested] of Object.entries(value as Record<string, unknown>)) {
    const normalized = normalizePayloadKey(key);
    if (isForbiddenPayloadKey(normalized, nested)) {
      throw new ForbiddenPayloadError(`${path}.${key}`);
    }
    assertIdsOnlyPayload(nested, `${path}.${key}`, depth + 1);
  }
}

/**
 * Serializes a workflow input or signal payload ONCE via JSON, validates the exact parsed JSON
 * snapshot against `assertIdsOnlyPayload`, and returns both the immutable plain-object snapshot
 * and its serialized JSON string so adapters never validate one representation and persist another
 * (defeating custom `toJSON()` or mutating-getter smuggling).
 */
export function snapshotAndValidateIdsOnlyPayload(
  payload: Record<string, unknown>,
  path = "payload",
): { readonly snapshot: Record<string, unknown>; readonly json: string } {
  let json: string | undefined;
  try {
    json = JSON.stringify(payload);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new ForbiddenPayloadError(
      path,
      `Workflow payload rejected at "${path}": payload is not JSON-serializable (${detail}).`,
    );
  }
  if (typeof json !== "string") {
    throw new ForbiddenPayloadError(
      path,
      `Workflow payload rejected at "${path}": payload must serialize to a JSON object.`,
    );
  }
  const parsed: unknown = JSON.parse(json);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new ForbiddenPayloadError(
      path,
      `Workflow payload rejected at "${path}": payload must serialize to a JSON object.`,
    );
  }
  assertIdsOnlyPayload(parsed, path);
  return { snapshot: parsed as Record<string, unknown>, json };
}

function assertJsonSafeValue(value: unknown, path: string, seen: Set<object>): void {
  if (value === null || typeof value === "boolean" || typeof value === "string") return;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new InvalidStepResultError(
        path,
        `non-finite number (${String(value)}) is not JSON-safe.`,
      );
    }
    return;
  }
  if (typeof value === "undefined") {
    return;
  }
  if (typeof value !== "object") {
    throw new InvalidStepResultError(path, `value of type "${typeof value}" is not JSON-safe.`);
  }
  if (seen.has(value)) {
    throw new InvalidStepResultError(path, "circular reference is not JSON-safe.");
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i++) {
        const item = value[i];
        if (item === undefined) {
          throw new InvalidStepResultError(
            `${path}[${i}]`,
            "undefined array element is not JSON-safe.",
          );
        }
        assertJsonSafeValue(item, `${path}[${i}]`, seen);
      }
      return;
    }
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      const ctor = (value as { constructor?: { name?: unknown } }).constructor;
      const ctorName = typeof ctor?.name === "string" ? ctor.name : "non-plain object";
      throw new InvalidStepResultError(
        path,
        `instance of "${ctorName}" is not JSON-safe; return plain JSON values instead.`,
      );
    }
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v === undefined) continue;
      assertJsonSafeValue(v, `${path}.${k}`, seen);
    }
  } finally {
    seen.delete(value);
  }
}

/**
 * Validates and round-trips a step or workflow output through JSON so first execution and replay
 * always observe identical values (`undefined` normalizes to `null`; non-JSON values throw).
 */
export function normalizeJsonStepResult<T>(
  value: T,
  stepId: string,
): { readonly serialized: string; readonly normalized: T } {
  if (value === undefined) {
    return { serialized: "null", normalized: null as T };
  }
  assertJsonSafeValue(value, `step.${stepId}`, new Set());
  const serialized = JSON.stringify(value);
  return { serialized, normalized: JSON.parse(serialized) as T };
}

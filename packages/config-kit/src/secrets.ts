import {
  compareCodePoints,
  DEFAULT_SAFETY_MAX_DEPTH,
  DEFAULT_SAFETY_MAX_VALUES,
  FORBIDDEN_OBJECT_KEYS,
  hasLoneSurrogate,
  hasWhitespaceOrControlChar,
  isPlainObject,
} from "./internal.ts";

export const SECRET_REF_SCHEMES = [
  "env",
  "custody",
  "connect",
  "vault",
  "kms",
  "aws-sm",
  "doppler",
] as const;

export type SecretRefScheme = (typeof SECRET_REF_SCHEMES)[number];

export interface SecretRef {
  readonly $secretRef: string;
}

export const ENV_PLACEHOLDER_PATTERN = /^\$\{[A-Z_][A-Z0-9_]{0,127}\}$/;

const AUTH_HEADER_PLACEHOLDER_PATTERN = /^(?:(?:Bearer|Basic)\s+)?\$\{[A-Z_][A-Z0-9_]{0,127}\}$/;

export const FORBIDDEN_SECRET_FIELD_NAMES = [
  "apiKey",
  "apiKeys",
  "apiToken",
  "secretKey",
  "accessToken",
  "refreshToken",
  "privateKey",
  "password",
  "passwd",
  "passphrase",
  "clientSecret",
  "webhookSecret",
  "signingSecret",
  "signingSecrets",
  "serviceSecret",
  "hmacSecret",
  "jwtSecret",
  "authToken",
  "bearerToken",
  "authorization",
  "encryptionKey",
  "masterKey",
  "sessionSecret",
  "sharedSecret",
  "bridgeToken",
] as const;

const SECRET_REF_IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_./:-]{0,127}$/;
const PLAIN_ENGLISH_WORD_PATTERN = /^[A-Za-z]?[a-z]+$/;
const AUTH_HEADER_SCHEME_PATTERN =
  /(?:^|[\s=:'"`(,[{])authorization\s*[:=]\s*(?:bearer|basic)\s+(\$\{[A-Z_][A-Z0-9_]{0,127}\}|[^\s'"`,)\]}]{8,})/gi;
const BEARER_OR_BASIC_TOKEN_PATTERN =
  /(?:^|[\s=:'"`(,[{])(?:bearer|basic)\s+(\$\{[A-Z_][A-Z0-9_]{0,127}\}|[^\s'"`,)\]}]{16,})/gi;
const URL_EMBEDDED_CREDENTIALS_PATTERN =
  /:\/\/(?<=\b([a-z][a-z0-9+.-]*):\/\/)(?:[^/\s:@]*:[^/\s@]+|[^/\s:@]+:[^/\s@]*)@[^\s/]+/gi;
const URL_PLACEHOLDER_CREDENTIALS_PATTERN =
  /^[a-z][a-z0-9+.-]*:\/\/(?:[^/\s:@]*|\$\{[A-Z_][A-Z0-9_]{0,127}\}):\$\{[A-Z_][A-Z0-9_]{0,127}\}@[^\s/]+$/i;

function normalizeFieldName(name: string): string {
  return name.replace(/[_.\-\s]+/g, "").toLowerCase();
}

const NORMALIZED_FORBIDDEN_FIELDS: readonly string[] =
  FORBIDDEN_SECRET_FIELD_NAMES.map(normalizeFieldName);

interface RawSecretRule {
  readonly rule: string;
  readonly pattern: RegExp;
}

function buildRawSecretRules(): readonly RawSecretRule[] {
  const awsAccessPrefixes = [["A", "K", "I", "A"].join(""), ["A", "S", "I", "A"].join("")].join(
    "|",
  );
  const pemBegin = ["-----", "BEGIN"].join("");
  const pemEnd = "-----";
  const jwtPrefix = ["ey", "J"].join("");
  const stripePrefixes = [["s", "k"].join(""), ["r", "k"].join(""), ["p", "k"].join("")].join("|");
  const providerSkPrefix = ["s", "k", "-"].join("");
  const shopifyPrefixes = [
    ["shp", "at"].join(""),
    ["shp", "ca"].join(""),
    ["shp", "pa"].join(""),
    ["shp", "ss"].join(""),
    ["shp", "ua"].join(""),
  ].join("|");
  const githubClassicPrefixes = [
    ["g", "hp"].join(""),
    ["g", "ho"].join(""),
    ["g", "hu"].join(""),
    ["g", "hs"].join(""),
    ["g", "hr"].join(""),
  ].join("|");
  const githubFineGrainedPrefix = ["git", "hub", "_", "pat", "_"].join("");
  const slackPrefix = ["x", "ox"].join("");
  const webhookSigningPrefix = ["wh", "sec", "_"].join("");
  const archwayPrefix = ["ar", "ch"].join("");
  const archwayShortPrefixes = [["a", "w"].join(""), ["a", "l"].join("")].join("|");
  const mcpTokenPrefix = ["m", "cp", "_"].join("");
  const connectTaskTokenPrefix = ["c", "tk", "_"].join("");

  return [
    {
      rule: "aws_access_key",
      pattern: new RegExp(`\\b(?:${awsAccessPrefixes})[0-9A-Z]{16}\\b`),
    },
    {
      rule: "pem_private_key",
      pattern: new RegExp(`${pemBegin}(?=\\s)[A-Z0-9\\s]*?\\sPRIVATE KEY${pemEnd}`),
    },
    {
      rule: "jwt_token",
      pattern: new RegExp(
        `\\.${jwtPrefix}(?<=\\b${jwtPrefix}[A-Za-z0-9_-]{8,}\\.${jwtPrefix})[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b`,
      ),
    },
    {
      rule: "stripe_api_key",
      pattern: new RegExp(`\\b(?:${stripePrefixes})_(?:live|test)_[A-Za-z0-9_-]{12,}\\b`),
    },
    {
      rule: "provider_sk_key",
      pattern: new RegExp(
        `(?:^|[\\s=:'"\`(,[{/:])${providerSkPrefix}(?:ant-|proj-)?[A-Za-z0-9_-]{16,}\\b`,
      ),
    },
    {
      rule: "shopify_token",
      pattern: new RegExp(`\\b(?:${shopifyPrefixes})_[A-Za-z0-9_-]{16,}\\b`),
    },
    {
      rule: "github_token",
      pattern: new RegExp(`\\b(?:${githubClassicPrefixes})_[A-Za-z0-9_]{16,}\\b`),
    },
    {
      rule: "github_fine_grained_token",
      pattern: new RegExp(`\\b${githubFineGrainedPrefix}[A-Za-z0-9_]{20,}\\b`),
    },
    {
      rule: "slack_token",
      pattern: new RegExp(`\\b${slackPrefix}[baprs]-[A-Za-z0-9-]{10,}\\b`),
    },
    {
      rule: "webhook_signing_secret",
      pattern: new RegExp(`\\b${webhookSigningPrefix}[A-Za-z0-9_-]{12,}\\b`),
    },
    {
      rule: "archway_api_key",
      pattern: new RegExp(
        `\\b(?:${archwayPrefix}_(?:live|test|sk)|(?:${archwayShortPrefixes})_(?:live|test))_[A-Za-z0-9_-]{12,}\\b`,
      ),
    },
    {
      rule: "connect_service_token",
      pattern: new RegExp(
        `\\b(?:${mcpTokenPrefix}[0-9a-f]{32,}|${connectTaskTokenPrefix}[0-9a-f]{64})\\b`,
      ),
    },
  ];
}

const RAW_SECRET_RULES: readonly RawSecretRule[] = buildRawSecretRules();

function isCredentialShapedToken(token: string): boolean {
  if (token.length >= 24) return true;
  return !PLAIN_ENGLISH_WORD_PATTERN.test(token);
}

/**
 * Returns `true` iff `value` is a plain single-key object `{ "$secretRef": string }`.
 */
export function isSecretRefObject(value: unknown): value is SecretRef {
  if (!isPlainObject(value)) return false;
  if (Object.getOwnPropertySymbols(value).length > 0) return false;
  const keys = Object.getOwnPropertyNames(value);
  if (keys.length !== 1 || keys[0] !== "$secretRef") return false;
  const desc = Object.getOwnPropertyDescriptor(value, "$secretRef");
  if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
    return false;
  }
  return typeof desc.value === "string";
}

export interface ValidateSecretRefOptions {
  readonly allowedSchemes?: readonly string[] | ReadonlySet<string>;
}

export type SecretRefValidationErrorCode =
  | "INVALID_SECRET_REF_OBJECT"
  | "INVALID_SECRET_REF_SYNTAX"
  | "DISALLOWED_SECRET_REF_SCHEME"
  | "RAW_SECRET_IN_REF";

export type SecretRefValidationResult =
  | {
      readonly ok: true;
      readonly scheme: string;
      readonly identifier: string;
      readonly ref: SecretRef;
    }
  | {
      readonly ok: false;
      readonly code: SecretRefValidationErrorCode;
      readonly message: string;
    };

/**
 * Validates that `value` is a structured `{ "$secretRef": "<scheme>:<identifier>" }` leaf object
 * using an allowed scheme and safe identifier syntax (1..128 chars, no whitespace/control chars,
 * no path traversal, and no embedded raw secret tokens).
 */
export function validateSecretRef(
  value: unknown,
  options: ValidateSecretRefOptions = {},
): SecretRefValidationResult {
  if (!isSecretRefObject(value)) {
    return {
      ok: false,
      code: "INVALID_SECRET_REF_OBJECT",
      message:
        'Secret reference must be a plain single-key object: { "$secretRef": "<scheme>:<id>" }.',
    };
  }

  const raw = value.$secretRef;
  if (raw.length === 0 || hasWhitespaceOrControlChar(raw) || hasLoneSurrogate(raw)) {
    return {
      ok: false,
      code: "INVALID_SECRET_REF_SYNTAX",
      message:
        "Secret reference must not be empty or contain whitespace, control characters, or lone surrogates.",
    };
  }

  const colonIndex = raw.indexOf(":");
  if (colonIndex <= 0) {
    return {
      ok: false,
      code: "INVALID_SECRET_REF_SYNTAX",
      message: 'Secret reference must use "<scheme>:<identifier>" syntax.',
    };
  }

  const scheme = raw.slice(0, colonIndex);
  const identifier = raw.slice(colonIndex + 1);
  const allowedSchemes =
    options.allowedSchemes instanceof Set
      ? options.allowedSchemes
      : new Set(options.allowedSchemes ?? SECRET_REF_SCHEMES);

  if (!allowedSchemes.has(scheme)) {
    return {
      ok: false,
      code: "DISALLOWED_SECRET_REF_SCHEME",
      message: `Secret reference scheme "${scheme}" is not in the allowed scheme list.`,
    };
  }

  if (!SECRET_REF_IDENTIFIER_PATTERN.test(identifier) || identifier.includes("..")) {
    return {
      ok: false,
      code: "INVALID_SECRET_REF_SYNTAX",
      message:
        "Secret reference identifier must be 1..128 safe characters ([A-Za-z0-9_./:-]) without path traversal.",
    };
  }

  if (scanStringForRawSecrets(identifier) !== null || scanStringForRawSecrets(raw) !== null) {
    return {
      ok: false,
      code: "RAW_SECRET_IN_REF",
      message:
        "Secret reference identifier looks like a raw secret literal rather than a symbolic reference.",
    };
  }

  return {
    ok: true,
    scheme,
    identifier,
    ref: { $secretRef: raw },
  };
}

export function isForbiddenSecretFieldName(
  fieldName: string,
  additionalForbiddenFieldNames?: readonly string[],
): boolean {
  const normalized = normalizeFieldName(fieldName);
  if (normalized.length === 0) return false;
  for (const forbidden of NORMALIZED_FORBIDDEN_FIELDS) {
    if (normalized === forbidden || normalized.endsWith(forbidden)) {
      return true;
    }
  }
  if (additionalForbiddenFieldNames) {
    for (const extra of additionalForbiddenFieldNames) {
      const normalizedExtra = normalizeFieldName(extra);
      if (
        normalizedExtra.length > 0 &&
        (normalized === normalizedExtra || normalized.endsWith(normalizedExtra))
      ) {
        return true;
      }
    }
  }
  return false;
}

export interface ScanForRawSecretsOptions {
  readonly basePath?: string;
  readonly allowedSchemes?: readonly string[] | ReadonlySet<string>;
  readonly additionalForbiddenFieldNames?: readonly string[];
  readonly allowEnvPlaceholders?: boolean;
  readonly maxDepth?: number;
  readonly maxValues?: number;
}

export type SecretScanFindingCode =
  | "FORBIDDEN_SECRET_FIELD"
  | "RAW_SECRET_TOKEN"
  | "INVALID_SECRET_REF"
  | "FORBIDDEN_KEY"
  | "NON_PLAIN_OBJECT"
  | "MAX_DEPTH_EXCEEDED"
  | "MAX_VALUES_EXCEEDED";

export interface SecretScanFinding {
  readonly path: string;
  readonly code: SecretScanFindingCode;
  readonly rule: string;
  readonly message: string;
}

/**
 * Scans a string for common raw secret token patterns. Returns the matched rule name or `null`.
 */
export function scanStringForRawSecrets(
  value: string,
  options: { readonly allowEnvPlaceholders?: boolean } = {},
): string | null {
  const allowEnvPlaceholders = options.allowEnvPlaceholders === true;
  if (allowEnvPlaceholders && ENV_PLACEHOLDER_PATTERN.test(value)) {
    return null;
  }

  for (const { rule, pattern } of RAW_SECRET_RULES) {
    if (pattern.test(value)) {
      return rule;
    }
  }

  for (const match of value.matchAll(URL_EMBEDDED_CREDENTIALS_PATTERN)) {
    const matchedUrl = `${match[1]}${match[0]}`;
    if (allowEnvPlaceholders && URL_PLACEHOLDER_CREDENTIALS_PATTERN.test(matchedUrl)) {
      continue;
    }
    return "url_embedded_credentials";
  }

  for (const match of value.matchAll(AUTH_HEADER_SCHEME_PATTERN)) {
    const token = match[1];
    if (token && !(allowEnvPlaceholders && ENV_PLACEHOLDER_PATTERN.test(token))) {
      return "auth_header_credential";
    }
  }

  for (const match of value.matchAll(BEARER_OR_BASIC_TOKEN_PATTERN)) {
    const token = match[1];
    if (!token) continue;
    if (allowEnvPlaceholders && ENV_PLACEHOLDER_PATTERN.test(token)) continue;
    if (isCredentialShapedToken(token)) {
      return "auth_header_credential";
    }
  }

  return null;
}

function isAuthorizationFieldName(fieldName: string): boolean {
  const normalized = normalizeFieldName(fieldName);
  return normalized === "authorization" || normalized.endsWith("authorization");
}

function isPermittedPlaceholderForSecretField(
  fieldName: string,
  value: string,
  allowEnvPlaceholders: boolean,
): boolean {
  if (!allowEnvPlaceholders) return false;
  if (ENV_PLACEHOLDER_PATTERN.test(value)) return true;
  if (isAuthorizationFieldName(fieldName) && AUTH_HEADER_PLACEHOLDER_PATTERN.test(value)) {
    return true;
  }
  return false;
}

function resolvePositiveLimit(value: number | undefined, fallback: number, name: string): number {
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) {
    throw new RangeError(`${name} must be a positive safe integer.`);
  }
  return value;
}

/**
 * Recursively scans configuration values for forbidden plaintext secret fields, malformed or
 * hybrid `$secretRef` objects, prototype-pollution keys, non-plain objects, and raw secret token
 * literals. Valid single-key `{ "$secretRef": ... }` leaf objects are explicitly permitted.
 */
export function scanForRawSecrets(
  value: unknown,
  options: ScanForRawSecretsOptions = {},
): SecretScanFinding[] {
  const findings: SecretScanFinding[] = [];
  const maxDepth = resolvePositiveLimit(options.maxDepth, DEFAULT_SAFETY_MAX_DEPTH, "maxDepth");
  const maxValues = resolvePositiveLimit(options.maxValues, DEFAULT_SAFETY_MAX_VALUES, "maxValues");
  const allowEnvPlaceholders = options.allowEnvPlaceholders === true;
  const ancestors = new Set<object>();
  let visitedValues = 0;
  let valueCapReported = false;

  const validateRefOptions: ValidateSecretRefOptions =
    options.allowedSchemes !== undefined ? { allowedSchemes: options.allowedSchemes } : {};

  const visit = (node: unknown, path: string, depth: number): void => {
    visitedValues += 1;
    if (visitedValues > maxValues) {
      if (!valueCapReported) {
        valueCapReported = true;
        findings.push({
          path: path || "$",
          code: "MAX_VALUES_EXCEEDED",
          rule: "max_values",
          message: `Configuration exceeds maximum secret scan node budget (${maxValues}).`,
        });
      }
      return;
    }

    if (depth > maxDepth) {
      findings.push({
        path: path || "$",
        code: "MAX_DEPTH_EXCEEDED",
        rule: "max_depth",
        message: `Configuration exceeds maximum scan nesting depth (${maxDepth}).`,
      });
      return;
    }

    if (typeof node === "string") {
      const rule = scanStringForRawSecrets(node, { allowEnvPlaceholders });
      if (rule !== null) {
        findings.push({
          path: path || "$",
          code: "RAW_SECRET_TOKEN",
          rule,
          message: `Raw secret pattern (${rule}) detected; replace with a { "$secretRef": "..." } reference.`,
        });
      }
      return;
    }

    if (node === null || typeof node !== "object") {
      return;
    }

    if (ancestors.has(node)) {
      return;
    }

    ancestors.add(node);
    try {
      if (Array.isArray(node)) {
        if (Object.getPrototypeOf(node) !== Array.prototype) {
          findings.push({
            path: path || "$",
            code: "NON_PLAIN_OBJECT",
            rule: "non_plain_array",
            message: "Arrays with custom prototypes cannot be scanned safely.",
          });
          return;
        }
        if (Object.getOwnPropertySymbols(node).length > 0) {
          findings.push({
            path: path || "$",
            code: "NON_PLAIN_OBJECT",
            rule: "symbol_property",
            message: "Arrays with symbol properties cannot be scanned safely.",
          });
        }
        for (const ownName of Object.getOwnPropertyNames(node).toSorted(compareCodePoints)) {
          if (FORBIDDEN_OBJECT_KEYS.has(ownName)) {
            const badPath = path ? `${path}.${ownName}` : ownName;
            findings.push({
              path: badPath,
              code: "FORBIDDEN_KEY",
              rule: "forbidden_object_key",
              message: `Forbidden prototype-pollution key "${ownName}" detected.`,
            });
            const badDesc = Object.getOwnPropertyDescriptor(node, ownName);
            if (badDesc && badDesc.get === undefined && badDesc.set === undefined) {
              visit(badDesc.value, badPath, depth + 1);
            }
          }
        }
        for (let i = 0; i < node.length; i += 1) {
          const itemPath = path ? `${path}[${i}]` : `[${i}]`;
          const desc = Object.getOwnPropertyDescriptor(node, i);
          if (!desc || desc.get !== undefined || desc.set !== undefined) {
            findings.push({
              path: itemPath,
              code: "NON_PLAIN_OBJECT",
              rule: "sparse_or_accessor",
              message: "Sparse array hole or accessor cannot be scanned safely.",
            });
            continue;
          }
          visit(desc.value, itemPath, depth + 1);
        }
        return;
      }

      if (!isPlainObject(node)) {
        findings.push({
          path: path || "$",
          code: "NON_PLAIN_OBJECT",
          rule: "non_plain_object",
          message: "Non-plain objects cannot be verified free of raw secrets.",
        });
        return;
      }

      if (Object.getOwnPropertySymbols(node).length > 0) {
        findings.push({
          path: path || "$",
          code: "NON_PLAIN_OBJECT",
          rule: "symbol_property",
          message: "Objects with symbol properties cannot be verified free of raw secrets.",
        });
      }

      const ownKeys = Object.getOwnPropertyNames(node).toSorted(compareCodePoints);
      const hasSecretRefKey = Object.hasOwn(node, "$secretRef");
      if (hasSecretRefKey) {
        const checked = validateSecretRef(node, validateRefOptions);
        if (checked.ok) {
          return;
        }
        findings.push({
          path: path || "$",
          code: "INVALID_SECRET_REF",
          rule: checked.code.toLowerCase(),
          message: checked.message,
        });
        // Continue scanning all keys/siblings of a malformed or hybrid $secretRef object.
      }

      for (const key of ownKeys) {
        const nextPath = path ? `${path}.${key}` : key;
        const desc = Object.getOwnPropertyDescriptor(node, key);
        if (FORBIDDEN_OBJECT_KEYS.has(key)) {
          findings.push({
            path: nextPath,
            code: "FORBIDDEN_KEY",
            rule: "forbidden_object_key",
            message: `Forbidden prototype-pollution key "${key}" detected.`,
          });
          if (desc && desc.get === undefined && desc.set === undefined) {
            visit(desc.value, nextPath, depth + 1);
          }
          continue;
        }
        if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
          findings.push({
            path: nextPath,
            code: "NON_PLAIN_OBJECT",
            rule: "non_enumerable_or_accessor",
            message: `Non-enumerable or accessor property "${key}" cannot be verified free of raw secrets.`,
          });
          continue;
        }

        const child = desc.value;

        // For malformed $secretRef objects, only recurse into non-string $secretRef values
        // (string $secretRef values were already checked by validateSecretRef above).
        if (hasSecretRefKey && key === "$secretRef") {
          if (typeof child !== "string") {
            visit(child, nextPath, depth + 1);
          }
          continue;
        }

        if (isForbiddenSecretFieldName(key, options.additionalForbiddenFieldNames)) {
          if (child === null || child === undefined) {
            continue;
          }
          if (isPlainObject(child) && Object.hasOwn(child, "$secretRef")) {
            const checked = validateSecretRef(child, validateRefOptions);
            if (checked.ok) {
              continue;
            }
            visit(child, nextPath, depth + 1);
            continue;
          }
          if (typeof child === "string") {
            if (isPermittedPlaceholderForSecretField(key, child, allowEnvPlaceholders)) {
              continue;
            }
            findings.push({
              path: nextPath,
              code: "FORBIDDEN_SECRET_FIELD",
              rule: "forbidden_secret_field",
              message: `Secret-bearing field "${key}" must use { "$secretRef": "..." } instead of a raw string.`,
            });
            const tokenRule = scanStringForRawSecrets(child, { allowEnvPlaceholders });
            if (tokenRule !== null) {
              findings.push({
                path: nextPath,
                code: "RAW_SECRET_TOKEN",
                rule: tokenRule,
                message: `Raw secret pattern (${tokenRule}) detected; replace with a { "$secretRef": "..." } reference.`,
              });
            }
            continue;
          }
          if (Array.isArray(child)) {
            visitedValues += 1;
            if (visitedValues > maxValues) {
              if (!valueCapReported) {
                valueCapReported = true;
                findings.push({
                  path: nextPath,
                  code: "MAX_VALUES_EXCEEDED",
                  rule: "max_values",
                  message: `Configuration exceeds maximum secret scan node budget (${maxValues}).`,
                });
              }
              continue;
            }
            if (depth + 1 > maxDepth) {
              findings.push({
                path: nextPath,
                code: "MAX_DEPTH_EXCEEDED",
                rule: "max_depth",
                message: `Configuration exceeds maximum scan nesting depth (${maxDepth}).`,
              });
              continue;
            }
            if (Object.getPrototypeOf(child) !== Array.prototype) {
              findings.push({
                path: nextPath,
                code: "NON_PLAIN_OBJECT",
                rule: "non_plain_array",
                message: "Arrays with custom prototypes cannot be scanned safely.",
              });
              continue;
            }
            if (Object.getOwnPropertySymbols(child).length > 0) {
              findings.push({
                path: nextPath,
                code: "NON_PLAIN_OBJECT",
                rule: "symbol_property",
                message: "Arrays with symbol properties cannot be scanned safely.",
              });
            }
            for (const ownName of Object.getOwnPropertyNames(child).toSorted(compareCodePoints)) {
              if (FORBIDDEN_OBJECT_KEYS.has(ownName)) {
                const badPath = `${nextPath}.${ownName}`;
                findings.push({
                  path: badPath,
                  code: "FORBIDDEN_KEY",
                  rule: "forbidden_object_key",
                  message: `Forbidden prototype-pollution key "${ownName}" detected.`,
                });
                const badDesc = Object.getOwnPropertyDescriptor(child, ownName);
                if (badDesc && badDesc.get === undefined && badDesc.set === undefined) {
                  visit(badDesc.value, badPath, depth + 1);
                }
              }
            }
            if (ancestors.has(child)) continue;
            ancestors.add(child);
            try {
              for (let i = 0; i < child.length; i += 1) {
                const itemPath = `${nextPath}[${i}]`;
                visitedValues += 1;
                if (visitedValues > maxValues) {
                  if (!valueCapReported) {
                    valueCapReported = true;
                    findings.push({
                      path: itemPath,
                      code: "MAX_VALUES_EXCEEDED",
                      rule: "max_values",
                      message: `Configuration exceeds maximum secret scan node budget (${maxValues}).`,
                    });
                  }
                  break;
                }
                const itemDesc = Object.getOwnPropertyDescriptor(child, i);
                if (!itemDesc || itemDesc.get !== undefined || itemDesc.set !== undefined) {
                  findings.push({
                    path: itemPath,
                    code: "NON_PLAIN_OBJECT",
                    rule: "sparse_or_accessor",
                    message: "Sparse array hole or accessor cannot be scanned safely.",
                  });
                  continue;
                }
                const item = itemDesc.value;
                if (item === null || item === undefined) continue;
                if (isPlainObject(item) && Object.hasOwn(item, "$secretRef")) {
                  const checked = validateSecretRef(item, validateRefOptions);
                  if (checked.ok) continue;
                  visit(item, itemPath, depth + 2);
                  continue;
                }
                if (typeof item === "string") {
                  if (isPermittedPlaceholderForSecretField(key, item, allowEnvPlaceholders)) {
                    continue;
                  }
                  findings.push({
                    path: itemPath,
                    code: "FORBIDDEN_SECRET_FIELD",
                    rule: "forbidden_secret_field",
                    message: `Secret-bearing array entry "${itemPath}" must use { "$secretRef": "..." } instead of a raw string.`,
                  });
                  const tokenRule = scanStringForRawSecrets(item, { allowEnvPlaceholders });
                  if (tokenRule !== null) {
                    findings.push({
                      path: itemPath,
                      code: "RAW_SECRET_TOKEN",
                      rule: tokenRule,
                      message: `Raw secret pattern (${tokenRule}) detected; replace with a { "$secretRef": "..." } reference.`,
                    });
                  }
                  continue;
                }
                findings.push({
                  path: itemPath,
                  code: "FORBIDDEN_SECRET_FIELD",
                  rule: "forbidden_secret_field",
                  message: `Secret-bearing array entry "${itemPath}" must be null or a valid { "$secretRef": "..." } leaf object.`,
                });
                visit(item, itemPath, depth + 2);
              }
            } finally {
              ancestors.delete(child);
            }
            continue;
          }
          if (isAuthorizationFieldName(key) && isPlainObject(child)) {
            // Structured authorization config (e.g. { type: "oauth2", issuer: "https://..." }):
            // recurse normally so nested secret fields or raw tokens are still caught.
            visit(child, nextPath, depth + 1);
            continue;
          }

          findings.push({
            path: nextPath,
            code: "FORBIDDEN_SECRET_FIELD",
            rule: "forbidden_secret_field",
            message: `Secret-bearing field "${key}" must be null or a valid { "$secretRef": "..." } leaf object.`,
          });
          visit(child, nextPath, depth + 1);
          continue;
        }

        visit(child, nextPath, depth + 1);
      }
    } finally {
      ancestors.delete(node);
    }
  };

  visit(value, options.basePath ?? "", 0);
  return findings;
}

export class RawSecretError extends Error {
  readonly code = "RAW_SECRET_DETECTED" as const;
  readonly findings: readonly SecretScanFinding[];

  constructor(findings: readonly SecretScanFinding[]) {
    const summary = findings
      .slice(0, 5)
      .map((finding) => `${finding.path} (${finding.code}:${finding.rule})`)
      .join(", ");
    const suffix = findings.length > 5 ? ` (+${findings.length - 5} more)` : "";
    super(`Plaintext secret or invalid secret reference detected: ${summary}${suffix}.`);
    this.name = "RawSecretError";
    this.findings = [...findings];
  }
}

/**
 * Throws `RawSecretError` if `value` contains any forbidden plaintext secret fields, malformed
 * `$secretRef` objects, prototype-pollution keys, non-plain objects, or raw secret token patterns.
 * Never echoes secret values in errors.
 */
export function assertNoRawSecrets(value: unknown, options: ScanForRawSecretsOptions = {}): void {
  const findings = scanForRawSecrets(value, options);
  if (findings.length > 0) {
    throw new RawSecretError(findings);
  }
}

import { timingSafeEqual } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { CONFIG_SCHEMA_PATTERN, SHA256_HEX_PATTERN, sha256Hex } from "./envelope.ts";
import {
  compareCodePoints,
  FORBIDDEN_OBJECT_KEYS,
  hasControlChar,
  hasLoneSurrogate,
  inspectObjectSafety,
  isPlainObject,
} from "./internal.ts";
import {
  ENV_PLACEHOLDER_PATTERN,
  isForbiddenSecretFieldName,
  scanForRawSecrets,
  scanStringForRawSecrets,
} from "./secrets.ts";

export const PERMISSIONS_SCHEMA_ID = "archway.permissions.v1" as const;
export const AGENT_PACK_MANIFEST_SCHEMA_ID = "archway.agent-pack.v1" as const;
export const LEGACY_AGENT_PACK_MANIFEST_SCHEMA_ID = "archway.agent_pack.v1" as const;
export const DEFAULT_AGENT_PACK_MANIFEST_FILE = "archway.manifest.json" as const;

export type AgentPackManifestCompat = "strict" | "estate-v1";

const MCP_HEADER_PLACEHOLDER_PATTERN = /^(?:(?:Bearer|Basic)\s+)?\$\{[A-Z_][A-Z0-9_]{0,127}\}$/;
const HEADER_PAIR_PLACEHOLDER_PATTERN =
  /^[A-Za-z0-9-]+:\s*(?:(?:Bearer|Basic)\s+)?\$\{[A-Z_][A-Z0-9_]{0,127}\}$/;
const URI_SCHEME_PATTERN = /^[a-z][a-z0-9+.-]*:\/\//i;
const WINDOWS_DRIVE_PREFIX_PATTERN = /^[A-Za-z]:/;

const APPROVAL_MAP_KEYS = [
  "requireApproval",
  "require_approval",
  "approval_gates",
  "approvalGates",
] as const;

const APPROVAL_GATE_BOOLEAN_FLAGS = [
  "required",
  "require_confirm",
  "requireConfirm",
  "require_plan_hash",
  "requirePlanHash",
  "require_human_approval_on_high_risk",
  "requireHumanApprovalOnHighRisk",
] as const;

const ALLOWED_MANIFEST_TOP_LEVEL_KEYS: ReadonlySet<string> = new Set([
  "schema",
  "service",
  "config_schema",
  "version",
  "no_symlinks",
  "files",
]);

const ALLOWED_ESTATE_V1_MANIFEST_TOP_LEVEL_KEYS: ReadonlySet<string> = new Set([
  "schema",
  "service",
  "package",
  "config_schema",
  "version",
  "package_version",
  "no_symlinks",
  "files",
]);

const PREFIXED_SHA256_HEX_PATTERN = /^sha256:([0-9a-f]{64})$/;

const SECRET_CLI_FLAG_NAMES: ReadonlySet<string> = new Set([
  "apikey",
  "apitoken",
  "token",
  "accesstoken",
  "refreshtoken",
  "secret",
  "secretkey",
  "clientsecret",
  "webhooksecret",
  "signingsecret",
  "servicesecret",
  "hmacsecret",
  "jwtsecret",
  "password",
  "passwd",
  "passphrase",
  "auth",
  "authorization",
  "bearer",
  "cookie",
  "credential",
  "credentials",
  "privatekey",
  "signingkey",
  "encryptionkey",
  "key",
]);

const SECRET_QUERY_PARAM_NAMES: ReadonlySet<string> = new Set([
  "apikey",
  "apitoken",
  "token",
  "accesstoken",
  "refreshtoken",
  "secret",
  "clientsecret",
  "password",
  "passwd",
  "auth",
  "authorization",
  "key",
  "signature",
  "sig",
  "bearer",
  "jwt",
]);

function isHeaderCliFlag(rawFlag: string): boolean {
  return rawFlag === "-H" || normalizeFlagOrParamName(rawFlag) === "header";
}

function isSecretCliFlagName(normFlag: string): boolean {
  return SECRET_CLI_FLAG_NAMES.has(normFlag) || isForbiddenSecretFieldName(normFlag);
}

function isSecretQueryParamName(normKey: string): boolean {
  return SECRET_QUERY_PARAM_NAMES.has(normKey) || isForbiddenSecretFieldName(normKey);
}

export type PermissionsAuditFindingCode =
  | "INVALID_PERMISSIONS_DOCUMENT"
  | "FORBIDDEN_KEY"
  | "INVALID_PERMISSIONS_SCHEMA"
  | "DEFAULT_POLICY_NOT_DENY"
  | "MISSING_ALLOW_LIST"
  | "INVALID_TOOL_ENTRY"
  | "DUPLICATE_TOOL_ENTRY"
  | "WILDCARD_ALLOW_FORBIDDEN"
  | "UNKNOWN_TOOL"
  | "MISSING_APPROVAL_GATE"
  | "INVALID_APPROVAL_GATE"
  | "CONFLICTING_APPROVAL_GATE"
  | "INVALID_LIMITS"
  | "SELF_APPROVAL_FORBIDDEN"
  | "SELF_APPROVAL_NOT_FORBIDDEN"
  | "INVALID_CLI_ALLOW_LIST"
  | "CONFLICTING_CLI_ALLOW_LIST"
  | "DUPLICATE_CLI_COMMAND"
  | "UNKNOWN_CLI_COMMAND"
  | "RAW_SECRET_IN_PERMISSIONS"
  | "INVALID_MCP_CONFIG"
  | "RAW_SECRET_IN_MCP"
  | "MCP_ENV_PLACEHOLDER_REQUIRED"
  | "MCP_HEADER_PLACEHOLDER_REQUIRED";

export interface PermissionsAuditFinding {
  readonly code: PermissionsAuditFindingCode;
  readonly path: string;
  readonly message: string;
}

export interface AuditPermissionsOptions {
  readonly knownTools: ReadonlySet<string> | readonly string[];
  readonly requiredApprovalTools: ReadonlySet<string> | readonly string[];
  readonly mcpConfig?: unknown;
  readonly knownCliCommands?: ReadonlySet<string> | readonly string[];
  readonly requireSchema?: boolean;
  readonly requireForbidSelfApproval?: boolean;
  readonly allowedMcpEnvKeys?: ReadonlySet<string> | readonly string[];
}

export interface PermissionsAuditResult {
  readonly ok: boolean;
  readonly checked_tools: number;
  readonly checked_cli_commands: number;
  readonly findings: readonly PermissionsAuditFinding[];
}

function toStringSet(
  values: ReadonlySet<string> | readonly string[] | undefined,
): ReadonlySet<string> {
  if (!values) return new Set();
  return values instanceof Set ? values : new Set(values);
}

function getOwnEnumerableDataValue(
  obj: Record<string, unknown>,
  key: string,
): { readonly present: true; readonly value: unknown } | { readonly present: false } {
  const desc = Object.getOwnPropertyDescriptor(obj, key);
  if (!desc || !desc.enumerable || desc.get !== undefined || desc.set !== undefined) {
    return { present: false };
  }
  return { present: true, value: desc.value };
}

function isValidApprovalGateEntry(entry: unknown): boolean {
  if (entry === true) return true;
  if (!isPlainObject(entry)) return false;

  for (const flag of APPROVAL_GATE_BOOLEAN_FLAGS) {
    if (Object.hasOwn(entry, flag)) {
      const prop = getOwnEnumerableDataValue(entry, flag);
      if (!prop.present || prop.value !== true) {
        return false;
      }
    }
  }

  return entry.required === true || entry.require_confirm === true || entry.requireConfirm === true;
}

function normalizeFlagOrParamName(raw: string): string {
  return raw
    .replace(/^-{1,2}/, "")
    .replace(/[_.\-\s]+/g, "")
    .toLowerCase();
}

function auditMcpCliArgs(
  args: readonly unknown[],
  path: string,
  findings: PermissionsAuditFinding[],
): void {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    const argPath = `${path}[${i}]`;
    if (typeof arg !== "string") continue;

    // Single-token flag=value (e.g. --api-key=literal, --header=Authorization: Bearer literal)
    const eqIndex = arg.indexOf("=");
    if (arg.startsWith("-") && eqIndex > 1) {
      const rawFlag = arg.slice(0, eqIndex);
      const rawVal = arg.slice(eqIndex + 1);
      const normFlag = normalizeFlagOrParamName(rawFlag);
      if (isHeaderCliFlag(rawFlag)) {
        if (
          !HEADER_PAIR_PLACEHOLDER_PATTERN.test(rawVal) &&
          !ENV_PLACEHOLDER_PATTERN.test(rawVal)
        ) {
          findings.push({
            code: "RAW_SECRET_IN_MCP",
            path: argPath,
            message: `MCP CLI arg "${rawFlag}" must use an \${ENV_VAR} placeholder rather than a literal header value.`,
          });
        }
        continue;
      }
      if (isSecretCliFlagName(normFlag)) {
        if (!ENV_PLACEHOLDER_PATTERN.test(rawVal)) {
          findings.push({
            code: "RAW_SECRET_IN_MCP",
            path: argPath,
            message: `MCP CLI arg "${rawFlag}" must not contain a literal credential; use an \${ENV_VAR} placeholder.`,
          });
        }
        continue;
      }
    }

    // Two-token flag value pair (e.g. ["--token", "literal"] or ["-H", "Authorization: Bearer literal"])
    if (arg.startsWith("-") && eqIndex === -1 && i + 1 < args.length) {
      const normFlag = normalizeFlagOrParamName(arg);
      const nextVal = args[i + 1];
      if (typeof nextVal === "string") {
        if (isHeaderCliFlag(arg)) {
          if (
            !HEADER_PAIR_PLACEHOLDER_PATTERN.test(nextVal) &&
            !ENV_PLACEHOLDER_PATTERN.test(nextVal)
          ) {
            findings.push({
              code: "RAW_SECRET_IN_MCP",
              path: `${path}[${i + 1}]`,
              message: `MCP CLI header arg following "${arg}" must use an \${ENV_VAR} placeholder.`,
            });
          }
        } else if (isSecretCliFlagName(normFlag)) {
          if (!ENV_PLACEHOLDER_PATTERN.test(nextVal)) {
            findings.push({
              code: "RAW_SECRET_IN_MCP",
              path: `${path}[${i + 1}]`,
              message: `MCP CLI secret arg following "${arg}" must use an \${ENV_VAR} placeholder.`,
            });
          }
        }
      }
    }

    // Embedded header or URL credentials in standalone arg
    if (/^authorization\s*:/i.test(arg) && !HEADER_PAIR_PLACEHOLDER_PATTERN.test(arg)) {
      findings.push({
        code: "RAW_SECRET_IN_MCP",
        path: argPath,
        message: "MCP CLI arg must not contain a literal Authorization header.",
      });
    }
    if (URI_SCHEME_PATTERN.test(arg)) {
      auditUrlStringInMcp(arg, argPath, findings);
    }
  }
}

function auditUrlStringInMcp(
  rawUrl: string,
  path: string,
  findings: PermissionsAuditFinding[],
): void {
  const secretRule = scanStringForRawSecrets(rawUrl, { allowEnvPlaceholders: true });
  if (secretRule !== null) {
    findings.push({
      code: "RAW_SECRET_IN_MCP",
      path,
      message: `MCP URL contains embedded secret material (${secretRule}).`,
    });
  }

  const queryStart = rawUrl.indexOf("?");
  if (queryStart === -1) return;
  const hashStart = rawUrl.indexOf("#", queryStart);
  const queryStr =
    hashStart === -1 ? rawUrl.slice(queryStart + 1) : rawUrl.slice(queryStart + 1, hashStart);
  if (queryStr.length === 0) return;

  for (const pair of queryStr.split("&")) {
    if (pair.length === 0) continue;
    const eq = pair.indexOf("=");
    if (eq === -1) continue;
    const rawKey = pair.slice(0, eq);
    const rawVal = pair.slice(eq + 1);
    let decodedKey = rawKey;
    let decodedVal = rawVal;
    try {
      decodedKey = decodeURIComponent(rawKey);
      decodedVal = decodeURIComponent(rawVal);
    } catch {
      // Fall back to raw segment when query contains unencoded placeholders.
    }
    const normKey = normalizeFlagOrParamName(decodedKey);
    if (isSecretQueryParamName(normKey) && !ENV_PLACEHOLDER_PATTERN.test(decodedVal)) {
      findings.push({
        code: "RAW_SECRET_IN_MCP",
        path,
        message: `MCP URL query parameter "${decodedKey}" must not carry a raw credential; use an \${ENV_VAR} placeholder.`,
      });
    }
  }
}

function auditMcpConfigObject(
  mcpConfig: unknown,
  allowedMcpEnvKeys: ReadonlySet<string>,
  findings: PermissionsAuditFinding[],
): void {
  if (!isPlainObject(mcpConfig)) {
    findings.push({
      code: "INVALID_MCP_CONFIG",
      path: "mcp",
      message: "mcp.json must be a plain JSON object.",
    });
    return;
  }

  const safety = inspectObjectSafety(mcpConfig, "mcp", { maxDepth: 32, maxValues: 100_000 });
  if (safety !== null) {
    findings.push({
      code: safety.kind === "forbidden_key" ? "FORBIDDEN_KEY" : "INVALID_MCP_CONFIG",
      path: safety.path,
      message:
        safety.kind === "forbidden_key"
          ? `Forbidden prototype-pollution key "${safety.key}" detected at ${safety.path}.`
          : `Unsafe MCP config structure (${safety.kind}) at ${safety.path}.`,
    });
  }

  for (const secretFinding of scanForRawSecrets(mcpConfig, {
    basePath: "mcp",
    allowEnvPlaceholders: true,
    maxDepth: 32,
  })) {
    findings.push({
      code: secretFinding.code === "FORBIDDEN_KEY" ? "FORBIDDEN_KEY" : "RAW_SECRET_IN_MCP",
      path: secretFinding.path,
      message: secretFinding.message,
    });
  }

  const ancestors = new Set<object>();
  let visited = 0;
  let capReported = false;
  const maxDepth = 32;
  const maxValues = 100_000;

  const inspectEnvOrHeaders = (
    container: Record<string, unknown>,
    kind: "env" | "headers",
    path: string,
  ): void => {
    const keys = Object.getOwnPropertyNames(container).toSorted(compareCodePoints);
    for (const key of keys) {
      if (FORBIDDEN_OBJECT_KEYS.has(key)) continue;
      const entryPath = `${path}.${key}`;
      const prop = getOwnEnumerableDataValue(container, key);
      if (!prop.present) {
        findings.push({
          code: "INVALID_MCP_CONFIG",
          path: entryPath,
          message: `MCP ${kind} property "${key}" must be an enumerable data property.`,
        });
        continue;
      }
      const value = prop.value;

      if (kind === "env" && allowedMcpEnvKeys.has(key) && typeof value === "string") {
        if (scanStringForRawSecrets(value, { allowEnvPlaceholders: true }) !== null) {
          findings.push({
            code: "RAW_SECRET_IN_MCP",
            path: entryPath,
            message: `Raw secret literal detected in MCP env entry "${key}".`,
          });
        }
        continue;
      }

      if (typeof value !== "string") {
        findings.push({
          code: kind === "env" ? "MCP_ENV_PLACEHOLDER_REQUIRED" : "MCP_HEADER_PLACEHOLDER_REQUIRED",
          path: entryPath,
          message:
            kind === "env"
              ? `MCP env entry "${key}" must be an \${ENV_VAR} placeholder string.`
              : `MCP header "${key}" must use an \${ENV_VAR} placeholder string.`,
        });
        continue;
      }

      const valid =
        kind === "env"
          ? ENV_PLACEHOLDER_PATTERN.test(value)
          : MCP_HEADER_PLACEHOLDER_PATTERN.test(value);
      if (!valid) {
        findings.push({
          code: kind === "env" ? "MCP_ENV_PLACEHOLDER_REQUIRED" : "MCP_HEADER_PLACEHOLDER_REQUIRED",
          path: entryPath,
          message:
            kind === "env"
              ? `MCP env entry "${key}" must use a strict \${ENV_VAR} placeholder (no literal values).`
              : `MCP header "${key}" must use a strict \${ENV_VAR} placeholder (or Bearer/Basic \${ENV_VAR}).`,
        });
      }
    }
  };

  const walk = (node: unknown, path: string, depth: number): void => {
    visited += 1;
    if (visited > maxValues) {
      if (!capReported) {
        capReported = true;
        findings.push({
          code: "INVALID_MCP_CONFIG",
          path,
          message: `MCP configuration exceeds maximum audit node budget (${maxValues}).`,
        });
      }
      return;
    }
    if (depth > maxDepth) {
      findings.push({
        code: "INVALID_MCP_CONFIG",
        path,
        message: `MCP configuration exceeds maximum audit nesting depth (${maxDepth}).`,
      });
      return;
    }
    if (typeof node === "string") {
      if (URI_SCHEME_PATTERN.test(node)) {
        auditUrlStringInMcp(node, path, findings);
      }
      return;
    }
    if (node === null || typeof node !== "object") return;
    if (ancestors.has(node)) return;
    ancestors.add(node);
    try {
      if (Array.isArray(node)) {
        for (let i = 0; i < node.length; i += 1) {
          const desc = Object.getOwnPropertyDescriptor(node, i);
          if (!desc || desc.get !== undefined || desc.set !== undefined) continue;
          walk(desc.value, `${path}[${i}]`, depth + 1);
        }
        return;
      }
      if (!isPlainObject(node)) return;
      for (const key of Object.getOwnPropertyNames(node).toSorted(compareCodePoints)) {
        if (FORBIDDEN_OBJECT_KEYS.has(key)) continue;
        const prop = getOwnEnumerableDataValue(node, key);
        if (!prop.present) continue;
        const child = prop.value;
        const nextPath = `${path}.${key}`;
        if (key === "env" || key === "headers") {
          if (isPlainObject(child)) {
            inspectEnvOrHeaders(child, key, nextPath);
            continue;
          }
          findings.push({
            code:
              key === "env" ? "MCP_ENV_PLACEHOLDER_REQUIRED" : "MCP_HEADER_PLACEHOLDER_REQUIRED",
            path: nextPath,
            message: `MCP "${key}" must be a plain object mapping names to \${ENV_VAR} placeholders.`,
          });
          walk(child, nextPath, depth + 1);
          continue;
        }
        if (key === "args" && Array.isArray(child)) {
          auditMcpCliArgs(child, nextPath, findings);
          continue;
        }
        if ((key === "url" || key === "endpoint" || key === "uri") && typeof child === "string") {
          auditUrlStringInMcp(child, nextPath, findings);
          continue;
        }
        walk(child, nextPath, depth + 1);
      }
    } finally {
      ancestors.delete(node);
    }
  };

  walk(mcpConfig, "mcp", 0);
}

function validateCliAllowArray(
  cliAllow: unknown,
  fieldPath: string,
  knownCliCommands: ReadonlySet<string> | null,
  findings: PermissionsAuditFinding[],
): { readonly checked: number; readonly normalizedSet: readonly string[] | null } {
  if (!Array.isArray(cliAllow)) {
    findings.push({
      code: "INVALID_CLI_ALLOW_LIST",
      path: fieldPath,
      message: `${fieldPath} must be an array of CLI command paths when provided.`,
    });
    return { checked: 0, normalizedSet: null };
  }

  let checked = 0;
  const seen = new Set<string>();
  const allEntries: string[] = [];
  for (let i = 0; i < cliAllow.length; i += 1) {
    const cmd = cliAllow[i];
    const cmdPath = `${fieldPath}[${i}]`;
    if (typeof cmd !== "string" || cmd.trim().length === 0 || cmd !== cmd.trim()) {
      allEntries.push(`__invalid__:${typeof cmd}:${String(cmd)}`);
      findings.push({
        code: "UNKNOWN_CLI_COMMAND",
        path: cmdPath,
        message: "CLI command allow entry must be a non-empty trimmed string.",
      });
      continue;
    }
    allEntries.push(cmd);
    if (cmd.includes("*") || cmd.includes("?")) {
      findings.push({
        code: "WILDCARD_ALLOW_FORBIDDEN",
        path: cmdPath,
        message: `Wildcard CLI command "${cmd}" is forbidden in permissions.json.`,
      });
      continue;
    }
    if (seen.has(cmd)) {
      findings.push({
        code: "DUPLICATE_CLI_COMMAND",
        path: cmdPath,
        message: `Duplicate CLI command "${cmd}" in ${fieldPath}.`,
      });
      continue;
    }
    seen.add(cmd);
    if (knownCliCommands !== null && !knownCliCommands.has(cmd)) {
      findings.push({
        code: "UNKNOWN_CLI_COMMAND",
        path: cmdPath,
        message: `Unknown CLI command "${cmd}".`,
      });
      continue;
    }
    checked += 1;
  }

  return { checked, normalizedSet: [...new Set(allEntries)].toSorted(compareCodePoints) };
}

/**
 * Mechanically audits a default-deny `permissions.json` document (and optional `mcp.json`):
 * - Enforces `defaultPolicy: "deny"` (or `default_policy: "deny"`) with no cross-key contradictions.
 * - Rejects wildcards (`*`, `?`), duplicates, and unknown tools in `allow`.
 * - Verifies every tool in `requiredApprovalTools` has explicit approval gating across ALL present
 *   approval maps without alias shadowing or disabled flags.
 * - Enforces self-approval prohibition across ALL present limit/alias keys.
 * - Audits optional `mcpConfig` for raw secrets, non-placeholder env/headers, secret CLI args, and
 *   credential-bearing URLs.
 */
export function auditPermissionsPolicy(
  permissions: unknown,
  options: AuditPermissionsOptions,
): PermissionsAuditResult {
  const findings: PermissionsAuditFinding[] = [];
  const knownTools = toStringSet(options.knownTools);
  const requiredApprovalTools = toStringSet(options.requiredApprovalTools);
  const knownCliCommands = options.knownCliCommands ? toStringSet(options.knownCliCommands) : null;
  const allowedMcpEnvKeys = toStringSet(options.allowedMcpEnvKeys);

  let checkedTools = 0;
  let checkedCliCommands = 0;

  if (!isPlainObject(permissions)) {
    findings.push({
      code: "INVALID_PERMISSIONS_DOCUMENT",
      path: "permissions",
      message: "permissions.json must be a plain JSON object.",
    });
  } else {
    const safety = inspectObjectSafety(permissions, "permissions", {
      maxDepth: 32,
      maxValues: 100_000,
    });
    if (safety !== null) {
      findings.push({
        code: safety.kind === "forbidden_key" ? "FORBIDDEN_KEY" : "INVALID_PERMISSIONS_DOCUMENT",
        path: safety.path,
        message:
          safety.kind === "forbidden_key"
            ? `Forbidden prototype-pollution key "${safety.key}" detected at ${safety.path}.`
            : `Unsafe permissions document structure (${safety.kind}) at ${safety.path}.`,
      });
    }

    for (const secretFinding of scanForRawSecrets(permissions, { basePath: "permissions" })) {
      findings.push({
        code:
          secretFinding.code === "FORBIDDEN_KEY" ? "FORBIDDEN_KEY" : "RAW_SECRET_IN_PERMISSIONS",
        path: secretFinding.path,
        message: secretFinding.message,
      });
    }

    const schemaProp = getOwnEnumerableDataValue(permissions, "schema");
    if (schemaProp.present || options.requireSchema === true) {
      if (!schemaProp.present || schemaProp.value !== PERMISSIONS_SCHEMA_ID) {
        findings.push({
          code: "INVALID_PERMISSIONS_SCHEMA",
          path: "permissions.schema",
          message: `permissions.schema must equal "${PERMISSIONS_SCHEMA_ID}".`,
        });
      }
    }

    const camelPolicyProp = getOwnEnumerableDataValue(permissions, "defaultPolicy");
    const snakePolicyProp = getOwnEnumerableDataValue(permissions, "default_policy");

    if (!camelPolicyProp.present && !snakePolicyProp.present) {
      findings.push({
        code: "DEFAULT_POLICY_NOT_DENY",
        path: "permissions.defaultPolicy",
        message: 'permissions.defaultPolicy (or default_policy) must be set to "deny".',
      });
    } else {
      if (camelPolicyProp.present && camelPolicyProp.value !== "deny") {
        findings.push({
          code: "DEFAULT_POLICY_NOT_DENY",
          path: "permissions.defaultPolicy",
          message: 'Default policy must strictly equal "deny" (default-deny mechanical floor).',
        });
      }
      if (snakePolicyProp.present && snakePolicyProp.value !== "deny") {
        findings.push({
          code: "DEFAULT_POLICY_NOT_DENY",
          path: "permissions.default_policy",
          message: 'Default policy must strictly equal "deny" (default-deny mechanical floor).',
        });
      }
    }

    const allowProp = getOwnEnumerableDataValue(permissions, "allow");
    if (!allowProp.present || !Array.isArray(allowProp.value)) {
      findings.push({
        code: "MISSING_ALLOW_LIST",
        path: "permissions.allow",
        message: "permissions.allow must be an array of explicitly allowed tool names.",
      });
    } else {
      const seenTools = new Set<string>();
      for (let i = 0; i < allowProp.value.length; i += 1) {
        const entry = allowProp.value[i];
        const entryPath = `permissions.allow[${i}]`;
        if (typeof entry !== "string" || entry.trim().length === 0 || entry !== entry.trim()) {
          findings.push({
            code: "INVALID_TOOL_ENTRY",
            path: entryPath,
            message: "Allowed tool entry must be a non-empty trimmed string.",
          });
          continue;
        }
        checkedTools += 1;
        if (entry.includes("*") || entry.includes("?")) {
          findings.push({
            code: "WILDCARD_ALLOW_FORBIDDEN",
            path: entryPath,
            message: `Wildcard tool entry "${entry}" is forbidden in default-deny permissions.`,
          });
          continue;
        }
        if (seenTools.has(entry)) {
          findings.push({
            code: "DUPLICATE_TOOL_ENTRY",
            path: entryPath,
            message: `Duplicate tool entry "${entry}" in permissions.allow.`,
          });
          continue;
        }
        seenTools.add(entry);
        if (!knownTools.has(entry)) {
          findings.push({
            code: "UNKNOWN_TOOL",
            path: entryPath,
            message: `Allowed tool "${entry}" is not in the known tool registry.`,
          });
        }
      }
    }

    // Collect and validate ALL present approval gate maps without shadowing.
    const presentApprovalMaps: Array<{
      readonly key: (typeof APPROVAL_MAP_KEYS)[number];
      readonly map: Record<string, unknown>;
    }> = [];

    for (const mapKey of APPROVAL_MAP_KEYS) {
      if (!Object.hasOwn(permissions, mapKey)) continue;
      const mapProp = getOwnEnumerableDataValue(permissions, mapKey);
      if (!mapProp.present || !isPlainObject(mapProp.value)) {
        findings.push({
          code: "INVALID_APPROVAL_GATE",
          path: `permissions.${mapKey}`,
          message: `permissions.${mapKey} must be a plain object mapping tool names to approval gates.`,
        });
        continue;
      }
      presentApprovalMaps.push({ key: mapKey, map: mapProp.value });
    }

    for (const tool of [...requiredApprovalTools].toSorted(compareCodePoints)) {
      let foundInAnyMap = false;
      for (const { key: mapKey, map } of presentApprovalMaps) {
        if (!Object.hasOwn(map, tool)) continue;
        foundInAnyMap = true;
        const entryProp = getOwnEnumerableDataValue(map, tool);
        if (!entryProp.present || !isValidApprovalGateEntry(entryProp.value)) {
          findings.push({
            code: "INVALID_APPROVAL_GATE",
            path: `permissions.${mapKey}.${tool}`,
            message: `Approval gate for required tool "${tool}" in permissions.${mapKey} is disabled or malformed.`,
          });
        }
      }
      if (!foundInAnyMap) {
        findings.push({
          code: "MISSING_APPROVAL_GATE",
          path: `permissions.requireApproval.${tool}`,
          message: `Required approval-gated tool "${tool}" is missing an explicit approval gate.`,
        });
      }
    }

    // Detect cross-alias approval contradictions and omission shadowing across ALL present maps.
    if (presentApprovalMaps.length > 1) {
      const allApprovalTools = new Set<string>(requiredApprovalTools);
      for (const { map } of presentApprovalMaps) {
        for (const tool of Object.getOwnPropertyNames(map)) {
          if (!FORBIDDEN_OBJECT_KEYS.has(tool)) {
            allApprovalTools.add(tool);
          }
        }
      }

      for (const tool of [...allApprovalTools].toSorted(compareCodePoints)) {
        const states = new Map<string, "valid" | "invalid" | "missing">();
        let anyPresent = false;
        for (const { key: mapKey, map } of presentApprovalMaps) {
          if (!Object.hasOwn(map, tool)) {
            states.set(mapKey, "missing");
            continue;
          }
          anyPresent = true;
          const entryProp = getOwnEnumerableDataValue(map, tool);
          const valid = entryProp.present && isValidApprovalGateEntry(entryProp.value);
          states.set(mapKey, valid ? "valid" : "invalid");
        }
        if (!anyPresent) continue;
        const distinctStates = new Set(states.values());
        if (distinctStates.size > 1) {
          const summary = [...states.entries()].map(([k, s]) => `${k}=${s}`).join(", ");
          findings.push({
            code: "CONFLICTING_APPROVAL_GATE",
            path: `permissions.requireApproval.${tool}`,
            message: `Conflicting or omitted approval gate entries for "${tool}" across alias maps (${summary}).`,
          });
        }
      }
    }

    // Validate limits and ALL present self-approval fields without shadowing.
    let limitsObj: Record<string, unknown> | null = null;
    if (Object.hasOwn(permissions, "limits")) {
      const limitsProp = getOwnEnumerableDataValue(permissions, "limits");
      if (!limitsProp.present || !isPlainObject(limitsProp.value)) {
        findings.push({
          code: "INVALID_LIMITS",
          path: "permissions.limits",
          message: "permissions.limits must be a plain object when provided.",
        });
      } else {
        limitsObj = limitsProp.value;
      }
    }

    const selfApprovalChecks: Array<{
      readonly path: string;
      readonly container: Record<string, unknown> | null;
      readonly key: string;
    }> = [
      {
        path: "permissions.limits.forbidSelfApproval",
        container: limitsObj,
        key: "forbidSelfApproval",
      },
      {
        path: "permissions.limits.forbid_self_approval",
        container: limitsObj,
        key: "forbid_self_approval",
      },
      { path: "permissions.forbidSelfApproval", container: permissions, key: "forbidSelfApproval" },
      {
        path: "permissions.forbid_self_approval",
        container: permissions,
        key: "forbid_self_approval",
      },
    ];

    let anyExplicitSelfApprovalForbidTrue = false;
    let anyInvalidSelfApproval = false;
    for (const check of selfApprovalChecks) {
      if (!check.container || !Object.hasOwn(check.container, check.key)) continue;
      const prop = getOwnEnumerableDataValue(check.container, check.key);
      if (!prop.present || prop.value !== true) {
        anyInvalidSelfApproval = true;
        findings.push({
          code: "SELF_APPROVAL_FORBIDDEN",
          path: check.path,
          message: `${check.path} must be strictly true when present (self-approval is forbidden).`,
        });
      } else {
        anyExplicitSelfApprovalForbidTrue = true;
      }
    }

    if (
      options.requireForbidSelfApproval === true &&
      !anyExplicitSelfApprovalForbidTrue &&
      !anyInvalidSelfApproval
    ) {
      findings.push({
        code: "SELF_APPROVAL_NOT_FORBIDDEN",
        path: "permissions.limits.forbidSelfApproval",
        message: "permissions.limits.forbidSelfApproval must be explicitly set to true.",
      });
    }

    // Validate BOTH cliAllow and cli_allow if present (no alias shadowing).
    const hasCamelCli = Object.hasOwn(permissions, "cliAllow");
    const hasSnakeCli = Object.hasOwn(permissions, "cli_allow");
    let camelCliSet: readonly string[] | null = null;
    let snakeCliSet: readonly string[] | null = null;

    if (hasCamelCli) {
      const prop = getOwnEnumerableDataValue(permissions, "cliAllow");
      const res = validateCliAllowArray(
        prop.present ? prop.value : undefined,
        "permissions.cliAllow",
        knownCliCommands,
        findings,
      );
      checkedCliCommands += res.checked;
      camelCliSet = res.normalizedSet;
    }

    if (hasSnakeCli) {
      const prop = getOwnEnumerableDataValue(permissions, "cli_allow");
      const res = validateCliAllowArray(
        prop.present ? prop.value : undefined,
        "permissions.cli_allow",
        knownCliCommands,
        findings,
      );
      checkedCliCommands += res.checked;
      snakeCliSet = res.normalizedSet;
    }

    if (
      hasCamelCli &&
      hasSnakeCli &&
      camelCliSet !== null &&
      snakeCliSet !== null &&
      (camelCliSet.length !== snakeCliSet.length ||
        camelCliSet.some((cmd, idx) => cmd !== snakeCliSet[idx]))
    ) {
      findings.push({
        code: "CONFLICTING_CLI_ALLOW_LIST",
        path: "permissions.cliAllow",
        message:
          "permissions.cliAllow and permissions.cli_allow contain conflicting command lists.",
      });
    }
  }

  if (options.mcpConfig !== undefined) {
    auditMcpConfigObject(options.mcpConfig, allowedMcpEnvKeys, findings);
  }

  return {
    ok: findings.length === 0,
    checked_tools: checkedTools,
    checked_cli_commands: checkedCliCommands,
    findings,
  };
}

export interface AgentPackFileChecksum {
  readonly bytes: number;
  readonly sha256: string;
}

export interface AgentPackManifest {
  readonly schema: typeof AGENT_PACK_MANIFEST_SCHEMA_ID;
  readonly service: string;
  readonly config_schema: string;
  readonly version: string;
  readonly no_symlinks: boolean;
  readonly files: Readonly<Record<string, AgentPackFileChecksum>>;
}

export type AgentPackVerifyFindingCode =
  | "PACK_DIR_NOT_FOUND"
  | "INVALID_PACK_DIR"
  | "MANIFEST_NOT_FOUND"
  | "INVALID_MANIFEST"
  | "INVALID_MANIFEST_SCHEMA"
  | "MANIFEST_NO_SYMLINKS_REQUIRED"
  | "MANIFEST_SERVICE_MISMATCH"
  | "MANIFEST_CONFIG_SCHEMA_MISMATCH"
  | "MISSING_MANIFEST_FILES"
  | "INVALID_MANIFEST_ENTRY"
  | "SYMLINK_FORBIDDEN"
  | "PATH_TRAVERSAL_FORBIDDEN"
  | "UNSUPPORTED_FILE_TYPE"
  | "MISSING_PACK_FILE"
  | "BYTE_SIZE_MISMATCH"
  | "CHECKSUM_MISMATCH"
  | "UNDECLARED_PACK_FILE"
  | "RAW_SECRET_IN_PACK_FILE";

export interface AgentPackVerifyFinding {
  readonly code: AgentPackVerifyFindingCode;
  readonly path: string;
  readonly message: string;
}

export interface VerifyAgentPackManifestOptions {
  readonly manifestFile?: string;
  readonly requireNoSymlinks?: boolean;
  readonly expectedService?: string;
  readonly expectedConfigSchema?: string;
  readonly scanForSecrets?: boolean;
  readonly compat?: AgentPackManifestCompat;
}

export interface VerifyAgentPackManifestResult {
  readonly ok: boolean;
  readonly pack_dir: string;
  readonly manifest_file: string;
  readonly checked_files: number;
  readonly manifest: AgentPackManifest | null;
  readonly findings: readonly AgentPackVerifyFinding[];
}

function isSafeRelativePackPath(packRoot: string, relPath: string): boolean {
  if (
    relPath.length === 0 ||
    relPath.startsWith("/") ||
    relPath.includes("\\") ||
    relPath.includes("\0") ||
    WINDOWS_DRIVE_PREFIX_PATTERN.test(relPath) ||
    hasControlChar(relPath) ||
    hasLoneSurrogate(relPath) ||
    FORBIDDEN_OBJECT_KEYS.has(relPath)
  ) {
    return false;
  }
  const segments = relPath.split("/");
  if (
    segments.some(
      (segment) =>
        segment.length === 0 ||
        segment === "." ||
        segment === ".." ||
        FORBIDDEN_OBJECT_KEYS.has(segment),
    )
  ) {
    return false;
  }
  const resolvedRoot = resolve(packRoot);
  const resolvedTarget = resolve(resolvedRoot, relPath);
  return resolvedTarget.startsWith(`${resolvedRoot}${sep}`);
}

function isSameManifestFileName(relPath: string, manifestFile: string): boolean {
  return relPath.toLowerCase() === manifestFile.toLowerCase();
}

function isPathContainedWithin(realRoot: string, realCandidate: string): boolean {
  return realCandidate === realRoot || realCandidate.startsWith(`${realRoot}${sep}`);
}

type SafeFileReadResult =
  | { readonly ok: true; readonly contents: Buffer }
  | {
      readonly ok: false;
      readonly code:
        "SYMLINK_FORBIDDEN" | "MISSING_PACK_FILE" | "UNSUPPORTED_FILE_TYPE" | "INVALID_PACK_DIR";
      readonly message: string;
    };

function readRegularFileSafely(
  filePath: string,
  displayPath: string,
  requireNoSymlinks: boolean,
): SafeFileReadResult {
  const noFollowFlag = requireNoSymlinks ? (fsConstants.O_NOFOLLOW ?? 0) : 0;
  const nonBlockFlag = fsConstants.O_NONBLOCK ?? 0;
  const flags = fsConstants.O_RDONLY | noFollowFlag | nonBlockFlag;

  let fd: number;
  try {
    fd = openSync(filePath, flags);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (code === "ELOOP" || code === "EMLINK") {
      return {
        ok: false,
        code: "SYMLINK_FORBIDDEN",
        message: `Symbolic link "${displayPath}" is forbidden inside a distributed agent pack.`,
      };
    }
    if (code === "ENOENT") {
      return {
        ok: false,
        code: "MISSING_PACK_FILE",
        message: `File "${displayPath}" does not exist on disk.`,
      };
    }
    if (code === "ENXIO" || code === "EISDIR") {
      return {
        ok: false,
        code: "UNSUPPORTED_FILE_TYPE",
        message: `Entry "${displayPath}" is not a regular file.`,
      };
    }
    return {
      ok: false,
      code: "INVALID_PACK_DIR",
      message: `Cannot open file "${displayPath}" (${code ?? "IO_ERROR"}).`,
    };
  }

  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return {
        ok: false,
        code: "UNSUPPORTED_FILE_TYPE",
        message: `Entry "${displayPath}" is not a regular file.`,
      };
    }
    return { ok: true, contents: readFileSync(fd) };
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    return {
      ok: false,
      code: "INVALID_PACK_DIR",
      message: `Cannot read file "${displayPath}" (${code ?? "IO_ERROR"}).`,
    };
  } finally {
    try {
      closeSync(fd);
    } catch {
      // Ignore close failure after read.
    }
  }
}

function walkPackDirectory(
  packRoot: string,
  manifestFile: string,
  requireNoSymlinks: boolean,
):
  | { readonly ok: true; readonly files: readonly string[]; readonly realPackRoot: string }
  | { readonly ok: false; readonly finding: AgentPackVerifyFinding } {
  let rootStat: ReturnType<typeof lstatSync>;
  try {
    rootStat = lstatSync(packRoot);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    return {
      ok: false,
      finding: {
        code: code === "ENOENT" ? "PACK_DIR_NOT_FOUND" : "INVALID_PACK_DIR",
        path: ".",
        message:
          code === "ENOENT"
            ? `Agent pack directory not found: ${packRoot}`
            : `Cannot inspect agent pack directory: ${packRoot}`,
      },
    };
  }

  if (rootStat.isSymbolicLink()) {
    if (requireNoSymlinks) {
      return {
        ok: false,
        finding: {
          code: "SYMLINK_FORBIDDEN",
          path: ".",
          message: "Agent pack root directory must not be a symbolic link.",
        },
      };
    }
    return {
      ok: false,
      finding: {
        code: "INVALID_PACK_DIR",
        path: ".",
        message: "Agent pack root path must be a real directory.",
      },
    };
  }

  if (!rootStat.isDirectory()) {
    return {
      ok: false,
      finding: {
        code: "INVALID_PACK_DIR",
        path: ".",
        message: "Agent pack path must be a directory.",
      },
    };
  }

  let realPackRoot: string;
  try {
    realPackRoot = realpathSync(packRoot);
  } catch {
    return {
      ok: false,
      finding: {
        code: "INVALID_PACK_DIR",
        path: ".",
        message: `Cannot resolve real path of agent pack directory: ${packRoot}`,
      },
    };
  }

  const files: string[] = [];
  const visitedRealDirs = new Set<string>([realPackRoot]);

  const visit = (dir: string): AgentPackVerifyFinding | null => {
    let entries: string[];
    try {
      entries = readdirSync(dir).toSorted(compareCodePoints);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException | undefined)?.code;
      const relDir = relative(packRoot, dir).split(sep).join("/") || ".";
      return {
        code: "INVALID_PACK_DIR",
        path: relDir,
        message: `Cannot list directory "${relDir}" (${code ?? "IO_ERROR"}).`,
      };
    }

    for (const entry of entries) {
      if (
        entry === ".." ||
        entry === "." ||
        entry.includes("/") ||
        entry.includes("\\") ||
        entry.includes("\0") ||
        hasControlChar(entry) ||
        hasLoneSurrogate(entry)
      ) {
        return {
          code: "PATH_TRAVERSAL_FORBIDDEN",
          path: entry,
          message: `Forbidden directory entry name "${entry}" inside agent pack.`,
        };
      }
      const fullPath = join(dir, entry);
      const rel = relative(packRoot, fullPath).split(sep).join("/");

      let linkStat: ReturnType<typeof lstatSync>;
      try {
        linkStat = lstatSync(fullPath);
      } catch (error) {
        const code = (error as NodeJS.ErrnoException | undefined)?.code;
        return {
          code: code === "ENOENT" ? "MISSING_PACK_FILE" : "INVALID_PACK_DIR",
          path: rel,
          message: `Cannot inspect entry "${rel}" (${code ?? "IO_ERROR"}).`,
        };
      }

      if (linkStat.isSymbolicLink()) {
        if (requireNoSymlinks) {
          return {
            code: "SYMLINK_FORBIDDEN",
            path: rel,
            message: `Symbolic link "${rel}" is forbidden inside a distributed agent pack.`,
          };
        }
        let targetReal: string;
        let targetStat: ReturnType<typeof statSync>;
        try {
          targetReal = realpathSync(fullPath);
          targetStat = statSync(fullPath);
        } catch {
          return {
            code: "MISSING_PACK_FILE",
            path: rel,
            message: `Broken symbolic link "${rel}" inside agent pack.`,
          };
        }
        if (!isPathContainedWithin(realPackRoot, targetReal)) {
          return {
            code: "PATH_TRAVERSAL_FORBIDDEN",
            path: rel,
            message: `Symbolic link "${rel}" escapes the agent pack root directory.`,
          };
        }
        if (targetStat.isDirectory()) {
          if (visitedRealDirs.has(targetReal)) continue;
          visitedRealDirs.add(targetReal);
          const nestedFinding = visit(fullPath);
          if (nestedFinding !== null) return nestedFinding;
          continue;
        }
        if (targetStat.isFile()) {
          if (rel === manifestFile) {
            continue;
          }
          if (isSameManifestFileName(rel, manifestFile)) {
            return {
              code: "INVALID_MANIFEST",
              path: rel,
              message: `Case-variant manifest file "${rel}" collides with "${manifestFile}".`,
            };
          }
          files.push(rel);
          continue;
        }
        return {
          code: "UNSUPPORTED_FILE_TYPE",
          path: rel,
          message: `Unsupported non-regular file entry "${rel}" inside agent pack.`,
        };
      }

      if (linkStat.isDirectory()) {
        try {
          visitedRealDirs.add(realpathSync(fullPath));
        } catch {
          return {
            code: "INVALID_PACK_DIR",
            path: rel,
            message: `Cannot resolve real path for directory "${rel}".`,
          };
        }
        const nestedFinding = visit(fullPath);
        if (nestedFinding !== null) return nestedFinding;
        continue;
      }

      if (linkStat.isFile()) {
        if (rel === manifestFile) {
          continue;
        }
        if (isSameManifestFileName(rel, manifestFile)) {
          return {
            code: "INVALID_MANIFEST",
            path: rel,
            message: `Case-variant manifest file "${rel}" collides with "${manifestFile}".`,
          };
        }
        files.push(rel);
        continue;
      }

      return {
        code: "UNSUPPORTED_FILE_TYPE",
        path: rel,
        message: `Unsupported non-regular file entry "${rel}" inside agent pack.`,
      };
    }
    return null;
  };

  const finding = visit(packRoot);
  if (finding !== null) {
    return { ok: false, finding };
  }
  return { ok: true, files: files.toSorted(compareCodePoints), realPackRoot };
}

/**
 * Verifies a self-contained checksum-pinned Archway agent pack directory:
 * - Walks `packDir` with `lstatSync` and fails immediately on any symlink (when `requireNoSymlinks`
 *   is true) or path-traversal / escaping symlink entry.
 * - Opens manifest and pack files with `O_NOFOLLOW` + `fstatSync` to eliminate check-then-read TOCTOU.
 * - Validates strict `archway.manifest.json` structure and every declared file's exact byte size
 *   and constant-time SHA-256 checksum.
 * - Fails if any undeclared extra file exists in `packDir` (preventing unverified payload smuggling).
 */
export function verifyAgentPackManifest(
  packDir: string,
  options: VerifyAgentPackManifestOptions = {},
): VerifyAgentPackManifestResult {
  const manifestFile = options.manifestFile ?? DEFAULT_AGENT_PACK_MANIFEST_FILE;
  const requireNoSymlinks = options.requireNoSymlinks !== false;
  const resolvedPackDir = resolve(packDir);

  if (!isSafeRelativePackPath(resolvedPackDir, manifestFile)) {
    return {
      ok: false,
      pack_dir: resolvedPackDir,
      manifest_file: manifestFile,
      checked_files: 0,
      manifest: null,
      findings: [
        {
          code: "PATH_TRAVERSAL_FORBIDDEN",
          path: manifestFile,
          message: `Manifest filename "${manifestFile}" contains forbidden path traversal or invalid characters.`,
        },
      ],
    };
  }

  const walked = walkPackDirectory(resolvedPackDir, manifestFile, requireNoSymlinks);
  if (!walked.ok) {
    return {
      ok: false,
      pack_dir: resolvedPackDir,
      manifest_file: manifestFile,
      checked_files: 0,
      manifest: null,
      findings: [walked.finding],
    };
  }

  const manifestPath = join(resolvedPackDir, manifestFile);
  if (!requireNoSymlinks) {
    try {
      const realManifest = realpathSync(manifestPath);
      if (!isPathContainedWithin(walked.realPackRoot, realManifest)) {
        return {
          ok: false,
          pack_dir: resolvedPackDir,
          manifest_file: manifestFile,
          checked_files: 0,
          manifest: null,
          findings: [
            {
              code: "PATH_TRAVERSAL_FORBIDDEN",
              path: manifestFile,
              message: `Manifest "${manifestFile}" resolves outside the agent pack root directory.`,
            },
          ],
        };
      }
    } catch {
      return {
        ok: false,
        pack_dir: resolvedPackDir,
        manifest_file: manifestFile,
        checked_files: 0,
        manifest: null,
        findings: [
          {
            code: "MANIFEST_NOT_FOUND",
            path: manifestFile,
            message: `Agent pack manifest not found: ${manifestFile}`,
          },
        ],
      };
    }
  }

  const manifestRead = readRegularFileSafely(manifestPath, manifestFile, requireNoSymlinks);
  if (!manifestRead.ok) {
    return {
      ok: false,
      pack_dir: resolvedPackDir,
      manifest_file: manifestFile,
      checked_files: 0,
      manifest: null,
      findings: [
        {
          code:
            manifestRead.code === "MISSING_PACK_FILE"
              ? "MANIFEST_NOT_FOUND"
              : manifestRead.code === "SYMLINK_FORBIDDEN"
                ? "SYMLINK_FORBIDDEN"
                : "INVALID_MANIFEST",
          path: manifestFile,
          message: manifestRead.message,
        },
      ],
    };
  }

  let parsedRaw: unknown;
  try {
    parsedRaw = JSON.parse(manifestRead.contents.toString("utf8")) as unknown;
  } catch {
    return {
      ok: false,
      pack_dir: resolvedPackDir,
      manifest_file: manifestFile,
      checked_files: 0,
      manifest: null,
      findings: [
        {
          code: "INVALID_MANIFEST",
          path: manifestFile,
          message: `Agent pack manifest "${manifestFile}" is not valid JSON.`,
        },
      ],
    };
  }

  if (!isPlainObject(parsedRaw)) {
    return {
      ok: false,
      pack_dir: resolvedPackDir,
      manifest_file: manifestFile,
      checked_files: 0,
      manifest: null,
      findings: [
        {
          code: "INVALID_MANIFEST",
          path: manifestFile,
          message: `Agent pack manifest "${manifestFile}" must be a JSON object.`,
        },
      ],
    };
  }

  const manifestSafety = inspectObjectSafety(parsedRaw, manifestFile, {
    maxDepth: 16,
    maxValues: 50_000,
  });
  if (manifestSafety !== null) {
    return {
      ok: false,
      pack_dir: resolvedPackDir,
      manifest_file: manifestFile,
      checked_files: 0,
      manifest: null,
      findings: [
        {
          code: "INVALID_MANIFEST",
          path: manifestSafety.path,
          message: `Manifest failed structural safety check (${manifestSafety.kind}) at ${manifestSafety.path}.`,
        },
      ],
    };
  }

  const findings: AgentPackVerifyFinding[] = [];
  const compat: AgentPackManifestCompat = options.compat ?? "strict";
  const isEstateCompat = compat === "estate-v1";
  const allowedTopKeys = isEstateCompat
    ? ALLOWED_ESTATE_V1_MANIFEST_TOP_LEVEL_KEYS
    : ALLOWED_MANIFEST_TOP_LEVEL_KEYS;

  for (const topKey of Object.getOwnPropertyNames(parsedRaw).toSorted(compareCodePoints)) {
    if (!allowedTopKeys.has(topKey)) {
      findings.push({
        code: "INVALID_MANIFEST",
        path: `${manifestFile}.${topKey}`,
        message: `Manifest contains unexpected top-level property "${topKey}".`,
      });
    }
  }

  if (options.scanForSecrets === true) {
    for (const secretFinding of scanForRawSecrets(parsedRaw, {
      basePath: manifestFile,
      allowEnvPlaceholders: true,
    })) {
      findings.push({
        code: "RAW_SECRET_IN_PACK_FILE",
        path: secretFinding.path,
        message: secretFinding.message,
      });
    }
  }

  const schemaValid =
    parsedRaw.schema === AGENT_PACK_MANIFEST_SCHEMA_ID ||
    (isEstateCompat && parsedRaw.schema === LEGACY_AGENT_PACK_MANIFEST_SCHEMA_ID);
  if (!schemaValid) {
    findings.push({
      code: "INVALID_MANIFEST_SCHEMA",
      path: `${manifestFile}.schema`,
      message: isEstateCompat
        ? `Manifest schema must equal "${AGENT_PACK_MANIFEST_SCHEMA_ID}" or "${LEGACY_AGENT_PACK_MANIFEST_SCHEMA_ID}".`
        : `Manifest schema must equal "${AGENT_PACK_MANIFEST_SCHEMA_ID}".`,
    });
  }

  if (parsedRaw.no_symlinks === undefined) {
    if (!isEstateCompat) {
      findings.push({
        code: "INVALID_MANIFEST",
        path: `${manifestFile}.no_symlinks`,
        message: "Manifest must declare boolean no_symlinks.",
      });
    }
  } else if (typeof parsedRaw.no_symlinks !== "boolean") {
    findings.push({
      code: "INVALID_MANIFEST",
      path: `${manifestFile}.no_symlinks`,
      message: "Manifest must declare boolean no_symlinks.",
    });
  } else if (requireNoSymlinks && parsedRaw.no_symlinks !== true) {
    findings.push({
      code: "MANIFEST_NO_SYMLINKS_REQUIRED",
      path: `${manifestFile}.no_symlinks`,
      message: "Manifest must explicitly declare no_symlinks: true.",
    });
  }

  const hasService = Object.hasOwn(parsedRaw, "service");
  const hasPackage = isEstateCompat && Object.hasOwn(parsedRaw, "package");
  let resolvedService = "";
  if (hasService && hasPackage && parsedRaw.service !== parsedRaw.package) {
    findings.push({
      code: "INVALID_MANIFEST",
      path: `${manifestFile}.service`,
      message: "Manifest must not declare conflicting service and package identifiers.",
    });
  } else if (hasService) {
    if (typeof parsedRaw.service !== "string" || parsedRaw.service.trim().length === 0) {
      findings.push({
        code: "INVALID_MANIFEST",
        path: `${manifestFile}.service`,
        message: "Manifest requires a non-empty string service identifier.",
      });
    } else {
      resolvedService = parsedRaw.service;
    }
  } else if (hasPackage) {
    if (typeof parsedRaw.package !== "string" || parsedRaw.package.trim().length === 0) {
      findings.push({
        code: "INVALID_MANIFEST",
        path: `${manifestFile}.package`,
        message: "Manifest requires a non-empty string package identifier.",
      });
    } else {
      resolvedService = parsedRaw.package;
    }
  } else {
    findings.push({
      code: "INVALID_MANIFEST",
      path: `${manifestFile}.service`,
      message: "Manifest requires a non-empty string service identifier.",
    });
  }

  if (
    resolvedService.length > 0 &&
    options.expectedService !== undefined &&
    resolvedService !== options.expectedService
  ) {
    findings.push({
      code: "MANIFEST_SERVICE_MISMATCH",
      path: `${manifestFile}.service`,
      message: `Expected manifest service "${options.expectedService}", got "${resolvedService}".`,
    });
  }

  if (
    typeof parsedRaw.config_schema !== "string" ||
    !CONFIG_SCHEMA_PATTERN.test(parsedRaw.config_schema)
  ) {
    findings.push({
      code: "INVALID_MANIFEST",
      path: `${manifestFile}.config_schema`,
      message: `Manifest config_schema must match ${CONFIG_SCHEMA_PATTERN.source}.`,
    });
  } else if (
    options.expectedConfigSchema !== undefined &&
    parsedRaw.config_schema !== options.expectedConfigSchema
  ) {
    findings.push({
      code: "MANIFEST_CONFIG_SCHEMA_MISMATCH",
      path: `${manifestFile}.config_schema`,
      message: `Expected manifest config_schema "${options.expectedConfigSchema}", got "${parsedRaw.config_schema}".`,
    });
  }

  let resolvedVersion = "1";
  const hasVersion = Object.hasOwn(parsedRaw, "version");
  const hasPackageVersion = isEstateCompat && Object.hasOwn(parsedRaw, "package_version");
  if (hasVersion && hasPackageVersion) {
    const versionValid =
      typeof parsedRaw.version === "string" && parsedRaw.version.trim().length > 0;
    const pkgVersionValid =
      typeof parsedRaw.package_version === "string" && parsedRaw.package_version.trim().length > 0;
    if (!versionValid) {
      findings.push({
        code: "INVALID_MANIFEST",
        path: `${manifestFile}.version`,
        message: "Manifest requires a non-empty string version.",
      });
    }
    if (!pkgVersionValid) {
      findings.push({
        code: "INVALID_MANIFEST",
        path: `${manifestFile}.package_version`,
        message: "Manifest requires a non-empty string package_version.",
      });
    }
    if (versionValid && pkgVersionValid) {
      if (parsedRaw.version !== parsedRaw.package_version) {
        findings.push({
          code: "INVALID_MANIFEST",
          path: `${manifestFile}.version`,
          message: "Manifest must not declare conflicting version and package_version values.",
        });
      } else {
        resolvedVersion = parsedRaw.version as string;
      }
    }
  } else if (hasVersion) {
    if (typeof parsedRaw.version !== "string" || parsedRaw.version.trim().length === 0) {
      findings.push({
        code: "INVALID_MANIFEST",
        path: `${manifestFile}.version`,
        message: "Manifest requires a non-empty string version.",
      });
    } else {
      resolvedVersion = parsedRaw.version;
    }
  } else if (hasPackageVersion) {
    if (
      typeof parsedRaw.package_version !== "string" ||
      parsedRaw.package_version.trim().length === 0
    ) {
      findings.push({
        code: "INVALID_MANIFEST",
        path: `${manifestFile}.package_version`,
        message: "Manifest requires a non-empty string package_version.",
      });
    } else {
      resolvedVersion = parsedRaw.package_version;
    }
  } else if (!isEstateCompat) {
    findings.push({
      code: "INVALID_MANIFEST",
      path: `${manifestFile}.version`,
      message: "Manifest requires a non-empty string version.",
    });
  }

  if (!isPlainObject(parsedRaw.files) || Object.getOwnPropertyNames(parsedRaw.files).length === 0) {
    findings.push({
      code: "MISSING_MANIFEST_FILES",
      path: `${manifestFile}.files`,
      message: "Manifest must declare a non-empty files checksum map.",
    });
    return {
      ok: false,
      pack_dir: resolvedPackDir,
      manifest_file: manifestFile,
      checked_files: 0,
      manifest: null,
      findings,
    };
  }

  const discoveredSet = new Set(walked.files);
  const declaredSet = new Set<string>();
  const verifiedFiles: Record<string, AgentPackFileChecksum> = {};
  let checkedFiles = 0;

  const declaredKeys = Object.getOwnPropertyNames(parsedRaw.files).toSorted(compareCodePoints);
  for (const relPath of declaredKeys) {
    if (
      !isSafeRelativePackPath(resolvedPackDir, relPath) ||
      isSameManifestFileName(relPath, manifestFile)
    ) {
      return {
        ok: false,
        pack_dir: resolvedPackDir,
        manifest_file: manifestFile,
        checked_files: checkedFiles,
        manifest: null,
        findings: [
          ...findings,
          {
            code: "PATH_TRAVERSAL_FORBIDDEN",
            path: relPath,
            message: `Manifest file path "${relPath}" contains forbidden path traversal or invalid segments.`,
          },
        ],
      };
    }

    declaredSet.add(relPath);
    const meta = parsedRaw.files[relPath];
    let expectedBytes: number | null = null;
    let expectedShaHex: string | null = null;

    if (isEstateCompat && typeof meta === "string") {
      const prefixed = PREFIXED_SHA256_HEX_PATTERN.exec(meta);
      if (prefixed?.[1]) {
        expectedShaHex = prefixed[1];
      }
    } else if (
      isPlainObject(meta) &&
      Object.getOwnPropertyNames(meta).length === 2 &&
      typeof meta.bytes === "number" &&
      Number.isSafeInteger(meta.bytes) &&
      meta.bytes >= 0 &&
      typeof meta.sha256 === "string"
    ) {
      if (SHA256_HEX_PATTERN.test(meta.sha256)) {
        expectedBytes = meta.bytes;
        expectedShaHex = meta.sha256;
      } else if (isEstateCompat) {
        const prefixed = PREFIXED_SHA256_HEX_PATTERN.exec(meta.sha256);
        if (prefixed?.[1]) {
          expectedBytes = meta.bytes;
          expectedShaHex = prefixed[1];
        }
      }
    }

    if (expectedShaHex === null) {
      findings.push({
        code: "INVALID_MANIFEST_ENTRY",
        path: relPath,
        message: isEstateCompat
          ? `Manifest entry "${relPath}" must specify integer "bytes" >= 0 with a 64-hex (or sha256:-prefixed) digest, or a "sha256:<64-hex>" digest string.`
          : `Manifest entry "${relPath}" must specify only integer "bytes" >= 0 and 64-hex "sha256".`,
      });
      continue;
    }

    if (!discoveredSet.has(relPath)) {
      findings.push({
        code: "MISSING_PACK_FILE",
        path: relPath,
        message: `Manifest entry "${relPath}" is missing on disk.`,
      });
      continue;
    }

    const fullPath = join(resolvedPackDir, relPath);
    if (!requireNoSymlinks) {
      try {
        const realTarget = realpathSync(fullPath);
        if (!isPathContainedWithin(walked.realPackRoot, realTarget)) {
          return {
            ok: false,
            pack_dir: resolvedPackDir,
            manifest_file: manifestFile,
            checked_files: checkedFiles,
            manifest: null,
            findings: [
              ...findings,
              {
                code: "PATH_TRAVERSAL_FORBIDDEN",
                path: relPath,
                message: `Pack entry "${relPath}" resolves outside the agent pack root directory.`,
              },
            ],
          };
        }
      } catch {
        findings.push({
          code: "MISSING_PACK_FILE",
          path: relPath,
          message: `Pack entry "${relPath}" could not be resolved on disk.`,
        });
        continue;
      }
    }

    const fileRead = readRegularFileSafely(fullPath, relPath, requireNoSymlinks);
    if (!fileRead.ok) {
      if (fileRead.code === "SYMLINK_FORBIDDEN") {
        return {
          ok: false,
          pack_dir: resolvedPackDir,
          manifest_file: manifestFile,
          checked_files: checkedFiles,
          manifest: null,
          findings: [
            ...findings,
            {
              code: "SYMLINK_FORBIDDEN",
              path: relPath,
              message: fileRead.message,
            },
          ],
        };
      }
      findings.push({
        code: fileRead.code,
        path: relPath,
        message: fileRead.message,
      });
      continue;
    }

    checkedFiles += 1;
    const contents = fileRead.contents;
    const actualSha = sha256Hex(contents);

    if (expectedBytes !== null && contents.byteLength !== expectedBytes) {
      findings.push({
        code: "BYTE_SIZE_MISMATCH",
        path: relPath,
        message: `Byte size mismatch for "${relPath}": expected ${expectedBytes}, actual ${contents.byteLength}.`,
      });
    }

    const expectedHashBytes = Buffer.from(expectedShaHex, "hex");
    const actualHashBytes = Buffer.from(actualSha, "hex");
    if (!timingSafeEqual(expectedHashBytes, actualHashBytes)) {
      findings.push({
        code: "CHECKSUM_MISMATCH",
        path: relPath,
        message: `SHA-256 mismatch for "${relPath}": expected ${expectedShaHex}, actual ${actualSha}.`,
      });
    }

    if (options.scanForSecrets === true) {
      const text = contents.toString("utf8");
      const rule = scanStringForRawSecrets(text, {
        allowEnvPlaceholders: true,
      });
      if (rule !== null) {
        findings.push({
          code: "RAW_SECRET_IN_PACK_FILE",
          path: relPath,
          message: `Raw secret pattern (${rule}) detected in pack file "${relPath}".`,
        });
      }
      if (relPath.toLowerCase().endsWith(".json")) {
        try {
          const parsedJson = JSON.parse(text) as unknown;
          for (const jsonSecret of scanForRawSecrets(parsedJson, {
            basePath: relPath,
            allowEnvPlaceholders: true,
          })) {
            findings.push({
              code: "RAW_SECRET_IN_PACK_FILE",
              path: jsonSecret.path,
              message: jsonSecret.message,
            });
          }
        } catch {
          // Non-JSON or malformed JSON file was already raw-string scanned above.
        }
      }
    }

    Object.defineProperty(verifiedFiles, relPath, {
      value: { bytes: contents.byteLength, sha256: expectedShaHex },
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }

  for (const relPath of walked.files) {
    if (!declaredSet.has(relPath)) {
      findings.push({
        code: "UNDECLARED_PACK_FILE",
        path: relPath,
        message: `Undeclared file "${relPath}" exists in agent pack directory.`,
      });
    }
  }

  const ok = findings.length === 0;
  const verifiedManifest: AgentPackManifest | null = ok
    ? {
        schema: AGENT_PACK_MANIFEST_SCHEMA_ID,
        service: resolvedService,
        config_schema: parsedRaw.config_schema as string,
        version: resolvedVersion,
        no_symlinks:
          typeof parsedRaw.no_symlinks === "boolean" ? parsedRaw.no_symlinks : requireNoSymlinks,
        files: verifiedFiles,
      }
    : null;

  return {
    ok,
    pack_dir: resolvedPackDir,
    manifest_file: manifestFile,
    checked_files: checkedFiles,
    manifest: verifiedManifest,
    findings,
  };
}

export interface BuildAgentPackManifestInput {
  readonly packDir: string;
  readonly service: string;
  readonly configSchema: string;
  readonly version: string;
  readonly manifestFile?: string;
  readonly write?: boolean;
}

/**
 * Deterministically computes (and optionally writes) a checksum-pinned `archway.manifest.json`
 * for an agent pack directory. Rejects empty pack directories, symlinks, and path-traversal entries.
 */
export function buildAgentPackManifest(input: BuildAgentPackManifestInput): AgentPackManifest {
  if (typeof input.service !== "string" || input.service.trim().length === 0) {
    throw new RangeError("service must be a non-empty string.");
  }
  if (typeof input.configSchema !== "string" || !CONFIG_SCHEMA_PATTERN.test(input.configSchema)) {
    throw new RangeError(
      `configSchema "${String(input.configSchema)}" must match ${CONFIG_SCHEMA_PATTERN.source}.`,
    );
  }
  if (typeof input.version !== "string" || input.version.trim().length === 0) {
    throw new RangeError("version must be a non-empty string.");
  }

  const manifestFile = input.manifestFile ?? DEFAULT_AGENT_PACK_MANIFEST_FILE;
  const resolvedPackDir = resolve(input.packDir);
  if (!isSafeRelativePackPath(resolvedPackDir, manifestFile)) {
    throw new RangeError(
      `manifestFile "${manifestFile}" contains forbidden path traversal or invalid characters.`,
    );
  }

  const walked = walkPackDirectory(resolvedPackDir, manifestFile, true);
  if (!walked.ok) {
    throw new Error(`${walked.finding.code}: ${walked.finding.message}`);
  }
  if (walked.files.length === 0) {
    throw new Error("MISSING_MANIFEST_FILES: Agent pack directory contains no pack files.");
  }

  const files: Record<string, AgentPackFileChecksum> = {};
  for (const relPath of walked.files) {
    if (!isSafeRelativePackPath(resolvedPackDir, relPath)) {
      throw new Error(`PATH_TRAVERSAL_FORBIDDEN: Unsafe relative path "${relPath}".`);
    }
    const readRes = readRegularFileSafely(join(resolvedPackDir, relPath), relPath, true);
    if (!readRes.ok) {
      throw new Error(`${readRes.code}: ${readRes.message}`);
    }
    Object.defineProperty(files, relPath, {
      value: {
        bytes: readRes.contents.byteLength,
        sha256: sha256Hex(readRes.contents),
      },
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }

  const manifest: AgentPackManifest = {
    schema: AGENT_PACK_MANIFEST_SCHEMA_ID,
    service: input.service.trim(),
    config_schema: input.configSchema,
    version: input.version.trim(),
    no_symlinks: true,
    files,
  };

  if (input.write === true) {
    const targetPath = join(resolvedPackDir, manifestFile);
    const noFollowFlag = fsConstants.O_NOFOLLOW ?? 0;
    const nonBlockFlag = fsConstants.O_NONBLOCK ?? 0;
    const fd = openSync(
      targetPath,
      fsConstants.O_WRONLY |
        fsConstants.O_CREAT |
        fsConstants.O_TRUNC |
        noFollowFlag |
        nonBlockFlag,
      0o644,
    );
    try {
      const st = fstatSync(fd);
      if (!st.isFile()) {
        throw new Error(
          `UNSUPPORTED_FILE_TYPE: Manifest target "${manifestFile}" is not a regular file.`,
        );
      }
      writeFileSync(fd, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
    } finally {
      closeSync(fd);
    }
  }

  return manifest;
}

import { createHash } from "node:crypto";
import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { resolve, sep } from "node:path";

export const ARCHWAY_APP_SCHEMA = "archway.app.v1" as const;

export const APP_SLUG_RE = /^[a-z][a-z0-9_-]{1,63}$/;
export const HANDLE_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
export const SHA256_RE = /^[0-9a-f]{64}$/;
export const GIT_SHA_RE = /^[0-9a-f]{40}$/;
export const GITHUB_OWNER_RE = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?$/;
export const GITHUB_REPO_RE = /^[a-zA-Z0-9._-]{1,100}$/;
export const EVENT_NAME_RE = /^[a-z0-9][a-z0-9._:/-]{1,95}$/;

export const CONSOLE_GROUPS = ["run", "engage", "data", "admin"] as const;
export type ConsoleGroup = (typeof CONSOLE_GROUPS)[number];

export const CONSOLE_ROLES = ["owner", "admin", "member"] as const;
export type ConsoleRole = (typeof CONSOLE_ROLES)[number];

export const ESTATE_HOSTS = [
  "commerce",
  "convert",
  "campaigns",
  "subscriptions",
  "reviews",
  "helpdesk",
  "connections",
  "attribution",
  "flows",
  "action-ledger",
  "agent",
] as const;
export type EstateHost = (typeof ESTATE_HOSTS)[number];

export const FUNCTION_TARGETS = [
  "cart.lines.discounts.generate.run",
  "purchase.discount.run",
  "purchase.delivery-customization.run",
  "purchase.payment-customization.run",
  "purchase.validation.run",
] as const;

export const METAFIELD_OWNER_TYPES = [
  "PRODUCT",
  "PRODUCTVARIANT",
  "COLLECTION",
  "CUSTOMER",
  "ORDER",
  "DRAFTORDER",
  "SHOP",
] as const;

export const ARTIFACT_CAPS = {
  manifestBytes: 64 * 1024,
  wasmBytes: 256 * 1024,
  inputQueryBytes: 3_000,
  pixelBytes: 64 * 1024,
  maxCheckoutBlocks: 10,
  maxConfigFragmentsPerHost: 10,
  configFragmentBytes: 64 * 1024,
} as const;

export interface ConsoleAppSpec {
  group: ConsoleGroup;
  storeScope: "required" | "optional";
  studioUrl: string;
  redirectUris: string[];
  allowedRoles: ConsoleRole[];
  deepLinks?: Record<string, string>;
}

export interface CommerceOAuthSpec {
  appUrl: string;
  redirectUrls: string[];
  complianceUrls?: {
    customersDataRequest?: string;
    customersRedact?: string;
    shopRedact?: string;
  };
  scopes: string[];
}

export interface CommerceWebhookSpec {
  topic: string;
  path: string;
  includeFields?: string[];
}

export interface CommerceFunctionSpec {
  handle: string;
  title: string;
  target: (typeof FUNCTION_TARGETS)[number];
  discountClasses?: Array<"PRODUCT" | "ORDER" | "SHIPPING">;
  wasm: string;
  sha256: string;
  inputQuery: string;
  exportName?: string;
  defaultConfiguration?: Record<string, unknown>;
}

export interface CommercePixelSpec {
  handle: string;
  title: string;
  source: string;
  sha256: string;
}

export interface CommerceMetafieldSpec {
  ownerType: (typeof METAFIELD_OWNER_TYPES)[number];
  key: string;
  type: string;
  name: string;
  description?: string;
}

export interface CommerceExtensionSpec {
  required: boolean;
  oauth?: CommerceOAuthSpec;
  webhooks?: CommerceWebhookSpec[];
  functions?: CommerceFunctionSpec[];
  checkoutBlocks?: string[];
  pixels?: CommercePixelSpec[];
  metafields?: CommerceMetafieldSpec[];
}

export interface SubscriptionsWebhookSpec {
  topic?: string;
  events?: string[];
  url: string;
}

export interface SubscriptionsPortalLinkSpec {
  handle: string;
  title: string;
  slot?: string;
  url?: string;
  variantId?: string;
  sellingPlanId?: string;
}

export interface SubscriptionsBeforeChargeHookSpec {
  url: string;
  leadMinutes?: number;
  timeoutMs?: number;
}

export interface GenericHostExtensionSpec {
  required: boolean;
  scopes?: string[];
  events?: string[];
  configFragments?: string[];
  webhooks?: SubscriptionsWebhookSpec[];
  portalLinks?: SubscriptionsPortalLinkSpec[];
  beforeChargeHook?: SubscriptionsBeforeChargeHookSpec | null;
}

export interface AgentExtensionSpec {
  required: boolean;
  mcpUrl?: string;
  skills?: string[];
}

export interface ArchwayAppManifest {
  schema: typeof ARCHWAY_APP_SCHEMA;
  slug: string;
  name: string;
  version: string;
  description: string;
  developer: { name: string; url?: string };
  homepage?: string;
  icon?: string;
  console?: ConsoleAppSpec;
  extends: {
    commerce?: CommerceExtensionSpec;
    convert?: GenericHostExtensionSpec;
    campaigns?: GenericHostExtensionSpec;
    subscriptions?: GenericHostExtensionSpec;
    reviews?: GenericHostExtensionSpec;
    helpdesk?: GenericHostExtensionSpec;
    connections?: GenericHostExtensionSpec;
    attribution?: GenericHostExtensionSpec;
    flows?: GenericHostExtensionSpec;
    "action-ledger"?: GenericHostExtensionSpec;
    agent?: AgentExtensionSpec;
  };
}

export interface ValidationIssue {
  path: string;
  message: string;
}

export type ValidationResult<T> =
  { ok: true; value: T; issues: [] } | { ok: false; issues: ValidationIssue[] };

export type ParsedAppSource =
  | { kind: "github"; owner: string; repo: string; ref: string; canonical: string }
  | { kind: "url"; url: string; canonical: string };

export interface ArtifactCheckResult {
  ok: boolean;
  issues: ValidationIssue[];
  fixedHashes: Array<{ path: string; previous: string; updated: string }>;
  summary: {
    functions: number;
    checkoutBlocks: number;
    pixels: number;
    metafields: number;
    configFragments: Record<string, number>;
    skills: number;
  };
}

export interface InstallPlanContext {
  mode: "console" | "standalone-commerce";
  enabledHosts: readonly EstateHost[];
  storeCount?: number;
}

export interface HostInstallAction {
  host: EstateHost;
  status: "apply" | "skip_optional_uninstalled" | "blocked_missing_host" | "ignored_standalone";
  required: boolean;
  summary: string[];
}

export interface InstallPlan {
  installable: boolean;
  blockers: string[];
  warnings: string[];
  registersConsoleApp: boolean;
  hosts: HostInstallAction[];
  outboundHosts: string[];
  requestedScopes: string[];
}

export interface UpgradeDiff {
  fromSha: string | null;
  toSha: string | null;
  fromVersion: string;
  toVersion: string;
  addedScopes: string[];
  removedScopes: string[];
  addedOutboundHosts: string[];
  addedOrChangedFunctions: string[];
  addedOrChangedPixels: string[];
  addedOrChangedHosts: string[];
  addedConsoleRoles: string[];
  requiresReconsent: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 32 || code === 127) return true;
  }
  return false;
}

export function isPrivateOrLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "0.0.0.0" ||
    host === "::1" ||
    host === "::"
  ) {
    return true;
  }
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (v4) {
    const a = Number(v4[1]);
    const b = Number(v4[2]);
    if (
      a === 10 ||
      a === 127 ||
      a === 0 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    ) {
      return true;
    }
  }
  if (host.startsWith("fc") || host.startsWith("fd") || host.startsWith("fe80:")) {
    return true;
  }
  return false;
}

export function validatePublicHttpsUrl(
  raw: unknown,
  path: string,
  issues: ValidationIssue[],
  opts: { allowLoopback?: boolean } = {},
): string | undefined {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    issues.push({ path, message: "Must be a non-empty HTTPS URL" });
    return undefined;
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    issues.push({ path, message: "Must be a valid absolute URL" });
    return undefined;
  }
  if (parsed.username || parsed.password) {
    issues.push({ path, message: "URL must not contain credentials" });
    return undefined;
  }
  const isLoopback =
    parsed.hostname === "127.0.0.1" ||
    parsed.hostname === "localhost" ||
    parsed.hostname === "[::1]";
  if (
    parsed.protocol !== "https:" &&
    !(opts.allowLoopback && parsed.protocol === "http:" && isLoopback)
  ) {
    issues.push({ path, message: "URL must use https://" });
    return undefined;
  }
  if (!opts.allowLoopback && isPrivateOrLoopbackHost(parsed.hostname)) {
    issues.push({ path, message: "URL host must be a public hostname" });
    return undefined;
  }
  return parsed.href.replace(/\/$/, "");
}

export function validateRelativeRepoPath(
  raw: unknown,
  path: string,
  issues: ValidationIssue[],
): string | undefined {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    issues.push({ path, message: "Must be a non-empty relative path" });
    return undefined;
  }
  const clean = raw.trim();
  if (
    clean.startsWith("/") ||
    clean.startsWith("\\") ||
    clean.includes("\\") ||
    hasControlChars(clean) ||
    clean.split("/").some((seg) => seg === "" || seg === "." || seg === "..")
  ) {
    issues.push({ path, message: "Must be a safe relative repo path without '..' or leading '/'" });
    return undefined;
  }
  return clean;
}

export function parseAppSource(
  raw: string,
  opts: { allowLoopback?: boolean } = {},
): ParsedAppSource {
  const input = raw.trim();
  if (!input || input.length > 512) {
    throw new Error("Source specifier must be 1..512 characters");
  }
  if (/^https?:\/\//i.test(input)) {
    let parsed: URL;
    try {
      parsed = new URL(input);
    } catch {
      throw new Error("Invalid manifest URL");
    }
    if (parsed.username || parsed.password) {
      throw new Error("Manifest URL must not contain credentials");
    }
    const isLoopback =
      parsed.hostname === "127.0.0.1" ||
      parsed.hostname === "localhost" ||
      parsed.hostname === "[::1]";
    if (
      parsed.protocol !== "https:" &&
      !(opts.allowLoopback && parsed.protocol === "http:" && isLoopback)
    ) {
      throw new Error("Manifest URL must use https://");
    }
    if (!opts.allowLoopback && isPrivateOrLoopbackHost(parsed.hostname)) {
      throw new Error("Manifest URL must target a public host");
    }
    const ghMatch = /^\/([^/]+)\/([^/]+?)(?:\.git)?(?:\/(?:tree|blob)\/([^/]+).*)?\/?$/.exec(
      parsed.pathname,
    );
    if ((parsed.hostname === "github.com" || parsed.hostname === "www.github.com") && ghMatch) {
      const owner = ghMatch[1] ?? "";
      const repo = ghMatch[2] ?? "";
      const ref = ghMatch[3] ?? "HEAD";
      if (GITHUB_OWNER_RE.test(owner) && GITHUB_REPO_RE.test(repo)) {
        return { kind: "github", owner, repo, ref, canonical: `${owner}/${repo}@${ref}` };
      }
    }
    return { kind: "url", url: parsed.href, canonical: parsed.href };
  }

  const normalized = input.replace(/^github:/i, "");
  const [repoPart = "", refPart] = normalized.split("@");
  const segments = repoPart.split("/");
  if (segments.length !== 2) {
    throw new Error("GitHub source must be in owner/repo[@ref] format");
  }
  const owner = segments[0] ?? "";
  const repo = (segments[1] ?? "").replace(/\.git$/, "");
  const ref = (refPart ?? "HEAD").trim() || "HEAD";
  if (!GITHUB_OWNER_RE.test(owner) || !GITHUB_REPO_RE.test(repo)) {
    throw new Error("Invalid GitHub owner or repository name");
  }
  if (!/^[a-zA-Z0-9._/-]{1,128}$/.test(ref) || ref.includes("..")) {
    throw new Error("Invalid git ref");
  }
  return { kind: "github", owner, repo, ref, canonical: `${owner}/${repo}@${ref}` };
}

export function validateArchwayAppManifest(
  raw: unknown,
  opts: { allowLoopback?: boolean } = {},
): ValidationResult<ArchwayAppManifest> {
  const issues: ValidationIssue[] = [];
  if (!isRecord(raw)) {
    return { ok: false, issues: [{ path: "$", message: "Manifest must be a JSON object" }] };
  }

  if (raw.schema !== ARCHWAY_APP_SCHEMA) {
    issues.push({ path: "schema", message: `Must be "${ARCHWAY_APP_SCHEMA}"` });
  }

  const slug = typeof raw.slug === "string" ? raw.slug.trim() : "";
  if (!APP_SLUG_RE.test(slug)) {
    issues.push({ path: "slug", message: "Must match ^[a-z][a-z0-9_-]{1,63}$" });
  }

  const name = typeof raw.name === "string" ? raw.name.trim() : "";
  if (name.length < 2 || name.length > 80 || hasControlChars(name)) {
    issues.push({ path: "name", message: "Must be 2..80 printable characters" });
  }

  const version = typeof raw.version === "string" ? raw.version.trim() : "";
  if (!/^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/.test(version)) {
    issues.push({ path: "version", message: "Must be a valid semver string (e.g. 1.0.0)" });
  }

  const description = typeof raw.description === "string" ? raw.description.trim() : "";
  if (description.length < 4 || description.length > 400) {
    issues.push({ path: "description", message: "Must be 4..400 characters" });
  }

  let devName = "";
  let devUrl: string | undefined;
  if (!isRecord(raw.developer)) {
    issues.push({ path: "developer", message: "Must be an object with { name, url? }" });
  } else {
    devName = typeof raw.developer.name === "string" ? raw.developer.name.trim() : "";
    if (devName.length < 1 || devName.length > 80) {
      issues.push({ path: "developer.name", message: "Must be 1..80 characters" });
    }
    if (raw.developer.url !== undefined) {
      devUrl = validatePublicHttpsUrl(raw.developer.url, "developer.url", issues, opts);
    }
  }

  const homepage =
    raw.homepage !== undefined
      ? validatePublicHttpsUrl(raw.homepage, "homepage", issues, opts)
      : undefined;
  const icon =
    raw.icon !== undefined ? validateRelativeRepoPath(raw.icon, "icon", issues) : undefined;

  let consoleSpec: ConsoleAppSpec | undefined;
  if (raw.console !== undefined) {
    if (!isRecord(raw.console)) {
      issues.push({ path: "console", message: "Must be an object" });
    } else {
      const group = raw.console.group;
      if (typeof group !== "string" || !(CONSOLE_GROUPS as readonly string[]).includes(group)) {
        issues.push({
          path: "console.group",
          message: `Must be one of ${CONSOLE_GROUPS.join(", ")}`,
        });
      }
      const storeScope = raw.console.storeScope;
      if (storeScope !== "required" && storeScope !== "optional") {
        issues.push({ path: "console.storeScope", message: 'Must be "required" or "optional"' });
      }
      const studioUrl = validatePublicHttpsUrl(
        raw.console.studioUrl,
        "console.studioUrl",
        issues,
        opts,
      );
      const redirectUris: string[] = [];
      if (!Array.isArray(raw.console.redirectUris) || raw.console.redirectUris.length === 0) {
        issues.push({ path: "console.redirectUris", message: "Must list at least 1 redirect URI" });
      } else if (raw.console.redirectUris.length > 10) {
        issues.push({ path: "console.redirectUris", message: "Maximum 10 redirect URIs" });
      } else {
        for (const [i, uri] of raw.console.redirectUris.entries()) {
          const valid = validatePublicHttpsUrl(uri, `console.redirectUris[${i}]`, issues, opts);
          if (valid) redirectUris.push(valid);
        }
      }
      const allowedRoles: ConsoleRole[] = [];
      const rawRoles = raw.console.allowedRoles ?? ["owner", "admin"];
      if (!Array.isArray(rawRoles) || rawRoles.length === 0) {
        issues.push({ path: "console.allowedRoles", message: "Must be a non-empty role list" });
      } else {
        for (const [i, r] of rawRoles.entries()) {
          if (typeof r !== "string" || !(CONSOLE_ROLES as readonly string[]).includes(r)) {
            issues.push({
              path: `console.allowedRoles[${i}]`,
              message: `Must be one of ${CONSOLE_ROLES.join(", ")}`,
            });
          } else if (!allowedRoles.includes(r as ConsoleRole)) {
            allowedRoles.push(r as ConsoleRole);
          }
        }
      }
      let deepLinks: Record<string, string> | undefined;
      if (raw.console.deepLinks !== undefined) {
        if (!isRecord(raw.console.deepLinks)) {
          issues.push({ path: "console.deepLinks", message: "Must be a map of key -> /path" });
        } else {
          deepLinks = {};
          for (const [k, v] of Object.entries(raw.console.deepLinks)) {
            if (!HANDLE_RE.test(k) || typeof v !== "string" || !v.startsWith("/")) {
              issues.push({
                path: `console.deepLinks.${k}`,
                message: "Deep link must have handle key and leading '/' path",
              });
            } else {
              deepLinks[k] = v;
            }
          }
        }
      }
      if (studioUrl && (storeScope === "required" || storeScope === "optional")) {
        consoleSpec = {
          group: (CONSOLE_GROUPS.includes(group as ConsoleGroup) ? group : "run") as ConsoleGroup,
          storeScope,
          studioUrl,
          redirectUris,
          allowedRoles,
          ...(deepLinks ? { deepLinks } : {}),
        };
      }
    }
  }

  const extendsOut: ArchwayAppManifest["extends"] = {};
  if (!isRecord(raw.extends)) {
    issues.push({
      path: "extends",
      message: "Must be an object (may be {} for Console-only apps)",
    });
  } else {
    for (const hostKey of Object.keys(raw.extends)) {
      if (!(ESTATE_HOSTS as readonly string[]).includes(hostKey)) {
        issues.push({ path: `extends.${hostKey}`, message: `Unknown Estate host "${hostKey}"` });
      }
    }

    if (raw.extends.commerce !== undefined) {
      const c = raw.extends.commerce;
      if (!isRecord(c)) {
        issues.push({ path: "extends.commerce", message: "Must be an object" });
      } else {
        const required = c.required === true;
        const spec: CommerceExtensionSpec = { required };

        if (c.oauth !== undefined) {
          if (!isRecord(c.oauth)) {
            issues.push({ path: "extends.commerce.oauth", message: "Must be an object" });
          } else {
            const appUrl = validatePublicHttpsUrl(
              c.oauth.appUrl,
              "extends.commerce.oauth.appUrl",
              issues,
              opts,
            );
            const redirectUrls: string[] = [];
            if (!Array.isArray(c.oauth.redirectUrls) || c.oauth.redirectUrls.length === 0) {
              issues.push({
                path: "extends.commerce.oauth.redirectUrls",
                message: "Must list at least 1 redirect URL",
              });
            } else {
              for (const [i, u] of c.oauth.redirectUrls.entries()) {
                const valid = validatePublicHttpsUrl(
                  u,
                  `extends.commerce.oauth.redirectUrls[${i}]`,
                  issues,
                  opts,
                );
                if (valid) redirectUrls.push(valid);
              }
            }
            const scopes: string[] = [];
            if (!Array.isArray(c.oauth.scopes) || c.oauth.scopes.length === 0) {
              issues.push({
                path: "extends.commerce.oauth.scopes",
                message: "Must declare at least 1 scope",
              });
            } else {
              for (const [i, s] of c.oauth.scopes.entries()) {
                if (typeof s !== "string" || !/^[a-z0-9_]{2,64}$/.test(s)) {
                  issues.push({
                    path: `extends.commerce.oauth.scopes[${i}]`,
                    message: "Invalid scope handle",
                  });
                } else {
                  scopes.push(s);
                }
              }
            }
            let complianceUrls: CommerceOAuthSpec["complianceUrls"];
            if (c.oauth.complianceUrls !== undefined) {
              if (!isRecord(c.oauth.complianceUrls)) {
                issues.push({
                  path: "extends.commerce.oauth.complianceUrls",
                  message: "Must be an object",
                });
              } else {
                complianceUrls = {};
                for (const key of [
                  "customersDataRequest",
                  "customersRedact",
                  "shopRedact",
                ] as const) {
                  if (c.oauth.complianceUrls[key] !== undefined) {
                    const u = validatePublicHttpsUrl(
                      c.oauth.complianceUrls[key],
                      `extends.commerce.oauth.complianceUrls.${key}`,
                      issues,
                      opts,
                    );
                    if (u) complianceUrls[key] = u;
                  }
                }
              }
            }
            if (appUrl) {
              spec.oauth = {
                appUrl,
                redirectUrls,
                scopes,
                ...(complianceUrls ? { complianceUrls } : {}),
              };
            }
          }
        }

        if (c.webhooks !== undefined) {
          if (!Array.isArray(c.webhooks) || c.webhooks.length > 32) {
            issues.push({
              path: "extends.commerce.webhooks",
              message: "Must be an array (max 32)",
            });
          } else {
            const hooks: CommerceWebhookSpec[] = [];
            for (const [i, h] of c.webhooks.entries()) {
              if (!isRecord(h) || typeof h.topic !== "string" || typeof h.path !== "string") {
                issues.push({
                  path: `extends.commerce.webhooks[${i}]`,
                  message: "Requires { topic, path }",
                });
                continue;
              }
              if (!/^[a-z0-9_]+\/[a-z0-9_]+$/.test(h.topic)) {
                issues.push({
                  path: `extends.commerce.webhooks[${i}].topic`,
                  message: "Topic must match resource/verb",
                });
              }
              if (!h.path.startsWith("/") || h.path.includes("..")) {
                issues.push({
                  path: `extends.commerce.webhooks[${i}].path`,
                  message: "Webhook path must start with '/'",
                });
              }
              hooks.push({
                topic: h.topic,
                path: h.path,
                ...(Array.isArray(h.includeFields)
                  ? {
                      includeFields: h.includeFields.filter(
                        (f): f is string => typeof f === "string",
                      ),
                    }
                  : {}),
              });
            }
            if (hooks.length > 0 && !spec.oauth) {
              issues.push({
                path: "extends.commerce.webhooks",
                message: "Webhooks require extends.commerce.oauth.appUrl",
              });
            }
            spec.webhooks = hooks;
          }
        }

        if (c.functions !== undefined) {
          if (!Array.isArray(c.functions) || c.functions.length > 10) {
            issues.push({
              path: "extends.commerce.functions",
              message: "Must be an array (max 10)",
            });
          } else {
            const fns: CommerceFunctionSpec[] = [];
            for (const [i, f] of c.functions.entries()) {
              if (!isRecord(f)) {
                issues.push({
                  path: `extends.commerce.functions[${i}]`,
                  message: "Must be an object",
                });
                continue;
              }
              const handle = typeof f.handle === "string" ? f.handle.trim() : "";
              const title = typeof f.title === "string" ? f.title.trim() : "";
              const target = typeof f.target === "string" ? f.target : "";
              const sha256 = typeof f.sha256 === "string" ? f.sha256.trim().toLowerCase() : "";
              if (!HANDLE_RE.test(handle)) {
                issues.push({
                  path: `extends.commerce.functions[${i}].handle`,
                  message: "Invalid function handle",
                });
              }
              if (title.length < 2 || title.length > 120) {
                issues.push({
                  path: `extends.commerce.functions[${i}].title`,
                  message: "Title must be 2..120 chars",
                });
              }
              if (!(FUNCTION_TARGETS as readonly string[]).includes(target)) {
                issues.push({
                  path: `extends.commerce.functions[${i}].target`,
                  message: `Unsupported target "${target}"`,
                });
              }
              if (!SHA256_RE.test(sha256)) {
                issues.push({
                  path: `extends.commerce.functions[${i}].sha256`,
                  message: "Must be a 64-character lowercase hex SHA-256 digest",
                });
              }
              const wasm = validateRelativeRepoPath(
                f.wasm,
                `extends.commerce.functions[${i}].wasm`,
                issues,
              );
              const inputQuery = validateRelativeRepoPath(
                f.inputQuery,
                `extends.commerce.functions[${i}].inputQuery`,
                issues,
              );
              if (wasm && inputQuery) {
                fns.push({
                  handle,
                  title,
                  target: target as CommerceFunctionSpec["target"],
                  wasm,
                  sha256,
                  inputQuery,
                  ...(Array.isArray(f.discountClasses)
                    ? {
                        discountClasses: f.discountClasses.filter(
                          (d): d is "PRODUCT" | "ORDER" | "SHIPPING" =>
                            d === "PRODUCT" || d === "ORDER" || d === "SHIPPING",
                        ),
                      }
                    : {}),
                  ...(typeof f.exportName === "string" ? { exportName: f.exportName } : {}),
                  ...(isRecord(f.defaultConfiguration)
                    ? { defaultConfiguration: f.defaultConfiguration }
                    : {}),
                });
              }
            }
            spec.functions = fns;
          }
        }

        if (c.checkoutBlocks !== undefined) {
          if (
            !Array.isArray(c.checkoutBlocks) ||
            c.checkoutBlocks.length > ARTIFACT_CAPS.maxCheckoutBlocks
          ) {
            issues.push({
              path: "extends.commerce.checkoutBlocks",
              message: `Must be an array (max ${ARTIFACT_CAPS.maxCheckoutBlocks})`,
            });
          } else {
            const blocks: string[] = [];
            for (const [i, b] of c.checkoutBlocks.entries()) {
              const p = validateRelativeRepoPath(
                b,
                `extends.commerce.checkoutBlocks[${i}]`,
                issues,
              );
              if (p) blocks.push(p);
            }
            spec.checkoutBlocks = blocks;
          }
        }

        if (c.pixels !== undefined) {
          if (!Array.isArray(c.pixels) || c.pixels.length > 5) {
            issues.push({ path: "extends.commerce.pixels", message: "Must be an array (max 5)" });
          } else {
            const pixels: CommercePixelSpec[] = [];
            for (const [i, px] of c.pixels.entries()) {
              if (!isRecord(px)) {
                issues.push({
                  path: `extends.commerce.pixels[${i}]`,
                  message: "Must be an object",
                });
                continue;
              }
              const handle = typeof px.handle === "string" ? px.handle.trim() : "";
              const title = typeof px.title === "string" ? px.title.trim() : "";
              const sha256 = typeof px.sha256 === "string" ? px.sha256.trim().toLowerCase() : "";
              if (!HANDLE_RE.test(handle)) {
                issues.push({
                  path: `extends.commerce.pixels[${i}].handle`,
                  message: "Invalid pixel handle",
                });
              }
              if (title.length < 2 || title.length > 120) {
                issues.push({
                  path: `extends.commerce.pixels[${i}].title`,
                  message: "Title must be 2..120 chars",
                });
              }
              if (!SHA256_RE.test(sha256)) {
                issues.push({
                  path: `extends.commerce.pixels[${i}].sha256`,
                  message: "Must be a 64-character hex SHA-256 digest",
                });
              }
              const source = validateRelativeRepoPath(
                px.source,
                `extends.commerce.pixels[${i}].source`,
                issues,
              );
              if (source) pixels.push({ handle, title, source, sha256 });
            }
            spec.pixels = pixels;
          }
        }

        if (c.metafields !== undefined) {
          if (!Array.isArray(c.metafields) || c.metafields.length > 32) {
            issues.push({
              path: "extends.commerce.metafields",
              message: "Must be an array (max 32)",
            });
          } else {
            const mfs: CommerceMetafieldSpec[] = [];
            for (const [i, m] of c.metafields.entries()) {
              if (!isRecord(m)) {
                issues.push({
                  path: `extends.commerce.metafields[${i}]`,
                  message: "Must be an object",
                });
                continue;
              }
              const ownerType = typeof m.ownerType === "string" ? m.ownerType : "";
              const key = typeof m.key === "string" ? m.key.trim() : "";
              const type = typeof m.type === "string" ? m.type.trim() : "";
              const mfName = typeof m.name === "string" ? m.name.trim() : "";
              if (!(METAFIELD_OWNER_TYPES as readonly string[]).includes(ownerType)) {
                issues.push({
                  path: `extends.commerce.metafields[${i}].ownerType`,
                  message: "Invalid ownerType",
                });
              }
              if (!HANDLE_RE.test(key)) {
                issues.push({
                  path: `extends.commerce.metafields[${i}].key`,
                  message: "Invalid key",
                });
              }
              if (type.length < 2 || type.length > 64) {
                issues.push({
                  path: `extends.commerce.metafields[${i}].type`,
                  message: "Invalid type",
                });
              }
              if (mfName.length < 1 || mfName.length > 120) {
                issues.push({
                  path: `extends.commerce.metafields[${i}].name`,
                  message: "Invalid name",
                });
              }
              mfs.push({
                ownerType: ownerType as CommerceMetafieldSpec["ownerType"],
                key,
                type,
                name: mfName,
                ...(typeof m.description === "string" ? { description: m.description } : {}),
              });
            }
            spec.metafields = mfs;
          }
        }

        extendsOut.commerce = spec;
      }
    }

    const genericHosts = [
      "convert",
      "campaigns",
      "subscriptions",
      "reviews",
      "helpdesk",
      "connections",
      "attribution",
      "flows",
      "action-ledger",
    ] as const;

    for (const host of genericHosts) {
      const rawHost = raw.extends[host];
      if (rawHost === undefined) continue;
      if (!isRecord(rawHost)) {
        issues.push({ path: `extends.${host}`, message: "Must be an object" });
        continue;
      }
      const spec: GenericHostExtensionSpec = { required: rawHost.required === true };
      if (rawHost.scopes !== undefined) {
        if (!Array.isArray(rawHost.scopes) || rawHost.scopes.length > 64) {
          issues.push({ path: `extends.${host}.scopes`, message: "Must be an array (max 64)" });
        } else {
          spec.scopes = rawHost.scopes.filter((s): s is string => typeof s === "string");
        }
      }
      if (rawHost.events !== undefined) {
        if (!Array.isArray(rawHost.events) || rawHost.events.length > 32) {
          issues.push({ path: `extends.${host}.events`, message: "Must be an array (max 32)" });
        } else {
          const evs: string[] = [];
          for (const [i, ev] of rawHost.events.entries()) {
            if (typeof ev !== "string" || !EVENT_NAME_RE.test(ev)) {
              issues.push({ path: `extends.${host}.events[${i}]`, message: "Invalid event name" });
            } else {
              evs.push(ev);
            }
          }
          spec.events = evs;
        }
      }
      if (rawHost.configFragments !== undefined) {
        if (
          !Array.isArray(rawHost.configFragments) ||
          rawHost.configFragments.length > ARTIFACT_CAPS.maxConfigFragmentsPerHost
        ) {
          issues.push({
            path: `extends.${host}.configFragments`,
            message: `Must be an array (max ${ARTIFACT_CAPS.maxConfigFragmentsPerHost})`,
          });
        } else {
          const frags: string[] = [];
          for (const [i, f] of rawHost.configFragments.entries()) {
            const p = validateRelativeRepoPath(f, `extends.${host}.configFragments[${i}]`, issues);
            if (p) frags.push(p);
          }
          spec.configFragments = frags;
        }
      }
      if (rawHost.webhooks !== undefined) {
        if (!Array.isArray(rawHost.webhooks) || rawHost.webhooks.length > 16) {
          issues.push({ path: `extends.${host}.webhooks`, message: "Must be an array (max 16)" });
        } else {
          const hooks: SubscriptionsWebhookSpec[] = [];
          for (const [i, h] of rawHost.webhooks.entries()) {
            if (!isRecord(h)) {
              issues.push({ path: `extends.${host}.webhooks[${i}]`, message: "Must be an object" });
              continue;
            }
            const url = validatePublicHttpsUrl(
              h.url,
              `extends.${host}.webhooks[${i}].url`,
              issues,
              opts,
            );
            if (url) {
              hooks.push({
                url,
                ...(typeof h.topic === "string" ? { topic: h.topic } : {}),
                ...(Array.isArray(h.events)
                  ? { events: h.events.filter((e): e is string => typeof e === "string") }
                  : {}),
              });
            }
          }
          spec.webhooks = hooks;
        }
      }
      if (rawHost.portalLinks !== undefined) {
        if (!Array.isArray(rawHost.portalLinks) || rawHost.portalLinks.length > 16) {
          issues.push({
            path: `extends.${host}.portalLinks`,
            message: "Must be an array (max 16)",
          });
        } else {
          const links: SubscriptionsPortalLinkSpec[] = [];
          for (const [i, l] of rawHost.portalLinks.entries()) {
            if (!isRecord(l) || typeof l.handle !== "string" || typeof l.title !== "string") {
              issues.push({
                path: `extends.${host}.portalLinks[${i}]`,
                message: "Requires { handle, title }",
              });
              continue;
            }
            if (!HANDLE_RE.test(l.handle)) {
              issues.push({
                path: `extends.${host}.portalLinks[${i}].handle`,
                message: "Invalid handle",
              });
            }
            const url =
              l.url !== undefined
                ? validatePublicHttpsUrl(
                    l.url,
                    `extends.${host}.portalLinks[${i}].url`,
                    issues,
                    opts,
                  )
                : undefined;
            links.push({
              handle: l.handle,
              title: l.title,
              ...(typeof l.slot === "string" ? { slot: l.slot } : {}),
              ...(url ? { url } : {}),
              ...(typeof l.variantId === "string" ? { variantId: l.variantId } : {}),
              ...(typeof l.sellingPlanId === "string" ? { sellingPlanId: l.sellingPlanId } : {}),
            });
          }
          spec.portalLinks = links;
        }
      }
      if (rawHost.beforeChargeHook !== undefined && rawHost.beforeChargeHook !== null) {
        if (!isRecord(rawHost.beforeChargeHook)) {
          issues.push({ path: `extends.${host}.beforeChargeHook`, message: "Must be an object" });
        } else {
          const url = validatePublicHttpsUrl(
            rawHost.beforeChargeHook.url,
            `extends.${host}.beforeChargeHook.url`,
            issues,
            opts,
          );
          if (url) {
            spec.beforeChargeHook = {
              url,
              ...(typeof rawHost.beforeChargeHook.leadMinutes === "number"
                ? { leadMinutes: rawHost.beforeChargeHook.leadMinutes }
                : {}),
              ...(typeof rawHost.beforeChargeHook.timeoutMs === "number"
                ? { timeoutMs: rawHost.beforeChargeHook.timeoutMs }
                : {}),
            };
          }
        }
      }
      extendsOut[host] = spec;
    }

    if (raw.extends.agent !== undefined) {
      const a = raw.extends.agent;
      if (!isRecord(a)) {
        issues.push({ path: "extends.agent", message: "Must be an object" });
      } else {
        const mcpUrl =
          a.mcpUrl !== undefined
            ? validatePublicHttpsUrl(a.mcpUrl, "extends.agent.mcpUrl", issues, opts)
            : undefined;
        let skills: string[] | undefined;
        if (a.skills !== undefined) {
          if (!Array.isArray(a.skills) || a.skills.length > 16) {
            issues.push({ path: "extends.agent.skills", message: "Must be an array (max 16)" });
          } else {
            skills = [];
            for (const [i, s] of a.skills.entries()) {
              const p = validateRelativeRepoPath(s, `extends.agent.skills[${i}]`, issues);
              if (p) skills.push(p);
            }
          }
        }
        extendsOut.agent = {
          required: a.required === true,
          ...(mcpUrl ? { mcpUrl } : {}),
          ...(skills ? { skills } : {}),
        };
      }
    }
  }

  if (!consoleSpec && Object.keys(extendsOut).length === 0) {
    issues.push({
      path: "$",
      message: "Manifest must declare a console section or at least one extends.<host> target",
    });
  }

  if (issues.length > 0) {
    return { ok: false, issues };
  }

  return {
    ok: true,
    issues: [],
    value: {
      schema: ARCHWAY_APP_SCHEMA,
      slug,
      name,
      version,
      description,
      developer: { name: devName, ...(devUrl ? { url: devUrl } : {}) },
      ...(homepage ? { homepage } : {}),
      ...(icon ? { icon } : {}),
      ...(consoleSpec ? { console: consoleSpec } : {}),
      extends: extendsOut,
    },
  };
}

function safeResolveInDir(baseDir: string, relPath: string): string {
  const root = resolve(baseDir);
  const full = resolve(root, relPath);
  if (full !== root && !full.startsWith(root + sep)) {
    throw new Error(`Path escapes app directory: ${relPath}`);
  }
  return full;
}

export function sha256Hex(data: Buffer | string): string {
  return createHash("sha256").update(data).digest("hex");
}

export function verifyLocalAppArtifacts(
  appDir: string,
  manifest: ArchwayAppManifest,
  opts: { fixHashes?: boolean } = {},
): ArtifactCheckResult {
  const issues: ValidationIssue[] = [];
  const fixedHashes: Array<{ path: string; previous: string; updated: string }> = [];
  const configFragments: Record<string, number> = {};
  let manifestMutated = false;

  const manifestPath = safeResolveInDir(appDir, "archway-app.json");
  let rawManifestObj: Record<string, unknown> | null = null;
  if (opts.fixHashes && existsSync(manifestPath)) {
    rawManifestObj = JSON.parse(readFileSync(manifestPath, "utf8")) as Record<string, unknown>;
  }

  const commerce = manifest.extends.commerce;
  if (commerce?.functions) {
    for (const [i, fn] of commerce.functions.entries()) {
      const wasmFull = safeResolveInDir(appDir, fn.wasm);
      if (!existsSync(wasmFull) || !statSync(wasmFull).isFile()) {
        issues.push({
          path: `extends.commerce.functions[${i}].wasm`,
          message: `Missing file: ${fn.wasm}`,
        });
      } else {
        const bytes = readFileSync(wasmFull);
        if (bytes.byteLength === 0 || bytes.byteLength > ARTIFACT_CAPS.wasmBytes) {
          issues.push({
            path: `extends.commerce.functions[${i}].wasm`,
            message: `Wasm size ${bytes.byteLength} bytes exceeds 1..${ARTIFACT_CAPS.wasmBytes} cap`,
          });
        }
        const actual = sha256Hex(bytes);
        if (actual !== fn.sha256) {
          if (opts.fixHashes && rawManifestObj) {
            const rawFns = (
              (rawManifestObj.extends as Record<string, unknown>)?.commerce as Record<
                string,
                unknown
              >
            )?.functions as Array<Record<string, unknown>>;
            if (rawFns?.[i]) {
              rawFns[i].sha256 = actual;
              fn.sha256 = actual;
              manifestMutated = true;
              fixedHashes.push({ path: fn.wasm, previous: fn.sha256, updated: actual });
            }
          } else {
            issues.push({
              path: `extends.commerce.functions[${i}].sha256`,
              message: `SHA-256 mismatch for ${fn.wasm}: expected ${fn.sha256}, actual ${actual}`,
            });
          }
        }
      }

      const queryFull = safeResolveInDir(appDir, fn.inputQuery);
      if (!existsSync(queryFull) || !statSync(queryFull).isFile()) {
        issues.push({
          path: `extends.commerce.functions[${i}].inputQuery`,
          message: `Missing file: ${fn.inputQuery}`,
        });
      } else {
        const qBytes = readFileSync(queryFull);
        if (qBytes.byteLength === 0 || qBytes.byteLength > ARTIFACT_CAPS.inputQueryBytes) {
          issues.push({
            path: `extends.commerce.functions[${i}].inputQuery`,
            message: `GraphQL query size ${qBytes.byteLength} bytes exceeds cap (${ARTIFACT_CAPS.inputQueryBytes})`,
          });
        }
      }
    }
  }

  if (commerce?.checkoutBlocks) {
    for (const [i, blk] of commerce.checkoutBlocks.entries()) {
      const full = safeResolveInDir(appDir, blk);
      if (!existsSync(full) || !statSync(full).isFile()) {
        issues.push({
          path: `extends.commerce.checkoutBlocks[${i}]`,
          message: `Missing file: ${blk}`,
        });
      } else {
        try {
          const parsed: unknown = JSON.parse(readFileSync(full, "utf8"));
          if (!isRecord(parsed)) {
            issues.push({
              path: `extends.commerce.checkoutBlocks[${i}]`,
              message: "Checkout block file must be a JSON object",
            });
          }
        } catch {
          issues.push({
            path: `extends.commerce.checkoutBlocks[${i}]`,
            message: `Invalid JSON in ${blk}`,
          });
        }
      }
    }
  }

  if (commerce?.pixels) {
    for (const [i, px] of commerce.pixels.entries()) {
      const full = safeResolveInDir(appDir, px.source);
      if (!existsSync(full) || !statSync(full).isFile()) {
        issues.push({
          path: `extends.commerce.pixels[${i}].source`,
          message: `Missing file: ${px.source}`,
        });
      } else {
        const bytes = readFileSync(full);
        if (bytes.byteLength === 0 || bytes.byteLength > ARTIFACT_CAPS.pixelBytes) {
          issues.push({
            path: `extends.commerce.pixels[${i}].source`,
            message: `Pixel size ${bytes.byteLength} bytes exceeds cap (${ARTIFACT_CAPS.pixelBytes})`,
          });
        }
        const actual = sha256Hex(bytes);
        if (actual !== px.sha256) {
          if (opts.fixHashes && rawManifestObj) {
            const rawPxs = (
              (rawManifestObj.extends as Record<string, unknown>)?.commerce as Record<
                string,
                unknown
              >
            )?.pixels as Array<Record<string, unknown>>;
            if (rawPxs?.[i]) {
              const previous = px.sha256;
              rawPxs[i].sha256 = actual;
              px.sha256 = actual;
              manifestMutated = true;
              fixedHashes.push({ path: px.source, previous, updated: actual });
            }
          } else {
            issues.push({
              path: `extends.commerce.pixels[${i}].sha256`,
              message: `SHA-256 mismatch for ${px.source}: expected ${px.sha256}, actual ${actual}`,
            });
          }
        }
      }
    }
  }

  for (const host of [
    "convert",
    "campaigns",
    "subscriptions",
    "reviews",
    "helpdesk",
    "connections",
    "attribution",
    "flows",
    "action-ledger",
  ] as const) {
    const ext = manifest.extends[host];
    if (!ext?.configFragments) continue;
    configFragments[host] = ext.configFragments.length;
    for (const [i, frag] of ext.configFragments.entries()) {
      const full = safeResolveInDir(appDir, frag);
      if (!existsSync(full) || !statSync(full).isFile()) {
        issues.push({
          path: `extends.${host}.configFragments[${i}]`,
          message: `Missing file: ${frag}`,
        });
      } else {
        const bytes = readFileSync(full);
        if (bytes.byteLength === 0 || bytes.byteLength > ARTIFACT_CAPS.configFragmentBytes) {
          issues.push({
            path: `extends.${host}.configFragments[${i}]`,
            message: `Fragment size ${bytes.byteLength} bytes exceeds cap (${ARTIFACT_CAPS.configFragmentBytes})`,
          });
        }
        try {
          const parsed: unknown = JSON.parse(bytes.toString("utf8"));
          if (!isRecord(parsed)) {
            issues.push({
              path: `extends.${host}.configFragments[${i}]`,
              message: "Config fragment must be a JSON object",
            });
          }
        } catch {
          issues.push({
            path: `extends.${host}.configFragments[${i}]`,
            message: `Invalid JSON in ${frag}`,
          });
        }
      }
    }
  }

  if (manifest.extends.agent?.skills) {
    for (const [i, skill] of manifest.extends.agent.skills.entries()) {
      const full = safeResolveInDir(appDir, skill);
      if (!existsSync(full) || !statSync(full).isFile()) {
        issues.push({ path: `extends.agent.skills[${i}]`, message: `Missing file: ${skill}` });
      }
    }
  }

  if (manifestMutated && rawManifestObj) {
    writeFileSync(manifestPath, `${JSON.stringify(rawManifestObj, null, 2)}\n`, "utf8");
  }

  return {
    ok: issues.length === 0,
    issues,
    fixedHashes,
    summary: {
      functions: commerce?.functions?.length ?? 0,
      checkoutBlocks: commerce?.checkoutBlocks?.length ?? 0,
      pixels: commerce?.pixels?.length ?? 0,
      metafields: commerce?.metafields?.length ?? 0,
      configFragments,
      skills: manifest.extends.agent?.skills?.length ?? 0,
    },
  };
}

export function extractOutboundHosts(manifest: ArchwayAppManifest): string[] {
  const hosts = new Set<string>();
  const add = (raw?: string) => {
    if (!raw) return;
    try {
      hosts.add(new URL(raw).host.toLowerCase());
    } catch {
      // ignore invalid URLs (already validated)
    }
  };
  if (manifest.console) {
    add(manifest.console.studioUrl);
    for (const u of manifest.console.redirectUris) add(u);
  }
  const c = manifest.extends.commerce;
  if (c?.oauth) {
    add(c.oauth.appUrl);
    for (const u of c.oauth.redirectUrls) add(u);
    add(c.oauth.complianceUrls?.customersDataRequest);
    add(c.oauth.complianceUrls?.customersRedact);
    add(c.oauth.complianceUrls?.shopRedact);
  }
  const subs = manifest.extends.subscriptions;
  if (subs?.webhooks) {
    for (const h of subs.webhooks) add(h.url);
  }
  if (subs?.portalLinks) {
    for (const l of subs.portalLinks) add(l.url);
  }
  if (subs?.beforeChargeHook) add(subs.beforeChargeHook.url);
  if (manifest.extends.agent?.mcpUrl) add(manifest.extends.agent.mcpUrl);
  return [...hosts].toSorted();
}

export function planAppInstall(manifest: ArchwayAppManifest, ctx: InstallPlanContext): InstallPlan {
  const enabled = new Set<EstateHost>(ctx.enabledHosts);
  const blockers: string[] = [];
  const warnings: string[] = [];
  const hosts: HostInstallAction[] = [];

  const registersConsoleApp = ctx.mode === "console" && Boolean(manifest.console);
  if (ctx.mode === "standalone-commerce" && !manifest.extends.commerce) {
    blockers.push("App declares no extends.commerce section; install via Archway Console instead.");
  }

  for (const host of ESTATE_HOSTS) {
    const ext = manifest.extends[host];
    if (!ext) continue;
    const summary: string[] = [];
    if (host === "commerce" && manifest.extends.commerce) {
      const c = manifest.extends.commerce;
      if (c.oauth) summary.push(`OAuth (${c.oauth.scopes.length} scopes)`);
      if (c.webhooks?.length) summary.push(`${c.webhooks.length} webhook(s)`);
      if (c.functions?.length) summary.push(`${c.functions.length} Wasm function(s)`);
      if (c.checkoutBlocks?.length) summary.push(`${c.checkoutBlocks.length} checkout block(s)`);
      if (c.pixels?.length) summary.push(`${c.pixels.length} custom pixel(s)`);
      if (c.metafields?.length) summary.push(`${c.metafields.length} metafield(s)`);
    } else if (host === "agent" && manifest.extends.agent) {
      if (manifest.extends.agent.mcpUrl) summary.push("MCP server");
      if (manifest.extends.agent.skills?.length) {
        summary.push(`${manifest.extends.agent.skills.length} skill(s)`);
      }
    } else {
      const g = ext as GenericHostExtensionSpec;
      if (g.events?.length) summary.push(`${g.events.length} custom event(s)`);
      if (g.configFragments?.length) summary.push(`${g.configFragments.length} config fragment(s)`);
      if (g.webhooks?.length) summary.push(`${g.webhooks.length} webhook(s)`);
      if (g.portalLinks?.length) summary.push(`${g.portalLinks.length} portal link(s)`);
      if (g.beforeChargeHook) summary.push("before_charge hook");
    }

    if (ctx.mode === "standalone-commerce" && host !== "commerce") {
      hosts.push({ host, status: "ignored_standalone", required: ext.required, summary });
      if (ext.required) {
        warnings.push(
          `Required Estate extension "${host}" is ignored in standalone Commerce mode.`,
        );
      }
      continue;
    }

    if (host === "agent" || enabled.has(host)) {
      hosts.push({ host, status: "apply", required: ext.required, summary });
    } else if (ext.required) {
      hosts.push({ host, status: "blocked_missing_host", required: true, summary });
      blockers.push(`Required Estate app "${host}" is not enabled for this organization.`);
    } else {
      hosts.push({ host, status: "skip_optional_uninstalled", required: false, summary });
      warnings.push(`Optional extension "${host}" skipped because "${host}" is not enabled.`);
    }
  }

  const scopes = [...new Set(manifest.extends.commerce?.oauth?.scopes ?? [])].toSorted();
  return {
    installable: blockers.length === 0,
    blockers,
    warnings,
    registersConsoleApp,
    hosts,
    outboundHosts: extractOutboundHosts(manifest),
    requestedScopes: scopes,
  };
}

export function diffAppUpgrade(
  prev: { manifest: ArchwayAppManifest; pinnedSha: string | null },
  next: { manifest: ArchwayAppManifest; pinnedSha: string | null },
): UpgradeDiff {
  const prevScopes = new Set(prev.manifest.extends.commerce?.oauth?.scopes ?? []);
  const nextScopes = new Set(next.manifest.extends.commerce?.oauth?.scopes ?? []);
  const addedScopes = [...nextScopes].filter((s) => !prevScopes.has(s)).toSorted();
  const removedScopes = [...prevScopes].filter((s) => !nextScopes.has(s)).toSorted();

  const prevHosts = new Set(extractOutboundHosts(prev.manifest));
  const addedOutboundHosts = extractOutboundHosts(next.manifest).filter((h) => !prevHosts.has(h));

  const prevFnMap = new Map(
    (prev.manifest.extends.commerce?.functions ?? []).map((f) => [f.handle, f.sha256]),
  );
  const addedOrChangedFunctions = (next.manifest.extends.commerce?.functions ?? [])
    .filter((f) => prevFnMap.get(f.handle) !== f.sha256)
    .map((f) => f.handle)
    .toSorted();

  const prevPxMap = new Map(
    (prev.manifest.extends.commerce?.pixels ?? []).map((p) => [p.handle, p.sha256]),
  );
  const addedOrChangedPixels = (next.manifest.extends.commerce?.pixels ?? [])
    .filter((p) => prevPxMap.get(p.handle) !== p.sha256)
    .map((p) => p.handle)
    .toSorted();

  const addedOrChangedHosts: string[] = [];
  for (const host of ESTATE_HOSTS) {
    if (host === "commerce") continue;
    const pJson = JSON.stringify(prev.manifest.extends[host] ?? null);
    const nJson = JSON.stringify(next.manifest.extends[host] ?? null);
    if (pJson !== nJson) addedOrChangedHosts.push(host);
  }

  const prevRoles = new Set(prev.manifest.console?.allowedRoles ?? []);
  const addedConsoleRoles = (next.manifest.console?.allowedRoles ?? [])
    .filter((r) => !prevRoles.has(r))
    .toSorted();

  const requiresReconsent =
    addedScopes.length > 0 ||
    addedOutboundHosts.length > 0 ||
    addedOrChangedFunctions.length > 0 ||
    addedOrChangedPixels.length > 0 ||
    addedOrChangedHosts.length > 0 ||
    addedConsoleRoles.length > 0;

  return {
    fromSha: prev.pinnedSha,
    toSha: next.pinnedSha,
    fromVersion: prev.manifest.version,
    toVersion: next.manifest.version,
    addedScopes,
    removedScopes,
    addedOutboundHosts,
    addedOrChangedFunctions,
    addedOrChangedPixels,
    addedOrChangedHosts: addedOrChangedHosts.toSorted(),
    addedConsoleRoles,
    requiresReconsent,
  };
}

export function computeDiffHash(diff: UpgradeDiff): string {
  return sha256Hex(JSON.stringify(diff));
}

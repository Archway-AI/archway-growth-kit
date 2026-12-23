import {
  isPlainRecord,
  normalizeEndpoint,
  readChoice,
  readId,
  readLink,
  readList,
  readMatch,
  readRecord,
  readText,
  rejectRepeats,
  type ConsoleAppValidationIssue,
} from "./internal.ts";
import {
  APP_SLUG_RE,
  CONSOLE_ORG_ROLES,
  CONSOLE_STORE_SCOPES,
  type ConsoleOrgRole,
  type ConsoleStoreScope,
  type ValidateManifestOptions,
} from "./manifest.ts";

export const CONSOLE_FRAME_SCHEMA_ID = "archway.console-frame.v1" as const;

const MAX_APPS = 64;

export const CONSOLE_APP_GROUPS = ["sell", "engage", "data", "run"] as const;
export type ConsoleAppGroup = (typeof CONSOLE_APP_GROUPS)[number];

export const CONSOLE_STORE_HOSTS = ["archway", "shopify"] as const;
export type ConsoleStoreHost = (typeof CONSOLE_STORE_HOSTS)[number];

export interface ConsoleFrameOrg {
  readonly id: string;
  readonly name: string;
  readonly role: ConsoleOrgRole;
}

export interface ConsoleFrameApp {
  readonly slug: string;
  readonly name: string;
  /** The studio address. Append a root-relative app link to it. */
  readonly url: string;
  readonly group: ConsoleAppGroup;
  readonly storeScope: ConsoleStoreScope;
  /** The stores where this app is on. */
  readonly storeIds: readonly string[];
}

export interface ConsoleFrameStore {
  readonly id: string;
  readonly name: string;
  readonly host: ConsoleStoreHost;
  readonly isShadow?: boolean;
}

export interface ConsoleFrameAttention {
  readonly total: number;
  readonly byApp: Readonly<Record<string, number>>;
  /** Apps that could not be read, or not in full, so `total` may be too low. */
  readonly incomplete: readonly string[];
}

/** Root-relative paths in Console. An app joins them to the Console address it already has. */
export interface ConsoleFrameLinks {
  readonly home: string;
  readonly stores: string;
  readonly attention: string;
  /** Null when this person may not see the organization's people. */
  readonly people: string | null;
  /** Null unless the person is an owner or admin. */
  readonly orgSettings: string | null;
  readonly mySettings: string;
}

export interface ConsoleFrame {
  readonly schema: typeof CONSOLE_FRAME_SCHEMA_ID;
  readonly org: ConsoleFrameOrg;
  readonly otherOrgs: readonly ConsoleFrameOrg[];
  readonly apps: readonly ConsoleFrameApp[];
  /** Only the stores where the person has a role. */
  readonly stores: readonly ConsoleFrameStore[];
  readonly attention: ConsoleFrameAttention;
  readonly links: ConsoleFrameLinks;
}

export type ConsoleFrameResult =
  | { readonly ok: true; readonly frame: ConsoleFrame }
  | { readonly ok: false; readonly issues: readonly ConsoleAppValidationIssue[] };

function readOrg(value: unknown, path: string, issues: ConsoleAppValidationIssue[]) {
  const org = readRecord(value, path, issues);
  return Object.freeze<ConsoleFrameOrg>({
    id: readId(org["id"], `${path}.id`, issues),
    name: readText(org["name"], `${path}.name`, 80, issues),
    role: readChoice(org["role"], CONSOLE_ORG_ROLES, `${path}.role`, issues) ?? "viewer",
  });
}

function readApp(
  value: unknown,
  path: string,
  allowLoopbackHttp: boolean,
  issues: ConsoleAppValidationIssue[],
) {
  const app = readRecord(value, path, issues);
  const storeIds = readList(app["storeIds"], `${path}.storeIds`, 500, issues).map((id, index) =>
    readId(id, `${path}.storeIds[${index}]`, issues),
  );
  rejectRepeats(storeIds, (index) => `${path}.storeIds[${index}]`, issues);
  return Object.freeze<ConsoleFrameApp>({
    slug: readMatch(app["slug"], APP_SLUG_RE, `${path}.slug`, "Must be an app slug.", issues),
    name: readText(app["name"], `${path}.name`, 80, issues),
    url: normalizeEndpoint(app["url"], `${path}.url`, allowLoopbackHttp, issues),
    group: readChoice(app["group"], CONSOLE_APP_GROUPS, `${path}.group`, issues) ?? "run",
    storeScope:
      readChoice(app["storeScope"], CONSOLE_STORE_SCOPES, `${path}.storeScope`, issues) ?? "none",
    storeIds: Object.freeze(storeIds),
  });
}

function readStore(value: unknown, path: string, issues: ConsoleAppValidationIssue[]) {
  const store = readRecord(value, path, issues);
  const rawIsShadow = store["isShadow"];
  let isShadow: boolean | undefined;
  if (rawIsShadow !== undefined) {
    if (typeof rawIsShadow === "boolean") {
      isShadow = rawIsShadow;
    } else {
      issues.push({ path: `${path}.isShadow`, message: "Must be a boolean." });
    }
  }
  return Object.freeze<ConsoleFrameStore>({
    id: readId(store["id"], `${path}.id`, issues),
    name: readText(store["name"], `${path}.name`, 80, issues),
    host: readChoice(store["host"], CONSOLE_STORE_HOSTS, `${path}.host`, issues) ?? "archway",
    ...(isShadow !== undefined ? { isShadow } : {}),
  });
}

function readCount(value: unknown, path: string, issues: ConsoleAppValidationIssue[]): number {
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return value;
  issues.push({ path, message: "Must be a whole number of 0 or more." });
  return 0;
}

function readAttention(
  value: unknown,
  appSlugs: ReadonlySet<string>,
  issues: ConsoleAppValidationIssue[],
) {
  const attention = readRecord(value, "attention", issues);
  const total = readCount(attention["total"], "attention.total", issues);
  const rawByApp = attention["byApp"];
  if (!isPlainRecord(rawByApp)) {
    issues.push({ path: "attention.byApp", message: "Must be an object." });
  }
  const counts = Object.entries(isPlainRecord(rawByApp) ? rawByApp : {}).map(
    ([slug, count]): [string, number] => {
      const path = `attention.byApp.${slug}`;
      if (!appSlugs.has(slug)) issues.push({ path, message: "Names an app that is not listed." });
      return [slug, readCount(count, path, issues)];
    },
  );
  if (total !== counts.reduce((sum, [, count]) => sum + count, 0)) {
    issues.push({ path: "attention.total", message: "Must equal the sum of byApp." });
  }
  const incomplete = readList(
    attention["incomplete"],
    "attention.incomplete",
    MAX_APPS,
    issues,
  ).map((slug, index) => {
    const path = `attention.incomplete[${index}]`;
    const app = readMatch(slug, APP_SLUG_RE, path, "Must be an app slug.", issues);
    if (app && !appSlugs.has(app)) {
      issues.push({ path, message: "Names an app that is not listed." });
    }
    return app;
  });
  rejectRepeats(incomplete, (index) => `attention.incomplete[${index}]`, issues);
  return Object.freeze<ConsoleFrameAttention>({
    total,
    byApp: Object.freeze(Object.fromEntries(counts)),
    incomplete: Object.freeze(incomplete),
  });
}

function readLinks(value: unknown, role: ConsoleOrgRole, issues: ConsoleAppValidationIssue[]) {
  const links = readRecord(value, "links", issues);
  const orgSettings =
    links["orgSettings"] === null
      ? null
      : readLink(links["orgSettings"], "links.orgSettings", issues);
  if (orgSettings !== null && role !== "owner" && role !== "admin") {
    issues.push({ path: "links.orgSettings", message: "Must be null unless owner or admin." });
  }
  return Object.freeze<ConsoleFrameLinks>({
    home: readLink(links["home"], "links.home", issues),
    stores: readLink(links["stores"], "links.stores", issues),
    attention: readLink(links["attention"], "links.attention", issues),
    people: links["people"] === null ? null : readLink(links["people"], "links.people", issues),
    orgSettings,
    mySettings: readLink(links["mySettings"], "links.mySettings", issues),
  });
}

/** Validates an `archway.console-frame.v1` document, which Console writes for every app's frame. */
export function validateConsoleFrame(
  value: unknown,
  options: ValidateManifestOptions = {},
): ConsoleFrameResult {
  if (!isPlainRecord(value)) {
    return { ok: false, issues: [{ path: "", message: "Frame must be a JSON object." }] };
  }
  const issues: ConsoleAppValidationIssue[] = [];
  if (value["schema"] !== CONSOLE_FRAME_SCHEMA_ID) {
    issues.push({ path: "schema", message: `schema must equal "${CONSOLE_FRAME_SCHEMA_ID}".` });
  }

  const org = readOrg(value["org"], "org", issues);
  const otherOrgs = readList(value["otherOrgs"], "otherOrgs", 100, issues).map((entry, index) =>
    readOrg(entry, `otherOrgs[${index}]`, issues),
  );
  rejectRepeats(
    [org, ...otherOrgs].map((entry) => entry.id),
    (index) => (index === 0 ? "org.id" : `otherOrgs[${index - 1}].id`),
    issues,
  );
  const stores = readList(value["stores"], "stores", 500, issues).map((entry, index) =>
    readStore(entry, `stores[${index}]`, issues),
  );
  rejectRepeats(
    stores.map((store) => store.id),
    (index) => `stores[${index}].id`,
    issues,
  );
  const allowLoopbackHttp = options.allowLoopbackHttp === true;
  const apps = readList(value["apps"], "apps", MAX_APPS, issues).map((entry, index) =>
    readApp(entry, `apps[${index}]`, allowLoopbackHttp, issues),
  );
  rejectRepeats(
    apps.map((app) => app.slug),
    (index) => `apps[${index}].slug`,
    issues,
  );
  const storeIds = new Set(stores.map((store) => store.id));
  apps.forEach((app, appIndex) => {
    app.storeIds.forEach((id, index) => {
      if (id && !storeIds.has(id)) {
        issues.push({
          path: `apps[${appIndex}].storeIds[${index}]`,
          message: "Names a store that is not listed.",
        });
      }
    });
  });
  const attention = readAttention(value["attention"], new Set(apps.map((app) => app.slug)), issues);
  const links = readLinks(value["links"], org.role, issues);

  if (issues.length > 0) return { ok: false, issues: Object.freeze(issues) };
  return {
    ok: true,
    frame: Object.freeze({
      schema: CONSOLE_FRAME_SCHEMA_ID,
      org,
      otherOrgs: Object.freeze(otherOrgs),
      apps: Object.freeze(apps),
      stores: Object.freeze(stores),
      attention,
      links,
    }),
  };
}

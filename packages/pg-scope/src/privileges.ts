import type {
  PgAclFact,
  PgPrincipal,
  PgPolicyFact,
  PgPrivilegeManifest,
  PgPrivilegeObject,
} from "./privilege-capture.ts";

export * from "./privilege-capture.ts";

export interface PgExpectedObject {
  readonly identity: readonly string[];
  readonly owner: string;
  readonly acl: readonly PgAclFact[];
}
export interface PgExpectedRelation extends PgExpectedObject {
  readonly columns: readonly { readonly name: string; readonly acl: readonly PgAclFact[] }[];
}
export interface PgExpectedRoutine extends PgExpectedObject {
  readonly callers: readonly string[];
  readonly grantOptionCallers: readonly string[];
}
export interface PgPrivilegeRequirements {
  readonly database: PgExpectedObject;
  readonly schemas: readonly PgExpectedObject[];
  readonly relations: readonly PgExpectedRelation[];
  readonly policies: readonly PgPolicyFact[];
  readonly routines: readonly PgExpectedRoutine[];
  readonly nonTenantTables: readonly (readonly [string, string])[];
  readonly reviewedExtensionObjects: readonly {
    readonly kind: "relation" | "routine";
    readonly identity: readonly string[];
  }[];
  readonly reviewedViews: readonly (readonly [string, string])[];
  readonly allowedMemberships: readonly (readonly [string, string])[];
  readonly allowedMembershipAdmins: readonly (readonly [string, string])[];
}
export interface PgPrivilegeViolation {
  readonly kind?: "DATABASE" | "SCHEMA" | "RELATION" | "COLUMN" | "ROUTINE";
  readonly direction?: "missing" | "excess";
  readonly grant?: PgAclFact;
  readonly caller?: PgPrincipal;
  readonly code: string;
  readonly identity: readonly string[];
}
export class PgPrivilegePostureError extends Error {
  readonly violations: readonly PgPrivilegeViolation[];
  constructor(violations: readonly PgPrivilegeViolation[]) {
    super("Privilege posture does not meet requirements");
    this.name = "PgPrivilegePostureError";
    this.violations = violations;
  }
}
export interface PgPrivilegeChange {
  readonly kind: string;
  readonly identity: readonly string[];
  readonly before: unknown;
  readonly after: unknown;
  readonly fields: readonly {
    readonly name: string;
    readonly before: unknown;
    readonly after: unknown;
  }[];
}
export interface PgPrivilegeDiff {
  readonly additions: readonly PgPrivilegeChange[];
  readonly removals: readonly PgPrivilegeChange[];
  readonly changes: readonly PgPrivilegeChange[];
  readonly scopeChanged: boolean;
}

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const key = (v: readonly string[]): string => JSON.stringify(v);
const matches = (a: readonly string[], b: readonly string[]): boolean => key(a) === key(b);
const unorderedFields = new Set([
  "schemas",
  "roles",
  "memberships",
  "implicitMemberships",
  "roleChecks",
  "relations",
  "policies",
  "routines",
  "acl",
  "access",
  "columns",
  "parents",
  "outOfScopeChildren",
]);
function canonical(value: unknown, field = ""): unknown {
  if (Array.isArray(value)) {
    const values = value.map((entry) => canonical(entry));
    return unorderedFields.has(field)
      ? values.sort((a, b) => cmp(JSON.stringify(a), JSON.stringify(b)))
      : values;
  }
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value)
        .sort(([a], [b]) => cmp(a, b))
        .map(([k, v]) => [k, canonical(v, k)]),
    );
  }
  return value;
}
const encoded = (v: unknown): string => JSON.stringify(canonical(v));
function requireVersion(manifest: PgPrivilegeManifest): void {
  if (manifest.version !== 1 || manifest.serverMajor !== 18)
    throw new Error("Incompatible privilege manifest format");
}
export function formatPrivilegeManifest(manifest: PgPrivilegeManifest): string {
  requireVersion(manifest);
  return `${JSON.stringify(canonical(manifest), null, 2)}\n`;
}
export function diffPrivilegeManifests(
  before: PgPrivilegeManifest,
  after: PgPrivilegeManifest,
): PgPrivilegeDiff {
  requireVersion(before);
  requireVersion(after);
  const left = canonical(before) as PgPrivilegeManifest;
  const right = canonical(after) as PgPrivilegeManifest;
  const additions: PgPrivilegeChange[] = [];
  const removals: PgPrivilegeChange[] = [];
  const changes: PgPrivilegeChange[] = [];
  const categories = [
    "database",
    "schemas",
    "roles",
    "memberships",
    "implicitMemberships",
    "roleChecks",
    "relations",
    "policies",
    "routines",
  ] as const;
  for (const category of categories) {
    const toMap = (
      m: PgPrivilegeManifest,
    ): Map<string, { id: readonly string[]; value: Record<string, unknown> }> => {
      const values = category === "database" ? [m.database] : m[category];
      const map = new Map<string, { id: readonly string[]; value: Record<string, unknown> }>();
      for (const item of values) {
        const value = item as unknown as Record<string, unknown>;
        let id: readonly string[];
        if (Array.isArray(value.identity)) id = value.identity as string[];
        else if (category === "roles") id = [value.name as string];
        else if (category === "memberships")
          id = [value.member as string, value.role as string, value.grantor as string];
        else if (category === "implicitMemberships")
          id = [value.member as string, value.role as string];
        else id = [value.subject as string, value.target as string];
        const k = key(id);
        if (map.has(k)) throw new Error("Duplicate privilege manifest identity");
        map.set(k, { id, value });
      }
      return map;
    };
    const a = toMap(left),
      b = toMap(right);
    for (const id of [...new Set([...a.keys(), ...b.keys()])].sort(cmp)) {
      const old = a.get(id),
        next = b.get(id);
      const identity = (old ?? next)!.id;
      if (!old)
        additions.push({ kind: category, identity, before: null, after: next!.value, fields: [] });
      else if (!next)
        removals.push({ kind: category, identity, before: old.value, after: null, fields: [] });
      else if (JSON.stringify(old.value) !== JSON.stringify(next.value)) {
        const names = [...new Set([...Object.keys(old.value), ...Object.keys(next.value)])].sort(
          cmp,
        );
        const fields = names
          .filter((n) => JSON.stringify(old.value[n]) !== JSON.stringify(next.value[n]))
          .map((name) => ({
            name,
            before: old.value[name] ?? null,
            after: next.value[name] ?? null,
          }));
        changes.push({ kind: category, identity, before: old.value, after: next.value, fields });
      }
    }
  }
  const order = (a: PgPrivilegeChange, b: PgPrivilegeChange): number =>
    cmp(a.kind, b.kind) || cmp(key(a.identity), key(b.identity));
  additions.sort(order);
  removals.sort(order);
  changes.sort(order);
  return {
    additions,
    removals,
    changes,
    scopeChanged: JSON.stringify(left.scope) !== JSON.stringify(right.scope),
  };
}

export function assertPrivilegePosture(
  manifest: PgPrivilegeManifest,
  requirements: PgPrivilegeRequirements,
): void {
  requireVersion(manifest);
  const violations: PgPrivilegeViolation[] = [];
  const add = (code: string, identity: readonly string[]): void => {
    violations.push({ code, identity });
  };
  const compareGrants = (
    kind: NonNullable<PgPrivilegeViolation["kind"]>,
    identity: readonly string[],
    actual: readonly PgAclFact[],
    expected: readonly PgAclFact[],
  ): void => {
    const code = kind === "COLUMN" ? "COLUMN_ACL_MISMATCH" : "ACL_MISMATCH";
    const grants = new Map(actual.map((grant) => [encoded(grant), grant]));
    for (const grant of expected)
      if (!grants.delete(encoded(grant)))
        violations.push({ code, kind, identity, direction: "missing", grant });
    for (const grant of grants.values())
      violations.push({ code, kind, identity, direction: "excess", grant });
  };
  const switchable = new Set([
    manifest.scope.runtimeRole,
    ...manifest.roleChecks
      .filter((c) => c.subject === manifest.scope.runtimeRole && c.set)
      .map((c) => c.target),
  ]);
  const controlled = (owner: string): boolean =>
    switchable.has(owner) ||
    manifest.roleChecks.some(
      (c) => switchable.has(c.subject) && c.target === owner && (c.usage || c.set),
    );
  const compareObjects = (
    kind: NonNullable<PgPrivilegeViolation["kind"]>,
    actual: readonly PgPrivilegeObject[],
    expected: readonly PgExpectedObject[],
  ): void => {
    for (const x of actual) {
      if (controlled(x.owner))
        violations.push({ code: "RUNTIME_OWNER_CONTROL", kind, identity: x.identity });
      const want = expected.find((e) => matches(e.identity, x.identity));
      if (!want) add(`UNEXPECTED_${kind}`, x.identity);
      else {
        if (x.owner !== want.owner)
          violations.push({ code: "OWNER_MISMATCH", kind, identity: x.identity });
        compareGrants(kind, x.identity, x.acl, want.acl);
      }
    }
    for (const e of expected)
      if (!actual.some((x) => matches(e.identity, x.identity))) add(`MISSING_${kind}`, e.identity);
  };
  compareObjects("DATABASE", [manifest.database], [requirements.database]);
  compareObjects("SCHEMA", manifest.schemas, requirements.schemas);
  compareObjects("RELATION", manifest.relations, requirements.relations);
  compareObjects("ROUTINE", manifest.routines, requirements.routines);
  const subjects = [
    manifest.scope.runtimeRole,
    ...(manifest.scope.workerRole ? [manifest.scope.workerRole] : []),
  ];
  for (const subject of subjects) {
    const self = manifest.roles.find((r) => r.name === subject);
    if (!self) {
      add("MISSING_SUBJECT", [subject]);
      continue;
    }
    if (self.superuser) add("SUPERUSER", [subject]);
    if (self.bypassRls) add("BYPASSRLS", [subject]);
    if (self.createDb || self.createRole || self.replication) add("ADMIN_ATTRIBUTE", [subject]);
    for (const check of manifest.roleChecks.filter(
      (c) => c.subject === subject && c.target !== subject,
    )) {
      const target = manifest.roles.find((r) => r.name === check.target);
      if (!target) {
        add("MISSING_ROLE", [check.target]);
        continue;
      }
      if (!self.superuser && check.member && (target.superuser || target.bypassRls))
        add("PROHIBITED_MEMBERSHIP", [subject, check.target]);
      if (check.set && (target.superuser || target.bypassRls))
        add("PRIVILEGED_SET_ROLE", [subject, check.target]);
      if (check.set && (target.createDb || target.createRole || target.replication))
        add("SWITCHABLE_ADMIN_ATTRIBUTE", [subject, check.target]);
      if (check.set) {
        for (const delegated of manifest.roleChecks.filter(
          (c) => c.subject === check.target && c.target !== check.target && c.admin,
        )) {
          if (
            !requirements.allowedMembershipAdmins.some(
              ([member, role]) => member === check.target && role === delegated.target,
            )
          )
            add("SWITCHABLE_MEMBERSHIP_ADMIN", [subject, check.target, delegated.target]);
        }
      }
      if (
        check.admin &&
        !requirements.allowedMembershipAdmins.some((e) => e[0] === subject && e[1] === check.target)
      )
        add("MEMBERSHIP_ADMIN", [subject, check.target]);
      if (
        subject === manifest.scope.runtimeRole &&
        !self.superuser &&
        check.target === manifest.scope.workerRole &&
        check.member
      )
        add("WORKER_MEMBERSHIP", [subject, check.target]);
    }
  }
  for (const edge of manifest.memberships) {
    if (
      edge.admin &&
      !requirements.allowedMembershipAdmins.some(
        ([member, role]) => member === edge.member && role === edge.role,
      )
    )
      add("MEMBERSHIP_ADMIN", [edge.member, edge.role]);
    if (
      !requirements.allowedMemberships.some(
        ([member, role]) => member === edge.member && role === edge.role,
      )
    )
      add("UNEXPECTED_MEMBERSHIP", [edge.member, edge.role]);
  }
  for (const edge of manifest.implicitMemberships) {
    if (
      !requirements.allowedMemberships.some(
        ([member, role]) => member === edge.member && role === edge.role,
      )
    )
      add("UNEXPECTED_MEMBERSHIP", [edge.member, edge.role]);
  }
  const runtimeAccess = (principal: PgPrincipal): boolean =>
    principal.kind === "public" || switchable.has(principal.name);
  for (const access of manifest.database.access) {
    if (
      runtimeAccess(access.principal) &&
      access.allowed &&
      (access.privilege === "CREATE" || access.privilege === "TEMPORARY")
    )
      add("DATABASE_PRIVILEGE", [
        access.principal.kind === "public" ? "PUBLIC" : access.principal.name,
        access.privilege,
      ]);
  }
  for (const schema of manifest.schemas) {
    for (const access of schema.access)
      if (runtimeAccess(access.principal) && access.privilege === "CREATE" && access.allowed)
        add("SCHEMA_CREATE", schema.identity);
  }
  const readable = (object: Pick<PgPrivilegeObject, "access">): boolean =>
    object.access.some((a) => a.allowed && a.privilege === "SELECT" && runtimeAccess(a.principal));
  let tenantCount = 0;
  for (const relation of manifest.relations) {
    if (
      relation.extension !== null &&
      !requirements.reviewedExtensionObjects.some(
        (x) => x.kind === "relation" && matches(x.identity, relation.identity),
      )
    )
      violations.push({
        code: "UNREVIEWED_EXTENSION_OBJECT",
        kind: "RELATION",
        identity: relation.identity,
      });
    if (relation.kind === "r" || relation.kind === "p") {
      const exempt = requirements.nonTenantTables.some((x) => matches(x, relation.identity));
      if (!exempt) {
        tenantCount++;
        if (!relation.rowSecurity) add("RLS_DISABLED", relation.identity);
        if (!relation.forceRowSecurity) add("RLS_NOT_FORCED", relation.identity);
        if (
          !manifest.policies.some(
            (p) => p.identity[0] === relation.identity[0] && p.identity[1] === relation.identity[1],
          )
        )
          add("MISSING_POLICY", relation.identity);
      }
      if (relation.outOfScopeChildren.length || relation.pendingDetach)
        add("PARTITION_COVERAGE", relation.identity);
    } else if (
      relation.kind === "v" &&
      !relation.securityInvoker &&
      !requirements.reviewedViews.some((x) => matches(x, relation.identity)) &&
      (readable(relation) || relation.columns.some(readable))
    )
      add("VIEW_NOT_INVOKER", relation.identity);
    else if (
      (relation.kind === "m" || relation.kind === "f") &&
      (readable(relation) || relation.columns.some(readable))
    )
      add("UNSUPPORTED_RELATION", relation.identity);
    const expected = requirements.relations.find((e) => matches(e.identity, relation.identity));
    if (expected) {
      for (const col of relation.columns) {
        const e = expected.columns.find((c) => c.name === col.name);
        if (!e) add("COLUMN_ACL_MISMATCH", [...relation.identity, col.name]);
        else compareGrants("COLUMN", [...relation.identity, col.name], col.acl, e.acl);
      }
      for (const col of expected.columns)
        if (!relation.columns.some((c) => c.name === col.name))
          add("MISSING_COLUMN", [...relation.identity, col.name]);
    }
  }
  if (tenantCount === 0) add("NO_TENANT_COVERAGE", manifest.scope.schemas);
  for (const policy of manifest.policies) {
    const expected = requirements.policies.find((p) => matches(p.identity, policy.identity));
    if (!expected) add("UNEXPECTED_POLICY", policy.identity);
    else if (encoded(expected) !== encoded(policy)) add("POLICY_MISMATCH", policy.identity);
    if (
      policy.roles.some((p) => p.kind === "public") &&
      !expected?.roles.some((p) => p.kind === "public")
    )
      add("PUBLIC_POLICY", policy.identity);
  }
  for (const p of requirements.policies)
    if (!manifest.policies.some((x) => matches(x.identity, p.identity)))
      add("MISSING_POLICY", p.identity);
  for (const routine of manifest.routines) {
    if (
      routine.extension !== null &&
      !requirements.reviewedExtensionObjects.some(
        (x) => x.kind === "routine" && matches(x.identity, routine.identity),
      )
    )
      violations.push({
        code: "UNREVIEWED_EXTENSION_OBJECT",
        kind: "ROUTINE",
        identity: routine.identity,
      });
    if (
      routine.searchPath === null ||
      routine.searchPath.length !== 1 ||
      !/^[ \t\n\r\v\f]*(?:pg_catalog|"pg_catalog")[ \t\n\r\v\f]*,[ \t\n\r\v\f]*(?:pg_temp|"pg_temp")[ \t\n\r\v\f]*$/.test(
        routine.searchPath[0] ?? "",
      )
    )
      add("UNSAFE_SEARCH_PATH", routine.identity);
    const owner = manifest.roles.find((r) => r.name === routine.owner);
    if (!owner || owner.superuser || owner.bypassRls)
      add("PRIVILEGED_ROUTINE_OWNER", routine.identity);
    const expected = requirements.routines.find((r) => matches(r.identity, routine.identity));
    const checkCaller = (caller: PgPrincipal, execute: boolean, grantable: boolean): void => {
      const name = caller.kind === "public" ? null : caller.name;
      if (name === routine.owner) return;
      const context = { kind: "ROUTINE", identity: routine.identity, caller } as const;
      if (execute && (name === null || !expected?.callers.includes(name)))
        violations.push({ code: "UNAUTHORIZED_EXECUTE", ...context });
      if (grantable && (name === null || !expected?.grantOptionCallers.includes(name)))
        violations.push({ code: "UNAUTHORIZED_GRANT_OPTION", ...context });
    };
    for (const access of routine.access)
      if (access.privilege === "EXECUTE")
        checkCaller(access.principal, access.allowed, access.grantable);
    for (const grant of routine.acl)
      if (grant.privilege === "EXECUTE") checkCaller(grant.grantee, true, grant.grantable);
  }
  const unique = new Map(violations.map((v) => [encoded(v), v]));
  const sorted = [...unique.values()].toSorted(
    (a, b) =>
      cmp(a.code, b.code) || cmp(key(a.identity), key(b.identity)) || cmp(encoded(a), encoded(b)),
  );
  if (sorted.length) throw new PgPrivilegePostureError(sorted);
}

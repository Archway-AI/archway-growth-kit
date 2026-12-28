import { PG18_MIN_SERVER_VERSION_NUM } from "./constants.ts";
import type { PgClientLike } from "./scoper.ts";
import { validatePgIdentifier } from "./validate.ts";

export type PgQueryClient = Pick<PgClientLike, "query">;
export type PgPrincipal =
  { readonly kind: "public" } | { readonly kind: "role"; readonly name: string };
export interface PgAclFact {
  readonly grantor: string;
  readonly grantee: PgPrincipal;
  readonly privilege: string;
  readonly grantable: boolean;
}
export interface PgAccessFact {
  readonly principal: PgPrincipal;
  readonly privilege: string;
  readonly allowed: boolean;
  readonly grantable: boolean;
}
export interface PgPrivilegeObject {
  readonly identity: readonly string[];
  readonly owner: string;
  readonly aclDefault: boolean;
  readonly acl: readonly PgAclFact[];
  readonly access: readonly PgAccessFact[];
}
export interface PgRoleFact {
  readonly name: string;
  readonly superuser: boolean;
  readonly bypassRls: boolean;
  readonly canLogin: boolean;
  readonly inherit: boolean;
  readonly createDb: boolean;
  readonly createRole: boolean;
  readonly replication: boolean;
}
export interface PgMembershipFact {
  readonly member: string;
  readonly role: string;
  readonly grantor: string;
  readonly inherit: boolean;
  readonly set: boolean;
  readonly admin: boolean;
}
export interface PgImplicitMembershipFact {
  readonly member: string;
  readonly role: "pg_database_owner";
}
export interface PgRoleCheck {
  readonly subject: string;
  readonly target: string;
  readonly member: boolean;
  readonly usage: boolean;
  readonly set: boolean;
  readonly admin: boolean;
}
export interface PgColumnFact {
  readonly name: string;
  readonly aclDefault: boolean;
  readonly acl: readonly PgAclFact[];
  readonly access: readonly PgAccessFact[];
}
export interface PgRelationFact extends PgPrivilegeObject {
  readonly extension: string | null;
  readonly kind: string;
  readonly partition: boolean;
  readonly parents: readonly (readonly [string, string])[];
  readonly outOfScopeChildren: readonly (readonly [string, string])[];
  readonly pendingDetach: boolean;
  readonly rowSecurity: boolean;
  readonly forceRowSecurity: boolean;
  readonly securityInvoker: boolean;
  readonly columns: readonly PgColumnFact[];
}
export interface PgPolicyFact {
  readonly identity: readonly string[];
  readonly command: string;
  readonly permissive: boolean;
  readonly roles: readonly PgPrincipal[];
  readonly using: string | null;
  readonly check: string | null;
}
export interface PgRoutineFact extends PgPrivilegeObject {
  readonly extension: string | null;
  readonly kind: string;
  readonly searchPath: readonly string[] | null;
}
export interface PgPrivilegeCaptureOptions {
  readonly schemas: readonly string[];
  readonly roles: readonly string[];
  readonly runtimeRole: string;
  readonly workerRole?: string;
}
export interface PgPrivilegeManifest {
  readonly version: 1;
  readonly serverMajor: 18;
  readonly scope: {
    readonly schemas: readonly string[];
    readonly roles: readonly string[];
    readonly runtimeRole: string;
    readonly workerRole: string | null;
  };
  readonly database: PgPrivilegeObject;
  readonly schemas: readonly PgPrivilegeObject[];
  readonly roles: readonly PgRoleFact[];
  readonly memberships: readonly PgMembershipFact[];
  readonly implicitMemberships: readonly PgImplicitMembershipFact[];
  readonly roleChecks: readonly PgRoleCheck[];
  readonly relations: readonly PgRelationFact[];
  readonly policies: readonly PgPolicyFact[];
  readonly routines: readonly PgRoutineFact[];
}

type Row = Record<string, unknown>;
const compare = (a: unknown, b: unknown) => {
  const left = JSON.stringify(a);
  const right = JSON.stringify(b);
  return left < right ? -1 : left > right ? 1 : 0;
};
const sorted = <T>(values: readonly T[]): T[] => [...values].sort(compare);
function string(value: unknown): string {
  if (typeof value !== "string") throw new Error("Incomplete privilege capture");
  return value;
}
function bool(value: unknown): boolean {
  if (typeof value !== "boolean") throw new Error("Incomplete privilege capture");
  return value;
}
function rows(value: unknown): Row[] {
  if (!Array.isArray(value) || value.some((x) => !x || typeof x !== "object"))
    throw new Error("Incomplete privilege capture");
  return value as Row[];
}
function strings(value: unknown): string[] {
  if (!Array.isArray(value)) throw new Error("Incomplete privilege capture");
  return value.map(string);
}
function principal(name: unknown): PgPrincipal {
  if (name === null) return { kind: "public" };
  const role = string(name);
  if (role === "") throw new Error("Unresolved principal");
  return { kind: "role", name: role };
}
function uniqueNames(names: readonly string[], field: string): string[] {
  if (!Array.isArray(names) || names.length === 0) throw new Error(`${field} must be nonempty`);
  const values = names.map((name) => validatePgIdentifier(name, field));
  if (new Set(values).size !== values.length) throw new Error(`Duplicate ${field}`);
  return values.sort();
}

/** The caller must supply one checked-out client in a pinned read-only snapshot. */
export async function capturePrivilegeManifest(
  client: PgQueryClient,
  options: PgPrivilegeCaptureOptions,
): Promise<PgPrivilegeManifest> {
  const schemaNames = uniqueNames(options.schemas, "schemas");
  if (schemaNames.some((name) => name === "information_schema" || name.startsWith("pg_")))
    throw new Error("System schemas are outside the capture scope");
  const requestedRoles = uniqueNames(options.roles, "roles");
  const runtimeRole = validatePgIdentifier(options.runtimeRole, "runtimeRole");
  const workerRole =
    options.workerRole === undefined
      ? null
      : validatePgIdentifier(options.workerRole, "workerRole");
  if (requestedRoles.includes("public") || runtimeRole === "public" || workerRole === "public")
    throw new Error("PUBLIC is not a named role");
  if (
    !requestedRoles.includes(runtimeRole) ||
    (workerRole !== null && (!requestedRoles.includes(workerRole) || workerRole === runtimeRole))
  )
    throw new Error("Subjects must be distinct audited roles");
  const query: PgQueryClient["query"] = async (text, values) => {
    try {
      return await client.query(text, values);
    } catch {
      throw new Error("Privilege catalog query failed");
    }
  };
  const settings =
    await query(`SELECT pg_catalog.current_setting('server_version_num')::int AS version,
    pg_catalog.current_setting('transaction_isolation') AS isolation, pg_catalog.current_setting('transaction_read_only') AS read_only,
    pg_catalog.current_setting('search_path') AS search_path, pg_catalog.current_setting('quote_all_identifiers') AS quote_all,
    pg_catalog.current_setting('standard_conforming_strings') AS strings, pg_catalog.current_setting('DateStyle') AS date_style,
    pg_catalog.current_setting('IntervalStyle') AS interval_style, pg_catalog.current_setting('TimeZone') AS timezone`);
  if (settings.rows.length !== 1) throw new Error("Incomplete privilege capture");
  const setting = settings.rows[0]!;
  if (
    typeof setting.version !== "number" ||
    !Number.isInteger(setting.version) ||
    setting.version < PG18_MIN_SERVER_VERSION_NUM ||
    setting.version >= 190000
  )
    throw new Error("PostgreSQL 18 required");
  if (!(
    ["repeatable read", "serializable"].includes(string(setting.isolation)) &&
    setting.read_only === "on" &&
    setting.search_path === "pg_catalog, pg_temp" &&
    setting.quote_all === "off" &&
    setting.strings === "on" &&
    setting.date_style === "ISO, YMD" &&
    setting.interval_style === "postgres" &&
    setting.timezone === "UTC"
  ))
    throw new Error("Pinned read-only snapshot required");
  const transactionStart = await query(
    "SELECT pg_catalog.pg_backend_pid() AS pid, pg_catalog.transaction_timestamp()::text AS started",
  );
  if (
    transactionStart.rows.length !== 1 ||
    typeof transactionStart.rows[0]!.pid !== "number" ||
    typeof transactionStart.rows[0]!.started !== "string"
  )
    throw new Error("Incomplete privilege capture");
  const schemasFound = await query(
    "SELECT nspname AS name FROM pg_catalog.pg_namespace WHERE nspname = ANY($1::text[])",
    [schemaNames],
  );
  if (
    JSON.stringify(sorted(schemasFound.rows.map((r) => string(r.name)))) !==
    JSON.stringify(sorted(schemaNames))
  )
    throw new Error("Missing configured schema");
  const rolesFound = await query(
    "SELECT rolname AS name FROM pg_catalog.pg_roles WHERE rolname = ANY($1::text[])",
    [requestedRoles],
  );
  if (
    JSON.stringify(sorted(rolesFound.rows.map((r) => string(r.name)))) !==
    JSON.stringify(sorted(requestedRoles))
  )
    throw new Error("Missing configured role");
  // The closure includes owners because callers can switch to or inherit from them.
  const graph = await query(
    `WITH RECURSIVE reachable(oid) AS (
    SELECT oid FROM pg_catalog.pg_roles WHERE rolname = ANY($1::text[]) OR oid IN (SELECT p.proowner FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=ANY($2::text[]) AND p.prosecdef)
    UNION SELECT next.oid FROM reachable r CROSS JOIN LATERAL (
      SELECT m.roleid AS oid FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid
      UNION SELECT pr.oid FROM pg_catalog.pg_roles pr JOIN pg_catalog.pg_database d ON d.datname=current_database() AND d.datdba=r.oid WHERE pr.rolname='pg_database_owner'
    ) next
  ) SELECT r.oid::text AS oid, r.rolname AS name, r.rolsuper AS superuser, r.rolbypassrls AS "bypassRls", r.rolcanlogin AS "canLogin", r.rolinherit AS inherit, r.rolcreatedb AS "createDb", r.rolcreaterole AS "createRole", r.rolreplication AS replication FROM pg_catalog.pg_roles r JOIN reachable x ON x.oid=r.oid`,
    [requestedRoles, schemaNames],
  );
  const roleFacts: PgRoleFact[] = graph.rows.map((r) => ({
    name: string(r.name),
    superuser: bool(r.superuser),
    bypassRls: bool(r.bypassRls),
    canLogin: bool(r.canLogin),
    inherit: bool(r.inherit),
    createDb: bool(r.createDb),
    createRole: bool(r.createRole),
    replication: bool(r.replication),
  }));
  const roleOids = graph.rows.map((r) => string(r.oid));
  const roleNames = roleFacts.map((r) => r.name);
  if (
    requestedRoles.some((name) => !roleNames.includes(name)) ||
    new Set(roleOids).size !== roleOids.length
  )
    throw new Error("Incomplete privilege role graph");
  const implicitRows = await query(
    `SELECT r.rolname AS member FROM pg_catalog.pg_database d JOIN pg_catalog.pg_roles r ON r.oid=d.datdba WHERE d.datname=current_database() AND d.datdba=ANY($1::oid[])`,
    [roleOids],
  );
  if (implicitRows.rows.length > 1) throw new Error("Incomplete privilege role graph");
  const implicitMemberships: PgImplicitMembershipFact[] = implicitRows.rows.map((r) => ({
    member: string(r.member),
    role: "pg_database_owner",
  }));
  if (implicitMemberships.length > 0 && !roleNames.includes("pg_database_owner"))
    throw new Error("Incomplete privilege role graph");
  const membershipRows = await query(
    `SELECT member.rolname AS member, target.rolname AS role, grantor.rolname AS grantor, m.inherit_option AS inherit, m.set_option AS set, m.admin_option AS admin FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles member ON member.oid=m.member JOIN pg_catalog.pg_roles target ON target.oid=m.roleid JOIN pg_catalog.pg_roles grantor ON grantor.oid=m.grantor WHERE m.member = ANY($1::oid[])`,
    [roleOids],
  );
  const membershipCount = await query(
    "SELECT count(*)::int AS count FROM pg_catalog.pg_auth_members WHERE member=ANY($1::oid[])",
    [roleOids],
  );
  if (
    membershipCount.rows.length !== 1 ||
    typeof membershipCount.rows[0]!.count !== "number" ||
    membershipCount.rows[0]!.count !== membershipRows.rows.length
  )
    throw new Error("Incomplete privilege membership edges");
  const memberships: PgMembershipFact[] = membershipRows.rows.map((r) => ({
    member: string(r.member),
    role: string(r.role),
    grantor: string(r.grantor),
    inherit: bool(r.inherit),
    set: bool(r.set),
    admin: bool(r.admin),
  }));
  const checkRows = await query(
    `SELECT subject.rolname AS subject, target.rolname AS target, pg_catalog.pg_has_role(subject.oid,target.oid,'MEMBER') AS member, pg_catalog.pg_has_role(subject.oid,target.oid,'USAGE') AS usage, pg_catalog.pg_has_role(subject.oid,target.oid,'SET') AS set, pg_catalog.pg_has_role(subject.oid,target.oid,'MEMBER WITH ADMIN OPTION') AS admin FROM pg_catalog.pg_roles subject CROSS JOIN pg_catalog.pg_roles target WHERE subject.oid=ANY($1::oid[]) AND target.oid=ANY($1::oid[])`,
    [roleOids],
  );
  const roleChecks: PgRoleCheck[] = checkRows.rows.map((r) => ({
    subject: string(r.subject),
    target: string(r.target),
    member: bool(r.member),
    usage: bool(r.usage),
    set: bool(r.set),
    admin: bool(r.admin),
  }));
  const matrixKeys = roleChecks.map((r) => JSON.stringify([r.subject, r.target]));
  if (
    matrixKeys.length !== roleNames.length * roleNames.length ||
    new Set(matrixKeys).size !== matrixKeys.length ||
    roleChecks.some((r) => !roleNames.includes(r.subject) || !roleNames.includes(r.target))
  )
    throw new Error("Incomplete privilege role checks");
  if (memberships.some((r) => !roleNames.includes(r.member) || !roleNames.includes(r.role)))
    throw new Error("Incomplete privilege role graph");
  const audited = graph.rows.map((r) => ({
    oid: string(r.oid),
    principal: { kind: "role", name: string(r.name) } as PgPrincipal,
  }));
  const readAcl = async (aclQuery: string, values: unknown[]): Promise<PgAclFact[]> => {
    const result = await query(aclQuery, values);
    const count = await query(
      `SELECT count(*)::int AS count FROM (${aclQuery}) AS acl_entries`,
      values,
    );
    if (
      count.rows.length !== 1 ||
      typeof count.rows[0]!.count !== "number" ||
      count.rows[0]!.count !== result.rows.length
    )
      throw new Error("Incomplete privilege ACL");
    const facts = result.rows.map((r) => ({
      grantor: string(r.grantor),
      grantee: principal(r.grantee),
      privilege: string(r.privilege),
      grantable: bool(r.grantable),
    }));
    const keys = facts.map((fact) => JSON.stringify([fact.grantor, fact.grantee, fact.privilege]));
    if (new Set(keys).size !== keys.length) throw new Error("Duplicate privilege ACL identity");
    return sorted(facts);
  };
  const readAccess = async (
    functionName: string,
    oid: string,
    privileges: readonly string[],
    column?: string,
  ): Promise<PgAccessFact[]> => {
    const facts: PgAccessFact[] = [];
    for (const subject of [
      { oid: null, principal: { kind: "public" } as PgPrincipal },
      ...audited,
    ]) {
      for (const privilege of privileges) {
        const user = subject.oid === null ? "$1::name" : "$1::oid";
        const args =
          column === undefined
            ? `${user}, $2::oid, $3::text`
            : `${user}, $2::oid, $4::smallint, $3::text`;
        const values: unknown[] = [subject.oid ?? "public", oid, privilege];
        if (column !== undefined) values.push(column);
        const result = await query(
          `SELECT pg_catalog.${functionName}(${args}) AS allowed, pg_catalog.${functionName}(${args.replace("$3::text", "($3::text || ' WITH GRANT OPTION')")}) AS grantable`,
          values,
        );
        if (result.rows.length !== 1) throw new Error("Incomplete privilege capture");
        facts.push({
          principal: subject.principal,
          privilege,
          allowed: bool(result.rows[0]!.allowed),
          grantable: bool(result.rows[0]!.grantable),
        });
      }
    }
    return sorted(facts);
  };
  const aclSql = (table: string, oidColumn: string, acl: string, owner: string, kind: string) =>
    `SELECT grantor.rolname AS grantor, CASE WHEN x.grantee=0 THEN NULL ELSE COALESCE(grantee.rolname,'') END AS grantee, x.privilege_type AS privilege, x.is_grantable AS grantable FROM ${table} o CROSS JOIN LATERAL pg_catalog.aclexplode(CASE WHEN cardinality(COALESCE(o.${acl}, pg_catalog.acldefault('${kind}',o.${owner}))) > 0 THEN COALESCE(o.${acl}, pg_catalog.acldefault('${kind}',o.${owner})) END) x LEFT JOIN pg_catalog.pg_roles grantor ON grantor.oid=x.grantor LEFT JOIN pg_catalog.pg_roles grantee ON grantee.oid=x.grantee WHERE o.${oidColumn}=$1::oid`;
  const object = async (
    r: Row,
    identity: string[],
    aclQuery: string,
    functionName: string,
    privileges: readonly string[],
  ): Promise<PgPrivilegeObject> => ({
    identity,
    owner: string(r.owner),
    aclDefault: bool(r.acl_default),
    acl: await readAcl(aclQuery, [string(r.oid)]),
    access: await readAccess(functionName, string(r.oid), privileges),
  });
  const databaseRows = await query(
    "SELECT d.oid::text AS oid, r.rolname AS owner, d.datacl IS NULL AS acl_default FROM pg_catalog.pg_database d LEFT JOIN pg_catalog.pg_roles r ON r.oid=d.datdba WHERE d.datname=current_database()",
  );
  if (databaseRows.rows.length !== 1) throw new Error("Incomplete privilege capture");
  const database = await object(
    databaseRows.rows[0]!,
    ["current_database"],
    aclSql("pg_catalog.pg_database", "oid", "datacl", "datdba", "d"),
    "has_database_privilege",
    ["CONNECT", "CREATE", "TEMPORARY"],
  );
  if (
    roleNames.includes(database.owner)
      ? implicitMemberships[0]?.member !== database.owner
      : implicitMemberships.length !== 0
  )
    throw new Error("Incomplete implicit database-owner membership");
  const schemaRows = await query(
    "SELECT n.oid::text AS oid, n.nspname AS name, r.rolname AS owner, n.nspacl IS NULL AS acl_default FROM pg_catalog.pg_namespace n LEFT JOIN pg_catalog.pg_roles r ON r.oid=n.nspowner WHERE n.nspname=ANY($1::text[])",
    [schemaNames],
  );
  if (
    JSON.stringify(sorted(schemaRows.rows.map((r) => string(r.name)))) !==
    JSON.stringify(sorted(schemaNames))
  )
    throw new Error("Incomplete privilege schemas");
  const inventory = await query(
    `SELECT
    ARRAY(SELECT c.oid::text FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=ANY($1::text[]) AND c.relkind IN ('r','p','v','m','f')) AS relations,
    ARRAY(SELECT p.oid::text FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid=p.polrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=ANY($1::text[]) AND c.relkind IN ('r','p')) AS policies,
    ARRAY(SELECT p.oid::text FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=ANY($1::text[]) AND p.prosecdef) AS routines`,
    [schemaNames],
  );
  if (inventory.rows.length !== 1) throw new Error("Incomplete privilege inventory");
  const checkInventory = (actual: readonly Row[], key: string): void => {
    if (
      JSON.stringify(sorted(actual.map((r) => string(r.oid)))) !==
      JSON.stringify(sorted(strings(inventory.rows[0]![key])))
    )
      throw new Error("Incomplete privilege inventory");
  };
  const schemas: PgPrivilegeObject[] = [];
  for (const r of schemaRows.rows)
    schemas.push(
      await object(
        r,
        [string(r.name)],
        aclSql("pg_catalog.pg_namespace", "oid", "nspacl", "nspowner", "n"),
        "has_schema_privilege",
        ["USAGE", "CREATE"],
      ),
    );
  const relationRows = await query(
    `SELECT c.oid::text AS oid, n.nspname AS schema, c.relname AS name, r.rolname AS owner, c.relacl IS NULL AS acl_default, c.relkind AS kind, c.relispartition AS partition, c.relrowsecurity AS row_security, c.relforcerowsecurity AS force_row_security,
    (SELECT e.extname FROM pg_catalog.pg_depend d JOIN pg_catalog.pg_extension e ON e.oid=d.refobjid WHERE d.classid='pg_catalog.pg_class'::regclass AND d.objid=c.oid AND d.objsubid=0 AND d.refclassid='pg_catalog.pg_extension'::regclass AND d.deptype='e') AS extension,
    (SELECT count(*)::int FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped) AS column_count,
    COALESCE((SELECT split_part(x,'=',2)::boolean FROM unnest(c.reloptions) x WHERE split_part(x,'=',1)='security_invoker'),false) AS security_invoker,
    COALESCE((SELECT json_agg(json_build_array(pn.nspname,p.relname) ORDER BY pn.nspname,p.relname) FROM pg_catalog.pg_inherits i JOIN pg_catalog.pg_class p ON p.oid=i.inhparent JOIN pg_catalog.pg_namespace pn ON pn.oid=p.relnamespace WHERE i.inhrelid=c.oid),'[]'::json) AS parents,
    COALESCE((SELECT json_agg(json_build_array(cn.nspname,ch.relname) ORDER BY cn.nspname,ch.relname) FROM pg_catalog.pg_inherits i JOIN pg_catalog.pg_class ch ON ch.oid=i.inhrelid JOIN pg_catalog.pg_namespace cn ON cn.oid=ch.relnamespace WHERE i.inhparent=c.oid AND (NOT cn.nspname=ANY($1::text[]) OR ch.relkind='f')),'[]'::json) AS out_of_scope_children,
    EXISTS(SELECT 1 FROM pg_catalog.pg_inherits i WHERE (i.inhrelid=c.oid OR i.inhparent=c.oid) AND i.inhdetachpending) AS pending_detach
    FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace LEFT JOIN pg_catalog.pg_roles r ON r.oid=c.relowner WHERE n.nspname=ANY($1::text[]) AND c.relkind IN ('r','p','v','m','f')`,
    [schemaNames],
  );
  checkInventory(relationRows.rows, "relations");
  const tablePrivileges = [
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
    "MAINTAIN",
  ];
  const relations: PgRelationFact[] = [];
  for (const r of relationRows.rows) {
    const base = await object(
      r,
      [string(r.schema), string(r.name)],
      aclSql("pg_catalog.pg_class", "oid", "relacl", "relowner", "r"),
      "has_table_privilege",
      tablePrivileges,
    );
    const columnRows = await query(
      "SELECT attnum::text AS num, attname AS name, attacl IS NULL AS acl_default FROM pg_catalog.pg_attribute WHERE attrelid=$1::oid AND attnum>0 AND NOT attisdropped",
      [string(r.oid)],
    );
    if (typeof r.column_count !== "number" || columnRows.rows.length !== r.column_count)
      throw new Error("Incomplete privilege columns");
    const columns: PgColumnFact[] = [];
    for (const column of columnRows.rows) {
      const columnAcl = await readAcl(
        `SELECT grantor.rolname AS grantor, CASE WHEN x.grantee=0 THEN NULL ELSE COALESCE(grantee.rolname,'') END AS grantee, x.privilege_type AS privilege, x.is_grantable AS grantable FROM pg_catalog.pg_attribute a CROSS JOIN LATERAL pg_catalog.aclexplode(CASE WHEN cardinality(a.attacl)>0 THEN a.attacl END) x LEFT JOIN pg_catalog.pg_roles grantor ON grantor.oid=x.grantor LEFT JOIN pg_catalog.pg_roles grantee ON grantee.oid=x.grantee WHERE a.attrelid=$1::oid AND a.attnum=$2::smallint`,
        [string(r.oid), string(column.num)],
      );
      columns.push({
        name: string(column.name),
        aclDefault: bool(column.acl_default),
        acl: columnAcl,
        access: await readAccess(
          "has_column_privilege",
          string(r.oid),
          ["SELECT", "INSERT", "UPDATE", "REFERENCES"],
          string(column.num),
        ),
      });
    }
    const pairs = (value: unknown): [string, string][] => {
      if (!Array.isArray(value)) throw new Error("Incomplete privilege capture");
      return value.map((p: unknown) => {
        const v = strings(p);
        if (v.length !== 2) throw new Error("Incomplete privilege capture");
        return [v[0]!, v[1]!];
      });
    };
    if (new Set(columns.map((column) => column.name)).size !== columns.length)
      throw new Error("Duplicate privilege column identity");
    relations.push({
      ...base,
      extension: r.extension === null ? null : string(r.extension),
      kind: string(r.kind),
      partition: bool(r.partition),
      parents: sorted(pairs(r.parents)),
      outOfScopeChildren: sorted(pairs(r.out_of_scope_children)),
      pendingDetach: bool(r.pending_detach),
      rowSecurity: bool(r.row_security),
      forceRowSecurity: bool(r.force_row_security),
      securityInvoker: bool(r.security_invoker),
      columns: sorted(columns),
    });
  }
  const policyRows = await query(
    `SELECT p.oid::text AS oid, n.nspname AS schema, c.relname AS relation, p.polname AS name, p.polcmd AS command, p.polpermissive AS permissive, pg_catalog.pg_get_expr(p.polqual,p.polrelid,false) AS using_expr, pg_catalog.pg_get_expr(p.polwithcheck,p.polrelid,false) AS check_expr,
    COALESCE((SELECT json_agg(CASE WHEN x.role_oid=0 THEN json_build_object('kind','public') ELSE json_build_object('kind','role','name',r.rolname) END ORDER BY x.role_oid) FROM unnest(p.polroles) x(role_oid) LEFT JOIN pg_catalog.pg_roles r ON r.oid=x.role_oid),'[]'::json) AS roles
    FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid=p.polrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=ANY($1::text[]) AND c.relkind IN ('r','p')`,
    [schemaNames],
  );
  checkInventory(policyRows.rows, "policies");
  const policies: PgPolicyFact[] = policyRows.rows.map((r) => ({
    identity: [string(r.schema), string(r.relation), string(r.name)],
    command: string(r.command),
    permissive: bool(r.permissive),
    roles: sorted(
      rows(r.roles).map((p) =>
        p.kind === "public"
          ? ({ kind: "public" } as PgPrincipal)
          : ({ kind: "role", name: string(p.name) } as PgPrincipal),
      ),
    ),
    using: r.using_expr === null ? null : string(r.using_expr),
    check: r.check_expr === null ? null : string(r.check_expr),
  }));
  const routineRows = await query(
    `SELECT p.oid::text AS oid, n.nspname AS schema, p.proname AS name, r.rolname AS owner, p.proacl IS NULL AS acl_default, p.prokind AS kind,
    (SELECT e.extname FROM pg_catalog.pg_depend d JOIN pg_catalog.pg_extension e ON e.oid=d.refobjid WHERE d.classid='pg_catalog.pg_proc'::regclass AND d.objid=p.oid AND d.objsubid=0 AND d.refclassid='pg_catalog.pg_extension'::regclass AND d.deptype='e') AS extension,
    COALESCE((SELECT json_agg(pg_catalog.format('%I.%I',tn.nspname,t.typname) ORDER BY a.ordinality) FROM unnest(p.proargtypes::oid[]) WITH ORDINALITY a(type_oid,ordinality) LEFT JOIN pg_catalog.pg_type t ON t.oid=a.type_oid LEFT JOIN pg_catalog.pg_namespace tn ON tn.oid=t.typnamespace),'[]'::json) AS args,
    ARRAY(SELECT substr(x,13) FROM unnest(p.proconfig) x WHERE split_part(x,'=',1)='search_path') AS search_path
    FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace LEFT JOIN pg_catalog.pg_roles r ON r.oid=p.proowner WHERE n.nspname=ANY($1::text[]) AND p.prosecdef`,
    [schemaNames],
  );
  checkInventory(routineRows.rows, "routines");
  const routines: PgRoutineFact[] = [];
  for (const r of routineRows.rows) {
    const paths = strings(r.search_path);
    routines.push({
      ...(await object(
        r,
        [string(r.schema), string(r.name), ...strings(r.args)],
        aclSql("pg_catalog.pg_proc", "oid", "proacl", "proowner", "f"),
        "has_function_privilege",
        ["EXECUTE"],
      )),
      kind: string(r.kind),
      extension: r.extension === null ? null : string(r.extension),
      searchPath: paths.length === 0 ? null : paths,
    });
  }
  const reachable = new Set([...requestedRoles, ...routines.map((routine) => routine.owner)]);
  const targets = new Map<string, string[]>();
  for (const { member, role } of [...memberships, ...implicitMemberships]) {
    const roles = targets.get(member) ?? [];
    roles.push(role);
    targets.set(member, roles);
  }
  // Set iteration visits newly added targets, including cycles only once.
  for (const member of reachable) {
    for (const role of targets.get(member) ?? []) reachable.add(role);
  }
  if (reachable.size !== roleNames.length || roleNames.some((name) => !reachable.has(name)))
    throw new Error("Incomplete privilege role graph");
  const transactionEnd = await query(
    "SELECT pg_catalog.pg_backend_pid() AS pid, pg_catalog.transaction_timestamp()::text AS started",
  );
  if (
    transactionEnd.rows.length !== 1 ||
    transactionEnd.rows[0]!.pid !== transactionStart.rows[0]!.pid ||
    transactionEnd.rows[0]!.started !== transactionStart.rows[0]!.started
  )
    throw new Error("Capture requires one transaction and backend");
  const distinct = (identities: readonly (readonly string[])[]): void => {
    const keys = identities.map((identity) => JSON.stringify(identity));
    if (new Set(keys).size !== keys.length) throw new Error("Duplicate privilege identity");
  };
  distinct(schemas.map((x) => x.identity));
  distinct(relations.map((x) => x.identity));
  distinct(policies.map((x) => x.identity));
  distinct(routines.map((x) => x.identity));
  distinct(roleFacts.map((x) => [x.name]));
  distinct(memberships.map((x) => [x.member, x.role, x.grantor]));
  distinct(roleChecks.map((x) => [x.subject, x.target]));
  return {
    version: 1,
    serverMajor: 18,
    scope: { schemas: schemaNames, roles: requestedRoles, runtimeRole, workerRole },
    database,
    schemas: sorted(schemas),
    roles: sorted(roleFacts),
    memberships: sorted(memberships),
    implicitMemberships: sorted(implicitMemberships),
    roleChecks: sorted(roleChecks),
    relations: sorted(relations),
    policies: sorted(policies),
    routines: sorted(routines),
  };
}

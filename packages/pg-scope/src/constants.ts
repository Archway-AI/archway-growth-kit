export const PG_SCOPE_CONTRACT_VERSION = "archway.pg-scope.v1" as const;

export const ARCHWAY_ORG_GUC = "app.org_id" as const;
export const ARCHWAY_WORKSPACE_GUC = "app.workspace_id" as const;
export const ARCHWAY_USER_GUC = "app.user_id" as const;
export const ARCHWAY_SYSTEM_SCOPE_GUC = "app.system_scope" as const;
export const ARCHWAY_SYSTEM_SCOPE_ENABLED_VALUE = "1" as const;

export const ARCHWAY_CANONICAL_GUCS = Object.freeze({
  orgId: ARCHWAY_ORG_GUC,
  workspaceId: ARCHWAY_WORKSPACE_GUC,
  userId: ARCHWAY_USER_GUC,
  systemScope: ARCHWAY_SYSTEM_SCOPE_GUC,
});

export const DEFAULT_ORG_HELPER_NAME = "archway_org_id" as const;
export const DEFAULT_WORKSPACE_HELPER_NAME = "archway_workspace_id" as const;
export const DEFAULT_SYSTEM_SCOPE_HELPER_NAME = "archway_is_system_scope" as const;

export const DEFAULT_ROLE_NAMES = Object.freeze({
  app: "archway_app",
  worker: "archway_worker",
  migrator: "archway_migrator",
  backup: "archway_backup",
});

export const PG_ERROR_CODES = Object.freeze({
  INVALID_TEXT_REPRESENTATION: "22P02",
  INVALID_PARAMETER_VALUE: "22023",
  INSUFFICIENT_PRIVILEGE: "42501",
  CHECK_VIOLATION: "23514",
  READ_ONLY_SQL_TRANSACTION: "25006",
  UNDEFINED_OBJECT: "42704",
});

export const PG18_MIN_SERVER_VERSION_NUM = 180000 as const;

export type ScopeIdKind = "uuid" | "text";

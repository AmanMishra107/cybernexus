// Centralized Role-Based Access Control (RBAC) for CyberNexus v3.0.0
// Supports the 5 enterprise roles plus backward-compatible v2.0 role aliases.

export const ROLE_HIERARCHY = {
  platform_admin: 100,
  owner: 90,
  org_admin: 85,
  admin: 80,
  security_analyst: 60,
  incident_responder: 55,
  analyst: 50,
  viewer: 10,
  disabled: 0,
};

export const ROLE_LABELS = {
  platform_admin: "Platform Administrator",
  owner: "Organization Administrator (Owner)",
  org_admin: "Organization Administrator",
  admin: "Organization Administrator",
  security_analyst: "Security Analyst",
  incident_responder: "Incident Responder",
  analyst: "Security Analyst",
  viewer: "Viewer",
  disabled: "Disabled",
};

const VIEWER_PERMS = [
  "scans:read",
  "scans:export",
  "incidents:read",
  "intel:read",
  "notifications:read",
  "profile:manage",
];

const RESPONDER_PERMS = [
  ...VIEWER_PERMS,
  "incidents:create",
  "incidents:update",
  "incidents:resolve",
  "incidents:comment",
  "ai:use",
];

const ANALYST_PERMS = [
  ...RESPONDER_PERMS,
  "scans:write",
  "providers:lookup",
  "intel:sync",
  "assets:manage",
];

const ADMIN_PERMS = [
  ...ANALYST_PERMS,
  "collectors:manage",
  "members:read",
  "members:invite",
  "members:manage",
  "audit:read",
  "admin:access",
  "settings:manage",
  "reports:manage",
];

const PLATFORM_PERMS = [
  ...ADMIN_PERMS,
  "orgs:manage",
  "platform:manage",
];

export const ROLE_PERMISSIONS = {
  viewer: new Set(VIEWER_PERMS),
  incident_responder: new Set(RESPONDER_PERMS),
  analyst: new Set(ANALYST_PERMS),
  security_analyst: new Set(ANALYST_PERMS),
  admin: new Set(ADMIN_PERMS),
  org_admin: new Set(ADMIN_PERMS),
  owner: new Set(PLATFORM_PERMS),
  platform_admin: new Set(PLATFORM_PERMS),
  disabled: new Set(),
};

export const ASSIGNABLE_ROLES = [
  "platform_admin",
  "org_admin",
  "security_analyst",
  "incident_responder",
  "viewer",
  "admin",
  "analyst",
  "disabled",
];

export function hasPermission(role, permission) {
  if (!role || role === "disabled") return false;
  return ROLE_PERMISSIONS[role]?.has(permission) ?? false;
}

export function listPermissions(role) {
  return [...(ROLE_PERMISSIONS[role] || [])];
}

export function isAdminRole(role) {
  return ["platform_admin", "owner", "org_admin", "admin"].includes(role);
}

export function isOwnerOrPlatform(role) {
  return ["platform_admin", "owner"].includes(role);
}

export function isWriteRole(role) {
  return !["viewer", "disabled"].includes(role) && Boolean(ROLE_PERMISSIONS[role]);
}

export function canAssignRole(actorRole, targetRole) {
  if (actorRole === "platform_admin") return true;
  if (actorRole === "owner") return targetRole !== "platform_admin";
  if (actorRole === "org_admin" || actorRole === "admin") {
    return ["security_analyst", "incident_responder", "analyst", "viewer"].includes(targetRole);
  }
  return false;
}

export function canonicalRole(role) {
  if (role === "owner") return "org_admin";
  if (role === "admin") return "org_admin";
  if (role === "analyst") return "security_analyst";
  return role;
}

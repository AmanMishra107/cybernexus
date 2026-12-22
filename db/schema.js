import {
  sqliteTable as table,
  text,
  integer,
  real,
  index,
  primaryKey,
} from "drizzle-orm/sqlite-core";

const key = () => text("id").primaryKey();
const required = (name) => text(name).notNull();
const number = (name) => integer(name).notNull();

// ---- Core Organizations & RBAC ----
export const organizations = table("organizations", {
  id: key(),
  name: required("name"),
  slug: required("slug").unique(),
  plan: required("plan"),
  settingsJson: text("settings_json"),
  created: number("created"),
  updated: number("updated"),
});

export const roles = table("roles", {
  id: key(),
  name: required("name"),
  description: text("description"),
  level: number("level"),
  isSystem: number("is_system"),
});

export const permissions = table("permissions", {
  id: key(),
  name: required("name"),
  description: text("description"),
  category: required("category"),
});

export const rolePermissions = table(
  "role_permissions",
  {
    roleId: required("role_id"),
    permissionId: required("permission_id"),
  },
  (t) => [primaryKey({ columns: [t.roleId, t.permissionId] })],
);

// ---- Existing core tables (backward-compatible + v3 columns) ----
export const members = table(
  "members",
  {
    id: key(),
    email: required("email").unique(),
    role: required("role"),
    password: text("password"),
    subject: text("subject").unique(),
    invite: text("invite").unique(),
    expires: number("expires"),
    created: number("created"),
    orgId: text("org_id"),
    displayName: text("display_name"),
    emailVerified: integer("email_verified"),
    mfaEnabled: integer("mfa_enabled"),
    mfaSecret: text("mfa_secret"),
    failedAttempts: integer("failed_attempts"),
    lockedUntil: integer("locked_until"),
    deactivatedAt: integer("deactivated_at"),
    lastLogin: integer("last_login"),
    updated: integer("updated"),
  },
  (t) => [index("members_org_idx").on(t.orgId)],
);

export const profiles = table("profiles", {
  memberId: text("member_id").primaryKey(),
  displayName: text("display_name"),
  title: text("title"),
  phone: text("phone"),
  timezone: text("timezone"),
  avatarUrl: text("avatar_url"),
  bio: text("bio"),
  notificationPrefs: text("notification_prefs"),
  updated: number("updated"),
});

export const organizationMemberships = table(
  "organization_memberships",
  {
    id: key(),
    orgId: required("org_id"),
    memberId: required("member_id"),
    role: required("role"),
    status: required("status"),
    invitedBy: text("invited_by"),
    joinedAt: number("joined_at"),
  },
  (t) => [index("org_member_org_idx").on(t.orgId)],
);

export const sessions = table(
  "sessions",
  {
    id: key(),
    member: required("member"),
    expires: number("expires"),
    orgId: text("org_id"),
    userAgent: text("user_agent"),
    ipHash: text("ip_hash"),
    deviceLabel: text("device_label"),
    rememberMe: integer("remember_me"),
    lastSeen: integer("last_seen"),
    created: integer("created"),
  },
  (t) => [index("sessions_member_idx").on(t.member)],
);

export const invitations = table(
  "invitations",
  {
    id: key(),
    orgId: required("org_id"),
    email: required("email"),
    role: required("role"),
    tokenDigest: required("token_digest").unique(),
    invitedBy: required("invited_by"),
    expires: number("expires"),
    acceptedAt: integer("accepted_at"),
    revokedAt: integer("revoked_at"),
    created: number("created"),
  },
  (t) => [index("invitations_org_idx").on(t.orgId)],
);

export const loginHistory = table(
  "login_history",
  {
    id: key(),
    memberId: text("member_id"),
    orgId: text("org_id"),
    email: required("email"),
    event: required("event"),
    success: number("success"),
    ipHash: text("ip_hash"),
    userAgent: text("user_agent"),
    detail: text("detail"),
    created: number("created"),
  },
  (t) => [
    index("login_history_member_idx").on(t.memberId),
    index("login_history_time_idx").on(t.created),
  ],
);

export const passwordResets = table("password_resets", {
  id: key(),
  memberId: required("member_id"),
  tokenDigest: required("token_digest").unique(),
  expires: number("expires"),
  usedAt: integer("used_at"),
  created: number("created"),
});

export const emailVerifications = table("email_verifications", {
  id: key(),
  memberId: required("member_id"),
  email: required("email"),
  tokenDigest: required("token_digest").unique(),
  expires: number("expires"),
  usedAt: integer("used_at"),
  created: number("created"),
});

export const mfaRecoveryCodes = table(
  "mfa_recovery_codes",
  {
    id: key(),
    memberId: required("member_id"),
    codeDigest: required("code_digest"),
    usedAt: integer("used_at"),
    created: number("created"),
  },
  (t) => [index("mfa_recovery_member_idx").on(t.memberId)],
);

// ---- Scans & Domain-Specific Tables ----
export const scans = table(
  "scans",
  {
    id: key(),
    actor: required("actor"),
    created: number("created"),
    score: number("score"),
    payload: required("payload"),
    orgId: text("org_id"),
    type: text("type"),
    target: text("target"),
    severity: text("severity"),
    region: text("region"),
    sha256: text("sha256"),
    isExample: integer("is_example"),
    sourceId: text("source_id"),
  },
  (t) => [
    index("scan_time").on(t.created),
    index("scan_org_time").on(t.orgId, t.created),
    index("scan_type_idx").on(t.type),
    index("scan_sha_idx").on(t.sha256),
  ],
);

export const urlScans = table("url_scans", {
  scanId: text("scan_id").primaryKey(),
  orgId: text("org_id"),
  host: required("host"),
  protocol: text("protocol"),
  urlLength: integer("url_length"),
  mlFlagged: integer("ml_flagged"),
  mlScore: real("ml_score"),
  modelVersion: text("model_version"),
  created: number("created"),
});

export const emailScans = table("email_scans", {
  scanId: text("scan_id").primaryKey(),
  orgId: text("org_id"),
  senderDomain: text("sender_domain"),
  replyToDomain: text("reply_to_domain"),
  returnPathDomain: text("return_path_domain"),
  spfStatus: text("spf_status"),
  dkimStatus: text("dkim_status"),
  dmarcStatus: text("dmarc_status"),
  linksCount: integer("links_count"),
  attachmentsCount: integer("attachments_count"),
  created: number("created"),
});

export const fileScans = table("file_scans", {
  scanId: text("scan_id").primaryKey(),
  orgId: text("org_id"),
  fileName: required("file_name"),
  sha256: required("sha256"),
  mimeType: text("mime_type"),
  signature: text("signature"),
  sizeBytes: integer("size_bytes"),
  entropy: real("entropy"),
  clamavStatus: text("clamav_status"),
  created: number("created"),
});

export const logAnalysis = table("log_analysis", {
  scanId: text("scan_id").primaryKey(),
  orgId: text("org_id"),
  sourceName: text("source_name"),
  format: text("format"),
  linesCount: integer("lines_count"),
  failuresCount: integer("failures_count"),
  peakPerIp: integer("peak_per_ip"),
  privilegeEvents: integer("privilege_events"),
  deniedEvents: integer("denied_events"),
  created: number("created"),
});

export const extensionAnalysis = table("extension_analysis", {
  scanId: text("scan_id").primaryKey(),
  orgId: text("org_id"),
  extensionName: required("extension_name"),
  manifestVersion: integer("manifest_version"),
  version: text("version"),
  permissionsCount: integer("permissions_count"),
  broadAccess: integer("broad_access"),
  created: number("created"),
});

export const evidenceChain = table(
  "evidence_chain",
  {
    id: key(),
    orgId: text("org_id"),
    scanId: text("scan_id"),
    sha256: required("sha256"),
    fileName: text("file_name"),
    mimeType: text("mime_type"),
    sizeBytes: integer("size_bytes"),
    action: required("action"),
    actor: required("actor"),
    notes: text("notes"),
    created: number("created"),
  },
  (t) => [index("evidence_sha_idx").on(t.sha256)],
);

// ---- Incidents & Collaboration ----
export const cases = table(
  "incidents",
  {
    id: key(),
    scan: required("scan").unique(),
    title: required("title"),
    status: required("status"),
    severity: required("severity"),
    assignee: required("assignee"),
    created: number("created"),
    updated: number("updated"),
    due: number("due"),
    version: required("version"),
    orgId: text("org_id"),
    priority: text("priority"),
    description: text("description"),
    acknowledgedAt: integer("acknowledged_at"),
    respondedAt: integer("responded_at"),
    resolvedAt: integer("resolved_at"),
    escalated: integer("escalated"),
    reopenCount: integer("reopen_count"),
    resolutionNote: text("resolution_note"),
  },
  (t) => [
    index("case_time").on(t.updated),
    index("case_org_status").on(t.orgId, t.status),
  ],
);

export const incidentComments = table(
  "incident_comments",
  {
    id: key(),
    orgId: text("org_id"),
    incidentId: required("incident_id"),
    authorId: text("author_id"),
    authorEmail: required("author_email"),
    body: required("body"),
    isInternal: integer("is_internal"),
    created: number("created"),
  },
  (t) => [index("comments_incident_idx").on(t.incidentId)],
);

// ---- Audit, Notifications, Alerts, Reports ----
export const audit = table(
  "audit",
  {
    id: key(),
    actor: required("actor"),
    action: required("action"),
    object: required("object_id"),
    note: required("note"),
    created: number("created"),
    orgId: text("org_id"),
    ipHash: text("ip_hash"),
    metadataJson: text("metadata_json"),
  },
  (t) => [
    index("audit_time").on(t.created),
    index("audit_object").on(t.object),
    index("audit_org_time").on(t.orgId, t.created),
  ],
);

export const notifications = table(
  "notifications",
  {
    id: key(),
    orgId: text("org_id"),
    memberId: text("member_id"),
    severity: required("severity"),
    category: required("category"),
    title: required("title"),
    body: required("body"),
    linkType: text("link_type"),
    linkId: text("link_id"),
    readAt: integer("read_at"),
    created: number("created"),
  },
  (t) => [index("notif_org_time").on(t.orgId, t.created)],
);

export const securityAlerts = table(
  "security_alerts",
  {
    id: key(),
    orgId: text("org_id"),
    scanId: text("scan_id"),
    incidentId: text("incident_id"),
    severity: required("severity"),
    status: required("status"),
    ruleName: required("rule_name"),
    summary: required("summary"),
    acknowledgedBy: text("acknowledged_by"),
    acknowledgedAt: integer("acknowledged_at"),
    created: number("created"),
  },
  (t) => [index("alert_org_status").on(t.orgId, t.status)],
);

export const reports = table(
  "reports",
  {
    id: key(),
    orgId: text("org_id"),
    reportId: required("report_id").unique(),
    title: required("title"),
    reportType: required("report_type"),
    format: required("format"),
    filtersJson: text("filters_json"),
    recordCount: number("record_count"),
    createdBy: required("created_by"),
    confidentiality: required("confidentiality"),
    created: number("created"),
  },
  (t) => [index("reports_org_time").on(t.orgId, t.created)],
);

// ---- Collectors & Delivery ----
export const sources = table("sources", {
  id: key(),
  name: required("name"),
  digest: required("digest").unique(),
  seen: number("seen"),
  expires: number("expires"),
  enabled: number("enabled"),
  orgId: text("org_id"),
  region: text("region"),
  sourceType: text("source_type"),
  lastError: text("last_error"),
  eventCount: integer("event_count"),
  created: integer("created"),
  rotatedAt: integer("rotated_at"),
});

export const delivery = table("delivery", {
  id: key(),
  state: required("state"),
  attempts: number("attempts"),
  retry: number("retry"),
  orgId: text("org_id"),
  channel: text("channel"),
  recipient: text("recipient"),
  subject: text("subject"),
  eventType: text("event_type"),
  lastError: text("last_error"),
  created: integer("created"),
});

// ---- Telemetry, Settings, Threat Intel, Assets, AI ----
export const apiUsage = table(
  "api_usage",
  {
    id: key(),
    orgId: text("org_id"),
    memberId: text("member_id"),
    provider: required("provider"),
    endpoint: required("endpoint"),
    tokensIn: integer("tokens_in"),
    tokensOut: integer("tokens_out"),
    costUsdMicros: integer("cost_usd_micros"),
    statusCode: integer("status_code"),
    latencyMs: integer("latency_ms"),
    cached: integer("cached"),
    created: number("created"),
  },
  (t) => [index("api_usage_time").on(t.orgId, t.created)],
);

export const systemSettings = table(
  "system_settings",
  {
    orgId: required("org_id"),
    key: required("key"),
    valueJson: required("value_json"),
    updatedBy: text("updated_by"),
    updated: number("updated"),
  },
  (t) => [primaryKey({ columns: [t.orgId, t.key] })],
);

export const threatIntelligence = table(
  "threat_intelligence",
  {
    id: key(),
    source: required("source"),
    externalId: required("external_id").unique(),
    title: required("title"),
    vendor: text("vendor"),
    product: text("product"),
    severity: text("severity"),
    cvssScore: real("cvss_score"),
    description: text("description"),
    action: text("action"),
    publishedAt: text("published_at"),
    dueDate: text("due_date"),
    url: text("url"),
    rawJson: text("raw_json"),
    syncedAt: number("synced_at"),
  },
  (t) => [index("ti_source_idx").on(t.source)],
);

export const assetInventory = table(
  "asset_inventory",
  {
    id: key(),
    orgId: required("org_id"),
    name: required("name"),
    vendor: required("vendor"),
    product: required("product"),
    version: text("version"),
    category: text("category"),
    criticality: required("criticality"),
    owner: text("owner"),
    notes: text("notes"),
    created: number("created"),
    updated: number("updated"),
  },
  (t) => [index("assets_org_idx").on(t.orgId)],
);

export const watchlists = table(
  "watchlists",
  {
    id: key(),
    orgId: required("org_id"),
    memberId: required("member_id"),
    cveId: required("cve_id"),
    notes: text("notes"),
    status: required("status"),
    created: number("created"),
  },
  (t) => [index("watchlist_org_idx").on(t.orgId)],
);

export const reputationCache = table("reputation_cache", {
  cacheKey: text("cache_key").primaryKey(),
  provider: required("provider"),
  indicatorType: required("indicator_type"),
  resultJson: required("result_json"),
  expires: number("expires"),
  created: number("created"),
});

export const aiConversations = table(
  "ai_conversations",
  {
    id: key(),
    orgId: required("org_id"),
    memberId: required("member_id"),
    title: required("title"),
    scanId: text("scan_id"),
    model: text("model"),
    created: number("created"),
    updated: number("updated"),
  },
  (t) => [index("ai_conv_member_idx").on(t.memberId, t.updated)],
);

export const aiMessages = table(
  "ai_messages",
  {
    id: key(),
    conversationId: required("conversation_id"),
    role: required("role"),
    content: required("content"),
    provider: text("provider"),
    model: text("model"),
    tokensIn: integer("tokens_in"),
    tokensOut: integer("tokens_out"),
    created: number("created"),
  },
  (t) => [index("ai_msg_conv_idx").on(t.conversationId, t.created)],
);

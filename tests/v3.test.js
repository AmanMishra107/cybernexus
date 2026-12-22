import test from "node:test";
import assert from "node:assert/strict";
import { openTestDb } from "./helpers/db.js";
import { migrate, DEFAULT_ORG_ID } from "../server/store.js";
import { api, digest, uid, secret } from "../server/core.js";
import { identity } from "../server/identity.js";
import { hasPermission, canAssignRole } from "../server/permissions.js";
import {
  generateTotpSecret,
  generateTotpCode,
  verifyTotpCode,
  generateRecoveryCodes,
} from "../server/totp.js";
import { csvSafe, exportCsv, exportJson } from "../src/report.js";
import { analyze, sample } from "../src/analyze.js";

const origin = "http://127.0.0.1:8000";

async function boot(extraEnv = {}) {
  const db = await openTestDb();
  await migrate(db);
  const ownerId = uid();
  const code = secret();
  await db.batch([
    [
      "INSERT INTO members(id,role,email,invite,expires,created,org_id,failed_attempts,email_verified,mfa_enabled) VALUES(?,?,?,?,?,?,?,0,1,0)",
      ownerId, "owner", "owner@acme.test", await digest(code), Date.now() + 86400000, Date.now(), DEFAULT_ORG_ID,
    ],
  ]);
  const env = { self: true, identity: identity(origin, false), origin, mail: false, ...extraEnv };
  const call = (path, data, cookie = "", method = data !== undefined ? "POST" : "GET", headers = {}) =>
    api(
      new Request(origin + "/api/" + path, {
        method,
        headers: {
          "content-type": "application/json",
          "x-cybernexus": "1",
          cookie,
          origin,
          ...headers,
        },
        body: data !== undefined && method !== "GET" ? JSON.stringify(data) : undefined,
      }),
      db,
      env,
    );
  const pw = secret();
  const reg = await call("register", { email: "owner@acme.test", code, password: pw });
  assert.equal(reg.status, 200);
  const cookie = reg.headers.get("set-cookie").split(";")[0];
  return { db, call, cookie, ownerId, pw, env };
}

test("5-role RBAC permission matrix", () => {
  assert.equal(hasPermission("platform_admin", "orgs:manage"), true);
  assert.equal(hasPermission("org_admin", "admin:access"), true);
  assert.equal(hasPermission("org_admin", "orgs:manage"), false);
  assert.equal(hasPermission("security_analyst", "scans:write"), true);
  assert.equal(hasPermission("security_analyst", "members:invite"), false);
  assert.equal(hasPermission("incident_responder", "incidents:resolve"), true);
  assert.equal(hasPermission("incident_responder", "scans:write"), false);
  assert.equal(hasPermission("viewer", "scans:read"), true);
  assert.equal(hasPermission("viewer", "scans:write"), false);
  assert.equal(canAssignRole("org_admin", "security_analyst"), true);
  assert.equal(canAssignRole("org_admin", "platform_admin"), false);
});

test("TOTP MFA secret, code verification, and recovery codes", () => {
  const sec = generateTotpSecret();
  const now = 1700000000000;
  const code = generateTotpCode(sec, now);
  assert.match(code, /^\d{6}$/);
  assert.equal(verifyTotpCode(sec, code, 1, now), true);
  assert.equal(verifyTotpCode(sec, "000000", 0, now), code === "000000");
  const recovery = generateRecoveryCodes(8);
  assert.equal(recovery.length, 8);
  assert.match(recovery[0], /^[A-F0-9]{5}-[A-F0-9]{5}$/);
});

test("health endpoints return ok and database latency", async () => {
  const { call } = await boot();
  const live = await (await call("health/live")).json();
  assert.equal(live.status, "ok");
  assert.equal(live.version, "3.0.0");
  const ready = await (await call("health/ready")).json();
  assert.equal(ready.status, "ok");
  assert.equal(ready.database.ok, true);
});

test("end-to-end MFA enrollment, login challenge, recovery code, and disable", async () => {
  const { call, cookie, pw } = await boot();
  const setupRes = await (await call("auth/mfa/setup", {}, cookie)).json();
  assert.ok(setupRes.secret);
  assert.ok(setupRes.qrDataUrl.startsWith("data:image/png;base64,"));

  const validCode = generateTotpCode(setupRes.secret);
  const enabled = await (await call("auth/mfa/enable", { code: validCode }, cookie)).json();
  assert.equal(enabled.ok, true);
  assert.equal(enabled.recoveryCodes.length, 8);

  // Login without MFA returns mfaRequired: true
  const challenge = await (await call("login", { email: "owner@acme.test", password: pw })).json();
  assert.equal(challenge.mfaRequired, true);

  // Login with invalid MFA fails
  assert.equal((await call("login", { email: "owner@acme.test", password: pw, totp: "123456" })).status, 401);

  // Login with one-time recovery code succeeds once
  const rc = enabled.recoveryCodes[0];
  assert.equal((await call("login", { email: "owner@acme.test", password: pw, totp: rc })).status, 200);
  assert.equal((await call("login", { email: "owner@acme.test", password: pw, totp: rc })).status, 401);

  // Disable MFA with password
  assert.equal((await call("auth/mfa/disable", { password: pw }, cookie)).status, 200);
});

test("organization tenant isolation prevents cross-tenant data access", async () => {
  const { db, call, cookie } = await boot();
  // Create a scan in Org A (default org)
  const scanA = await analyze("log", sample.log);
  assert.equal((await call("scan", scanA, cookie)).status, 200);

  // Insert Org B & a scan belonging to Org B directly
  const orgB = uid();
  const scanB = await analyze("url", sample.url);
  await db.batch([
    ["INSERT INTO organizations(id,name,slug,plan,created,updated) VALUES(?,?,?,?,?,?)", orgB, "Beta Corp", "beta", "standard", Date.now(), Date.now()],
    ["INSERT INTO scans(id,actor,created,score,payload,org_id,type,target,severity) VALUES(?,?,?,?,?,?,?,?,?)", scanB.id, "other@beta.test", Date.now(), scanB.score, JSON.stringify(scanB), orgB, scanB.type, scanB.target, "Medium"],
  ]);

  const stateA = await (await call("state", undefined, cookie)).json();
  assert.ok(stateA.records.some((r) => r.id === scanA.id));
  assert.equal(stateA.records.some((r) => r.id === scanB.id), false);

  const dashA = await (await call("dashboard?range=7d", undefined, cookie)).json();
  assert.equal(dashA.totals.totalScans, 1);
  assert.equal(dashA.completeDataset, true);
});

test("incident lifecycle, comments, reopen, notifications, and dashboard metrics", async () => {
  const { call, cookie, ownerId } = await boot();
  const r = await analyze("log", sample.log);
  assert.equal((await call("scan", r, cookie)).status, 200);

  const state = await (await call("state", undefined, cookie)).json();
  const inc = state.cases[0];
  assert.ok(inc);

  // Add comment
  assert.equal((await call(`case/${inc.id}/comments`, { body: "Confirmed 7 failed SSH attempts." }, cookie)).status, 201);
  const detail = await (await call(`case/${inc.id}`, undefined, cookie)).json();
  assert.equal(detail.comments.length, 1);

  // Resolve then reopen
  assert.equal((await call("update", { id: inc.id, version: inc.version, assignee: ownerId, status: "Resolved", priority: "High", escalated: true, note: "Password rotated" }, cookie)).status, 200);
  const afterResolve = (await (await call(`case/${inc.id}`, undefined, cookie)).json()).incident;
  assert.equal(afterResolve.status, "Resolved");
  assert.ok(afterResolve.resolved_at);

  assert.equal((await call("update", { id: inc.id, version: afterResolve.version, assignee: ownerId, status: "Investigating", note: "New related alert" }, cookie)).status, 200);
  const afterReopen = (await (await call(`case/${inc.id}`, undefined, cookie)).json()).incident;
  assert.equal(afterReopen.reopen_count, 1);

  // Notifications exist and can be marked read
  const notifs = await (await call("notifications", undefined, cookie)).json();
  assert.ok(notifs.unreadCount >= 1);
  assert.equal((await call("notifications/read", { all: true }, cookie)).status, 200);
  assert.equal((await (await call("notifications", undefined, cookie)).json()).unreadCount, 0);
});

test("threat intel asset inventory matching, watchlist, and AI conversation CRUD", async () => {
  const { call, cookie } = await boot();
  assert.equal((await call("assets", { name: "Billing Service", vendor: "Apache", product: "Log4j", version: "2.14", criticality: "Critical" }, cookie)).status, 201);
  const intel = await (await call("intel", undefined, cookie)).json();
  assert.ok(intel.items.length >= 4);
  assert.ok(intel.assetMatches.some((m) => m.cveId === "CVE-2021-44228"));

  const watch = await (await call("watchlist", { cveId: "CVE-2021-44228" }, cookie)).json();
  assert.equal(watch.ok, true);

  const conv = await (await call("ai/conversations", { title: "Incident review" }, cookie)).json();
  assert.ok(conv.id);
  assert.equal((await call(`ai/conversations/${conv.id}`, { title: "Renamed review" }, cookie, "PUT")).status, 200);
  assert.equal((await call(`ai/conversations/${conv.id}`, undefined, cookie, "DELETE")).status, 200);
});

test("collector token rotation and extended telemetry ingestion", async () => {
  const { call, cookie } = await boot();
  const created = await (await call("source", { name: "linux-auth-01", region: "Mumbai" }, cookie)).json();
  assert.ok(created.token);
  const rotated = await (await call("source/rotate", { id: created.id }, cookie)).json();
  assert.notEqual(rotated.token, created.token);

  // Old token fails immediately
  const body = { id: uid(), failures: 3, peak: 2, success: false, denied: 0, privilegeChanges: 2, accountCreations: 1 };
  assert.equal((await call("ingest", body, "", "POST", { authorization: "Bearer " + created.token })).status, 403);
  // New token succeeds
  assert.equal((await call("ingest", body, "", "POST", { authorization: "Bearer " + rotated.token })).status, 200);
});

test("admin overview, settings persistence, retention cleanup, and CSV formula safety", async () => {
  const { call, cookie } = await boot();
  assert.equal((await call("admin/settings", { alert_threshold: 65, retention_days: 60 }, cookie)).status, 200);
  const overview = await (await call("admin/overview", undefined, cookie)).json();
  assert.equal(overview.version, "3.0.0");
  assert.equal(overview.settings.alert_threshold, 65);
  assert.equal((await call("admin/retention", { days: 60 }, cookie)).status, 200);

  // CSV formula neutralization
  assert.equal(csvSafe("=cmd|' /C calc'!A0"), `"'=cmd|' /C calc'!A0"`);
  const csv = exportCsv([{ id: "1", target: "=HYPERLINK()", type: "url", score: 80, time: Date.now(), findings: [] }]);
  assert.match(csv, /"'=HYPERLINK\(\)"/);
  const js = JSON.parse(exportJson([{ id: "1", target: "a.test", type: "url", score: 10, time: Date.now() }]));
  assert.equal(js.recordCount, 1);
});

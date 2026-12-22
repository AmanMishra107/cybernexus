import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const base = fileURLToPath(new URL("../", import.meta.url));
export const DEFAULT_ORG_ID = "00000000-0000-4000-8000-000000000000";

export function loadEnv() {
  const envPath = path.join(base, ".env");
  if (!fs.existsSync(envPath)) return;
  const content = fs.readFileSync(envPath, "utf8");
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const k = line.slice(0, eq).trim();
    let v = line.slice(eq + 1).trim();
    if (
      (v.startsWith('"') && v.endsWith('"')) ||
      (v.startsWith("'") && v.endsWith("'"))
    ) {
      v = v.slice(1, -1);
    }
    if (process.env[k] === undefined) process.env[k] = v;
  }
}

export function sqlite(conn) {
  conn.exec("PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;");
  return {
    dialect: "sqlite",
    pg: false,
    one: async (sql, ...p) => conn.prepare(sql).get(...p),
    all: async (sql, ...p) => conn.prepare(sql).all(...p),
    exec: async (sql) => conn.exec(sql),
    batch: async (list) => {
      conn.exec("BEGIN IMMEDIATE");
      try {
        const result = list.map(
          ([sql, ...p]) => conn.prepare(sql).run(...p).changes,
        );
        conn.exec("COMMIT");
        return result;
      } catch (e) {
        conn.exec("ROLLBACK");
        throw e;
      }
    },
    withTenant: async (orgId, fn) => fn({
      dialect: "sqlite",
      pg: false,
      one: async (sql, ...p) => conn.prepare(sql).get(...p),
      all: async (sql, ...p) => conn.prepare(sql).all(...p),
      batch: async (list) => {
        conn.exec("BEGIN IMMEDIATE");
        try {
          const result = list.map(
            ([sql, ...p]) => conn.prepare(sql).run(...p).changes,
          );
          conn.exec("COMMIT");
          return result;
        } catch (e) {
          conn.exec("ROLLBACK");
          throw e;
        }
      },
    }),
    health: async () => {
      const start = Date.now();
      conn.prepare("SELECT 1").get();
      return { ok: true, engine: "sqlite", latencyMs: Date.now() - start };
    },
    close: () => conn.close(),
  };
}

function bindPg(sql) {
  let n = 0;
  return sql.replace(/\?/g, () => "$" + ++n);
}

export function postgres(pool, engine = "postgresql") {
  const all = async (sql, ...p) => (await pool.query(bindPg(sql), p)).rows;
  return {
    dialect: "postgresql",
    pg: true,
    engine,
    all,
    one: async (...args) => (await all(...args))[0],
    exec: async (sql) => pool.query(sql),
    batch: async (list) => {
      const conn = await pool.connect();
      try {
        await conn.query("BEGIN");
        const results = [];
        for (const [sql, ...p] of list) {
          const res = await conn.query(bindPg(sql), p);
          results.push(res.rowCount ?? res.affectedRows ?? 0);
        }
        await conn.query("COMMIT");
        return results;
      } catch (e) {
        await conn.query("ROLLBACK");
        throw e;
      } finally {
        conn.release();
      }
    },
    withTenant: async (orgId, fn) => {
      const conn = await pool.connect();
      try {
        await conn.query("BEGIN");
        if (orgId) {
          await conn.query("SELECT set_config('app.current_org_id', $1, true)", [orgId]);
        }
        const scoped = {
          dialect: "postgresql",
          pg: true,
          all: async (sql, ...p) => (await conn.query(bindPg(sql), p)).rows,
          one: async (sql, ...p) => (await conn.query(bindPg(sql), p)).rows[0],
          batch: async (list) => {
            const results = [];
            for (const [sql, ...p] of list) {
              const res = await conn.query(bindPg(sql), p);
              results.push(res.rowCount ?? res.affectedRows ?? 0);
            }
            return results;
          },
        };
        const out = await fn(scoped);
        await conn.query("COMMIT");
        return out;
      } catch (e) {
        await conn.query("ROLLBACK");
        throw e;
      } finally {
        conn.release();
      }
    },
    health: async () => {
      const start = Date.now();
      await pool.query("SELECT 1");
      return {
        ok: true,
        engine,
        latencyMs: Date.now() - start,
        poolTotal: pool.totalCount ?? null,
        poolIdle: pool.idleCount ?? null,
      };
    },
    close: () => pool.end(),
  };
}

export async function pgliteAdapter(dataDir) {
  const { PGlite } = await import("@electric-sql/pglite");
  const conn = dataDir ? new PGlite(dataDir) : new PGlite();
  await conn.exec("CREATE SCHEMA IF NOT EXISTS cn_private; SET search_path TO cn_private;");
  let queue = Promise.resolve();
  const serialize = (fn) => {
    const next = queue.then(fn, fn);
    queue = next.catch(() => {});
    return next;
  };
  const client = {
    query: (sql, params) =>
      conn.query(sql, params).then((r) => ({
        ...r,
        rowCount: r.affectedRows ?? r.rows?.length ?? 0,
      })),
    release() {},
  };
  const pool = {
    query: (sql, params) => serialize(() => client.query(sql, params)),
    connect: async () => client,
    end: () => conn.close(),
  };
  return postgres(pool, "pglite");
}

export async function connect() {
  loadEnv();
  if (process.env.DATABASE_URL) {
    const { default: pg } = await import("pg");
    pg.types.setTypeParser(20, Number);
    const url = new URL(process.env.DATABASE_URL);
    if (url.search && !process.env.PG_ALLOW_QUERY_PARAMS) {
      throw Error(
        "Set PostgreSQL TLS using PG_CA_FILE. Remove query parameters from DATABASE_URL.",
      );
    }
    const maxPool = Math.min(32, Math.max(2, Number(process.env.PG_POOL_MAX || 10)));
    const pool = new pg.Pool({
      connectionString: url.href,
      max: maxPool,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 10000,
      options: process.env.PG_SEARCH_PATH
        ? `-c search_path=${process.env.PG_SEARCH_PATH}`
        : "-c search_path=cn_private",
      ssl:
        process.env.PG_SSL === "disable"
          ? false
          : {
              rejectUnauthorized: process.env.PG_SSL_REJECT_UNAUTHORIZED !== "false",
              ...(process.env.PG_CA_FILE
                ? { ca: fs.readFileSync(process.env.PG_CA_FILE, "utf8") }
                : {}),
            },
    });
    return postgres(pool, "supabase-postgresql");
  }
  try {
    const { DatabaseSync } = await import("node:sqlite");
    fs.mkdirSync(path.join(base, "var"), { recursive: true, mode: 0o700 });
    return sqlite(new DatabaseSync(path.join(base, "var", "nexus.sqlite")));
  } catch (err) {
    if (err?.code === "ERR_UNKNOWN_BUILTIN_MODULE" || err?.code === "ERR_MODULE_NOT_FOUND") {
      const dir = path.join(base, "var", "pglite");
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      return pgliteAdapter(dir);
    }
    throw err;
  }
}

function translateToPg(sql) {
  return sql
    .replaceAll(String.fromCharCode(96), '"')
    .replace(/\binteger\b/gi, "bigint");
}

export async function migrate(db) {
  if (db.pg) {
    await db.batch([
      ["CREATE SCHEMA IF NOT EXISTS cn_private"],
      ["SET search_path TO cn_private"],
    ]);
    try {
      await db.batch([["REVOKE ALL ON SCHEMA cn_private FROM PUBLIC"]]);
    } catch {
      // Restricted roles may not hold schema ownership; safe to ignore when managed externally.
    }
  }
  await db.batch([
    ["CREATE TABLE IF NOT EXISTS schema_versions (id text primary key)"],
  ]);
  const files = fs
    .readdirSync(path.join(base, "drizzle"))
    .filter((f) => /^\d+.*\.sql$/.test(f))
    .sort();

  for (const file of files) {
    if (await db.one("SELECT id FROM schema_versions WHERE id=?", file)) continue;
    let sql = fs.readFileSync(path.join(base, "drizzle", file), "utf8");
    if (db.pg) sql = translateToPg(sql);
    const statements = sql
      .split("--> statement-breakpoint")
      .map((s) =>
        s
          .split(/\r?\n/)
          .filter((l) => !l.trim().startsWith("--"))
          .join("\n")
          .trim(),
      )
      .filter(Boolean);

    // Execute ALTER statements individually so duplicate-column retries are harmless across dialects
    for (const stmt of statements) {
      try {
        await db.batch([[stmt]]);
      } catch (e) {
        const msg = String(e?.message || e).toLowerCase();
        if (
          stmt.toUpperCase().startsWith("ALTER TABLE") &&
          (msg.includes("duplicate column") || msg.includes("already exists"))
        ) {
          continue;
        }
        throw e;
      }
    }
    await db.batch([["INSERT INTO schema_versions(id) VALUES(?)", file]]);
  }

  // Ensure default organization and system roles/permissions are seeded idempotently
  await seedDefaults(db);
}

export const SYSTEM_ROLES = [
  ["platform_admin", "Platform Administrator", "Full platform, multi-org, and security governance access", 100],
  ["owner", "Organization Owner", "Legacy alias for Organization Administrator with full org control", 90],
  ["org_admin", "Organization Administrator", "Manages organization users, invitations, collectors, and settings", 85],
  ["admin", "Administrator", "Legacy alias for Organization Administrator", 80],
  ["security_analyst", "Security Analyst", "Runs scans, enriches reputation, investigates incidents, uses AI", 60],
  ["incident_responder", "Incident Responder", "Triages, assigns, escalates, contains, and resolves incidents", 55],
  ["analyst", "Analyst", "Legacy alias for Security Analyst", 50],
  ["viewer", "Viewer", "Read-only access to authorized dashboards, scans, and reports", 10],
];

export const SYSTEM_PERMISSIONS = [
  ["scans:read", "Read scans", "scans"],
  ["scans:write", "Submit scans", "scans"],
  ["scans:export", "Export scans and reports", "scans"],
  ["incidents:read", "Read incidents", "incidents"],
  ["incidents:create", "Create incidents", "incidents"],
  ["incidents:update", "Update and assign incidents", "incidents"],
  ["incidents:resolve", "Resolve or close incidents", "incidents"],
  ["incidents:comment", "Comment on incidents", "incidents"],
  ["intel:read", "Read threat intelligence", "intel"],
  ["intel:sync", "Sync threat feeds and manage assets", "intel"],
  ["providers:lookup", "Query external reputation providers", "integrations"],
  ["ai:use", "Use AI assistant", "ai"],
  ["collectors:manage", "Issue and revoke collector tokens", "monitoring"],
  ["members:read", "Read workspace members", "iam"],
  ["members:invite", "Invite workspace members", "iam"],
  ["members:manage", "Change member roles and suspend accounts", "iam"],
  ["audit:read", "Read audit logs", "governance"],
  ["admin:access", "Access administration panel", "admin"],
  ["settings:manage", "Modify organization settings", "admin"],
  ["orgs:manage", "Manage organizations", "platform"],
];

export async function seedDefaults(db) {
  const now = Date.now();
  await db.batch([
    [
      "INSERT INTO organizations(id,name,slug,plan,settings_json,created,updated) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING",
      DEFAULT_ORG_ID,
      process.env.ORG_NAME || "Default Organization",
      "default",
      "enterprise",
      JSON.stringify({ retentionDays: 90, alertThreshold: 70, allowExternalAI: true }),
      now,
      now,
    ],
    ...SYSTEM_ROLES.map(([id, name, desc, level]) => [
      "INSERT INTO roles(id,name,description,level,is_system) VALUES(?,?,?,?,1) ON CONFLICT(id) DO NOTHING",
      id,
      name,
      desc,
      level,
    ]),
    ...SYSTEM_PERMISSIONS.map(([id, name, category]) => [
      "INSERT INTO permissions(id,name,description,category) VALUES(?,?,?,?) ON CONFLICT(id) DO NOTHING",
      id,
      name,
      name,
      category,
    ]),
  ]);
  // Backfill org_id on legacy v2 rows
  for (const tbl of ["members", "sessions", "scans", "incidents", "audit", "sources", "delivery"]) {
    await db.batch([[`UPDATE ${tbl} SET org_id=? WHERE org_id IS NULL`, DEFAULT_ORG_ID]]);
  }
}

export async function runRetentionCleanup(db, retentionDays = 90) {
  const now = Date.now();
  const cutoff = now - Math.max(7, Number(retentionDays || 90)) * 86400000;
  const counts = await db.batch([
    ["DELETE FROM sessions WHERE expires<=?", now],
    ["DELETE FROM reputation_cache WHERE expires<=?", now],
    ["DELETE FROM password_resets WHERE expires<=? OR used_at IS NOT NULL", now],
    ["DELETE FROM email_verifications WHERE expires<=? OR used_at IS NOT NULL", now],
    ["DELETE FROM notifications WHERE read_at IS NOT NULL AND created<?", cutoff],
    ["DELETE FROM api_usage WHERE created<?", cutoff],
  ]);
  return {
    expiredSessions: counts[0] || 0,
    expiredCache: counts[1] || 0,
    expiredResets: counts[2] || 0,
    expiredVerifications: counts[3] || 0,
    prunedNotifications: counts[4] || 0,
    prunedUsage: counts[5] || 0,
  };
}

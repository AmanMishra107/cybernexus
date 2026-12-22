import { createServer } from "node:http";
import fs from "node:fs";
import path from "node:path";
import { connect, base, loadEnv, migrate, runRetentionCleanup, DEFAULT_ORG_ID } from "./store.js";
import { identity } from "./identity.js";
import { api } from "./core.js";
import { startMail } from "./mail.js";

loadEnv();
process.umask(0o077);

const port = Number(process.env.PORT || 8000);
const isCloud = Boolean(
  process.env.RAILWAY_ENVIRONMENT ||
    process.env.RAILWAY_PUBLIC_DOMAIN ||
    process.env.RENDER ||
    process.env.FLY_APP_NAME,
);
const host = process.env.HOST || (isCloud ? "0.0.0.0" : "127.0.0.1");
const defaultOrigin = process.env.RAILWAY_PUBLIC_DOMAIN
  ? `https://${process.env.RAILWAY_PUBLIC_DOMAIN}`
  : `http://127.0.0.1:${port}`;
const origin = new URL(process.env.PUBLIC_ORIGIN || defaultOrigin).origin;
if (
  !isCloud &&
  !origin.startsWith("https:") &&
  origin !== `http://127.0.0.1:${port}` &&
  origin !== `http://localhost:${port}`
) {
  throw Error("Set an HTTPS public origin behind a trusted reverse proxy");
}

const db = await connect();
await migrate(db);

// Login / sign-in is disabled by default so the workspace opens directly without a gate.
// Set AUTH_ENABLED=1 in .env only if you want to require login/MFA on a shared server.
const authEnabled = process.env.AUTH_ENABLED === "1";

const DEFAULT_USER_ID = "00000000-0000-4000-8000-000000000001";
const DEFAULT_USER_EMAIL = process.env.LOCAL_USER_EMAIL || "owner@cybernexus.local";
const DEFAULT_USER_NAME = process.env.LOCAL_USER_NAME || "Aman Mishra";

async function ensureLocalUser() {
  let owner = await db.one(
    "SELECT id,email,role,org_id,display_name,email_verified,mfa_enabled FROM members WHERE role IN ('owner','platform_admin') AND role<>'disabled' LIMIT 1",
  ).catch(() => null);
  if (!owner) {
    const now = Date.now();
    await db.batch([
      [
        "INSERT INTO members(id,email,role,expires,created,org_id,display_name,email_verified,mfa_enabled,failed_attempts,updated) VALUES(?,?,?,?,?,?,?,?,0,0,?) ON CONFLICT(email) DO UPDATE SET role='owner', invite=NULL, deactivated_at=NULL",
        DEFAULT_USER_ID,
        DEFAULT_USER_EMAIL,
        "owner",
        0,
        now,
        DEFAULT_ORG_ID,
        DEFAULT_USER_NAME,
        1,
        now,
      ],
      [
        "INSERT INTO profiles(member_id,display_name,updated) VALUES(?,?,?) ON CONFLICT(member_id) DO NOTHING",
        DEFAULT_USER_ID,
        DEFAULT_USER_NAME,
        now,
      ],
    ]);
    owner = await db.one(
      "SELECT id,email,role,org_id,display_name,email_verified,mfa_enabled FROM members WHERE email=?",
      DEFAULT_USER_EMAIL,
    );
  } else if (owner.invite !== undefined) {
    await db.batch([["UPDATE members SET invite=NULL WHERE id=?", owner.id]]).catch(() => {});
  }
  return owner;
}

const localUser = !authEnabled ? await ensureLocalUser() : null;

if (authEnabled && !(await db.one("SELECT id FROM members WHERE role IN ('owner','platform_admin')").catch(() => null))) {
  console.warn(
    JSON.stringify({
      level: "warn",
      msg: "No owner/platform_admin found. Run `npm run setup -- owner@example.org` to initialize.",
      ts: new Date().toISOString(),
    }),
  );
}

const google = authEnabled && Boolean(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET);
if (authEnabled && !google && process.env.GOOGLE_ONLY === "1") {
  throw Error("Google credentials required");
}

const env = {
  ...process.env,
  self: true,
  authEnabled,
  origin,
  google,
  mail: startMail(db),
  identity: authEnabled ? identity(origin, google) : async () => localUser,
};

// Periodic retention cleanup (every 6 hours)
setInterval(
  () => runRetentionCleanup(db, Number(process.env.RETENTION_DAYS || 90)).catch(() => {}),
  6 * 3600 * 1000,
).unref();

const root = path.join(base, "dist");
const assets = new Map();
function loadAssets() {
  assets.clear();
  if (!fs.existsSync(root)) return;
  for (const f of ["index.html", "mark.svg", "THIRD_PARTY.txt"]) {
    const full = path.join(root, f);
    if (fs.existsSync(full)) assets.set("/" + f, fs.readFileSync(full));
  }
  const assetsDir = path.join(root, "assets");
  if (fs.existsSync(assetsDir)) {
    for (const s of fs.readdirSync(assetsDir)) {
      assets.set("/assets/" + s, fs.readFileSync(path.join(assetsDir, s)));
    }
  }
}
loadAssets();

const buckets = new Map();
const MAX_INFLIGHT_AUTH = 6;
let inflight = 0;

function checkRateLimit(key, limit, windowMs = 60000) {
  const now = Date.now();
  const entry = buckets.get(key);
  if (!entry || entry.until < now) {
    buckets.set(key, { until: now + windowMs, count: 1 });
    return true;
  }
  if (++entry.count > limit) return false;
  return true;
}

// Periodically prune stale rate-limit buckets
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of buckets.entries()) {
    if (v.until < now) buckets.delete(k);
  }
}, 120000).unref();

const MIME_MAP = {
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".woff2": "font/woff2",
  ".html": "text/html; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json",
  ".png": "image/png",
  ".txt": "text/plain; charset=utf-8",
};

const isHttps = origin.startsWith("https:");
const allowedHosts = new Set([
  new URL(origin).host,
  `127.0.0.1:${port}`,
  `localhost:${port}`,
  ...(process.env.RAILWAY_PUBLIC_DOMAIN ? [process.env.RAILWAY_PUBLIC_DOMAIN] : []),
  ...(process.env.ALLOWED_HOSTS
    ? process.env.ALLOWED_HOSTS.split(",").map((h) => h.trim()).filter(Boolean)
    : []),
]);
if (process.env.RAILWAY_ENVIRONMENT || process.env.RAILWAY_PUBLIC_DOMAIN) {
  allowedHosts.add("healthcheck.railway.app");
}

const server = createServer(async (input, out) => {
  const headers = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
    ...(isHttps ? { "Strict-Transport-Security": "max-age=31536000; includeSubDomains" } : {}),
    "Content-Security-Policy":
      "default-src 'self'; connect-src 'self' https://raw.githubusercontent.com https://services.nvd.nist.gov; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  };
  const send = (code, body) => {
    if (!out.headersSent) out.writeHead(code, headers);
    out.end(body);
  };

  const isHealthCheck = input.url === "/api/health/live" || input.url === "/api/health/ready";
  if (!isHealthCheck && !allowedHosts.has(input.headers.host)) return send(403, "Invalid origin");
  if (!input.url.startsWith("/") || input.url.startsWith("//")) return send(400, "Invalid path");

  let auth = false;
  try {
    const reqOrigin = origin;
    const url = new URL(input.url, reqOrigin);
    const p = url.pathname;

    // Static assets & SPA fallback for clean frontend routes
    if (!p.startsWith("/api/")) {
      const targetFile = assets.has(p) ? p : p.includes(".") ? null : "/index.html";
      if (!targetFile || !assets.has(targetFile)) return send(404, "Missing");
      headers["Content-Type"] = MIME_MAP[path.extname(targetFile)] || "application/octet-stream";
      if (targetFile.startsWith("/assets/")) {
        headers["Cache-Control"] = "public, max-age=86400, immutable";
      }
      return send(200, assets.get(targetFile));
    }

    const clientIp =
      input.headers["x-forwarded-for"]?.split(",")[0]?.trim() ||
      input.socket.remoteAddress ||
      "local";

    auth = ["/api/login", "/api/register", "/api/signup", "/api/forgot-password", "/api/reset-password", "/api/google/return"].includes(p);
    if (auth) {
      if (inflight >= MAX_INFLIGHT_AUTH) {
        auth = false;
        return send(429, JSON.stringify({ error: "Authentication busy. Retry shortly." }));
      }
      inflight++;
      if (!checkRateLimit(`auth:${clientIp}`, 30)) {
        return send(429, JSON.stringify({ error: "Too many authentication requests. Wait a minute." }));
      }
    } else if (p === "/api/ingest") {
      if (!checkRateLimit(`ingest:${clientIp}`, 600)) {
        return send(429, JSON.stringify({ error: "Collector rate limit exceeded." }));
      }
    } else if (!checkRateLimit(`api:${clientIp}`, 1200)) {
      return send(429, JSON.stringify({ error: "Rate limit exceeded." }));
    }

    let parts = [];
    let size = 0;
    const maxBody = p === "/api/intel/sync" ? 12 * 1024 * 1024 : 262144;
    for await (const chunk of input) {
      size += chunk.length;
      if (size > maxBody) return send(413, JSON.stringify({ error: "Request too large" }));
      parts.push(chunk);
    }

    const req = new Request(url, {
      method: input.method,
      headers: input.headers,
      body: parts.length ? Buffer.concat(parts) : undefined,
    });
    const r = await api(req, db, env);

    // Stream SSE directly without buffering
    if (r.headers.get("content-type")?.includes("text/event-stream")) {
      for (const [k, v] of r.headers) headers[k] = v;
      out.writeHead(r.status, headers);
      const reader = r.body.getReader();
      input.on("close", () => reader.cancel().catch(() => {}));
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        out.write(value);
      }
      out.end();
      return;
    }

    for (const [k, v] of r.headers) if (k !== "set-cookie") headers[k] = v;
    const cookies = r.headers.getSetCookie();
    if (cookies.length) headers["Set-Cookie"] = cookies;
    send(r.status, Buffer.from(await r.arrayBuffer()));
  } catch (err) {
    console.error(JSON.stringify({ level: "error", msg: String(err?.message || err).slice(0, 200), ts: new Date().toISOString() }));
    send(500, JSON.stringify({ error: "Request failed" }));
  } finally {
    if (auth) inflight--;
  }
});

server.listen(port, host, () => {
  console.log(
    JSON.stringify({
      level: "info",
      msg: "CyberNexus v3.0.0 server started",
      origin,
      host,
      port,
      dbEngine: db.engine || db.dialect,
      google,
      mail: env.mail,
      ts: new Date().toISOString(),
    }),
  );
});

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, async () => {
    console.log(JSON.stringify({ level: "info", msg: `Received ${sig}, shutting down`, ts: new Date().toISOString() }));
    server.close();
    await db.close?.();
    process.exit(0);
  });
}

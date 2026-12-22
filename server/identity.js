import { scrypt, timingSafeEqual, randomBytes } from "node:crypto";
import { promisify } from "node:util";
import { OAuth2Client } from "google-auth-library";
import { z } from "zod";
import QRCode from "qrcode";
import { digest, secret, audit, check, json, resp, email, uid } from "./core.js";
import { DEFAULT_ORG_ID } from "./store.js";
import {
  generateTotpSecret,
  verifyTotpCode,
  buildOtpAuthUri,
  generateRecoveryCodes,
} from "./totp.js";
import { encryptField, decryptField, hashIp, parseDeviceLabel } from "./crypto.js";
import { isMailConfigured, sendMailMessage, renderEmailTemplate } from "./mail.js";

const scryptAsync = promisify(scrypt);
const deriveKey = async (password, salt) =>
  scryptAsync(password, salt, 64, {
    N: 32768,
    r: 8,
    p: 3,
    maxmem: 64 * 1024 * 1024,
  });

const passwordSchema = z.string().min(14).max(160);
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000;
const SESSION_NORMAL_MS = 8 * 3600 * 1000;
const SESSION_REMEMBER_MS = 14 * 86400 * 1000;

function parseCookies(req) {
  const out = {};
  const raw = req.headers.get("cookie") || "";
  for (const part of raw.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    out[part.slice(0, eq).trim()] = part.slice(eq + 1).trim();
  }
  return out;
}

function getClientIp(req) {
  return (
    req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    req.headers.get("x-real-ip") ||
    "local"
  );
}

export async function hashPassword(pw) {
  const salt = secret();
  const hash = (await deriveKey(pw, salt)).toString("hex");
  return `${salt}:${hash}`;
}

export async function verifyPassword(pw, stored) {
  const [salt, hash] = (stored || "dummy:" + "0".repeat(128)).split(":");
  const ok = timingSafeEqual(await deriveKey(pw, salt), Buffer.from(hash, "hex"));
  return Boolean(stored && ok);
}

async function logLogin(db, { memberId = null, orgId = DEFAULT_ORG_ID, emailAddr, event, success, req, detail = "" }) {
  try {
    await db.batch([
      [
        "INSERT INTO login_history(id,member_id,org_id,email,event,success,ip_hash,user_agent,detail,created) VALUES(?,?,?,?,?,?,?,?,?,?)",
        uid(),
        memberId,
        orgId,
        emailAddr,
        event,
        success ? 1 : 0,
        hashIp(getClientIp(req)),
        (req.headers.get("user-agent") || "").slice(0, 200),
        detail.slice(0, 200),
        Date.now(),
      ],
    ]);
  } catch {
    // Non-fatal history write
  }
}

export function identity(origin, google) {
  const secure = origin.startsWith("https:");
  const prefix = secure ? "__Host-cn" : "cn";
  const cookie = (name, value, secs, httpOnly = true) =>
    `${prefix}${name}=${value}; ${httpOnly ? "HttpOnly; " : ""}Path=/; SameSite=Lax; Max-Age=${secs}${secure ? "; Secure" : ""}`;
  const client = google
    ? new OAuth2Client(
        process.env.GOOGLE_CLIENT_ID,
        process.env.GOOGLE_CLIENT_SECRET,
        origin + "/api/google/return",
      )
    : null;

  return async (req, db) => {
    const url = new URL(req.url);
    const route = url.pathname;
    const post = req.method === "POST";
    const cookies = parseCookies(req);
    const rawSession = cookies[prefix + "session"] || "";
    const sid = await digest(rawSession);
    const now = Date.now();
    const ua = req.headers.get("user-agent") || "";
    const ipHash = hashIp(getClientIp(req));

    async function issue(m, { redirect = false, remember = false, eventName = "Signed in" } = {}) {
      const token = secret();
      const csrf = randomBytes(24).toString("hex");
      const ttlMs = remember ? SESSION_REMEMBER_MS : SESSION_NORMAL_MS;
      const ttlSec = Math.floor(ttlMs / 1000);
      const orgId = m.org_id || DEFAULT_ORG_ID;
      const results = await db.batch([
        ["DELETE FROM sessions WHERE expires<=? OR id=?", now, sid],
        [
          "INSERT INTO sessions(id,member,expires,org_id,user_agent,ip_hash,device_label,remember_me,last_seen,created) SELECT ?,id,?,?,?,?,?,?,?,? FROM members WHERE id=? AND role<>'disabled' AND invite IS NULL",
          await digest(token),
          now + ttlMs,
          orgId,
          ua.slice(0, 200),
          ipHash,
          parseDeviceLabel(ua),
          remember ? 1 : 0,
          now,
          now,
          m.id,
        ],
        [
          "UPDATE members SET failed_attempts=0, locked_until=NULL, last_login=?, updated=? WHERE id=?",
          now,
          now,
          m.id,
        ],
        audit(m.email, eventName, m.id, "", orgId),
      ]);
      check(results[1] === 1);
      await logLogin(db, {
        memberId: m.id,
        orgId,
        emailAddr: m.email,
        event: eventName,
        success: true,
        req,
        detail: remember ? "Remember me enabled" : "",
      });

      const headers = new Headers({ "cache-control": "no-store" });
      headers.append("set-cookie", cookie("session", token, ttlSec, true));
      headers.append("set-cookie", cookie("csrf", csrf, ttlSec, false));
      if (redirect) {
        headers.append("set-cookie", cookie("oidc", "", 0, true));
        headers.set("location", "/");
        return new Response(null, { status: 303, headers });
      }
      headers.set("content-type", "application/json");
      return new Response(JSON.stringify({ ok: true, csrfToken: csrf }), {
        status: 200,
        headers,
      });
    }

    async function currentUser() {
      if (!rawSession) return null;
      const user = await db.one(
        `SELECT m.id, m.email, m.role, m.org_id, m.display_name, m.email_verified, m.mfa_enabled, m.mfa_secret, m.last_login,
                s.id AS session_id, s.expires AS session_expires, s.device_label
         FROM sessions s
         JOIN members m ON m.id=s.member
         WHERE s.id=? AND s.expires>? AND m.role<>'disabled' AND m.deactivated_at IS NULL`,
        sid,
        now,
      );
      if (user) {
        // Touch last_seen at most once per minute
        await db.batch([
          ["UPDATE sessions SET last_seen=? WHERE id=? AND (last_seen IS NULL OR last_seen<?)", now, sid, now - 60000],
        ]).catch(() => {});
      }
      return user || null;
    }

    // ---- Google OAuth 2.0 ----
    if (route === "/api/google" && !post && google) {
      const state = secret();
      const target = client.generateAuthUrl({
        scope: ["openid", "email", "profile"],
        state,
        nonce: await digest(state),
        prompt: "select_account",
      });
      return new Response(null, {
        status: 302,
        headers: { location: target, "set-cookie": cookie("oidc", state, 300) },
      });
    }
    if (route === "/api/google/return" && !post && google) {
      const state = cookies[prefix + "oidc"];
      check(state && state === url.searchParams.get("state"));
      const { tokens } = await client.getToken(url.searchParams.get("code"));
      const ticket = await client.verifyIdToken({
        idToken: tokens.id_token,
        audience: process.env.GOOGLE_CLIENT_ID,
      });
      const p = ticket.getPayload();
      check(
        p?.email_verified &&
          p.nonce === (await digest(state)) &&
          p.sub &&
          (p.hd || p.email.endsWith("@gmail.com")),
      );
      if (process.env.GOOGLE_DOMAIN) check(p.hd === process.env.GOOGLE_DOMAIN);
      const m = await db.one("SELECT * FROM members WHERE email=?", p.email.toLowerCase());
      check(
        m &&
          m.role !== "disabled" &&
          !m.deactivated_at &&
          (m.subject === p.sub || (!m.subject && m.invite && m.expires > now)),
        "A valid Google invitation is required",
      );
      if (!m.subject) {
        const [ok] = await db.batch([
          [
            "UPDATE members SET subject=?, invite=NULL, email_verified=1, display_name=COALESCE(display_name, ?) WHERE id=? AND invite=?",
            p.sub,
            p.name || null,
            m.id,
            m.invite,
          ],
          audit(m.email, "Google account linked", m.id, "", m.org_id || DEFAULT_ORG_ID),
        ]);
        check(ok === 1);
      }
      return issue(m, { redirect: true, eventName: "Signed in via Google" });
    }

    // ---- Logout ----
    if (route === "/api/logout" && post) {
      const m = await db.one(
        "SELECT m.id, m.email, m.org_id FROM members m WHERE m.id=(SELECT member FROM sessions WHERE id=?)",
        sid,
      );
      await db.batch([
        ["DELETE FROM sessions WHERE id=?", sid],
        ...(m ? [audit(m.email, "Signed out", "session", "", m.org_id || DEFAULT_ORG_ID)] : []),
      ]);
      const headers = new Headers({ "cache-control": "no-store", "content-type": "application/json" });
      headers.append("set-cookie", cookie("session", "", 0, true));
      headers.append("set-cookie", cookie("csrf", "", 0, false));
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers });
    }

    // ---- Login / Invite Register ----
    if (post && ["/api/login", "/api/register"].includes(route)) {
      check(process.env.GOOGLE_ONLY !== "1", "Google authentication required");
      const d = z
        .object({
          email,
          password: passwordSchema,
          code: z.string().max(100).optional(),
          displayName: z.string().trim().max(100).optional(),
          totp: z.string().max(32).optional(),
          remember: z.boolean().optional(),
        })
        .parse(await json(req));
      const m = await db.one("SELECT * FROM members WHERE email=?", d.email);

      if (route === "/api/register") {
        const inviteDigest = await digest(d.code || "");
        check(
          m && m.role !== "disabled" && m.invite === inviteDigest && m.expires > now,
          "Invalid or expired invitation",
          401,
        );
        const pwHash = await hashPassword(d.password);
        const [changed] = await db.batch([
          [
            "UPDATE members SET password=?, invite=NULL, display_name=COALESCE(?, display_name), updated=? WHERE id=? AND invite=?",
            pwHash,
            d.displayName || null,
            now,
            m.id,
            inviteDigest,
          ],
          [
            "INSERT INTO profiles(member_id,display_name,updated) VALUES(?,?,?) ON CONFLICT(member_id) DO NOTHING",
            m.id,
            d.displayName || d.email.split("@")[0],
            now,
          ],
          audit(m.email, "Account activated", m.id, "", m.org_id || DEFAULT_ORG_ID),
        ]);
        check(changed === 1);
        return issue(m, { remember: Boolean(d.remember), eventName: "Account activated & signed in" });
      }

      // Login flow with lockout check
      if (m?.locked_until && m.locked_until > now) {
        const mins = Math.ceil((m.locked_until - now) / 60000);
        await logLogin(db, {
          memberId: m.id,
          orgId: m.org_id,
          emailAddr: d.email,
          event: "Login blocked (locked)",
          success: false,
          req,
        });
        throw resp({ error: `Account temporarily locked. Try again in ${mins} minute(s).` }, 429);
      }

      const ok = await verifyPassword(d.password, m?.password);
      if (!ok || !m || m.role === "disabled" || m.deactivated_at) {
        if (m) {
          const attempts = Number(m.failed_attempts || 0) + 1;
          const lockedUntil = attempts >= MAX_FAILED_ATTEMPTS ? now + LOCKOUT_MS : null;
          await db.batch([
            [
              "UPDATE members SET failed_attempts=?, locked_until=? WHERE id=?",
              attempts,
              lockedUntil,
              m.id,
            ],
            audit(
              m.email,
              lockedUntil ? "Account locked after failed attempts" : "Sign-in failed",
              m.id,
              `attempt ${attempts}`,
              m.org_id || DEFAULT_ORG_ID,
            ),
          ]);
        }
        await logLogin(db, {
          memberId: m?.id || null,
          orgId: m?.org_id || DEFAULT_ORG_ID,
          emailAddr: d.email,
          event: "Sign-in failed",
          success: false,
          req,
        });
        throw resp({ error: "Sign-in failed" }, 401);
      }

      // MFA verification when enabled
      if (m.mfa_enabled && m.mfa_secret) {
        if (!d.totp) {
          return resp({ mfaRequired: true, message: "Enter your 6-digit authenticator code or a recovery code." }, 200);
        }
        const rawSecret = decryptField(m.mfa_secret);
        let mfaOk = verifyTotpCode(rawSecret, d.totp);
        if (!mfaOk) {
          // Check one-time recovery codes
          const codeHash = await digest(d.totp.trim().toUpperCase());
          const rc = await db.one(
            "SELECT id FROM mfa_recovery_codes WHERE member_id=? AND code_digest=? AND used_at IS NULL",
            m.id,
            codeHash,
          );
          if (rc) {
            await db.batch([
              ["UPDATE mfa_recovery_codes SET used_at=? WHERE id=?", now, rc.id],
              audit(m.email, "MFA recovery code used", m.id, "", m.org_id || DEFAULT_ORG_ID),
            ]);
            mfaOk = true;
          }
        }
        if (!mfaOk) {
          await logLogin(db, {
            memberId: m.id,
            orgId: m.org_id,
            emailAddr: m.email,
            event: "MFA verification failed",
            success: false,
            req,
          });
          throw resp({ error: "Invalid MFA code", mfaRequired: true }, 401);
        }
      }

      return issue(m, { remember: Boolean(d.remember) });
    }

    // ---- Self-service Signup (when ALLOW_PUBLIC_SIGNUP=1) ----
    if (post && route === "/api/signup") {
      check(process.env.ALLOW_PUBLIC_SIGNUP === "1", "Public registration is disabled. Use an administrator invitation.", 403);
      check(process.env.GOOGLE_ONLY !== "1", "Google authentication required", 403);
      const d = z
        .object({
          email,
          password: passwordSchema,
          displayName: z.string().trim().min(1).max(100),
          orgName: z.string().trim().min(2).max(120).optional(),
        })
        .parse(await json(req));
      check(!(await db.one("SELECT id FROM members WHERE email=?", d.email)), "An account with this email already exists.", 409);

      const memberId = uid();
      const orgId = d.orgName ? uid() : DEFAULT_ORG_ID;
      const verifyToken = secret();
      const pwHash = await hashPassword(d.password);
      const batch = [];
      if (d.orgName) {
        const slug = d.orgName.toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 40) + "-" + memberId.slice(0, 6);
        batch.push([
          "INSERT INTO organizations(id,name,slug,plan,settings_json,created,updated) VALUES(?,?,?,?,?,?,?)",
          orgId,
          d.orgName,
          slug,
          "standard",
          JSON.stringify({ retentionDays: 90, alertThreshold: 70, allowExternalAI: true }),
          now,
          now,
        ]);
      }
      batch.push(
        [
          "INSERT INTO members(id,email,role,password,expires,created,org_id,display_name,email_verified,mfa_enabled,failed_attempts,updated) VALUES(?,?,?,?,?,?,?,?,0,0,0,?)",
          memberId,
          d.email,
          d.orgName ? "org_admin" : "security_analyst",
          pwHash,
          0,
          now,
          orgId,
          d.displayName,
          now,
        ],
        [
          "INSERT INTO profiles(member_id,display_name,updated) VALUES(?,?,?)",
          memberId,
          d.displayName,
          now,
        ],
        [
          "INSERT INTO organization_memberships(id,org_id,member_id,role,status,joined_at) VALUES(?,?,?,?,?,?)",
          uid(),
          orgId,
          memberId,
          d.orgName ? "org_admin" : "security_analyst",
          "active",
          now,
        ],
        [
          "INSERT INTO email_verifications(id,member_id,email,token_digest,expires,created) VALUES(?,?,?,?,?,?)",
          uid(),
          d.email,
          await digest(verifyToken),
          now + 86400000,
          now,
        ],
        audit(d.email, "Self-service account registered", memberId, "", orgId),
      );
      await db.batch(batch);
      if (isMailConfigured()) {
        await sendMailMessage({
          to: d.email,
          subject: "Verify your CyberNexus email",
          text: `Verify your CyberNexus account with token: ${verifyToken}`,
          html: renderEmailTemplate({
            title: "Verify your email",
            severity: "Info",
            bodyLines: [
              `Welcome to CyberNexus, ${d.displayName}.`,
              "Use the verification link below to confirm your email address.",
            ],
            ctaLabel: "Verify Email",
            ctaUrl: `${origin}/verify-email?token=${encodeURIComponent(verifyToken)}`,
          }),
        }).catch(() => {});
      }
      return resp({
        ok: true,
        emailVerificationSent: isMailConfigured(),
        message: isMailConfigured()
          ? "Account created. Check your email to verify your address."
          : "Account created. Email delivery is not configured in this environment.",
      }, 201);
    }

    // ---- Forgot / Reset Password ----
    if (post && route === "/api/forgot-password") {
      const d = z.object({ email }).parse(await json(req));
      const m = await db.one("SELECT id, email, org_id FROM members WHERE email=? AND role<>'disabled'", d.email);
      if (m) {
        const token = secret();
        await db.batch([
          [
            "INSERT INTO password_resets(id,member_id,token_digest,expires,created) VALUES(?,?,?,?,?)",
            uid(),
            m.id,
            await digest(token),
            now + 3600000,
            now,
          ],
          audit(m.email, "Password reset requested", m.id, "", m.org_id || DEFAULT_ORG_ID),
        ]);
        if (isMailConfigured()) {
          await sendMailMessage({
            to: m.email,
            subject: "Reset your CyberNexus password",
            text: `Reset your password at ${origin}/reset-password?token=${token} (valid for 1 hour).`,
            html: renderEmailTemplate({
              title: "Password reset request",
              severity: "Medium",
              bodyLines: [
                "A password reset was requested for your CyberNexus account.",
                "If this was you, click the button below within 60 minutes. Otherwise you can safely ignore this email.",
              ],
              ctaLabel: "Reset Password",
              ctaUrl: `${origin}/reset-password?token=${encodeURIComponent(token)}`,
            }),
          }).catch(() => {});
        }
      }
      // Always return generic response to prevent account enumeration
      return resp({
        ok: true,
        mailConfigured: isMailConfigured(),
        message: isMailConfigured()
          ? "If an account exists for that address, a reset link has been sent."
          : "Email delivery is not configured. Ask your administrator to reset access via the server CLI or enable SMTP/Resend.",
      });
    }

    if (post && route === "/api/reset-password") {
      const d = z
        .object({ token: z.string().min(20).max(200), password: passwordSchema })
        .parse(await json(req));
      const tokenHash = await digest(d.token);
      const reset = await db.one(
        "SELECT * FROM password_resets WHERE token_digest=? AND used_at IS NULL AND expires>?",
        tokenHash,
        now,
      );
      check(reset, "Invalid or expired reset token", 400);
      const m = await db.one("SELECT id, email, org_id FROM members WHERE id=?", reset.member_id);
      check(m, "Account not found", 404);
      const pwHash = await hashPassword(d.password);
      await db.batch([
        ["UPDATE password_resets SET used_at=? WHERE id=?", now, reset.id],
        ["UPDATE members SET password=?, failed_attempts=0, locked_until=NULL, updated=? WHERE id=?", pwHash, now, m.id],
        ["DELETE FROM sessions WHERE member=?", m.id],
        audit(m.email, "Password reset completed", m.id, "", m.org_id || DEFAULT_ORG_ID),
      ]);
      return resp({ ok: true, message: "Password updated. You can now sign in." });
    }

    // ---- Verify Email ----
    if (post && route === "/api/verify-email") {
      const d = z.object({ token: z.string().min(20).max(200) }).parse(await json(req));
      const tokenHash = await digest(d.token);
      const rec = await db.one(
        "SELECT * FROM email_verifications WHERE token_digest=? AND used_at IS NULL AND expires>?",
        tokenHash,
        now,
      );
      check(rec, "Invalid or expired verification link", 400);
      await db.batch([
        ["UPDATE email_verifications SET used_at=? WHERE id=?", now, rec.id],
        ["UPDATE members SET email_verified=1, updated=? WHERE id=?", now, rec.member_id],
        audit(rec.email, "Email verified", rec.member_id),
      ]);
      return resp({ ok: true, message: "Email address verified." });
    }

    // ---- Authenticated Account Security Routes ----
    const authed = await currentUser();
    if (authed && route === "/api/auth/me" && !post) {
      return resp({
        user: {
          id: authed.id,
          email: authed.email,
          role: authed.role,
          orgId: authed.org_id || DEFAULT_ORG_ID,
          displayName: authed.display_name || authed.email.split("@")[0],
          emailVerified: Boolean(authed.email_verified),
          mfaEnabled: Boolean(authed.mfa_enabled),
          lastLogin: authed.last_login,
        },
        csrfToken: cookies[prefix + "csrf"] || "",
      });
    }

    if (authed && route === "/api/auth/change-password" && post) {
      const d = z
        .object({ currentPassword: z.string().min(1).max(160), newPassword: passwordSchema })
        .parse(await json(req));
      const full = await db.one("SELECT password FROM members WHERE id=?", authed.id);
      check(await verifyPassword(d.currentPassword, full?.password), "Current password is incorrect", 401);
      const newHash = await hashPassword(d.newPassword);
      await db.batch([
        ["UPDATE members SET password=?, updated=? WHERE id=?", newHash, now, authed.id],
        ["DELETE FROM sessions WHERE member=? AND id<>?", authed.id, sid],
        audit(authed.email, "Password changed", authed.id, "", authed.org_id || DEFAULT_ORG_ID),
      ]);
      return resp({ ok: true, message: "Password updated and other sessions revoked." });
    }

    if (authed && route === "/api/auth/sessions" && !post) {
      const rows = await db.all(
        "SELECT id, device_label, ip_hash, remember_me, last_seen, created, expires FROM sessions WHERE member=? AND expires>? ORDER BY last_seen DESC",
        authed.id,
        now,
      );
      return resp({
        sessions: rows.map((r) => ({
          id: r.id,
          current: r.id === sid,
          deviceLabel: r.device_label || "Unknown device",
          ipHash: r.ip_hash || "",
          rememberMe: Boolean(r.remember_me),
          lastSeen: r.last_seen || r.created,
          created: r.created,
          expires: r.expires,
        })),
      });
    }

    if (authed && route === "/api/auth/sessions/revoke" && post) {
      const d = z.object({ id: z.string().min(10).max(128).optional(), all: z.boolean().optional() }).parse(await json(req));
      if (d.all) {
        await db.batch([
          ["DELETE FROM sessions WHERE member=?", authed.id],
          audit(authed.email, "Logged out from all devices", authed.id, "", authed.org_id || DEFAULT_ORG_ID),
        ]);
        const headers = new Headers({ "cache-control": "no-store", "content-type": "application/json" });
        headers.append("set-cookie", cookie("session", "", 0, true));
        headers.append("set-cookie", cookie("csrf", "", 0, false));
        return new Response(JSON.stringify({ ok: true, signedOut: true }), { status: 200, headers });
      }
      check(d.id, "Session ID required", 400);
      await db.batch([
        ["DELETE FROM sessions WHERE id=? AND member=?", d.id, authed.id],
        audit(authed.email, "Session revoked", d.id.slice(0, 12), "", authed.org_id || DEFAULT_ORG_ID),
      ]);
      return resp({ ok: true });
    }

    if (authed && route === "/api/auth/login-history" && !post) {
      const rows = await db.all(
        "SELECT id, event, success, ip_hash, user_agent, detail, created FROM login_history WHERE member_id=? ORDER BY created DESC LIMIT 50",
        authed.id,
      );
      return resp({ history: rows });
    }

    if (authed && route === "/api/auth/mfa/setup" && post) {
      const mfaSecret = generateTotpSecret();
      const otpauthUri = buildOtpAuthUri({ secret: mfaSecret, email: authed.email });
      const qrDataUrl = await QRCode.toDataURL(otpauthUri, { width: 200, margin: 1 });
      await db.batch([
        ["UPDATE members SET mfa_secret=?, mfa_enabled=0 WHERE id=?", encryptField(mfaSecret), authed.id],
      ]);
      return resp({ secret: mfaSecret, otpauthUri, qrDataUrl });
    }

    if (authed && route === "/api/auth/mfa/enable" && post) {
      const d = z.object({ code: z.string().regex(/^\d{6}$/) }).parse(await json(req));
      const row = await db.one("SELECT mfa_secret FROM members WHERE id=?", authed.id);
      check(row?.mfa_secret, "Start MFA setup first", 400);
      check(verifyTotpCode(decryptField(row.mfa_secret), d.code), "Invalid 6-digit code", 400);
      const recoveryCodes = generateRecoveryCodes(8);
      const inserts = [];
      for (const c of recoveryCodes) {
        inserts.push([
          "INSERT INTO mfa_recovery_codes(id,member_id,code_digest,created) VALUES(?,?,?,?)",
          uid(),
          authed.id,
          await digest(c.toUpperCase()),
          now,
        ]);
      }
      await db.batch([
        ["DELETE FROM mfa_recovery_codes WHERE member_id=?", authed.id],
        ...inserts,
        ["UPDATE members SET mfa_enabled=1, updated=? WHERE id=?", now, authed.id],
        audit(authed.email, "MFA enabled", authed.id, "", authed.org_id || DEFAULT_ORG_ID),
      ]);
      return resp({ ok: true, recoveryCodes });
    }

    if (authed && route === "/api/auth/mfa/disable" && post) {
      const d = z.object({ password: z.string().min(1).max(160) }).parse(await json(req));
      const full = await db.one("SELECT password FROM members WHERE id=?", authed.id);
      check(await verifyPassword(d.password, full?.password), "Password is incorrect", 401);
      await db.batch([
        ["UPDATE members SET mfa_enabled=0, mfa_secret=NULL, updated=? WHERE id=?", now, authed.id],
        ["DELETE FROM mfa_recovery_codes WHERE member_id=?", authed.id],
        audit(authed.email, "MFA disabled", authed.id, "", authed.org_id || DEFAULT_ORG_ID),
      ]);
      return resp({ ok: true });
    }

    if (authed && route === "/api/auth/deactivate" && post) {
      check(authed.role !== "owner" && authed.role !== "platform_admin", "Owners cannot self-deactivate", 400);
      const d = z.object({ password: z.string().min(1).max(160) }).parse(await json(req));
      const full = await db.one("SELECT password FROM members WHERE id=?", authed.id);
      check(await verifyPassword(d.password, full?.password), "Password is incorrect", 401);
      await db.batch([
        ["UPDATE members SET role='disabled', deactivated_at=?, updated=? WHERE id=?", now, now, authed.id],
        ["DELETE FROM sessions WHERE member=?", authed.id],
        audit(authed.email, "Account deactivated by user", authed.id, "", authed.org_id || DEFAULT_ORG_ID),
      ]);
      return resp({ ok: true }, 200, { "set-cookie": cookie("session", "", 0, true) });
    }

    return authed;
  };
}

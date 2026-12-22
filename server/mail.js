import nodemailer from "nodemailer";
import { audit } from "./core.js";

function escapeHtml(s) {
  return String(s || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

export function renderEmailTemplate({ title, preheader, bodyLines = [], ctaLabel, ctaUrl, severity = "Info" }) {
  const accent =
    severity === "Critical" || severity === "High"
      ? "#ff637f"
      : severity === "Medium"
        ? "#ffae54"
        : "#ac90ff";
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>${escapeHtml(title)}</title></head>
<body style="margin:0;padding:24px;background:#0b0c12;color:#f3f3fa;font-family:Inter,Segoe UI,Arial,sans-serif;">
  <div style="display:none;max-height:0;overflow:hidden;">${escapeHtml(preheader || title)}</div>
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:600px;margin:0 auto;background:#12131d;border:1px solid #252633;border-radius:14px;overflow:hidden;">
    <tr>
      <td style="padding:20px 26px;background:#0e0f17;border-bottom:1px solid #252633;">
        <span style="font-size:20px;font-weight:700;color:#f3f3fa;letter-spacing:-0.04em;">Cyber<span style="color:#a789ff;">Nexus</span></span>
        <span style="float:right;font-size:11px;font-weight:600;color:${accent};border:1px solid ${accent}55;padding:4px 10px;border-radius:99px;">${escapeHtml(severity)}</span>
      </td>
    </tr>
    <tr>
      <td style="padding:26px;">
        <h1 style="margin:0 0 14px;font-size:20px;color:#f3f3fa;">${escapeHtml(title)}</h1>
        ${bodyLines.map((l) => `<p style="margin:0 0 12px;color:#c2c4d4;font-size:14px;line-height:1.6;">${escapeHtml(l)}</p>`).join("")}
        ${ctaLabel && ctaUrl ? `<p style="margin:22px 0 6px;"><a href="${escapeHtml(ctaUrl)}" style="display:inline-block;background:#8757ff;color:#fff;text-decoration:none;font-weight:600;font-size:14px;padding:11px 20px;border-radius:8px;">${escapeHtml(ctaLabel)}</a></p>` : ""}
      </td>
    </tr>
    <tr>
      <td style="padding:16px 26px;background:#0e0f17;border-top:1px solid #252633;color:#818397;font-size:12px;">
        CyberNexus Security Operations Platform · Verify all alerts independently. Do not reply with sensitive credentials.
      </td>
    </tr>
  </table>
</body>
</html>`;
}

export async function flush(db, send) {
  const now = Date.now();
  const pending = await db.all(
    "SELECT * FROM delivery WHERE state='pending' AND retry<=? ORDER BY retry LIMIT 8",
    now,
  );
  for (const r of pending) {
    const [locked] = await db.batch([
      [
        "UPDATE delivery SET retry=? WHERE id=? AND state='pending' AND retry=?",
        now + 180000,
        r.id,
        r.retry,
      ],
    ]);
    if (!locked) continue;
    const attempts = r.attempts + 1;
    let state = "sent";
    let lastError = null;
    try {
      await send(r.id, r);
    } catch (err) {
      state = attempts >= 5 ? "failed" : "pending";
      lastError = String(err?.message || "Delivery failed").slice(0, 200);
    }
    await db.batch([
      [
        "UPDATE delivery SET attempts=?,state=?,retry=?,last_error=? WHERE id=?",
        attempts,
        state,
        Date.now() + 60000 * 2 ** attempts,
        lastError,
        r.id,
      ],
      audit("mailer", "Notification " + state, r.id, lastError || "", r.org_id),
    ]);
  }
}

export async function sendMailMessage({ to, subject, text, html }) {
  const e = process.env;
  const from = e.ALERT_FROM || "security@cybernexus.local";
  if (e.RESEND_API_KEY) {
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${e.RESEND_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ from, to: Array.isArray(to) ? to : [to], subject, text, html }),
      signal: AbortSignal.timeout(15000),
      redirect: "error",
    });
    if (!res.ok) throw new Error(`Resend HTTP ${res.status}`);
    return { provider: "resend", ok: true };
  }
  if (e.SMTP_HOST && e.SMTP_USER && e.SMTP_PASSWORD) {
    const port = Number(e.SMTP_PORT || 465);
    const smtp = nodemailer.createTransport({
      host: e.SMTP_HOST,
      port,
      secure: port === 465,
      auth: { user: e.SMTP_USER, pass: e.SMTP_PASSWORD },
      connectionTimeout: 10000,
      socketTimeout: 30000,
    });
    await smtp.sendMail({ from, to, subject, text, html });
    return { provider: "smtp", ok: true };
  }
  throw new Error("No email transport configured");
}

export function isMailConfigured() {
  const e = process.env;
  return Boolean(
    (e.RESEND_API_KEY && e.ALERT_FROM) ||
      (e.SMTP_HOST && e.ALERT_FROM && e.SMTP_USER && e.SMTP_PASSWORD),
  );
}

export function startMail(db) {
  if (!isMailConfigured() || !process.env.ALERT_TO) return false;
  const origin = process.env.PUBLIC_ORIGIN || `http://127.0.0.1:${process.env.PORT || 8000}`;
  const send = async (id, row) => {
    const to = row?.recipient || process.env.ALERT_TO;
    const subject = row?.subject || "CyberNexus high-risk incident";
    const text = `Open CyberNexus and review incident ${id}. Confirm the evidence independently.`;
    const html = renderEmailTemplate({
      title: subject,
      severity: "High",
      bodyLines: [
        `A high-risk event (${id.slice(0, 8)}) requires security team triage.`,
        "Confirm all findings independently against primary source logs before containment.",
      ],
      ctaLabel: "Open CyberNexus",
      ctaUrl: origin,
    });
    await sendMailMessage({ to, subject, text, html });
  };
  setInterval(
    () => flush(db, send).catch(() => console.error("Mail queue unavailable")),
    15000,
  ).unref();
  return true;
}

export async function testMailConnection() {
  const e = process.env;
  if (e.RESEND_API_KEY) {
    return { ok: true, provider: "resend", message: "Resend API key configured (no test email sent)." };
  }
  if (!e.SMTP_HOST || !e.SMTP_USER || !e.SMTP_PASSWORD) {
    return { ok: false, provider: "none", message: "SMTP or Resend credentials not configured." };
  }
  const port = Number(e.SMTP_PORT || 465);
  const smtp = nodemailer.createTransport({
    host: e.SMTP_HOST,
    port,
    secure: port === 465,
    auth: { user: e.SMTP_USER, pass: e.SMTP_PASSWORD },
    connectionTimeout: 8000,
  });
  await smtp.verify();
  return { ok: true, provider: "smtp", message: `Verified SMTP connection on port ${port}.` };
}

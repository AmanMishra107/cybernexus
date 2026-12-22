import React, { useEffect, useState } from "react";
import { ShieldCheck, KeyRound, Smartphone, LogOut, User } from "lucide-react";
import { call } from "./Enterprise";
import { fmt } from "./data";

export function SecurityAccount({ config, toast }) {
  const [profile, setProfile] = useState(null);
  const [sessions, setSessions] = useState([]);
  const [history, setHistory] = useState([]);
  const [mfaSetup, setMfaSetup] = useState(null);
  const [recoveryCodes, setRecoveryCodes] = useState([]);
  const [mfaCode, setMfaCode] = useState("");
  const [disablePw, setDisablePw] = useState("");
  const [pwForm, setPwForm] = useState({ currentPassword: "", newPassword: "" });
  const [busy, setBusy] = useState(false);

  async function loadAll() {
    try {
      const [p, s, h] = await Promise.all([
        call("profile"),
        call("auth/sessions"),
        call("auth/login-history"),
      ]);
      setProfile(p);
      setSessions(s.sessions || []);
      setHistory(h.history || []);
    } catch (e) {
      toast?.(e.message, true);
    }
  }

  useEffect(() => {
    loadAll();
  }, []);

  async function saveProfile(e) {
    e.preventDefault();
    setBusy(true);
    try {
      await call("profile", {
        displayName: profile.displayName,
        title: profile.title,
        phone: profile.phone,
        timezone: profile.timezone,
        bio: profile.bio,
      });
      toast?.("Profile updated");
    } catch (err) {
      toast?.(err.message, true);
    } finally {
      setBusy(false);
    }
  }

  async function changePassword(e) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await call("auth/change-password", pwForm);
      setPwForm({ currentPassword: "", newPassword: "" });
      toast?.(res.message);
      await loadAll();
    } catch (err) {
      toast?.(err.message, true);
    } finally {
      setBusy(false);
    }
  }

  async function startMfa() {
    setBusy(true);
    try {
      const res = await call("auth/mfa/setup", {});
      setMfaSetup(res);
      setRecoveryCodes([]);
    } catch (err) {
      toast?.(err.message, true);
    } finally {
      setBusy(false);
    }
  }

  async function verifyEnableMfa(e) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await call("auth/mfa/enable", { code: mfaCode });
      setRecoveryCodes(res.recoveryCodes || []);
      setMfaSetup(null);
      setMfaCode("");
      toast?.("MFA enabled — store your recovery codes securely");
      config.user.mfaEnabled = true;
      await loadAll();
    } catch (err) {
      toast?.(err.message, true);
    } finally {
      setBusy(false);
    }
  }

  async function disableMfa(e) {
    e.preventDefault();
    if (!confirm("Disable multi-factor authentication on your account?")) return;
    setBusy(true);
    try {
      await call("auth/mfa/disable", { password: disablePw });
      setDisablePw("");
      config.user.mfaEnabled = false;
      toast?.("MFA disabled");
      await loadAll();
    } catch (err) {
      toast?.(err.message, true);
    } finally {
      setBusy(false);
    }
  }

  async function revoke(id) {
    await call("auth/sessions/revoke", { id });
    toast?.("Session revoked");
    await loadAll();
  }

  async function revokeAll() {
    if (!confirm("Log out from all active devices including this one?")) return;
    await call("auth/sessions/revoke", { all: true });
    location.reload();
  }

  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Account & Security</h1>
          <p>{config.user.email} · Manage profile, password, authenticator app MFA, and active devices.</p>
        </div>
      </div>

      <div className="toolgrid">
        <div className="stack">
          {profile && (
            <form className="box padded stack" onSubmit={saveProfile}>
              <h3 className="flex gap-2 items-center"><User size={18} color="#ac90ff" /> Profile</h3>
              <input
                aria-label="Display name"
                placeholder="Display name"
                value={profile.displayName}
                onChange={(e) => setProfile({ ...profile, displayName: e.target.value })}
              />
              <div className="flex gap-2 flex-wrap">
                <input
                  style={{ flex: 1 }}
                  aria-label="Title"
                  placeholder="Role title (e.g. SOC Analyst)"
                  value={profile.title}
                  onChange={(e) => setProfile({ ...profile, title: e.target.value })}
                />
                <input
                  style={{ flex: 1 }}
                  aria-label="Timezone"
                  placeholder="Timezone (e.g. Asia/Kolkata)"
                  value={profile.timezone}
                  onChange={(e) => setProfile({ ...profile, timezone: e.target.value })}
                />
              </div>
              <textarea
                rows={2}
                aria-label="Bio"
                placeholder="Short bio or shift notes"
                value={profile.bio}
                onChange={(e) => setProfile({ ...profile, bio: e.target.value })}
              />
              <button className="btn primary" disabled={busy}>Save profile</button>
            </form>
          )}

          <form className="box padded stack" onSubmit={changePassword}>
            <h3 className="flex gap-2 items-center"><KeyRound size={18} color="#ac90ff" /> Change password</h3>
            <input
              type="password"
              required
              placeholder="Current password"
              value={pwForm.currentPassword}
              onChange={(e) => setPwForm({ ...pwForm, currentPassword: e.target.value })}
            />
            <input
              type="password"
              required
              minLength={14}
              placeholder="New password (14+ characters)"
              value={pwForm.newPassword}
              onChange={(e) => setPwForm({ ...pwForm, newPassword: e.target.value })}
            />
            <button className="btn" disabled={busy}>Update password</button>
          </form>

          <section className="box padded stack">
            <div className="flex justify-between items-center">
              <h3 className="flex gap-2 items-center"><Smartphone size={18} color="#ac90ff" /> Multi-factor authentication (TOTP)</h3>
              <span className={"pill " + (config.user.mfaEnabled ? "ok" : "warn")}>
                {config.user.mfaEnabled ? "Enabled" : "Disabled"}
              </span>
            </div>

            {!config.user.mfaEnabled && !mfaSetup && (
              <button className="btn primary" disabled={busy} onClick={startMfa}>
                <ShieldCheck /> Set up authenticator app
              </button>
            )}

            {mfaSetup && (
              <form className="stack" onSubmit={verifyEnableMfa}>
                <small>Scan this QR code in Google Authenticator, Authy, 1Password, or Microsoft Authenticator:</small>
                <div className="qrWrap">
                  <img src={mfaSetup.qrDataUrl} alt="Authenticator MFA QR code" width={180} height={180} />
                </div>
                <small>Manual key:</small>
                <pre className="codeBlock">{mfaSetup.secret}</pre>
                <input
                  required
                  pattern="\d{6}"
                  maxLength={6}
                  placeholder="Enter 6-digit code to confirm"
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                />
                <div className="flex gap-2">
                  <button className="btn primary" disabled={busy}>Verify & enable MFA</button>
                  <button type="button" className="btn" onClick={() => setMfaSetup(null)}>Cancel</button>
                </div>
              </form>
            )}

            {recoveryCodes.length > 0 && (
              <div className="stack">
                <strong style={{ color: "#ffae54" }}>Save these one-time recovery codes now (shown once):</strong>
                <pre className="codeBlock">{recoveryCodes.join("\n")}</pre>
              </div>
            )}

            {config.user.mfaEnabled && (
              <form className="flex gap-2 flex-wrap" onSubmit={disableMfa}>
                <input
                  type="password"
                  required
                  style={{ flex: 1 }}
                  placeholder="Confirm password to disable MFA"
                  value={disablePw}
                  onChange={(e) => setDisablePw(e.target.value)}
                />
                <button className="btn danger" disabled={busy}>Disable MFA</button>
              </form>
            )}
          </section>
        </div>

        <aside className="stack">
          <section className="box padded stack">
            <div className="flex justify-between items-center">
              <h3>Active devices</h3>
              <button className="btn danger" onClick={revokeAll}>
                <LogOut /> Log out all
              </button>
            </div>
            {sessions.map((s) => (
              <div className="person" key={s.id}>
                <div>
                  <b>{s.deviceLabel} {s.current && <span className="pill ok">Current</span>}</b>
                  <small>Last active {fmt(s.lastSeen)} · {s.rememberMe ? "Remembered" : "Standard"}</small>
                </div>
                {!s.current && (
                  <button className="btn" onClick={() => revoke(s.id)}>Revoke</button>
                )}
              </div>
            ))}
          </section>

          <section className="box padded stack">
            <h3>Login history</h3>
            {!history.length && <small>No login events recorded yet.</small>}
            {history.slice(0, 15).map((h) => (
              <div className="person" key={h.id}>
                <div>
                  <b>{h.event}</b>
                  <small>{fmt(h.created)}</small>
                </div>
                <span className={"pill " + (h.success ? "ok" : "bad")}>{h.success ? "OK" : "Fail"}</span>
              </div>
            ))}
          </section>
        </aside>
      </div>
    </>
  );
}

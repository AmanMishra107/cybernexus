import React, { useEffect, useState } from "react";
import {
  Activity,
  Database,
  Mail,
  ShieldCheck,
  RefreshCw,
  Trash2,
  Cpu,
  KeyRound,
  CheckCircle2,
  AlertTriangle,
} from "lucide-react";
import { call } from "./Enterprise";
import { fmt } from "./data";
import { MODEL_INFO } from "./analyze";

export function AdminPanel({ toast }) {
  const [tab, setTab] = useState("overview");
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [threshold, setThreshold] = useState(70);
  const [retentionDays, setRetentionDays] = useState(90);

  async function load() {
    setBusy(true);
    setError("");
    try {
      const res = await call("admin/overview");
      setData(res);
      setThreshold(res.settings?.alert_threshold ?? 70);
      setRetentionDays(res.settings?.retention_days ?? 90);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function saveSettings(e) {
    e.preventDefault();
    setBusy(true);
    try {
      await call("admin/settings", {
        alert_threshold: Number(threshold),
        retention_days: Number(retentionDays),
      });
      toast?.("Settings saved");
      await load();
    } catch (err) {
      toast?.(err.message, true);
    } finally {
      setBusy(false);
    }
  }

  async function runRetention() {
    if (!confirm(`Purge expired sessions, caches, and read notifications older than ${retentionDays} days?`)) return;
    setBusy(true);
    try {
      const res = await call("admin/retention", { days: Number(retentionDays) });
      toast?.(`Cleanup complete: ${res.cleaned.expiredSessions} sessions, ${res.cleaned.expiredCache} cache entries pruned.`);
      await load();
    } catch (err) {
      toast?.(err.message, true);
    } finally {
      setBusy(false);
    }
  }

  async function testMail() {
    setBusy(true);
    try {
      const res = await call("admin/test-mail", {});
      toast?.(res.message, !res.ok);
    } catch (err) {
      toast?.(err.message, true);
    } finally {
      setBusy(false);
    }
  }

  async function revokeSession(id) {
    if (!confirm("Revoke this active session?")) return;
    try {
      await call("admin/sessions/revoke", { id });
      toast?.("Session revoked");
      await load();
    } catch (err) {
      toast?.(err.message, true);
    }
  }

  const modelEval = MODEL_INFO.evaluation;
  const cm = modelEval.confusion || [[0, 0], [0, 0]];

  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Administration</h1>
          <p>System health, integrations, governance, retention, API usage, and ML model evaluation.</p>
        </div>
        <button className="btn" disabled={busy} onClick={load}>
          <RefreshCw className={busy ? "animate-spin" : ""} />
          Refresh
        </button>
      </div>

      <div className="tabs" role="tablist">
        {[
          ["overview", "Health & Settings"],
          ["integrations", "Integrations"],
          ["sessions", "Sessions & Logins"],
          ["usage", "API & AI Usage"],
          ["model", "ML Evaluation"],
        ].map(([id, label]) => (
          <button
            key={id}
            role="tab"
            aria-selected={tab === id}
            className={"tab " + (tab === id ? "active" : "")}
            onClick={() => setTab(id)}
          >
            {label}
          </button>
        ))}
      </div>

      {error && <p className="error mb-4" role="alert">{error}</p>}
      {!data && !error && <div className="box padded skeleton" style={{ height: 180 }} />}

      {data && tab === "overview" && (
        <>
          <div className="kpiMini">
            <div className="box padded">
              <small className="flex gap-2 items-center"><Database size={14} /> Database</small>
              <h3 className="mt-2">{data.database?.engine || "OK"}</h3>
              <small>{data.database?.latencyMs ?? 0} ms ping</small>
            </div>
            <div className="box padded">
              <small className="flex gap-2 items-center"><Activity size={14} /> Version</small>
              <h3 className="mt-2">v{data.version}</h3>
              <small>{data.memory ? `${data.memory.rssMb} MB RSS` : "Managed"}</small>
            </div>
            <div className="box padded">
              <small>Total Scans</small>
              <h3 className="mt-2">{Number(data.counts?.scans_total || 0).toLocaleString()}</h3>
              <small>{Number(data.counts?.incidents_total || 0)} incidents</small>
            </div>
            <div className="box padded">
              <small>Active Sessions</small>
              <h3 className="mt-2">{Number(data.counts?.active_sessions || 0)}</h3>
              <small>{Number(data.counts?.members_total || 0)} members</small>
            </div>
            <div className="box padded">
              <small>Intel Entries</small>
              <h3 className="mt-2">{Number(data.counts?.intel_total || 0)}</h3>
              <small>{Number(data.counts?.reports_total || 0)} reports</small>
            </div>
          </div>

          <div className="toolgrid">
            <form className="box padded stack" onSubmit={saveSettings}>
              <h3>Alert thresholds & retention</h3>
              <label className="stack" style={{ gap: 6 }}>
                <small>Auto-incident risk score threshold (35–100)</small>
                <input
                  type="number"
                  min={35}
                  max={100}
                  value={threshold}
                  onChange={(e) => setThreshold(e.target.value)}
                />
              </label>
              <label className="stack" style={{ gap: 6 }}>
                <small>Data retention window (days, 7–3650)</small>
                <input
                  type="number"
                  min={7}
                  max={3650}
                  value={retentionDays}
                  onChange={(e) => setRetentionDays(e.target.value)}
                />
              </label>
              <div className="flex gap-2 flex-wrap">
                <button className="btn primary" disabled={busy}>Save policy</button>
                <button type="button" className="btn danger" disabled={busy} onClick={runRetention}>
                  <Trash2 /> Run retention cleanup
                </button>
              </div>
            </form>

            <aside className="box padded stack">
              <h3>Security posture summary</h3>
              <small>Database isolation: tenant-scoped queries + optional PostgreSQL RLS (`drizzle/supabase_rls.sql`).</small>
              <small>All stored provider keys are masked and never transmitted to browsers.</small>
              <small>Audit log entries recorded: <strong>{Number(data.counts?.audit_total || 0).toLocaleString()}</strong></small>
            </aside>
          </div>
        </>
      )}

      {data && tab === "integrations" && (
        <section className="box padded stack">
          <h3>Configured providers (secrets masked)</h3>
          <div className="flex gap-2 flex-wrap">
            <button className="btn" disabled={busy} onClick={testMail}>
              <Mail /> Test email transport
            </button>
          </div>
          <div className="tableWrap">
            <table>
              <thead>
                <tr>
                  <th>Provider</th>
                  <th>Status</th>
                  <th>Configuration</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(data.integrations || {}).map(([name, info]) => {
                  const ok = info.configured ?? info.ok;
                  return (
                    <tr key={name} style={{ cursor: "default" }}>
                      <td><strong>{name}</strong></td>
                      <td>
                        <span className={"pill " + (ok ? "ok" : "warn")}>
                          {ok ? <><CheckCircle2 size={12} style={{ marginRight: 4 }} />Configured</> : <><AlertTriangle size={12} style={{ marginRight: 4 }} />Not configured</>}
                        </span>
                      </td>
                      <td>
                        <small>
                          {info.keyMasked || info.host || info.model || info.message || "Set server environment variable"}
                        </small>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {data && tab === "sessions" && (
        <div className="stack">
          <section className="box padded stack">
            <h3>Active sessions ({data.activeSessions?.length || 0})</h3>
            {!data.activeSessions?.length && <small>No active sessions.</small>}
            {data.activeSessions?.map((s) => (
              <div className="person" key={s.id}>
                <div>
                  <b>{s.email}</b>
                  <small>{s.device_label || "Unknown"} · IP hash {s.ip_hash || "—"} · Last seen {fmt(s.last_seen || s.expires)}</small>
                </div>
                <button className="btn danger" onClick={() => revokeSession(s.id)}>Revoke</button>
              </div>
            ))}
          </section>

          <section className="box padded stack">
            <h3>Recent login history</h3>
            {data.loginHistory?.slice(0, 30).map((h) => (
              <div className="person" key={h.id}>
                <div>
                  <b>{h.email}</b>
                  <small>{h.event} · {fmt(h.created)} {h.detail ? `· ${h.detail}` : ""}</small>
                </div>
                <span className={"pill " + (h.success ? "ok" : "bad")}>{h.success ? "Success" : "Failed"}</span>
              </div>
            ))}
          </section>
        </div>
      )}

      {data && tab === "usage" && (
        <section className="box padded stack">
          <h3>Provider & AI token usage</h3>
          {!data.usage?.length ? (
            <small>No external provider requests recorded yet.</small>
          ) : (
            <div className="tableWrap">
              <table>
                <thead>
                  <tr>
                    <th>Provider</th>
                    <th>Calls</th>
                    <th>Cache Hits</th>
                    <th>Tokens In / Out</th>
                    <th>Est. Cost (USD)</th>
                  </tr>
                </thead>
                <tbody>
                  {data.usage.map((u) => (
                    <tr key={u.provider} style={{ cursor: "default" }}>
                      <td><strong>{u.provider}</strong></td>
                      <td>{u.calls}</td>
                      <td>{u.cache_hits}</td>
                      <td>{Number(u.tokens_in || 0).toLocaleString()} / {Number(u.tokens_out || 0).toLocaleString()}</td>
                      <td>${(Number(u.cost_micros || 0) / 1000000).toFixed(4)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {tab === "model" && (
        <section className="box padded stack">
          <div className="flex items-center gap-3">
            <Cpu color="#ac90ff" />
            <div>
              <h3>Phishing URL classifier evaluation</h3>
              <small>Version: {MODEL_INFO.version} · {MODEL_INFO.trees} decision trees · Dataset: UCI PhiUSIIL (inert string features)</small>
            </div>
          </div>
          <div className="kpiMini">
            <div className="box padded">
              <small>Training rows</small>
              <h3 className="mt-1">{Number(modelEval.train || 0).toLocaleString()}</h3>
            </div>
            <div className="box padded">
              <small>Validation rows</small>
              <h3 className="mt-1">{Number(modelEval.test || 0).toLocaleString()}</h3>
            </div>
            <div className="box padded">
              <small>Precision</small>
              <h3 className="mt-1">{((modelEval.precision || 0) * 100).toFixed(1)}%</h3>
            </div>
            <div className="box padded">
              <small>Recall</small>
              <h3 className="mt-1">{((modelEval.recall || 0) * 100).toFixed(1)}%</h3>
            </div>
          </div>
          <div>
            <h3 className="mb-2">Confusion matrix (validation split)</h3>
            <div className="tableWrap">
              <table>
                <thead>
                  <tr>
                    <th>Actual \ Predicted</th>
                    <th>Legitimate</th>
                    <th>Phishing</th>
                  </tr>
                </thead>
                <tbody>
                  <tr style={{ cursor: "default" }}>
                    <td><strong>Legitimate</strong></td>
                    <td>TN: {Number(cm[0]?.[0] || 0).toLocaleString()}</td>
                    <td>FP: {Number(cm[0]?.[1] || 0).toLocaleString()}</td>
                  </tr>
                  <tr style={{ cursor: "default" }}>
                    <td><strong>Phishing</strong></td>
                    <td>FN: {Number(cm[1]?.[0] || 0).toLocaleString()}</td>
                    <td>TP: {Number(cm[1]?.[1] || 0).toLocaleString()}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
          <small>
            Metrics above come directly from the embedded `src/model.json` evaluation artifact. To retrain with balanced class weights, threshold tuning, and model comparison (Random Forest, Logistic Regression, optional XGBoost/LightGBM), run <code>python scripts/train.py path/to/PhiUSIIL.zip</code>. Do not automate blocking solely on ML scores.
          </small>
        </section>
      )}
    </>
  );
}

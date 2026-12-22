import React, { useEffect, useState } from "react";
import {
  ShieldCheck,
  LogOut,
  Plus,
  RefreshCw,
  Download,
  RotateCw,
  LayoutList,
  Kanban,
  Send,
  AlertTriangle,
} from "lucide-react";
import { Modal, Select, Badge, DownloadPDF } from "./common";
import { fmt, since } from "./data";

export async function call(path, body, methodOverride) {
  const method = methodOverride || (body !== undefined ? "POST" : "GET");
  const r = await fetch("/api/" + path, {
    method,
    cache: "no-store",
    headers: { "X-CyberNexus": "1", "Content-Type": "application/json" },
    body: body !== undefined && method !== "GET" ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(25000),
  });
  const obj = await r.json().catch(() => null);
  if (
    r.status === 401 &&
    !["login", "register", "signup", "forgot-password", "reset-password", "verify-email"].includes(path)
  ) {
    location.reload();
  }
  if (!r.ok || !obj) {
    throw Error(obj?.error || "Service unavailable. Check the connection and try again.");
  }
  return obj;
}

export function Gate({ app: App }) {
  const [config, set] = useState();
  const [error, fail] = useState("");

  useEffect(() => {
    call("config")
      .then(set)
      .catch((e) => fail(e.message));
  }, []);

  if (config?.user) return <App config={config} />;

  return (
    <div className="gate">
      <div className="box padded stack" style={{ width: "min(100%, 420px)" }}>
        <div className="brand">
          <img src="/mark.svg" width="35" alt="" />
          <span>
            Cyber<span>Nexus</span>
          </span>
        </div>
        {!error ? (
          <p>Opening workspace…</p>
        ) : (
          <>
            <p className="error" role="alert">{error}</p>
            <button type="button" className="btn primary" onClick={() => location.reload()}>
              Reconnect
            </button>
          </>
        )}
      </div>
    </div>
  );
}

const CLOSED_STATUSES = ["Resolved", "Closed", "False positive"];
const closed = (s) => CLOSED_STATUSES.includes(s);
const STATUS_LIST = [
  "Open",
  "Assigned",
  "Investigating",
  "Contained",
  "Remediated",
  "Resolved",
  "Closed",
  "False positive",
];
const KANBAN_COLS = ["Open", "Assigned", "Investigating", "Contained", "Resolved"];
const PRIORITIES = ["Critical", "High", "Normal", "Low"];
const options = (items) => Object.fromEntries(items.map((s) => [s, s]));

export function Timeline({ events }) {
  return (
    <div>
      {!events.length && <p>No activity yet.</p>}
      {events.map((e) => (
        <div key={e.id} className="event">
          <b>{e.action}</b>
          <small>
            {fmt(e.created)} · {e.actor} · {String(e.object_id || "").slice(0, 8)}
          </small>
          {e.note && <p>{e.note}</p>}
        </div>
      ))}
    </div>
  );
}

function CaseForm({ item, members, run, write, open, close, toast }) {
  const [statusNow, change] = useState(item.status);
  const [assigned, set] = useState(item.assignee);
  const [priority, setPriority] = useState(item.priority || "Normal");
  const [escalated, setEscalated] = useState(Boolean(item.escalated));
  const [details, load] = useState();
  const [note, edit] = useState("");
  const [comment, setComment] = useState("");
  const [error, fail] = useState("");
  const [busy, wait] = useState(false);

  async function loadDetail() {
    try {
      load(await call("case/" + item.id));
    } catch (e) {
      fail(e.message);
    }
  }
  useEffect(() => {
    loadDetail();
  }, [item.id]);

  const people = members.filter((m) => !m.pending && !["viewer", "disabled"].includes(m.role));

  async function submit(e) {
    e.preventDefault();
    wait(true);
    fail("");
    try {
      await run("update", {
        id: item.id,
        version: item.version,
        status: statusNow,
        assignee: assigned,
        priority,
        escalated,
        note,
      });
      toast?.("Incident updated");
      close();
    } catch (e) {
      fail(e.message);
      wait(false);
    }
  }

  async function addComment(e) {
    e.preventDefault();
    if (!comment.trim()) return;
    try {
      await call(`case/${item.id}/comments`, { body: comment.trim() });
      setComment("");
      await loadDetail();
      toast?.("Comment added");
    } catch (err) {
      fail(err.message);
    }
  }

  return (
    <Modal title={"Incident · " + item.id.slice(0, 8)} close={close}>
      <div className="stack">
        <div>
          <div className="flex items-center gap-2 flex-wrap mb-1">
            <Badge score={{ High: 70, Medium: 35, Low: 0 }[item.severity]} />
            <span className="pill">{item.priority || "Normal"} priority</span>
            {escalated && <span className="pill bad"><AlertTriangle size={11} style={{ marginRight: 3 }} />Escalated</span>}
            {item.reopen_count > 0 && <span className="pill warn">Reopened ×{item.reopen_count}</span>}
          </div>
          <h3>{item.title}</h3>
          <small>SLA due {fmt(item.due)} · Created {fmt(item.created)}</small>
        </div>

        {details && (
          <div className="flex flex-wrap gap-2">
            <button type="button" className="btn" onClick={() => { close(); open(details.record); }}>
              Review evidence
            </button>
            <DownloadPDF rows={[details.record]} />
          </div>
        )}

        {write && (
          <form className="stack" onSubmit={submit}>
            <div className="flex gap-2 flex-wrap">
              <Select label="Status" value={statusNow} options={options(STATUS_LIST)} onChange={change} />
              <Select label="Priority" value={priority} options={options(PRIORITIES)} onChange={setPriority} />
              <Select
                label="Assign to"
                value={assigned}
                options={{ "": "Unassigned", ...Object.fromEntries(people.map((m) => [m.id, m.email])) }}
                onChange={set}
              />
            </div>
            <label className="flex items-center gap-2" style={{ fontSize: "0.85rem" }}>
              <input type="checkbox" checked={escalated} onChange={(e) => setEscalated(e.target.checked)} />
              Flag as escalated incident
            </label>
            <textarea
              placeholder="Investigation notes or resolution summary…"
              maxLength="900"
              value={note}
              onChange={(e) => edit(e.target.value)}
              required={closed(statusNow)}
              aria-label="Investigation notes"
            />
            <button disabled={busy} className="btn primary">Save update</button>
          </form>
        )}

        {error && <p role="alert" className="error">{error}</p>}

        <h3>Investigation comments ({details?.comments?.length || 0})</h3>
        <div className="stack" style={{ gap: 8 }}>
          {details?.comments?.map((c) => (
            <div className="commentBox" key={c.id}>
              <small><b>{c.author_email}</b> · {fmt(c.created)}</small>
              <p style={{ marginTop: 4, color: "#e5e6f2" }}>{c.body}</p>
            </div>
          ))}
          {write && (
            <form className="flex gap-2" onSubmit={addComment}>
              <input
                placeholder="Add a comment…"
                value={comment}
                onChange={(e) => setComment(e.target.value)}
                aria-label="Add incident comment"
              />
              <button className="btn" disabled={!comment.trim()}><Send size={15} /></button>
            </form>
          )}
        </div>

        <h3>Audit timeline</h3>
        {details && <Timeline events={details.events} />}
      </div>
    </Modal>
  );
}

export function Operations({ state, view, config, refresh, open, go, selected, reset, toast }) {
  const [filter, set] = useState("Active");
  const [layout, setLayout] = useState("table");
  const [q, search] = useState("");
  const [item, pick] = useState(null);
  const [error, fail] = useState("");
  const [token, show] = useState("");
  const [role, choose] = useState("security_analyst");
  const [busy, wait] = useState(false);

  const { cases, members, events, sources, delivery } = state;
  const admin = ["owner", "admin", "org_admin", "platform_admin"].includes(state.role);
  const write = state.role !== "viewer";
  const active = cases.filter((c) => !closed(c.status));
  const visible = cases.filter(
    (c) =>
      ((filter === "Active" && !closed(c.status)) || filter === "All" || filter === c.status) &&
      [c.id, c.title, c.severity, c.priority || ""].join(" ").toLowerCase().includes(q.toLowerCase()),
  );

  // Incident metrics (MTTA, MTTR)
  const resolvedWithTimes = cases.filter((c) => c.resolved_at && c.created);
  const avgMttrMin = resolvedWithTimes.length
    ? Math.round(resolvedWithTimes.reduce((s, c) => s + (c.resolved_at - c.created), 0) / resolvedWithTimes.length / 60000)
    : null;
  const ackWithTimes = cases.filter((c) => c.acknowledged_at && c.created);
  const avgMttaMin = ackWithTimes.length
    ? Math.round(ackWithTimes.reduce((s, c) => s + (c.acknowledged_at - c.created), 0) / ackWithTimes.length / 60000)
    : null;

  useEffect(() => {
    if (selected) {
      pick(cases.find((c) => c.scan === selected));
      reset();
    }
  }, [selected]);

  async function run(path, body) {
    const result = await call(path, body);
    if (result.token) show(result.token);
    await refresh();
    return result;
  }
  async function act(path, body) {
    fail("");
    wait(true);
    try {
      await run(path, body);
    } catch (e) {
      fail(e.message);
    } finally {
      wait(false);
    }
  }
  async function archive() {
    wait(true);
    fail("");
    try {
      const all = [];
      let after = "";
      do {
        const part = await call("archive?after=" + encodeURIComponent(after));
        all.push(...part);
        after = part.length === 500 ? part.at(-1).id : "";
      } while (after);
      const link = document.createElement("a");
      link.href = URL.createObjectURL(new Blob([JSON.stringify(all, null, 2)], { type: "application/json" }));
      link.download = "CyberNexus-team-scans.json";
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 5000);
    } catch (e) {
      fail(e.message);
    } finally {
      wait(false);
    }
  }

  return (
    <>
      <div className="pagehead">
        <div>
          <h1>{{ cases: "Incidents", audit: "Audit log", team: "Team & access", sources: "Monitoring" }[view]}</h1>
          <p>{config.user.email} · {state.role} · Real-time sync active</p>
        </div>
        <div className="flex gap-2">
          {view === "cases" && (
            <>
              <button className={"btn " + (layout === "table" ? "primary" : "")} onClick={() => setLayout("table")} aria-label="Table view">
                <LayoutList size={16} /> Table
              </button>
              <button className={"btn " + (layout === "kanban" ? "primary" : "")} onClick={() => setLayout("kanban")} aria-label="Kanban view">
                <Kanban size={16} /> Board
              </button>
            </>
          )}
          <button className="btn" disabled={busy} onClick={() => refresh()}>
            <RefreshCw /> Refresh
          </button>
        </div>
      </div>

      {error && <p className="error mb-4">{error}</p>}

      {view === "cases" && (
        <>
          <div className="kpiMini">
            {[
              ["Active", active.length],
              ["High risk", active.filter((c) => c.severity === "High").length],
              ["Overdue", active.filter((c) => c.due < Date.now()).length],
              ["Resolved", cases.filter((c) => ["Resolved", "Closed"].includes(c.status)).length],
              ["Avg MTTA", avgMttaMin !== null ? `${avgMttaMin}m` : "—"],
              ["Avg MTTR", avgMttrMin !== null ? `${avgMttrMin}m` : "—"],
            ].map(([s, n]) => (
              <div className="box padded" key={s}>
                <small>{s}</small>
                <h2 className="number" style={{ fontSize: "1.65rem", margin: "8px 0 0" }}>{n}</h2>
              </div>
            ))}
          </div>

          <section className="box mb-5">
            <div className="filters">
              <input
                type="search"
                aria-label="Search incidents"
                placeholder="Find by ID, target, priority or risk…"
                value={q}
                onChange={(e) => search(e.target.value)}
              />
              <Select options={options(["Active", "All", ...STATUS_LIST])} value={filter} onChange={set} label="Incident status" />
            </div>

            {layout === "table" ? (
              <>
                {!visible.length && (
                  <div className="empty">
                    <ShieldCheck />
                    No matching incidents.
                    {write && <button className="btn" onClick={() => go("log")}>Analyze a log</button>}
                  </div>
                )}
                {visible.map((c) => (
                  <button key={c.id} className="caseRow" onClick={() => pick(c)}>
                    <span>
                      <strong>{c.title}</strong>
                      <small>
                        {c.id.slice(0, 8)} · {c.priority || "Normal"} · {members.find((m) => m.id === c.assignee)?.email || "Unassigned"}
                      </small>
                    </span>
                    <Badge score={{ High: 70, Medium: 35, Low: 0 }[c.severity]} />
                    <span>{c.status}</span>
                    <small className={!closed(c.status) && Date.now() > c.due ? "error" : ""}>
                      {closed(c.status) ? "Updated " + fmt(c.updated) : "Due " + fmt(c.due)}
                    </small>
                  </button>
                ))}
              </>
            ) : (
              <div className="padded">
                <div className="kanban">
                  {KANBAN_COLS.map((col) => {
                    const colItems = visible.filter((c) =>
                      col === "Resolved"
                        ? CLOSED_STATUSES.includes(c.status)
                        : col === "Contained"
                          ? ["Contained", "Remediated"].includes(c.status)
                          : c.status === col,
                    );
                    return (
                      <div className="kanbanCol" key={col}>
                        <div className="kanbanHead">
                          <span>{col}</span>
                          <span className="pill">{colItems.length}</span>
                        </div>
                        {colItems.map((c) => (
                          <button className="kanbanCard" key={c.id} onClick={() => pick(c)}>
                            <div className="flex justify-between items-center w-full">
                              <Badge score={{ High: 70, Medium: 35, Low: 0 }[c.severity]} />
                              <small>{c.id.slice(0, 6)}</small>
                            </div>
                            <strong style={{ fontSize: "0.86rem" }}>{c.title}</strong>
                            <small>{c.priority || "Normal"} · {members.find((m) => m.id === c.assignee)?.email?.split("@")[0] || "Unassigned"}</small>
                          </button>
                        ))}
                        {!colItems.length && <small>Empty</small>}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </section>

          {item && (
            <CaseForm
              item={item}
              members={members}
              open={open}
              run={run}
              write={write}
              toast={toast}
              close={() => pick(null)}
            />
          )}
        </>
      )}

      {view === "audit" && (
        <div className="box padded stack">
          <h3>Recent audit trail (latest 200 events)</h3>
          <Timeline events={events} />
        </div>
      )}

      {view === "team" && (
        <section className="box padded stack">
          <h3>Workspace members</h3>
          <p>
            Supports 5 roles: Platform Administrator, Organization Administrator, Security Analyst, Incident Responder, and Viewer. Role changes revoke active sessions immediately.
          </p>
          {members.map((m) => (
            <div className="person" key={m.id}>
              <div>
                <b>{m.display_name || m.email}</b>{" "}
                {m.mfa_enabled ? <span className="pill ok">MFA</span> : <span className="pill warn">No MFA</span>}
                <small>{m.email} · {m.pending ? "Invitation pending" : m.role}</small>
              </div>
              {["owner", "platform_admin"].includes(state.role) && m.role !== "owner" && (
                <>
                  <Select
                    label={"Access for " + m.email}
                    options={options(["org_admin", "security_analyst", "incident_responder", "viewer", "disabled"])}
                    value={m.role === "admin" ? "org_admin" : m.role === "analyst" ? "security_analyst" : m.role}
                    onChange={(nextRole) => {
                      if (confirm(`Change access and revoke current sessions for ${m.email}?`)) {
                        act("role", { id: m.id, role: nextRole });
                      }
                    }}
                  />
                  {!!m.pending && m.role !== "disabled" && (
                    <button className="btn" onClick={() => act("reissue", { id: m.id })}>Replace code</button>
                  )}
                </>
              )}
            </div>
          ))}
          {config.self && admin && (
            <form
              className="stack"
              onSubmit={(e) => {
                e.preventDefault();
                act("invite", { email: e.target.address.value, role });
              }}
            >
              <h3>Invite a member</h3>
              <input type="email" required placeholder="Work email" aria-label="Work email" name="address" />
              <div className="flex flex-wrap gap-3">
                <Select
                  label="Invitation role"
                  value={role}
                  options={options(
                    ["owner", "platform_admin"].includes(state.role)
                      ? ["security_analyst", "incident_responder", "viewer", "org_admin"]
                      : ["security_analyst", "incident_responder", "viewer"],
                  )}
                  onChange={choose}
                />
                <button className="btn primary" disabled={busy}>Create invitation</button>
              </div>
            </form>
          )}
          <div className="flex flex-wrap gap-2">
            <button className="btn" disabled={busy} onClick={archive}>
              <Download /> Export team scan archive (JSON)
            </button>
            {config.self && config.authEnabled && (
              <button className="btn" onClick={async () => { await call("logout", {}); location.reload(); }}>
                <LogOut /> Sign out
              </button>
            )}
          </div>
        </section>
      )}

      {view === "sources" && (
        <div className="toolgrid">
          <div className="box padded stack">
            <h3>Authorized log collectors</h3>
            <p>
              Issue a dedicated token per collector. Tokens expire after 90 days and can be rotated or revoked immediately. Collectors send aggregate counts only.
            </p>
            {config.self && admin && (
              <form
                className="flex gap-2 flex-wrap"
                onSubmit={(e) => {
                  e.preventDefault();
                  act("source", { name: e.target.label.value });
                  e.target.reset();
                }}
              >
                <input name="label" required maxLength={100} aria-label="Collector name" placeholder="Collector name (e.g. prod-auth-01)" />
                <button className="btn primary" disabled={busy}><Plus /> Issue token</button>
              </form>
            )}
            {sources.map((s) => (
              <div className="person" key={s.id}>
                <div>
                  <b>{s.name}</b>
                  <small>
                    {!s.enabled
                      ? "Revoked"
                      : s.expires < Date.now()
                        ? "Expired"
                        : !s.seen
                          ? "Awaiting heartbeat"
                          : (Date.now() - s.seen < 120000 ? "Online" : "Stale") + " · " + since(s.seen)}
                    {s.event_count ? ` · ${s.event_count} batches` : ""}
                  </small>
                </div>
                {admin && !!s.enabled && (
                  <div className="flex gap-2">
                    <button className="btn" onClick={() => act("source/rotate", { id: s.id })} title="Rotate token">
                      <RotateCw size={15} /> Rotate
                    </button>
                    <button className="btn danger" onClick={() => { if (confirm("Revoke this collector?")) act("revoke", { id: s.id }); }}>
                      Revoke
                    </button>
                  </div>
                )}
              </div>
            ))}
            {write && <button className="btn" onClick={() => go("log")}>Analyze log file</button>}
          </div>

          <aside className="box padded stack">
            <h3>Notification delivery queue</h3>
            <p>
              {config.mail
                ? "High-risk events are queued for SMTP/Resend delivery with exponential backoff."
                : "Email transport is not configured. High-risk incidents still appear in Incidents and the in-app bell."}
            </p>
            {!delivery.length && <small>No queued deliveries.</small>}
            {delivery.map((r) => (
              <div className="person" key={r.id}>
                <div>
                  <b>{r.id.slice(0, 8)} · {r.state}</b>
                  <small>{r.attempts} attempts {r.last_error ? `· ${r.last_error}` : ""}</small>
                </div>
                <span className={"pill " + (r.state === "sent" ? "ok" : r.state === "failed" ? "bad" : "warn")}>{r.state}</span>
              </div>
            ))}
          </aside>
        </div>
      )}

      {token && (
        <Modal title={view === "team" ? "Invitation created" : "Collector token"} close={() => show("")}>
          <p>
            {view === "team"
              ? "Valid for 24 hours. Share securely with the invited member."
              : "Store this securely as CN_TOKEN."} The code is shown once.
          </p>
          <pre className="token">{token}</pre>
          <button className="btn primary" onClick={() => show("")}>Done</button>
        </Modal>
      )}
    </>
  );
}

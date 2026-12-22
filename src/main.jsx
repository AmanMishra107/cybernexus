import { Gate, Operations, call } from "./Enterprise";
import { AdminPanel } from "./Admin";
import { SecurityAccount } from "./SecurityAccount";
import {
  ShieldAlert,
  Radio,
  Users,
  History,
  LogOut,
  ShieldCheck,
  Database,
  ChevronsUpDown,
  Check,
  Trash2,
  LayoutDashboard,
  PanelLeft,
  Menu,
  Globe2,
  FileText,
  Settings,
  Sparkles,
  Search,
  Bell,
  Plus,
  CalendarDays,
  ChevronDown,
  SlidersHorizontal,
  UserCog,
} from "lucide-react";
import React, { useState, useEffect, useMemo, useRef, useCallback } from "react";
import { createRoot } from "react-dom/client";
import "@fontsource-variable/inter";
import "@fontsource-variable/space-grotesk";
import "./style.css";
import { types, Modal, Select, Table, Type, Badge } from "./common";
import { Metrics, MetricsSkeleton, Activity, Breakdown } from "./Charts";
import Globe from "./Globe";
import { Scanner, Reports, Detail, Intel, Assistant } from "./Tools";
import { windows, hours, group, demo, regions, fmt } from "./data";

const pages = {
  home: [LayoutDashboard, "Dashboard"],
  intel: [Globe2, "Threat intelligence"],
  reports: [FileText, "Reports"],
  cases: [ShieldAlert, "Incidents"],
  sources: [Radio, "Monitoring"],
  audit: [History, "Audit log"],
  team: [Users, "Team & access"],
  admin: [SlidersHorizontal, "Administration"],
  account: [UserCog, "Account & MFA"],
  ...types,
  assistant: [Sparkles, "AI assistant"],
  settings: [Settings, "Settings"],
};

let storagePrefix = "cn.";
function get(k, init) {
  try {
    return JSON.parse(localStorage.getItem(storagePrefix + k)) ?? init;
  } catch {
    return init;
  }
}
function store(k, data) {
  try {
    localStorage.setItem(storagePrefix + k, JSON.stringify(data));
    return true;
  } catch {
    return false;
  }
}

const RANGE_MAP = { 1: "1h", 24: "24h", 168: "7d", 720: "30d", 2160: "90d" };

function App({ config }) {
  storagePrefix = config.self ? "cn." + config.user.id + "." : "cn.";
  const isAdmin = ["owner", "admin", "org_admin", "platform_admin"].includes(config.user.role);

  const [state, bind] = useState({
    members: [],
    events: [],
    cases: [],
    records: [],
    sources: [],
    delivery: [],
    unreadNotifications: 0,
    role: config.user.role,
  });
  const [dashboard, setDashboard] = useState(null);
  const [dashLoading, setDashLoading] = useState(false);
  const [liveStatus, setLiveStatus] = useState("polling");
  const [notifs, setNotifs] = useState([]);
  const [notifFilter, setNotifFilter] = useState("");
  const [toasts, setToasts] = useState([]);

  const toast = useCallback((msg, isError = false) => {
    const id = Math.random().toString(36).slice(2);
    setToasts((list) => [...list.slice(-3), { id, msg, isError }]);
    setTimeout(() => setToasts((list) => list.filter((t) => t.id !== id)), 4000);
  }, []);

  const [team, connect] = useState(get("mode", config.self ? "team" : "demo") === "team");
  const [selected, select] = useState("");
  const readOnly = state.role === "viewer";
  const version = useRef(0);

  const [view, setView] = useState("home");
  const [modal, setModal] = useState("");
  const [row, setRow] = useState(null);
  const [focus, onFocus] = useState(null);
  const [small, collapse] = useState(false);
  const [drawer, show] = useState(false);
  const [q, search] = useState("");
  const [interval, range] = useState(168);
  const [now, tick] = useState(Date.now);
  const [level, filter] = useState("");
  const [saved, save] = useState(() => get("history", []));
  const [keep, retain] = useState(() => get("keep", true));
  const [warning, warn] = useState("");
  const [demoMode, mode] = useState(() => !team && get("demo", !saved.length));
  const [read, mark] = useState(() => get("read", {}));

  const name = config.self ? config.user.displayName || config.user.email : get("name", "Aman Mishra");
  const demoRows = useMemo(() => demo(Date.now()), []);
  const rows = team ? state.records : demoMode ? demoRows : saved;
  const active = rows.filter((r) => now - r.time < interval * hours);
  const previous = rows.filter(
    (r) => now - r.time >= interval * hours && now - r.time < interval * hours * 2,
  );
  const localSeries = group(active, interval, now);
  const alerts = rows.filter((r) => r.score >= 70).slice(0, 6);
  const unreadCount = team ? state.unreadNotifications || 0 : alerts.length > 0 && alerts[0].id !== read[demoMode] ? 1 : 0;

  async function refresh() {
    const v = ++version.current;
    try {
      const latest = await call("state");
      if (v === version.current) {
        bind(latest);
        warn("");
        tick(Date.now());
      }
    } catch (e) {
      warn("Team sync failed. " + e.message);
    }
  }

  async function loadDashboard(hrs = interval) {
    if (!config.self || !team) return;
    setDashLoading(true);
    try {
      const res = await call(`dashboard?range=${RANGE_MAP[hrs] || "7d"}`);
      setDashboard(res);
    } catch {
      // Fallback to /api/state records seamlessly
    } finally {
      setDashLoading(false);
    }
  }

  async function loadNotifications(sev = notifFilter) {
    if (!config.self) return;
    try {
      const res = await call("notifications" + (sev ? `?severity=${sev}` : ""));
      setNotifs(res.items || []);
    } catch {}
  }

  useEffect(() => {
    refresh();
    const pollId = setInterval(() => {
      if (!document.hidden) {
        refresh();
        if (team) loadDashboard(interval);
      }
    }, 15000);
    return () => clearInterval(pollId);
  }, [team, interval]);

  useEffect(() => {
    if (team && config.self) loadDashboard(interval);
  }, [team, interval]);

  // Authenticated SSE real-time stream with automatic reconnect + polling fallback
  useEffect(() => {
    if (!config.self) return;
    let es;
    let retryTimer;
    let closed = false;
    function connectSse() {
      if (closed || typeof EventSource === "undefined") return;
      es = new EventSource("/api/events");
      es.addEventListener("connected", () => setLiveStatus("connected"));
      es.addEventListener("scan", () => {
        refresh();
        loadDashboard(interval);
      });
      es.addEventListener("incident", () => {
        refresh();
        loadDashboard(interval);
        toast("New high-risk incident opened", false);
      });
      es.addEventListener("incident_update", () => refresh());
      es.onerror = () => {
        setLiveStatus("polling");
        es.close();
        if (!closed) retryTimer = setTimeout(connectSse, 8000);
      };
    }
    connectSse();
    return () => {
      closed = true;
      clearTimeout(retryTimer);
      es?.close();
    };
  }, [config.self]);

  function close() {
    setModal("");
    search("");
  }
  function go(page, filterLevel = "") {
    if (["team", "cases", "sources", "audit", "admin"].includes(page)) {
      connect(true);
      mode(false);
      store("mode", "team");
    }
    setView(page);
    show(false);
    onFocus(null);
    filter(filterLevel);
    close();
    window.scrollTo(0, 0);
  }
  function changeDemo(next) {
    connect(false);
    store("mode", "personal");
    mode(next);
    store("demo", next);
    go("home");
  }
  function update(list) {
    save(list);
    if (keep && !store("history", list)) {
      warn("Results are in memory only. Browser storage is full or disabled.");
    }
  }
  function open(r) {
    setRow(r);
    setModal("detail");
  }
  async function receive(r) {
    if (team) {
      const result = await call("scan", r);
      await refresh();
      await loadDashboard(interval);
      toast(`Scan saved (${result.score}/100)`);
      open(result);
      return;
    }
    tick(Date.now());
    update([r, ...saved].slice(0, 250));
    mode(false);
    store("demo", false);
    open(r);
  }

  useEffect(() => {
    const id = setInterval(() => tick(Date.now()), 60000);
    const key = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        search("");
        setModal("search");
      }
      if (e.key === "Escape") show(false);
    };
    window.addEventListener("keydown", key);
    return () => {
      clearInterval(id);
      window.removeEventListener("keydown", key);
    };
  }, []);

  const Nav = ({ id }) => {
    const [I, l] = pages[id];
    return (
      <button
        className={"nav " + (view === id ? "active " : "") + id}
        aria-label={l}
        aria-current={view === id ? "page" : undefined}
        title={l}
        onClick={() => go(id)}
      >
        <I />
        <span>{l}</span>
      </button>
    );
  };

  const menu = [
    ["Workspace", ["home", "cases", "sources", "intel", "reports"]],
    ["Analysis tools", Object.keys(types)],
    ["Operations", ["assistant", "audit", "team", ...(isAdmin && config.self ? ["admin"] : [])]],
  ];

  const workspace = team ? "Team workspace" : demoMode ? "Demo workspace" : "My workspace";
  const dashTotals = team && dashboard ? dashboard.totals : null;
  const dashPrev = team && dashboard ? dashboard.previous : null;
  const chartSeries = team && dashboard?.series ? dashboard.series : localSeries;

  return (
    <div className={"shell " + (small ? "compact " : "") + (drawer ? "drawer" : "")}>
      <a className="skipLink" href="#main-content">Skip to main content</a>
      {drawer && <div onClick={() => show(false)} className="veil" />}
      <aside className="sidebar" aria-label="Primary navigation">
        <button className="brand" onClick={() => go("home")} aria-label="CyberNexus home">
          <img src="/mark.svg" width="33" alt="" />
          <span>Cyber<span>Nexus</span></span>
        </button>
        <nav>
          {menu.map(([grp, keys]) => (
            <div className="navgroup" key={grp}>
              <div className="caption">{grp}</div>
              {keys.map((k) => <Nav key={k} id={k} />)}
            </div>
          ))}
        </nav>
        <div className="foot">
          {config.self && config.authEnabled && <Nav id="account" />}
          <Nav id="settings" />
          <button className="switch" aria-label="Switch workspace" title={workspace} onClick={() => setModal("workspace")}>
            <Database />
            <span>{workspace}</span>
            <ChevronsUpDown />
          </button>
        </div>
      </aside>

      <div className="body">
        <header>
          <div className="flex items-center gap-4">
            <button className="icon desk" aria-label="Toggle sidebar" onClick={() => collapse(!small)}>
              <PanelLeft />
            </button>
            <button className="icon mobile" aria-label="Open navigation" onClick={() => show(true)}>
              <Menu />
            </button>
            <span className="vline" />
            <span className="crumb">CyberNexus / {pages[view]?.[1]}</span>
          </div>
          <div className="actions">
            {team && config.self && (
              <span className={"liveBadge " + (liveStatus === "connected" ? "connected" : "")} title={liveStatus === "connected" ? "Real-time SSE connected" : "Polling fallback active"}>
                <i />{liveStatus === "connected" ? "Live" : "Sync"}
              </span>
            )}
            <button className="finder" onClick={() => setModal("search")} aria-label="Search">
              <Search />
              <span>Search anything...</span>
              <kbd>Ctrl K</kbd>
            </button>
            <button
              className="icon relative bell"
              aria-label="Notifications"
              onClick={() => {
                setModal("alerts");
                if (team && config.self) loadNotifications();
                else {
                  const a = { ...read, [demoMode]: alerts[0]?.id };
                  mark(a);
                  store("read", a);
                }
              }}
            >
              <Bell />
              {unreadCount > 0 && <i />}
            </button>
            <span className="vline" />
            <button className="profile" aria-label="Account settings" onClick={() => go(config.self && config.authEnabled ? "account" : "settings")}>
              <span className="avatar">
                {name.trim().split(/\s+/).slice(0, 2).map((s) => s[0]).join("").toUpperCase() || "AM"}
              </span>
              <span className="username">{name || "Analyst"}</span>
              <ChevronDown size={15} />
            </button>
          </div>
        </header>

        <main id="main-content">
          {warning && <p className="error mb-5">{warning}</p>}

          {view === "home" && (
            <>
              <div className="pagehead">
                <div className="heading">
                  <h1>Security overview</h1>
                  <button className="online" onClick={() => setModal("workspace")}>
                    <i />
                    {team ? "Team workspace" : demoMode ? "Demo active" : "Local mode"}
                  </button>
                </div>
                <div className="flex items-center gap-3 flex-wrap">
                  <Select
                    icon={CalendarDays}
                    value={interval}
                    label="Time range"
                    onChange={(v) => range(+v)}
                    options={windows}
                  />
                  <button className="btn primary" disabled={team && readOnly} onClick={() => setModal("scan")}>
                    <Plus /> New scan
                  </button>
                </div>
              </div>

              {dashLoading && !dashboard && team ? (
                <MetricsSkeleton />
              ) : (
                <Metrics
                  rows={active}
                  previous={previous}
                  series={chartSeries}
                  totals={dashTotals}
                  previousTotals={dashPrev}
                />
              )}

              {team && dashTotals && (
                <div className="kpiMini">
                  {[
                    ["Critical alerts", dashTotals.criticalAlerts],
                    ["Open incidents", dashTotals.openIncidents],
                    ["Resolved incidents", dashTotals.resolvedIncidents],
                    ["Active collectors", `${dashTotals.onlineSources}/${dashTotals.activeSources}`],
                    ["Avg response", dashTotals.avgResponseMinutes !== null ? `${dashTotals.avgResponseMinutes}m` : "—"],
                    ["Avg resolution", dashTotals.avgResolutionMinutes !== null ? `${dashTotals.avgResolutionMinutes}m` : "—"],
                  ].map(([k, v]) => (
                    <div className="box padded" key={k}>
                      <small>{k}</small>
                      <h3 className="mt-1">{v}</h3>
                    </div>
                  ))}
                </div>
              )}

              <div className="charts">
                <Activity series={chartSeries} h={interval} />
                <section className="box globeBox">
                  <Globe
                    rows={active}
                    regionStats={team && dashboard?.regions ? dashboard.regions : null}
                    onExpand={() => setModal("map")}
                  />
                </section>
              </div>

              <Breakdown
                typeDist={
                  team && dashboard?.typeDistribution
                    ? dashboard.typeDistribution
                    : Object.keys(types).map((t) => {
                        const list = active.filter((r) => r.type === t);
                        return { type: t, count: list.length, threats: list.filter((r) => r.score >= 35).length };
                      }).filter((x) => x.count > 0)
                }
                totals={
                  dashTotals || {
                    highRisk: active.filter((r) => r.score >= 70).length,
                    mediumRisk: active.filter((r) => r.score >= 35 && r.score < 70).length,
                    lowRisk: active.filter((r) => r.score < 35).length,
                  }
                }
                onFilter={(lvl) => go("reports", lvl)}
              />

              <section className="box recent">
                <div className="sectionhead">
                  <h3>Recent scans</h3>
                  <button className="link" onClick={() => go("reports")}>View all</button>
                </div>
                {active.length ? (
                  <Table rows={active.slice(0, 6)} open={open} />
                ) : (
                  <div className="empty">
                    <ShieldCheck />
                    No scans in this period.
                    <button className="btn" disabled={team && readOnly} onClick={() => setModal("scan")}>Start a scan</button>
                    <button className="link" onClick={() => changeDemo(true)}>Explore demo data</button>
                  </div>
                )}
              </section>
            </>
          )}

          {types[view] &&
            (team && readOnly ? (
              <p>Viewer access is read-only. Ask an administrator for Security Analyst access.</p>
            ) : (
              <Scanner key={view} type={view} team={team} save={receive} />
            ))}

          {["team", "audit", "sources", "cases"].includes(view) && (
            <Operations
              key={view}
              selected={selected}
              reset={() => select("")}
              state={state}
              view={view}
              config={config}
              refresh={refresh}
              go={go}
              open={open}
              toast={toast}
            />
          )}

          {view === "admin" && isAdmin && <AdminPanel toast={toast} />}
          {view === "account" && config.self && config.authEnabled && <SecurityAccount config={config} toast={toast} />}

          {view === "reports" && (
            <Reports key={level} initial={level} rows={rows} open={open} team={team} toast={toast} />
          )}

          {view === "intel" && <Intel config={config} toast={toast} />}

          {view === "assistant" && (
            <Assistant key={focus?.id || "all"} focus={focus} rows={rows} config={readOnly ? {} : config} toast={toast} />
          )}

          {view === "settings" && (
            <>
              <div className="pagehead"><h1>Settings</h1></div>
              <div className="toolgrid">
                <section className="box padded stack">
                  <h3>Profile & workspace</h3>
                  <p>{config.user.email} · {state.role}</p>
                  {config.self && config.authEnabled && <button className="btn" onClick={() => go("account")}>Account, Password & MFA</button>}
                  <button className="btn" onClick={() => go("team")}>Team & access</button>
                  <button className="btn" onClick={() => setModal("workspace")}>{workspace}<ChevronsUpDown /></button>
                  {config.self && config.authEnabled && (
                    <button className="btn" onClick={async () => { await call("logout", {}); location.reload(); }}>
                      <LogOut /> Sign out
                    </button>
                  )}
                  {!team && (
                    <>
                      <p>Demo data is simulated. Running a scan saves the result to My workspace (up to 250 local results).</p>
                      <label className="flex gap-3 items-center">
                        <input
                          type="checkbox"
                          checked={keep}
                          onChange={(e) => {
                            const v = e.target.checked;
                            if (!v && saved.length && !confirm("Remove persisted history?")) return;
                            retain(v);
                            store("keep", v);
                            store("history", v ? saved : []);
                          }}
                        />
                        Remember scans in this browser
                      </label>
                      <button className="btn danger" disabled={!saved.length} onClick={() => setModal("clear")}>
                        <Trash2 /> Delete personal scans ({saved.length})
                      </button>
                    </>
                  )}
                </section>
                <aside className="box padded stack">
                  <h3>Services status</h3>
                  {Object.entries({
                    "Local analysis": true,
                    "Local assistant": true,
                    Gemini: config.gemini,
                    VirusTotal: config.virustotal,
                    "Safe Browsing": config.providers?.googleSafeBrowsing,
                    AbuseIPDB: config.providers?.abuseipdb,
                    "Email Alerts": config.mail,
                  }).map(([s, ok]) => (
                    <div className="flex justify-between" key={s}>
                      {s}
                      <span className={"pill " + (ok ? "ok" : "warn")}>{ok ? "Enabled" : "Not configured"}</span>
                    </div>
                  ))}
                  <h3>About CyberNexus</h3>
                  <p>Version 3.0.0 · Author: Aman Mishra. Use authorized data only. Scores prioritize defensive review and do not establish safety.</p>
                </aside>
              </div>
            </>
          )}
        </main>
      </div>

      {/* Modals */}
      {modal === "workspace" && (
        <Modal title="Switch workspace" close={close}>
          <div className="stack">
            <button className="choice" onClick={() => { connect(true); mode(false); store("mode", "team"); go("home"); }}>
              <Users />
              <div><strong>Team workspace</strong><p>Production database records, incidents, and real-time sync.</p></div>
              {team && <Check />}
            </button>
            {[true, false].map((v) => (
              <button key={String(v)} className="choice" onClick={() => changeDemo(v)}>
                <Database />
                <div>
                  <strong>{v ? "Demo workspace" : "My workspace"}</strong>
                  <p>{v ? "Explicitly labeled simulated data and globe arcs." : `${saved.length} personal result(s) stored in this browser.`}</p>
                </div>
                {!team && v === demoMode && <Check />}
              </button>
            ))}
          </div>
        </Modal>
      )}

      {modal === "detail" && row && (
        <Modal title="Scan results" close={close}>
          <Detail
            key={row.id}
            row={row}
            config={readOnly ? {} : config}
            ask={(r) => { go("assistant"); onFocus(r); }}
            track={
              team && !readOnly
                ? async () => {
                    if (!state.cases.find((c) => c.scan === row.id)) {
                      await call("open", { scan: row.id });
                      await refresh();
                    }
                    select(row.id);
                    go("cases");
                  }
                : null
            }
            remove={team ? null : () => setModal("remove")}
          />
        </Modal>
      )}

      {["clear", "remove"].includes(modal) && (
        <Modal title={modal === "clear" ? "Delete personal history?" : "Delete this result?"} close={close}>
          <p>This action cannot be undone.</p>
          <div className="flex gap-2 mt-5">
            <button className="btn" onClick={close}>Cancel</button>
            <button
              className="btn danger"
              onClick={() => {
                update(modal === "clear" ? [] : saved.filter((x) => x.id !== row.id));
                setRow(null);
                onFocus(null);
                close();
              }}
            >
              Delete
            </button>
          </div>
        </Modal>
      )}

      {modal === "scan" && (
        <Modal title="New scan" close={close}>
          {Object.entries(types).map(([k, [, title, , d]]) => (
            <button key={k} className="choice" onClick={() => go(k)}>
              <Type type={k} />
              <div><strong>{title}</strong><p>{d}</p></div>
            </button>
          ))}
        </Modal>
      )}

      {modal === "map" && (
        <Modal title="Regional activity" close={close}>
          <Globe rows={active} regionStats={team && dashboard?.regions ? dashboard.regions : null} large />
          <p className="my-4">
            {demoMode
              ? "Simulated locations and illustrative arcs."
              : "Only explicitly assigned regions appear. No cross-border attacks are fabricated."}
          </p>
          <div className="grid grid-cols-2 gap-2">
            {(team && dashboard?.regions
              ? dashboard.regions.map((r) => [r.region, r.count])
              : regions.map(([n]) => [n, active.filter((r) => r.region === n && r.score >= 35).length]).filter((o) => o[1])
            )
              .sort((a, b) => b[1] - a[1])
              .map(([n, v]) => <small key={n}>{n} · {v}</small>)}
          </div>
        </Modal>
      )}

      {modal === "alerts" && (
        <Modal title="Notifications & alerts" close={close}>
          {team && config.self ? (
            <div className="stack">
              <div className="flex justify-between items-center gap-2 flex-wrap">
                <Select
                  label="Severity filter"
                  value={notifFilter}
                  options={{ "": "All", High: "High", Medium: "Medium", Low: "Low" }}
                  onChange={(v) => { setNotifFilter(v); loadNotifications(v); }}
                />
                <button
                  className="btn"
                  onClick={async () => {
                    await call("notifications/read", { all: true });
                    await loadNotifications();
                    await refresh();
                    toast("All notifications marked as read");
                  }}
                >
                  Mark all read
                </button>
              </div>
              {!notifs.length && <small>No notifications yet.</small>}
              {notifs.map((n) => (
                <div className="commentBox" key={n.id} style={{ opacity: n.read_at ? 0.65 : 1 }}>
                  <div className="flex justify-between items-center">
                    <strong>{n.title}</strong>
                    <span className="pill">{n.severity}</span>
                  </div>
                  <p style={{ fontSize: "0.84rem" }}>{n.body}</p>
                  <small>{fmt(n.created)}</small>
                </div>
              ))}
            </div>
          ) : (
            <>
              <p className="mb-3">{workspace} · Latest six high-risk results</p>
              {!alerts.length && <p>No high-risk scans.</p>}
              {alerts.map((r) => (
                <button key={r.id} className="choice" onClick={() => open(r)}>
                  <Type type={r.type} />
                  <div><strong>{r.target}</strong><p>{fmt(r.time)}</p></div>
                  <Badge score={r.score} />
                </button>
              ))}
              <button className="link mt-4" onClick={() => go("reports", "High")}>View high-risk reports</button>
            </>
          )}
        </Modal>
      )}

      {modal === "search" && (
        <Modal title="Search workspace" close={close}>
          <input autoFocus placeholder="Find a tool, page, or scan…" type="search" value={q} onChange={(e) => search(e.target.value)} />
          <div className="mt-4">
            {Object.entries(pages)
              .filter(([k, v]) => (k !== "admin" || isAdmin) && v[1].toLowerCase().includes(q.toLowerCase()))
              .map(([k, [I, title]]) => (
                <button className="choice" key={k} onClick={() => go(k)}><I />{title}</button>
              ))}
            {q && (
              <>
                <p className="my-3">Matching scans</p>
                <Table rows={rows.filter((r) => r.target.toLowerCase().includes(q.toLowerCase())).slice(0, 5)} open={open} />
              </>
            )}
          </div>
        </Modal>
      )}

      {/* Toast notifications */}
      <div className="toastHost" aria-live="polite">
        {toasts.map((t) => (
          <div className={"toast " + (t.isError ? "error" : "")} key={t.id}>{t.msg}</div>
        ))}
      </div>
    </div>
  );
}

createRoot(document.getElementById("root")).render(<Gate app={App} />);

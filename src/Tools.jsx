import { enrich } from "./evidence";
import React, { useState, useEffect, useRef } from "react";
import {
  UploadCloud,
  ScanLine,
  LockKeyhole,
  Sparkles,
  Trash2,
  Check,
  Send,
  Copy,
  Globe2,
  RefreshCw,
  Upload,
  LoaderCircle,
  Download,
  Plus,
  Bookmark,
  Shield,
} from "lucide-react";
import { analyze, maxSize, labels, sample, severity } from "./analyze";
import { types, Type, Select, Badge, Table, DownloadPDF, Pages } from "./common";
import { regions, fmt, examples, catalog, catalogURL } from "./data";
import { answer } from "./assistant";
import { exportCsv, exportJson } from "./report";
import { call } from "./Enterprise";

const prompts = {
  url: "https://example.org",
  email: "Paste raw email headers and message body…",
  extension: "Paste manifest.json…",
  log: "Paste plain text authentication, Windows, JSONL, Nginx, or Wazuh/Suricata logs…",
};
const formats = {
  email: ".eml or .txt",
  log: ".log, .txt, .csv or .jsonl",
  extension: "manifest.json or .zip",
  file: "Any file",
};

export function Scanner({ type, save, team }) {
  const [raw, setRaw] = useState("");
  const [file, setFile] = useState(null);
  const [region, choose] = useState("");
  const [error, fail] = useState("");
  const [busy, wait] = useState(false);
  const [example, setEx] = useState(false);
  const input = useRef();
  const [evidence, attach] = useState(null);

  function update(nextFile, text = "", ex = false) {
    setEx(ex);
    setRaw(text);
    setFile(nextFile);
    fail("");
    if (input.current) input.current.value = "";
  }
  function load() {
    type === "file"
      ? update(new File([sample.file], "receipt.pdf.exe", { type: "text/plain" }), "", true)
      : update(null, sample[type], true);
  }
  async function scan(e) {
    e.preventDefault();
    wait(true);
    fail("");
    try {
      const r = await analyze(type, raw, file);
      if (type === "url") await enrich(r, evidence);
      if (region) {
        r.region = region;
        r.facts["Assigned region"] = region;
      }
      if (example) r.facts.Source = "Example input";
      await save(r);
    } catch (err) {
      fail(err.message);
    } finally {
      wait(false);
    }
  }

  return (
    <>
      <div className="pagehead">
        <div>
          <h1>{types[type][1]}</h1>
          <p>{types[type][3]}</p>
        </div>
      </div>
      <div className="toolgrid">
        <form className="box padded stack" onSubmit={scan}>
          <div className="flex justify-between items-center">
            <h3 className="flex items-center gap-3">
              <Type type={type} />
              {labels[type]} input
            </h3>
            <button type="button" className="link" onClick={load}>Use example</button>
          </div>
          {type !== "url" && (
            <label
              className="drop"
              onDragOver={(e) => e.preventDefault()}
              onDrop={(e) => {
                e.preventDefault();
                if (e.dataTransfer.files[0]) update(e.dataTransfer.files[0]);
              }}
            >
              <UploadCloud />
              <strong>{file ? file.name : "Drop a file or browse"}</strong>
              <small>{formats[type]} · up to {maxSize(type) / 1048576} MB</small>
              <input
                ref={input}
                aria-label="Choose file"
                type="file"
                onChange={(e) => { if (e.target.files[0]) update(e.target.files[0]); }}
              />
            </label>
          )}
          {type === "url" ? (
            <input
              aria-label="Web address"
              autoComplete="off"
              autoCorrect="off"
              spellCheck={false}
              placeholder={prompts.url}
              value={raw}
              onChange={(e) => update(null, e.target.value)}
            />
          ) : (
            type !== "file" && !file && (
              <textarea
                aria-label="Raw input"
                rows={8}
                spellCheck={false}
                placeholder={prompts[type]}
                value={raw}
                onChange={(e) => update(null, e.target.value)}
              />
            )
          )}
          {type === "url" && (
            <details>
              <summary>Domain age & TLS evidence</summary>
              <p>Optional. Import JSON produced from owned registration/certificate files by <code>scripts/evidence.js</code>.</p>
              <input type="file" aria-label="Evidence JSON" accept=".json" className="mt-3" onChange={(e) => attach(e.target.files?.[0])} />
            </details>
          )}
          <div className="flex flex-wrap gap-2 items-center justify-between">
            <Select
              value={region}
              onChange={choose}
              icon={Globe2}
              label="Assigned region"
              options={{ "": "Region (optional)", ...Object.fromEntries(regions.map(([name]) => [name, name])) }}
            />
            {(raw || file) && (
              <button type="button" className="link" onClick={() => update(null)}>Clear</button>
            )}
          </div>
          {error && <p role="alert" className="error">{error}</p>}
          <button disabled={busy || (!raw.trim() && !file)} className="btn primary tall">
            {busy ? <LoaderCircle className="animate-spin" /> : <ScanLine />}
            {busy ? "Analyzing…" : "Run scan"}
          </button>
        </form>
        <aside className="box padded stack">
          <h3 className="flex gap-2 items-center">
            <LockKeyhole size={18} color="#a98aff" />
            Defensive static analysis
          </h3>
          <p>
            Inputs are analyzed safely in this browser.{" "}
            {team
              ? "Submitting shares results, names, and metadata with your team. High-risk results open incidents."
              : "Running a scan switches to your personal workspace."}
          </p>
          <p>
            {{
              url: "Never visits the URL. Combines lexical rules, lookalike checks, and the local Random Forest model (UCI PhiUSIIL).",
              email: "Distinguishes supplied Authentication-Results headers from verified server results. Never renders untrusted HTML or opens attachments.",
              file: "Never executes file bytes. Computes SHA-256, Shannon entropy, magic-byte mismatch, ZIP metadata & bomb limits, and EXIF presence.",
              log: "Auto-detects syslog, Windows events, Apache/Nginx, JSON/JSONL, and Wazuh/Suricata/Zeek alerts. Correlates failures per IP.",
              extension: "Static manifest inspection only (MV2/MV3 JSON or root ZIP manifest). Never executes extension code.",
            }[type]}
          </p>
          <h3>Risk levels</h3>
          {[70, 35, 0].map((v, i) => (
            <div className="flex justify-between items-center" key={v}>
              <Badge score={v} />
              <small>{["70–100", "35–69", "0–34"][i]}</small>
            </div>
          ))}
        </aside>
      </div>
    </>
  );
}

export function Detail({ row: r, ask, remove, config, track }) {
  const [rep, setRep] = useState(null);
  const [repBusy, setRepBusy] = useState(false);
  const [repError, setRepError] = useState("");
  const [consent, setConsent] = useState(false);
  const [copied, copy] = useState(false);

  const canLookupHash = Boolean(r.facts?.["SHA-256"] && config?.self);
  const canLookupDomain = Boolean(r.type === "url" && r.target && config?.self);

  async function runReputation(type, value) {
    setRepBusy(true);
    setRepError("");
    setRep(null);
    try {
      const res = await call("reputation/lookup", { type, value, consent });
      setRep(res);
    } catch (e) {
      setRepError(e.message);
    } finally {
      setRepBusy(false);
    }
  }

  return (
    <div className="stack detail">
      <div className="flex items-center gap-3">
        <Type type={r.type} />
        <div className="min-w-0">
          <h3>{r.target}</h3>
          <small>{fmt(r.time)} · {labels[r.type]} {r.demo ? "· Demo" : ""}</small>
        </div>
      </div>
      <div>
        <div className="flex justify-between items-center">
          <Badge score={r.score} />
          <strong>{r.score} / 100</strong>
        </div>
        <div className="bar">
          <div className={severity(r.score)} style={{ width: r.score + "%" }} />
        </div>
      </div>
      <dl>
        {Object.entries(r.facts || {}).map(([k, v]) => (
          <div key={k}>
            <dt>{k}</dt>
            <dd>
              {v}
              {k === "SHA-256" && (
                <button
                  aria-label="Copy hash"
                  className="icon"
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(v);
                      copy(true);
                    } catch {
                      setRepError("Select the digest to copy manually.");
                    }
                  }}
                >
                  {copied ? <Check /> : <Copy />}
                </button>
              )}
            </dd>
          </div>
        ))}
      </dl>

      {(canLookupHash || canLookupDomain) && !r.demo && (
        <div className="stack" style={{ gap: 10 }}>
          <label className="consentBox">
            <input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} />
            <span>
              I consent to send this non-private indicator ({canLookupHash ? "SHA-256 hash only — never file bytes" : "domain name"}) to configured reputation providers (VirusTotal, Safe Browsing, ThreatFox, URLhaus).
            </span>
          </label>
          <div className="flex gap-2 flex-wrap">
            {canLookupHash && (
              <button className="btn" disabled={!consent || repBusy} onClick={() => runReputation("hash", r.facts["SHA-256"])}>
                <Shield size={15} /> {repBusy ? "Checking…" : "Check file hash reputation"}
              </button>
            )}
            {canLookupDomain && (
              <button className="btn" disabled={!consent || repBusy} onClick={() => runReputation("domain", r.target)}>
                <Shield size={15} /> {repBusy ? "Checking…" : "Check domain reputation"}
              </button>
            )}
          </div>
          {repError && <p className="error">{repError}</p>}
          {rep && (
            <pre className="codeBlock">
              {JSON.stringify(rep, null, 2)}
            </pre>
          )}
        </div>
      )}

      <h3>Findings ({r.findings.length})</h3>
      {r.findings.map((a, i) => (
        <div className="finding" key={i}>
          <b>{a.title} <em>+{a.weight}</em></b>
          <p>{a.detail}</p>
          <p>{a.action}</p>
        </div>
      ))}
      {!r.findings.length && <p>No matching indicators. Check the source before trusting this item.</p>}
      <small>Scores are capped at 100 and indicate review priority. Even low-risk results may be unsafe.</small>
      <div className="flex flex-wrap gap-2">
        <DownloadPDF rows={[r]} />
        <button className="btn" onClick={() => ask(r)}><Sparkles /> Explain</button>
        {track && (
          <button className="btn" onClick={() => track().catch((e) => setRepError(e.message))}>
            Track incident
          </button>
        )}
        {!r.demo && remove && (
          <button className="icon ml-auto" aria-label="Delete scan" onClick={() => remove(r)}>
            <Trash2 />
          </button>
        )}
      </div>
    </div>
  );
}

export function Reports({ rows, open, initial = "", team = false, toast }) {
  const [q, search] = useState("");
  const [level, risk] = useState(initial);
  const [type, change] = useState("");
  const [p, set] = useState(0);

  const results = rows.filter(
    (r) =>
      (!level || severity(r.score) === level) &&
      (!type || r.type === type) &&
      r.target.toLowerCase().includes(q.toLowerCase()),
  );

  function downloadBlob(content, mime, ext) {
    const reportId = `CN-${Date.now().toString(36).toUpperCase()}`;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([content], { type: mime }));
    a.download = `CyberNexus-${reportId}.${ext}`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    if (team) {
      call("reports/history", {
        reportId,
        title: `${type || "All"} security report`,
        reportType: level || "summary",
        format: ext,
        recordCount: results.length,
        confidentiality: "Internal",
      }).catch(() => {});
    }
    toast?.(`Exported ${ext.toUpperCase()} (${results.length} records)`);
  }

  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Reports</h1>
          <p>Filter scan history and export professional PDF, formula-safe CSV, or structured JSON reports.</p>
        </div>
        <div className="flex gap-2 flex-wrap">
          <button className="btn" disabled={!results.length} onClick={() => downloadBlob(exportCsv(results), "text/csv;charset=utf-8", "csv")}>
            <Download size={15} /> CSV
          </button>
          <button className="btn" disabled={!results.length} onClick={() => downloadBlob(exportJson(results), "application/json", "json")}>
            <Download size={15} /> JSON
          </button>
          <DownloadPDF rows={results} />
        </div>
      </div>
      <section className="box">
        <div className="filters">
          <input
            type="search"
            aria-label="Search targets"
            value={q}
            onChange={(e) => { search(e.target.value); set(0); }}
            placeholder="Search targets…"
          />
          <Select label="Type" options={{ "": "All types", ...labels }} value={type} onChange={(s) => { change(s); set(0); }} />
          <Select
            label="Risk"
            options={{ "": "All risks", High: "High", Medium: "Medium", Low: "Low" }}
            value={level}
            onChange={(s) => { risk(s); set(0); }}
          />
        </div>
        <Table open={open} rows={results.slice(p * 10, p * 10 + 10)} />
        <Pages p={p} set={set} total={results.length} />
      </section>
    </>
  );
}

export function Intel({ config, toast }) {
  const [tab, setTab] = useState("feed");
  const [q, search] = useState("");
  const [p, set] = useState(0);
  const [busy, wait] = useState(false);
  const [error, fail] = useState("");
  const [serverData, setServerData] = useState(null);
  const [assetForm, setAssetForm] = useState({ name: "", vendor: "", product: "", version: "", criticality: "High" });

  async function loadServer() {
    if (!config?.self) return;
    try {
      setServerData(await call("intel"));
    } catch (e) {
      fail(e.message);
    }
  }

  useEffect(() => {
    loadServer();
  }, []);

  async function sync(source, file) {
    wait(true);
    fail("");
    try {
      if (file) {
        if (file.size > 12 * 1048576) throw Error("File exceeds 12 MB limit");
        const payload = JSON.parse(await file.text());
        catalog(payload);
        if (config?.self) {
          const res = await call("intel/sync", { source: "import", payload });
          toast?.(`Imported ${res.synced} advisories`);
          await loadServer();
        }
      } else if (config?.self) {
        const res = await call("intel/sync", { source });
        toast?.(`Synced ${res.synced} advisories from ${source.toUpperCase()}`);
        await loadServer();
      }
    } catch (e) {
      fail(e.message || "Sync unavailable. You can import a downloaded CISA KEV JSON file.");
    } finally {
      wait(false);
    }
  }

  async function addAsset(e) {
    e.preventDefault();
    try {
      await call("assets", assetForm);
      setAssetForm({ name: "", vendor: "", product: "", version: "", criticality: "High" });
      toast?.("Asset added to inventory");
      await loadServer();
    } catch (err) {
      toast?.(err.message, true);
    }
  }

  async function removeAsset(id) {
    await call("assets/" + id, undefined, "DELETE");
    await loadServer();
  }

  async function addWatch(cveId) {
    try {
      await call("watchlist", { cveId });
      toast?.(`Added ${cveId} to watchlist`);
      await loadServer();
    } catch (err) {
      toast?.(err.message, true);
    }
  }

  const items = serverData?.items || examples.map((o) => ({ ...o, external_id: o.id, severity: "High", published_at: o.date }));
  const filtered = items.filter((o) =>
    [o.external_id || o.id, o.title, o.vendor, o.product].join(" ").toLowerCase().includes(q.toLowerCase()),
  );

  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Threat intelligence</h1>
          <p>Defensive advisories from CISA KEV, NVD, MITRE ATT&CK, and authorized asset matching.</p>
        </div>
        <div className="flex gap-2 flex-wrap">
          <label className="btn relative overflow-hidden">
            <Upload size={15} /> Import KEV JSON
            <input className="filepicker" type="file" accept=".json" onChange={(e) => { if (e.target.files[0]) sync("import", e.target.files[0]); e.target.value = ""; }} />
          </label>
          <button className="btn" disabled={busy} onClick={() => sync("nvd")}>
            Sync NVD (7d)
          </button>
          <button className="btn primary" disabled={busy} onClick={() => sync("cisa_kev")}>
            <RefreshCw className={busy ? "animate-spin" : ""} /> {busy ? "Syncing…" : "Sync CISA KEV"}
          </button>
        </div>
      </div>

      <div className="tabs">
        {[
          ["feed", `Advisories (${items.length})`],
          ["assets", `Asset Inventory (${serverData?.assets?.length || 0})`],
          ["matches", `Asset Matches (${serverData?.assetMatches?.length || 0})`],
          ["watchlist", `Watchlist (${serverData?.watchlist?.length || 0})`],
          ["mitre", "MITRE ATT&CK"],
        ].map(([id, label]) => (
          <button key={id} className={"tab " + (tab === id ? "active" : "")} onClick={() => setTab(id)}>
            {label}
          </button>
        ))}
      </div>

      {error && <p className="error mb-4">{error}</p>}

      {tab === "feed" && (
        <div className="box">
          <div className="filters">
            <input type="search" value={q} aria-label="Search feed" onChange={(e) => { search(e.target.value); set(0); }} placeholder="Search CVE, vendor or product…" />
            <small>{serverData?.lastSync ? `Last sync ${fmt(serverData.lastSync)}` : "Reference seed data · Sync for live advisories"}</small>
          </div>
          {filtered.slice(p * 10, p * 10 + 10).map((o, i) => {
            const cve = o.external_id || o.id;
            return (
              <details key={cve + i}>
                <summary className="flex items-center justify-between gap-2">
                  <span><strong>{cve}</strong> {o.vendor} · {o.product}</span>
                  <span className="pill warn">{o.cvss_score ? `CVSS ${o.cvss_score}` : o.severity || "High"}</span>
                </summary>
                <p>{o.title}</p>
                <p>{o.action}</p>
                <div className="flex gap-3 mt-2 items-center flex-wrap">
                  <a className="link" target="_blank" rel="noreferrer" href={o.url || `https://nvd.nist.gov/vuln/detail/${cve}`}>Open NVD advisory</a>
                  {config?.self && (
                    <button className="btn" onClick={() => addWatch(cve)}><Bookmark size={14} /> Watch CVE</button>
                  )}
                </div>
              </details>
            );
          })}
          <Pages p={p} set={set} total={filtered.length} />
        </div>
      )}

      {tab === "assets" && (
        <div className="toolgrid">
          <section className="box padded stack">
            <h3>Authorized software assets</h3>
            {!serverData?.assets?.length && <small>Add authorized software/hardware products to match against known exploited vulnerabilities.</small>}
            {serverData?.assets?.map((a) => (
              <div className="person" key={a.id}>
                <div>
                  <b>{a.name}</b> <span className="pill">{a.criticality}</span>
                  <small>{a.vendor} · {a.product} {a.version}</small>
                </div>
                <button className="btn danger" onClick={() => removeAsset(a.id)}>Remove</button>
              </div>
            ))}
          </section>
          <form className="box padded stack" onSubmit={addAsset}>
            <h3>Add asset</h3>
            <input required placeholder="Asset name (e.g. Payments API)" value={assetForm.name} onChange={(e) => setAssetForm({ ...assetForm, name: e.target.value })} />
            <input required placeholder="Vendor (e.g. Apache)" value={assetForm.vendor} onChange={(e) => setAssetForm({ ...assetForm, vendor: e.target.value })} />
            <input required placeholder="Product (e.g. Log4j)" value={assetForm.product} onChange={(e) => setAssetForm({ ...assetForm, product: e.target.value })} />
            <input placeholder="Version (optional)" value={assetForm.version} onChange={(e) => setAssetForm({ ...assetForm, version: e.target.value })} />
            <Select label="Criticality" value={assetForm.criticality} options={{ Critical: "Critical", High: "High", Medium: "Medium", Low: "Low" }} onChange={(v) => setAssetForm({ ...assetForm, criticality: v })} />
            <button className="btn primary"><Plus /> Add asset</button>
          </form>
        </div>
      )}

      {tab === "matches" && (
        <section className="box padded stack">
          <h3>Advisory matches against inventory</h3>
          {!serverData?.assetMatches?.length && <small>No advisory matches found for your registered assets.</small>}
          {serverData?.assetMatches?.map((m, i) => (
            <div className="finding" key={i}>
              <b>{m.assetName} → {m.cveId} <em>{m.severity}</em></b>
              <p>{m.title}</p>
              <p>{m.action}</p>
            </div>
          ))}
        </section>
      )}

      {tab === "watchlist" && (
        <section className="box padded stack">
          <h3>Saved CVE watchlist</h3>
          {!serverData?.watchlist?.length && <small>No CVEs watched yet.</small>}
          {serverData?.watchlist?.map((w) => (
            <div className="person" key={w.id}>
              <div>
                <b>{w.cve_id}</b> <span className="pill">{w.status}</span>
                <small>Added {fmt(w.created)}</small>
              </div>
              <button className="btn danger" onClick={async () => { await call("watchlist/" + w.id, undefined, "DELETE"); loadServer(); }}>Remove</button>
            </div>
          ))}
        </section>
      )}

      {tab === "mitre" && (
        <section className="box padded stack">
          <h3>Defensive MITRE ATT&CK mapping</h3>
          {(serverData?.mitreTechniques || []).map((t) => (
            <div className="finding" key={t.id}>
              <b>{t.id} · {t.name} <em>{t.tactic}</em></b>
              <p>{t.mitigation}</p>
            </div>
          ))}
        </section>
      )}
    </>
  );
}

export function Assistant({ focus, rows, config, toast }) {
  const hasLiveAi = Boolean(config?.ai || config?.gemini || config?.openai);
  const [cloud, enable] = useState(hasLiveAi);
  const [consent, setConsent] = useState(hasLiveAi);
  const [q, type] = useState("");
  const [conversations, setConversations] = useState([]);
  const [activeConv, setActiveConv] = useState(null);
  const [msgs, update] = useState(() =>
    focus ? [{ q: "Explain this scan", a: answer("Explain this scan", rows, focus), provider: "Local Knowledge Engine" }] : [],
  );
  const [busy, wait] = useState(false);
  const end = useRef();

  useEffect(() => {
    if (config?.self) {
      call("ai/conversations").then((r) => setConversations(r.conversations || [])).catch(() => {});
    }
  }, []);

  useEffect(() => {
    if (msgs.length) end.current?.scrollIntoView({ block: "nearest" });
  }, [msgs, busy]);

  async function createConv() {
    const res = await call("ai/conversations", { title: focus ? `Review: ${focus.target}` : "New security chat", scanId: focus?.id });
    setConversations((c) => [res, ...c]);
    setActiveConv(res.id);
    update([]);
  }

  async function openConv(conv) {
    setActiveConv(conv.id);
    const res = await call("ai/conversations/" + conv.id);
    const pairs = [];
    for (let i = 0; i < (res.messages || []).length; i += 2) {
      pairs.push({
        q: res.messages[i]?.content || "",
        a: res.messages[i + 1]?.content || "",
        provider: res.messages[i + 1]?.provider || "Local Knowledge Engine",
      });
    }
    update(pairs);
  }

  async function deleteConv(id) {
    await call("ai/conversations/" + id, undefined, "DELETE");
    setConversations((c) => c.filter((x) => x.id !== id));
    if (activeConv === id) { setActiveConv(null); update([]); }
  }

  async function send(prompt) {
    if (!prompt.trim() || busy) return;
    type("");
    wait(true);
    let a = answer(prompt, rows, focus);
    let provider = "Local Knowledge Engine";
    if (cloud && consent && hasLiveAi) {
      try {
        const history = msgs.slice(-6).flatMap((m) => [
          { role: "user", content: m.q },
          { role: "assistant", content: m.a },
        ]);
        const res = await call("assist", {
          question: prompt,
          conversationId: activeConv || undefined,
          history,
          context: focus ? { type: focus.type, score: focus.score, signals: focus.findings.map((f) => f.title) } : null,
        });
        a = res.answer;
        provider = `${res.provider || "Live AI"} (${res.model})`;
      } catch {
        a = "Live AI unavailable — showing Local Security Knowledge Engine guidance instead.\n\n" + a;
      }
    }
    update((m) => [...m, { q: prompt, a, provider }]);
    wait(false);
  }

  function exportChat() {
    const blob = new Blob([JSON.stringify({ exportedAt: new Date().toISOString(), messages: msgs }, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `CyberNexus-Assistant-${Date.now()}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  }

  return (
    <>
      <div className="pagehead">
        <div>
          <h1>AI assistant</h1>
          <p>
            {hasLiveAi && cloud
              ? "Connected to live generative AI with multi-turn context, secret redaction, and offline fallback."
              : "Powered by the 55+ topic Local Security Knowledge Engine (offline). Add GEMINI_API_KEY or OPENAI_API_KEY in .env for unlimited live AI."}
          </p>
        </div>
        <div className="flex gap-2 flex-wrap">
          {msgs.length > 0 && (
            <button className="btn" onClick={exportChat}><Download size={15} /> Export</button>
          )}
          {hasLiveAi ? (
            <Select
              label="Answer mode"
              value={cloud ? "live" : "local"}
              options={{ local: "Local Knowledge Engine", live: `Live AI (${config.aiProvider === "openai" ? "OpenAI-compatible" : "Gemini"})` }}
              onChange={(v) => enable(v === "live")}
            />
          ) : (
            <span className="pill warn">Offline Knowledge Mode</span>
          )}
        </div>
      </div>

      <div className="chatLayout">
        {config?.self && (
          <aside className="box padded stack" style={{ gap: 10 }}>
            <button className="btn primary" onClick={createConv}><Plus size={15} /> New chat</button>
            {!conversations.length && <small>No saved chats yet.</small>}
            {conversations.map((c) => (
              <div className={"convItem " + (activeConv === c.id ? "active" : "")} key={c.id}>
                <button className="truncate" style={{ flex: 1, textAlign: "left" }} onClick={() => openConv(c)}>{c.title}</button>
                <button className="icon" aria-label="Delete conversation" onClick={() => deleteConv(c.id)}><Trash2 size={14} /></button>
              </div>
            ))}
          </aside>
        )}

        <section className="box padded stack">
          <div className="flex items-center justify-between flex-wrap gap-2">
            <h3 className="flex gap-3 items-center">
              <Sparkles color="#ba9bff" />
              {focus ? focus.target : "Security assistant"}
            </h3>
            <span className={"pill " + (hasLiveAi && cloud && consent ? "ok" : "")}>
              {hasLiveAi && cloud && consent ? "Live AI active" : "Local 55+ topics"}
            </span>
          </div>
          {cloud && hasLiveAi && (
            <label className="consentBox">
              <input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} />
              <span>
                Allow sending redacted questions and selected scan metadata (secrets, emails, and raw uploads are stripped) to the configured AI provider.
              </span>
            </label>
          )}
          <div className="flex gap-2 flex-wrap">
            {[
              focus ? "Explain this scan" : "Explain my latest scan",
              ...(focus ? ["Draft an incident report for this scan"] : []),
              "Summarize my scans",
              "OWASP Top 10",
              "How to prevent SQL injection and XSS?",
              "What is Zero Trust?",
              "Incident response lifecycle",
              "What is DMARC?",
            ].map((s) => (
              <button disabled={busy} className="btn" key={s} onClick={() => send(s)}>{s}</button>
            ))}
          </div>
          {msgs.map((m, i) => (
            <div key={i} className="exchange">
              <strong>{m.q}</strong>
              <div>
                <div className="flex justify-between items-center mb-1">
                  <small>{m.provider || "Local"} · CyberNexus</small>
                  <button
                    className="icon"
                    aria-label="Copy response"
                    onClick={() => { navigator.clipboard?.writeText(m.a); toast?.("Copied response"); }}
                  >
                    <Copy size={13} />
                  </button>
                </div>
                <div className="mdBody">
                  {String(m.a || "").split("\n").map((line, li) => {
                    if (line.startsWith("### ")) return <h4 key={li} style={{ color: "#cbb5ff", marginTop: li ? 10 : 2, marginBottom: 4, fontWeight: 650 }}>{line.slice(4)}</h4>;
                    if (!line.trim()) return <div key={li} style={{ height: 6 }} />;
                    const parts = line.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
                    return (
                      <p key={li} style={{ margin: "2px 0", color: "#e0dfee" }}>
                        {parts.map((part, pi) =>
                          part.startsWith("**") && part.endsWith("**") ? (
                            <strong key={pi} style={{ color: "#fff" }}>{part.slice(2, -2)}</strong>
                          ) : part.startsWith("`") && part.endsWith("`") ? (
                            <code key={pi} style={{ background: "#0e0f17", padding: "1px 5px", borderRadius: 4, color: "#cbb5ff", fontSize: "0.85em" }}>{part.slice(1, -1)}</code>
                          ) : (
                            part
                          ),
                        )}
                      </p>
                    );
                  })}
                </div>
                {focus && <DownloadPDF rows={[{ ...focus, brief: m.a, provider: m.provider || "Local" }]} />}
              </div>
            </div>
          ))}
          {busy && <p>Thinking…</p>}
          <form ref={end} className="flex gap-2" onSubmit={(e) => { e.preventDefault(); send(q); }}>
            <input placeholder="Ask any cybersecurity, SOC, cloud, networking, or scan question…" aria-label="Question" maxLength={4000} value={q} onChange={(e) => type(e.target.value)} />
            <button className="btn primary" disabled={busy || !q.trim()} aria-label="Send"><Send /></button>
          </form>
        </section>
      </div>
    </>
  );
}

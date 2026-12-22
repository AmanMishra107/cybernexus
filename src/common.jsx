import React, { useRef, useEffect, useState } from "react";
import {
  Link2,
  Mail,
  FileSearch,
  Logs,
  Puzzle,
  X,
  ChevronDown,
  Download,
  ChevronRight,
  ScanLine,
  LoaderCircle,
} from "lucide-react";
import { labels, severity } from "./analyze";
import { since, fmt } from "./data";
export const types = {
  url: [
    Link2,
    "URL scanner",
    "#a783ff",
    "Check a web address for phishing patterns without opening it.",
  ],
  email: [
    Mail,
    "Email analyzer",
    "#6caaff",
    "Review reported authentication, suspicious language and links.",
  ],
  file: [
    FileSearch,
    "File analyzer",
    "#3bd4ae",
    "Compare file signatures and extensions, then calculate SHA-256.",
  ],
  log: [
    Logs,
    "Log analyzer",
    "#ffae62",
    "Find repeated failures and privilege events in authentication logs.",
  ],
  extension: [
    Puzzle,
    "Extension analyzer",
    "#df86fc",
    "Review browser extension permissions and website access.",
  ],
};
export function Type({ type }) {
  let [I, , color] = types[type];
  return (
    <span className="sq" style={{ "--color": color }}>
      <I size={17} />
    </span>
  );
}
export function Select({ value, onChange, options, label, icon: Icon }) {
  return (
    <label className="select">
      {Icon && <Icon size={16} />}
      <select
        aria-label={label}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      >
        {Object.entries(options).map(([v, l]) => (
          <option key={v} value={v}>
            {l}
          </option>
        ))}
      </select>
      <ChevronDown size={15} />
    </label>
  );
}
export function Modal({ title, close, children }) {
  const r = useRef();
  useEffect(() => {
    const el = r.current;
    el.showModal();
    return () => el.close();
  }, []);
  return (
    <dialog
      ref={r}
      onCancel={close}
      onClick={(e) => {
        if (e.target === r.current) close();
      }}
      aria-label={title}
    >
      <div className="modalInner">
        <div className="flex items-center justify-between mb-5">
          <h2>{title}</h2>
          <button onClick={close} className="icon" aria-label="Close">
            <X />
          </button>
        </div>
        {children}
      </div>
    </dialog>
  );
}
export function Badge({ score }) {
  return (
    <span className={"badge " + severity(score)}>
      <i />
      {severity(score)}
    </span>
  );
}
export function DownloadPDF({ rows }) {
  const [busy, set] = useState(false);
  async function run() {
    set(true);
    try {
      const { report } = await import("./report");
      const a = document.createElement("a");
      a.href = URL.createObjectURL(
        new Blob([await report(rows)], { type: "application/pdf" }),
      );
      a.download =
        "CyberNexus-" +
        (rows.some((r) => r.demo) ? "Demo-" : "") +
        Date.now() +
        ".pdf";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 30000);
    } catch {
      alert("Unable to create this report. Try filtering to fewer records.");
    } finally {
      set(false);
    }
  }
  return (
    <button
      className="btn primary"
      type="button"
      onClick={run}
      disabled={!rows.length || busy}
    >
      {busy ? <LoaderCircle className="animate-spin" /> : <Download />}
      {busy ? "Generating…" : "Export PDF"}
    </button>
  );
}
export function Table({ rows, open }) {
  if (!rows.length)
    return (
      <div className="empty">
        <ScanLine />
        No matching scans
      </div>
    );
  return (
    <div className="tableWrap">
      <table>
        <thead>
          <tr>
            <th>Target</th>
            <th>Type</th>
            <th>Risk level</th>
            <th>Score</th>
            <th>Scanned</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id} onClick={() => open(r)}>
              <td>
                <button className="rowtarget">
                  <Type type={r.type} />
                  <span className="truncate">{r.target}</span>
                </button>
              </td>
              <td>{labels[r.type]}</td>
              <td>
                <Badge score={r.score} />
              </td>
              <td>
                <strong>{r.score}</strong>
                <small> / 100</small>
              </td>
              <td title={fmt(r.time)}>{since(r.time)}</td>
              <td>
                <ChevronRight size={16} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
export function Pages({ p, set, total, limit = 10 }) {
  return (
    <div className="pages">
      <span>
        {total ? 1 + p * limit : 0}–{Math.min((p + 1) * limit, total)} of{" "}
        {total.toLocaleString()}
      </span>
      <button className="btn" disabled={!p} onClick={() => set(p - 1)}>
        Previous
      </button>
      <button
        className="btn"
        disabled={(p + 1) * limit >= total}
        onClick={() => set(p + 1)}
      >
        Next
      </button>
    </div>
  );
}

import React, { useState, useRef, useEffect } from "react";
import {
  ScanLine,
  ShieldAlert,
  TriangleAlert,
  ShieldCheck,
  TrendingUp,
  TrendingDown,
} from "lucide-react";
import { stats, hours, fmt } from "./data";
import { labels } from "./analyze";

const colors = ["#9d7aff", "#ff667c", "#ffac56", "#36d6ac"];
const cards = [
  ["Total scans", ScanLine],
  ["Threats detected", ShieldAlert],
  ["High risk", TriangleAlert],
  ["Low risk", ShieldCheck],
];

function path(points) {
  if (!points.length) return "";
  return points
    .map(([x, y], i) => {
      if (!i) return "M" + x + "," + y;
      const [a, b] = points[i - 1];
      const d = (x - a) * 0.38;
      return " C" + (a + d) + " " + b + " " + (x - d) + " " + y + " " + x + " " + y;
    })
    .join(" ");
}

export function MetricsSkeleton() {
  return (
    <div className="metrics" aria-busy="true" aria-label="Loading metrics">
      {[0, 1, 2, 3].map((i) => (
        <div className="metric box skeleton" key={i} style={{ height: 122 }} />
      ))}
    </div>
  );
}

export function Metrics({ rows = [], previous = [], series = [], totals = null, previousTotals = null }) {
  const sums = totals
    ? [totals.totalScans, totals.threatsDetected, totals.highRisk, totals.lowRisk]
    : stats(rows);
  const old = previousTotals
    ? [previousTotals.totalScans, previousTotals.threatsDetected, previousTotals.highRisk, previousTotals.lowRisk]
    : stats(previous);

  return (
    <div className="metrics">
      {cards.map(([title, I], i) => {
        const values = series.length ? series.map((b) => b.y[i]) : [0, 0];
        const min = Math.min(...values);
        const max = Math.max(...values);
        const diff = old[i] ? ((sums[i] - old[i]) / old[i]) * 100 : 0;
        const d = path(
          values.map((v, j) => [
            (j * 120) / Math.max(1, values.length - 1),
            39 - (34 * (v - min)) / (max - min || 1),
          ]),
        );
        const Icon = diff >= 0 ? TrendingUp : TrendingDown;
        return (
          <section className="metric box" key={title} style={{ "--color": colors[i] }}>
            <div className="metric-title">
              <span className="sq">
                <I size={19} />
              </span>
              {title}
            </div>
            <div className="number">{sums[i].toLocaleString("en-US")}</div>
            <svg className="spark" viewBox="0 0 120 48" preserveAspectRatio="none" aria-hidden="true">
              <defs>
                <linearGradient id={"s" + i} x2="0" y2="1">
                  <stop stopColor={colors[i]} stopOpacity=".32" />
                  <stop offset="1" stopColor={colors[i]} stopOpacity="0" />
                </linearGradient>
              </defs>
              <path d={d + " L120 48 H0Z"} fill={"url(#s" + i + ")"} />
              <path d={d} stroke={colors[i]} fill="none" strokeWidth="1.7" vectorEffect="non-scaling-stroke" />
            </svg>
            <div className="change">
              {old[i] ? (
                <>
                  <strong style={{ color: diff >= 0 === (i === 0 || i === 3) ? colors[3] : colors[1] }}>
                    <Icon size={14} />
                    {Math.abs(diff).toFixed(1)}%
                  </strong>{" "}
                  vs previous
                </>
              ) : (
                "No prior scans"
              )}
            </div>
          </section>
        );
      })}
    </div>
  );
}

export function Activity({ series = [], h = 168 }) {
  const [sel, set] = useState(null);
  const [visible, toggle] = useState([true, true]);
  const ref = useRef();
  const [W, width] = useState(500);
  useEffect(() => {
    const obs = new ResizeObserver(() => width(ref.current?.clientWidth || 500));
    obs.observe(ref.current);
    return () => obs.disconnect();
  }, []);

  const H = 182;
  const n = Math.max(2, series.length);
  const safeSeries = series.length ? series : [{ time: Date.now() - h * hours, y: [0, 0, 0, 0] }, { time: Date.now(), y: [0, 0, 0, 0] }];
  const mx = Math.max(
    1,
    ...safeSeries.flatMap((b) => b.y.slice(0, 2).map((v, i) => (visible[i] ? v : 0))),
  );
  const step = mx <= 10 ? 2 : mx <= 50 ? 5 : mx <= 120 ? 10 : 50;
  const max = Math.max(1, Math.ceil(mx / (4 * step))) * step * 4;
  const x = (i) => 34 + (i * (W - 48)) / Math.max(1, safeSeries.length - 1);
  const y = (v) => H - ((H - 12) * v) / max;
  const tick = (i) =>
    new Date(safeSeries[i].time + (h === 168 ? hours * 12 : 0)).toLocaleString(
      "en-US",
      h <= 24 ? { hour: "numeric", minute: h === 1 ? "2-digit" : undefined } : { month: "short", day: "numeric" },
    );
  const ticks = Array.from({ length: Math.min(6, safeSeries.length) }, (_, i) =>
    Math.round(((safeSeries.length - 1) * i) / Math.max(1, Math.min(5, safeSeries.length - 1))),
  );

  return (
    <section className="activity box">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <h3>Activity overview</h3>
        <div className="legend">
          {["Scans", "Threats"].map((l, i) => (
            <button
              key={l}
              aria-pressed={visible[i]}
              onClick={() => toggle(visible.map((v, k) => (k === i ? !v : v || !visible[1 - k])))}
              style={{ opacity: visible[i] ? 1 : 0.5 }}
            >
              <i style={{ background: colors[i] }} />
              {l}
            </button>
          ))}
        </div>
      </div>
      <div className="plot" ref={ref}>
        <svg
          width="100%"
          height="100%"
          viewBox={"0 0 " + W + " 218"}
          preserveAspectRatio="none"
          onPointerLeave={() => set(null)}
          onPointerMove={(e) =>
            set(
              Math.min(
                safeSeries.length - 1,
                Math.max(
                  0,
                  Math.round(
                    ((e.clientX - e.currentTarget.getBoundingClientRect().left - 34) * (safeSeries.length - 1)) /
                      Math.max(1, W - 48),
                  ),
                ),
              ),
            )
          }
          aria-label="Scans and threats by time interval"
        >
          {[0, 1, 2, 3, 4].map((i) => (
            <g key={i}>
              <text x="0" y={y((i * max) / 4) + 4}>
                {(i * max) / 4}
              </text>
              <line x1="34" x2={W - 14} y1={y((i * max) / 4)} y2={y((i * max) / 4)} stroke="#30313e" strokeDasharray="4 4" />
            </g>
          ))}
          {ticks.map((i, j) =>
            W < 405 && j % 2 ? null : (
              <text key={j} y="210" x={Math.min(x(i), W - 23)} textAnchor="middle">
                {tick(i)}
              </text>
            ),
          )}
          {[0, 1].map((i) => {
            if (!visible[i]) return null;
            const d = path(safeSeries.map((b, j) => [x(j), y(b.y[i])]));
            return (
              <g key={i}>
                <defs>
                  <linearGradient x2="0" y2="1" id={"a" + i}>
                    <stop stopColor={colors[i]} stopOpacity=".36" />
                    <stop offset="1" stopColor={colors[i]} stopOpacity=".01" />
                  </linearGradient>
                </defs>
                <path d={d + " V" + H + " H34Z"} fill={"url(#a" + i + ")"} />
                <path d={d} fill="none" stroke={colors[i]} strokeWidth="2.4" strokeLinecap="round" />
                {safeSeries[sel] && (
                  <>
                    <line x1={x(sel)} x2={x(sel)} y1="10" y2={H} stroke="#ffffff30" />
                    <circle cx={x(sel)} cy={y(safeSeries[sel].y[i])} r="4" stroke="white" fill={colors[i]} />
                  </>
                )}
              </g>
            );
          })}
        </svg>
        {safeSeries[sel] && (
          <div className="tooltip" style={{ left: Math.min(W - 155, Math.max(0, x(sel) - 72)) }}>
            {fmt(safeSeries[sel].time)}
            <br />
            {safeSeries[sel].y[0]} scans · {safeSeries[sel].y[1]} threats
          </div>
        )}
      </div>
    </section>
  );
}

export function Breakdown({ typeDist = [], totals = null, onFilter }) {
  const high = totals?.highRisk ?? 0;
  const med = totals?.mediumRisk ?? 0;
  const low = totals?.lowRisk ?? 0;
  const total = Math.max(1, high + med + low);

  return (
    <div className="breakdownGrid">
      <section className="box padded stack">
        <h3>Severity distribution</h3>
        {[
          ["High", high, "#ff637f"],
          ["Medium", med, "#ffae54"],
          ["Low", low, "#38d5ac"],
        ].map(([label, val, col]) => (
          <button
            key={label}
            className="distRow"
            onClick={() => onFilter?.(label)}
            aria-label={`Filter ${label} risk scans`}
          >
            <div className="flex justify-between w-full">
              <span>{label}</span>
              <strong>{val}</strong>
            </div>
            <div className="distBar">
              <div style={{ width: `${(val / total) * 100}%`, background: col }} />
            </div>
          </button>
        ))}
      </section>
      <section className="box padded stack">
        <h3>Threat distribution by tool</h3>
        {!typeDist.length && <small>No scans in this period yet.</small>}
        {typeDist.map((item) => (
          <div className="distRow static" key={item.type}>
            <div className="flex justify-between w-full">
              <span>{labels[item.type] || item.type}</span>
              <small>{item.count} scans · {item.threats} flagged</small>
            </div>
            <div className="distBar">
              <div style={{ width: `${(item.count / Math.max(1, ...typeDist.map((t) => t.count))) * 100}%`, background: "#9d7aff" }} />
            </div>
          </div>
        ))}
      </section>
    </div>
  );
}

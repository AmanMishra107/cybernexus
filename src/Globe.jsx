import React, { useEffect, useRef, useState } from "react";
import { geoEquirectangular, geoPath } from "d3-geo";
import { feature } from "topojson-client";
import land from "world-atlas/land-110m.json";
import { Pause, Play, Maximize2, Globe2, ZoomIn, ZoomOut, RotateCcw } from "lucide-react";
import { regions } from "./data";

const rad = Math.PI / 180;
let dots;
function landPoints() {
  const c = document.createElement("canvas");
  c.width = 1440;
  c.height = 720;
  const ctx = c.getContext("2d");
  ctx.beginPath();
  geoPath(
    geoEquirectangular()
      .translate([720, 360])
      .scale(720 / Math.PI),
    ctx,
  )(feature(land, land.objects.land));
  ctx.fill();
  const mask = ctx.getImageData(0, 0, 1440, 720).data;
  const pts = [];
  for (let lat = -86; lat < 86; lat += 1.08) {
    for (let lon = -180; lon < 180; lon += 1.08 / Math.cos(lat * rad)) {
      const x = Math.floor((180 + lon) * 4);
      const y = Math.floor((90 - lat) * 4);
      if (mask[(y * 1440 + x) * 4 + 3] > 60) pts.push(vec(lon, lat));
    }
  }
  return pts;
}

function vec(lon, lat) {
  return [
    Math.cos(lat * rad) * Math.sin(lon * rad),
    Math.sin(lat * rad),
    Math.cos(lat * rad) * Math.cos(lon * rad),
  ];
}

// Illustrative arcs rendered ONLY in Demo workspace (never fabricated for production data)
const demoRoutes = [
  [1, 0], [1, 5], [6, 7], [0, 3], [2, 1], [12, 13], [7, 10],
  [5, 8], [3, 4], [4, 13], [11, 9], [17, 16], [8, 19],
];

export default function Globe({ rows = [], regionStats = null, onExpand, large = false }) {
  const canvas = useRef();
  const angle = useRef(34);
  const tilt = useRef(24);
  const drag = useRef(null);
  const projectedNodes = useRef([]);
  const [zoom, setZoom] = useState(1);
  const [hover, setHover] = useState(null);
  const [pause, setPause] = useState(
    () => matchMedia("(prefers-reduced-motion: reduce)").matches,
  );

  const isDemo = rows.some((r) => r.demo);

  // Build real counts per region from either server-aggregated regionStats or current rows
  const statsByRegion = regions.map(([name]) => {
    if (regionStats) {
      const hit = regionStats.find((s) => s.region === name);
      return {
        name,
        count: hit?.count || 0,
        high: hit?.highCount || 0,
        maxScore: hit?.maxScore || 0,
      };
    }
    const matching = rows.filter((r) => r.region === name && r.score >= 35);
    return {
      name,
      count: matching.length,
      high: matching.filter((r) => r.score >= 70).length,
      maxScore: Math.max(0, ...matching.map((r) => r.score)),
    };
  });

  const activeKey = statsByRegion.map((s) => `${s.count}:${s.high}`).join("|");

  useEffect(() => {
    dots ??= landPoints();
    const el = canvas.current;
    const ctx = el.getContext("2d");
    let prev = 0;
    let frame;
    let dirty = true;
    const obs = new ResizeObserver(() => (dirty = true));
    obs.observe(el);

    function render(t) {
      frame = requestAnimationFrame(render);
      if (!dirty && (pause || t - prev < 40 || document.hidden) && !drag.current) return;
      if (!pause && !drag.current && prev) {
        angle.current += Math.min(100, t - prev) * 0.002;
      }
      prev = t;
      dirty = false;

      const W = el.clientWidth;
      const H = el.clientHeight;
      const dpr = Math.min(2, devicePixelRatio || 1);
      if (!W || !H) return;
      if (el.width !== Math.round(W * dpr) || el.height !== Math.round(H * dpr)) {
        el.width = W * dpr;
        el.height = H * dpr;
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, W, H);

      const baseR = large
        ? Math.min(W * 0.41, H * 0.41)
        : Math.min(W * 0.42, H * 0.615);
      const R = baseR * zoom;
      const cx = W * 0.5;
      const cy = large ? H * 0.5 : H * 0.68;
      ctx.translate(cx, cy);

      const a = angle.current * rad;
      const b = tilt.current * rad;
      const sa = Math.sin(a), ca = Math.cos(a), sb = Math.sin(b), cb = Math.cos(b);

      function proj([x, y, z]) {
        const k = x * sa + z * ca;
        return [(x * ca - z * sa) * R, (k * sb - y * cb) * R, k * cb + y * sb];
      }
      function glow(x, y, r, col) {
        const g = ctx.createRadialGradient(x, y, 0, x, y, r);
        g.addColorStop(0, col);
        g.addColorStop(1, col.slice(0, 7) + "00");
        ctx.fillStyle = g;
        ctx.fillRect(x - r, y - r, r * 2, r * 2);
      }

      for (let i = 0; i < 125; i++) {
        ctx.fillStyle = "rgba(172,151,255," + (0.14 + (i % 5) * 0.08) + ")";
        ctx.fillRect(((i * 357.59) % W) - cx, ((i * 173.1) % H) - cy, 1, 1);
      }

      const atm = ctx.createRadialGradient(0, 0, R * 0.96, 0, 0, R * 1.28);
      atm.addColorStop(0, "#936aff90");
      atm.addColorStop(0.19, "#6c42f840");
      atm.addColorStop(1, "#6033ef00");
      ctx.fillStyle = atm;
      ctx.fillRect(-1.3 * R, -1.3 * R, R * 2.6, R * 2.6);

      const ocean = ctx.createRadialGradient(0, R * 0.06, R * 0.1, 0, 0, R * 1.04);
      ocean.addColorStop(0, "#14112d");
      ocean.addColorStop(0.68, "#1a1544");
      ocean.addColorStop(0.9, "#30206a");
      ocean.addColorStop(1, "#6947d5");
      ctx.beginPath();
      ctx.arc(0, 0, R, 0, Math.PI * 2);
      ctx.fillStyle = ocean;
      ctx.fill();
      ctx.strokeStyle = "#b197ff";
      ctx.lineWidth = 1;
      ctx.stroke();

      ctx.strokeStyle = "#ab8bff33";
      ctx.lineWidth = 0.55;
      ctx.beginPath();
      for (let i = -180; i < 180; i += 15) {
        for (let j = -90; j <= 90; j += 2) {
          const [x, y, z] = proj(vec(i, j));
          if (z > 0) ctx.lineTo(x, y);
          else ctx.moveTo(x, y);
          ctx.moveTo(x, y);
        }
      }
      ctx.stroke();

      ctx.beginPath();
      for (let i = -75; i <= 75; i += 15) {
        for (let j = -180; j <= 180; j += 2) {
          const [x, y, z] = proj(vec(j, i));
          if (z > 0 && j !== -180) ctx.lineTo(x, y);
          else ctx.moveTo(x, y);
        }
      }
      ctx.stroke();

      const colors = ["#7962d7", "#805fe8", "#8864ff", "#9374ff", "#a17fff", "#ae90ff"];
      for (const pt of dots) {
        const [x, y, z] = proj(pt);
        if (z <= 0) continue;
        const r = R * 0.0054 * (0.54 + z * 0.6);
        ctx.fillStyle = colors[Math.floor((1 - z) * 5.99)];
        ctx.fillRect(x - r, y - r, r * 2, r * 2);
      }

      const nodes = regions.map(([, lon, lat]) => proj(vec(lon, lat)));
      projectedNodes.current = nodes.map(([x, y, z], i) => ({
        x: x + cx,
        y: y + cy,
        z,
        ...statsByRegion[i],
      }));

      // Illustrative arcs ONLY in Demo mode — never fabricate cross-country attacks in production
      if (isDemo) {
        for (const [k, [i, j]] of demoRoutes.entries()) {
          if (!statsByRegion[i].count || !statsByRegion[j].count) continue;
          const [x, y, z] = nodes[i];
          const [u, v, w] = nodes[j];
          if (z < 0 || w < 0) continue;
          const mid = (x + u) * 0.58;
          const top = (v + y) * 0.5 - Math.hypot(u - x, v - y) * 0.55;
          const col = k % 3 === 0 ? "#ff855e" : "#ba99ff";
          ctx.beginPath();
          ctx.moveTo(x, y);
          ctx.quadraticCurveTo(mid, top, u, v);
          ctx.strokeStyle = col + "ca";
          ctx.lineWidth = 0.95;
          ctx.stroke();
          const p = (t / 3400 + k * 0.38) % 1;
          const q = 1 - p;
          glow(
            x * q * q + 2 * q * p * mid + u * p * p,
            y * q * q + 2 * q * p * top + v * p * p,
            4,
            "#fff4ff",
          );
        }
      }

      nodes.forEach(([x, y, z], i) => {
        const st = statsByRegion[i];
        if (z < 0.04 || !st.count) return;
        // Severity-based marker colors
        const col = st.high > 0 ? "#ff604f" : st.maxScore >= 35 ? "#ffae54" : "#38d5ac";
        const sizeBoost = Math.min(4, Math.log2(st.count + 1));
        glow(x, y, 14 + sizeBoost * 2, col + "aa");
        ctx.strokeStyle = col + "bb";
        ctx.lineWidth = 0.9;
        ctx.beginPath();
        ctx.arc(x, y, 5 + sizeBoost + 1.8 * Math.sin(t * 0.002 + i), 0, Math.PI * 2);
        ctx.stroke();
        ctx.fillStyle = col;
        ctx.beginPath();
        ctx.arc(x, y, 3.2 + sizeBoost * 0.3, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = "#fff";
        ctx.beginPath();
        ctx.arc(x, y, 1.5, 0, Math.PI * 2);
        ctx.fill();
      });
    }

    render(performance.now());
    return () => {
      cancelAnimationFrame(frame);
      obs.disconnect();
    };
  }, [pause, activeKey, large, zoom, isDemo]);

  function onPointerDown(e) {
    drag.current = { x: e.clientX, y: e.clientY, angle: angle.current, tilt: tilt.current };
    e.currentTarget.setPointerCapture?.(e.pointerId);
  }
  function onPointerMove(e) {
    if (drag.current) {
      angle.current = drag.current.angle + (e.clientX - drag.current.x) * 0.35;
      tilt.current = Math.max(-55, Math.min(55, drag.current.tilt - (e.clientY - drag.current.y) * 0.25));
      setHover(null);
      return;
    }
    const rect = e.currentTarget.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    const hit = projectedNodes.current.find(
      (n) => n.z > 0.04 && n.count > 0 && Math.hypot(n.x - mx, n.y - my) < 16,
    );
    setHover(hit || null);
  }
  function onPointerUp() {
    drag.current = null;
  }

  const activeCount = statsByRegion.filter((s) => s.count > 0).length;

  return (
    <div className={"globe " + (large ? "big" : "")}>
      <canvas
        ref={canvas}
        style={{ cursor: drag.current ? "grabbing" : "grab" }}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerLeave={() => {
          drag.current = null;
          setHover(null);
        }}
        onWheel={(e) => {
          e.preventDefault();
          setZoom((z) => Math.max(0.75, Math.min(2.1, z + (e.deltaY < 0 ? 0.12 : -0.12))));
        }}
        aria-label="Interactive rotating 3D globe showing threat counts by assigned region"
      />
      {hover && (
        <div
          className="tooltip"
          style={{
            left: Math.min(Math.max(12, hover.x + 12), 260),
            top: Math.max(46, hover.y - 10),
            pointerEvents: "none",
          }}
        >
          <strong>{hover.name}</strong>
          <br />
          {hover.count} flagged · {hover.high} high risk
          <br />
          <small>{isDemo ? "Simulated location" : "Approximate / assigned"}</small>
        </div>
      )}
      <div className="globetop">
        <h3>Global threat map</h3>
        <div className="flex gap-1">
          <button aria-label="Zoom in" onClick={() => setZoom((z) => Math.min(2.1, +(z + 0.2).toFixed(2)))} className="icon">
            <ZoomIn />
          </button>
          <button aria-label="Zoom out" onClick={() => setZoom((z) => Math.max(0.75, +(z - 0.2).toFixed(2)))} className="icon">
            <ZoomOut />
          </button>
          {zoom !== 1 && (
            <button aria-label="Reset view" onClick={() => { setZoom(1); tilt.current = 24; }} className="icon">
              <RotateCcw />
            </button>
          )}
          <button
            aria-label={pause ? "Play rotation" : "Pause rotation"}
            onClick={() => setPause(!pause)}
            className="icon"
          >
            {pause ? <Play /> : <Pause />}
          </button>
          {!large && (
            <button aria-label="Expand map" onClick={onExpand} className="icon">
              <Maximize2 />
            </button>
          )}
        </div>
      </div>
      <div className="globeinfo">
        <Globe2 size={15} />
        {activeCount} regions {isDemo ? "· Simulated" : "· Assigned"}
        <span className="globeLegend">
          <i style={{ background: "#ff604f" }} />High
          <i style={{ background: "#ffae54" }} />Med
        </span>
      </div>
    </div>
  );
}

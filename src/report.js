import { PDFDocument, StandardFonts, rgb } from "pdf-lib";
import { labels, severity } from "./analyze.js";

const ink = rgb(0.08, 0.08, 0.17);
const soft = rgb(0.34, 0.36, 0.46);
const violet = rgb(0.38, 0.2, 0.85);
const red = rgb(0.88, 0.24, 0.36);
const amber = rgb(0.88, 0.56, 0.15);
const green = rgb(0.14, 0.68, 0.52);

export function csvSafe(value) {
  let s = String(value ?? "");
  // Prevent CSV formula injection (OWASP guidance)
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return `"${s.replaceAll('"', '""')}"`;
}

export function exportCsv(rows) {
  const headers = ["ID", "Target", "Type", "Risk", "Score", "Region", "Timestamp_UTC", "Findings"];
  const lines = [headers.join(",")];
  for (const r of rows) {
    lines.push(
      [
        r.id,
        r.target,
        labels[r.type] || r.type,
        severity(r.score),
        r.score,
        r.region || "",
        new Date(r.time).toISOString(),
        (r.findings || []).map((f) => f.title).join("; "),
      ]
        .map(csvSafe)
        .join(","),
    );
  }
  return lines.join("\n");
}

export function exportJson(rows, meta = {}) {
  return JSON.stringify(
    {
      reportId: meta.reportId || `CN-${Date.now().toString(36).toUpperCase()}`,
      generatedAt: new Date().toISOString(),
      confidentiality: meta.confidentiality || "Internal",
      organization: meta.organization || "CyberNexus Workspace",
      recordCount: rows.length,
      records: rows,
    },
    null,
    2,
  );
}

export async function report(rows, meta = {}) {
  if (!rows.length) throw Error("No records selected.");
  const pdf = await PDFDocument.create();
  const reportId = meta.reportId || `CN-${Date.now().toString(36).toUpperCase()}`;
  const isDemo = rows.some((r) => r.demo);
  const confidentiality = isDemo ? "DEMO / SIMULATED" : meta.confidentiality || "INTERNAL";

  pdf.setTitle(`CyberNexus Security Report (${reportId})`);
  pdf.setAuthor("CyberNexus v3.0.0");

  const regular = await pdf.embedFont(StandardFonts.Helvetica);
  const bold = await pdf.embedFont(StandardFonts.HelveticaBold);
  let page;
  let y;

  const txt = (text, x, top, size = 10, color = ink, font = regular, limit = 500) => {
    let str = String(text ?? "")
      .normalize("NFKD")
      .replace(/[\u0300-\u036f]/g, "")
      .replace(/[^\x20-\x7E]/g, "?");
    if (font.widthOfTextAtSize(str, size) > limit) {
      while (str && font.widthOfTextAtSize(str + "...", size) > limit) str = str.slice(0, -1);
      str += "...";
    }
    page.drawText(str, { x, y: 842 - top, size, font, color });
  };

  function next() {
    page = pdf.addPage([595, 842]);
    page.drawRectangle({ x: 0, y: 762, width: 595, height: 80, color: ink });
    txt("CyberNexus", 38, 44, 20, rgb(0.77, 0.67, 1), bold);
    txt("Enterprise Security Operations  ·  v3.0.0", 38, 62, 8, rgb(0.75, 0.76, 0.86), regular);
    txt(
      isDemo ? "DEMO  /  SIMULATED DATA" : (meta.title || "SECURITY REPORT").toUpperCase(),
      310,
      44,
      10,
      rgb(1, 1, 1),
      bold,
      250,
    );
    txt(`Report ID: ${reportId}  ·  ${confidentiality}`, 310, 62, 8, rgb(0.77, 0.67, 1), regular, 250);
    txt(
      `Generated ${new Date().toISOString()}   /   ${rows.length} record(s)   /   ${meta.organization || "Authorized Workspace"}`,
      38,
      102,
      8.5,
      soft,
      regular,
      518,
    );
    txt(
      "Heuristic defensive review only. Verify all findings independently. Non-ASCII text is transliterated or marked with ?.",
      38,
      812,
      7.5,
      soft,
      regular,
      465,
    );
    txt(`Page ${pdf.getPageCount()}`, 510, 812, 8.5, soft, regular);
    y = 128;
  }

  next();

  if (rows.length === 1) {
    const r = rows[0];
    const line = (v, size = 10.5, color = ink, font = regular) => {
      const parts = [];
      let rest = String(v ?? "");
      while (rest.length > 72) {
        let cut = rest.lastIndexOf(" ", 72);
        if (cut <= 0) cut = 72;
        parts.push(rest.slice(0, cut));
        rest = rest.slice(cut).trimStart();
      }
      parts.push(rest);
      for (const s of parts) {
        if (y > 774) next();
        txt(s, 38, y, size, color, font, 518);
        y += size + 4;
      }
    };
    const riskColor = r.score >= 70 ? red : r.score >= 35 ? amber : green;
    page.drawRectangle({ x: 38, y: 842 - y - 40, width: 519, height: 48, color: rgb(0.95, 0.95, 0.99) });
    txt(
      `${labels[r.type] || r.type} analysis   /   ${severity(r.score)} risk   /   ${r.score} of 100`,
      50,
      y + 18,
      14,
      riskColor,
      bold,
      495,
    );
    txt(r.target, 50, y + 34, 10, ink, regular, 495);
    y += 58;

    if (r.brief) {
      line(`Analyst brief / ${r.provider || "Local"} / Verify independently`, 11, violet, bold);
      for (const paragraph of String(r.brief).split("\n")) line(paragraph, 9.5);
      y += 8;
    }
    line(`Timestamp (UTC): ${new Date(r.time).toISOString()}`, 9.5, soft);
    y += 10;
    line("Observed metadata & facts", 11.5, violet, bold);
    for (const [k, v] of Object.entries(r.facts || {})) {
      if (y > 768) next();
      txt(k, 38, y, 9, soft, bold, 150);
      txt(v, 195, y, 9, ink, regular, 360);
      y += 14;
    }
    y += 10;
    line("Findings and defensive recommendations", 11.5, violet, bold);
    if (!r.findings?.length) {
      line("No matching indicators. Confirm the source independently.", 9.5);
    }
    for (const item of r.findings || []) {
      if (y > 730) next();
      y += 4;
      line(`${item.title} (+${item.weight})`, 10.5, ink, bold);
      line(item.detail, 9.5, soft);
      line(item.action, 9.5, violet);
    }
  } else {
    // Executive summary KPI bar & severity distribution bar
    const high = rows.filter((r) => r.score >= 70).length;
    const med = rows.filter((r) => r.score >= 35 && r.score < 70).length;
    const low = rows.length - high - med;
    const kpis = [
      ["TOTAL", rows.length, violet],
      ["HIGH", high, red],
      ["MEDIUM", med, amber],
      ["LOW", low, green],
    ];
    kpis.forEach(([label, val, col], i) => {
      const kx = 38 + i * 132;
      page.drawRectangle({ x: kx, y: 842 - y - 40, width: 122, height: 46, color: rgb(0.95, 0.95, 0.99) });
      txt(label, kx + 10, y + 10, 7.5, soft, bold);
      txt(String(val), kx + 10, y + 30, 17, col, bold);
    });
    y += 58;
    // Proportional horizontal severity bar
    const barW = 518;
    const wH = (high / rows.length) * barW;
    const wM = (med / rows.length) * barW;
    const wL = barW - wH - wM;
    if (wH > 0) page.drawRectangle({ x: 38, y: 842 - y - 6, width: wH, height: 8, color: red });
    if (wM > 0) page.drawRectangle({ x: 38 + wH, y: 842 - y - 6, width: wM, height: 8, color: amber });
    if (wL > 0) page.drawRectangle({ x: 38 + wH + wM, y: 842 - y - 6, width: wL, height: 8, color: green });
    y += 22;

    const head = () => {
      ["Target", "Type", "Risk", "Score", "Time (UTC)"].forEach((v, i) =>
        txt(v, [38, 240, 324, 382, 438][i], y, 9.5, violet, bold),
      );
      y += 20;
    };
    head();
    for (const [i, r] of rows.entries()) {
      if (y > 778) {
        next();
        head();
      }
      if (i % 2 === 0)
        page.drawRectangle({ x: 30, y: 842 - y - 5, width: 535, height: 19, color: rgb(0.96, 0.96, 0.995) });
      [
        r.target,
        labels[r.type] || r.type,
        severity(r.score),
        String(r.score),
        new Date(r.time).toISOString().slice(0, 16).replace("T", " "),
      ].forEach((v, j) =>
        txt(v, [38, 240, 324, 382, 438][j], y, 9, ink, regular, [195, 76, 52, 48, 120][j]),
      );
      y += 20;
    }
  }
  return pdf.save();
}

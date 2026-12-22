import { labels } from "./analyze.js";
export const hours = 3600000;
export const windows = {
  1: "Last hour",
  24: "Last 24 hours",
  168: "Last 7 days",
  720: "Last 30 days",
  2160: "Last 90 days",
};
export const regions = [
  ["Mumbai", 72.8, 19.1],
  ["London", -0.12, 51.5],
  ["New York", -74, 40.7],
  ["Singapore", 103.8, 1.3],
  ["Tokyo", 139.7, 35.7],
  ["Lagos", 3.4, 6.45],
  ["Berlin", 13.4, 52.5],
  ["Dubai", 55.3, 25.2],
  ["São Paulo", -46.6, -23.5],
  ["Sydney", 151, -33.8],
  ["Nairobi", 36.8, -1.3],
  ["Bangkok", 100.5, 13.75],
  ["Cairo", 31.23, 30.04],
  ["Astana", 71.4, 51.2],
  ["Madrid", -3.7, 40.4],
  ["Beijing", 116.4, 39.9],
  ["Toronto", -79.4, 43.7],
  ["San Francisco", -122.4, 37.8],
  ["Santiago", -70.7, -33.4],
  ["Cape Town", 18.4, -33.9],
];
const names = {
  url: [
    "secure-login.example.net",
    "docs.example.org",
    "billing-update.test",
    "accounts.example.net",
    "portal.example.com",
    "cdn.example.org",
    "verify-order.example.test",
  ],
  file: [
    "invoice_Q4.pdf",
    "design_assets.zip",
    "quarterly-report.pdf",
    "receipt.png",
    "statement.pdf.exe",
    "setup.msi",
    "policy.docx",
  ],
  email: [
    "security@accounts.test",
    "Update your payment details",
    "Project timeline",
    "Your order receipt",
    "Unusual sign-in detected",
    "Confirm your account",
    "Weekly status",
  ],
  log: [
    "auth.log",
    "access_2026.log",
    "server-events.csv",
    "firewall.log",
    "security.jsonl",
    "audit.log",
    "system.log",
  ],
  extension: [
    "Quick Translate",
    "Tab Manager",
    "PDF Viewer Plus",
    "Note Clipper",
    "Color Finder",
    "Ad Filter",
    "Reader Mode",
  ],
};
const scenarios = {
  url: [
    "Unusual redirect pattern",
    "Review the host and redirect with the site owner.",
  ],
  file: [
    "File format anomaly",
    "Verify the file source and check it with endpoint protection.",
  ],
  email: [
    "Sender identity mismatch",
    "Verify the sender using a known channel.",
  ],
  log: [
    "Repeated access failures",
    "Review the account activity and session history.",
  ],
  extension: [
    "Broad browser permissions",
    "Limit site access in browser settings.",
  ],
};
export function demo(now) {
  let seed = 1029;
  const rand = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  let rows = [];
  const counts = [
    24, 35, 27, 61, 50, 38, 46, 83, 62, 55, 65, 52, 69, 92, 69, 60, 68, 41, 49,
    33, 52, 76, 63, 69, 98, 70, 78, 54,
  ];
  const flags = [
    4, 9, 6, 18, 12, 9, 13, 25, 18, 9, 15, 8, 12, 32, 24, 12, 19, 10, 15, 7, 12,
    26, 13, 18, 34, 19, 24, 13,
  ];
  for (let i = 0; i < 240; i++) {
    const count = counts[27 - i] ?? Math.floor(12 + 72 * rand());
    for (let j = 0; j < count; j++) {
      let type = Object.keys(labels)[Math.floor(rand() * 5)];
      let score = (i < 28 ? (j * 17) % count < flags[27 - i] : rand() < 0.27)
        ? Math.floor(35 + 65 * rand())
        : Math.floor(rand() * 25);
      let target = names[type][Math.floor(rand() * 7)];
      if (i === 0 && j < 5) {
        type = Object.keys(labels)[j];
        target = names[type][0];
        score = [92, 54, 8, 76, 16][j];
      }
      let region = regions[Math.floor(rand() * regions.length)][0];
      const time =
        now - (i * 360 + (j * 360) / count + (i === 0 ? 2 : 0)) * 60000;
      rows.push({
        id: "demo-" + i + "-" + j,
        time,
        type,
        target,
        score,
        region,
        demo: true,
        facts: { Source: "Simulated event", Region: region },
        findings:
          score >= 35
            ? [
                {
                  title: scenarios[type][0],
                  detail:
                    "Illustrative " +
                    labels[type].toLowerCase() +
                    " finding for the demo workspace.",
                  weight: score,
                  action: scenarios[type][1],
                },
              ]
            : [],
      });
    }
  }
  return rows;
}
export function stats(data) {
  const flagged = data.filter((r) => r.score >= 35).length;
  return [
    data.length,
    flagged,
    data.filter((r) => r.score >= 70).length,
    data.length - flagged,
  ];
}
export function group(data, h, now) {
  const n = h === 24 ? 24 : h === 168 ? 28 : 30;
  const buckets = Array.from({ length: n }, (_, i) => ({
    time: now - ((n - i) * h * hours) / n,
    rows: [],
  }));
  for (let row of data) {
    const k = n - 1 - Math.floor(((now - row.time) * n) / (h * hours));
    if (buckets[k]) buckets[k].rows.push(row);
  }
  return buckets.map(({ time, rows }) => ({ time, y: stats(rows) }));
}
export function since(t, now = Date.now()) {
  const n = Math.floor((now - t) / 60000);
  return n < 1
    ? "Just now"
    : n < 60
      ? n + " min ago"
      : n < 1440
        ? Math.floor(n / 60) + " hr ago"
        : Math.floor(n / 1440) + " d ago";
}
export const fmt = (t) =>
  new Date(t).toLocaleString("en-US", {
    day: "numeric",
    month: "short",
    hour: "numeric",
    minute: "2-digit",
  });
export const catalogURL =
  "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";
export function catalog(obj) {
  if (!Array.isArray(obj?.vulnerabilities))
    throw Error("Select a CISA KEV JSON catalog.");
  const rows = obj.vulnerabilities
    .slice(0, 10000)
    .filter(
      (x) =>
        /^CVE-\d{4}-\d{4,}$/i.test(x?.cveID) && typeof x.dateAdded === "string",
    )
    .map((x) => ({
      id: x.cveID,
      vendor: String(x.vendorProject),
      product: String(x.product),
      title: String(x.vulnerabilityName),
      date: x.dateAdded,
      action: String(x.requiredAction),
      due: String(x.dueDate || "—"),
    }))
    .sort((a, b) => b.date.localeCompare(a.date));
  if (!rows.length) throw Error("No valid catalog entries found.");
  return rows;
}
export const examples = [
  ["CVE-2021-44228", "Apache", "Log4j", "Remote code execution", "2021-12-10"],
  [
    "CVE-2021-34527",
    "Microsoft",
    "Windows Print Spooler",
    "Remote code execution",
    "2021-07-01",
  ],
  [
    "CVE-2017-0144",
    "Microsoft",
    "Windows SMB",
    "Remote code execution",
    "2017-03-14",
  ],
  [
    "CVE-2014-0160",
    "OpenSSL",
    "OpenSSL",
    "Information disclosure",
    "2014-04-07",
  ],
].map(([id, vendor, product, title, date]) => ({
  id,
  vendor,
  product,
  title,
  date,
  action:
    "Check your inventory against the vendor advisory. Apply the supported update if affected.",
}));

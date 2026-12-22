// Threat Intelligence sync engine (CISA KEV, NVD API 2.0, MITRE ATT&CK summary)
// Focuses strictly on defensive patch prioritization, remediation, and asset matching.

export const CISA_KEV_URL =
  "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";

export const MITRE_DEFENSIVE_TECHNIQUES = [
  { id: "T1566", name: "Phishing", tactic: "Initial Access", mitigation: "Email filtering (SPF/DKIM/DMARC), user awareness, MFA, URL inspection." },
  { id: "T1110", name: "Brute Force", tactic: "Credential Access", mitigation: "Account lockout, rate limiting, strong MFA, login anomaly alerting." },
  { id: "T1078", name: "Valid Accounts", tactic: "Persistence", mitigation: "Least privilege, session revocation, privileged access reviews, SSO/MFA." },
  { id: "T1190", name: "Exploit Public-Facing Application", tactic: "Initial Access", mitigation: "Timely patching via CISA KEV/NVD prioritization, WAF, network segmentation." },
  { id: "T1059", name: "Command and Scripting Interpreter", tactic: "Execution", mitigation: "Application allowlisting, endpoint detection, script block logging." },
  { id: "T1048", name: "Exfiltration Over Alternative Protocol", tactic: "Exfiltration", mitigation: "DLP policies, egress filtering, DNS/proxy monitoring." },
  { id: "T1176", name: "Browser Extensions", tactic: "Persistence", mitigation: "Extension allowlists, manifest permission review, least-privilege policies." },
  { id: "T1486", name: "Data Encrypted for Impact", tactic: "Impact", mitigation: "Offline immutable backups, restore rehearsals, EDR isolation, least privilege." },
];

export const SEED_ADVISORIES = [
  {
    external_id: "CVE-2021-44228",
    source: "CISA KEV (Seed)",
    vendor: "Apache",
    product: "Log4j",
    title: "Apache Log4j2 Remote Code Execution (Log4Shell)",
    severity: "Critical",
    cvss_score: 10.0,
    description: "Historical reference entry. Refresh live CISA KEV or NVD feeds for current advisories.",
    action: "Check authorized asset inventory for Apache Log4j2 versions and apply vendor security updates.",
    published_at: "2021-12-10",
    due_date: "2021-12-24",
    url: "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
  },
  {
    external_id: "CVE-2021-34527",
    source: "CISA KEV (Seed)",
    vendor: "Microsoft",
    product: "Windows Print Spooler",
    title: "Microsoft Windows Print Spooler Remote Code Execution",
    severity: "High",
    cvss_score: 8.8,
    description: "Historical reference entry. Refresh live CISA KEV or NVD feeds for current advisories.",
    action: "Disable Print Spooler where unnecessary and apply the vendor security patch.",
    published_at: "2021-07-01",
    due_date: "2021-07-15",
    url: "https://nvd.nist.gov/vuln/detail/CVE-2021-34527",
  },
  {
    external_id: "CVE-2017-0144",
    source: "CISA KEV (Seed)",
    vendor: "Microsoft",
    product: "Windows SMB",
    title: "Microsoft SMBv1 Remote Code Execution",
    severity: "High",
    cvss_score: 8.1,
    description: "Historical reference entry. Refresh live CISA KEV or NVD feeds for current advisories.",
    action: "Disable SMBv1 and apply supported Microsoft security updates.",
    published_at: "2017-03-14",
    due_date: "2017-04-01",
    url: "https://nvd.nist.gov/vuln/detail/CVE-2017-0144",
  },
  {
    external_id: "CVE-2014-0160",
    source: "CISA KEV (Seed)",
    vendor: "OpenSSL",
    product: "OpenSSL",
    title: "OpenSSL TLS Heartbeat Information Disclosure (Heartbleed)",
    severity: "High",
    cvss_score: 7.5,
    description: "Historical reference entry. Refresh live CISA KEV or NVD feeds for current advisories.",
    action: "Upgrade OpenSSL to a patched release and rotate affected TLS certificates.",
    published_at: "2014-04-07",
    due_date: "2014-04-21",
    url: "https://nvd.nist.gov/vuln/detail/CVE-2014-0160",
  },
];

export async function seedThreatIntel(db) {
  const existing = await db.one("SELECT COUNT(*) AS n FROM threat_intelligence");
  if (Number(existing?.n || 0) > 0) return 0;
  const now = Date.now();
  await db.batch(
    SEED_ADVISORIES.map((a) => [
      "INSERT INTO threat_intelligence(id,source,external_id,title,vendor,product,severity,cvss_score,description,action,published_at,due_date,url,synced_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(external_id) DO NOTHING",
      crypto.randomUUID(),
      a.source,
      a.external_id,
      a.title,
      a.vendor,
      a.product,
      a.severity,
      a.cvss_score,
      a.description,
      a.action,
      a.published_at,
      a.due_date,
      a.url,
      now,
    ]),
  );
  return SEED_ADVISORIES.length;
}

export async function syncCisaKev(db, importedData = null) {
  const data =
    importedData ||
    (await (
      await fetch(CISA_KEV_URL, {
        signal: AbortSignal.timeout(20000),
        redirect: "error",
      })
    ).json());
  if (!Array.isArray(data?.vulnerabilities)) {
    throw new Error("Invalid CISA KEV payload");
  }
  const now = Date.now();
  const items = data.vulnerabilities
    .slice(0, 2000)
    .filter((x) => /^CVE-\d{4}-\d{4,}$/i.test(x?.cveID) && typeof x.dateAdded === "string");
  const queries = items.map((x) => [
    `INSERT INTO threat_intelligence(id,source,external_id,title,vendor,product,severity,cvss_score,description,action,published_at,due_date,url,synced_at)
     VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
     ON CONFLICT(external_id) DO UPDATE SET
       source=excluded.source,
       title=excluded.title,
       action=excluded.action,
       due_date=excluded.due_date,
       synced_at=excluded.synced_at`,
    crypto.randomUUID(),
    importedData ? "CISA KEV (Imported)" : "CISA KEV",
    x.cveID,
    String(x.vulnerabilityName || x.cveID).slice(0, 240),
    String(x.vendorProject || "").slice(0, 120),
    String(x.product || "").slice(0, 120),
    "High",
    null,
    String(x.shortDescription || "").slice(0, 800),
    String(x.requiredAction || "Review vendor advisory and apply patch.").slice(0, 500),
    x.dateAdded,
    String(x.dueDate || ""),
    `https://nvd.nist.gov/vuln/detail/${x.cveID}`,
    now,
  ]);
  for (let i = 0; i < queries.length; i += 100) {
    await db.batch(queries.slice(i, i + 100));
  }
  return { synced: items.length, source: importedData ? "imported" : "cisa_kev", at: now };
}

export async function syncNvdRecent(db) {
  const pubStart = new Date(Date.now() - 7 * 86400000).toISOString();
  const pubEnd = new Date().toISOString();
  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${encodeURIComponent(pubStart)}&pubEndDate=${encodeURIComponent(pubEnd)}&resultsPerPage=50`;
  const headers = process.env.NVD_API_KEY ? { apiKey: process.env.NVD_API_KEY } : {};
  const res = await fetch(url, { headers, signal: AbortSignal.timeout(20000), redirect: "error" });
  if (!res.ok) throw new Error(`NVD returned HTTP ${res.status}`);
  const body = await res.json();
  const vulns = body?.vulnerabilities || [];
  const now = Date.now();
  const queries = [];
  for (const item of vulns) {
    const cve = item?.cve;
    if (!cve?.id || !/^CVE-\d{4}-\d{4,}$/i.test(cve.id)) continue;
    const metric =
      cve.metrics?.cvssMetricV31?.[0]?.cvssData ||
      cve.metrics?.cvssMetricV30?.[0]?.cvssData ||
      cve.metrics?.cvssMetricV2?.[0]?.cvssData;
    const score = metric?.baseScore ?? null;
    const sev =
      score === null
        ? "Medium"
        : score >= 9
          ? "Critical"
          : score >= 7
            ? "High"
            : score >= 4
              ? "Medium"
              : "Low";
    const desc =
      cve.descriptions?.find((d) => d.lang === "en")?.value || cve.id;
    queries.push([
      `INSERT INTO threat_intelligence(id,source,external_id,title,vendor,product,severity,cvss_score,description,action,published_at,due_date,url,synced_at)
       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
       ON CONFLICT(external_id) DO UPDATE SET
         cvss_score=COALESCE(excluded.cvss_score, threat_intelligence.cvss_score),
         severity=excluded.severity,
         synced_at=excluded.synced_at`,
      crypto.randomUUID(),
      "NVD",
      cve.id,
      desc.slice(0, 180),
      "",
      "",
      sev,
      score,
      desc.slice(0, 800),
      "Review vendor advisory, confirm affected versions against asset inventory, and patch.",
      (cve.published || "").slice(0, 10),
      "",
      `https://nvd.nist.gov/vuln/detail/${cve.id}`,
      now,
    ]);
  }
  if (queries.length) await db.batch(queries);
  return { synced: queries.length, source: "nvd", at: now };
}

export function matchAssetsToAdvisories(assets, advisories) {
  const matches = [];
  for (const asset of assets) {
    const vendor = (asset.vendor || "").toLowerCase();
    const product = (asset.product || "").toLowerCase();
    if (!vendor && !product) continue;
    for (const adv of advisories) {
      const hay = `${adv.vendor || ""} ${adv.product || ""} ${adv.title || ""} ${adv.description || ""}`.toLowerCase();
      const vendorHit = vendor && hay.includes(vendor);
      const productHit = product && hay.includes(product);
      if (productHit && (!vendor || vendorHit)) {
        matches.push({
          assetId: asset.id,
          assetName: asset.name,
          assetCriticality: asset.criticality,
          cveId: adv.external_id,
          title: adv.title,
          severity: adv.severity,
          cvssScore: adv.cvss_score,
          action: adv.action,
        });
      }
    }
  }
  return matches.slice(0, 100);
}

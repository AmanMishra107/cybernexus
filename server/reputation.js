// Defensive threat reputation integrations with caching, retry, quota tracking, and privacy guards.
// Supports: VirusTotal, Google Safe Browsing, AbuseIPDB, URLhaus, ThreatFox, and ClamAV status.
import net from "node:net";
import { isPrivateOrReservedIp } from "./crypto.js";

const CACHE_TTL_MS = 6 * 60 * 60 * 1000; // 6 hours

async function fetchWithRetry(url, options, retries = 2) {
  let lastErr;
  for (let i = 0; i <= retries; i++) {
    try {
      const res = await fetch(url, {
        ...options,
        redirect: "error",
        signal: AbortSignal.timeout(15000),
      });
      if (res.status === 429 && i < retries) {
        await new Promise((r) => setTimeout(r, 800 * 2 ** i));
        continue;
      }
      return res;
    } catch (err) {
      lastErr = err;
      if (i < retries) await new Promise((r) => setTimeout(r, 500 * 2 ** i));
    }
  }
  throw lastErr;
}

async function getCache(db, cacheKey) {
  const row = await db.one(
    "SELECT result_json FROM reputation_cache WHERE cache_key=? AND expires>?",
    cacheKey,
    Date.now(),
  );
  if (!row) return null;
  try {
    return JSON.parse(row.result_json);
  } catch {
    return null;
  }
}

async function setCache(db, cacheKey, provider, indicatorType, data) {
  const now = Date.now();
  try {
    await db.batch([
      [
        "INSERT INTO reputation_cache(cache_key,provider,indicator_type,result_json,expires,created) VALUES(?,?,?,?,?,?) ON CONFLICT(cache_key) DO UPDATE SET result_json=excluded.result_json, expires=excluded.expires",
        cacheKey,
        provider,
        indicatorType,
        JSON.stringify(data),
        now + CACHE_TTL_MS,
        now,
      ],
    ]);
  } catch {
    // Non-fatal cache write failure
  }
}

async function logUsage(db, { orgId, memberId, provider, endpoint, statusCode, latencyMs, cached }) {
  try {
    await db.batch([
      [
        "INSERT INTO api_usage(id,org_id,member_id,provider,endpoint,tokens_in,tokens_out,cost_usd_micros,status_code,latency_ms,cached,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        crypto.randomUUID(),
        orgId || null,
        memberId || null,
        provider,
        endpoint,
        0,
        0,
        0,
        statusCode || 200,
        latencyMs || 0,
        cached ? 1 : 0,
        Date.now(),
      ],
    ]);
  } catch {
    // Non-fatal usage logging failure
  }
}

export async function lookupFileHash(db, hash, ctx = {}, keys = process.env) {
  const key = `vt:file:${hash}`;
  const cached = await getCache(db, key);
  if (cached) {
    await logUsage(db, { ...ctx, provider: "virustotal", endpoint: "files", statusCode: 200, latencyMs: 0, cached: true });
    return { ...cached, cached: true };
  }
  const apiKey = keys?.VT_API_KEY || process.env.VT_API_KEY;
  if (!apiKey) return { available: false, provider: "virustotal", error: "VT_API_KEY not configured" };

  const t0 = Date.now();
  const r = await fetchWithRetry(`https://www.virustotal.com/api/v3/files/${hash}`, {
    headers: { "x-apikey": apiKey },
  });
  const latencyMs = Date.now() - t0;
  await logUsage(db, { ...ctx, provider: "virustotal", endpoint: "files", statusCode: r.status, latencyMs, cached: false });
  if (r.status === 404) {
    const out = { found: false, provider: "VirusTotal", checkedAt: new Date().toISOString() };
    await setCache(db, key, "virustotal", "file", out);
    return out;
  }
  if (!r.ok) throw new Error(`VirusTotal returned HTTP ${r.status}`);
  const attrs = (await r.json())?.data?.attributes || {};
  const stats = attrs.last_analysis_stats || {};
  const out = {
    found: true,
    provider: "VirusTotal",
    malicious: stats.malicious ?? 0,
    suspicious: stats.suspicious ?? 0,
    undetected: stats.undetected ?? 0,
    harmless: stats.harmless ?? 0,
    lastAnalysisDate: attrs.last_analysis_date
      ? new Date(attrs.last_analysis_date * 1000).toISOString()
      : null,
    reputation: attrs.reputation ?? 0,
    meaningfulName: attrs.meaningful_name || null,
    checkedAt: new Date().toISOString(),
  };
  await setCache(db, key, "virustotal", "file", out);
  return out;
}

export async function lookupUrlReputation(db, targetUrl, ctx = {}) {
  const results = [];
  const key = `url:${targetUrl}`;
  const cached = await getCache(db, key);
  if (cached) {
    await logUsage(db, { ...ctx, provider: "reputation", endpoint: "url", statusCode: 200, latencyMs: 0, cached: true });
    return { ...cached, cached: true };
  }

  // 1. VirusTotal existing URL report (does NOT submit/scan fresh URL)
  if (process.env.VT_API_KEY) {
    const t0 = Date.now();
    try {
      const urlId = Buffer.from(targetUrl).toString("base64url");
      const r = await fetchWithRetry(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
        headers: { "x-apikey": process.env.VT_API_KEY },
      }, 1);
      await logUsage(db, { ...ctx, provider: "virustotal", endpoint: "urls", statusCode: r.status, latencyMs: Date.now() - t0, cached: false });
      if (r.status === 404) {
        results.push({ provider: "VirusTotal", found: false, note: "No existing report" });
      } else if (r.ok) {
        const attrs = (await r.json())?.data?.attributes || {};
        const stats = attrs.last_analysis_stats || {};
        results.push({
          provider: "VirusTotal",
          found: true,
          malicious: stats.malicious ?? 0,
          suspicious: stats.suspicious ?? 0,
          harmless: stats.harmless ?? 0,
          undetected: stats.undetected ?? 0,
          lastAnalysisDate: attrs.last_analysis_date
            ? new Date(attrs.last_analysis_date * 1000).toISOString()
            : null,
        });
      } else {
        results.push({ provider: "VirusTotal", available: false, error: `HTTP ${r.status}` });
      }
    } catch {
      results.push({ provider: "VirusTotal", available: false, error: "Request failed" });
    }
  } else {
    results.push({ provider: "VirusTotal", available: false, error: "Not configured" });
  }

  // 2. Google Safe Browsing v4
  if (process.env.GOOGLE_SAFE_BROWSING_API_KEY) {
    const t0 = Date.now();
    try {
      const r = await fetchWithRetry(
        `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(process.env.GOOGLE_SAFE_BROWSING_API_KEY)}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            client: { clientId: "cybernexus", clientVersion: "3.0.0" },
            threatInfo: {
              threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
              platformTypes: ["ANY_PLATFORM"],
              threatEntryTypes: ["URL"],
              threatEntries: [{ url: targetUrl }],
            },
          }),
        },
        1,
      );
      await logUsage(db, { ...ctx, provider: "google_safe_browsing", endpoint: "threatMatches", statusCode: r.status, latencyMs: Date.now() - t0, cached: false });
      if (r.ok) {
        const body = await r.json();
        const matches = body?.matches || [];
        results.push({
          provider: "Google Safe Browsing",
          found: matches.length > 0,
          threatTypes: matches.map((m) => m.threatType),
        });
      } else {
        results.push({ provider: "Google Safe Browsing", available: false, error: `HTTP ${r.status}` });
      }
    } catch {
      results.push({ provider: "Google Safe Browsing", available: false, error: "Request failed" });
    }
  } else {
    results.push({ provider: "Google Safe Browsing", available: false, error: "Not configured" });
  }

  // 3. URLhaus (public abuse.ch lookup)
  if (process.env.URLHAUS_ENABLED !== "0") {
    const t0 = Date.now();
    try {
      const r = await fetchWithRetry("https://urlhaus-api.abuse.ch/v1/url/", {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          ...(process.env.URLHAUS_AUTH_KEY ? { "Auth-Key": process.env.URLHAUS_AUTH_KEY } : {}),
        },
        body: new URLSearchParams({ url: targetUrl }).toString(),
      }, 1);
      await logUsage(db, { ...ctx, provider: "urlhaus", endpoint: "url", statusCode: r.status, latencyMs: Date.now() - t0, cached: false });
      if (r.ok) {
        const data = await r.json();
        results.push({
          provider: "URLhaus",
          found: data.query_status === "ok",
          status: data.url_status || null,
          threat: data.threat || null,
          tags: data.tags || [],
        });
      }
    } catch {
      results.push({ provider: "URLhaus", available: false, error: "Unavailable" });
    }
  }

  const out = { indicator: targetUrl, type: "url", results, checkedAt: new Date().toISOString() };
  await setCache(db, key, "multi", "url", out);
  return out;
}

export async function lookupDomainReputation(db, domain, ctx = {}) {
  const key = `domain:${domain}`;
  const cached = await getCache(db, key);
  if (cached) return { ...cached, cached: true };
  const results = [];

  if (process.env.VT_API_KEY) {
    const t0 = Date.now();
    try {
      const r = await fetchWithRetry(`https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}`, {
        headers: { "x-apikey": process.env.VT_API_KEY },
      }, 1);
      await logUsage(db, { ...ctx, provider: "virustotal", endpoint: "domains", statusCode: r.status, latencyMs: Date.now() - t0, cached: false });
      if (r.ok) {
        const attrs = (await r.json())?.data?.attributes || {};
        const stats = attrs.last_analysis_stats || {};
        results.push({
          provider: "VirusTotal",
          found: true,
          malicious: stats.malicious ?? 0,
          suspicious: stats.suspicious ?? 0,
          harmless: stats.harmless ?? 0,
          reputation: attrs.reputation ?? 0,
          categories: Object.values(attrs.categories || {}).slice(0, 5),
        });
      } else {
        results.push({ provider: "VirusTotal", found: false, note: `HTTP ${r.status}` });
      }
    } catch {
      results.push({ provider: "VirusTotal", available: false, error: "Request failed" });
    }
  } else {
    results.push({ provider: "VirusTotal", available: false, error: "Not configured" });
  }

  if (process.env.THREATFOX_API_KEY) {
    const t0 = Date.now();
    try {
      const r = await fetchWithRetry("https://threatfox-api.abuse.ch/api/v1/", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Auth-Key": process.env.THREATFOX_API_KEY,
        },
        body: JSON.stringify({ query: "search_ioc", search_term: domain }),
      }, 1);
      await logUsage(db, { ...ctx, provider: "threatfox", endpoint: "search_ioc", statusCode: r.status, latencyMs: Date.now() - t0, cached: false });
      if (r.ok) {
        const d = await r.json();
        results.push({
          provider: "ThreatFox",
          found: d.query_status === "ok" && Array.isArray(d.data) && d.data.length > 0,
          matches: Array.isArray(d.data) ? d.data.slice(0, 5).map((x) => ({ malware: x.malware_printable, threatType: x.threat_type })) : [],
        });
      }
    } catch {
      results.push({ provider: "ThreatFox", available: false, error: "Unavailable" });
    }
  } else {
    results.push({ provider: "ThreatFox", available: false, error: "Not configured" });
  }

  const out = { indicator: domain, type: "domain", results, checkedAt: new Date().toISOString() };
  await setCache(db, key, "multi", "domain", out);
  return out;
}

export async function lookupIpReputation(db, ip, ctx = {}) {
  if (isPrivateOrReservedIp(ip)) {
    throw new Error("Private, loopback, or reserved IP addresses are never sent to external reputation services.");
  }
  const key = `ip:${ip}`;
  const cached = await getCache(db, key);
  if (cached) return { ...cached, cached: true };
  const results = [];

  if (process.env.ABUSEIPDB_API_KEY) {
    const t0 = Date.now();
    try {
      const r = await fetchWithRetry(
        `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
        { headers: { Key: process.env.ABUSEIPDB_API_KEY, Accept: "application/json" } },
        1,
      );
      await logUsage(db, { ...ctx, provider: "abuseipdb", endpoint: "check", statusCode: r.status, latencyMs: Date.now() - t0, cached: false });
      if (r.ok) {
        const d = (await r.json())?.data || {};
        results.push({
          provider: "AbuseIPDB",
          found: true,
          abuseConfidenceScore: d.abuseConfidenceScore ?? 0,
          totalReports: d.totalReports ?? 0,
          countryCode: d.countryCode || null,
          isp: d.isp || null,
          usageType: d.usageType || null,
          lastReportedAt: d.lastReportedAt || null,
        });
      } else {
        results.push({ provider: "AbuseIPDB", available: false, error: `HTTP ${r.status}` });
      }
    } catch {
      results.push({ provider: "AbuseIPDB", available: false, error: "Request failed" });
    }
  } else {
    results.push({ provider: "AbuseIPDB", available: false, error: "Not configured" });
  }

  if (process.env.VT_API_KEY) {
    const t0 = Date.now();
    try {
      const r = await fetchWithRetry(`https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`, {
        headers: { "x-apikey": process.env.VT_API_KEY },
      }, 1);
      await logUsage(db, { ...ctx, provider: "virustotal", endpoint: "ip_addresses", statusCode: r.status, latencyMs: Date.now() - t0, cached: false });
      if (r.ok) {
        const attrs = (await r.json())?.data?.attributes || {};
        const stats = attrs.last_analysis_stats || {};
        results.push({
          provider: "VirusTotal",
          found: true,
          malicious: stats.malicious ?? 0,
          suspicious: stats.suspicious ?? 0,
          harmless: stats.harmless ?? 0,
          country: attrs.country || null,
          asOwner: attrs.as_owner || null,
        });
      }
    } catch {
      results.push({ provider: "VirusTotal", available: false, error: "Request failed" });
    }
  }

  const out = { indicator: ip, type: "ip", results, checkedAt: new Date().toISOString() };
  await setCache(db, key, "multi", "ip", out);
  return out;
}

export function checkClamAvStatus() {
  const host = process.env.CLAMAV_HOST;
  const port = Number(process.env.CLAMAV_PORT || 3310);
  if (!host) {
    return Promise.resolve({ configured: false, ok: false, message: "CLAMAV_HOST not configured" });
  }
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port, timeout: 3000 });
    let buf = "";
    socket.on("connect", () => socket.write("PING\n"));
    socket.on("data", (d) => (buf += d.toString()));
    socket.on("end", () => {
      resolve({
        configured: true,
        ok: buf.trim() === "PONG",
        message: buf.trim() === "PONG" ? "ClamAV daemon reachable" : "Unexpected response",
      });
    });
    socket.on("error", () => resolve({ configured: true, ok: false, message: "ClamAV daemon unreachable" }));
    socket.on("timeout", () => {
      socket.destroy();
      resolve({ configured: true, ok: false, message: "ClamAV daemon timeout" });
    });
  });
}

export function providerStatus() {
  return {
    virustotal: Boolean(process.env.VT_API_KEY),
    googleSafeBrowsing: Boolean(process.env.GOOGLE_SAFE_BROWSING_API_KEY),
    abuseipdb: Boolean(process.env.ABUSEIPDB_API_KEY),
    threatfox: Boolean(process.env.THREATFOX_API_KEY),
    urlhaus: process.env.URLHAUS_ENABLED !== "0",
    nvd: Boolean(process.env.NVD_API_KEY),
    clamav: Boolean(process.env.CLAMAV_HOST),
    gemini: Boolean(process.env.GEMINI_API_KEY),
    redis: Boolean(process.env.REDIS_URL),
    sentry: Boolean(process.env.SENTRY_DSN),
  };
}

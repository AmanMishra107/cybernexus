import PostalMime from "postal-mime";
import { unzipSync } from "fflate";
import model from "./model.json" with { type: "json" };

export const severity = (n) => (n >= 70 ? "High" : n >= 35 ? "Medium" : "Low");
export const labels = {
  url: "URL",
  email: "Email",
  file: "File",
  log: "Log",
  extension: "Extension",
};
export const maxSize = (t) =>
  ({ file: 25, email: 3, extension: 5, log: 2, url: 0 })[t] * 1048576;

export const sample = {
  url: "http://secure-account.verify-login.example.test/reset?redirect=https%3A%2F%2Fexample.test",
  email:
    "From: Billing Desk <billing@example.test>\nTo: user@example.org\nSubject: Urgent: Verify your account\nReply-To: agent@other.test\nAuthentication-Results: mx.example.org; spf=fail; dkim=none; dmarc=fail\n\nYour account will be suspended. Verify your password at http://verify-payment.example.test/login",
  log:
    Array.from(
      { length: 7 },
      (_, i) =>
        "2026-08-03T08:31:0" +
        i +
        "Z sshd: Failed password for analyst from 192.0.2.14 port 50120 ssh2",
    ).join("\n") +
    "\n2026-08-03T08:31:29Z sshd: Accepted publickey for analyst from 192.0.2.14 port 50121 ssh2",
  extension: JSON.stringify(
    {
      name: "Sample Notes",
      version: "1.2.0",
      manifest_version: 3,
      permissions: ["storage", "cookies", "scripting", "history"],
      host_permissions: ["<all_urls>"],
    },
    null,
    2,
  ),
  file: "MZ  CyberNexus inert teaching sample. This is plain text with an illustrative signature.",
};

const clean = (s) =>
  String(s ?? "")
    .replace(/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g, " ")
    .slice(0, 180);

export async function sha(bytes) {
  return Array.from(
    new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
    (x) => x.toString(16).padStart(2, "0"),
  ).join("");
}

function shannonEntropy(bytes) {
  if (!bytes || !bytes.length) return 0;
  const freq = new Uint32Array(256);
  const sampleLen = Math.min(bytes.length, 262144);
  for (let i = 0; i < sampleLen; i++) freq[bytes[i]]++;
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (!freq[i]) continue;
    const p = freq[i] / sampleLen;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

function record(type, target) {
  const findings = [];
  const facts = {};
  function add(weight, title, detail, action) {
    findings.push({ weight, title, detail: clean(detail), action });
  }
  function finish() {
    return {
      type,
      target: clean(target),
      facts,
      findings,
      score: Math.min(
        100,
        findings.reduce((n, f) => n + f.weight, 0),
      ),
      id: crypto.randomUUID(),
      time: Date.now(),
    };
  }
  return { facts, add, finish };
}

export const MODEL_INFO = {
  version: model.version || "v2.0-rf16-phiusiil",
  trees: model.trees?.length || 16,
  evaluation: model.evaluation || {
    train: 196423,
    test: 39372,
    precision: 0.907,
    recall: 0.515,
    confusion: [[25697, 685], [6304, 6686]],
  },
};

export function predictProbability(input) {
  const u = new URL(input);
  const h = u.hostname
    .toLowerCase()
    .replace(/^www\./, "")
    .replace(/\.$/, "");
  const t = u.pathname + u.search;
  const x = [
    h.length,
    h.split(".").length - 1,
    (h.match(/-/g) || []).length,
    (h.match(/[0-9]/g) || []).length,
    Math.max(...h.split(".").map((v) => v.length)),
    Number(h.includes("xn--")),
    Number(
      /secure|account|login|verify|billing|signin|update|support|confirm/.test(h),
    ),
    new Set(h).size,
    t.length,
    t.split("/").length - 1,
    (t.match(/[0-9]/g) || []).length,
    t.split("=").length - 1,
    t.split("%").length - 1,
  ];
  const total = model.trees.reduce((sum, tree) => {
    let i = 0;
    while (tree[i][0] >= 0) {
      const [f, n, l, r] = tree[i];
      i = x[f] <= n ? l : r;
    }
    return sum + tree[i][4];
  }, 0);
  return total / model.trees.length;
}

export function predict(input) {
  return predictProbability(input) >= 0.5;
}

export function inspectURL(raw) {
  const s = raw.trim();
  if (!s || s.length > 4096 || /\s/.test(s))
    throw Error("Enter one complete web address up to 4,096 characters.");
  let u;
  try {
    u = new URL(/^[a-z]+:\/\//i.test(s) ? s : "https://" + s);
  } catch {}
  if (
    !u ||
    !["http:", "https:"].includes(u.protocol) ||
    !/[.:]/.test(u.hostname) ||
    u.hostname.length > 253 ||
    (!u.hostname.startsWith("[") &&
      u.hostname
        .replace(/\.$/, "")
        .split(".")
        .some((p) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(p)))
  )
    throw Error("Enter a domain or HTTP(S) URL, such as example.org.");

  const h = u.hostname.toLowerCase();
  const { facts, add, finish } = record("url", h);
  facts.Host = h;
  facts.Protocol = u.protocol.slice(0, -1).toUpperCase();
  facts["URL length"] = String(u.href.length);
  facts["Model version"] = MODEL_INFO.version;

  if (u.protocol === "http:")
    add(
      15,
      "Unencrypted HTTP",
      "The address uses plain HTTP.",
      "Avoid sending sensitive information.",
    );
  if (u.username || u.password)
    add(
      40,
      "Embedded user information",
      "Text before @ can conceal the destination.",
      "Check the actual host separately.",
    );
  if (/^\d+(\.\d+){3}$|^\[/.test(h))
    add(
      30,
      "Numeric destination",
      "This address uses an IP instead of a domain.",
      "Verify the destination against an approved inventory.",
    );
  if (h.includes("xn--"))
    add(
      25,
      "Internationalized name",
      "The encoded name may contain lookalike characters.",
      "Compare the spelling with a trusted bookmark.",
    );
  if (h.split(".").length >= 5)
    add(15, "Deep subdomains", h, "Read the domain from right to left.");
  if (
    /(verify|signin|login|account|password|wallet|secure|billing|unlock|payment|reset|confirm)/i.test(
      h + u.pathname,
    )
  )
    add(
      15,
      "Sign-in or payment wording",
      "Account-related terms can appear in legitimate and fraudulent links.",
      "Use a trusted bookmark for sign-in.",
    );
  if (/[0-9]/.test(h) && /[a-z]/i.test(h) && /(payp|micros|googl|amaz|app1e|bank|login)/i.test(h))
    add(
      20,
      "Possible lookalike spelling",
      "Hostname mixes digits or altered spelling with sensitive brand/auth keywords.",
      "Compare character-by-character with the official domain.",
    );
  if ([...u.searchParams.values()].some((v) => /^https?:\/\//i.test(v)))
    add(
      20,
      "Nested destination",
      "A query field contains a second URL.",
      "Verify any redirect with the site owner.",
    );
  if (/\.(exe|scr|bat|cmd|js|vbs|msi|ps1)$/i.test(u.pathname))
    add(
      40,
      "Direct executable link",
      "The path ends in a script or installer suffix.",
      "Use an approved software source.",
    );
  if (s.length > 160 || /%[a-f\d]{2}(?:%[a-f\d]{2}){3}/i.test(s))
    add(
      10,
      "Complex URL",
      "Long or encoded components may hide intent.",
      "Ask the sender for a direct address.",
    );

  const prob = predictProbability(u.href);
  const flagged = prob >= 0.5;
  facts["ML probability"] = (prob * 100).toFixed(1) + "%";
  facts["Local ML pattern"] = flagged ? "Suspicious" : "No strong match";
  if (flagged)
    add(
      15,
      "Lexical model match",
      `Random Forest probability ${(prob * 100).toFixed(1)}% resembles labeled phishing examples (UCI PhiUSIIL). Verify independently.`,
      "Confirm the official domain independently.",
    );
  return finish();
}

async function email(text) {
  if (!/^(From|Subject|To|Received|Message-ID|Reply-To|Return-Path):/im.test(text))
    throw Error("Paste a raw email with headers such as From and Subject.");
  let msg;
  try {
    msg = await PostalMime.parse(text);
  } catch {
    throw Error("Unable to parse this message. Try a raw .eml export.");
  }
  const { facts, add, finish } = record("email", msg.subject || "Untitled email");
  const host = (a) => a?.address?.split("@").pop()?.toLowerCase();
  const extractDomainFromHeader = (val) =>
    val?.match(/@([a-z0-9.-]+\.[a-z]{2,})/i)?.[1]?.toLowerCase() || null;

  const sender = host(msg.from);
  const reply = host(msg.replyTo?.[0]);
  const returnPathRaw = msg.headers.find((h) => h.key === "return-path")?.value || "";
  const returnPath = extractDomainFromHeader(returnPathRaw);

  facts["Sender domain"] = clean(sender || "Unavailable");
  if (reply) facts["Reply-To domain"] = clean(reply);
  if (returnPath) facts["Return-Path domain"] = clean(returnPath);
  facts["Header verification"] = "Supplied headers only (unverified)";

  if (!sender)
    add(10, "Missing sender", "No sender domain was parsed.", "Check the original message headers.");
  if (reply && sender && reply !== sender)
    add(25, "Different reply domain", reply, "Confirm the reply address through a known channel.");
  if (returnPath && sender && returnPath !== sender && !returnPath.endsWith("." + sender))
    add(
      15,
      "Return-Path mismatch",
      `Return-Path domain ${returnPath} differs from From domain ${sender}.`,
      "Verify whether the sending infrastructure is authorized for this domain.",
    );

  const auth = msg.headers.find((h) => h.key === "authentication-results")?.value || "";
  for (const k of ["spf", "dkim", "dmarc"]) {
    const state = auth
      .match(new RegExp("\\b" + k + "\\s*=\\s*([a-z]+)", "i"))?.[1]
      ?.toLowerCase();
    facts[k.toUpperCase() + " (reported)"] = state || "Unavailable";
    if (["fail", "softfail", "permerror"].includes(state))
      add(
        k === "dmarc" ? 30 : 15,
        k.toUpperCase() + " reported " + state,
        "Only the supplied header was read.",
        "Confirm authentication results at the receiving mail server.",
      );
  }

  const body = [msg.subject, msg.text, msg.html].join(" ");
  if (/urgent|immediately|suspended|final warning|within 24 hours|action required/i.test(body))
    add(10, "Urgency language", "The message includes time pressure.", "Pause and verify before responding.");
  if (/password|verify your|one.time code|gift card|wire transfer|bank account|invoice overdue|payroll/i.test(body))
    add(15, "Sensitive request", "The message mentions credentials or financial actions.", "Do not send credentials or payment details by email.");
  if (/(ceo|cfo|executive|director|hr department|it helpdesk)/i.test(msg.from?.name || "") && reply && reply !== sender)
    add(20, "Potential impersonation", "Display name references authority with mismatched reply domain.", "Verify using an independent directory contact.");

  const links = [...new Set(body.match(/https?:\/\/[^\s<>"']+/gi) || [])].slice(0, 100);
  facts["Links considered"] = String(links.length);
  const worst = links
    .map((l) => {
      try {
        return inspectURL(l);
      } catch {
        return null;
      }
    })
    .filter(Boolean)
    .sort((a, b) => b.score - a.score)[0];
  if (worst && worst.score >= 35)
    add(30, "Suspicious link pattern", worst.target, "Keep links closed and verify the sender independently.");

  facts.Attachments = String(msg.attachments.length);
  if (msg.attachments.length) {
    const hashes = [];
    for (const a of msg.attachments.slice(0, 5)) {
      if (a.content instanceof Uint8Array || a.content instanceof ArrayBuffer) {
        const bytes = a.content instanceof Uint8Array ? a.content : new Uint8Array(a.content);
        hashes.push(`${clean(a.filename || "attachment")}: ${(await sha(bytes)).slice(0, 16)}…`);
      }
    }
    if (hashes.length) facts["Attachment digests"] = hashes.join("; ");
  }
  if (
    msg.attachments.some((a) =>
      /\.(exe|js|vbs|bat|scr|docm|xlsm|lnk|ps1|iso|cmd|msi|html?)$/i.test(a.filename || ""),
    )
  )
    add(40, "Active attachment", "A file name suggests executable or active content.", "Keep the attachment isolated for review.");

  return finish();
}

async function inspectFile(file, bytes) {
  const { facts, add, finish } = record("file", file.name);
  const hex = Array.from(bytes.slice(0, 12), (x) =>
    x.toString(16).padStart(2, "0"),
  ).join("");
  const fmt = [
    ["4d5a", "Windows executable", "exe dll sys scr"],
    ["7f454c46", "ELF", "elf so"],
    ["25504446", "PDF", "pdf"],
    ["89504e470d0a1a0a", "PNG", "png"],
    ["ffd8ff", "JPEG", "jpg jpeg"],
    ["504b0304", "ZIP container", "zip jar docx pptx xlsx docm xlsm epub apk odt"],
    ["47494638", "GIF", "gif"],
    ["1f8b", "GZIP", "gz tgz"],
    ["cafebabe", "Mach-O / Java class", "class"],
  ].find(([magic]) => hex.startsWith(magic));

  const entropy = shannonEntropy(bytes);
  facts.Bytes = String(bytes.length);
  facts["Declared type"] = clean(file.type || "Unknown");
  facts.Signature = fmt?.[1] || "Unrecognized";
  facts["SHA-256"] = await sha(bytes);
  facts.Entropy = String(entropy);
  facts.ClamAV = "Not scanned (requires backend daemon)";

  if (fmt && !fmt[2].split(" ").includes(file.name.split(".").pop().toLowerCase()))
    add(40, "Signature mismatch", fmt[1] + " header differs from the filename.", "Check the original format with the source.");
  if (/^(4d5a|7f454c46)/.test(hex) || /\.(exe|dll|bat|cmd|scr|msi|js|sh|ps1|vbs|lnk|jar|docm|xlsm)$/i.test(file.name))
    add(35, "Potentially active file", "The header or suffix suggests code or macros.", "Do not execute unknown files. Check publisher and endpoint protection.");
  if (/\.(pdf|docx?|txt|png|jpg|xlsx?)\.[^.]+$/i.test(file.name) || /[\u202e\u2067]/.test(file.name))
    add(35, "Misleading filename", "A double suffix or direction control is present.", "Confirm the complete file extension.");
  if (fmt?.[1] === "PDF" && /\/(JavaScript|Launch|OpenAction|EmbeddedFile|AA)\b/.test(new TextDecoder().decode(bytes.slice(0, 1048576))))
    add(35, "PDF action marker", "Found an interactive/action marker in the first MiB.", "Review in an approved document analysis tool.");
  if (entropy >= 7.6 && bytes.length > 4096 && fmt?.[1] !== "JPEG" && fmt?.[1] !== "PNG" && fmt?.[1] !== "ZIP container" && fmt?.[1] !== "GZIP")
    add(15, "High byte entropy", `Entropy ${entropy} bits/byte may indicate encryption, packing, or compression.`, "Inspect origin and scan with endpoint protection.");

  // Safe JPEG EXIF metadata presence indicator
  if (fmt?.[1] === "JPEG") {
    const hasExif = new TextDecoder("latin1").decode(bytes.slice(0, 65536)).includes("Exif\0\0");
    facts["EXIF metadata"] = hasExif ? "Present (inspect before sharing publicly)" : "Not detected";
  }

  // Safe ZIP metadata inspection without full extraction
  if (fmt?.[1] === "ZIP container" && bytes.length <= 5 * 1048576) {
    try {
      let entries = 0;
      let totalUncompressed = 0;
      let hasExec = false;
      unzipSync(bytes, {
        filter: (e) => {
          entries++;
          totalUncompressed += e.originalSize || 0;
          if (/\.(exe|bat|cmd|ps1|vbs|js|scr|dll)$/i.test(e.name)) hasExec = true;
          return false; // Metadata inspection only — never extract bytes
        },
      });
      facts["Archive entries"] = String(entries);
      if (totalUncompressed > 100 * bytes.length && totalUncompressed > 10 * 1048576)
        add(35, "Extreme compression ratio", "Archive reports unusually large expanded size (possible zip bomb).", "Do not extract automatically.");
      if (hasExec)
        add(25, "Executable inside archive", "Archive lists script or executable filenames.", "Inspect contents in an isolated environment.");
    } catch {
      facts["Archive inspection"] = "Could not enumerate entries";
    }
  }
  return finish();
}

function logs(raw, name) {
  const lines = raw.split(/\r?\n/).filter((s) => s.trim());
  if (!lines.length || lines.length > 30000 || lines.some((l) => l.length > 16384))
    throw Error("Use 1–30,000 lines of at most 16,384 characters each.");

  const first = lines[0].trim();
  const format = first.startsWith("{")
    ? "json/jsonl"
    : /EventID|4625|4624|4720|4728/i.test(raw.slice(0, 4000))
      ? "windows"
      : /"(GET|POST|PUT|DELETE) /.test(raw.slice(0, 2000))
        ? "apache/nginx"
        : /suricata|zeek|wazuh/i.test(raw.slice(0, 2000))
          ? "ids/siem"
          : "text/syslog";

  const { facts, add, finish } = record("log", name || "Pasted log");
  let count = 0;
  let changes = 0;
  let denied = 0;
  let follow = 0;
  let accounts = 0;
  let serviceStops = 0;
  const groups = new Map();

  for (const line of lines) {
    const ip = line.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/)?.[0];
    if (/failed password|authentication fail|invalid user|login failed|failed login|4625\b|login_failure|failed_login/i.test(line)) {
      count++;
      if (ip) groups.set(ip, (groups.get(ip) || 0) + 1);
    } else if (/accepted (password|publickey)|login success|4624\b/i.test(line) && groups.get(ip) >= 5) {
      follow++;
    }
    if (/sudo:|privilege.*(granted|changed)|added to.*admin|4728\b|4672\b/i.test(line)) changes++;
    if (/\b(denied|blocked|forbidden|403)\b/i.test(line)) denied++;
    if (/\b4720\b|useradd|new user account/i.test(line)) accounts++;
    if (/\b7036\b.*stopped|service terminated|unexpected.*stop/i.test(line)) serviceStops++;
  }
  const peak = Math.max(0, ...groups.values());
  Object.assign(facts, {
    Format: format,
    Lines: String(lines.length),
    "Authentication failures": String(count),
    "Distinct failure IPs": String(groups.size),
    "Max failures per IP": String(peak),
    "Privilege events": String(changes),
    "Denied events": String(denied),
  });
  if (accounts) facts["Account creations"] = String(accounts);
  if (serviceStops) facts["Service terminations"] = String(serviceStops);

  if (count)
    add(
      peak >= 5 ? 50 : count >= 5 ? 35 : 10,
      "Authentication failures",
      `${count} failed events. Peak per IPv4 source: ${peak}.`,
      "Review time windows, affected users and authorized access.",
    );
  if (follow)
    add(
      40,
      "Success after repeated failures",
      `${follow} later successes from an IPv4 source with at least five failures in this input.`,
      "Check whether the account owner recognizes the session.",
    );
  if (changes)
    add(15, "Privilege activity", `${changes} administrative events.`, "Compare with approved maintenance records.");
  if (denied >= 5)
    add(25, "Repeated denials", `${denied} blocked or forbidden events.`, "Review the affected service and access policy.");
  if (accounts)
    add(25, "Account creation events", `${accounts} account creation marker(s) detected.`, "Confirm provisioning approval and IAM ticket.");
  if (serviceStops)
    add(20, "Service termination events", `${serviceStops} service stop marker(s) detected.`, "Verify host stability and maintenance windows.");
  return finish();
}

function extension(text) {
  let m;
  try {
    m = JSON.parse(text);
  } catch {
    throw Error("Invalid JSON. Paste manifest.json or choose a ZIP with it at the root.");
  }
  if (
    !m?.name ||
    ![2, 3].includes(m.manifest_version) ||
    typeof m.name !== "string" ||
    ![m.permissions, m.host_permissions, m.content_scripts].every(
      (a) => a === undefined || Array.isArray(a),
    )
  )
    throw Error("Expected a named Chrome manifest, version 2 or 3.");

  const { facts, add, finish } = record("extension", m.name);
  const perms = new Set(
    [
      ...(m.permissions || []),
      ...(m.host_permissions || []),
      ...(m.content_scripts || []).flatMap((s) => (Array.isArray(s?.matches) ? s.matches : [])),
    ].filter((s) => typeof s === "string"),
  );
  facts.Manifest = String(m.manifest_version);
  facts.Version = clean(m.version || "Unspecified");
  facts["Permissions count"] = String(perms.size);
  facts["Access requested"] = clean([...perms].join(", ") || "None declared");
  if (m.background?.service_worker) facts["Service worker"] = clean(m.background.service_worker);
  if (m.externally_connectable) facts["External connectivity"] = "Declared";

  if ([...perms].some((p) => p === "<all_urls>" || /^(\*|https?):\/\/\*\//.test(p)))
    add(35, "Broad website access", "Includes a wildcard host match.", "Restrict access to necessary domains.");
  for (const [key, n] of Object.entries({
    cookies: 20,
    history: 15,
    debugger: 35,
    webRequest: 15,
    webRequestBlocking: 20,
    scripting: 15,
    clipboardRead: 20,
    management: 25,
    nativeMessaging: 30,
    proxy: 30,
    tabs: 10,
    downloads: 10,
  })) {
    if (perms.has(key))
      add(
        n,
        "Permission: " + key,
        `The extension requests ${key} access.`,
        "Check that this permission is necessary for its stated function.",
      );
  }
  if (m.manifest_version === 2)
    add(10, "Older manifest", "Manifest version 2.", "Check for a maintained release.");
  return finish();
}

export async function analyze(type, raw = "", file = null) {
  if (
    (file && file.size > maxSize(type)) ||
    (!file && type !== "url" && new Blob([raw]).size > maxSize(type))
  )
    throw Error("Input exceeds the size limit.");
  if (!file && !raw.trim()) throw Error("Provide an input first.");
  if (type === "url") return inspectURL(raw);
  if (type === "file") {
    if (!file?.size) throw Error("Choose a non-empty file.");
    return inspectFile(file, new Uint8Array(await file.arrayBuffer()));
  }
  if (type === "extension" && file && /\.zip$/i.test(file.name)) {
    try {
      let found = false;
      let entries = 0;
      const data = unzipSync(new Uint8Array(await file.arrayBuffer()), {
        filter: (e) => {
          if (++entries > 5000) throw Error();
          if (e.name !== "manifest.json") return false;
          if (found || e.originalSize > 262144 || e.originalSize > 100 * e.size) throw Error();
          found = true;
          return true;
        },
      })["manifest.json"];
      if (!data || data.length > 262144) throw Error();
      raw = new TextDecoder().decode(data);
    } catch {
      throw Error("Expected one root manifest.json up to 256 KiB in a standard ZIP.");
    }
  } else if (file) {
    raw = await file.text();
  }
  if (type === "email") return email(raw);
  if (type === "log") return logs(raw, file?.name);
  if (type === "extension") return extension(raw);
  throw Error("Unknown input type.");
}

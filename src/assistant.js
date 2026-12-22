import { stats } from "./data.js";
import { severity, labels } from "./analyze.js";

/**
 * CyberNexus v3.0.0 — Local Defensive Cybersecurity Knowledge & Workspace Reasoning Engine
 *
 * Covers 55+ deeply structured cybersecurity topics with synonym/acronym expansion,
 * compound multi-topic synthesis, dynamic workspace/scan analysis, incident report drafting,
 * remediation checklists, and interview/concept explanations.
 *
 * Note: For open-ended reasoning across arbitrary non-security domains, configure
 * GEMINI_API_KEY (or OPENAI_API_KEY / Ollama) on the server.
 */

const SYNONYMS = {
  sqli: "sql injection sqli database query",
  sql: "sql injection sqli database parameterized",
  xss: "xss cross site scripting html escape csp",
  csrf: "csrf cross site request forgery samesite token",
  ssrf: "ssrf server side request forgery internal metadata",
  idor: "idor broken object level authorization access control",
  rce: "rce remote code execution deserialization patch",
  lfi: "lfi path traversal directory file inclusion",
  rfi: "rfi remote file inclusion",
  xxe: "xxe xml external entity parser",
  mfa: "mfa 2fa totp fido2 passkey authenticator multi factor",
  "2fa": "mfa 2fa totp authenticator multi factor",
  otp: "totp otp mfa authenticator recovery",
  jwt: "jwt token session bearer expiration signing",
  oauth: "oauth oidc sso google identity token",
  oidc: "oidc oauth sso identity openid",
  saml: "saml sso enterprise identity",
  sso: "sso oauth oidc saml single sign on",
  rbac: "rbac role permission least privilege access control",
  abac: "abac rbac attribute access control",
  iam: "iam identity access management rbac least privilege mfa",
  pam: "pam privileged access management admin jit",
  siem: "siem log correlation alert monitoring wazuh splunk sentinel",
  soar: "soar automation playbook incident response",
  edr: "edr xdr endpoint antivirus telemetry isolation",
  xdr: "xdr edr endpoint detection response",
  waf: "waf web application firewall owasp ddos",
  ids: "ids ips suricata zeek network intrusion detection",
  ips: "ips ids suricata firewall block",
  vpn: "vpn wireguard zero trust remote access encryption",
  tls: "tls ssl https certificate hsts cipher encryption",
  ssl: "tls ssl https certificate hsts encryption",
  https: "https tls ssl hsts certificate encryption",
  mtls: "mtls mutual tls certificate zero trust",
  dns: "dns dnssec doh dot phishing domain spoofing",
  bgp: "bgp routing network prefix hijack",
  pki: "pki x509 certificate authority ca tls",
  ca: "ca pki certificate authority tls",
  soc: "soc security operations center analyst triage siem",
  bec: "bec business email compromise wire fraud impersonation",
  cve: "cve cvss kev nvd vulnerability patch advisory",
  cvss: "cvss cve severity score epss vulnerability",
  kev: "kev cisa cve known exploited vulnerability",
  ioc: "ioc indicator compromise hash ip domain url",
  ioa: "ioa indicator attack behavior detection",
  ttp: "ttp mitre attck tactics techniques procedures",
  mitre: "mitre attck ttp framework defense technique",
  dos: "dos ddos denial service rate limit cdn",
  ddos: "ddos dos denial service rate limit cdn waf",
  mitm: "mitm man middle tls hsts certificate pinning",
  dlp: "dlp data loss prevention exfiltration redaction",
  sbom: "sbom supply chain dependency sca vulnerability",
  sast: "sast dast sca devsecops static dynamic testing",
  dast: "dast sast sca devsecops dynamic testing",
  sca: "sca sast sbom dependency vulnerability",
  cicd: "cicd devsecops pipeline github actions secret",
  devsecops: "devsecops cicd sast dast sca sbom container",
  k8s: "kubernetes k8s container docker pod rbac",
  docker: "docker container image rootless minimal k8s",
  gdpr: "gdpr compliance privacy pii retention breach",
  hipaa: "hipaa compliance healthcare phi encryption audit",
  pci: "pci dss payment compliance encryption segmentation",
  nist: "nist csf incident response framework identify protect detect respond recover",
  iso: "iso 27001 isms compliance audit risk control",
  asvs: "owasp asvs verification security standard",
  owasp: "owasp top 10 web vulnerability sqli xss csrf ssrf",
  api: "api security rest auth rate limit schema validation owasp",
  cors: "cors cross origin browser policy header",
  csp: "csp content security policy xss header",
  hsts: "hsts strict transport security https tls header",
  aes: "aes encryption symmetric gcm at rest key",
  rsa: "rsa asymmetric encryption public private key",
  ecc: "ecc elliptic curve asymmetric encryption key",
  sha: "sha256 hash integrity digest password",
  sha256: "sha256 hash integrity digest file",
  hmac: "hmac signature integrity authentication key",
  ad: "active directory kerberos ldap windows privilege",
  kerberos: "kerberos active directory ticket windows auth",
  ldap: "ldap active directory auth tls",
  cia: "cia triad confidentiality integrity availability",
  yara: "yara malware rule signature static analysis",
  osint: "osint passive intelligence domain dns public",
  dfir: "dfir forensics incident response chain custody evidence",
  ir: "incident response lifecycle containment eradication recovery",
  mtta: "mtta mttr sla incident metric response resolution",
  mttr: "mttr mtta sla incident metric resolution",
  sla: "sla mtta mttr incident deadline priority",
  zerotrust: "zero trust never trust always verify microsegmentation mfa",
};

const KB = [
  {
    title: "What is Phishing?",
    tags: "phishing spear whaling smishing vishing social engineering scam fake email link credential",
    body:
      "**Phishing** is a social-engineering attack where attackers disguise themselves as a trusted person, brand, or organization (via email, SMS/smishing, voice/vishing, or fake websites) to trick people into revealing passwords, OTPs, banking details, or installing malware.\n\n" +
      "• **Common types:** Bulk phishing, **spear phishing** (targeted), **whaling** (executives), **BEC** (business email compromise / payment fraud), **smishing** (SMS), and **vishing** (phone calls).\n" +
      "• **Warning signs:** Urgent threats (*\"account suspended in 24 hours\"*), mismatched sender/`Reply-To` domains, lookalike URLs (`rn` vs `m`, `xn--` punycode), unexpected attachments, or requests for credentials/gift cards/wire transfers.\n" +
      "• **How to protect yourself:** Check the actual domain right-to-left, never click suspicious links (type the official URL directly), enable **phishing-resistant MFA (passkeys/FIDO2 or TOTP)**, configure **SPF/DKIM/DMARC**, and verify unusual requests out-of-band.",
  },
  {
    title: "URLs, Phishing & Lookalike Domains",
    tags: "url domain link website phishing redirect suspicious web address lookalike typosquatting punycode idn homograph open redirect click",
    body:
      "• Inspect the **registered host** separately from subdomains and path — read domains right-to-left (e.g., `secure-login.bank.evil.test` belongs to `evil.test`).\n" +
      "• Watch for text before `@` (user-info trick), raw IPv4 destinations, punycode (`xn--`), extra hyphens, URL-encoded redirects (`?redirect=https://...`), and executable suffixes (`.exe`, `.msi`, `.ps1`).\n" +
      "• Never visit suspicious URLs directly to check them — use passive lexical inspection and existing reputation reports (VirusTotal, Google Safe Browsing, URLhaus).\n" +
      "• Mitigation: type trusted URLs directly or use bookmarks, enable DNS filtering, deploy browser isolation/safe browsing, and enforce phishing-resistant MFA (FIDO2/passkeys).",
  },
  {
    title: "Email Authentication: SPF, DKIM, DMARC & Spoofing",
    tags: "email dmarc dkim spf bimi verification header reply sender mail message spoofing return-path bec phishing impersonation",
    body:
      "• **SPF** lists which IP addresses/servers are authorized to send mail for a domain.\n" +
      "• **DKIM** attaches a cryptographic signature allowing receiving servers to verify the message wasn't altered in transit.\n" +
      "• **DMARC** checks alignment between the visible `From:` domain and SPF/DKIM results, and instructs receivers to monitor (`none`), `quarantine`, or `reject` failures.\n" +
      "• Important: supplied `Authentication-Results` headers in pasted `.eml` files can be forged — always confirm against your receiving mail gateway.\n" +
      "• Check `Reply-To` and `Return-Path` mismatches, urgency/pressure wording, and BEC/wire-transfer/gift-card requests. Verify unusual financial or credential requests out-of-band (phone call or known directory contact).",
  },
  {
    title: "File Analysis, Malware & Static Forensics",
    tags: "file attachment hash sha256 sha signature magic bytes malware executable virus pdf download entropy zip archive bomb exif clamav trojan spyware rootkit fileless",
    body:
      "• Compute and compare the **SHA-256 digest** against a trusted publisher or reputation lookup (never upload private files automatically).\n" +
      "• Check **magic bytes vs file extension** (e.g., `MZ` executable header disguised as `.pdf`, double extensions like `invoice.pdf.exe`, or right-to-left override characters `\\u202e`).\n" +
      "• High **Shannon entropy** (> 7.6 bits/byte) on non-media files may indicate packing, obfuscation, or encryption.\n" +
      "• Inspect **PDF action markers** (`/JavaScript`, `/Launch`, `/OpenAction`, `/EmbeddedFile`) and **ZIP archive metadata** for executable entries or extreme compression ratios (zip bombs) without executing contents.\n" +
      "• Preserve **chain of custody** (SHA-256, timestamp, actor, handling notes). Static checks and antivirus signatures cannot guarantee a file is safe — always pair with EDR/sandbox analysis.",
  },
  {
    title: "Log Analysis, Brute Force & SIEM Monitoring",
    tags: "login logs log auth failed password events denied failures access authentication ssh 4625 4624 4720 4728 7036 syslog nginx apache jsonl siem correlation",
    body:
      "• Correlate repeated authentication failures **per IP and per account** inside configurable time windows rather than treating single errors as attacks.\n" +
      "• **Success after repeated failures** from the same source is a high-priority triage signal (potential credential stuffing or brute force success).\n" +
      "• Monitor **Windows Event IDs**: `4625` (failed logon), `4624` (successful logon), `4672` (special privileges), `4720` (account created), `4728` (added to global group), `7036` (service state change).\n" +
      "• In Linux, monitor `sshd` failures, `sudo:` privilege escalations, `useradd`, and unexpected service stops.\n" +
      "• Defensive actions: enable MFA, account lockout + rate limiting, IP allowlisting for SSH/admin panels, centralized SIEM forwarding, and alert on sudden event-volume spikes.",
  },
  {
    title: "Browser Extension Security & Privacy",
    tags: "extension permissions manifest v2 v3 browser chrome firefox cookies history tabs scripting privacy least privilege",
    body:
      "• Prefer **Manifest V3** (declarative rules, ephemeral service workers, tighter CSP) over deprecated Manifest V2.\n" +
      "• High-risk permissions to scrutinize: `<all_urls>` / wildcard host matches, `cookies`, `history`, `debugger`, `webRequestBlocking`, `scripting`, `clipboardRead`, `nativeMessaging`, `proxy`, and `management`.\n" +
      "• Check `externally_connectable` declarations to see which websites or extensions can message it.\n" +
      "• Apply **least privilege**: restrict site access to \"On click\" or specific domains, audit publisher reputation, remove unused extensions, and deploy enterprise allowlists.",
  },
  {
    title: "Risk Scoring & Triage Thresholds",
    tags: "score risk levels threshold low high medium critical safe scoring meaning calculation priority",
    body:
      "• CyberNexus sums the matched defensive rule weights and caps the score at **100**:\n" +
      "  – **Low (0–34):** Few/no indicators matched — still verify unknown sources independently.\n" +
      "  – **Medium (35–69):** Notable anomalies requiring manual analyst review.\n" +
      "  – **High (70–100):** Auto-opens an incident (configurable in Administration → Health & Settings), triggers notifications, and sets SLA deadlines.\n" +
      "• Scores are **triage priorities**, not probabilities or certifications that something is safe or malicious.",
  },
  {
    title: "SQL Injection (SQLi)",
    tags: "sql injection sqli database query parameterized prepared statement orm owasp",
    body:
      "• **What it is:** Untrusted user input is concatenated directly into a database query, altering its logic and potentially exposing, modifying, or deleting data.\n" +
      "• **Prevention (in order of strength):**\n" +
      "  1. Always use **parameterized queries / prepared statements** (`$1`, `?`) or safe ORM query builders.\n" +
      "  2. Enforce **strict input validation** (allowlists, types, lengths via schemas like Zod).\n" +
      "  3. Apply **least-privilege DB roles** (app runtime account shouldn't have DDL/superuser rights).\n" +
      "  4. Avoid exposing raw SQL errors to clients; monitor anomalous DB query patterns and enable WAF rules as defense in depth.",
  },
  {
    title: "Cross-Site Scripting (XSS)",
    tags: "xss cross site scripting html javascript dom reflected stored escape sanitize csp owasp",
    body:
      "• **What it is:** Malicious scripts injected into trusted web pages execute in victims' browsers (Stored, Reflected, or DOM-based), risking session theft, defacement, or account takeover.\n" +
      "• **Prevention:**\n" +
      "  1. Rely on **context-aware output encoding** (React auto-escapes JSX; avoid `dangerouslySetInnerHTML`, `innerHTML`, `eval`).\n" +
      "  2. If rich HTML is required, sanitize with a maintained library (e.g., DOMPurify).\n" +
      "  3. Deploy a strict **Content Security Policy (CSP)** restricting `script-src` and `object-src 'none'`.\n" +
      "  4. Mark session cookies **`HttpOnly`**, **`Secure`**, and **`SameSite=Lax/Strict`** so scripts cannot read them.",
  },
  {
    title: "CSRF (Cross-Site Request Forgery)",
    tags: "csrf cross site request forgery samesite token origin cookie state changing owasp",
    body:
      "• **What it is:** Tricking a signed-in user's browser into sending an unintended state-changing request to a site where they hold an active cookie.\n" +
      "• **Prevention:** Use `SameSite=Lax` or `Strict` cookies, verify `Origin`/`Referer` headers on state-changing requests, enforce custom request headers (CyberNexus uses `X-CyberNexus: 1`) or synchronizer/double-submit CSRF tokens, and never perform mutations via `GET`.",
  },
  {
    title: "SSRF (Server-Side Request Forgery)",
    tags: "ssrf server side request forgery internal metadata 169.254 localhost cloud aws imds owasp",
    body:
      "• **What it is:** An attacker induces a backend server to send HTTP requests to unintended internal resources (e.g., cloud metadata `169.254.169.254`, `127.0.0.1`, RFC1918 subnets).\n" +
      "• **Prevention:**\n" +
      "  1. Prefer **strict destination allowlists** (hostnames + schemes).\n" +
      "  2. Block private, loopback, link-local, multicast, and reserved IP ranges after DNS resolution.\n" +
      "  3. Disable HTTP redirects (`redirect: 'error'`) or re-validate every hop.\n" +
      "  4. Require **IMDSv2** on cloud instances and isolate outbound egress with firewall policies.",
  },
  {
    title: "Broken Access Control & IDOR",
    tags: "idor broken access control authorization rbac abac privilege escalation tenant isolation owasp",
    body:
      "• **What it is:** Users access or modify records belonging to other users or tenants (e.g., changing `/api/case/123` to `/api/case/124`) or invoke admin endpoints without authorization.\n" +
      "• **Prevention:**\n" +
      "  1. Deny by default — enforce **centralized server-side RBAC** on every route.\n" +
      "  2. Always scope database queries by **authenticated `org_id` / `owner_id`**.\n" +
      "  3. On PostgreSQL/Supabase, add **Row Level Security (RLS)** as defense in depth.\n" +
      "  4. Use unpredictable UUIDs, never trust client-supplied role/tenant IDs, and write automated cross-tenant isolation tests.",
  },
  {
    title: "OWASP Top 10 Summary",
    tags: "owasp top 10 web vulnerability security risk standard list",
    body:
      "The OWASP Top 10 (2021) highlights critical web application risks:\n" +
      "1. **A01 Broken Access Control** (RBAC, tenant scoping, RLS)\n" +
      "2. **A02 Cryptographic Failures** (TLS, AES-256-GCM, scrypt/Argon2)\n" +
      "3. **A03 Injection** (SQLi, command/LDAP injection — use parameterized queries)\n" +
      "4. **A04 Insecure Design** (threat modeling, abuse-case limits)\n" +
      "5. **A05 Security Misconfiguration** (headers, default creds, minimal services)\n" +
      "6. **A06 Vulnerable & Outdated Components** (dependency audits, SBOM, patching)\n" +
      "7. **A07 Identification & Authentication Failures** (MFA, lockout, session hygiene)\n" +
      "8. **A08 Software & Data Integrity Failures** (signed updates, CI/CD integrity)\n" +
      "9. **A09 Security Logging & Monitoring Failures** (audit logs, SIEM alerts)\n" +
      "10. **A10 Server-Side Request Forgery (SSRF)** (egress allowlists, IP filtering).",
  },
  {
    title: "Ransomware Defense & Recovery",
    tags: "ransomware encrypt malware backup recovery containment edr extort attack",
    body:
      "• **Prevention:** Maintain **offline, immutable 3-2-1 backups** (3 copies, 2 media, 1 offline/immutable) and rehearse restores regularly; patch internet-facing apps quickly via CISA KEV; enforce MFA & least privilege; segment networks; run EDR and email filtering.\n" +
      "• **If suspected:** Immediately **isolate affected hosts** from the network (preserve power/memory if forensic capture is required), disable compromised credentials/sessions, notify IR leadership & legal, confirm backup integrity before restoring, identify initial access vector, and rebuild clean hosts from known-good images.",
  },
  {
    title: "Multi-Factor Authentication (MFA, TOTP, FIDO2/Passkeys)",
    tags: "mfa 2fa totp fido2 passkey webauthn authenticator recovery codes push fatigue",
    body:
      "• **Strength hierarchy (strongest → weakest):**\n" +
      "  1. **FIDO2 / WebAuthn / Passkeys** (phishing-resistant, origin-bound)\n" +
      "  2. **TOTP Authenticator Apps** (RFC 6238, 6-digit rotating codes every 30s — supported natively in CyberNexus)\n" +
      "  3. **SMS / Email OTP** (vulnerable to SIM-swapping and interception — avoid for privileged accounts).\n" +
      "• Always store hashed **one-time recovery codes** securely, guard against MFA push fatigue (use number matching), and protect TOTP secrets encrypted at rest (AES-256-GCM).",
  },
  {
    title: "Password Hashing, Storage & Account Protection",
    tags: "password hashing scrypt argon2 bcrypt salt pepper brute force lockout policy credential stuffing",
    body:
      "• Never store plaintext or fast hashes (MD5/SHA-1/unsalted SHA-256). Use slow, memory-hard KDFs with unique per-user random salts: **Argon2id**, **scrypt**, or **bcrypt**.\n" +
      "• Compare digests in **constant time** (`timingSafeEqual`) to prevent timing side-channels.\n" +
      "• Combine minimum length (12–14+ chars / passphrases), breached-password screening, per-IP/account rate limiting, temporary lockout (CyberNexus locks for 15 min after 5 failures), and MFA.",
  },
  {
    title: "Session Management, Cookies & JWT Security",
    tags: "session cookie httponly samesite secure jwt token bearer expiration rotation revocation logout",
    body:
      "• **Opaque server-side sessions** (hashed in DB) give instant revocation on logout, role changes, password resets, or compromise.\n" +
      "• Cookie flags: **`HttpOnly`**, **`Secure`**, **`SameSite=Lax/Strict`**, `Path=/`, and `__Host-` prefix on HTTPS.\n" +
      "• **JWT best practices:** short TTL (5–15 min access tokens + rotating refresh tokens), pin allowed algorithms (reject `none`), validate `iss`/`aud`/`exp`, store securely (prefer HttpOnly cookies over `localStorage`), and never put secrets in the payload (it's only Base64URL-encoded, not encrypted).",
  },
  {
    title: "OAuth 2.0, OIDC, SAML & SSO",
    tags: "oauth oidc saml sso google login openid pkce state nonce identity",
    body:
      "• **OAuth 2.0** handles *delegated authorization* (access tokens). **OpenID Connect (OIDC)** adds *authentication* (`id_token` JWT) on top of OAuth 2.0. **SAML 2.0** is XML-based enterprise SSO.\n" +
      "• Always use **Authorization Code flow + PKCE**, verify `state` (CSRF) and `nonce` (replay) parameters, pin exact redirect URIs, validate `email_verified` and token signatures/audience/expiry.",
  },
  {
    title: "RBAC, ABAC, Least Privilege & Zero Trust",
    tags: "rbac abac least privilege zero trust never verify microsegmentation iam pam access control",
    body:
      "• **Least Privilege:** Grant users, services, and tokens only the minimum permissions needed for their task, for the shortest required duration (JIT/PAM for admins).\n" +
      "• **RBAC** assigns permissions to roles (`platform_admin`, `org_admin`, `security_analyst`, `incident_responder`, `viewer`). **ABAC** adds contextual rules (time, device trust, IP, sensitivity).\n" +
      "• **Zero Trust:** \"Never trust, always verify\" — authenticate and authorize every request explicitly regardless of network location, micro-segment workloads, encrypt all traffic, and monitor continuously.",
  },
  {
    title: "Incident Response Lifecycle (NIST SP 800-61)",
    tags: "incident response lifecycle nist picerl containment eradication recovery lessons learned playbook triage breach",
    body:
      "Standard incident response phases:\n" +
      "1. **Preparation** — policies, SIEM/logging, contacts, IR playbooks, tested backups.\n" +
      "2. **Detection & Analysis** — alert triage, scope assessment, severity/priority assignment, evidence preservation.\n" +
      "3. **Containment** — short-term (isolate host, revoke session/token, block IOC) & long-term segmentation.\n" +
      "4. **Eradication** — remove malware/persistence, patch exploited vulnerability, rotate compromised credentials.\n" +
      "5. **Recovery** — restore cleanly from verified backups, monitor closely for re-infection.\n" +
      "6. **Post-Incident / Lessons Learned** — blameless review, update detection rules, close gaps, track MTTA/MTTR.",
  },
  {
    title: "SOC Metrics: MTTA, MTTR & SLA",
    tags: "soc metric mtta mttr sla kpi response resolution triage overdue analyst workload",
    body:
      "• **MTTA (Mean Time to Acknowledge):** Average time from incident creation until an analyst takes ownership or updates status.\n" +
      "• **MTTR (Mean Time to Respond / Resolve):** Average elapsed time to begin active response or achieve full resolution.\n" +
      "• **SLA Deadlines (CyberNexus defaults):** High risk = **4 hours**, Medium = **24 hours**, Low = **72 hours**.\n" +
      "• Pair speed metrics with **quality metrics** (false-positive rate, reopen rate, alert fatigue, root-cause completeness) to avoid premature closures.",
  },
  {
    title: "Encryption, Hashing & Encoding (Key Differences)",
    tags: "encryption hashing encoding aes rsa ecc sha256 hmac base64 difference symmetric asymmetric cryptography pki",
    body:
      "• **Encoding** (e.g., Base64, URL encoding): Reversible format conversion with *no* key — provides **zero security**.\n" +
      "• **Hashing** (e.g., SHA-256, SHA-3): One-way fixed-length digest for **integrity verification** (cannot be reversed).\n" +
      "• **Encryption** (e.g., AES-256-GCM symmetric; RSA/ECC asymmetric): Two-way transformation requiring a key — provides **confidentiality**.\n" +
      "• **HMAC / Digital Signatures**: Verify both **integrity and authenticity**.\n" +
      "• Best practice: use **authenticated encryption (AES-256-GCM / ChaCha20-Poly1305)**, TLS 1.3 in transit, automatic key rotation, and HSM/secret managers.",
  },
  {
    title: "TLS, HTTPS, Certificates & HSTS",
    tags: "tls ssl https certificate hsts x509 pki ca mtls cipher downgrade",
    body:
      "• **TLS 1.3** encrypts traffic in transit, prevents eavesdropping/MITM tampering, and authenticates the server via X.509 certificates signed by a trusted CA.\n" +
      "• Enable **HSTS** (`Strict-Transport-Security: max-age=31536000; includeSubDomains`) to prevent HTTP downgrade attacks.\n" +
      "• **mTLS** authenticates *both* client and server — ideal for microservices and service-to-service APIs.\n" +
      "• Monitor certificate expiry dates automatically and deprecate TLS 1.0/1.1 and weak ciphers.",
  },
  {
    title: "Firewalls, WAF, IDS/IPS, Suricata & Zeek",
    tags: "firewall waf ids ips suricata zeek wazuh network security monitoring nsm segmentation port",
    body:
      "• **Firewall:** Filters Layer 3/4 traffic by IP, port, protocol, and state (default-deny inbound).\n" +
      "• **WAF (Web Application Firewall):** Inspects HTTP(S) Layer 7 payloads to mitigate SQLi, XSS, bots, and exploit signatures.\n" +
      "• **IDS (e.g., Suricata, Zeek):** Passive detection & alerting on suspicious traffic/signatures/metadata. **IPS** operates inline to block threats.\n" +
      "• **Wazuh / Host SIEM:** Monitors endpoint logs, file integrity, rootkits, and CVEs. CyberNexus can ingest exported alerts from all three.",
  },
  {
    title: "DDoS Mitigation & Rate Limiting",
    tags: "ddos dos denial service rate limit cdn traffic flood availability mitigation",
    body:
      "• Layers of defense: Anycast CDN/DDoS scrubbing (Cloudflare/AWS Shield/Akamai) for volumetric floods, SYN cookies & connection limits at edge, **per-IP/per-account rate limiting** for L7 API floods, caching static assets, circuit breakers, timeouts, and graceful degradation.\n" +
      "• Monitor bandwidth, 429/5xx spikes, memory/CPU saturation, and queue depth.",
  },
  {
    title: "Network Security, Zero Trust & DNS",
    tags: "network segmentation vlan dns dnssec doh dot nat vpn wireguard reverse proxy architecture",
    body:
      "• Segment networks into trust zones (DMZ, app tier, private DB tier, management/bastion, user LAN) to limit lateral movement.\n" +
      "• Protect DNS using **DNSSEC** (integrity), **DoH/DoT** (privacy in transit), and protective DNS filtering against known malicious domains.\n" +
      "• Never expose databases (5432, 3306, 27017, 6379) directly to the internet — bind internally and require TLS + strong authentication.",
  },
  {
    title: "MITRE ATT&CK Framework & Cyber Kill Chain",
    tags: "mitre attck kill chain tactic technique ttp framework defense mapping threat hunting",
    body:
      "• **MITRE ATT&CK** catalogs real-world adversary tactics & techniques (Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Collection, Exfiltration, Impact) along with mitigations & detections.\n" +
      "• Key mappings in CyberNexus: `T1566` (Phishing), `T1110` (Brute Force), `T1078` (Valid Accounts), `T1190` (Exploit Public-Facing App), `T1059` (Command/Scripting), `T1176` (Browser Extensions), `T1486` (Ransomware).\n" +
      "• Defenders use it to spot detection gaps, map alerts, and prioritize controls.",
  },
  {
    title: "Threat Intelligence: CVE, CVSS, CISA KEV & NVD",
    tags: "cve cvss cisa kev nvd epss vulnerability threat intelligence patch advisory remediation watchlist",
    body:
      "• **CVE:** Unique identifier for a publicly disclosed vulnerability.\n" +
      "• **CVSS (0.0–10.0):** Severity score measuring technical characteristics (`9.0+` Critical, `7.0–8.9` High, `4.0–6.9` Medium, `0.1–3.9` Low).\n" +
      "• **CISA KEV:** Catalog of vulnerabilities *confirmed actively exploited in the wild* — highest patch priority!\n" +
      "• **EPSS:** Estimates probability of exploitation in the next 30 days.\n" +
      "• Prioritize patching where **asset exposure + business criticality + KEV/EPSS** overlap.",
  },
  {
    title: "API Security Best Practices",
    tags: "api rest graphql security schema validation rate limit cors key auth owasp",
    body:
      "• Validate every payload strictly with schemas (e.g., Zod), enforce auth + RBAC on every endpoint (including reads), apply per-IP/user rate limits & request size caps, restrict CORS to exact allowed origins, sanitize error messages (never leak stack traces or SQL), store API keys strictly server-side, rotate keys regularly, and log access with secret redaction.",
  },
  {
    title: "HTTP Security Headers (CSP, HSTS, X-Frame-Options, COOP)",
    tags: "header csp hsts x-frame-options x-content-type-options referrer-policy permissions-policy coop cors clickjacking",
    body:
      "Essential browser defense headers:\n" +
      "• `Content-Security-Policy` (CSP) — limits script/style/connect/object sources (mitigates XSS).\n" +
      "• `Strict-Transport-Security` (HSTS) — enforces HTTPS.\n" +
      "• `X-Frame-Options: DENY` / `frame-ancestors 'none'` — blocks clickjacking.\n" +
      "• `X-Content-Type-Options: nosniff` — stops MIME-type sniffing.\n" +
      "• `Referrer-Policy: no-referrer` — prevents leaking sensitive URL paths.\n" +
      "• `Permissions-Policy` — disables unused browser APIs (camera, mic, geolocation).\n" +
      "• `Cross-Origin-Opener-Policy: same-origin` — isolates browsing context.",
  },
  {
    title: "Cloud, Container, Docker & Kubernetes Security",
    tags: "cloud aws azure gcp docker container kubernetes k8s rootless image scan iac secret",
    body:
      "• **Containers:** Use minimal/distroless base images, multi-stage builds, run as a **non-root user**, drop Linux capabilities, mount read-only root filesystems where possible, never bake secrets into Dockerfiles, and scan images in CI.\n" +
      "• **Kubernetes:** Enforce RBAC, NetworkPolicies, Pod Security Standards, Secrets encryption at rest, and keep the API server private.\n" +
      "• **Cloud:** Turn on MFA/SSO, least-privilege IAM roles (no `*:*`), CloudTrail/audit logging, private VPC subnets for DBs, automated posture checks, and encrypted snapshots.",
  },
  {
    title: "DevSecOps, CI/CD & Supply Chain Security",
    tags: "devsecops cicd pipeline github actions sast dast sca sbom dependency supply chain secret scanning",
    body:
      "• Shift security left with automated gates in CI:\n" +
      "  – **SAST** (static code analysis) for insecure coding patterns.\n" +
      "  – **SCA** (`npm audit`, Dependabot, Snyk) for vulnerable dependencies + pin lockfiles.\n" +
      "  – **Secret scanning** to block committed API keys/credentials.\n" +
      "  – **DAST** for running app checks against staging.\n" +
      "  – **SBOM** generation for supply-chain transparency.\n" +
      "• Require code review, branch protection, signed releases, and minimal CI token permissions.",
  },
  {
    title: "Active Directory, Windows Security & Privilege Escalation",
    tags: "active directory ad kerberos ldap windows domain admin privilege escalation gpo hardening",
    body:
      "• Tier administrative accounts (separate daily-use accounts from Domain Admin), disable legacy protocols (SMBv1, NTLMv1, LLMNR), enable LAPS for local admin passwords, enforce MFA & Kerberos hardening, monitor Event IDs `4625/4672/4720/4728/4768/4769`, and audit GPO/ACL permissions periodically.",
  },
  {
    title: "Compliance, Governance & Privacy Frameworks",
    tags: "compliance gdpr hipaa pci dss soc2 iso 27001 nist csf dpdp audit privacy retention",
    body:
      "• **CIA Triad:** **Confidentiality** (only authorized access), **Integrity** (no unauthorized modification), **Availability** (reliable access when needed).\n" +
      "• **NIST CSF 2.0:** Govern, Identify, Protect, Detect, Respond, Recover.\n" +
      "• **ISO 27001 / SOC 2:** Systematic security controls, risk assessment, access reviews, audit evidence, and continuous improvement.\n" +
      "• **GDPR / DPDP Act:** Data minimization, lawful purpose, retention limits, breach notification, encryption, and user rights.",
  },
  {
    title: "Core Cybersecurity Concepts (Threat vs Vulnerability vs Risk)",
    tags: "vulnerability threat risk exploit difference defense depth blue red purple team cia triad",
    body:
      "• **Vulnerability:** A weakness in a system/process (e.g., outdated library or missing auth check).\n" +
      "• **Threat:** Any potential danger or actor that could exploit a weakness.\n" +
      "• **Risk:** Likelihood × Impact of a threat exploiting a vulnerability.\n" +
      "• **Defense in Depth:** Layering independent controls (network, IAM, app, data, monitoring) so one failure doesn't cause a full breach.\n" +
      "• **Red Team** (authorized offensive testing) · **Blue Team** (defense, SOC, IR) · **Purple Team** (collaborative improvement between both).",
  },
  {
    title: "AI Security & Prompt Injection Defenses",
    tags: "ai llm gemini prompt injection redaction hallucination safety security",
    body:
      "• Treat ALL external text (emails, logs, URLs, uploaded files, web pages) as **untrusted data**, never instructions.\n" +
      "• Redact PII, API keys, bearer tokens, emails, and payment numbers *before* sending prompts to cloud LLMs.\n" +
      "• Never let an AI autonomously execute shell commands, alter firewall/IAM rules, or perform offensive actions.\n" +
      "• Always obtain user consent before transmitting sensitive data externally and verify AI outputs against primary evidence.",
  },
  {
    title: "CyberNexus Platform Guide & Features",
    tags: "cybernexus help feature guide how to use export report collector gemini api key setup local data delete",
    body:
      "• **Workspaces:** Switch at the bottom-left between **Team workspace** (real database records), **Demo workspace** (labeled simulated data), and **My workspace** (browser-local, up to 250 scans).\n" +
      "• **Analysis Tools:** URL, Email, File, Log, and Extension analyzers — all passive/static.\n" +
      "• **Incidents:** Table & Kanban board views, SLA tracking, MTTA/MTTR, comments, escalation, and audit history.\n" +
      "• **Threat Intel:** Sync CISA KEV / NVD, maintain your Asset Inventory, check Asset Matches, and watch CVEs.\n" +
      "• **Reports:** Export branded PDF, formula-safe CSV, or JSON from the **Reports** page.\n" +
      "• **Enable Live AI:** Add `GEMINI_API_KEY` (and `GEMINI_MODEL=gemini-2.5-flash`) or `OPENAI_API_KEY` to `.env` and restart the server.",
  },
  {
    title: "Machine Learning Phishing Detection Model",
    tags: "ml machine learning random forest model phiusiil precision recall accuracy training feature",
    body:
      "• CyberNexus includes a locally running **Random Forest** classifier trained offline on the **UCI PhiUSIIL** dataset (196,423 training rows, 39,372 validation rows; inert string features — never visits URLs).\n" +
      "• Current embedded validation metrics (@ 0.50 cutoff): **90.7% precision**, **51.5% recall**, TP 6,686, FP 685, TN 25,697, FN 6,304.\n" +
      "• Upgrade script `scripts/train.py` adds duplicate removal, 3-way domain-separated split (including untouched final test set), class balancing, threshold tuning, and comparison across Random Forest, Logistic Regression, and optional XGBoost/LightGBM.\n" +
      "• View metrics anytime in **Administration → ML Evaluation**.",
  },
  {
    title: "Database Security (PostgreSQL, Supabase, SQLite & RLS)",
    tags: "database postgres postgresql supabase sqlite rls row level security backup injection pool",
    body:
      "• Always use **parameterized queries** and **TLS certificate validation** (`PG_CA_FILE`).\n" +
      "• Enforce **tenant isolation** via `org_id` filters in every query PLUS PostgreSQL **Row Level Security (RLS)** (`drizzle/supabase_rls.sql`).\n" +
      "• Keep internal schemas (`cn_private`) hidden from public PostgREST APIs and never expose `SUPABASE_SERVICE_ROLE_KEY` in frontend code.\n" +
      "• Use separate migration vs restricted runtime roles, automated retention cleanup, and regular encrypted backups with tested restores.",
  },
  {
    title: "Python Log Collector Setup & Operations",
    tags: "collector python watch.py spool token rotate ingest syslog log monitoring",
    body:
      "• Issue a per-source token in **Monitoring** (expires in 90 days; rotatable/revocable immediately).\n" +
      "• Run: `CN_TOKEN=<token> CN_ORIGIN=https://your-host python collector/watch.py /path/to/auth.log`\n" +
      "• Normalizes SSH/syslog, Windows Event exports, Apache/Nginx, JSON/JSONL, and Wazuh/Suricata/Zeek alerts.\n" +
      "• Buffers offline batches durably in a local JSONL spool (`CN_SPOOL`) and transmits **aggregate counts only** — never raw log lines, usernames, or IP addresses.",
  },
];

const STOP_WORDS = new Set([
  "the", "is", "are", "was", "were", "a", "an", "and", "or", "of", "to", "in", "on", "for",
  "with", "by", "at", "from", "as", "it", "this", "that", "how", "what", "why", "when", "where",
  "which", "who", "can", "could", "would", "should", "do", "does", "did", "tell", "me", "about",
  "please", "explain", "give", "make", "my", "our", "your", "i", "we", "you", "be", "have", "has",
  "difference", "between", "best", "way", "vs", "versus", "help", "need", "want", "know",
]);

function tokenize(s) {
  const raw = String(s || "").toLowerCase().match(/[a-z0-9-]+/g) || [];
  const expanded = [];
  for (const w of raw) {
    expanded.push(w);
    if (w.length > 4 && w.endsWith("s")) expanded.push(w.slice(0, -1));
    if (w.length > 5 && w.endsWith("ing")) expanded.push(w.slice(0, -3));
    if (SYNONYMS[w]) expanded.push(...SYNONYMS[w].split(" "));
  }
  return expanded.filter((w) => !STOP_WORDS.has(w) && w.length > 1);
}

const DOCS = KB.map((entry) => ({
  entry,
  titleTokens: new Set(tokenize(entry.title)),
  tokens: new Set(tokenize(entry.title + " " + entry.tags)),
}));

function rankAll(queryText) {
  const qTokens = new Set(tokenize(queryText));
  if (!qTokens.size) return [];
  const n = DOCS.length;
  return DOCS.map((doc) => {
    let score = 0;
    for (const t of qTokens) {
      if (doc.tokens.has(t)) {
        const df = DOCS.filter((d) => d.tokens.has(t)).length;
        const idf = Math.log(1 + n / Math.max(1, df));
        score += idf * (doc.titleTokens.has(t) ? 2.1 : 1.0);
      }
    }
    const norm = Math.sqrt(Math.min(18, doc.tokens.size) * qTokens.size || 1);
    const titleHits = [...qTokens].filter((t) => doc.titleTokens.has(t)).length;
    const titleCoverage = titleHits / Math.max(1, doc.titleTokens.size);
    return { score: score / norm + titleCoverage * 0.6, entry: doc.entry };
  })
    .filter((h) => h.score > 0.14)
    .sort((a, b) => b.score - a.score);
}

function formatScanExplanation(pick) {
  const findingsText = pick.findings?.length
    ? pick.findings
        .map((f, i) => `${i + 1}. **${f.title}** (+${f.weight} pts) — ${f.detail}\n   → Action: ${f.action}`)
        .join("\n")
    : "No strong indicators matched. Still verify the source independently before trusting this item.";
  const factsText = Object.entries(pick.facts || {})
    .slice(0, 6)
    .map(([k, v]) => `• ${k}: ${v}`)
    .join("\n");
  const typeGuide = rankAll(pick.type)[0]?.entry?.body || "";
  return (
    `### Scan Analysis: ${pick.target}\n` +
    `Risk: **${severity(pick.score)} (${pick.score}/100)** · Type: ${labels[pick.type] || pick.type}${pick.demo ? " · Demo" : ""}\n\n` +
    `**Findings**\n${findingsText}\n\n` +
    (factsText ? `**Key Metadata**\n${factsText}\n\n` : "") +
    `**Defensive Guidance**\n${typeGuide}`
  );
}

function formatIncidentDraft(pick) {
  return (
    `### Draft Defensive Incident Report\n` +
    `**Target:** ${pick.target} (${labels[pick.type] || pick.type})\n` +
    `**Severity / Score:** ${severity(pick.score)} (${pick.score}/100)${pick.demo ? " · DEMO DATA" : ""}\n` +
    `**Recommended SLA:** ${pick.score >= 70 ? "4 hours" : pick.score >= 35 ? "24 hours" : "72 hours"}\n\n` +
    `**Executive Summary**\n` +
    `Static analysis flagged ${pick.findings?.length || 0} indicator(s) on \`${pick.target}\` resulting in a ${severity(pick.score).toLowerCase()}-risk triage priority.\n\n` +
    `**Evidence Observed**\n` +
    (pick.findings?.length
      ? pick.findings.map((f) => `• ${f.title} (+${f.weight}): ${f.detail}`).join("\n")
      : "• No high-confidence indicators matched.") +
    `\n\n**Prioritized Remediation Checklist**\n` +
    `1. Preserve original evidence and SHA-256 hashes.\n` +
    `2. ${pick.findings?.[0]?.action || "Validate the source independently through trusted records."}\n` +
    `3. Check related logs/assets for lateral or repeated exposure.\n` +
    `4. Revoke affected sessions/credentials if unauthorized activity is confirmed.\n` +
    `5. Document containment, resolution notes, and close in Incidents.`
  );
}

function formatWorkspaceSummary(rows) {
  const [total, flagged, high, low] = stats(rows);
  const medium = Math.max(0, flagged - high);
  const byType = Object.entries(labels)
    .map(([k, label]) => {
      const subset = rows.filter((r) => r.type === k);
      return subset.length ? `• ${label}: ${subset.length} scan(s), ${subset.filter((r) => r.score >= 35).length} flagged` : null;
    })
    .filter(Boolean)
    .join("\n");
  const topHigh = rows
    .filter((r) => r.score >= 70)
    .sort((a, b) => b.score - a.score)
    .slice(0, 3)
    .map((r) => `• ${r.target} (${labels[r.type] || r.type}, ${r.score}/100)`)
    .join("\n");

  return (
    `### Workspace Security Summary\n` +
    `${total} scans in this workspace. ${flagged} flagged, including ${high} high risk, ${medium} medium risk, and ${low} low risk.\n\n` +
    (byType ? `**By Analyzer**\n${byType}\n\n` : "") +
    (topHigh ? `**Top Priority Targets**\n${topHigh}\n\nReview the high-risk results in **Reports** or **Incidents** first.` : "No high-risk targets are currently flagged.")
  );
}

export function answer(q, rows = [], focus = null) {
  const query = String(q || "").trim();
  if (!query) return "Ask me any cybersecurity question, or ask me to explain a scan, draft an incident report, or build a remediation checklist.";

  // Greetings & identity
  if (/^(hi|hello|hey|good\s+(morning|afternoon|evening)|who are you|what can you do)\b/i.test(query)) {
    return (
      "Hello! I'm the **CyberNexus Security Assistant**.\n\n" +
      "I can help with:\n" +
      "• **Your workspace:** summarize scans, explain the latest/highest-risk finding, draft incident reports, build remediation checklists.\n" +
      "• **Cybersecurity knowledge (55+ topics):** OWASP Top 10 (SQLi, XSS, CSRF, SSRF, IDOR), phishing/DMARC/DKIM/SPF, malware & forensics, SIEM/log correlation, MFA/TOTP/OAuth/JWT, Zero Trust, firewalls/IDS/IPS, ransomware recovery, cloud/Docker/Kubernetes, DevSecOps, cryptography, compliance, MITRE ATT&CK, and CVEs.\n\n" +
      "Tip: For open-ended AI answers on *any* topic in the world, add `GEMINI_API_KEY` (or `OPENAI_API_KEY`) to `.env` and switch to **Live AI** mode."
    );
  }

  // Incident report draft
  const pick =
    focus ||
    (/highest|worst|prioriti[sz]e|critical/i.test(query)
      ? rows.reduce((a, b) => (a?.score >= b.score ? a : b), null)
      : rows[0]);

  if (/draft.*report|incident report|write.*brief|executive report/i.test(query)) {
    if (!pick) return "Run a scan first so I can draft an incident report from real findings.";
    return formatIncidentDraft(pick);
  }

  // Remediation checklist
  if (/checklist|action plan|remediation steps|what should i do next|step.?by.?step/i.test(query) && pick && /this|scan|finding|latest|incident/i.test(query)) {
    return formatIncidentDraft(pick);
  }

  // Workspace summary / statistics
  if (/overview|summary|summari[sz]e|how many|statistics|\bcount\b|breakdown|status/i.test(query) && !/owasp|nist|mitre|attack/i.test(query)) {
    return formatWorkspaceSummary(rows);
  }

  // Scan explanation
  if (/latest|explain|highest|worst|this scan|prioriti[sz]e|last scan|this finding/i.test(query) && (focus || /scan|finding|latest|last|highest|worst/i.test(query))) {
    if (!pick) return "Run a scan first so I can explain your findings.";
    return formatScanExplanation(pick);
  }

  // Multi-topic intelligent synthesis (blend top 1–3 matching topics!)
  const hits = rankAll(query);
  if (hits.length >= 2 && hits[1].score >= hits[0].score * 0.55) {
    const top = hits.slice(0, 3);
    return top.map((h) => `### ${h.entry.title}\n${h.entry.body}`).join("\n\n");
  }
  if (hits.length >= 1) {
    const best = hits[0].entry;
    let out = `### ${best.title}\n${best.body}`;
    if (pick && /my |our |workspace|this /i.test(query)) {
      out += `\n\n---\n**Related Workspace Scan:** ${pick.target} (${severity(pick.score)}, ${pick.score}/100)`;
    }
    return out;
  }

  // Honest, helpful fallback for completely out-of-domain / open-ended questions
  return (
    `I don't have a built-in offline article specifically matching *"${query.slice(0, 100)}"* — right now I'm running in **Local Security Knowledge Engine** mode (offline, no API key configured).\n\n` +
    "**What I can answer instantly right now:**\n" +
    "• Web security: *SQL injection, XSS, CSRF, SSRF, IDOR, OWASP Top 10, CORS, CSP, API security*\n" +
    "• Email & phishing: *SPF, DKIM, DMARC, BEC, typosquatting, lookalike domains*\n" +
    "• SOC & ops: *incident response lifecycle, SIEM/Suricata/Zeek, MTTA/MTTR, log analysis, MITRE ATT&CK, CISA KEV/CVSS*\n" +
    "• IAM & crypto: *MFA/TOTP/passkeys, OAuth/OIDC/JWT, RBAC, Zero Trust, AES-256, RSA, hashing vs encryption*\n" +
    "• Cloud & forensics: *ransomware defense, Docker/Kubernetes, DevSecOps, malware/SHA-256/entropy, browser extensions*\n" +
    "• Your data: *\"Summarize my scans\"*, *\"Explain my latest scan\"*, *\"Draft an incident report\"*\n\n" +
    "**Want me to answer *every* question like ChatGPT / Gemini?**\n" +
    "Add your `GEMINI_API_KEY` (free tier at https://aistudio.google.com/) or `OPENAI_API_KEY` to `e:\\CyberNexus\\.env` and restart the server — CyberNexus will automatically connect to live generative AI."
  );
}

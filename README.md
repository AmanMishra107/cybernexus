<div align="center">

<img src="public/mark.svg" width="64" height="64" alt="CyberNexus logo" />

# CyberNexus v3.0

**AI-Powered Cybersecurity Intelligence & Security Operations (SOC) Platform**

[![Version](https://img.shields.io/badge/version-3.0.0-8757ff?style=flat-square)](CHANGELOG.md)
[![Node.js](https://img.shields.io/badge/node-%3E%3D20.0.0-339933?style=flat-square&logo=node.js&logoColor=white)](package.json)
[![React](https://img.shields.io/badge/react-19-61dafb?style=flat-square&logo=react&logoColor=black)](package.json)
[![Vite](https://img.shields.io/badge/vite-7-646cff?style=flat-square&logo=vite&logoColor=white)](vite.config.js)
[![Tailwind CSS](https://img.shields.io/badge/tailwindcss-4-38bdf8?style=flat-square&logo=tailwindcss&logoColor=white)](src/style.css)
[![Tests](https://img.shields.io/badge/tests-38%2F38%20passing-38d5ac?style=flat-square)](TEST_RESULTS.md)
[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088ff?style=flat-square&logo=github-actions&logoColor=white)](.github/workflows/ci.yml)

Defensive threat analysis, interactive 3D threat globe, phishing ML classifier, incident response Kanban, threat intelligence, and AI SOC assistant — ready for **Railway**, **Vercel**, **Docker**, and **local development**.

[Quick Start](#-local-quick-start) · [Deploy to Railway](#-deploy-backend--full-stack-on-railway) · [Deploy to Vercel](#-deploy-frontend-on-vercel) · [Architecture](#-architecture) · [Documentation](#-documentation)

</div>

---

## Overview

CyberNexus is a full-stack defensive cybersecurity intelligence and security operations platform designed for **SOC triage**, **defensive security analysis**, **MCA major projects**, and **production-ready portfolio demonstrations**.

> **Honest engineering notice:** All security analyzers are **passive/static** — CyberNexus never visits suspicious URLs, executes uploaded files, or runs offensive scans. Demo data lives exclusively inside the explicitly labeled **Demo workspace**. External integrations (Gemini, VirusTotal, AbuseIPDB, Google Safe Browsing, ThreatFox, NVD, SMTP/Resend, Supabase, Google OAuth) run using your own **server-side** environment variables and fall back gracefully when unconfigured.

---

## Features

| Module | Capabilities |
| --- | --- |
| **Security Dashboard** | Full SQL-aggregated KPIs (never capped at 500 records), real-time SSE updates with polling fallback, date filters (`1h`, `24h`, `7d`, `30d`, `90d`), severity/tool distributions, MTTA/MTTR metrics, skeletons, and toast alerts. |
| **Interactive 3D Threat Globe** | Smooth Canvas 3D globe preserving the dark charcoal + violet aesthetic with drag rotation, zoom controls/wheel, hover tooltips, severity-based markers, fullscreen expand, and honest attribution (illustrative arcs strictly limited to Demo mode). |
| **URL Phishing Scanner** | Lexical & lookalike analysis, redirect parameter inspection, IDN/punycode detection, optional RDAP/TLS evidence import, and embedded **Random Forest** model trained on 196,423 UCI PhiUSIIL records. |
| **Email Security Analyzer** | `.eml`/raw header parsing, `Return-Path` & `Reply-To` mismatch, reported SPF/DKIM/DMARC distinction, urgency/BEC/impersonation detection, attachment SHA-256 digests (never renders raw HTML). |
| **File Security & Forensics** | Magic-byte vs extension mismatch, double/RTL extension check, Shannon entropy, PDF action markers, ZIP metadata & bomb ratio guard, JPEG EXIF presence, SHA-256 chain of custody, ClamAV daemon ping hook. |
| **SIEM & Log Analyzer** | Auto-detects syslog/SSH, Windows Event exports (`4625/4624/4672/4720/4728/7036`), Apache/Nginx, JSON/JSONL, and Wazuh/Suricata/Zeek alerts; correlates failures & privilege/account events. |
| **Extension Privacy Analyzer** | Static MV2/MV3 JSON & root ZIP manifest inspection, high-risk permissions, service worker & `externally_connectable` declarations, privacy risk scoring. |
| **Incident Management** | **Table & Kanban board** views, 8-status lifecycle (`Open`, `Assigned`, `Investigating`, `Contained`, `Remediated`, `Resolved`, `Closed`, `False positive`), priority, escalation, reopening, optimistic locking, comments, audit timeline, and SLA/MTTA/MTTR metrics. |
| **Threat Intelligence Center** | CISA KEV & NVD API 2.0 sync, JSON import, CVSS display, saved CVE watchlists, authorized software asset inventory with automatic advisory matching, and MITRE ATT&CK defensive mapping. |
| **Reputation Integrations** | Consent-gated lookups for **VirusTotal** (hash/URL/domain/IP), **AbuseIPDB** (public IPs only — private/loopback blocked), **Google Safe Browsing**, **URLhaus**, and **ThreatFox** with 6-hour caching & retry handling. |
| **AI Cybersecurity Assistant** | Live **Google Gemini** (`gemini-flash-lite-latest` → `gemini-3.5-flash-lite` → `gemini-flash-latest` fallback) & optional **OpenAI-compatible** (OpenAI/Groq/OpenRouter/Ollama) support, multi-turn history, secret/PII redaction, plus a **55+ topic offline Security Knowledge Engine** fallback with compound synthesis. |
| **Enterprise Reports** | Branded PDF reports (Report ID, confidentiality label, KPI summary, severity chart, pagination), formula-injection-safe CSV, JSON exports, and report history. |
| **Administration Panel** | DB health & latency, memory telemetry, masked provider settings, email transport test, retention cleanup, active sessions, login history, API/AI token usage, and embedded ML model evaluation dashboard. |
| **Optional Auth & 5-Role RBAC** | Full `scrypt` auth, HTTP-only cookies, CSRF checks, account lockout, Google OAuth 2.0, TOTP MFA (QR + recovery codes), and 5-role RBAC (`platform_admin`, `org_admin`, `security_analyst`, `incident_responder`, `viewer`). Set `AUTH_ENABLED=1` to enforce login on shared/public servers. |
| **Python Log Collector** | `collector/watch.py` tails authorized logs in 30s batches, supports multi-format parsing, durable JSONL offline spooling, token rotation, and never transmits raw lines, usernames, or IP addresses. |

---

## Architecture

```mermaid
flowchart LR
  subgraph Client["Frontend (Vercel or Static Dist)"]
    UI["React 19 + Vite + Tailwind v4"]
    Globe["Canvas 3D Globe"]
    Local["In-Browser Analyzers + RF Model"]
  end
  subgraph Server["Backend (Railway / Docker / Node.js)"]
    API["Tenant-Scoped API Router (server/core.js)"]
    SSE["Real-Time SSE Hub (server/realtime.js)"]
    Auth["Optional Auth + TOTP MFA + RBAC"]
    Mail["SMTP / Resend Queue"]
  end
  subgraph DB["Database Layer"]
    PG["Supabase PostgreSQL + RLS"]
    Embedded["Embedded PGlite / SQLite (Local)"]
  end
  subgraph External["External APIs (Server-Side Keys Only)"]
    AI["Gemini / OpenAI-Compatible"]
    Rep["VirusTotal / AbuseIPDB / URLhaus / Safe Browsing"]
    TI["CISA KEV / NVD"]
  end
  Collector["Python Collector (collector/watch.py)"]

  UI -->|"HTTPS /api/* Rewrite"| API
  UI <--> SSE
  Local --> UI
  Collector -->|"Bearer Token /api/ingest"| API
  API --> Auth
  API --> PG
  API --> Embedded
  API --> Mail
  API --> AI
  API --> Rep
  API --> TI
```

---

## Tech Stack

- **Frontend:** React 19, Vite 7, Tailwind CSS v4, Lucide Icons, D3-Geo, TopoJSON, World Atlas, Fontsource (`Inter`, `Space Grotesk`)
- **Backend:** Node.js (`>= 20`), native HTTP server, Zod validation, `pg` (Supabase PostgreSQL), `@electric-sql/pglite` (Node 20 zero-config DB), `nodemailer`, `google-auth-library`, `qrcode`
- **Analysis & Reporting:** `postal-mime`, `fflate`, `pdf-lib`, embedded Random Forest JSON model (`src/model.json`)
- **Collector & ML Pipeline:** Python 3.10+, `scikit-learn`, `numpy` (optional XGBoost/LightGBM comparison)
- **DevOps:** Docker (multi-stage non-root Alpine), Docker Compose, Railway (`railway.json`), Vercel (`vercel.json`), Render (`render.yaml`), GitHub Actions CI

---

## Local Quick Start

```bash
git clone https://github.com/AmanMishra107/cybernexus.git
cd cybernexus
npm install
cp .env.example .env   # Optional: add API keys
npm run build
npm start
```

Open **http://127.0.0.1:8000/** — it opens straight into the Security Overview dashboard!

- **Dev mode (API + Vite HMR):** `npm run dev`
- **Windows one-click launcher:** Double-click `Start-Windows.bat`
- **Docker Compose:** `docker compose up --build` (add `--profile postgres` for local Postgres 16)
- **Re-enable Login & MFA:** Set `AUTH_ENABLED=1` in `.env`, run `npm run setup -- owner@example.org`, then activate your owner invitation.

---

## Deploy Backend / Full-Stack on Railway

CyberNexus includes a pre-configured [railway.json](railway.json) and multi-stage [Dockerfile](Dockerfile) with automatic `0.0.0.0` binding, dynamic `$PORT`, `RAILWAY_PUBLIC_DOMAIN` origin detection, and `/api/health/live` healthcheck compatibility.

1. Go to [Railway](https://railway.app/) → **New Project** → **Deploy from GitHub repo** → select `AmanMishra107/cybernexus`.
2. Railway automatically detects `railway.json` and builds the Docker image.
3. Add a **PostgreSQL** database (Railway Postgres or **Supabase PostgreSQL**) and set environment variables under **Variables**:

| Variable | Recommended Value |
| --- | --- |
| `NODE_ENV` | `production` |
| `AUTH_ENABLED` | `1` *(recommended for public URLs!)* |
| `DATABASE_URL` | Your Supabase / Railway PostgreSQL URI |
| `SESSION_SECRET` | Random 64-char hex string |
| `ENCRYPTION_KEY` | Random 64-char hex string |
| `GEMINI_API_KEY` | *(Optional)* Google AI Studio key |
| `GEMINI_MODEL` | `gemini-flash-lite-latest` |
| `VT_API_KEY` | *(Optional)* VirusTotal API key |
| `ABUSEIPDB_API_KEY` | *(Optional)* AbuseIPDB API key |
| `RESEND_API_KEY` | *(Optional)* Resend email alerts key |

4. Under **Settings → Networking**, click **Generate Domain** to get `https://<your-app>.up.railway.app`.
5. Verify health: `https://<your-app>.up.railway.app/api/health/ready`.
6. *(If `AUTH_ENABLED=1`)* Run `node server/setup.js owner@example.org` once in Railway Shell to issue your owner activation code.

*(Since the Docker image serves both frontend and API on a single origin, Railway alone is already a complete full-stack deployment!)*

---

## Deploy Frontend on Vercel

If you prefer hosting the frontend on **Vercel** with the backend on **Railway**:

1. Deploy the backend on **Railway** first and note its URL (`https://<your-app>.up.railway.app`).
2. Update the `/api/(.*)` destination in [vercel.json](vercel.json) with your Railway URL:
   ```json
   { "source": "/api/(.*)", "destination": "https://<your-app>.up.railway.app/api/$1" }
   ```
3. Import `AmanMishra107/cybernexus` in [Vercel](https://vercel.com/) — Vercel reads `vercel.json` automatically (`npm run build`, output `dist`).
4. On Railway, set `PUBLIC_ORIGIN` to your exact Vercel HTTPS URL (e.g., `https://cybernexus.vercel.app`) and include your Railway host in `ALLOWED_HOSTS` if needed.
5. Never put secret API keys in Vercel `VITE_*` variables — keep all keys strictly on Railway.

---

## Environment Variables

Copy [.env.example](.env.example) to `.env`. Never commit `.env` to GitHub.

| Category | Variables |
| --- | --- |
| **Core** | `NODE_ENV`, `PORT`, `HOST`, `PUBLIC_ORIGIN`, `ALLOWED_HOSTS`, `AUTH_ENABLED`, `ORG_NAME`, `RETENTION_DAYS` |
| **Database** | `DATABASE_URL`, `PG_CA_FILE`, `PG_POOL_MAX`, `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY` |
| **Security** | `SESSION_SECRET`, `ENCRYPTION_KEY`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_DOMAIN`, `GOOGLE_ONLY` |
| **AI Assistant** | `GEMINI_API_KEY`, `GEMINI_MODEL`, `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OPENAI_MODEL` |
| **Reputation / Intel** | `VT_API_KEY`, `ABUSEIPDB_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`, `THREATFOX_API_KEY`, `URLHAUS_ENABLED`, `NVD_API_KEY` |
| **Alerts & Ops** | `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `RESEND_API_KEY`, `ALERT_FROM`, `ALERT_TO`, `CLAMAV_HOST`, `REDIS_URL`, `SENTRY_DSN` |

---

## Testing & Verification

```bash
npm test              # Runs unit, integration, RBAC, MFA, tenant isolation & security tests
npm run build         # Production Vite bundle
npm run db:health     # Verify database connectivity & latency
npm run test:python   # Python collector unit tests (requires Python 3.10+)
```

**Observed results:** `38 / 38` automated tests passing across `tests/*.test.js`; production build passing (`vite v7.3.8`). See [TEST_RESULTS.md](TEST_RESULTS.md) for full details and honest limitations.

---

## Documentation

| Guide | Description |
| --- | --- |
| [PROJECT_AUDIT.md](PROJECT_AUDIT.md) | Existing v2.0 audit & v3.0.0 checklist |
| [INSTALLATION.md](INSTALLATION.md) | Local & Windows setup |
| [DEPLOYMENT.md](DEPLOYMENT.md) | Docker, Railway, Render & Vercel deployment |
| [DATABASE_SETUP.md](DATABASE_SETUP.md) | Supabase PostgreSQL, RLS, ER diagram & backups |
| [API_DOCUMENTATION.md](API_DOCUMENTATION.md) | Complete REST & SSE API reference |
| [ARCHITECTURE.md](ARCHITECTURE.md) | System & auth sequence diagrams |
| [SECURITY.md](SECURITY.md) | OWASP controls, threat boundaries & limitations |
| [OPERATIONS.md](OPERATIONS.md) | Monitoring, collector ops, rollback & recovery |
| [ML_MODEL_REPORT.md](ML_MODEL_REPORT.md) | UCI PhiUSIIL model metrics & retraining |
| [TEST_RESULTS.md](TEST_RESULTS.md) | Observed test & build results |
| [USER_MANUAL.md](USER_MANUAL.md) | Analyst walkthrough |
| [ADMIN_GUIDE.md](ADMIN_GUIDE.md) | RBAC, MFA & admin panel guide |
| [PRODUCTION_CHECKLIST.md](PRODUCTION_CHECKLIST.md) | Pre-launch checklist |
| [CHANGELOG.md](CHANGELOG.md) | Release notes |

---

## Security Notice

- Always set `AUTH_ENABLED=1`, strong `SESSION_SECRET`/`ENCRYPTION_KEY`, and `DATABASE_URL` before exposing any deployment publicly.
- Do **not** rely solely on heuristic scores or ML predictions for automated blocking.
- Rotate any API key immediately if exposed, and forward audit logs to independent immutable storage for regulated workloads.

---

## Author

**Aman Mishra**  
GitHub: [@AmanMishra107](https://github.com/AmanMishra107)  
Project: [github.com/AmanMishra107/cybernexus](https://github.com/AmanMishra107/cybernexus)

Built as a defensive cybersecurity intelligence and SOC operations platform (v3.0.0).

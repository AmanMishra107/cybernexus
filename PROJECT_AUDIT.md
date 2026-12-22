# CyberNexus Enterprise v2.0 → v3.0.0 — Project Audit

**Author:** Aman Mishra  
**Audit Date:** 2026-12-21  
**Workspace:** `e:\CyberNexus`  
**Observed Runtime:** Node.js `v20.19.2`, npm `11.1.0` (original README specified Node 24 LTS)

---

## 1. Existing Architecture Inventory

| Layer | Files Inspected | Notes |
| --- | --- | --- |
| Build & Config | `package.json`, `vite.config.js`, `drizzle.config.js`, `index.html`, `.gitignore`, `Start-Windows.bat` | React 19, Vite 7, Tailwind CSS v4, ESM, Drizzle ORM/Kit, esbuild worker bundler |
| Database | `db/schema.js`, `drizzle/0000_parallel_ultragirl.sql`, `drizzle/meta/*` | 7 tables: `members`, `sessions`, `scans`, `incidents`, `audit`, `sources`, `delivery` |
| Backend | `server/core.js`, `server/identity.js`, `server/mail.js`, `server/setup.js`, `server/start.js`, `server/store.js`, `server/worker.js` | Native `node:http` server, `node:sqlite` + `pg` adapter, scrypt password hashing, Google OIDC, SMTP implicit TLS, Gemini + VirusTotal proxy |
| Frontend | `src/main.jsx`, `src/Enterprise.jsx`, `src/Tools.jsx`, `src/Globe.jsx`, `src/Charts.jsx`, `src/common.jsx`, `src/style.css` | Single-page React app, dark charcoal + violet theme, Canvas 3D globe, SVG charts |
| Analysis & ML | `src/analyze.js`, `src/model.json`, `src/evidence.js`, `src/assistant.js`, `src/data.js`, `src/report.js` | Client-side URL/email/file/log/extension analyzers, 16-tree RF JSON model, TF-IDF offline assistant, `pdf-lib` PDF generator |
| Collector & Scripts | `collector/watch.py`, `scripts/train.py`, `scripts/evidence.js`, `scripts/build-worker.js`, `scripts/check-worker.js`, `scripts/managed-preview.js` | Python batch log tailer, PhiUSIIL RF trainer, RDAP/X.509 offline evidence helper |
| Tests | `tests/analysis.test.js`, `tests/provider.test.js`, `tests/team.test.js`, `tests/test_collector.py` | Node test runner + Python unittest |
| Docs | `README.md`, `OPERATIONS.md`, `THIRD_PARTY.txt` | Clear pilot documentation with honest limitations |

---

## 2. Findings by Category

### 2.1 Critical / High Priority Bugs & Gaps

1. **Node.js runtime incompatibility (`node:sqlite`)**
   - `server/store.js` unconditionally imports `node:sqlite` when `DATABASE_URL` is absent. On Node.js 20.x (`v20.19.2` in this environment), this throws `ERR_UNKNOWN_BUILTIN_MODULE`.
   - `npm test` uses `node --test tests/*.test.js`, which fails on Node 20 without shell glob expansion.
   - `node_modules/` is not installed in the workspace.
2. **No multi-tenant organization isolation**
   - Single-tenant schema only: no `organizations`, `organization_memberships`, `roles`, `permissions`, `profiles`, `invitations`, `incident_comments`, `notifications`, `security_alerts`, `reports`, `api_usage`, `system_settings`, `threat_intelligence`, `asset_inventory`, `watchlists`, `ai_conversations`, `ai_messages`, `login_history`, `mfa_recovery_codes`, `reputation_cache`, or `evidence_chain` tables.
   - No Row Level Security (RLS) policies for Supabase PostgreSQL.
3. **Authentication & session management gaps**
   - No self-service email registration, email verification, forgot/reset password, or change password flow.
   - No TOTP MFA (authenticator app) or recovery codes.
   - No login history table, active device/session listing, individual session revocation, logout-all-devices, or "remember me" option.
   - No CSRF double-submit token in addition to custom header / origin checks.
   - No per-IP / per-account rate limiting or brute-force lockout protection (`buckets` in `server/start.js` is global per category, not per IP/email).
   - No explicit `.env` loader (`.env.example` missing).
   - Role set only has `owner`, `admin`, `analyst`, `viewer`, `disabled` — missing `platform_admin`, `org_admin`, `security_analyst`, `incident_responder`, `viewer` with centralized permission matrix (while keeping backward compatibility for legacy roles).
4. **Dashboard & data aggregation limits**
   - `/api/state` only returns `LIMIT 500` scans and `LIMIT 500` incidents; dashboard totals are computed client-side from those 500 records instead of SQL aggregates over the full authorized dataset.
   - Missing real-time updates (only 15-second polling; no SSE/WebSocket with reconnect & polling fallback).
   - Missing date filters for Last hour, Last 90 days, and Custom date range.
   - Missing MTTA, MTTR, open/resolved incidents, severity distribution breakdown, threat type distribution, active monitoring sources, and drill-down charts.
   - Missing loading skeletons and unified toast notifications.
5. **Globe interactivity limitations**
   - `src/Globe.jsx` renders a great visual aesthetic, but has no mouse/touch drag rotation, zoom wheel/buttons, hover tooltips with country/region counts, severity-based marker colors, or legend.
   - Routes/arcs are hardcoded pairs rather than grounded in actual event data.
6. **Phishing ML pipeline gaps**
   - Existing `scripts/train.py` trains only a 16-tree Random Forest (`max_depth=12`, `min_samples_leaf=20`) with 13 features, achieving ~90.7% precision and ~51.5% recall at cutoff 0.50.
   - Missing class balancing, threshold tuning for recall/F1, model comparison (Random Forest, Logistic Regression, XGBoost/LightGBM optional), ROC-AUC, PR-AUC, F1, FPR/FNR, calibration metrics, feature importance export, untouched final test split, drift monitoring, and model evaluation dashboard UI.
   - No explainable per-feature breakdown or typosquatting/entropy/IDN/redirect analysis in `src/analyze.js`.
7. **Reputation & Threat Intelligence gaps**
   - `server/core.js` only supports VirusTotal file SHA-256 lookup (`/api/hash/:hash`). Missing URL report, domain, and authorized IP reputation lookups, caching, quota tracking, retry/backoff, and Google Safe Browsing, AbuseIPDB, ThreatFox, and URLhaus providers.
   - Threat intelligence page (`Intel` in `src/Tools.jsx`) only fetches CISA KEV directly from the browser (which can fail offline/CSP) and stores in `localStorage`. No backend sync, NVD/MITRE ATT&CK support, watchlists, saved advisories, CVSS display, or authorized asset inventory matching.
8. **Email, File, Log & Extension analyzer gaps**
   - Email analyzer lacks Return-Path check, sender impersonation/homoglyph heuristics, financial fraud detection, attachment SHA-256 & metadata display, and QR image extraction notice/helper.
   - File analyzer lacks archive (ZIP) metadata inspection & expansion-bomb check, basic image metadata inspection (JPEG EXIF presence / PNG chunks), duplicate detection tracking, entropy calculation, chain-of-custody record generation, and optional ClamAV backend integration hook.
   - Log analyzer lacks structured CSV/JSON/JSONL parsing, Windows/Apache/Nginx/Syslog/Wazuh/Suricata/Zeek format normalization, unusual login times, account creation detection, event volume spike detection, configurable time windows, and account-aware correlation.
   - Extension analyzer lacks detailed permission categorization, background service worker inspection, external connectivity declarations (`externally_connectable`), CSP inspection, permission comparison, and least-privilege recommendations.
9. **AI Assistant gaps**
   - No server-side streaming (SSE), persistent conversation history (create/rename/delete/export), markdown rendering, copy button, token usage tracking, API cost controls, prompt injection defenses, PII/secret redaction, or explicit consent gate before sending data externally.
10. **Incident Management gaps**
    - Missing `Assigned`, `Remediated`, and `Closed` statuses, priority field, investigation comments separate from audit log, evidence links, escalation, reopening, Kanban board view, analyst workload & SLA metrics (MTTA/MTTR), and CSV/JSON/PDF export.
11. **Notifications & Reports gaps**
    - `server/mail.js` only sends plain-text SMTP on port 465 for high-risk incidents. Missing Resend API support, HTML email templates, STARTTLS/port 587 support, welcome/verification/reset/invite/assignment/SLA/summary/collector-offline notifications, in-app notification center, and preference controls.
    - `src/report.js` only generates basic single/table PDFs without executive summaries, KPI cards, risk breakdown bar charts, organization info, report ID, confidentiality labels, CSV (with formula-injection protection), or JSON exports.
12. **Administration, Security Hardening & Performance gaps**
    - No dedicated Admin panel (system health, feature flags, retention policies, alert thresholds, API/AI usage, integration tests with masked credentials, storage/DB status).
    - No `/api/health`, `/api/health/live`, `/api/health/ready` endpoints.
    - Missing HSTS (on HTTPS), Permissions-Policy, Cross-Origin-Opener-Policy headers.
    - Missing server-side pagination on `/api/scans`, `/api/incidents`, `/api/audit`.
    - Missing `Dockerfile`, `docker-compose.yml`, `.dockerignore`, `.env.example`, GitHub Actions CI workflow, and Playwright E2E test scaffolding.
13. **Python Collector gaps**
    - `collector/watch.py` lacks durable local SQLite/JSONL offline spool/buffering, Windows/JSON/JSONL/Nginx/Apache/Wazuh/Suricata/Zeek event normalization, extra defensive rules (privilege changes, account creation, service termination), sensitive field redaction, graceful signal handling, and token rotation guidance.
14. **Accessibility & UI/UX gaps**
    - Missing skip-to-content link, reduced-motion handling improvements, toast notification system, loading skeletons, breadcrumb trail, command palette enhancements (quick actions), keyboard shortcuts, and explicit empty/error states in several views.

### 2.2 Unused / Missing Configuration Observations
- `server/worker.js` and `scripts/build-worker.js` are guarded by `.openai/hosting.json` (which does not exist in this repo) — preserve cleanly for compatibility.
- `vite.config.js` references `scripts/managed-preview.js` only when `SITES_MANAGED_LINUX_CONTAINER === "1"`.
- `package.json` version is `2.0.0` (upgrade to `3.0.0`).
- `THIRD_PARTY.txt` is duplicated in root and `public/` (keep intact for license compliance).

---

## 3. Implementation Checklist (Phases 1–24)

- [x] Phase 1: Complete project audit & create `PROJECT_AUDIT.md`
- [ ] Phase 2: Supabase PostgreSQL + PGlite/SQLite schema, migrations, RLS, pooling, health checks, retention
- [ ] Phase 3: Full Auth (register, login, Google OAuth, verify email, forgot/reset/change password, MFA TOTP + recovery codes, remember me, sessions, devices, invitations, 5-role RBAC + centralized permissions)
- [ ] Phase 4: Real-time Security Dashboard (SQL aggregates, SSE + polling fallback, date filters 1h/24h/7d/30d/90d/custom, interactive charts, skeletons, exports)
- [ ] Phase 5: Interactive 3D Threat Globe (drag, zoom, tooltips, severity colors, legend, fullscreen, play/pause, real event data)
- [ ] Phase 6: Upgraded Phishing Detection ML Pipeline (feature engineering, domain-separated splits, untouched test set, RF/LR/XGBoost/LightGBM comparison, metrics, calibration, feature importance, drift monitor, UI dashboard)
- [ ] Phase 7: VirusTotal + Google Safe Browsing + AbuseIPDB + ThreatFox + URLhaus (hash/URL/domain/IP lookups, consent, caching, quota, retry, fallback)
- [ ] Phase 8: Upgraded Email Security Analyzer (.eml, headers, Return-Path, SPF/DKIM/DMARC distinction, attachment SHA-256, impersonation/fraud/urgency detection, safe non-HTML rendering)
- [ ] Phase 9: Upgraded File Security & Digital Forensics (magic bytes, MIME, double/RTL extensions, PDF indicators, ZIP metadata & bomb limits, EXIF metadata, entropy, duplicate check, chain of custody, ClamAV hook)
- [ ] Phase 10: Upgraded Python Log Collector & SIEM Ingestion (durable offline spool, multi-format parsers, redaction, extra defensive rules, heartbeat, token rotation, Wazuh/Suricata/Zeek alert import)
- [ ] Phase 11: Upgraded Browser Extension Privacy Analyzer (MV2/MV3, JSON/ZIP, categorization, CSP, service worker, external connectivity, comparison, least-privilege recommendations)
- [ ] Phase 12: Threat Intelligence Center (CISA KEV, NVD, MITRE ATT&CK, backend sync, watchlists, saved advisories, CVSS, authorized asset inventory matching)
- [ ] Phase 13: Upgraded AI Cybersecurity Assistant (Gemini configurable models, streaming SSE, persistent conversation CRUD, markdown rendering, copy/export, token/cost tracking, prompt injection defense, redaction, consent, offline fallback)
- [ ] Phase 14: Upgraded Incident Management (full status lifecycle, priority, comments, evidence links, escalation, SLA, reopening, table + Kanban views, MTTA/MTTR/workload metrics)
- [ ] Phase 15: Notifications & Email Alerts (SMTP/STARTTLS + Resend, HTML templates, event emails, in-app notification center, preferences, retries, dedupe)
- [ ] Phase 16: Enterprise Report Generator (PDF with executive summary/charts/org branding/ID/confidentiality/page numbers, CSV with formula injection defense, JSON, scheduled reports & history)
- [ ] Phase 17: Dedicated Administration Panel (users, roles, orgs, invitations, sessions, login history, audit logs, API/AI usage, integrations with masked secrets & test buttons, collectors, thresholds, retention, health, feature flags)
- [ ] Phase 18: UI/UX Polish (preserve CyberNexus theme/logo/globe, breadcrumbs, command palette, skeletons, toasts, responsive desktop/tablet/mobile, accessibility)
- [ ] Phase 19: Application Security Hardening (OWASP Top 10/ASVS controls, CSRF, CSP, HSTS, rate limiting, account lockout, SSRF protection, Zod validation, error sanitization, secret masking)
- [ ] Phase 20: Performance & Scalability (server-side pagination, indexes, pooling, caching, lazy loading, code splitting, structured logging, health/readiness/liveness, Redis queue optional adapter)
- [ ] Phase 21: Deployment & DevOps (`Dockerfile`, `docker-compose.yml`, `.dockerignore`, `.env.example`, GitHub Actions CI, `npm run setup`, `Start-Windows.bat`)
- [ ] Phase 22: Complete Testing (unit, integration, auth, RBAC, tenant isolation, migrations, uploads, mocks, incidents, notifications, PDF/CSV, collector, build, Playwright E2E) & `TEST_RESULTS.md`
- [ ] Phase 23: Complete `.env.example` with placeholders only
- [ ] Phase 24: Full 14-document suite (`README.md`, `INSTALLATION.md`, `DEPLOYMENT.md`, `DATABASE_SETUP.md`, `API_DOCUMENTATION.md`, `ARCHITECTURE.md`, `SECURITY.md`, `OPERATIONS.md`, `TEST_RESULTS.md`, `ML_MODEL_REPORT.md`, `USER_MANUAL.md`, `ADMIN_GUIDE.md`, `PRODUCTION_CHECKLIST.md`, `CHANGELOG.md`)

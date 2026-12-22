# Changelog

## [3.0.0] — 2026-12-21
**Author:** Aman Mishra

### Added
- **Multi-tenant schema & migrations** (`drizzle/0001_cybernexus_v3.sql`, `drizzle/supabase_rls.sql`): 20+ enterprise tables covering organizations, profiles, roles, permissions, memberships, invitations, login history, password resets, email verifications, MFA recovery codes, specialized scan tables, evidence chain, incident comments, notifications, security alerts, reports, API usage, system settings, threat intelligence, asset inventory, watchlists, reputation cache, and AI conversations/messages.
- **Node 20+ compatibility:** Automatic embedded persistent PGlite PostgreSQL fallback when `node:sqlite` is unavailable (Node 22.5+/24 still use `node:sqlite`, production uses Supabase PostgreSQL).
- **Enterprise Auth & MFA:** RFC 6238 TOTP MFA with QR code setup (`qrcode`), 8 single-use recovery codes, AES-256-GCM field encryption, remember-me sessions, active device management, logout all devices, login history, account lockout (5 attempts / 15m), self-service signup (gated by `ALLOW_PUBLIC_SIGNUP=1`), forgot/reset/change password, and email verification.
- **5-Role RBAC:** Centralized permission matrix (`server/permissions.js`) for `platform_admin`, `org_admin`, `security_analyst`, `incident_responder`, and `viewer` (preserving backward-compatible v2 aliases).
- **Real-Time Dashboard:** Complete SQL-aggregated `/api/dashboard` endpoint (no 500-record cap), authenticated org-scoped SSE (`/api/events`) with polling fallback, date ranges (`1h`, `24h`, `7d`, `30d`, `90d`), severity/type breakdowns, MTTA/MTTR metrics, skeletons, and toast notifications.
- **Interactive 3D Globe:** Pointer drag rotation, zoom buttons + scroll wheel, hover tooltips with counts, severity-based marker colors, honest region legend (arcs strictly limited to Demo mode).
- **Multi-Provider Reputation:** Consent-gated VirusTotal (hash/URL/domain/IP), Google Safe Browsing, AbuseIPDB (public IPs only), URLhaus, ThreatFox, caching, retries, usage logging, and ClamAV ping hook.
- **Upgraded Analyzers & ML Pipeline:** URL probability & lookalike detection, email Return-Path & attachment digests & impersonation checks, file Shannon entropy & ZIP metadata/bomb check & EXIF presence, multi-format log detection (Windows/JSONL/Apache/Nginx/IDS), extension metadata checks, and upgraded `scripts/train.py` with balanced weights, 3-way split, and model comparison.
- **Threat Intelligence Center:** Backend CISA KEV + NVD sync, CVSS display, authorized asset inventory matching, CVE watchlists, and MITRE ATT&CK defensive mapping.
- **AI Assistant Upgrade:** Persistent conversation CRUD, PII/secret redaction, prompt-injection system defenses, explicit consent, usage/cost tracking, and offline fallback.
- **Incident Management:** Table & Kanban board views, 8-status lifecycle, priority, escalation, reopening, comments, and MTTA/MTTR metrics.
- **Enterprise Reports:** PDF executive KPI header & severity bar, Report ID, confidentiality label, formula-injection-safe CSV, JSON export, and report history.
- **Administration Panel:** Health & DB latency, masked integrations + email test, settings/retention controls, active sessions revocation, login history, API/AI usage, and ML evaluation metrics.
- **Upgraded Python Collector:** Durable local JSONL offline spool, multi-format detection, extended defensive rules, signal handling.
- **DevOps & CI:** `Dockerfile`, `docker-compose.yml`, `.dockerignore`, `.env.example`, `.github/workflows/ci.yml`, `render.yaml`, `vercel.json`, `scripts/dev.js`.

### Security & Bug Fixes
- Fixed `Object.fromEntries(headers)` dropping `cnsession` cookie when setting both session and CSRF cookies in `server/identity.js`.
- Moved `GET /api/admin/overview` handler before `POST`-only guard in `server/core.js`.
- Added compatibility for numeric `escalated` flag in `/api/update` validation.
- Added HSTS, COOP, Permissions-Policy headers, per-IP rate limiting, and `/api/health/live` + `/api/health/ready` endpoints.

### Verification
- Automated test suite (`npm test`): **38/38 passed**.
- Production build (`npm run build`): **succeeded in 4.67s**.

## [2.0.0] — Previous Pilot Release
- Initial single-organization SOC workspace with React, Vite, Node.js, SQLite/PostgreSQL, Python log collector, and 16-tree Random Forest URL classifier.

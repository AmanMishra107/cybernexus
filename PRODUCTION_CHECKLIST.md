# Production Readiness Checklist — CyberNexus v3.0.0

## Application Checklist
- [x] Project audit completed (`PROJECT_AUDIT.md`)
- [x] Node.js 20 & 22/24 compatibility verified
- [x] Database migrations & RLS policies prepared (`drizzle/0001_cybernexus_v3.sql`, `drizzle/supabase_rls.sql`)
- [x] 5-role RBAC & tenant isolation tested (`38/38` automated tests passing)
- [x] TOTP MFA + recovery codes + session revocation + lockout tested
- [x] Production build verified (`npm run build`)
- [x] Docker, docker-compose, `.dockerignore`, CI workflow, `render.yaml`, `vercel.json` created
- [x] `.env.example` created with placeholders only (no secrets committed)

## Consolidated External Setup Steps (Manual Action Required)
- [ ] Create dedicated **Supabase PostgreSQL** project, copy `DATABASE_URL` + CA cert (`PG_CA_FILE`), run `npm run db:migrate`, and apply `drizzle/supabase_rls.sql`.
- [ ] Configure **HTTPS reverse proxy / hosting** (`PUBLIC_ORIGIN`) on Render, Railway, or VPS + optional Vercel frontend.
- [ ] Generate and store strong `SESSION_SECRET` and `ENCRYPTION_KEY` in your secret manager.
- [ ] Add **Google OAuth 2.0** credentials (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, redirect URI `/api/google/return`).
- [ ] Add **Google Gemini API** credentials (`GEMINI_API_KEY`, `GEMINI_MODEL`).
- [ ] Add **Reputation API keys**: `VT_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`, `ABUSEIPDB_API_KEY`, `THREATFOX_API_KEY`, `NVD_API_KEY`.
- [ ] Configure **Email alerts** via `RESEND_API_KEY` or `SMTP_HOST`/`SMTP_PORT`/`SMTP_USER`/`SMTP_PASSWORD`/`ALERT_FROM`/`ALERT_TO`.
- [ ] *(Optional)* Deploy **ClamAV** daemon (`CLAMAV_HOST`), **Redis** (`REDIS_URL`), and **Sentry** (`SENTRY_DSN`).
- [ ] *(Optional)* Download UCI PhiUSIIL zip locally and retrain via `python scripts/train.py path/to/PhiUSIIL.zip`.
- [ ] Run Playwright E2E browser tests, Python collector tests (`npm run test:python`), load testing, and independent security assessment before handling sensitive production incidents.

# Test Results — CyberNexus v3.0.0

**Execution Date:** 2026-12-21  
**Environment:** Windows, Node.js `v20.19.2`, npm `11.1.0`  
**Database Engine Used in Tests:** Embedded PGlite (WASM PostgreSQL) via `tests/helpers/db.js` (also supports native `node:sqlite` on Node 22.5+/24)

## Automated Test Suite (`npm test`)

**Result:** `38 / 38 PASSED` (0 failed, 0 skipped, duration ~11.35s)

| Suite | Tests | Status | Key Coverage |
| --- | --- | --- | --- |
| `tests/analysis.test.js` | 17 | PASS | URL/email/file/log/extension analyzers, thresholds, PDF single/multi-page generation, chart bucket sums, CISA catalog parser, local assistant, RDAP/TLS evidence binding |
| `tests/provider.test.js` | 1 | PASS | Mocked VirusTotal & Gemini API boundaries (no raw targets leaked to Gemini) |
| `tests/security.test.js` | 6 | PASS | SSRF private-IP guard, PII/secret redaction, secret masking, AES-256-GCM encryption round-trip, CSRF/Origin enforcement, consent enforcement, 5-attempt account lockout |
| `tests/team.test.js` | 5 | PASS | Invitation invalidation, logout, viewer RBAC rejection, session revocation on role change, atomic incident dedupe + optimistic locking + mail queue flush, collector auth/revocation, PostgreSQL transaction path |
| `tests/v3.test.js` | 9 | PASS | 5-role RBAC matrix, TOTP MFA + recovery codes, health endpoints, MFA login challenge & single-use recovery code, cross-tenant org isolation, incident lifecycle/comments/reopen/notifications, asset inventory CVE matching & AI conversation CRUD, collector token rotation & extended telemetry, admin settings/retention/CSV formula neutralization |

## Production Build (`npm run build`)

**Result:** `PASS` (Vite v7.3.8 built cleanly in 4.67s)
- Output: `dist/index.html`, `dist/assets/index-BCDW1aVB.css` (30.41 kB), `dist/assets/index-CxVf--e-.js` (1,145.99 kB, gzip 411.33 kB).
- Non-blocking note: Vite advises considering manual chunking to split the bundle below 800 kB.

## Tests NOT Executed in This Environment (Honest Disclosure)
- **Python collector unit tests (`tests/test_collector.py`):** Python executable execution was restricted (`Access is denied`) in this Windows sandbox. Run `npm run test:python` locally with Python 3.10+.
- **Live external API calls** (Supabase, VirusTotal, Gemini, Google Safe Browsing, AbuseIPDB, ThreatFox, NVD, Google OAuth, SMTP/Resend, ClamAV): Not called live — credentials are not present; mocked boundaries were tested instead.
- **Playwright automated browser E2E tests:** Not installed in this offline sandbox. Manual/Playwright testing against a running instance is recommended before production rollout.
- **Docker build & compose startup:** Docker CLI was not accessible inside the sandbox environment.

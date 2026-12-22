# Security Architecture & Controls — CyberNexus v3.0.0

## Implemented OWASP / Defensive Controls

| Control Area | Implementation |
| --- | --- |
| Password Storage | Salted `scrypt` (`N=32768, r=8, p=3`, 64-byte key) + `timingSafeEqual` |
| Account Protection | 5 consecutive failed logins trigger 15-minute lockout + `login_history` audit |
| MFA | RFC 6238 TOTP (SHA-1, 6 digits, 30s step) + 8 single-use SHA-256-hashed recovery codes + optional AES-256-GCM secret encryption (`ENCRYPTION_KEY`) |
| Sessions | Server-side SHA-256-hashed session tokens, `HttpOnly`, `SameSite=Lax`, `Secure` (HTTPS), `__Host-` prefix on HTTPS, rotation on login, revocation on role change / password change / logout-all |
| CSRF Defense | Custom `X-CyberNexus: 1` header check + strict `Origin` header check + double-submit CSRF cookie |
| Authorization | Centralized 5-role RBAC matrix (`server/permissions.js`) enforced on every protected route |
| Tenant Isolation | Explicit `org_id` scoping on every query + PostgreSQL RLS policy script (`drizzle/supabase_rls.sql`) |
| Input Validation | Strict `zod` schemas on every API route; payload size limits; parameterized SQL everywhere |
| SSRF Prevention | Private/loopback/link-local/reserved IP rejection (`isPrivateOrReservedIp`) + `redirect: "error"` on outbound fetches |
| Browser Security Headers | `CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `COOP: same-origin`, `Permissions-Policy`, HSTS on HTTPS |
| Rate Limiting | Per-IP rate limits for auth (30/min), collector (600/min), and general API (1200/min) + concurrent auth cap |
| Output & Export Safety | React auto-escaping, never renders untrusted email HTML, CSV formula-injection neutralization (`csvSafe`) |
| AI Safety | System-level prompt-injection instruction, server-side PII/API-key/email/card redaction, explicit user consent gate |
| Privacy & Reputation | Explicit consent required before sending hashes/domains/IPs to external providers; never uploads raw file bytes |

## Remaining Risks & Independent Validation Required
- Independent third-party penetration testing and ASVS audit have **not** been performed.
- No regulatory compliance certification (SOC 2, ISO 27001, HIPAA, GDPR) is claimed.
- Application logs and DB audit rows are controlled by DB administrators — forward audit events to independent immutable SIEM/WORM storage for production compliance.
- Embedded local databases (`var/`) are not encrypted at rest by the application; use full-disk encryption (BitLocker/LUKS) and NTFS/POSIX permissions (`0700`).
- Local static analysis and ClamAV signatures cannot guarantee any file or URL is safe.

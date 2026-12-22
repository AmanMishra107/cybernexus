# API Documentation — CyberNexus v3.0.0

All mutating endpoints (except `/api/ingest`) require:
- `Content-Type: application/json`
- `X-CyberNexus: 1`
- Matching `Origin` header (when sent by browser)

## Health & Real-Time
| Method | Endpoint | Auth | Description |
| --- | --- | --- | --- |
| GET | `/api/health/live` | Public | Liveness probe & version |
| GET | `/api/health/ready` | Public | Readiness probe + DB latency + provider status |
| GET | `/api/events` | Session | Authenticated org-scoped SSE stream |

## Authentication & Account Security
| Method | Endpoint | Auth | Description |
| --- | --- | --- | --- |
| GET | `/api/config` | Public | Public runtime capabilities + current user summary |
| POST | `/api/login` | Public | Login with email/password, optional `totp` / recovery code, `remember` |
| POST | `/api/register` | Public | Activate invitation with one-time `code` |
| POST | `/api/signup` | Public* | Self-service signup (*requires `ALLOW_PUBLIC_SIGNUP=1`) |
| POST | `/api/logout` | Session | Revoke current session & clear cookies |
| POST | `/api/forgot-password` | Public | Request password reset token |
| POST | `/api/reset-password` | Public | Complete reset with token & new password |
| POST | `/api/verify-email` | Public | Verify email token |
| GET | `/api/google` | Public | Start Google OAuth 2.0 flow |
| GET | `/api/google/return` | Public | Google OAuth 2.0 callback |
| GET/POST | `/api/profile` | Session | Get or update profile & notification prefs |
| POST | `/api/auth/change-password` | Session | Change password & revoke other sessions |
| GET | `/api/auth/sessions` | Session | List active devices/sessions |
| POST | `/api/auth/sessions/revoke` | Session | Revoke one session (`id`) or all (`all: true`) |
| GET | `/api/auth/login-history` | Session | Personal login history |
| POST | `/api/auth/mfa/setup` | Session | Generate TOTP secret & QR data URL |
| POST | `/api/auth/mfa/enable` | Session | Verify 6-digit code & issue 8 recovery codes |
| POST | `/api/auth/mfa/disable` | Session | Disable MFA (requires password confirmation) |
| POST | `/api/auth/deactivate` | Session | Self-deactivate non-owner account |

## Dashboard, Scans, Incidents & Evidence
| Method | Endpoint | Role | Description |
| --- | --- | --- | --- |
| GET | `/api/dashboard?range=1h\|24h\|7d\|30d\|90d\|custom` | Viewer+ | Complete SQL-aggregated dashboard stats |
| GET | `/api/state` | Viewer+ | Workspace snapshot (compatibility endpoint) |
| GET | `/api/scans?page=&limit=&q=&type=&risk=` | Viewer+ | Server-side paginated scan list |
| POST | `/api/scan` | Analyst+ | Submit scan (auto-opens incident at threshold) |
| GET | `/api/archive?after=` | Viewer+ | Cursor-paginated full scan export |
| GET | `/api/evidence/hash/:sha256` | Viewer+ | Duplicate file detection & chain of custody |
| POST | `/api/open` | Responder+ | Manually open incident from scan |
| GET | `/api/case/:id` | Viewer+ | Incident detail, evidence, comments & audit trail |
| POST | `/api/case/:id/comments` | Responder+ | Add investigation comment |
| POST | `/api/update` | Responder+ | Optimistic-locked update (status/priority/assignee/escalated) |

## Integrations, Threat Intel, AI & Notifications
| Method | Endpoint | Role | Description |
| --- | --- | --- | --- |
| GET | `/api/hash/:sha256` | Analyst+ | VirusTotal SHA-256 lookup (legacy route) |
| POST | `/api/reputation/lookup` | Analyst+ | Multi-provider lookup (`hash\|url\|domain\|ip`) — requires `consent: true` |
| GET | `/api/intel?q=&severity=` | Viewer+ | Threat advisories, assets, matches, watchlist, MITRE |
| POST | `/api/intel/sync` | Analyst+ | Sync CISA KEV, NVD (7d), or import JSON |
| POST/DELETE | `/api/assets` / `/api/assets/:id` | Analyst+ | Authorized software asset inventory CRUD |
| POST/DELETE | `/api/watchlist` / `/api/watchlist/:id` | Viewer+ | CVE watchlist CRUD |
| GET/POST/PUT/DELETE | `/api/ai/conversations[/:id]` | Session | Persistent AI conversation CRUD |
| POST | `/api/assist` | Responder+ | Redacted Gemini API analysis with usage tracking |
| GET | `/api/notifications?severity=` | Viewer+ | In-app notifications & unread count |
| POST | `/api/notifications/read` | Viewer+ | Mark notification(s) as read |
| GET/POST | `/api/reports/history` | Viewer+ | Track generated PDF/CSV/JSON exports |

## Collectors & Administration
| Method | Endpoint | Role | Description |
| --- | --- | --- | --- |
| POST | `/api/ingest` | Collector Bearer | Aggregate telemetry ingestion & heartbeat |
| POST | `/api/source` | Admin+ | Issue collector token (90d expiry) |
| POST | `/api/source/rotate` | Admin+ | Rotate collector token immediately |
| POST | `/api/revoke` | Admin+ | Revoke collector token |
| POST | `/api/invite` | Admin+ | Create member invitation |
| POST | `/api/reissue` | Owner/Platform | Replace pending invitation code |
| POST | `/api/role` | Owner/Platform | Change member role & revoke sessions |
| GET | `/api/admin/overview` | Admin+ | Health, counts, masked integrations, sessions, logins, usage |
| POST | `/api/admin/settings` | Admin+ | Update alert threshold & retention policy |
| POST | `/api/admin/test-mail` | Admin+ | Verify SMTP/Resend configuration |
| POST | `/api/admin/retention` | Admin+ | Execute expired data cleanup |
| POST | `/api/admin/sessions/revoke` | Admin+ | Force-revoke a user session |

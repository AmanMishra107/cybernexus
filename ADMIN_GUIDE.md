# Administrator Guide — CyberNexus v3.0.0

## Role Matrix
| Role | Capabilities |
| --- | --- |
| **Platform Administrator** (`platform_admin`) | Full platform & multi-org governance, all permissions |
| **Organization Administrator** (`org_admin` / `owner` / `admin`) | Members, invitations, collectors, admin settings, retention, usage monitoring |
| **Security Analyst** (`security_analyst` / `analyst`) | Scans, reputation lookups, threat intel sync, assets, incidents, AI assistant |
| **Incident Responder** (`incident_responder`) | Create/update/comment/resolve incidents, AI assistant, read scans/intel |
| **Viewer** (`viewer`) | Read-only access to dashboards, scans, incidents, intel, and exports |

## Member Onboarding
1. Navigate to **Team & access**.
2. Enter the user's work email, select their role, and click **Create invitation**.
3. Deliver the one-time activation code over an approved private channel (valid 24 hours).
4. Encourage every member to enable **TOTP MFA** immediately under **Account & MFA**.

## Managing Log Collectors
1. Open **Monitoring** and enter a unique collector name (e.g., `prod-ssh-01`).
2. Store the issued `CN_TOKEN` securely on the authorized system (shown once).
3. Use **Rotate** periodically (tokens expire after 90 days) or **Revoke** immediately if compromised.

## Administration Panel
- **Health & Settings:** View DB engine/latency, memory usage, update auto-incident threshold (35–100) and retention window (7–3650 days), and run retention cleanup.
- **Integrations:** Inspect masked status of every configured provider and test email transport (SMTP/Resend).
- **Sessions & Logins:** Inspect all active user sessions, revoke compromised sessions, and review failed/successful login attempts.
- **API & AI Usage:** Track provider calls, cache hits, tokens consumed, and estimated USD cost.
- **ML Evaluation:** Inspect the embedded classifier metrics and confusion matrix.

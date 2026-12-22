# User Manual — CyberNexus v3.0.0

## Workspaces
- **Team workspace:** Live database-backed SOC records, incidents, real-time SSE updates, notifications, and audit trail.
- **Demo workspace:** Explicitly labeled simulated activity and illustrative globe arcs for safe evaluation.
- **My workspace:** Browser-local storage (up to 250 personal scans). Clear anytime in **Settings**.

## Running Defensive Scans
1. Select a tool under **Analysis tools**: **URL scanner**, **Email analyzer**, **File analyzer**, **Log analyzer**, or **Extension analyzer**.
2. Optionally click **Use example** to test safely.
3. Optionally assign a **Region** so the event appears on the 3D Threat Globe.
4. Click **Run scan**. Review findings, risk score (0–100), metadata, and recommended defensive actions.
5. For files/domains in Team workspace, check the explicit consent box to query configured external reputation providers.

## Triaging Incidents
1. Scans scoring at or above the org threshold (default `70`) automatically open an incident.
2. Switch between **Table** and **Board (Kanban)** views in **Incidents**.
3. Open an incident to set status (`Open`, `Assigned`, `Investigating`, `Contained`, `Remediated`, `Resolved`, `Closed`, `False positive`), priority, assignee, escalation flag, and investigation comments.
4. Resolution/closure requires a note (minimum 5 characters).

## Using the Threat Intelligence Center
- Sync **CISA KEV** or **NVD (7d)** or import a KEV JSON file.
- Register authorized software under **Asset Inventory** to highlight matching CVEs under **Asset Matches**.
- Bookmark critical CVEs under **Watchlist**.

## Using the AI Assistant
- Local TF-IDF defensive guidance works offline with zero configuration.
- When Gemini is configured, switch to **Gemini API**, confirm the redaction consent box, and manage saved conversations in the left panel.
- Export any conversation as JSON or export a scan + analyst brief as PDF.

## Account Security & MFA
- Open **Account & MFA** in the sidebar footer to update your profile, change your password, enroll an authenticator app (TOTP QR + 8 recovery codes), view login history, and revoke individual or all active device sessions.

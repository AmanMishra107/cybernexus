# Operations Handbook — CyberNexus v3.0.0

## Health & Monitoring Endpoints
- **Liveness:** `GET /api/health/live` — returns HTTP 200 `{ status: "ok", version: "3.0.0", uptimeSec }`.
- **Readiness:** `GET /api/health/ready` — verifies live DB ping, returns DB engine, latency (ms), provider configuration booleans, mail status, and active SSE connections.

## Routine Operational Tasks
- **Database Migration:** `npm run db:migrate` (safe & idempotent; never modifies already applied migration files).
- **Seed Default Intel:** `npm run db:seed`.
- **Retention Cleanup:** Runs automatically every 6 hours (`RETENTION_DAYS`, default 90). Manual trigger available in **Administration → Health & Settings → Run retention cleanup**.
- **Collector Token Rotation:** In **Monitoring**, click **Rotate** on an active collector. Update `CN_TOKEN` on the remote host immediately — the old token is invalidated atomically.
- **Account Compromise Response:** Disable the member in **Team & access** (immediately revokes all sessions), rotate affected collector tokens, and inspect **Audit log** + **Administration → Sessions & Logins**.

## Backup, Restore & Rollback
1. Stop writers (or use PostgreSQL consistent snapshot `pg_dump -Fc -n cn_private`).
2. Store encrypted backups off-host with documented retention.
3. Rehearse restores in an isolated staging environment with mail and collectors disabled.
4. Invalidate restored sessions, collector tokens, and pending invitations before reopening traffic.
5. On failed migration: halt deployment, restore matching snapshot, and roll back to previous container image.

## Collector Operations (`collector/watch.py`)
```bash
export CN_ORIGIN=https://soc.example.org
export CN_TOKEN=<issued-collector-token>
export CN_REGION=Mumbai
export CN_SPOOL=/var/lib/cybernexus/spool.jsonl
python collector/watch.py /var/log/auth.log
```
The collector automatically buffers batches to `CN_SPOOL` during outages and drains them durably once connectivity returns. Raw log lines, usernames, and IP addresses are never transmitted.

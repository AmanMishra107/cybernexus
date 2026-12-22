# Database Setup Guide — CyberNexus v3.0.0

CyberNexus supports three interchangeable database backends via `server/store.js`:
1. **Supabase PostgreSQL** (production, when `DATABASE_URL` is set) with TLS validation and connection pooling.
2. **SQLite (`node:sqlite`)** (local dev on Node.js 22.5+/24).
3. **Embedded PGlite (WASM PostgreSQL)** (zero-config local dev fallback on Node.js 20).

## Entity Relationship Diagram

```mermaid
erDiagram
  organizations ||--o{ members : owns
  organizations ||--o{ scans : isolates
  organizations ||--o{ incidents : isolates
  organizations ||--o{ sources : monitors
  organizations ||--o{ asset_inventory : tracks
  members ||--o| profiles : extends
  members ||--o{ sessions : holds
  members ||--o{ mfa_recovery_codes : secures
  members ||--o{ login_history : logs
  members ||--o{ ai_conversations : creates
  ai_conversations ||--o{ ai_messages : contains
  scans ||--o| incidents : escalates
  scans ||--o| url_scans : details
  scans ||--o| email_scans : details
  scans ||--o| file_scans : details
  scans ||--o| log_analysis : details
  scans ||--o| extension_analysis : details
  incidents ||--o{ incident_comments : discusses
  incidents ||--o{ security_alerts : alerts
  threat_intelligence ||--o{ watchlists : watched
```

## Connecting Supabase PostgreSQL
1. Create a dedicated Supabase project and retrieve the **Session pooler** or **Direct** PostgreSQL connection string (do **not** expose `cn_private` via PostgREST API schemas!).
2. Remove query string parameters from `DATABASE_URL` and provide the provider CA certificate via `PG_CA_FILE` (or set `PG_ALLOW_QUERY_PARAMS=1` if required by your pooler).
3. Run migrations with a privileged migration role:
   ```bash
   DATABASE_URL="postgresql://..." PG_CA_FILE=/path/to/ca.crt npm run db:migrate
   ```
4. Apply Row Level Security & retention functions:
   ```bash
   psql "$DATABASE_URL" -f drizzle/supabase_rls.sql
   ```
5. Verify database health:
   ```bash
   DATABASE_URL="postgresql://..." npm run db:health
   ```

## Security & Isolation Controls
- Every operational table carries `org_id`. Server queries filter explicitly by authenticated `user.org_id`.
- `db.withTenant(orgId, fn)` sets PostgreSQL `app.current_org_id` transaction-locally for RLS policy enforcement.
- Keep `SUPABASE_SERVICE_ROLE_KEY` and `DATABASE_URL` strictly server-side.
- Automated retention cleanup runs every 6 hours and can be triggered from **Administration → Health & Settings**.

## Backup & Recovery
- **PostgreSQL:** `pg_dump -Fc -n cn_private "$DATABASE_URL" > cybernexus_backup.dump`
- **Restore:** `pg_restore -d "$TARGET_DB" --clean --if-exists cybernexus_backup.dump`
- **Local PGlite/SQLite:** Stop the server cleanly before copying the entire `var/` directory.

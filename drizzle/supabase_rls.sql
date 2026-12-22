-- CyberNexus v3.0.0 — Supabase PostgreSQL Row Level Security (RLS) & Retention Guide
-- Apply with a privileged migration role AFTER running `npm run db:migrate` against PostgreSQL.
-- IMPORTANT: Keep `cn_private` OUT of Supabase PostgREST exposed schemas.
-- Only the backend Node.js service should connect using TLS + restricted runtime role.

SET search_path TO cn_private;

-- Revoke broad public privileges on schema
REVOKE ALL ON SCHEMA cn_private FROM PUBLIC;

-- Helper function returning the tenant ID set on the current transaction/session
CREATE OR REPLACE FUNCTION cn_private.current_org_id()
RETURNS text
LANGUAGE sql
STABLE
AS $$
  SELECT nullif(current_setting('app.current_org_id', true), '');
$$;

-- Enable Row Level Security on tenant-scoped operational tables
DO $$
DECLARE
  tbl text;
  tenant_tables text[] := ARRAY[
    'scans', 'incidents', 'incident_comments', 'audit', 'sources', 'delivery',
    'notifications', 'security_alerts', 'reports', 'api_usage', 'system_settings',
    'asset_inventory', 'watchlists', 'ai_conversations', 'invitations',
    'organization_memberships', 'evidence_chain', 'url_scans', 'email_scans',
    'file_scans', 'log_analysis', 'extension_analysis'
  ];
BEGIN
  FOREACH tbl IN ARRAY tenant_tables LOOP
    EXECUTE format('ALTER TABLE cn_private.%I ENABLE ROW LEVEL SECURITY;', tbl);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON cn_private.%I;', tbl);
    EXECUTE format(
      'CREATE POLICY tenant_isolation ON cn_private.%I
         USING (org_id = cn_private.current_org_id() OR cn_private.current_org_id() = ''__platform__'')
         WITH CHECK (org_id = cn_private.current_org_id() OR cn_private.current_org_id() = ''__platform__'');',
      tbl
    );
  END LOOP;
END $$;

-- Data retention procedure example (run via scheduled maintenance job / pg_cron)
-- Deletes expired sessions, expired reputation cache, and old notifications/api_usage
CREATE OR REPLACE FUNCTION cn_private.purge_expired_data(retention_days integer DEFAULT 90)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
  now_ms bigint := (extract(epoch from now()) * 1000)::bigint;
  cutoff_ms bigint := now_ms - (retention_days::bigint * 86400000);
BEGIN
  DELETE FROM cn_private.sessions WHERE expires <= now_ms;
  DELETE FROM cn_private.reputation_cache WHERE expires <= now_ms;
  DELETE FROM cn_private.password_resets WHERE expires <= now_ms OR used_at IS NOT NULL;
  DELETE FROM cn_private.email_verifications WHERE expires <= now_ms OR used_at IS NOT NULL;
  DELETE FROM cn_private.notifications WHERE read_at IS NOT NULL AND created < cutoff_ms;
  DELETE FROM cn_private.api_usage WHERE created < cutoff_ms;
END $$;

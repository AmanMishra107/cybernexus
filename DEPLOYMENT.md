# Deployment Guide — CyberNexus v3.0.0

## Recommended Production Topology

- **Frontend + Backend (Single Origin, simplest & most secure):** Docker container on **Railway**, **Render**, or a hardened VPS behind Caddy/Nginx TLS.
- **Alternative Split Deployment:** Frontend on **Vercel** (`vercel.json` rewrite) + Backend on **Render/Railway** + Database on **Supabase PostgreSQL**.
- **Database:** Supabase PostgreSQL (dedicated project/database) with TLS certificate validation (`PG_CA_FILE`) and Row Level Security (`drizzle/supabase_rls.sql`).
- **Email:** Resend API (`RESEND_API_KEY`) or SMTP (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`).
- **AI & Threat Intel:** Server-side environment variables only — never use `VITE_` prefixes for secrets.

## Option A: Docker Compose
```bash
cp .env.example .env
# Edit .env with your PUBLIC_ORIGIN, DATABASE_URL, SESSION_SECRET, ENCRYPTION_KEY
docker compose up --build -d
docker compose exec cybernexus node server/setup.js owner@example.org
```

## Option B: Render (`render.yaml`)
1. Push repository to GitHub (confirm `.env` and `var/` are ignored).
2. In Render, create a Blueprint pointing to `render.yaml`.
3. Provide `PUBLIC_ORIGIN` and `DATABASE_URL` in Render's secret environment panel.
4. Once deployed, open Shell and run: `node server/setup.js owner@example.org`.

## Option C: Vercel Frontend + Managed Backend
1. Update the backend hostname in `vercel.json`.
2. Deploy the frontend on Vercel (`npm run build`, output `dist`).
3. Ensure `PUBLIC_ORIGIN` on the backend matches your exact Vercel HTTPS origin.

## Reverse Proxy Requirements
- Terminate TLS (HTTPS) and forward exact `Host` and `Origin` headers.
- Disable proxy buffering on `/api/events` (SSE stream).
- Disable caching on `/api/*`.
- Suppress query strings from access logs for `/api/google/return`.

## Backup & Rollback
1. Before every deployment/migration, snapshot your PostgreSQL database (`pg_dump -Fc -n cn_private`) and save the previous container image tag.
2. Verify restore into an isolated staging database before running production migrations.
3. If a migration fails, stop the new container, restore the snapshot, and redeploy the previous image tag.

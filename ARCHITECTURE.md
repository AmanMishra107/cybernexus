# System Architecture — CyberNexus v3.0.0

## High-Level Component Architecture

```mermaid
flowchart TB
  Browser["Browser (React 19 + Vite + Tailwind v4)"]
  LocalAnalyzers["Static In-Browser Analyzers + RF JSON Model"]
  NodeSrv["Node.js HTTP Server (server/start.js)"]
  Auth["Auth Engine (identity.js + totp.js + permissions.js)"]
  Core["Tenant-Scoped API Router (core.js)"]
  SSE["Real-Time SSE Hub (realtime.js)"]
  DB["Store Adapter (store.js): Supabase PG / PGlite / SQLite"]
  Mail["Alert Delivery (mail.js): SMTP / Resend"]
  Rep["Reputation Client (reputation.js)"]
  Intel["Threat Intel Engine (intel.js)"]
  Collector["Python Collector (collector/watch.py)"]

  Browser <--> LocalAnalyzers
  Browser -->|"HTTPS + HttpOnly Cookie + X-CyberNexus"| NodeSrv
  Browser <-->|"GET /api/events (SSE)"| SSE
  Collector -->|"Bearer Token /api/ingest"| NodeSrv
  NodeSrv --> Auth
  NodeSrv --> Core
  Core --> DB
  Core --> SSE
  Core --> Mail
  Core --> Rep
  Core --> Intel
```

## Authentication & MFA Sequence

```mermaid
sequenceDiagram
  actor User
  participant UI as React Gate
  participant API as server/identity.js
  participant DB as Database

  User->>UI: Submit email + password
  UI->>API: POST /api/login (X-CyberNexus: 1)
  API->>DB: Verify scrypt hash & lockout state
  alt MFA Enabled
    API-->>UI: 200 { mfaRequired: true }
    User->>UI: Enter 6-digit TOTP or recovery code
    UI->>API: POST /api/login (+ totp)
    API->>DB: Verify TOTP / consume recovery code
  end
  API->>DB: Insert session + login_history + audit
  API-->>UI: 200 + Set-Cookie (HttpOnly session + csrf)
```

## Design Principles
- **Defensive by default:** All analyzers operate on inert text/bytes; never visit URLs or execute uploaded code.
- **Zero browser secrets:** All API keys, DB credentials, and service-role keys stay strictly on the server.
- **Honest telemetry:** Demo data is strictly isolated in the Demo workspace; production views show real database records only.
- **Graceful fallback:** Embedded PGlite/SQLite for local dev; offline TF-IDF assistant when Gemini is unconfigured; polling fallback when SSE disconnects.

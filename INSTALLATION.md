# Installation Guide — CyberNexus v3.0.0

## Prerequisites
- **Node.js** `>= 20.0.0` (Node 22 LTS or 24 LTS recommended for native `node:sqlite`; Node 20 automatically uses embedded persistent PGlite PostgreSQL!)
- **npm** `>= 10`
- **Python 3.10+** *(optional — only needed for `collector/watch.py` and `scripts/train.py`)*
- **Docker** *(optional — for containerized deployment)*

## 1. Install Dependencies
```bash
npm install
```

## 2. Configure Environment (Optional for Local Dev)
Copy the template and generate local secrets if needed:
```bash
cp .env.example .env
node -e "console.log('SESSION_SECRET=' + require('crypto').randomBytes(32).toString('hex'))"
node -e "console.log('ENCRYPTION_KEY=' + require('crypto').randomBytes(32).toString('hex'))"
```
Leaving `DATABASE_URL` blank automatically stores data locally inside `var/pglite/` (Node 20) or `var/nexus.sqlite` (Node 22+/24).

## 3. Initialize Database & Owner Account
```bash
npm run setup -- owner@example.org
```
Save the printed **one-time activation code** (valid 24 hours).

If your unclaimed owner invitation expires:
```bash
npm run setup -- --renew
```

## 4. Build & Start
```bash
npm run build
npm start
```
Open `http://127.0.0.1:8000/`, click **Activate invitation**, enter your email, activation code, and a strong password (14–160 characters).

## 5. Development Mode (Hot Reload)
```bash
npm run dev
```
This launches both the API server on `:8000` and the Vite frontend on `:5173` (proxying `/api` automatically).

## 6. Windows Quick Start
Double-click `Start-Windows.bat` in the project root.

## 7. Verify Installation
```bash
npm test
npm run db:health
```

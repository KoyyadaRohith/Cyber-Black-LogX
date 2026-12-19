# Cyber Black LogX — Render Backend & Vercel Frontend Deployment Guide

This guide documents the production deployment configuration for **Cyber Black LogX** using:
- **Backend:** Flask 3 REST API on **Render** (Gunicorn WSGI + Persistent Disk)
- **Frontend:** React 18 + Vite 6 SPA on **Vercel**
- **Database & Auth:** **Supabase** PostgreSQL + Auth (JWKS)

> **Important:** Do not deploy until all prerequisites (Supabase migrations, ML model provisioning, Persistent Disk, and environment variables) are configured.

---

## 1. Render Account & Repository Connection

1. Sign in to [Render](https://render.com/) and connect your GitHub account.
2. Select **New + → Web Service** (or **New + → Blueprint** to use `render.yaml` at the repository root).
3. Connect repository: `https://github.com/KoyyadaRohith/Cyber-Black-LogX.git`
4. Branch: `main`
5. **Root Directory:** `.` (repository root — **required** so both `backend/` and `ml/` are available at runtime).

---

## 2. Build & Start Commands

- **Runtime:** Python 3 (`PYTHON_VERSION=3.11.9`)
- **Build Command:**
  ```bash
  pip install -r backend/requirements.txt
  ```
- **Start Command** (matches root `Procfile`):
  ```bash
  gunicorn --chdir backend app:app --workers 2 --threads 4 --timeout 120 --bind 0.0.0.0:$PORT
  ```
- **Health Check Path:** `/api/health`
  - Returns HTTP `200` with `{"status": "ok", "service": "cyber-black-logx-backend", "phase": "...", "timestamp": "...", "supabase_configured": true}` (no secrets exposed).
  - After deploy, also verify `/api/health/db` (returns `200` when Supabase is reachable and migrated, or `503` if degraded/unmigrated).

---

## 3. Persistent Disk Configuration

Cyber Black LogX stores uploaded security logs (`LogAnalysisService`) and user avatars (`ProfileService`) on disk. Render's container filesystem is ephemeral, so you **must** attach a **Render Persistent Disk**:

- **Disk Name:** `cyber-black-logx-storage`
- **Mount Path:** `/var/data/cyber-black-logx`
- **Recommended Size:** `5 GB` (or larger depending on log retention)
- **Environment Variables:**
  - `UPLOAD_ROOT=/var/data/cyber-black-logx/uploads`
  - `AVATAR_UPLOAD_ROOT=/var/data/cyber-black-logx/uploads/avatars`
  *(Note: `ProfileService` automatically falls back to `$UPLOAD_ROOT/avatars` if `AVATAR_UPLOAD_ROOT` is omitted, so a single Persistent Disk safely supports both.)*

---

## 4. ML Model Provisioning (`ml/saved_models/production/`)

Production ML artifacts are **excluded from Git** in `.gitignore` (`ml/saved_models/**`). `ThreatDetectionEngine` (`backend/services/threat_detection/detector.py`) loads the following 11 required files (~5.16 MiB total) from `<repo_root>/ml/saved_models/production/` at startup:

- `registry.json`
- `feature_schema_v1.0.0.json`
- `auth_preprocessor_v1.0.0.joblib`
- `pu_bagging_random_forest_v1.0.0.joblib` & `pu_bagging_random_forest_v1.0.0_metadata.json`
- `isolation_forest_v1.0.0.joblib` & `isolation_forest_v1.0.0_metadata.json`
- `frequency_baseline_v1.0.0.joblib` & `frequency_baseline_v1.0.0_metadata.json`
- `pu_bagging_decision_tree_v1.0.0.joblib` & `pu_bagging_decision_tree_v1.0.0_metadata.json`

### Recommended Provisioning Strategy
1. **Persistent Disk + Pre-Start Symlink (Recommended):**
   Upload the `ml/saved_models/production/` files once to `/var/data/cyber-black-logx/models/production/` (via Render Shell / SCP / private bucket download), and prepend a symlink in the Start Command if needed:
   ```bash
   mkdir -p ml/saved_models && ln -sfn /var/data/cyber-black-logx/models/production ml/saved_models/production && gunicorn --chdir backend app:app --workers 2 --threads 4 --timeout 120 --bind 0.0.0.0:$PORT
   ```
2. **Alternative — Private Artifact Fetch in Build Command:**
   Download a tar/zip of `production/` from a private storage bucket during build using a secret token into `ml/saved_models/production/`.
3. Never commit the 14.45 GB `dataset/` directory or retrain models at startup.

---

## 5. Backend Environment Variables (Render)

| Variable | Mandatory | Secret | Source / Value |
|---|---|---|---|
| `FLASK_ENV` | Yes | No | `production` |
| `FLASK_DEBUG` | Yes | No | `false` |
| `FRONTEND_URL` | Yes | No | Your Vercel origin, e.g. `https://your-app.vercel.app` (comma-separated if multiple) |
| `SUPABASE_URL` | Yes | No | Supabase Project Settings → API → Project URL |
| `SUPABASE_PUBLISHABLE_KEY` | Yes | No | Supabase Project Settings → API → Publishable/Anon key |
| `SUPABASE_SECRET_KEY` | Yes | **Yes** | Supabase Project Settings → API → Service Role / Secret key (`SUPABASE_SERVICE_ROLE_KEY` also supported) |
| `TRUSTED_PROXY_COUNT` | Yes | No | `1` (matches Render's reverse proxy hop for `ProxyFix`) |
| `UPLOAD_ROOT` | Yes | No | `/var/data/cyber-black-logx/uploads` |
| `AVATAR_UPLOAD_ROOT` | No | No | `/var/data/cyber-black-logx/uploads/avatars` |
| `SUPABASE_TIMEOUT_SECONDS` | No | No | `15` |
| `MAX_CONTENT_LENGTH` | No | No | `110100480` (105 MB) |
| `VIRUSTOTAL_API_KEY` | No | **Yes** | VirusTotal API key (backend-only) |
| `ABUSEIPDB_API_KEY` | No | **Yes** | AbuseIPDB API key (backend-only) |
| `THREAT_INTEL_CACHE_TTL_HOURS` | No | No | `24` |
| `THREAT_INTEL_AUTO_ENRICH_LIMIT` | No | No | `5` |
| `THREAT_INTEL_REQUEST_TIMEOUT` | No | No | `10` |

> **Rate Limiting Note:** `SlidingWindowRateLimiter` is currently in-memory per Gunicorn worker. With `--workers 2`, each worker tracks its own window. If you require strict cluster-wide rate limiting, migrate the limiter to Redis.

---

## 6. Supabase Production Setup

1. Execute all **11** SQL migrations in `backend/database/migrations/` in exact order in the Supabase SQL Editor:
   1. `001_initial_schema.sql`
   2. `002_rls_policies.sql`
   3. `003_profiles_username_and_avatar.sql`
   4. `003_role_grants.sql`
   5. `004_log_analysis_phase09_2.sql`
   6. `005_recommendations_phase09_5.sql`
   7. `006_incident_management_phase09_6.sql`
   8. `007_reports_phase09_7.sql`
   9. `008_profile_phase09_8.sql`
   10. `009_threat_intelligence_phase.sql`
   11. `010_role_grants_phase09.sql`
2. In **Supabase → Authentication → URL Configuration**:
   - Set **Site URL** to `https://YOUR-VERCEL-DOMAIN`
   - Add `https://YOUR-VERCEL-DOMAIN/auth/callback` to **Redirect URLs**

---

## 7. Vercel Frontend Connection & CORS

In **Vercel → Project Settings → Environment Variables**:
- `VITE_SUPABASE_URL` = `https://your-project-id.supabase.co`
- `VITE_SUPABASE_PUBLISHABLE_KEY` = `your-supabase-publishable-key`
- `VITE_API_BASE_URL` = `https://YOUR-RENDER-BACKEND-URL/api`
  *(Include `/api` without a trailing slash; `frontend/src/services/api.js` appends paths like `/v1/auth/login` and `/health` directly to `VITE_API_BASE_URL`.)*

On **Render**, ensure `FRONTEND_URL` matches your exact Vercel origin (e.g. `https://cyber-black-logx.vercel.app`) so `Flask-Cors` and OAuth `redirect_to` validation allow requests.

---

## 8. Post-Deployment Verification Checklist

Run these manual checks after deploying Render + updating Vercel:
1. **Backend Health:** `GET https://YOUR-RENDER-BACKEND-URL/api/health` → `200 OK`, and `GET /api/health/db` → `200 OK` (`schema_ready: true`).
2. **Authentication:** Register/login with email & username + Google OAuth (`/auth/callback`).
3. **Dashboard:** Confirm KPIs, risk distribution, and timelines load without CORS or 500 errors.
4. **Log Upload & ML Detection:** Upload a small `.csv` log file, verify parsing and ML scores (`pu_bagging_random_forest`, `isolation_forest`, `frequency_baseline`).
5. **Risk Assessment & Recommendations:** Verify risk tiers and single/bulk recommendation status updates.
6. **Threat Intelligence:** Lookup a public IP (e.g., `8.8.8.8`) and verify caching/verdict.
7. **Incident Management:** Create an incident from an alert, transition status (`OPEN` → `INVESTIGATING`), add a note, and check activity history.
8. **Reports:** Generate `SECURITY_OVERVIEW`, preview JSON, and export PDF/CSV.
9. **Profile & Settings:** Update profile/avatar, change `table_page_size`, log out, and log back in to confirm persistence.

---

## 9. Troubleshooting

- **CORS Error on Vercel:** Verify `FRONTEND_URL` on Render has the exact `https://...` Vercel origin with no trailing slash, and `FLASK_ENV=production`.
- **ML Model `FileNotFoundError` at Startup:** Verify all 11 files are present in `ml/saved_models/production/` on Render (via Persistent Disk symlink or build fetch).
- **`42501` / `PGRST205` on `/api/health/db`:** Apply all 11 migrations (`001`–`010`), especially `003_role_grants.sql` and `010_role_grants_phase09.sql`.
- **`UPLOAD_ROOT` Permission or Ephemeral Loss:** Ensure the Render Persistent Disk is mounted at `/var/data/cyber-black-logx` and `UPLOAD_ROOT` points inside it.

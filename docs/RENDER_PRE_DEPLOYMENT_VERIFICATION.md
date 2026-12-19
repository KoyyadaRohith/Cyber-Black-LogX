# Cyber Black LogX — Render Pre-Deployment Verification

**Date:** 2026-12-19
**Target Platform:** Render (Free Plan, 512 MB RAM, ephemeral filesystem) + Vercel (React Frontend)
**Scope:** Strictly read-only inspection of source code, ML artifacts, storage paths, environment variables, and deployment configuration.

---

## 1. Production ML Models (`ml/saved_models/production/`)

### Required Files Verified
Total size on disk: **5,374,726 bytes (~5.13 MiB / ~5.37 MB)** across 11 files:
- `pu_bagging_random_forest_v1.0.0.joblib` (`3,247,347` bytes)
- `isolation_forest_v1.0.0.joblib` (`2,062,909` bytes)
- `pu_bagging_decision_tree_v1.0.0.joblib` (`41,219` bytes)
- `auth_preprocessor_v1.0.0.joblib` (`5,717` bytes)
- `frequency_baseline_v1.0.0.joblib` (`587` bytes)
- `feature_schema_v1.0.0.json` (`2,056` bytes)
- `registry.json` (`1,426` bytes)
- `frequency_baseline_v1.0.0_metadata.json` (`2,900` bytes)
- `isolation_forest_v1.0.0_metadata.json` (`2,978` bytes)
- `pu_bagging_decision_tree_v1.0.0_metadata.json` (`2,971` bytes)
- `pu_bagging_random_forest_v1.0.0_metadata.json` (`3,016` bytes)

### Loading Behavior & Failure Mode
- **Lazy Loading:** `create_app()` (`backend/app.py`) and `/api/health` (`backend/routes/health.py`) do **not** load ML models at startup. Models are lazy-loaded on first detection/upload request via `_get_ml_engines()` (`backend/services/alert_service.py`) → `ThreatDetectionEngine` (`backend/services/threat_detection/detector.py`) → `AuthSuspicionPredictor` (`ml/inference/auth_predictor.py`).
- **If Missing:** `AuthSuspicionPredictor.__init__` raises `FileNotFoundError(f"Model registry not found: {registry_path}")` (or missing `.joblib`/metadata), causing `POST /api/v1/logs/upload`, `POST /api/v1/analysis`, `POST /api/v1/threat-detection/run`, and `GET /api/v1/threat-detection/analysis` to fail with **HTTP 500**.
- **GitHub Status:** `.gitignore` lines 55–58 exclude `ml/saved_models/**` and `*.joblib` (as well as `dataset/processed/**` and `*.gz`).

### Safest Provisioning on Render (Without Committing to GitHub)
- Upload a compressed archive of `ml/saved_models/production/` (and optionally `dataset/processed/LANL/auth/auth_cleaned_sample.jsonl.gz` for Sample Logs) to a **private Supabase Storage bucket** (e.g., `deployment-artifacts`).
- Download and extract it into `ml/saved_models/production/` during the **Render Build Command** (using `SUPABASE_URL` + `SUPABASE_SECRET_KEY`) so the ~5.13 MiB models are baked into the container image with zero runtime startup delay.

---

## 2. File Storage & Ephemeral Filesystem Impact

| Data Type | Current Location | Persistent? | Affected Features on Render Free Plan |
|---|---|---|---|
| **Uploaded Logs** | `UPLOAD_ROOT` (default `backend/uploads/<user_id>/`) | Local disk (`LogAnalysisService._store_uploaded_file`) | `GET /api/v1/logs/jobs/<job_id>/download` returns `404` after redeploy or 15-min Free-plan sleep/restart. |
| **Profile Avatars** | `AVATAR_UPLOAD_ROOT` (default `backend/uploads/avatars/<user_id>/`) | Local disk (`ProfileService.upload_avatar`) | `GET /api/v1/profile/avatar/image` breaks after redeploy/restart. |
| **Generated Reports** | PostgreSQL `public.security_reports` (`report_content` JSONB) | **Supabase DB** | **Safe.** PDF and CSV exports are generated dynamically in memory (`io.BytesIO` / `io.StringIO`). |

- **Note on `render.yaml`:** `render.yaml` currently configures `plan: starter` and a `5 GB` `disk:` at `/var/data/cyber-black-logx`. Render **Free plan does not support Persistent Disks**.
- **Recommended Solution:** Migrate `LogAnalysisService` file storage and `ProfileService` avatar storage to **Supabase Storage** private buckets (`log-uploads`, `avatars`) before relying on persistent file downloads/avatars on Render Free.

---

## 3. Environment Variables Audit

### Required Production Variables (Backend on Render)
- `PYTHON_VERSION=3.11.9`
- `FLASK_ENV=production`
- `FLASK_DEBUG=false`
- `FRONTEND_URL=https://<your-vercel-app>.vercel.app` (exact Vercel origin; required for CORS because localhost origins are only added when `DEBUG` or `TESTING` is true in `backend/app.py:24-27`)
- `SUPABASE_URL`
- `SUPABASE_PUBLISHABLE_KEY` (or `SUPABASE_ANON_KEY`)
- `SUPABASE_SECRET_KEY` (or `SUPABASE_SERVICE_ROLE_KEY`)
- `VIRUSTOTAL_API_KEY`
- `ABUSEIPDB_API_KEY`
- `TRUSTED_PROXY_COUNT=1` (enables `ProxyFix` in `backend/app.py:40-48` behind Render's proxy)
- `SUPABASE_TIMEOUT_SECONDS=15`
- `MAX_CONTENT_LENGTH=110100480` (105 MB; consider lowering to `26214400` / 25 MB on Free plan 512 MB RAM)
- `THREAT_INTEL_CACHE_TTL_HOURS=24`
- `THREAT_INTEL_AUTO_ENRICH_LIMIT=5`
- `THREAT_INTEL_REQUEST_TIMEOUT=10`

### Unused / Local-Only Variables
- `BACKEND_URL`: Defined in `backend/config.py:30` and `.env.example`, not referenced by Flask runtime.
- `UPLOAD_ROOT` / `AVATAR_UPLOAD_ROOT`: Usable only with a paid Render Disk; ineffective across restarts on Render Free.

---

## 4. Render Free-Plan Compatibility (512 MB RAM)

- **Critical Risk — Gunicorn Worker Count:** `Procfile` and `render.yaml` currently specify `--workers 2 --threads 4`. Each worker loads its own Python, Flask, NumPy, Pandas, Scikit-Learn, ReportLab, and Joblib memory space. With 2 workers + ML inference/Pandas DataFrames, peak RSS can exceed **512 MB** and trigger OOM kills.
  - **Safe Adjustment:** Change start command to **`--workers 1 --threads 4 --timeout 120`** so a single worker shares the loaded `ThreatDetectionEngine` across 4 threads.
- **Large File Uploads:** Parsing a 100 MB CSV into Pandas/Python dicts in 512 MB RAM can cause OOM. Lowering `MAX_CONTENT_LENGTH` (or advising ≤ 15–25 MB logs on Free tier) avoids memory exhaustion.
- **Cold Starts & Timeouts:** Render Free spins down after 15 minutes of inactivity (30–60s wake-up on first request). Keep `THREAT_INTEL_AUTO_ENRICH_LIMIT=5` and `THREAT_INTEL_REQUEST_TIMEOUT=10` so automatic enrichment stays well within Gunicorn's 120s timeout.

---

## 5. Deployment Readiness & `/api/health`

- **Build Command:** `pip install -r backend/requirements.txt` (includes `gunicorn>=22.0.0`, `Flask>=3.0.0`, `scikit-learn>=1.5.0`, `pandas>=2.2.0`, `numpy>=1.26.0`, `joblib>=1.4.0`, `reportlab>=4.2.0`, `supabase>=2.10.0`).
- **Start Command:** Update from `--workers 2` to:
  `gunicorn --chdir backend app:app --workers 1 --threads 4 --timeout 120 --bind 0.0.0.0:$PORT`
- **Health Endpoint:** `GET /api/health` (`backend/routes/health.py`) returns `200 OK` without auth or ML model loading. `GET /api/health/db` verifies live Supabase connectivity.

---

## 6. Pre-Deployment Action Checklist

- [ ] **Provision ML Models:** Upload `ml/saved_models/production/` (and optionally `auth_cleaned_sample.jsonl.gz`) to a private Supabase Storage bucket and pull them during the Render Build Command.
- [ ] **Update `render.yaml` / `Procfile` for Free Plan:** Remove `plan: starter` and `disk:` block if deploying on Free plan, and set `--workers 1 --threads 4 --timeout 120`.
- [ ] **Configure Render Environment Variables:** Set `FRONTEND_URL` (exact Vercel URL), `FLASK_ENV=production`, `FLASK_DEBUG=false`, `TRUSTED_PROXY_COUNT=1`, Supabase keys, and VirusTotal/AbuseIPDB keys.
- [ ] **Supabase Auth Redirects:** Add your Vercel production URL (`https://<your-vercel-app>.vercel.app/auth/callback` and `/reset-password`) to Supabase **Authentication → URL Configuration → Redirect URLs**.
- [ ] **External File Storage (Recommended):** Switch uploaded logs and avatars to Supabase Storage buckets if persistence across Free-plan restarts is required.
- [ ] **Vercel Frontend Env:** Verify `VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY`/`VITE_SUPABASE_PUBLISHABLE_KEY`, and `VITE_API_BASE_URL=https://<your-render-service>.onrender.com/api` are set in Vercel.

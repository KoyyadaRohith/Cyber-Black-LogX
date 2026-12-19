# Cyber Black LogX — Vercel Phase C: Entrypoint & Configuration Report

**Date:** 2026-12-19
**Scope:** Configure Cyber Black LogX as a unified single-project Vercel deployment (React + Vite frontend + Flask 3 Python Serverless Function) while preserving local development, Render configuration, Phase B Supabase Storage, and all 10 modules.

---

## 1. Files Created & Modified

- **`api/index.py` (Created):** Vercel Python Function WSGI entrypoint adding both repository root (`ROOT_DIR`) and `backend/` (`BACKEND_DIR`) to `sys.path`, importing `create_app` from `backend/app.py`, and exposing `app = create_app()`.
- **`requirements.txt` (Created at repo root):** Production-only Python dependencies (`Flask`, `Flask-Cors`, `python-dotenv`, `supabase`, `httpx`, `PyJWT[crypto]`, `reportlab`, `scikit-learn`, `pandas`, `numpy`, `joblib`), excluding `pytest`, `gunicorn`, and `waitress` (`backend/requirements.txt` preserved untouched for Render & local dev).
- **`vercel.json` (Created):**
  - `buildCommand`: `cd frontend && npm install && npm run build`
  - `outputDirectory`: `frontend/dist`
  - `functions["api/index.py"].includeFiles`: `"{backend/**,ml/**}"`
  - `rewrites`: `/api/(.*)` → `/api/index.py`, `/(.*)` → `/index.html` (preserving SPA client-side routing).
- **`.vercelignore` (Created):** Excludes `dataset/` (`14.45 GB`), `.venv/`, `backend/.venv/`, `node_modules/`, `backend/uploads/`, `backend/logs/`, `tests/`, `backend/tests/`, `docs/`, `reports/`, `scripts/`, `ml/saved_models/archive/`, `ml/saved_models/experiments/`, `ml/training/`, `.env*`, and `.git/`.
- **`frontend/src/services/api.js` (Modified):** Updated `API_BASE_URL` default from `'http://localhost:5000/api'` to same-origin `'/api'`, preserving `VITE_API_BASE_URL` override and local Vite `/api` proxy.

---

## 2. Vercel Routing & Bundle Architecture

- **Frontend Requests:** All non-`/api/*` paths serve `frontend/dist/index.html` for React Router SPA navigation.
- **API Requests:** All `/api/*` requests route to `api/index.py`, preserving every Flask blueprint (`health_bp`, `info_bp`, `datasets_bp`, `ti_bp`, `v1_bp`).
- **Bundle Size Assessment:** Based on Phase A Linux `manylinux2014_x86_64` wheel measurement (`406.70 MB` deps + `0.52 MB` `backend/` + `10.37 MB` `ml/` & 11 production model files = **`~417.59 MB`**), the package stays under Vercel's **500 MB** standard Python Function uncompressed limit.

---

## 3. Required Vercel Environment Variables

### Server-Side Only (Never Expose to Frontend)
- `FLASK_ENV=production`
- `FLASK_DEBUG=false`
- `TRUSTED_PROXY_COUNT=1`
- `STORAGE_BACKEND=supabase`
- `FRONTEND_URL=https://<your-vercel-domain>.vercel.app`
- `SUPABASE_URL`
- `SUPABASE_PUBLISHABLE_KEY`
- `SUPABASE_SECRET_KEY`
- `VIRUSTOTAL_API_KEY`
- `ABUSEIPDB_API_KEY`
- `THREAT_INTEL_CACHE_TTL_HOURS=24`
- `THREAT_INTEL_AUTO_ENRICH_LIMIT=5`
- `THREAT_INTEL_REQUEST_TIMEOUT=10`
- `SUPABASE_TIMEOUT_SECONDS=15`

### Frontend (`VITE_*`)
- `VITE_SUPABASE_URL`
- `VITE_SUPABASE_PUBLISHABLE_KEY`
- (`VITE_API_BASE_URL` is optional; defaults to same-origin `/api`.)

---

## 4. Verification & Test Results

- **Python Entrypoint (`api/index.py`) & Smoke Tests:**
  - `GET /api/health` → `200 ok`
  - `GET /api/info` → `200`
  - `GET /api/v1/dashboard/summary` (unauthenticated) → `401` (`@require_auth` enforced)
  - `ThreatDetectionEngine` cold-load + inference → `ML_INFERENCE_OK: 1 SUSPICIOUS`
- **Backend `pytest -q`:** `106 passed, 1 skipped in 153.08s` (`test_live_supabase_auth_api_and_rls_isolation` skipped; includes Phase B storage regression suite).
- **Frontend `npm run build`:** Passed (`✓ built in 1m 25s`, `2166 modules transformed`).

---

## 5. Remaining Manual Configuration & Blockers

1. **ML Model Artifacts on GitHub:** `.gitignore` lines 55–58 currently ignore `ml/saved_models/**` and `*.joblib`. If Vercel builds directly from GitHub, either:
   - Allow `ml/saved_models/production/**` in `.gitignore` (`!ml/saved_models/production/**`) so Vercel includes the `5.13 MiB` production models, **or**
   - Fetch the `ml/saved_models/production/` bundle from a private Supabase Storage bucket during `buildCommand`.
2. **Supabase Auth Redirect URLs:** Add `https://<your-vercel-domain>.vercel.app/auth/callback` and `/reset-password` to Supabase **Authentication → URL Configuration → Redirect URLs**.
3. **Storage RLS Migration:** Execute `backend/database/migrations/011_supabase_storage_buckets.sql` in Supabase SQL Editor if not yet applied.
4. **Live Vercel Preview Deployment:** Not deployed yet per strict restrictions; run `vercel` / preview deploy once environment variables and model provisioning are configured.

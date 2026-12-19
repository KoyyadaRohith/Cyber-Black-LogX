# Cyber Black LogX — Phase D: Vercel Deployment Preparation

**Date:** 2026-12-19
**Scope:** Pre-deployment readiness verification for the first Vercel preview deployment (single Vercel project: React + Vite frontend + Flask Python Serverless Function).
**Deployment Executed:** No (preparation and verification only, per Phase D instructions).

---

## 1. Readiness Decision

**Decision: `GO` (Ready for First Vercel Preview Deployment)**

All code, packaging, `.gitignore` / `.vercelignore` rules, Supabase Storage buckets & RLS policies, authentication redirect targets, production dependencies, backend tests, and frontend production builds are verified. The only remaining actions are **manual configuration** in the Vercel Dashboard (environment variables) and Supabase Dashboard (Auth redirect URLs for the assigned Vercel preview/production domain).

---

## 2. Production ML Model Packaging

### 2.1 `.gitignore` & `.vercelignore` Verification
- Updated root `.gitignore` to add targeted exceptions for the 11 production ML artifacts under `ml/saved_models/production/` while keeping `ml/saved_models/**`, `*.pkl`, `*.joblib`, `*.h5`, `*.onnx`, `dataset/`, `.venv/`, and `uploads/` excluded.
- Verified with `git check-ignore -v`:
  - **Included (unignored)** — all 11 files in `ml/saved_models/production/` (`5,374,726 bytes` / `~5.13 MiB`):
    1. `auth_preprocessor_v1.0.0.joblib` (`5,717` bytes)
    2. `feature_schema_v1.0.0.json` (`2,056` bytes)
    3. `frequency_baseline_v1.0.0.joblib` (`587` bytes)
    4. `frequency_baseline_v1.0.0_metadata.json` (`2,900` bytes)
    5. `isolation_forest_v1.0.0.joblib` (`2,062,909` bytes)
    6. `isolation_forest_v1.0.0_metadata.json` (`2,978` bytes)
    7. `pu_bagging_decision_tree_v1.0.0.joblib` (`41,219` bytes)
    8. `pu_bagging_decision_tree_v1.0.0_metadata.json` (`2,971` bytes)
    9. `pu_bagging_random_forest_v1.0.0.joblib` (`3,247,347` bytes)
    10. `pu_bagging_random_forest_v1.0.0_metadata.json` (`3,016` bytes)
    11. `registry.json` (`1,426` bytes)
  - **Excluded (ignored)** — `ml/saved_models/archive/`, `ml/saved_models/experiments/`, `dataset/raw/`, and `dataset/processed/`.
- `.vercelignore` also excludes `dataset/`, `.venv/`, `backend/.venv/`, `node_modules/`, `frontend/node_modules/`, `backend/uploads/`, `backend/logs/`, `tests/`, `backend/tests/`, `docs/`, `reports/`, `scripts/`, `ml/saved_models/archive/`, `ml/saved_models/experiments/`, `ml/training/`, `.env*`, and `.git/`.
- `vercel.json` configures `functions["api/index.py"].includeFiles` as `"{backend/**,ml/**}"`.

### 2.2 Bundle Size
- Phase A Linux (`manylinux2014_x86_64`, Python 3.11) verification measured `406.70 MB` runtime dependencies + `0.52 MB` `backend/` + `10.37 MB` `ml/` & production models = **`~417.59 MB`**, which is within Vercel's `500 MB` uncompressed Python Function limit.

---

## 3. Supabase Storage Verification (`011_supabase_storage_buckets.sql`)

Live verification was executed against the configured Supabase project using temporary test users (deleted immediately after the test):

- **Buckets present and private:**
  - `log-uploads`: `public = False`
  - `avatars`: `public = False`
- **Live RLS enforcement:**
  - Authenticated direct upload by User A to own path (`<user_a_id>/...`): **HTTP 200**
  - Cross-user read attempt by User B on User A's object: **HTTP 400** (blocked by RLS)
- **Status:** Migration `011_supabase_storage_buckets.sql` is **already applied** on the live Supabase project. Do **not** re-run it blindly.

---

## 4. Vercel Environment Variable Checklist

Configure these in **Vercel Project Settings -> Environment Variables** before deploying. Never expose server-side secrets with a `VITE_` prefix.

### A. Server-Side Secrets & Backend Configuration (Private)
| Variable | Required | Source / Notes |
| --- | --- | --- |
| `SUPABASE_URL` | Yes | `backend/config.py` — Supabase project URL |
| `SUPABASE_SECRET_KEY` | Yes | `backend/config.py` — Supabase secret / service-role key (server-side only; `SUPABASE_SERVICE_ROLE_KEY` is also accepted as fallback) |
| `VIRUSTOTAL_API_KEY` | Yes (for VT enrichment) | `backend/config.py` — VirusTotal v3 API key |
| `ABUSEIPDB_API_KEY` | Yes (for AbuseIPDB enrichment) | `backend/config.py` — AbuseIPDB v2 API key |
| `FLASK_ENV` | Yes | `backend/config.py` & `backend/services/storage_service.py` — set to `production` |
| `STORAGE_BACKEND` | Recommended | `backend/services/storage_service.py` — set to `supabase` (auto-selected when `FLASK_ENV=production`) |
| `FRONTEND_URL` | Recommended | `backend/app.py` / `backend/config.py` — set to your Vercel origin (e.g. `https://<project>.vercel.app`) for explicit CORS allowlisting |
| `TRUSTED_PROXY_COUNT` | Optional | `backend/app.py` — set to `1` behind Vercel's reverse proxy |
| `THREAT_INTEL_CACHE_TTL_HOURS` | Optional | `backend/config.py` — cache TTL for threat intelligence lookups |
| `THREAT_INTEL_AUTO_ENRICH_LIMIT` | Optional | `backend/config.py` — max IPs auto-enriched per job |
| `THREAT_INTEL_REQUEST_TIMEOUT` | Optional | `backend/config.py` — provider HTTP timeout in seconds |

### B. Frontend Variables (`VITE_*` — Publicly Bundled)
| Variable | Required | Source / Notes |
| --- | --- | --- |
| `VITE_SUPABASE_URL` | Yes | `frontend/src/services/supabase.js` — Supabase project URL |
| `VITE_SUPABASE_PUBLISHABLE_KEY` | Yes | `frontend/src/services/supabase.js` — Supabase publishable/anon key (`VITE_SUPABASE_ANON_KEY` is also accepted as fallback) |
| `VITE_API_BASE_URL` | Optional | `frontend/src/services/api.js` — defaults to `'/api'` for same-origin Vercel routing; omit or set to `'/api'` |

---

## 5. Supabase Authentication Redirect URLs

Confirmed from `frontend/src/context/AuthContext.jsx`:
- Email signup confirmation (`emailRedirectTo`): `${window.location.origin}/login`
- Google OAuth callback (`redirectTo`): `${window.location.origin}/auth/callback`
- Password recovery (`redirectTo`): `${window.location.origin}/reset-password`

### Required Manual Configuration in Supabase Dashboard
Under **Authentication -> URL Configuration**:
1. **Site URL:** `https://<your-vercel-domain>`
2. **Redirect URLs (add all):**
   - `https://<your-vercel-domain>/auth/callback`
   - `https://<your-vercel-domain>/reset-password`
   - `https://<your-vercel-domain>/login`
   - `https://*-<your-vercel-team-or-slug>.vercel.app/**` (or exact preview URLs for Vercel preview deployments)
   - Keep `http://localhost:5173/**` if continuing local development.

---

## 6. Final Deployment Readiness Verification

| Check | Status | Evidence |
| --- | --- | --- |
| Vercel routing (`vercel.json`) | PASS | `/api/(.*)` -> `/api/index.py`, `/(.*)` -> `/index.html`, `outputDirectory: "frontend/dist"` |
| Python entrypoint (`api/index.py`) | PASS | Adds `ROOT_DIR` and `BACKEND_DIR` to `sys.path`, exposes `app = create_app()` |
| ML artifact availability (`.gitignore` + `.vercelignore`) | PASS | All 11 production artifacts unignored (`git check-ignore -v`); archive/experiments/datasets excluded |
| Supabase Storage (`log-uploads`, `avatars`) | PASS | Both buckets private (`False`); live upload `200` and cross-user read blocked `400` |
| Authentication redirect configuration | PASS | `/auth/callback`, `/reset-password`, `/login` verified in `AuthContext.jsx` |
| Frontend API configuration (`api.js`) | PASS | `VITE_API_BASE_URL \|\| '/api'` |
| Production dependency list (`requirements.txt`) | PASS | Runtime + ML deps included; dev-only packages (`pytest`, `gunicorn`, `waitress`) excluded |
| Bundle size | PASS | `~417.59 MB` (`< 500 MB` Vercel Python Function uncompressed limit) |
| Backend test suite (`pytest -q`) | PASS | `106 passed, 1 skipped in 77.43s` |
| Frontend production build (`npm run build`) | PASS | `✓ 2166 modules transformed`, `✓ built in 20.23s` |

---

## 7. Next Manual Actions (When Ready to Deploy)

1. Commit and push the repository changes (including `.gitignore` exceptions for the 11 production ML artifacts, `api/index.py`, `requirements.txt`, `vercel.json`, `.vercelignore`, and `docs/VERCEL_PHASE_D_DEPLOYMENT_PREPARATION.md`).
2. Import/connect the repository in Vercel as a single project (leave Root Directory as repository root).
3. Add the Server-Side and `VITE_*` Environment Variables from Section 4 in Vercel Project Settings.
4. Trigger a Vercel Preview Deployment and copy the assigned preview URL.
5. Add the preview URL redirect paths from Section 5 to **Supabase Auth -> URL Configuration**, then verify login, Google OAuth, log upload (`log-uploads`), ML detection, and avatar upload (`avatars`) end-to-end.

# Cyber Black LogX — Complete Vercel Migration Assessment

**Date:** 2026-12-19
**Target Architecture:** Single Vercel Project (React 18 + Vite 6 Frontend + Flask 3 via Vercel Python Function) + Supabase (PostgreSQL, Auth, Storage)
**Scope:** Strictly read-only inspection and migration planning. No application code or configuration was modified.

---

## 1. Phase 1 — Complete Existing Project Inventory

- **Frontend (`frontend/`):** React 18 + Vite 6 (`frontend/vite.config.js`), Axios client (`frontend/src/services/api.js`) with `VITE_API_BASE_URL || (DEV ? '/api' : 'http://localhost:5000/api')`, Supabase JS client (`frontend/src/services/supabase.js`), and 10 routed modules (`AppRoutes.jsx`).
- **Backend (`backend/`):** Flask 3 application factory (`backend/app.py`) registering:
  - `health_bp` (`/api/health`, `/api/health/db`)
  - `info_bp` (`/api/info`)
  - `datasets_bp` (`/api/datasets/status`, `/inventory`, `/reports`, `/inspect`)
  - `ti_bp` (`/api/v1/threat-intelligence/*`)
  - `v1_bp` (`/api/v1/auth/*`, `/profile/*`, `/dashboard/*`, `/analysis/*`, `/logs/*`, `/threat-detection/*`, `/risk-assessment/*`, `/alerts/*`, `/recommendations/*`, `/incidents/*`, `/reports/*`, `/settings/*`, `/audit-logs`)
- **ML Inference & Artifacts (`ml/saved_models/production/`):**
  - 11 files totaling **5,374,726 bytes (~5.13 MiB)**: `pu_bagging_random_forest_v1.0.0.joblib`, `isolation_forest_v1.0.0.joblib`, `pu_bagging_decision_tree_v1.0.0.joblib`, `auth_preprocessor_v1.0.0.joblib`, `frequency_baseline_v1.0.0.joblib`, `feature_schema_v1.0.0.json`, `registry.json`, and 4 metadata JSON files.
  - Lazy-loaded via `_get_ml_engines()` (`backend/services/alert_service.py`) → `ThreatDetectionEngine` (`backend/services/threat_detection/detector.py`) → `AuthSuspicionPredictor` (`ml/inference/auth_predictor.py`).
- **Local File Storage:**
  - Uploaded logs: `UPLOAD_ROOT` (defaults to `backend/uploads/<user_id>/`) in `LogAnalysisService`.
  - Avatars: `AVATAR_UPLOAD_ROOT` (defaults to `backend/uploads/avatars/<user_id>/`) in `ProfileService`.
  - Reports: Stored as JSONB in `public.security_reports`; PDF/CSV generated in memory (`io.BytesIO` / `io.StringIO`).
- **Process-Local State:**
  - `SlidingWindowRateLimiter` (`backend/services/auth_service.py`) — in-memory `defaultdict(deque)` per process.
  - `_detector`, `_assessor`, `_recommender` (`backend/services/alert_service.py`) — module-level singletons.
  - `IntelligenceCacheService` (`backend/services/threat_intelligence/intelligence_cache_service.py`) — in-flight `threading.Event` map (plus DB-backed cache in `threat_intelligence_lookups`).
- **GitHub / Dataset Exclusions (`.gitignore`):**
  - `.gitignore` excludes `dataset/raw/**`, `dataset/processed/**`, `dataset/training/**` (preventing the 14.45 GB dataset from entering Git), `ml/saved_models/**`, `*.joblib`, `.env`, `node_modules/`, `.venv/`.
  - Neither `vercel.json` nor `.vercelignore` exists yet.

---

## 2. Phase 2 — Vercel Compatibility Assessment

1. **Exposing Flask via Vercel Python Function:** Wrap `backend/app.py` (`app = create_app()`) in a WSGI entrypoint `api/index.py` (with `sys.path` adding `backend/` and project root so `routes`, `services`, `database`, and `ml` resolve cleanly).
2. **Routing `/api/...` & Frontend SPA:** Configure `vercel.json` rewrites so `/api/(.*)` routes to `/api/index.py` and all non-API routes fall back to `/index.html` (`frontend/dist`), while setting `frontend/src/services/api.js` production fallback from `'http://localhost:5000/api'` to `'/api'`.
3. **Python Dependency Bundle Size (CRITICAL RISK):**
   - Measured in `backend/.venv/Lib/site-packages`: **404.98 MB total** (~**374 MB runtime** excluding `pip`/`setuptools`/`_pytest`/`pygments`):
     - `scipy` + `scipy.libs`: **132.16 MB**
     - `pandas`: **72.04 MB**
     - `numpy` + `numpy.libs`: **53.10 MB**
     - `scikit-learn`: **42.11 MB**
     - `PIL` (Pillow): **15.53 MB**
     - `cryptography`: **10.50 MB**
     - `reportlab`: **8.44 MB**
   - **Vercel Hard Limit:** Vercel Serverless Functions enforce a **250 MB unzipped bundle limit** (AWS Lambda limit). Installing `backend/requirements.txt` as-is **will exceed 250 MB**!
   - **Required Adaptation:** Measure Linux `manylinux` wheel sizes in a clean build; remove `pytest` from production `requirements.txt`; evaluate replacing `pandas` in `ml/preprocessing/auth_feature_engineering.py` & `auth_predictor.py` with NumPy/pure-Python dicts (saving ~72 MB), and check if `scipy` + `numpy` + `scikit-learn` + `reportlab` + `supabase` fit under 250 MB on Linux. If Linux wheels still exceed 250 MB, the ML inference component cannot fit in a single Vercel Python Function without externalizing ML inference or using a container host.
4. **ML Model Packaging:** The `5.13 MiB` `ml/saved_models/production/` artifacts are small enough to bundle (or fetch into `/tmp/models` from private Supabase Storage on cold start if kept out of Git).
5. **Request Payload Limit (CRITICAL RISK):** Vercel Functions enforce a **4.5 MB** HTTP request body limit, whereas `LogAnalysisService` supports **100 MB** uploads.
   - **Adaptation:** For files > 4 MB (or all uploads), request a signed **Supabase Storage** upload URL from the backend, upload directly from the browser to Supabase Storage, and send `{ storage_path, filename, mime_type }` to `/api/v1/logs/upload`.
6. **Persistent File Storage:** Vercel's filesystem is read-only/ephemeral (`/tmp` only, wiped across invocations). Uploaded logs (`LogAnalysisService`) and avatars (`ProfileService`) **must** be migrated to private **Supabase Storage** buckets (`log-uploads`, `avatars`).
7. **Background Ops, Caching, Rate Limiting:**
   - `IntelligenceCacheService` DB cache (`threat_intelligence_lookups`) already persists across serverless invocations; in-memory `threading.Event` deduplication degrades gracefully to per-invocation.
   - `SlidingWindowRateLimiter` becomes per-container; supplement with Supabase-backed or Vercel/Upstash rate limiting if strict global rate limiting is required.
8. **Auth Callbacks & CORS:** Same-origin Vercel deployment eliminates cross-origin issues; set `FRONTEND_URL` to the Vercel URL (`https://<project>.vercel.app`), set `TRUSTED_PROXY_COUNT=1`, and whitelist `https://<project>.vercel.app/auth/callback` in Supabase Auth.
9. **Excluding 14.45 GB Dataset:** Add a root `.vercelignore` explicitly excluding `dataset/raw/`, `dataset/training/`, `dataset/processed/` (except `auth_cleaned_sample.jsonl.gz` if bundled for Sample Logs), `backend/.venv/`, `backend/uploads/`, `reports/`, and `docs/`.

---

## 3. Phase 3 — Route-by-Route Compatibility & Risk Matrix

| Route Group / Blueprint | Current Status | Vercel Compatibility | Required Adaptation |
|---|---|---|---|
| `GET /api/health`, `/api/health/db`, `/api/info` | Stateless | **Unchanged** | None |
| `POST /api/v1/auth/*` (`/login`, `/register`, `/me`) | In-memory rate limiter | **Minor Adaptation** | Rate limiter becomes per-instance |
| `GET/PUT/DELETE /api/v1/profile`, `/preferences`, `/account`, `/activity` | Supabase DB | **Unchanged** | None |
| `POST/DELETE/GET /api/v1/profile/avatar*` | Local `AVATAR_UPLOAD_ROOT` | **Requires Adaptation** | Store & stream avatars via private **Supabase Storage** bucket |
| `GET /api/v1/dashboard/*` | Supabase DB | **Unchanged** | None |
| `POST /api/v1/logs/upload` | Local disk + 105 MB body + ML | **Requires Adaptation** | Migrate file storage to **Supabase Storage**; support signed-URL upload for > 4.5 MB files; keep execution within Vercel timeout (60s Pro / 10s Hobby) |
| `GET /api/v1/logs/sample` | Reads `dataset/processed/LANL/auth/auth_cleaned_sample.jsonl.gz` | **Minor Adaptation** | Include sample file via `.vercelignore` exception or Supabase Storage |
| `GET /api/v1/logs/jobs/<id>/download` | Local `UPLOAD_ROOT` | **Requires Adaptation** | Stream from **Supabase Storage** |
| `POST/GET /api/v1/threat-detection/*`, `/analysis` | Loads `ml/saved_models/production/` | **Bundle-Size Dependent** | Must fit Python deps < 250 MB unzipped + load models within timeout |
| `GET/POST /api/v1/threat-intelligence/*` | External VT/AbuseIPDB + DB cache | **Unchanged** (timeout risk) | Keep `THREAT_INTEL_AUTO_ENRICH_LIMIT` small (≤ 5) to stay under function timeout |
| `GET /api/v1/risk-assessment/*` | Supabase DB | **Unchanged** | None |
| `GET/POST/PATCH /api/v1/recommendations*` | Supabase DB | **Unchanged** | None |
| `GET/POST/PATCH /api/v1/incidents*` | Supabase DB | **Unchanged** | None |
| `GET/POST/DELETE /api/v1/reports*` (`/export/pdf`, `/export/csv`) | In-memory ReportLab/CSV + DB | **Unchanged** | None (verify ReportLab fits in 250 MB bundle) |
| `GET/POST /api/v1/alerts*` (incl. `/bulk-action`) | Supabase DB | **Unchanged** | None |
| `GET/PATCH/POST /api/v1/settings*` | Supabase DB | **Unchanged** | None |
| `GET/POST /api/datasets/*` | Reads local `dataset/` reports | **Limitation on Vercel** | Local 14.45 GB dataset inspection is dev-only; return graceful unavailable notice on Vercel |

---

## 4. Phase 4 — Staged Migration Implementation Plan

### Proposed Vercel Project Structure
- `api/index.py` — Vercel Python Function WSGI entrypoint importing `app` from `backend/app.py`.
- `api/requirements.txt` — Production-only Python dependencies (excluding `pytest`, `waitress`, `gunicorn`).
- `vercel.json` — Build command (`cd frontend && npm install && npm run build`), `outputDirectory: frontend/dist`, rewrites (`/api/(.*)` → `/api/index.py`, `/(.*)` → `/index.html`), and `functions` config (`maxDuration: 60` on Pro, `10` on Hobby).
- `.vercelignore` — Excludes `dataset/`, `backend/.venv/`, `backend/uploads/`, `reports/`, `docs/`, tests.

### Implementation Phases
1. **Phase A — Bundle Size Verification (Go/No-Go Gate):** Test Linux wheel size of `api/requirements.txt` (with `pytest`/`gunicorn`/`waitress` removed and evaluating `pandas` removal from inference) to confirm unzipped size < **250 MB**.
2. **Phase B — Supabase Storage Migration:** Create private buckets `log-uploads` and `avatars` (with user-scoped RLS), update `LogAnalysisService` and `ProfileService` to store/read via Supabase Storage (with local fallback in `DEV`), and add signed-upload flow for log files > 4.5 MB.
3. **Phase C — Vercel Entrypoint & Routing:** Add `api/index.py`, `vercel.json`, `.vercelignore`, and update `frontend/src/services/api.js` production fallback to `'/api'`.
4. **Phase D — Environment & Auth Configuration:** Configure Vercel env vars (`SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY`, `SUPABASE_SECRET_KEY`, `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `FRONTEND_URL`, `FLASK_ENV=production`, `FLASK_DEBUG=false`, `TRUSTED_PROXY_COUNT=1`, `VITE_SUPABASE_URL`, `VITE_SUPABASE_PUBLISHABLE_KEY`) and whitelist Vercel `/auth/callback` in Supabase.
5. **Phase E — Regression Testing & Verification:** Run full `pytest`, `npm run build`, and `vercel dev` / preview deployment E2E verification across all 10 modules, file upload/download, avatar upload/render, PDF/CSV reports, ML inference, and cross-user RLS isolation.

### Files to Modify / Add (Upon Approval)
- **Add:** `api/index.py`, `api/requirements.txt`, `vercel.json`, `.vercelignore`
- **Modify:** `frontend/src/services/api.js` (default `'/api'`), `backend/services/log_analysis_service.py` (Supabase Storage + signed upload), `backend/services/profile_service.py` (Supabase Storage avatars), `backend/routes/v1.py` (signed upload init route if needed), `ml/preprocessing/auth_feature_engineering.py` / `ml/inference/auth_predictor.py` (only if removing `pandas` is needed to fit 250 MB).

### Rollback Strategy
- Keep `backend/app.py`, `Procfile`, and `render.yaml` intact. Local development (`vite` + `flask`) continues working unchanged, and rolling back to Render + Vercel requires zero database or frontend rewrite.

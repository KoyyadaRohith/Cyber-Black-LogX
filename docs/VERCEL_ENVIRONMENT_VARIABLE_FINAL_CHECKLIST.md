# Cyber Black LogX — Vercel Environment Variable Final Checklist

**Generated:** 2026-12-19
**Source of Truth:** Verified directly against `frontend/src/`, `backend/`, `api/index.py`, and `docs/VERCEL_PHASE_D_DEPLOYMENT_PREPARATION.md`.
**Security Note:** No secret values are included in this document.

---

## 1. Requested Variables — Exact Source-Code Verification

| # | Exact Variable Name | Required / Optional | Scope | Accessed In Code | Correct Value Format | Vercel Environments |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `VITE_SUPABASE_URL` | **Required** | Frontend | `frontend/src/services/supabase.js:3` | `https://<project-ref>.supabase.co` (no trailing slash) | **Production & Preview** |
| 2 | `VITE_SUPABASE_PUBLISHABLE_KEY` | **Required** *(preferred over `VITE_SUPABASE_ANON_KEY`)* | Frontend | `frontend/src/services/supabase.js:5` | `sb_publishable_...` (or legacy `eyJ...` anon JWT) | **Production & Preview** |
| 3 | `VITE_SUPABASE_ANON_KEY` | **Optional** *(fallback only if `VITE_SUPABASE_PUBLISHABLE_KEY` is unset)* | Frontend | `frontend/src/services/supabase.js:6` | `eyJ...` (Supabase legacy anon public JWT; omit if `VITE_SUPABASE_PUBLISHABLE_KEY` is set) | **Production & Preview** *(only if not using `VITE_SUPABASE_PUBLISHABLE_KEY`)* |
| 4 | `VITE_API_BASE_URL` | **Optional** *(recommended to omit or set to `/api`)* | Frontend | `frontend/src/services/api.js:5` | `/api` (omit or `/api`; **never** `http://localhost:5000/api` on Vercel) | **Production & Preview** *(if set, must be `/api`)* |
| 5 | `SUPABASE_URL` | **Required** | Backend | `backend/config.py:32`, `backend/database/supabase_client.py:44,56,68`, `backend/middleware/auth_middleware.py:25` | `https://<project-ref>.supabase.co` (no trailing slash) | **Production & Preview** |
| 6 | `SUPABASE_SECRET_KEY` | **Required** *(falls back to `SUPABASE_SERVICE_ROLE_KEY`)* | Backend (Secret) | `backend/config.py:33`, `backend/database/supabase_client.py:28` | `sb_secret_...` (or legacy `eyJ...` service_role JWT) | **Production & Preview** |
| 7 | `VIRUSTOTAL_API_KEY` | **Required** *(for VirusTotal threat intel enrichment; optional if VT disabled)* | Backend (Secret) | `backend/config.py:37` | 64-char hex/alphanumeric VirusTotal v3 API key | **Production & Preview** |
| 8 | `ABUSEIPDB_API_KEY` | **Required** *(for AbuseIPDB threat intel enrichment; optional if AbuseIPDB disabled)* | Backend (Secret) | `backend/config.py:38` | Alphanumeric AbuseIPDB v2 API key | **Production & Preview** |
| 9 | `FLASK_ENV` | **Required** | Backend | `backend/config.py:82`, `backend/services/storage_service.py:28` | `production` (lowercase) | **Production & Preview** |
| 10 | `STORAGE_BACKEND` | **Recommended / Effectively Required** *(auto-enabled when `FLASK_ENV=production`, explicit setting prevents local-disk fallback)* | Backend | `backend/services/storage_service.py:23` | `supabase` (lowercase) | **Production & Preview** |
| 11 | `FRONTEND_URL` | **Required** *(in `production`, `app.py` restricts CORS `/api/*` strictly to `FRONTEND_URL`)* | Backend | `backend/config.py:29`, `backend/app.py:18-35` | `https://<prod-domain>.vercel.app` (comma-separated if allowing multiple origins, e.g. `https://<prod>.vercel.app,https://<preview>.vercel.app`) | **Production & Preview** *(configure per-environment or comma-separated)* |

---

## 2. Additional Environment Variables Found in Source Code

These variables are also read in the codebase and have safe defaults; configure them only if you need non-default behavior on Vercel:

| Exact Variable Name | Required / Optional | Scope | Accessed In Code | Default / Value Format | Vercel Environments |
| --- | --- | --- | --- | --- | --- |
| `SUPABASE_SERVICE_ROLE_KEY` | Optional *(legacy fallback for `SUPABASE_SECRET_KEY`)* | Backend (Secret) | `backend/config.py:34`, `backend/database/supabase_client.py:29` | Omit if `SUPABASE_SECRET_KEY` is set | Production & Preview *(if needed)* |
| `SUPABASE_PUBLISHABLE_KEY` / `SUPABASE_ANON_KEY` | Optional *(falls back to `_get_backend_supabase_key()`)* | Backend | `backend/database/supabase_client.py:36-37` | Public Supabase key (`sb_publishable_...` / `eyJ...`) | Production & Preview *(optional)* |
| `TRUSTED_PROXY_COUNT` | Optional *(recommended `1` on Vercel)* | Backend | `backend/app.py:40` | `1` (integer; enables Werkzeug `ProxyFix` behind Vercel proxy) | Production & Preview |
| `SUPABASE_TIMEOUT_SECONDS` | Optional | Backend | `backend/database/supabase_client.py:17` | `15` (float `3.0`–`120.0`) | Production & Preview *(optional)* |
| `THREAT_INTEL_CACHE_TTL_HOURS` | Optional | Backend | `backend/config.py:39` | `24` (integer hours) | Production & Preview *(optional)* |
| `THREAT_INTEL_AUTO_ENRICH_LIMIT` | Optional | Backend | `backend/config.py:40` | `5` (integer max IPs per job) | Production & Preview *(optional)* |
| `THREAT_INTEL_REQUEST_TIMEOUT` | Optional | Backend | `backend/config.py:41` | `10` (integer seconds) | Production & Preview *(optional)* |
| `MAX_CONTENT_LENGTH` | Optional | Backend | `backend/config.py:44` | `110100480` (`105 * 1024 * 1024` bytes) | Production & Preview *(optional)* |
| `BACKEND_URL` | Optional *(unused on Vercel)* | Backend | `backend/config.py:30` | `http://localhost:5000` (not used by Vercel routing) | Do not set on Vercel |
| `FLASK_DEBUG` | Optional *(dev only)* | Backend | `backend/config.py:57` | `false` (`ProductionConfig` hardcodes `DEBUG = False`) | Do not set on Vercel |
| `UPLOAD_ROOT` / `AVATAR_UPLOAD_ROOT` | Optional *(local disk only)* | Backend | `backend/config.py:47-48`, `backend/services/log_analysis_service.py:246`, `backend/services/profile_service.py:99-101` | Unused when `STORAGE_BACKEND=supabase` | Do not set on Vercel |

---

## 3. Naming Mismatches & Configuration Gotchas

1. **`VITE_SUPABASE_PUBLISHABLE_KEY` vs `VITE_SUPABASE_ANON_KEY`**
   - **Code behavior (`frontend/src/services/supabase.js:4-6`):** Reads `VITE_SUPABASE_PUBLISHABLE_KEY || VITE_SUPABASE_ANON_KEY`.
   - **Impact:** No mismatch bug, but only **one** is required. If you use Supabase's newer `sb_publishable_...` key, set `VITE_SUPABASE_PUBLISHABLE_KEY`. If you use the legacy `eyJ...` anon key, either variable works.

2. **`SUPABASE_SECRET_KEY` vs `SUPABASE_SERVICE_ROLE_KEY`**
   - **Code behavior (`backend/config.py:33-35`, `backend/database/supabase_client.py:27-30`):** Reads `SUPABASE_SECRET_KEY || SUPABASE_SERVICE_ROLE_KEY`.
   - **Impact:** Only **one** is required (`SUPABASE_SECRET_KEY` is preferred). Never prefix either with `VITE_`.

3. **`VITE_API_BASE_URL` Local vs Vercel**
   - **Code behavior (`frontend/src/services/api.js:5`):** Defaults to `'/api'` when `VITE_API_BASE_URL` is unset or empty.
   - **Gotcha:** If a local `.env` value like `http://localhost:5000/api` is accidentally copied into Vercel, all production/preview API requests will fail in the user's browser. **Omit `VITE_API_BASE_URL` in Vercel or set it strictly to `/api`.**

4. **`FRONTEND_URL` CORS Restriction in Production (`backend/app.py:18-35`)**
   - **Code behavior:** When `FLASK_ENV=production`, `DEBUG` is `False`, so `localhost:5173` is NOT added and CORS on `/api/*` only allows origins listed in `FRONTEND_URL` (comma-separated, trailing slashes stripped). If `FRONTEND_URL` is unset, `backend/config.py:29` defaults it to `http://localhost:5173`.
   - **Gotcha:** You **must** set `FRONTEND_URL` to your actual `https://...vercel.app` origin (and update/comma-separate it for Preview URLs if testing a Preview deployment), otherwise browser requests with an `Origin` header will fail CORS.

5. **`FLASK_ENV` & `STORAGE_BACKEND` Coupling (`backend/services/storage_service.py:21-28`)**
   - **Code behavior:** If `STORAGE_BACKEND` is unset, `storage_service.py` enables Supabase Storage **only** when `FLASK_ENV == "production"`. If `FLASK_ENV` is omitted, it defaults to `"development"` and attempts local filesystem writes (which fail on Vercel's read-only serverless filesystem).
   - **Action:** Set **both** `FLASK_ENV=production` and `STORAGE_BACKEND=supabase` in both **Production** and **Preview** environments on Vercel.

6. **Secret Isolation Check**
   - **Verified:** None of `SUPABASE_SECRET_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `VIRUSTOTAL_API_KEY`, or `ABUSEIPDB_API_KEY` are referenced anywhere in `frontend/src/`. Never add a `VITE_` prefix to any of these keys.

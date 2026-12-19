# Cyber Black LogX — Environment Variable Checklist

**Date:** 2026-12-19
**Security Note:** No secret values are included. Configure in **Vercel Project Settings -> Environment Variables** for both **Production** and **Preview**.

---

## 1. Frontend Variables (`VITE_*` — Publicly Bundled)

| Variable | Required | Accessed In | Format / Value |
| --- | --- | --- | --- |
| `VITE_SUPABASE_URL` | **Required** | `frontend/src/services/supabase.js:3` | `https://<project-ref>.supabase.co` |
| `VITE_SUPABASE_PUBLISHABLE_KEY` | **Required** *(preferred)* | `frontend/src/services/supabase.js:5` | `sb_publishable_...` (or legacy anon JWT) |
| `VITE_SUPABASE_ANON_KEY` | **Optional** *(fallback only)* | `frontend/src/services/supabase.js:6` | Omit if `VITE_SUPABASE_PUBLISHABLE_KEY` is set |
| `VITE_API_BASE_URL` | **Optional** | `frontend/src/services/api.js:5` | Omit or `/api` (**never** `localhost` on Vercel) |

## 2. Backend Variables & Secrets (Private — Never Prefix with `VITE_`)

| Variable | Required | Accessed In | Format / Value |
| --- | --- | --- | --- |
| `SUPABASE_URL` | **Required** | `backend/config.py:32`, `supabase_client.py`, `auth_middleware.py:25` | `https://<project-ref>.supabase.co` |
| `SUPABASE_SECRET_KEY` | **Required** | `backend/config.py:33`, `supabase_client.py:28` | `sb_secret_...` (or `SUPABASE_SERVICE_ROLE_KEY`) |
| `VIRUSTOTAL_API_KEY` | **Required** *(for VT enrichment)* | `backend/config.py:37` | VirusTotal v3 API key |
| `ABUSEIPDB_API_KEY` | **Required** *(for AbuseIPDB enrichment)* | `backend/config.py:38` | AbuseIPDB v2 API key |
| `FLASK_ENV` | **Required** | `backend/config.py:82`, `storage_service.py:28` | `production` |
| `STORAGE_BACKEND` | **Recommended** | `backend/services/storage_service.py:23` | `supabase` |
| `FRONTEND_URL` | **Required** *(CORS in prod)* | `backend/config.py:29`, `backend/app.py:18-35` | `https://<prod>.vercel.app` (comma-separated if adding preview origins) |
| `TRUSTED_PROXY_COUNT` | **Optional** *(recommended)* | `backend/app.py:40` | `1` |

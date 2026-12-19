# Cyber Black LogX — Backend & Serverless API Audit

**Date:** 2026-12-19

---

## 1. Entrypoint & Routing

- `api/index.py` adds repository root and `backend/` to `sys.path` and exposes `app = create_app()`.
- Verified `95` registered Flask URL rules, including `/api/health` and all `/api/v1/*` module routes.

## 2. Security & Configuration

- **CORS (`backend/app.py:18-35`):** In `ProductionConfig` (`FLASK_ENV=production`), `DEBUG` is `False` and `/api/*` CORS is restricted strictly to comma-separated origins in `FRONTEND_URL`.
- **ProxyFix (`backend/app.py:40-48`):** Configurable via `TRUSTED_PROXY_COUNT` (set to `1` on Vercel).
- **Security headers (`backend/app.py:50-61`):** Sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, and `Content-Security-Policy`.
- **Request body cap (`backend/config.py:44`):** `MAX_CONTENT_LENGTH` defaults to `105 MB`; direct browser-to-Supabase Storage signed uploads bypass Vercel's `4.5 MB` function payload limit.

## 3. Serverless Compatibility Assessment

- **File Storage:** In production (`FLASK_ENV=production` or `STORAGE_BACKEND=supabase`), `StorageService` (`backend/services/storage_service.py`) uses private Supabase Storage buckets (`log-uploads`, `avatars`) with user-scoped `<user_id>/<filename>` paths and signed URLs — no local disk persistence required.
- **Process-Local State (Known Serverless Limitation):** `SlidingWindowRateLimiter` (`backend/services/auth_service.py`, `routes/v1.py`, `routes/threat_intelligence_routes.py`) and `_inflight_events` (`intelligence_cache_service.py`) use per-instance `threading.Lock` memory. On serverless, rate limiting is per-warm-instance rather than globally shared, while persistent threat-intel caching is backed by Supabase PostgreSQL (`threat_intelligence_lookups`).
- **Backend Tests:** `pytest -q` passed **`106 passed, 1 skipped in 34.24s`**.

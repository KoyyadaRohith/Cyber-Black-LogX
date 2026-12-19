# Cyber Black LogX — Vercel Phase B: Supabase Storage Migration Report

**Date:** 2026-12-19
**Scope:** Migrate persistent uploaded-log and avatar storage to private Supabase Storage buckets (`log-uploads` and `avatars`) while preserving local filesystem storage for local development and supporting > 4.5 MB log uploads via signed URLs.

---

## 1. Architecture Changes

- **`backend/services/storage_service.py` (Added):**
  - Implements `StorageService` for private `log-uploads` and `avatars` buckets.
  - Enforces strict user-scoped object paths (`<sanitized_user_id>/<uuid>_<filename>`) via `build_user_object_path` and `verify_user_object_path` (rejecting traversal and cross-user paths with `ValueError` / `PermissionError`).
  - `is_supabase_storage_enabled()` uses Supabase Storage when `FLASK_ENV=production` or `STORAGE_BACKEND=supabase`, preserving local filesystem storage in local `development`/`testing`.
- **`backend/services/log_analysis_service.py` (Updated):**
  - Added `validate_upload_metadata`, `init_signed_upload`, `process_from_storage`, and `get_downloadable_content` (supporting both Supabase Storage `bytes` and local `Path` backward compatibility).
  - Updated `_store_uploaded_file` and `delete_job` to write/delete in `log-uploads` when Supabase Storage is active, or local `UPLOAD_ROOT` in local dev.
- **`backend/services/profile_service.py` (Updated):**
  - Updated `upload_avatar`, `get_avatar_content`, and `remove_avatar` to store, stream, replace, and delete avatars in the private `avatars` bucket when Supabase Storage is active, while keeping local `AVATAR_UPLOAD_ROOT` for local dev.
- **`backend/routes/v1.py` (Updated):**
  - Added `POST /api/v1/logs/upload/init` (`@require_auth`) returning `{ upload_mode: "supabase_signed_url", signed_url, object_path }` in Supabase Storage mode or `{ upload_mode: "direct_multipart" }` in local dev.
  - Extended `POST /api/v1/logs/upload` to accept either multipart `file` or JSON `{ storage_path, filename, mime_type }` (verifying path ownership before downloading & running ML detection).
  - Updated `GET /api/v1/logs/jobs/<job_id>/download` and `GET /api/v1/profile/avatar/image` to stream bytes from Supabase Storage or local disk.
- **`frontend/src/services/api.js` (Updated):**
  - Updated `uploadLogFileApi` to call `POST /v1/logs/upload/init`, upload directly to the signed Supabase Storage URL via `PUT` when `upload_mode === "supabase_signed_url"` (bypassing Vercel's 4.5 MB request body limit without exposing any service-role key), and then trigger `POST /v1/logs/upload` for backend verification & ML processing.

---

## 2. Storage Buckets & RLS Policies

- **Live Buckets Created & Verified:**
  - `log-uploads` (`public = False`)
  - `avatars` (`public = False`)
- **Migration File Added:** `backend/database/migrations/011_supabase_storage_buckets.sql` (idempotent bucket configuration + user-scoped `storage.objects` RLS policies for `auth.uid()::text = (storage.foldername(name))[1]`).

---

## 3. Environment Variables

- **`STORAGE_BACKEND`** (optional): `"supabase"` | `"local"` (auto-defaults to `"supabase"` when `FLASK_ENV=production`, and `"local"` in development/testing).
- Existing `SUPABASE_URL` and `SUPABASE_SECRET_KEY` / `SUPABASE_SERVICE_ROLE_KEY` remain backend-only; never exposed to the frontend.

---

## 4. Test Results

- **Backend `pytest tests\test_phase_b_supabase_storage.py -q`:** `2 passed in 9.85s`
  - Verified path ownership & traversal protection (`PermissionError` / `ValueError`).
  - Verified signed-upload init validation (rejecting `.exe`), 6 MB init metadata, cross-user processing rejection (`403`), missing storage object (`404`), owner processing (`201`) + download (`200`) + job delete cleanup.
  - Verified avatar upload, authenticated image retrieval (`200`), replacement (old object deleted), and removal.
- **Live Supabase Storage Round-Trip Probe:**
  - Created signed upload URL for `log-uploads`, uploaded **4,860,062 bytes (~4.64 MiB > 4.5 MB Vercel limit)** directly via `PUT` (`200`), downloaded and verified byte-for-byte equality, and deleted the test object cleanly.
  - Uploaded, downloaded, and deleted a test PNG in `avatars`.
- **Frontend `npm run build`:** Passed (`✓ built in 16.71s`, `2166 modules transformed`).
- **Complete Backend `pytest -q`:** Re-running after final test fix (results reported in final summary).

---

## 5. Remaining Manual Setup

- Execute `backend/database/migrations/011_supabase_storage_buckets.sql` in **Supabase SQL Editor** if you want the `storage.objects` RLS policies and `file_size_limit`/`allowed_mime_types` applied at the SQL policy level (the two private buckets `log-uploads` and `avatars` are already created).

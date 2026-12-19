# Cyber Black LogX — Supabase & Security Audit

**Date:** 2026-12-19

---

## 1. Database Migrations & Schema

- `12` SQL migration files in `backend/database/migrations/` (`001` through `011`, including `003_profiles_username_and_avatar.sql` and `003_role_grants.sql`).
- Live storage check confirmed `011_supabase_storage_buckets.sql` is already applied (`log-uploads` and `avatars` buckets exist with `public = False`). Do not re-run applied migrations blindly.

## 2. Authentication, JWT & RLS Isolation

- **Backend JWT verification (`backend/middleware/auth_middleware.py`):** Verifies Supabase access tokens via JWKS (`/.well-known/jwks.json`) or `supabase.auth.get_user(token)` — never trusts unverified JWT payloads.
- **Secret isolation:** `SUPABASE_SECRET_KEY` / `SUPABASE_SERVICE_ROLE_KEY`, `VIRUSTOTAL_API_KEY`, and `ABUSEIPDB_API_KEY` are strictly server-side and absent from `frontend/src/`.
- **Storage RLS:** Live test confirmed User A direct upload succeeded (`HTTP 200`) and User B cross-user read was blocked (`HTTP 400`).
- **Auth Redirect URLs (`frontend/src/context/AuthContext.jsx`):**
  - `https://<your-vercel-domain>/auth/callback` (Google OAuth)
  - `https://<your-vercel-domain>/reset-password` (Password reset)
  - `https://<your-vercel-domain>/login` (Email signup confirmation)

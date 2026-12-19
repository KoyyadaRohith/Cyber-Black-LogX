# Cyber Black LogX — Project Cleanup Report

**Date:** 2026-12-19

---

## 1. Cleanup & Exclusion Audit

| Item / Directory | Status | Action Taken | Rationale |
| --- | --- | --- | --- |
| `dataset/` (`~14.45 GB`) | Excluded in `.gitignore` & `.vercelignore` | **Preserved locally, never deployed** | Required local training/eval dataset; excluded from Git and Vercel |
| `backend/uploads/` (`7` local dev files, `64.5 KB`) | Ignored in `.gitignore` & `.vercelignore` | **Preserved locally, excluded from deployment** | Production uses private Supabase Storage buckets (`log-uploads`, `avatars`) |
| `backend/logs/`, `.pytest_cache/`, `__pycache__/` | Ignored in `.gitignore` & `.vercelignore` | **Excluded from Git & Vercel** | Runtime/dev caches only |
| `frontend/src/assets/.gitkeep` | Placeholder (`0` bytes) | **Left intact (harmless)** | No unused image assets exist (`cyber-black-logx-logo.png`, `hero-laptop.webp`, `about-security-shield.webp` are all referenced) |
| `frontend/package.json` dependencies (`8` packages) | All `8` used in `frontend/src/` | **None removed** | Zero unused npm dependencies (`@supabase/supabase-js`, `axios`, `bootstrap`, `lucide-react`, `react`, `react-dom`, `react-router-dom`, `recharts`) |
| `render.yaml`, `Procfile`, `backend/requirements.txt` | Existing Render config | **Preserved** | Retained for fallback/reference without affecting Vercel |
| `.vercelignore` unanchored rules | Fixed in this audit | **Anchored `/tests/`, `/docs/`, `/reports/`, `/scripts/`** | Prevented accidental exclusion of `frontend/src/components/reports/` |

---

## 2. Destructive Actions

**None.** No files, database records, ML models, or user data were deleted.

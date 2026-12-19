# Cyber Black LogX â€” Vercel Root-Level `npm install` Failure Fix

**Date:** 2026-12-19
**Deployment Error Resolved:**
```text
npm error enoent Could not read package.json
npm error path /vercel/build/package.json
npm install exited with 254
```

---

## 1. Root Cause

In Vercel's build lifecycle, Vercel executes the **Install Command** (`installCommand`) **before** executing the **Build Command** (`buildCommand`), using the project's Root Directory (`/vercel/build/`).

Previously, `vercel.json` configured:
- `"buildCommand": "cd frontend && npm install && npm run build"`
- `"outputDirectory": "frontend/dist"`

Because `installCommand` was **not** specified in `vercel.json`, Vercel ran its default Install Command (`npm install`) in `/vercel/build/` prior to `buildCommand`. Since `package.json` lives in `frontend/package.json` rather than the repository root, `npm install` failed immediately with `ENOENT` on `/vercel/build/package.json` (exit code `254`).

---

## 2. Files Changed

| File | Change |
| --- | --- |
| `vercel.json` | Added `"installCommand": "cd frontend && npm install"` and updated `"buildCommand"` to `"cd frontend && npm run build"` |
| `docs/VERCEL_BUILD_FAILURE_FIX.md` | Added this root-cause and verification report |

No frontend, backend, ML, database, or `.vercelignore`/`.gitignore` files were modified.

---

## 3. Exact Configuration Changes (`vercel.json`)

```json
{
  "$schema": "https://openapi.vercel.sh/vercel.json",
  "installCommand": "cd frontend && npm install",
  "buildCommand": "cd frontend && npm run build",
  "outputDirectory": "frontend/dist",
  "functions": {
    "api/index.py": {
      "includeFiles": "{backend/**,ml/**}"
    }
  },
  "rewrites": [
    {
      "source": "/api/(.*)",
      "destination": "/api/index.py"
    },
    {
      "source": "/(.*)",
      "destination": "/index.html"
    }
  ]
}
```

Why this preserves the entire architecture:
- Keeps Vercel **Root Directory** at `./` so `api/index.py`, `backend/`, `ml/`, and root `requirements.txt` remain in the deployment root.
- Installs npm packages inside `frontend/` (`frontend/node_modules`) during Vercel's install phase.
- Runs Vite build inside `frontend/`, outputting static assets to `frontend/dist/`.
- Preserves `/api/(.*)` -> `/api/index.py` and SPA fallback `/(.*)` -> `/index.html`.

---

## 4. Verification Commands & Actual Results

| Check | Command | Actual Result |
| --- | --- | --- |
| Frontend install & build | `cd frontend; npm install; npm run build` | **PASS** â€” `up to date in 11s`; `âœ“ 2166 modules transformed`, `âœ“ built in 17.46s` |
| Backend test suite | `cd backend; .\.venv\Scripts\python.exe -m pytest -q` | **PASS** â€” `106 passed, 1 skipped in 55.35s` |
| `vercel.json` & Flask entrypoint | `.\backend\.venv\Scripts\python.exe -c "import json; cfg = json.load(open('vercel.json')); ... import api.index as idx; ..."` | **PASS** â€” `VERCEL_JSON_VALID: True`, `API_ROUTES: 95 HEALTH: True` |
| Git diff whitespace check | `git diff --check` | **PASS** â€” exited with code `0` |
| Dataset & secret exclusions | `git check-ignore -v dataset/ .env backend/.env frontend/.env .venv/ backend/.venv/ frontend/node_modules/ ml/saved_models/production/registry.json` | **PASS** â€” `.env`, `backend/.env`, `frontend/.env`, `.venv/`, `backend/.venv/`, `frontend/node_modules/` ignored; `.vercelignore` excludes `dataset/` and `.env*`; `ml/saved_models/production/registry.json` unignored |

---

## 5. Remaining Deployment Risks

1. **Vercel Dashboard Overrides:** Ensure the Vercel Project Settings (**Settings -> Build and Deployment**) do **not** have a manual **Root Directory** or **Install Command** override enabled, and that **Root Directory** remains `./` (empty/root) so `vercel.json` takes effect.
2. **Environment Variables & Auth Redirects:** Ensure all required variables from `docs/VERCEL_ENVIRONMENT_VARIABLE_FINAL_CHECKLIST.md` are configured in Vercel and that the assigned Vercel domain's `/auth/callback`, `/reset-password`, and `/login` URLs are added in Supabase Auth -> URL Configuration.
3. **Serverless Function Bundle & Cold-Start Limits:** As noted in Phase A, the Linux Python bundle is `~417.59 MB` (within the `500 MB` uncompressed limit), and initial cold starts loading scikit-learn/ML models should be monitored under Vercel Hobby execution-duration limits.

---

## 6. Python & Frontend Dependency Installation Verification

Verified the interaction between `vercel.json` (`"installCommand": "cd frontend && npm install"`), root `requirements.txt`, `api/index.py`, and `frontend/package.json`:

1. **Does `installCommand` bypass Python dependency installation?**
   - **No.** In Vercel's build system, `installCommand` overrides the Node.js/frontend install step (installing `frontend/package.json` into `frontend/node_modules`).
   - Vercel's Python Serverless Function builder (`api/index.py`) runs independently and automatically detects and installs Python packages from root `requirements.txt` (via `pip`/`uv`) into the Python function bundle.
2. **Manifest Conflict Check:**
   - Verified at repository root: `requirements.txt` (`True`), `pyproject.toml` (`False`), `Pipfile` (`False`). No conflicting Python dependency manifests exist at the root.
3. **Runtime Package Import Check:**
   - Executed `.\backend\.venv\Scripts\python.exe -c "import flask, flask_cors, dotenv, supabase, httpx, jwt, reportlab, sklearn, pandas, numpy, joblib, api.index; print('ALL_IMPORTS_OK')"` -> **`ALL_IMPORTS_OK`** (`exit code 0`).
4. **Configuration Adjustment Needed?**
   - **None.** Keep `"installCommand": "cd frontend && npm install"` and `"buildCommand": "cd frontend && npm run build"` in `vercel.json`.

---

## 7. Recommendation

**`GO`** â€” Both frontend (`frontend/package.json` via `installCommand`) and backend Python (`requirements.txt` via Vercel's Python runtime for `api/index.py`) dependencies will install properly. Stage, commit, and push the updated `vercel.json` (and this report) to GitHub, ensure Vercel Project Settings do not override **Root Directory** (`./`) or **Install Command**, and re-run the Vercel deployment.

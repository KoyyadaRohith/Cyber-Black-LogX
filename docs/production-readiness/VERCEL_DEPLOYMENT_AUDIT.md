# Cyber Black LogX — Vercel Deployment Audit

**Date:** 2026-12-19

---

## 1. Configuration Review

| File | Verified Behavior |
| --- | --- |
| `vercel.json` | `"installCommand": "cd frontend && npm install"`, `"buildCommand": "cd frontend && npm run build"`, `"outputDirectory": "frontend/dist"`, `functions["api/index.py"].includeFiles: "{backend/**,ml/**}"`, rewrites `/api/(.*)` -> `/api/index.py` and `/(.*)` -> `/index.html` |
| `.vercelignore` | Excludes `dataset/`, `.venv/`, `backend/.venv/`, `node_modules/`, `frontend/node_modules/`, `backend/uploads/`, `backend/logs/`, `/tests/`, `backend/tests/`, `/docs/`, `/reports/`, `/scripts/`, `ml/saved_models/archive/`, `ml/saved_models/experiments/`, `ml/training/`, `.env*`, `.git/`. **Preserves** `frontend/src/components/reports/` and `ml/saved_models/production/` (`0` runtime files accidentally ignored) |
| `.gitignore` | Excludes `.env*`, `.venv/`, `dataset/**`, `ml/saved_models/**`, `*.joblib`, while unignoring `!ml/saved_models/production/**` and `!ml/saved_models/production/*.joblib` |
| `api/index.py` | Adds repository root and `backend/` to `sys.path`; exports `app = create_app()` |
| `requirements.txt` | Lists `11` runtime + ML dependencies (`Flask`, `Flask-Cors`, `python-dotenv`, `supabase`, `httpx`, `PyJWT[crypto]`, `reportlab`, `scikit-learn`, `pandas`, `numpy`, `joblib`) without dev-only packages; no conflicting `pyproject.toml` or `Pipfile` at root |

## 2. Install & Bundle Behavior

- `installCommand` (`"cd frontend && npm install"`) handles Node.js dependencies in `frontend/`.
- Vercel's Python runtime builder independently installs root `requirements.txt` for `api/index.py`.
- Phase A Linux bundle estimate: `~417.59 MB` (`< 500 MB` uncompressed limit).

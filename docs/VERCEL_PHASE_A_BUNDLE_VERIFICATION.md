# Cyber Black LogX — Vercel Phase A: Python Bundle Go/No-Go Verification

**Date:** 2026-12-19
**Decision:** **CONDITIONAL GO**
**Target Platform:** Vercel Python Functions (Standard 500 MB uncompressed limit, Hobby plan, Fluid compute)

---

## 1. Vercel Python Function Platform Limits (Verified)

- **Standard Python Bundle Size Limit:** **500 MB uncompressed** (includes Python code, compiled `.pyc` bytecode, and all installed packages from `requirements.txt`).
- **Large Functions Beta (Optional Alternative):** Up to **5 GB** uncompressed on Fluid compute (`VERCEL_SUPPORT_LARGE_FUNCTIONS=1` with Active CPU enabled). Not required for the free deployment given our measured bundle size below, though available as a fallback if future dependencies grow.
- **Hobby Plan Execution Timeout:** **300 seconds (5 minutes)** on Fluid compute (default for Vercel Python Functions).
- **Hobby Plan HTTP Request Body Limit:** **4.5 MB** hard platform cap on serverless function payloads.

---

## 2. Measured Linux (`manylinux2014_x86_64`, Python 3.11) Bundle Size

Installed production-only dependencies (`Flask`, `Flask-Cors`, `python-dotenv`, `supabase`, `httpx`, `PyJWT[crypto]`, `reportlab`, `scikit-learn`, `pandas`, `numpy`, `joblib`) into a clean Linux target directory, **excluding** `pytest`, `gunicorn`, and `waitress`:

| Component | Uncompressed Size (MB) | Notes |
|---|---:|---|
| `scipy` + `scipy.libs` (`109.69 + 29.41`) | **139.10 MB** | Required by `scikit-learn` |
| `pandas` | **70.11 MB** | Imported only in `ml/preprocessing/auth_feature_engineering.py` |
| `numpy` + `numpy.libs` (`42.09 + 26.80`) | **68.89 MB** | Required by `scikit-learn`, `pandas`, `joblib` |
| `scikit-learn` (`sklearn`) | **47.02 MB** | Required to unpickle & run RF, DT, IF, ColumnTransformer |
| `pillow` (`PIL` + `pillow.libs`, `6.60 + 15.74`) | **22.34 MB** | Pulled in by `reportlab` |
| `cryptography` | **15.17 MB** | Pulled in by `PyJWT[crypto]` |
| `reportlab` | **8.42 MB** | PDF report export |
| `pydantic` + `pydantic_core` (`3.79 + 5.19`) | **8.98 MB** | Pulled in by `supabase` |
| Remaining runtime deps (`Flask`, `supabase`, `httpx`, `joblib`, etc.) | **26.67 MB** | Core web, auth, HTTP, and DB clients |
| **Linux Production Dependencies Total** | **406.70 MB** | Measured (`LINUX_DEPS_TOTAL_MB=406.7`) |
| `backend/` source code (excluding `.venv`, `uploads`, `tests`) | **0.52 MB** | Routes, services, middleware, DB repo |
| `ml/` code + 11 production model artifacts (`5.13 MiB` models) | **10.37 MB** | Includes `ml/saved_models/production/` |
| **Total Estimated Uncompressed Bundle** | **417.59 MB** | **82.41 MB headroom** under Vercel's **500 MB** standard limit |

---

## 3. Dependency Pruning & Removal Analysis (Read-Only Assessment)

- **Already Safe to Exclude in Vercel `requirements.txt`:** `pytest`, `gunicorn`, `waitress` (never used by Vercel Python Functions).
- **Cannot Be Removed Without Breaking Model Unpickling:** `scikit-learn` (`47.02 MB`), `scipy` (`139.10 MB`), `numpy` (`68.89 MB`), and `joblib` (`1.96 MB`) are required to load and execute the existing `.joblib` models (`pu_bagging_random_forest_v1.0.0.joblib`, `isolation_forest_v1.0.0.joblib`, `pu_bagging_decision_tree_v1.0.0.joblib`, `auth_preprocessor_v1.0.0.joblib`, `frequency_baseline_v1.0.0.joblib`).
- **Optional Future Optimization (`pandas` — 70.11 MB):** Code search confirmed `pandas` is imported in only **one** runtime file (`ml/preprocessing/auth_feature_engineering.py:12`). Refactoring that file to use pure Python + NumPy arrays (if ever needed for extra headroom) would reduce the bundle from `~417.59 MB` to `~347 MB`, though it is **not required** to fit under 500 MB right now.

---

## 4. Import Compatibility, Model Loading & Hobby Limits

- **Import & Inference Verification:** Verified `ThreatDetectionEngine` loads all 11 production artifacts from `ml/saved_models/production/` and scores records cleanly (`ML_INFERENCE_OK: 1 SUSPICIOUS`) when both `ROOT_DIR` and `ROOT_DIR/backend` are on `sys.path`.
  - **Important Entrypoint Requirement:** `api/index.py` must insert **both** the repository root (`..`) and `backend/` onto `sys.path` before importing `app`, because `backend/services/threat_detection/detector.py` imports `ml.inference.auth_predictor` directly.
- **Execution Duration:** Under Hobby's **300s** Fluid compute limit, model cold-start loading (`5.13 MiB`) + typical log analysis completes in seconds; keep `THREAT_INTEL_AUTO_ENRICH_LIMIT=5` and `THREAT_INTEL_REQUEST_TIMEOUT=10` to stay well within limits.
- **Request Payload Constraint:** Vercel's **4.5 MB** request body limit requires migrating large log uploads (`> 4 MB`) and persistent file/avatar storage to **Supabase Storage** in Phase B.

---

## 5. Final Decision: **CONDITIONAL GO**

Proceed to **Phase B (Supabase Storage Migration)** and **Phase C (Vercel Entrypoint & `vercel.json` / `.vercelignore`)** under the following mandatory conditions:
1. Exclude `pytest`, `gunicorn`, `waitress`, `dataset/`, `backend/.venv/`, and `backend/uploads/` from the Vercel deployment bundle via a production `requirements.txt` and `.vercelignore`.
2. Add both `ROOT_DIR` and `ROOT_DIR/backend` to `sys.path` in `api/index.py` so `ml.*` and `services.*` resolve cleanly.
3. Migrate `LogAnalysisService` and `ProfileService` file/avatar storage to private **Supabase Storage** buckets (with signed-URL upload support for logs > 4.5 MB).
4. Provision the 11 production artifacts in `ml/saved_models/production/` (`5.13 MiB`) cleanly (either fetched into `/tmp` on cold start from private Supabase Storage or included via `.vercelignore` exception).

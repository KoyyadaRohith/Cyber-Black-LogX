# Cyber Black LogX — Production ML Model Loading Failure Investigation and Fix

**Date:** 2026-12-19
**Production Error:** `POST /api/v1/logs/upload` -> `ModuleNotFoundError: No module named 'ml.training'` during `joblib.load()` in `ml/inference/auth_predictor.py` (called from `backend/services/threat_detection/detector.py` / `backend/services/alert_service.py`).

---

## 1. Exact Root Cause

1. Tracing pickle `find_class()` references across all `5` `.joblib` artifacts in `ml/saved_models/production/` revealed that `3` production models deserialize custom wrapper classes defined in `ml.training`:
   - `frequency_baseline_v1.0.0.joblib` -> `('ml.training.anomaly_baselines', 'FrequencyAnomalyScorer')`
   - `pu_bagging_decision_tree_v1.0.0.joblib` -> `('ml.training.pu_tree_models', 'PUBaggingClassifier')`
   - `pu_bagging_random_forest_v1.0.0.joblib` -> `('ml.training.pu_tree_models', 'PUBaggingClassifier')`
   - (`auth_preprocessor_v1.0.0.joblib` and `isolation_forest_v1.0.0.joblib` reference only `builtins`, `joblib`, `numpy`, and `sklearn`.)
2. All `6` Python files in `ml/training/` (`48.5 KB` total) were already tracked in Git (`git ls-files ml/training/`), and `ml/training/anomaly_baselines.py` and `ml/training/pu_tree_models.py` only import standard-library modules, `joblib`, `numpy`, `sklearn`, and `ml.preprocessing.common.streaming_utils` (all already present in `requirements.txt` and `ml/preprocessing/`).
3. However, `.vercelignore` line 31 contained `ml/training/`, which excluded the entire `ml/training/` directory from the Vercel deployment bundle even though `vercel.json` specifies `includeFiles: "{backend/**,ml/**}"`. Additionally, `ml/training/` lacked an explicit `__init__.py` file.

---

## 2. Files Changed

| File | Change |
| --- | --- |
| `.vercelignore` | Removed `ml/training/` exclusion so `ml/training/` (`48.5 KB`) is included in the Vercel Python Function bundle alongside `ml/saved_models/production/` |
| `ml/training/__init__.py` | Created explicit package initializer for `ml.training` |
| `docs/production-readiness/ML_PRODUCTION_MODEL_LOADING_FIX.md` | Added this root-cause, compatibility, and verification report |

No model weights, algorithms, preprocessing pipelines, API endpoints, database schemas, or application modules were modified.

---

## 3. Runtime & Dependency Compatibility (Python 3.11 vs Vercel Python 3.12)

- **Local verified environment:** Python `3.11.9` (`scikit-learn==1.9.1`, `numpy==2.4.6`, `scipy==1.17.1`, `joblib==1.6.0`). Python `3.12` is not installed locally (`py --list` -> none).
- **Vercel runtime:** Python `3.12` using root `requirements.txt` (`scikit-learn>=1.5.0`, `pandas>=2.2.0`, `numpy>=1.26.0`, `joblib>=1.4.0`).
- **Assessment:** All `scikit-learn`/`numpy`/`joblib` versions in `requirements.txt` support Python `3.12`, and `ml/training/anomaly_baselines.py` / `ml/training/pu_tree_models.py` use standard Python 3.10+ syntax compatible with Python `3.12`. Because the models were serialized with `scikit-learn 1.9.1` / `numpy 2.4.6` / `joblib 1.6.0`, Vercel's `pip`/`uv` install on Python `3.12` resolves compatible latest wheels (`>=` constraints). Live `POST /api/v1/logs/upload` on Vercel should still be verified post-deploy to confirm zero cross-minor `scikit-learn` pickle warnings/errors on Python `3.12`.

---

## 4. Tests Performed & Actual Results

| Check | Result |
| --- | --- |
| Pickle `find_class()` inspection on all `5` `.joblib` files | **PASSED** — identified exact `ml.training.anomaly_baselines.FrequencyAnomalyScorer` and `ml.training.pu_tree_models.PUBaggingClassifier` references |
| `ThreatDetectionEngine()` initialization | **PASSED** — `ENGINE_INIT: OK ThreatDetectionEngine` |
| `AuthSuspicionPredictor` load & inference across all `4` production models | **PASSED** — `pu_bagging_random_forest` (`[0.74, 0.2363]`), `pu_bagging_decision_tree` (`[0.8611, 0.0]`), `isolation_forest` (`[0.1001, 0.0935]`), `frequency_baseline` (`[11.3147, 10.8911]`) |
| `.vercelignore` bundle inclusion check | **PASSED** — `ml/training/__init__.py`, `ml/training/anomaly_baselines.py`, `ml/training/pu_tree_models.py`, and `ml/saved_models/production/*` all `IGNORED=None` |
| Backend test suite (`cd backend; .\.venv\Scripts\python.exe -m pytest -q`) | **PASSED** — `106 passed, 1 skipped in 47.60s` |
| Frontend production build (`cd frontend; npm run build`) | **PASSED** — `✓ 2166 modules transformed`, `✓ built in 14.83s` |
| Live Vercel Python `3.12` `POST /api/v1/logs/upload` | **NOT TESTED** — requires committing/pushing and redeploying on Vercel |

---

## 5. Remaining Risks

1. **Python 3.12 + `scikit-learn` wheel version match on Vercel:** Python `3.12` is not installed locally; verify `POST /api/v1/logs/upload` on the deployed Vercel preview/production URL after pushing.
2. **Cold-start memory/latency:** Loading `scikit-learn`/`pandas`/`numpy` and production joblib models on first serverless invocation must stay within Vercel's timeout and memory limits.

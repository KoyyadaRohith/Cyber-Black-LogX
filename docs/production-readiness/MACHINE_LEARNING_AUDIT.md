# Cyber Black LogX — Machine Learning Audit

**Date:** 2026-12-19

---

## 1. Production Model Artifacts (`ml/saved_models/production/`)

All **11** required production artifacts (`5,374,726` bytes / `~5.13 MiB`) are tracked via `.gitignore` exceptions and bundled via `vercel.json` (`includeFiles: "{backend/**,ml/**}"`):

- `auth_preprocessor_v1.0.0.joblib` (`5,717` B)
- `feature_schema_v1.0.0.json` (`2,056` B)
- `frequency_baseline_v1.0.0.joblib` (`587` B) + `_metadata.json` (`2,900` B)
- `isolation_forest_v1.0.0.joblib` (`2,062,909` B) + `_metadata.json` (`2,978` B)
- `pu_bagging_decision_tree_v1.0.0.joblib` (`41,219` B) + `_metadata.json` (`2,971` B)
- `pu_bagging_random_forest_v1.0.0.joblib` (`3,247,347` B) + `_metadata.json` (`3,016` B)
- `registry.json` (`1,426` B)

Non-production artifacts (`ml/saved_models/archive/`, `ml/saved_models/experiments/`, `ml/training/`, `dataset/`) are excluded via `.vercelignore`.

## 2. Live Inference Verification

Executed `AuthSuspicionPredictor.predict()` (`ml/inference/auth_predictor.py`) across all 4 production models with `2` sample LANL-format records:
- `pu_bagging_random_forest`: `2` results, scores `[0.74, 0.2363]`
- `pu_bagging_decision_tree`: `2` results, scores `[0.8611, 0.0]`
- `isolation_forest`: `2` results, scores `[0.1001, 0.0935]`
- `frequency_baseline`: `2` results, scores `[11.3147, 10.8911]`

## 3. Bundle & Dependency Compatibility

- All packages in `requirements.txt` (`scikit-learn`, `pandas`, `numpy`, `joblib`, etc.) imported cleanly (`ALL_IMPORTS_OK`).
- Phase A Linux bundle measurement: `~417.59 MB` (`< 500 MB` Vercel Python Function uncompressed limit).

# Cyber Black LogX — Final Test Results

**Date:** 2026-12-19
Every result below was directly executed and observed in this session.

---

| Category | Check / Command | Status | Exact Observed Result |
| --- | --- | --- | --- |
| **Automated Test** | `cd backend; .\.venv\Scripts\python.exe -m pytest -q` | **PASSED** | `106 passed, 1 skipped in 34.24s` |
| **Automated Build** | `cd frontend; npm run build` | **PASSED** | `✓ 2166 modules transformed`, `✓ built in 8.72s` |
| **Automated Security** | `cd frontend; npm audit --omit=dev` | **PASSED** | `found 0 vulnerabilities` |
| **Live ML Inference** | `AuthSuspicionPredictor.predict()` across all `4` production models | **PASSED** | All `4` models (`pu_bagging_random_forest`, `pu_bagging_decision_tree`, `isolation_forest`, `frequency_baseline`) returned valid scores |
| **Static Inspection** | Frontend relative import & case-sensitivity scan (`72` files) | **PASSED** | `MISMATCHES: []`, `MISSING: []` |
| **Static Inspection** | `.vercelignore` runtime exclusion check | **PASSED** | `ACCIDENTALLY_IGNORED_RUNTIME_FILES: 0`, `REPORT_PREVIEW_INCLUDED: True` |
| **Static Inspection** | Python entrypoint & package imports (`api/index.py` + `requirements.txt`) | **PASSED** | `ALL_IMPORTS_OK`, `95` routes including `/api/health` |
| **Live Integration** | Supabase Storage (`log-uploads`, `avatars`) RLS test (Phase D) | **PASSED** | Both buckets `public=False`; User A upload `200`; User B cross-read `400` |
| **Not Tested** | Live Vercel deployment & live Vercel Preview E2E smoke test | **NOT TESTED** | Deferred per strict rule ("Do not deploy to Vercel") |

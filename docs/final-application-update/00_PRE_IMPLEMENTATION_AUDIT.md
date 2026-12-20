# Cyber Black LogX — Phase 0 Pre-Implementation Audit

**Date:** 2026-12-20  
**Scope:** Complete pre-implementation audit across all 10 Cyber Black LogX modules, backend services, ML inference pipeline, and database migrations `001`–`013`.  
**Baseline Verified:**
- Backend pytest suite: `121 passed, 1 skipped, 2 warnings` (`backend/tests/test_phase07_5_live_integration.py` skipped when `RUN_LIVE_SUPABASE_TESTS` is unset).
- Frontend production build: `npm run build` passed (`vite build`, 2170 modules transformed).
- Live Supabase schema status: Migrations `001`–`012` applied; Migration `013` (`013_backend_reliability_and_async_jobs.sql`) is **not** applied to live Supabase.

---

## 1. Module-by-Module Current State & Gap Analysis

### Module 1 — Dashboard (`frontend/src/pages/DashboardPage.jsx`, `backend/services/dashboard_service.py`)
- **Current State:** Renders Log Set-scoped KPI cards, Security Activity Overview chart, Threats by Severity distribution, Recent Security Events, and Quick Actions.
- **Status:** Operational. No structural changes needed beyond ensuring consistency with downstream updates.

### Module 2 — Log Analysis (`frontend/src/pages/LogAnalysisPage.jsx`, `backend/services/log_analysis_service.py`, `backend/routes/v1.py`)
- **Current State:** Supports `.log` and `.csv` upload (single/multi-file), Log Set creation/attachment, SHA-256 duplicate protection, `COMPLETED` / `COMPLETED_WITH_WARNINGS` / `FAILED` statuses, Sample Logs loader, and `LogJobDetailsView`.
- **Gap Identified:** `upload_and_process()` runs `ThreatDetectionEngine` automatically during upload, and `POST /api/v1/threat-detection/run` in `backend/routes/v1.py` calls `services["threat_detection"].run_detection(user_id)` without accepting `log_set_id` / `analysis_job_id`. `LogAnalysisPage.jsx` does not yet expose an explicit **Run Threat Detection** action button after analysis with clear idempotent status feedback (`Completed` / `No new detections` / `Failed`) and zero duplicate alert creation.

### Module 3 — Threat Detection (`frontend/src/pages/ThreatDetectionPage.jsx`, `frontend/src/components/threats/ThreatDetectionDetailsView.jsx`, `backend/services/threat_detection_service.py`)
- **Current State:** Log Set-level listing (`LogSetListTable`), inspection drill-down (`inspectedLogSet`), severity/status/search/sort filters, bulk analyst actions (`BulkActionToolbar`), ML Analysis tab, and `ThreatDetectionDetailsView`.
- **Gap Identified:** Suspicious IP indicators in `ThreatDetectionPage.jsx` / `ThreatDetectionDetailsView.jsx` do not yet offer an optional **"Investigate in Threat Intelligence"** navigation link (`/threat-intelligence?ip=...`) that pre-fills the IP without auto-executing external API calls.

### Module 4 — Threat Intelligence (`frontend/src/pages/ThreatIntelligencePage.jsx`, `backend/services/threat_intelligence/threat_intelligence_service.py`, `ip_validation_service.py`)
- **Current State:** Manual IPv4/IPv6 lookup with 3 separate cards (Overall Lookup Info, VirusTotal, AbuseIPDB), Log Set indicator extraction (`GET /api/v1/threat-intelligence/log-sets/<id>/indicators`), private/reserved IP classification, cooldown/quota handling, and lookup history.
- **Gaps Identified:**
  1. Manual lookup currently accepts only IPv4/IPv6 (`ip_validation_service.py`). Needs support for **Domain, URL, and File Hash** (MD5/SHA-1/SHA-256) validation and VirusTotal v3 lookup (while AbuseIPDB remains IP-only and marks non-IP types as not applicable).
  2. Query parameter `?ip=...` (or `?indicator=...`) pre-fill without auto-submitting external API calls.
  3. Missing **Individual Indicator PDF Export** (`GET /api/v1/threat-intelligence/<lookup_id>/export/pdf` using ReportLab + download button in the UI).

### Module 5 — Risk Assessment (`backend/services/threat_detection/risk_assessor.py`, `backend/services/risk_assessment_service.py`, `frontend/src/pages/RiskAssessmentPage.jsx`)
- **Current State:** Uses Risk Engine `v2.0.0` (`rf: 0–50`, `iso: 0–25`, `freq: 0–10`, `evidence: 0–15`; `CRITICAL >= 75`, `HIGH >= 50`, `MEDIUM >= 25`, `LOW < 25`), `infer_domain_applicability()`, Log Set-level risk overview, and event-level risk breakdown independent of Threat Intelligence.
- **Status:** Preserved intact. No formula changes permitted.

### Module 6 — Recommendations (`backend/services/recommendation_service.py`, `backend/services/log_set_service.py`, `frontend/src/pages/RecommendationsPage.jsx`)
- **Current State:** `RecommendationService.list_grouped_for_log_set()` groups recommendations by `(title, category)` and `LogSetService.update_investigation()` / `LogSetInvestigationPanel.jsx` manages Log Set investigation status, notes, and history.
- **Gaps Identified:**
  1. Grouping solely by `(title, category)` could merge recommendations that have different `matched_rule_ids` or rule rationales. Grouping key should include `tuple(sorted(matched_rule_ids))` so distinct rule/evidence sets remain separate.
  2. Needs **Ordered Investigation Steps** (`1..N`) derived dynamically from actual Log Set state (log analysis, threat detection, risk assessment, threat intelligence, recommendations, incidents) and clearly surfaced in the Log Set investigation view.

### Module 7 — Incident Management (`frontend/src/pages/IncidentManagementPage.jsx`, `backend/services/incident_management_service.py`)
- **Current State:** Log Set-scoped incident listing, severity distribution, incident creation from alerts, status workflow (`OPEN`, `INVESTIGATING`, `CONTAINED`, `RESOLVED`, `CLOSED`), assignment, notes, and activity history.
- **Status:** Operational. Preserved intact.

### Module 8 — Reports (`backend/services/report_service.py`, `frontend/src/pages/ReportsPage.jsx`, `frontend/src/components/reports/ReportPreviewView.jsx`)
- **Current State:** Supports 6 report types (`SECURITY_OVERVIEW`, `THREAT_DETECTION`, `LOG_ANALYSIS`, `INCIDENT_MANAGEMENT`, `RISK_ASSESSMENT`, `RECOMMENDATIONS`), `date_range` (`24h`, `7d`, `30d`, `custom`), `log_set_id`, PDF (ReportLab) and CSV export, and preview.
- **Gaps Identified:** Missing granular report filter controls in `ReportService._build_report_content()` and `ReportsPage.jsx` for:
  - Detection classification (`ALL` / `SUSPICIOUS` / `NORMAL` or `BASELINE`)
  - Severity (`ALL` / `CRITICAL` / `HIGH` / `MEDIUM` / `LOW`)
  - Detection status (`ALL` / `PENDING` / `REVIEWED` / `DISMISSED` / `INVESTIGATED`)
  - Incident status (`ALL` / `OPEN` / `INVESTIGATING` / `CONTAINED` / `RESOLVED` / `CLOSED`)
  And ensuring the generated PDF/CSV and preview reflect the exact filtered scope.

### Modules 9 & 10 — Profile & Settings
- **Current State:** Profile management (with Username, Avatar via Supabase Storage in prod / local in dev, Google OAuth) and Settings preferences. Preserved intact.

---

## 2. Migration 013 Security & Compatibility Review (Proposal Only — Do Not Execute)

Inspecting `backend/database/migrations/013_backend_reliability_and_async_jobs.sql`:
1. **`delete_analysis_job_atomic` (`SECURITY DEFINER`):**
   - **Finding 1:** Missing `SET search_path = public, pg_temp` on the function definition, which is a PostgreSQL `SECURITY DEFINER` search-path hijacking risk.
   - **Finding 2:** Missing explicit `REVOKE ALL ON FUNCTION public.delete_analysis_job_atomic(uuid, uuid) FROM PUBLIC;` and `GRANT EXECUTE ON FUNCTION public.delete_analysis_job_atomic(uuid, uuid) TO service_role;`.
2. **`public.ti_provider_state`:**
   - **Finding 3:** RLS is not enabled (`ALTER TABLE public.ti_provider_state ENABLE ROW LEVEL SECURITY;`). Because it is a system-level provider cooldown/quota table, enabling RLS without permissive `anon`/`authenticated` policies ensures only `service_role` (which bypasses RLS) can read/write it.
3. **Live Compatibility Constraint:** Because Migration `013` is not yet applied in live Supabase, all live repository queries (e.g., `LogSetService.get_log_sets_overview()`) must continue projecting only `001`–`012` columns unless guarded.

---

## 3. Implementation Plan Summary

1. **Log Analysis + Threat Detection:** Add `log_set_id` / `analysis_job_id` support to `POST /api/v1/threat-detection/run` and `ThreatDetectionService.run_detection()`, plus an explicit **Run Threat Detection** button and truthful status feedback in `LogAnalysisPage.jsx` without duplicating alerts.
2. **Threat Detection -> Threat Intelligence:** Add optional **"Investigate IP in Threat Intelligence"** navigation on suspicious IPs (`/threat-intelligence?ip=...`) with zero automatic external API calls.
3. **Threat Intelligence:** Add Domain, URL, and File Hash validation & VirusTotal v3 lookup support, `?ip=` pre-fill without auto-execution, and **Individual Indicator PDF Export** (`GET /api/v1/threat-intelligence/<lookup_id>/export/pdf`).
4. **Recommendations:** Refine grouping key to `(title, category, tuple(sorted(matched_rule_ids)))` and add state-derived ordered **Investigation Steps** in `LogSetService` / `RecommendationsPage.jsx`.
5. **Reports:** Extend `ReportService` and `ReportsPage.jsx` with classification, severity, detection status, and incident status filters, reflected identically in preview, PDF, and CSV exports.
6. **Verification & Final Report:** Add/update pytest tests, run `pytest -rs -q` and `npm run build`, and write `docs/FINAL_APPLICATION_UPDATE_REPORT.md`.

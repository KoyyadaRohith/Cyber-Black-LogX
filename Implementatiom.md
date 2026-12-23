# Cyber Black LogX — Complete Project Implementation Report

**Academic Project Title:** *Intelligent Security Log Analysis and Incident Recommendation System Using Decision Tree and Random Forest*  
**Repository:** https://github.com/KoyyadaRohith/Cyber-Black-LogX  
**Branch / Latest Verified Commit:** `main` @ `e34ab59`

---

## 1. Implementation Overview

**Cyber Black LogX** is implemented as a full-stack Security Operations Center (SOC) web platform that unifies security log ingestion, machine-learning threat detection, external threat intelligence enrichment, risk assessment, rule-grounded security recommendations, incident lifecycle management, and enterprise monochrome PDF reporting into a single **Log Set-centric** workflow.

The application follows a clean layered architecture:

- **Presentation Layer (`frontend/`):** React 18 + Vite 6 single-page application using Bootstrap 5, Lucide icons, Recharts, Axios, React Router 7, and the Supabase JS client.
- **API & Application Layer (`backend/` & `api/`):** Python Flask 3 REST API (112 registered routes) with JWT/JWKS authentication middleware, service layer orchestration, repository pattern, and a Vercel Python WSGI entrypoint (`api/index.py`).
- **Machine Learning Layer (`ml/`):** Production inference pipeline combining PU-Bagging Random Forest, PU-Bagging Decision Tree, Isolation Forest, and a Frequency Baseline backed by 11 versioned artifacts (`v1.0.0`) in `ml/saved_models/production/`.
- **Data, Auth & Storage Layer (Supabase):** Managed PostgreSQL database with 14 ordered SQL migrations, Row Level Security (RLS), Supabase Auth, and private Storage buckets (`log-uploads` and `avatars`).
- **External Enrichment:** VirusTotal API v3 and AbuseIPDB API v2 for eligible public IP addresses, with strict private/special-purpose IP classification and lookup skipping.

---

## 2. System Architecture

```mermaid
flowchart TB
    User["SOC Analyst (Browser)"] --> FE["React 18 + Vite 6 SPA\n(frontend/dist)"]
    FE -- "HTTPS /api/*" --> WSGI["Vercel Serverless WSGI\n(api/index.py -> Flask create_app)"]
    FE -- "Supabase Auth (Login/OAuth/Session)" --> Auth["Supabase Auth"]

    WSGI --> MW["Auth Middleware\n(JWT / JWKS Verification & RBAC)"]
    MW --> Services["Flask Service Layer\n(19 Core Services + 4 Domain Packages)"]

    Services --> Repo["SupabaseRepository\n(Retry + Query-Builder Factory)"]
    Repo --> DB["Supabase PostgreSQL\n(14 Migrations + RLS)"]
    Services --> Storage["StorageService\n(Private Buckets: log-uploads, avatars)"]
    Services --> Queue["AnalysisQueueService\n(Durable DB Task Queue)"]

    Services --> ML["ThreatDetectionEngine\n(ml/saved_models/production v1.0.0)"]
    Services --> TI["ThreatIntelligenceService\n(ip_validation_service + Cache)"]
    TI -- "Public IPs only" --> VT["VirusTotal API v3"]
    TI -- "Public IPs only" --> AB["AbuseIPDB API v2"]
    Services --> PDF["ReportService\n(ReportLab Monochrome A4 PDF)"]
```

---

## 3. Technology Stack

| Layer | Technology | Version / Spec | Purpose |
|---|---|---|---|
| Frontend Framework | React | `^18.3.1` | Component-based SPA UI |
| Build Tool | Vite | `^6.0.7` | Fast HMR dev server & chunked production builds |
| Routing | React Router DOM | `^7.1.1` | Protected routes, lazy-loaded modules, OAuth callback |
| HTTP Client | Axios | `^1.7.9` | API requests, Bearer token injection, single-flight refresh |
| UI & Styling | Bootstrap + Custom CSS | `^5.3.3` | Clean white SOC interface, responsive layouts |
| Icons & Charts | Lucide React / Recharts | `^0.469.0` / `^2.15.0` | UI icons and interactive charts |
| Backend Framework | Flask + Flask-CORS | `>=3.0.0` / `>=5.0.0` | REST API (`112` routes), CORS, request guards |
| Auth & Crypto | PyJWT[crypto] | `>=2.9.0` | Backend JWT/JWKS token verification |
| Database / Auth / Storage | Supabase | `>=2.10.0` | PostgreSQL, RLS, Auth, private object storage |
| HTTP Client (Backend) | HTTPX | `>=0.27.0` | Pooled external calls with timeouts |
| ML & Data Processing | scikit-learn, pandas, numpy, joblib | `1.9.1`, `>=2.2.0`, `2.4.6`, `1.6.0` | Preprocessing, inference, artifact loading |
| PDF Reporting | ReportLab | `>=4.2.0` | Strict monochrome A4 PDF security reports |
| WSGI Servers | Gunicorn / Waitress | `>=22.0.0` / `>=3.0.0` | Optional persistent server execution |
| Hosting | GitHub + Vercel | Root `vercel.json` | Unified frontend + serverless Flask deployment |

---

## 4. Repository Structure

| Path | Responsibility |
|---|---|
| `api/index.py` | Vercel Python Serverless WSGI entrypoint wrapping Flask `create_app()`. |
| `vercel.json` | Root deployment config building `frontend/dist` and routing `/api/(.*)` → `/api/index.py` and `/(.*)` → `/index.html`. |
| `requirements.txt` | Root Python dependencies pinned for Vercel deployment (`scikit-learn==1.9.1`, `numpy==2.4.6`, `joblib==1.6.0`). |
| `.vercelignore` | Excludes `dataset/` (~14.45 GB), `.venv/`, uploads, tests, docs, `.env`, and non-production models. |
| `backend/app.py` | Flask application factory, CORS configuration, `X-Request-ID` & `X-Response-Time-Ms` headers, route registration. |
| `backend/config.py` | Environment-based configuration (`DevelopmentConfig`, `ProductionConfig`, `TestingConfig`), 105 MB body cap, secret validation. |
| `backend/middleware/` | Authentication middleware (`auth_middleware.py`) for token verification and role enforcement. |
| `backend/routes/` | `health.py`, `info.py`, `datasets.py`, `threat_intelligence_routes.py`, `v1.py`. |
| `backend/database/` | `supabase_client.py`, `repositories/supabase_repository.py`, and `migrations/` (`001`–`013`). |
| `backend/services/` | Core services (`log_analysis_service`, `analysis_queue_service`, `log_set_service`, `threat_detection_service`, `risk_assessment_service`, `recommendation_service`, `incident_management_service`, `report_service`, `dashboard_service`, `profile_service`, `settings_service`, `storage_service`, `auth_service`, `audit_service`, `feedback_service`). |
| `backend/services/threat_detection/` | `detector.py`, `risk_assessor.py`, `alert_builder.py` wrapping the ML engine and reconciling detection status with risk level. |
| `backend/services/threat_intelligence/` | `ip_validation_service.py` (10-category IP classifier) and `threat_intelligence_service.py` (provider orchestration, caching, cooldown, internal evidence). |
| `backend/services/security_recommendations/` | Rule-grounded recommendation generation tied to detections and risk. |
| `backend/services/dataset_inspection/` | Dataset inspection utilities for LANL and SOCBED validation. |
| `backend/tests/` | Automated pytest suite (`139 passed, 1 skipped`). |
| `ml/inference/` | Runtime predictors (e.g., `auth_predictor.py`) used by `ThreatDetectionEngine`. |
| `ml/saved_models/production/` | 11 versioned `v1.0.0` model, preprocessor, schema, metadata, and registry files (`~5.36 MB`). |
| `frontend/src/pages/` | 20 React pages covering public site, auth flows, and all 10 SOC modules. |
| `frontend/src/components/` | Modular UI views (`auth/`, `common/`, `incidents/`, `logs/`, `recommendations/`, `reports/`, `threats/`), including `ErrorBoundary.jsx`. |
| `frontend/src/services/` | `api.js` (Axios client + single-flight token refresh + error normalization) and `supabase.js`. |
| `frontend/src/context/` | Auth, Settings, and `LogSetContext` state providers. |

---

## 5. Module-by-Module Implementation

### 5.1 Authentication, Profile & Settings
- **Frontend:** `Login.jsx`, `Register.jsx`, `ForgotPassword.jsx`, `ResetPassword.jsx`, `AuthCallbackPage.jsx`, `ProfilePage.jsx`, `SettingsPage.jsx`.
- **Backend:** `auth_service.py`, `profile_service.py`, `settings_service.py`, `auth_middleware.py`.
- **Key Implementation Details:**
  - Supabase Auth handles email/password login, registration, password reset, and Google OAuth (`/auth/callback` isolated from landing layout).
  - Single-flight token refresh (`refreshPromise`) in `frontend/src/services/api.js` prevents refresh-token race conditions across concurrent `401` responses.
  - Thread-safe `SlidingWindowRateLimiter` protects authentication endpoints.
  - `ProfileService` merges JSONB preference sections so saving Profile updates does not overwrite Settings preferences.
  - Backend never exposes raw Supabase exceptions or secrets to clients.

### 5.2 SOC Dashboard
- **Frontend:** `DashboardPage.jsx`.
- **Backend:** `dashboard_service.py`.
- **Implementation:** Displays live aggregated KPIs (total logs, evaluated events, suspicious findings, active incidents, pending recommendations), severity breakdowns, and recent activity grounded in database records with date filtering and zero fabricated metrics.

### 5.3 Log Analysis & Log Set Architecture
- **Frontend:** `LogAnalysisPage.jsx`, `LogJobDetailsView.jsx`, `LogSetListTable.jsx`.
- **Backend:** `log_analysis_service.py`, `analysis_queue_service.py`, `log_set_service.py`, `storage_service.py`.
- **Implementation:**
  - Supports structured security log uploads (CSV/JSONL/log/txt) with strict extension, MIME, and size validation.
  - Added CSV field alias normalization (`timestamp_utc`, `event_timestamp`, `event_category`, `simulated_attack_pattern`, `event_outcome`, `detection_reason`, `failure_reason`, `threat_intel_note`, and `event_id` fallback for `record_id`).
  - Preserves every uploaded row safely even when duplicate record IDs occur.
  - Every upload is tracked via a durable DB-backed queue (`analysis_task_queue`) and linked to a persistent **Log Set** identity shared across all downstream modules.
  - In production (`FLASK_ENV=production` or `STORAGE_BACKEND=supabase`), raw files and avatars are stored in private user-scoped Supabase Storage buckets (`log-uploads`, `avatars`) with path-traversal protection and signed upload URL support.

### 5.4 Threat Detection (ML Pipeline)
- **Frontend:** `ThreatDetectionPage.jsx`, `ThreatDetectionDetailsView.jsx`.
- **Backend:** `threat_detection_service.py`, `threat_detection/detector.py`, `threat_detection/risk_assessor.py`, `threat_detection/alert_builder.py`.
- **Implementation:**
  - Shared `ThreatDetectionEngine` loads production artifacts (`v1.0.0`) from `ml/saved_models/production/` (supports optional `ML_PRODUCTION_DIR` override) without silent mock fallbacks.
  - Runs three complementary predictors (`pu_bagging_random_forest`, `isolation_forest`, `frequency_baseline`) plus `auth_preprocessor_v1.0.0.joblib` over validated records (`record_id`, integer epoch `event_time`, `src_user`, `dst_user`, `src_computer`, `dst_computer`, `auth_type`, `logon_type`, `auth_orientation`, `success_or_failure`).
  - Explicit handling of `NaN`/non-finite scores prevents invalid outputs from silently becoming `LOW`/`BASELINE`.
  - Records and alerts are matched strictly by `record_id` (not positional `zip()`), ensuring filtered alerts never misalign ML scores.
  - Fixed `LOW` + `SUSPICIOUS` consistency across `detector.py`, `risk_assessor.py`, and `alert_builder.py`.
  - Direct deep-link from Threat Detection event rows to `/threat-intelligence?logSetId=...&logSetName=...&ip=...`.

### 5.5 Threat Intelligence & Private IP Classification
- **Frontend:** `ThreatIntelligencePage.jsx`.
- **Backend:** `threat_intelligence_routes.py`, `threat_intelligence/ip_validation_service.py`, `threat_intelligence/threat_intelligence_service.py`.
- **Implementation:**
  - Shared thread-safe service instance preserves provider cooldown state and in-flight deduplication across requests.
  - `classify_ip()` uses Python's `ipaddress` library (including IPv4-mapped IPv6 unwrapping) to classify every IP into 10 categories: `PUBLIC`, `PRIVATE_INTERNAL`, `LOOPBACK`, `LINK_LOCAL`, `RESERVED`, `DOCUMENTATION`, `MULTICAST`, `UNSPECIFIED`, `SPECIAL_PURPOSE`, and `INVALID`.
  - **Private / Non-Public IPs** skip VirusTotal and AbuseIPDB completely, report `N/A` for external scores (`N/A ≠ zero risk`), display `PRIVATE / INTERNAL` / `INTERNAL NETWORK`, and aggregate internal activity evidence directly from parsed log records and alerts in a single pass (`O(P + A)`).
  - **Public IPs** query VirusTotal API v3 and AbuseIPDB API v2 independently with caching, timeouts, failure isolation, and `last_queried` timestamps.
  - Log Set summary includes `malicious_ip_count` and `suspicious_ip_count`. Public IPs are sorted first in the UI table, with a dedicated Internal Network Classification & Activity Evidence card.

### 5.6 Risk Assessment
- **Frontend:** `RiskAssessmentPage.jsx`.
- **Backend:** `risk_assessment_service.py`, `threat_detection/risk_assessor.py`.
- **Implementation:** Combines ML detection scores, severity levels, and threat intelligence evidence into structured risk classifications and contributing factor explanations. Explicitly distinguishes anomaly/suspicion scores from calibrated attack probabilities.

### 5.7 Security Recommendations
- **Frontend:** `RecommendationsPage.jsx`, `RecommendationDetailsView.jsx`.
- **Backend:** `recommendation_service.py`, `security_recommendations/`.
- **Implementation:** Generates rule-grounded remediation recommendations linked to detections, Log Sets, and incidents, complete with priority ordering, status tracking, and bulk action support.

### 5.8 Incident Management
- **Frontend:** `IncidentManagementPage.jsx`, `IncidentDetailsView.jsx`.
- **Backend:** `incident_management_service.py`, `incident_service.py`.
- **Implementation:**
  - All `PUT`/`PATCH` status updates route through `IncidentManagementService` to enforce valid transitions, closed timestamps, and activity history logging.
  - Batched profile lookups optimize incident serialization.
  - Simplified Source Log Set selector displays the Log Set name cleanly; `Review Status` displays `Pending` in green when `OPEN`; raw CSV dump block was removed from the detail view.

### 5.9 Reports & Monochrome PDF Generation
- **Frontend:** `ReportsPage.jsx`, `ReportPreviewView.jsx`.
- **Backend:** `report_service.py`.
- **Implementation:**
  - **Log Set Scope** dynamically filters by the selected Date Range (`LogSetContext` limit raised to `100`).
  - **CSV Export Removed:** Locked report export format to **PDF**.
  - **Report List UX:** Renamed table column `Period` → `Date Range`, renamed row action `Preview` → `Open`, and disabled auto-redirect on generate so analysts open reports manually.
  - **Web Preview (`ReportPreviewView.jsx`):** Color-coded KPI cards, semantic status/severity badges, Recharts bar visualization, and ordered module sections. Added **Preview PDF** button immediately to the left of **Download PDF** (opens PDF blob in a new tab).
  - **Monochrome PDF Export (`export_report_pdf`):** Strict black-and-white A4 portrait layout (`#111111`, `#222222`, `#444444`, `#777777`, `#D9D9D9`, `#E5E5E5`, `#F5F5F5`, `#FFFFFF`) powered by ReportLab with:
    1. Running header/footer and `Page X of Y` `_NumberedCanvas`.
    2. Title/Cover block with Report ID, reporting period, timestamp, type, and classification.
    3. Executive Summary & equal-height KPI cards (`rowHeights=[22, 25]`).
    4. Security Overview with monochrome `VerticalBarChart`.
    5. Threat Detection Findings, Threat Intelligence (preserving `PRIVATE / INTERNAL` & `N/A` rules), Risk Assessment, Incident Management, Recommendations, and Conclusions/Limitations.

---

## 6. Database & Migration Architecture

All database changes are tracked in 14 sequential SQL migrations under `backend/database/migrations/`:

1. `001_initial_schema.sql` — Core tables and relationships.
2. `002_rls_policies.sql` — Row Level Security policies.
3. `003_profiles_username_and_avatar.sql` — Username and avatar support.
4. `003_role_grants.sql` — Initial role grants.
5. `004_log_analysis_phase09_2.sql` — Log analysis jobs and parsed log records.
6. `005_recommendations_phase09_5.sql` — Security recommendations table.
7. `006_incident_management_phase09_6.sql` — Incidents, notes, and activity history.
8. `007_reports_phase09_7.sql` — Security reports table.
9. `008_profile_phase09_8.sql` — Profile metadata & preferences.
10. `009_threat_intelligence_phase.sql` — Threat intelligence lookups & cache.
11. `010_role_grants_phase09.sql` — Updated phase 09 role permissions.
12. `011_supabase_storage_buckets.sql` — Private Storage buckets configuration.
13. `012_log_sets_architecture.sql` — Persistent Log Sets linking all modules.
14. `013_backend_reliability_and_async_jobs.sql` — Durable `analysis_task_queue` and user-scoped cascade-delete helpers.

No destructive `DROP TABLE`, `DROP COLUMN`, or `TRUNCATE` statements are present.

---

## 7. Production ML Artifacts (`ml/saved_models/production/`)

All 11 production inference files are tracked in Git (`~5.36 MB` models + schema/metadata):

| Artifact | Purpose |
|---|---|
| `registry.json` | Model registry (`v1.0.0`, default: `pu_bagging_random_forest`) |
| `feature_schema_v1.0.0.json` | Expected input feature definitions |
| `auth_preprocessor_v1.0.0.joblib` | Fitted preprocessing pipeline |
| `pu_bagging_random_forest_v1.0.0.joblib` + `_metadata.json` | Primary PU-Bagging Random Forest classifier |
| `pu_bagging_decision_tree_v1.0.0.joblib` + `_metadata.json` | PU-Bagging Decision Tree classifier |
| `isolation_forest_v1.0.0.joblib` + `_metadata.json` | Unsupervised anomaly detection model |
| `frequency_baseline_v1.0.0.joblib` + `_metadata.json` | Frequency-based baseline detector |

Total footprint included in Vercel bundle: **`backend/` = 0.75 MB**, **`ml/` = 10.37 MB**.

---

## 8. Security & Reliability Controls

- **Authentication & Authorization:** Supabase Auth + backend JWT/JWKS verification middleware (`@require_auth`) + user ownership filtering + PostgreSQL RLS.
- **Secret Hygiene:** `.env` files, API keys, service-role keys, datasets (~14.45 GB), and local uploads are excluded via `.gitignore` and `.vercelignore`. Zero real secrets or hardcoded `localhost:5000` URLs exist in `frontend/src/` or tracked source files.
- **Upload & Path Security:** 105 MB backend request cap, extension/MIME checks, filename sanitization, user-scoped object path verification (`verify_user_object_path`), and safe `ErrorBoundary` wrapping the React app tree.
- **Error Handling & Resilience:** Standardized API error extraction (`detail` / `message` / `error`), bounded retries with rebuilt Supabase queries (`SupabaseRepository._execute`), request correlation via `X-Request-ID`, timing via `X-Response-Time-Ms`, and `ProductionConfig.DEBUG = False`.

---

## 9. Verification & Test Results

| Check | Command | Result |
|---|---|---|
| Backend Test Suite | `backend\.venv\Scripts\python.exe -m pytest backend\tests -q` | **139 passed, 1 skipped** (exit code `0`) |
| Python Dependency Check | `backend\.venv\Scripts\python.exe -m pip check` | **No broken requirements found.** |
| Frontend Production Build | `npm --prefix frontend run build` | **Passed** (`2170 modules`, `13.91s`) |
| Vercel WSGI Entrypoint | `import api/index.py` | **OK (`app 112 routes`)** |
| Real ML Inference Smoke Test | `ThreatDetectionEngine().detect([...])` | **OK (`status: SUSPICIOUS`)** |
| Secret & Git Hygiene Scan | `git ls-files` + `Select-String` | **PASS (0 real secrets or datasets tracked)** |

---

## 10. Vercel-Only Deployment Architecture & Setup

The repository is configured for single-project **GitHub + Vercel** deployment backed by **Supabase**:

- **Vercel Root Directory:** `.` (repository root)
- **Root `vercel.json`:**
  - `installCommand`: `cd frontend && npm install`
  - `buildCommand`: `cd frontend && npm run build`
  - `outputDirectory`: `frontend/dist`
  - `functions["api/index.py"].includeFiles`: `{backend/**,ml/**}`
  - Rewrites: `/api/(.*)` → `/api/index.py` and `/(.*)` → `/index.html`
- **Same-Origin API:** `frontend/src/services/api.js` defaults to `/api` when `VITE_API_BASE_URL` is unset.
- **Required Production Environment Variables:**
  - *Frontend (public):* `VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY`
  - *Backend (server-only, never `VITE_*`):* `FLASK_ENV=production`, `STORAGE_BACKEND=supabase`, `SECRET_KEY`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY` (or `SUPABASE_SECRET_KEY`), `SUPABASE_JWT_SECRET`, `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `FRONTEND_URL`.

### Known Platform Limitations
1. **Vercel 4.5 MB Direct Request Body Limit:** Larger log files should use the existing Supabase Storage signed upload URL flow.
2. **Serverless Cold Starts & Timeouts:** First invocation loads Python ML libraries and `.joblib` models; keep batch operations bounded.
3. **In-Memory Rate Limiter:** `SlidingWindowRateLimiter` operates per serverless container instance rather than globally across concurrent instances.
4. **Live Test Coverage:** 1 live Supabase integration test in `pytest` is skipped without dedicated test-environment credentials.
5. **Live Vercel Trigger:** The `vercel` CLI is not authenticated in this environment; import `KoyyadaRohith/Cyber-Black-LogX` (`main`, Root Directory `.`) in the Vercel dashboard to complete the live deployment.

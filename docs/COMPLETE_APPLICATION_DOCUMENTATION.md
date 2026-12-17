# Cyber Black LogX — Complete Application Documentation

**Document Version:** 1.0  
**Last Updated:** 2026-12-17  
**Companion Document:** [COMPLETE_APPLICATION_WORKFLOW.md](./COMPLETE_APPLICATION_WORKFLOW.md)

---

## 1. Project Overview

- **Project Name:** Cyber Black LogX
- **Full Academic Project Title:** *CYBER BLACK LOGX — Intelligent Security Log Analysis and Incident Recommendation System*
- **Project Introduction:** Cyber Black LogX is a full-stack Security Operations Center (SOC) web platform designed to ingest authentication and security logs, detect anomalous or suspicious authentication behavior using multi-model Machine Learning (ML), enrich suspicious Internet Protocol (IP) indicators with Threat Intelligence (TI), prioritize operational investigation risk, generate evidence-grounded remediation recommendations, manage incident lifecycles, and export audit-ready reports.
- **Problem Statement:** Security teams and analysts face high volumes of authentication telemetry (such as Windows Kerberos/NTLM events) where labeled attack data is scarce (Positive-Unlabeled setting), manual log triage is slow, and disconnected tools lack unified risk prioritization, recommendation guidance, and incident tracking.
- **Project Objectives:**
  1. Provide secure multi-format log ingestion (`.log`, `.csv`, `.txt`) with strict validation and causal parsing.
  2. Combine Positive-Unlabeled (PU) Bagging Random Forest, Isolation Forest, and Frequency Baseline models into a transparent multi-model detection engine.
  3. Enrich suspicious public IP addresses via VirusTotal and AbuseIPDB with caching, private-IP filtering, and circuit-breaker resilience.
  4. Translate detection findings into operational investigation priorities (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and rule-grounded SOC recommendations.
  5. Enforce strict per-user data isolation using Supabase Authentication, JSON Web Token (JWT) verification, and PostgreSQL Row Level Security (RLS).
- **Proposed Solution & Scope:** A decoupled Single Page Application (SPA) frontend (React + Vite) communicating over HTTPS/JSON with a Flask REST API backend backed by Supabase PostgreSQL, Supabase Auth, and a local `joblib`-serialized ML model registry.
- **Target Users & Real-World Application:** SOC Tier-1/Tier-2 analysts, security engineers, and administrators triaging enterprise authentication logs, investigating lateral movement / credential abuse indicators, and generating compliance/incident reports.

---

## 2. System Architecture

Cyber Black LogX follows a three-tier decoupled architecture:

```mermaid
flowchart LR
    User["SOC Analyst / Admin Browser"] -->|"HTTPS (React SPA)"| Frontend["Frontend: React 18 + Vite 6"]
    Frontend -->|"Supabase JS SDK (Auth / OAuth)"| SupaAuth["Supabase Auth (Email + Google OAuth)"]
    Frontend -->|"Axios + Bearer JWT (/api/*)"| Backend["Backend: Flask 3 REST API (Gunicorn / Waitress)"]
    Backend -->|"JWKS Verify (ES256 / RS256)"| SupaAuth
    Backend -->|"PostgREST (Service Role + user_id filter)"| SupaDB["Supabase PostgreSQL + RLS"]
    Backend -->|"In-Process Inference"| ML["ML Engine (PU-Bagging RF, Isolation Forest, Freq Baseline)"]
    Backend -->|"HTTPS (httpx + Circuit Breaker)"| TI["Threat Intel Providers (VirusTotal v3, AbuseIPDB v2)"]
    Backend -->|"Local Persistent Volume"| Disk["File Storage (UPLOAD_ROOT, AVATAR_UPLOAD_ROOT)"]
```

- **Frontend Architecture (`frontend/`):** React 18 SPA using React Router v7 with route-level `React.lazy` code-splitting, `AuthContext` (session/profile state), `SettingsContext` (`density`, `reduced_motion`, `sidebar_collapsed`, `timezone`, `date_format`, `table_page_size`), and a centralized Axios client (`api.js`) featuring single-flight 401 token refresh (`refreshSessionSingleFlight`).
- **Backend Architecture (`backend/`):** Flask application factory (`create_app` in `backend/app.py`) registering 5 blueprints (`health_bp`, `info_bp`, `datasets_bp`, `v1_bp`, `ti_bp`), structured JSON error handlers (`error_handlers.py`), `ProxyFix` reverse-proxy support, HTTP security headers, and `@require_auth`/`@require_role` middleware.
- **Database Architecture (`backend/database/`):** Supabase PostgreSQL accessed via `SupabaseRepository` (`backend/database/repositories/supabase_repository.py`), which enforces explicit `user_id` scoping on all queries and implements bounded exponential-backoff-with-jitter retries on transient errors.
- **Authentication Architecture:** Supabase Auth issues `ES256`/`RS256` JWTs; the Flask backend verifies signatures locally via `PyJWKClient` against `/.well-known/jwks.json` (with `get_user` fallback) and resolves `profiles` rows.
- **ML Architecture (`ml/` & `backend/services/threat_detection/`):** `ThreatDetectionEngine` loads production artifacts from `ml/saved_models/production/`, shares a single `auth_preprocessor_v1.0.0.joblib` instance across three predictors, computes causal `< event_time` features, and aggregates model tiers into `RiskAssessmentEngine` and `SecurityRecommendationEngine`.
- **Threat Intelligence Architecture (`backend/services/threat_intelligence/`):** Singleton `ThreatIntelligenceService` coordinates `VirusTotalService` and `AbuseIPDBService` (extending `BaseThreatIntelProvider` with pooled `httpx.Client`, timeouts, retries, and cooldowns) and `IntelligenceCacheService`.

---

## 3. Technology Stack

| Layer | Technology | Version / Spec | Purpose in Cyber Black LogX |
|---|---|---|---|
| **Frontend UI** | React, React DOM | `^18.3.1` | Component-based SPA rendering |
| **Build & Bundling** | Vite, `@vitejs/plugin-react` | `^6.0.7`, `^4.3.4` | Dev server, `/api` proxy, `manualChunks` production bundling |
| **Routing** | `react-router-dom` | `^7.1.1` | Client-side routing and protected route guards |
| **Styling & Icons** | Bootstrap 5, Custom CSS (`index.css`), `lucide-react` | `^5.3.3`, `^0.469.0` | Responsive layout utilities, custom glassmorphism/lavender styling, SVG icons |
| **Data Visualization** | Recharts | `^2.15.0` | Area/line timelines, bar charts, and risk distribution donut charts |
| **HTTP & Auth Client** | Axios, `@supabase/supabase-js` | `^1.7.9`, `^2.49.1` | API client with 401 refresh interceptor; Supabase Auth & OAuth client |
| **Backend Web** | Python, Flask, Flask-Cors, Werkzeug | `3.11+`, `>=3.0.0`, `>=5.0.0` | REST API blueprints, CORS, `ProxyFix`, HTTP exception handling |
| **WSGI Servers** | Gunicorn (Linux), Waitress (Windows) | `>=22.0.0`, `>=3.0.0` | Production multi-worker/threaded WSGI serving |
| **Database & Auth SDK** | `supabase`, `postgrest`, `PyJWT[crypto]` | `2.34.1`, `>=2.9.0` | PostgREST DB access, Auth admin API, JWKS JWT verification |
| **HTTP Client (Backend)** | `httpx` | `>=0.27.0` (`0.28.1`) | Pooled HTTPS requests to VirusTotal and AbuseIPDB |
| **Machine Learning** | `scikit-learn`, `pandas`, `numpy`, `joblib` | `>=1.5.0`, `>=2.2.0`, `>=1.26.0`, `>=1.4.0` | Preprocessing (`ColumnTransformer`), PU-Bagging RF, Isolation Forest, serialization |
| **PDF Generation** | `reportlab` | `>=4.2.0` | In-memory PDF generation for security and incident reports |
| **Testing & Env** | `pytest`, `python-dotenv` | `>=8.3.0`, `>=1.0.1` | Unit/integration test suite and `.env` loading |

*(Note: Tailwind CSS is not used; styling is implemented with Bootstrap 5 and custom CSS in `frontend/src/index.css`.)*

---

## 4. Complete Project Directory Structure

```text
Cyber Black LogX/
├── backend/
│   ├── app.py                              # Flask factory (CORS, ProxyFix, security headers)
│   ├── config.py                           # DevelopmentConfig, TestingConfig, ProductionConfig
│   ├── Procfile                            # Gunicorn startup when deployed from backend/
│   ├── requirements.txt                    # Python dependencies
│   ├── database/
│   │   ├── supabase_client.py              # Singleton Supabase client + SyncClientOptions
│   │   ├── repositories/supabase_repository.py # User-scoped CRUD + query-factory retries
│   │   └── migrations/                     # 11 SQL files (001 through 010)
│   ├── middleware/auth_middleware.py       # JWKS JWT verification, @require_auth, @require_role
│   ├── routes/                             # health.py, info.py, datasets.py, v1.py, threat_intelligence_routes.py
│   ├── services/
│   │   ├── *.py                            # Core domain services (auth, profile, dashboard, log_analysis, alert, etc.)
│   │   ├── threat_detection/               # detector.py, risk_assessor.py, recommender.py, alert_builder.py
│   │   ├── threat_intelligence/            # threat_intelligence_service.py, base_provider.py, virustotal, abuseipdb, cache
│   │   └── dataset_inspection/             # 14 dataset inspection modules (1 API, 13 CLI/test)
│   ├── uploads/                            # Local log & avatar storage (gitignored)
│   └── tests/                              # 30 pytest files (unit, API, security, ML, regression)
├── frontend/
│   ├── vercel.json                         # Vercel SPA rewrite rules
│   ├── vite.config.js                      # Vite config, manualChunks, /api proxy, autoStartFlaskBackend
│   ├── package.json                        # NPM manifest
│   └── src/
│       ├── App.jsx, main.jsx, index.css
│       ├── routes/AppRoutes.jsx            # Lazy-loaded routes
│       ├── context/                        # AuthContext.jsx, SettingsContext.jsx
│       ├── hooks/                          # useAuth, useDebouncedValue, useAuthenticatedAvatarUrl, useActiveSection
│       ├── services/                       # api.js, supabase.js
│       ├── pages/                          # 10 module pages, 5 auth pages, 5 public landing pages
│       └── components/                     # auth, common, incidents, landing, layout, logs, recommendations, reports, risk, threats
├── ml/
│   ├── preprocessing/                      # auth_feature_engineering.py
│   ├── training/ & evaluation/             # Offline training & evaluation scripts
│   ├── inference/auth_predictor.py         # AuthSuspicionPredictor
│   └── saved_models/production/            # 11 serialized model/registry files (~5.3 MB, gitignored)
├── dataset/                                # LANL/SOCBED raw, processed, training & report artifacts (~14.45 GB, gitignored)
├── scripts/                                # Offline dataset inspection & model training CLI scripts
├── reports/model_evaluation/               # Model evaluation JSON/CSV summaries
├── docs/                                   # Project guides, audit reports, and master documentation
├── Procfile                                # Root Gunicorn WSGI entrypoint
├── .env.example                            # Backend environment template
└── .gitignore                              # Exclusions for .env, uploads, datasets, models, dist, caches
```

---

## 5. Application Modules

| # | Module | Frontend Page & Components | Backend Service | Primary Tables | Key Operations & Validation |
|---|---|---|---|---|---|
| 1 | **Dashboard** | `DashboardPage.jsx` | `DashboardService` | `log_analysis_jobs`, `detection_alerts`, `incidents`, `security_recommendations`, `parsed_log_records` | Aggregates KPIs (`limit=1000` consistent across summary & risk distribution), 24h/7d/30d timeline, recent alerts & incidents. |
| 2 | **Log Analysis** | `LogAnalysisPage.jsx`, `LogJobDetailsView.jsx` | `LogAnalysisService` | `log_analysis_jobs`, `parsed_log_records`, `detection_alerts`, `security_recommendations` | Upload `.log`/`.csv`/`.txt` (≤100 MB, MIME & null-byte check), sample logs, parse/normalize, unique `record_id`, paginated records (>1,000 rows supported), delete job (`DELETE /logs/jobs/:id`). |
| 3 | **Threat Detection** | `ThreatDetectionPage.jsx`, `ThreatDetectionDetailsView.jsx`, `BulkActionToolbar.jsx` | `ThreatDetectionService` | `detection_alerts`, `parsed_log_records`, `log_analysis_jobs` | Run detection on pending parsed logs, filter/search/paginate, inspect per-model scores & disagreement, bulk analyst review (`POST /api/v1/alerts/bulk-action`). |
| 4 | **Threat Intelligence** | `ThreatIntelligencePage.jsx`, `ThreatIntelDetailsView.jsx` | `ThreatIntelligenceService` | `threat_intelligence_lookups`, `detection_alerts`, `parsed_log_records`, `incidents` | Single & bulk (≤10 IPs) VirusTotal/AbuseIPDB lookups, private/reserved IP filtering, 24h DB cache, manual refresh, history search. |
| 5 | **Risk Assessment** | `RiskAssessmentPage.jsx`, `RiskAssessmentDetailsView.jsx` | `RiskAssessmentService` | `detection_alerts`, `parsed_log_records` | Displays operational risk levels (`LOW`–`CRITICAL`), `evidence_strength`, behavioral risk factors, and model disagreement explanations. |
| 6 | **Recommendations** | `RecommendationsPage.jsx`, `RecommendationDetailsView.jsx`, `BulkActionToolbar.jsx` | `RecommendationService` | `security_recommendations`, `detection_alerts`, `parsed_log_records` | Rule-grounded investigation steps, remediation actions, prevention guidance, single & bulk status updates (`POST /api/v1/recommendations/bulk-action`) across `PENDING`, `IN_PROGRESS`, `COMPLETED`, `DISMISSED`. |
| 7 | **Incident Management** | `IncidentManagementPage.jsx`, `IncidentDetailsView.jsx` | `IncidentManagementService` | `incidents`, `incident_investigation_notes`, `incident_activity_history`, `detection_alerts` | Create from alert or manually, enforce `ALLOWED_TRANSITIONS`, assign analyst, add investigation notes, track activity audit trail. |
| 8 | **Reports** | `ReportsPage.jsx`, `ReportPreviewView.jsx` | `ReportService` | `security_reports` + all module tables | Generate `SECURITY_OVERVIEW` or `INCIDENT_REPORT`, preview JSON, export PDF (`reportlab`) or CSV, delete reports. |
| 9 | **Profile** | `ProfilePage.jsx` | `ProfileService` | `profiles`, `audit_logs` | Edit profile (`full_name`, `username`, `phone_number`, `location`, `professional_title`, `organization`, `bio`), upload/remove avatar (PNG/JPG/WEBP ≤5 MB), security actions, delete account. |
| 10 | **Settings** | `SettingsPage.jsx` | `SettingsService` | `profiles` (`preferences` JSONB) | Configure `general` (`timezone`, `date_format`, `time_format`, `default_landing_page`), `appearance` (`density`, `reduced_motion`, `sidebar_collapsed`), `notifications`, `application` (`table_page_size`, `default_report_format`), and section reset. |

---

## 6. Database Documentation

### Architecture & Migration Sequence (`backend/database/migrations/`)
1. `001_initial_schema.sql`: `profiles`, `log_analysis_jobs`, `detection_alerts`, `security_recommendations`, `incidents`, `analyst_feedback`, `audit_logs` + `set_updated_at_utc()` trigger.
2. `002_rls_policies.sql`: Enables RLS on initial tables (`auth.uid()` isolation) + `prevent_role_self_escalation()` trigger on `profiles`.
3. `003_profiles_username_and_avatar.sql`: Adds `username`, `avatar_path`, `phone_number`, `location`, `professional_title`, `bio`, `preferences` on `profiles` + unique lowercase username index.
4. `003_role_grants.sql`: Grants schema/table privileges to `authenticated` and `ALL` to `service_role`.
5. `004_log_analysis_phase09_2.sql`: Adds file metadata columns to `log_analysis_jobs` and creates `parsed_log_records` (with `ON DELETE CASCADE` to `log_analysis_jobs`).
6. `005_recommendations_phase09_5.sql`: Adds `workflow_status`, `analyst_notes`, `updated_at` to `security_recommendations`.
7. `006_incident_management_phase09_6.sql`: Adds `external_incident_id`, `category`, `closed_at` to `incidents` and creates `incident_investigation_notes` & `incident_activity_history`.
8. `007_reports_phase09_7.sql`: Creates `security_reports` table + RLS.
9. `008_profile_phase09_8.sql`: Profile schema refinements (Note: `storage.buckets`/`storage.objects` `avatars` policies are commented out in SQL; avatars are served via `/api/v1/profile/avatar/image`).
10. `009_threat_intelligence_phase.sql`: Creates `threat_intelligence_lookups` table + RLS + TTL `expires_at` index.
11. `010_role_grants_phase09.sql`: Grants privileges on Phase 09 tables (`parsed_log_records`, `incident_investigation_notes`, `incident_activity_history`, `security_reports`, `threat_intelligence_lookups`).

### Entity-Relationship Diagram

```mermaid
erDiagram
    PROFILES ||--o{ LOG_ANALYSIS_JOBS : owns
    PROFILES ||--o{ DETECTION_ALERTS : owns
    PROFILES ||--o{ SECURITY_RECOMMENDATIONS : owns
    PROFILES ||--o{ INCIDENTS : owns
    PROFILES ||--o{ SECURITY_REPORTS : owns
    PROFILES ||--o{ THREAT_INTELLIGENCE_LOOKUPS : owns
    PROFILES ||--o{ AUDIT_LOGS : logs

    LOG_ANALYSIS_JOBS ||--o{ PARSED_LOG_RECORDS : contains
    LOG_ANALYSIS_JOBS ||--o{ DETECTION_ALERTS : produces
    DETECTION_ALERTS ||--o{ SECURITY_RECOMMENDATIONS : generates
    DETECTION_ALERTS ||--o{ INCIDENTS : escalates_to
    DETECTION_ALERTS ||--o{ ANALYST_FEEDBACK : receives
    INCIDENTS ||--o{ INCIDENT_INVESTIGATION_NOTES : has
    INCIDENTS ||--o{ INCIDENT_ACTIVITY_HISTORY : tracks
```

---

## 7. Authentication and Authorization

- **Registration & Login:** Supports both email and username login (`POST /api/v1/auth/login` resolves username via `profiles.username` case-insensitively and signs in via Supabase Auth). Registration (`POST /api/v1/auth/register`) enforces password strength (`>=8` chars, letter + digit), unique normalized username, and trusted `redirect_to` origin validation.
- **Google OAuth:** Initiated via `supabase.auth.signInWithOAuth` redirecting to `/auth/callback` (`AuthCallbackPage.jsx`), which exchanges the code for a session and syncs the backend profile.
- **Session Management & Refresh:** `AuthContext.jsx` restores local session immediately without blocking protected routes on `/v1/auth/me`. `api.js` handles concurrent `401` responses with a single-flight `refreshSessionSingleFlight()` lock.
- **Backend Verification & RBAC:** `auth_middleware.py` verifies `ES256`/`RS256` JWTs locally via Supabase JWKS (`/.well-known/jwks.json`, `aud="authenticated"`, `iss`, `exp`, `sub`). `@require_auth` protects `/api/v1/*` and `/api/datasets/*`; `@require_role("admin")` protects `POST /api/datasets/inspect`.
- **RLS & Ownership:** `SupabaseRepository` filters every read/update/delete by `user_id`, while PostgreSQL RLS (`auth.uid()`) and `prevent_role_self_escalation()` enforce defense-in-depth.

---

## 8. Machine Learning System

- **Dataset & Preprocessing (`ml/preprocessing/auth_feature_engineering.py`):** Trained on chronological splits of `dataset/processed/LANL/auth/auth_ml_sample.jsonl.gz`. Computes 15 raw columns (4 categorical + 11 causal `< event_time` behavioral features over a 300-second sliding window) transformed by `auth_preprocessor_v1.0.0.joblib` into **40 features**.
- **Production Models (`ml/saved_models/production/registry.json`):**
  1. **PU-Bagging Random Forest (`pu_bagging_random_forest_v1.0.0.joblib`):** Mordelet & Vert (2014) PU-Bagging (`20` bags, `2,000` unlabeled bag size, `n_estimators=100`, `max_depth=8`, `min_samples_leaf=10`). Recorded evaluation summary in metadata: `val_recall_5pct = 1.0`, `test_recall_5pct = 1.0`, `test_pu_ap_retrieval = 0.739665`. Thresholds: `medium = 0.5`, `high = 0.9`.
  2. **Isolation Forest (`isolation_forest_v1.0.0.joblib`):** Unsupervised anomaly detector (`-decision_function(X)`).
  3. **Frequency Baseline (`frequency_baseline_v1.0.0.joblib`):** Statistical frequency baseline (`score_samples(X)`).
  *(Note: `pu_bagging_decision_tree_v1.0.0.joblib` is also registered in `registry.json` as an offline/comparison model.)*
- **Inference & Invalid-Score Safety:** `ThreatDetectionEngine` (`detector.py`) shares one loaded preprocessor across all three predictors. `_tier` and `AuthSuspicionPredictor._classify_suspicion` explicitly check `None`/`math.isfinite` and classify invalid/`NaN` scores as `"INVALID"` / `"INDETERMINATE"` (never silently as `LOW` or `NORMAL`).
- **Important Interpretation Caveat:** Output scores represent **PU suspicion ranking / anomaly signals**, **not** calibrated attack probabilities. Known-positive LANL training records are 100% NTLM, and no confirmed benign ground truth exists in LANL (`UNLABELED != CONFIRMED_BENIGN`).

---

## 9. Threat Intelligence System

- **Providers:** VirusTotal v3 (`virustotal_service.py`) and AbuseIPDB v2 (`abuseipdb_service.py`), both inheriting `BaseThreatIntelProvider` (`base_provider.py`).
- **IP Validation & Privacy:** Private, loopback, link-local, and reserved IPs are never sent to external APIs (`SKIPPED_PRIVATE`).
- **Caching, Deduplication & Resilience:** `IntelligenceCacheService` checks Supabase (`threat_intelligence_lookups`) using `expires_at` (default 24h TTL) and coordinates in-flight `threading.Event` slots to deduplicate concurrent identical IP lookups. `BaseThreatIntelProvider` reuses a pooled `httpx.Client` with explicit connect/read/write/pool timeouts, retries transient `429`/`5xx`/timeouts up to `max_retries=2`, and triggers `_cooldown_until` circuit breakers on auth/rate-limit/repeated failures.
- **Singleton Lifecycle:** `threat_intelligence_routes.py` maintains a thread-safe singleton `ThreatIntelligenceService` so cooldowns and in-flight deduplication persist across HTTP requests.

---

## 10. Backend API Documentation

| Module / Group | Endpoint | Method(s) | Auth | Service | Primary Tables |
|---|---|---|---|---|---|
| **Health & Info** | `/api/health`, `/api/health/db`, `/api/info` | `GET` | Public | `project_service` | `profiles` (`/health/db`) |
| **Datasets** | `/api/datasets/{status,inventory,reports}` | `GET` | `@require_auth` | `dataset_inventory` | Local `dataset/` |
| **Datasets (Admin)** | `/api/datasets/inspect` | `POST` | `@require_role("admin")` | `dataset_inventory` | Local `dataset/` |
| **Auth** | `/api/v1/auth/login`, `/api/v1/auth/register` | `POST` | Public (rate-limited) | `AuthService` | `profiles`, Supabase Auth |
| **Auth** | `/api/v1/auth/me` | `GET` | `@require_auth` | `ProfileService` | `profiles` |
| **Dashboard** | `/api/v1/dashboard/{summary,recent-alerts,risk-distribution,recent-incidents,activity-timeline}` | `GET` | `@require_auth` | `DashboardService` | `detection_alerts`, `incidents`, `log_analysis_jobs`, `security_recommendations` |
| **Log Analysis** | `/api/v1/logs/upload` | `POST` | `@require_auth` (20/min) | `LogAnalysisService` | `log_analysis_jobs`, `parsed_log_records`, `detection_alerts`, `security_recommendations` |
| **Log Analysis** | `/api/v1/logs/sample`, `/api/v1/logs/jobs`, `/api/v1/logs/jobs/<id>`, `/api/v1/logs/jobs/<id>/download` | `GET`, `DELETE` (`/<id>`) | `@require_auth` | `LogAnalysisService` | `log_analysis_jobs`, `parsed_log_records` |
| **Threat Detection** | `/api/v1/threat-detection/{summary,results,results/<id>,analysis}`, `/run` | `GET`, `POST` (`/run`, 15/min) | `@require_auth` | `ThreatDetectionService` | `detection_alerts`, `parsed_log_records`, `log_analysis_jobs` |
| **Threat Intel** | `/api/v1/threat-intelligence/{summary,history,<id>}`, `/lookup`, `/bulk-lookup`, `/<id>/refresh` | `GET`, `POST` (30/min) | `@require_auth` | `ThreatIntelligenceService` | `threat_intelligence_lookups` |
| **Risk Assessment** | `/api/v1/risk-assessment/{summary,distribution,results,results/<id>}` | `GET` | `@require_auth` | `RiskAssessmentService` | `detection_alerts`, `parsed_log_records` |
| **Alerts & Recs** | `/api/v1/alerts`, `/<id>`, `/<id>/status`, `/bulk-action`, `/<id>/feedback`, `/<id>/recommendations` | `GET`, `POST`, `PATCH` | `@require_auth` | `AlertService`, `FeedbackService` | `detection_alerts`, `analyst_feedback`, `security_recommendations` |
| **Recommendations** | `/api/v1/recommendations/{summary,distribution,'',<id>}`, `/generate`, `/<id>/status` | `GET`, `POST`, `PATCH` | `@require_auth` | `RecommendationService` | `security_recommendations`, `detection_alerts` |
| **Incidents** | `/api/v1/incidents/{summary,distribution,'',<id>}`, `/<id>/{status,notes,activity,assignment}` | `GET`, `POST`, `PUT`, `PATCH` | `@require_auth` | `IncidentManagementService` | `incidents`, `incident_investigation_notes`, `incident_activity_history` |
| **Reports** | `/api/v1/reports/{summary,'',generate,<id>,<id>/preview,<id>/export/{pdf,csv}}` | `GET`, `POST`, `DELETE` (`/<id>`) | `@require_auth` | `ReportService` | `security_reports` + module tables |
| **Profile & Settings** | `/api/v1/profile{,/account,/preferences,/avatar,/avatar/image,/activity}`, `/api/v1/settings{,/general,/appearance,/notifications,/application,/reset}` | `GET`, `PUT`, `PATCH`, `POST`, `DELETE` | `@require_auth` | `ProfileService`, `SettingsService` | `profiles`, `audit_logs` |

All backend error responses share the consistent JSON format: `{"error": "...", "message": "...", "detail": "...", "status_code": <int>}`.

---

## 11. Security Architecture

- **Authentication & Token Verification:** JWKS signature validation (`ES256`/`RS256`) with `aud`, `iss`, `exp`, `sub` checks.
- **Authorization & RLS:** `@require_auth`, `@require_role`, `SupabaseRepository` `.eq(user_col, user_id)` scoping, PostgreSQL RLS policies, and `prevent_role_self_escalation()`.
- **Input & Upload Security:** JSON object validation, strict extension/MIME/magic-byte/null-byte checks on log and avatar uploads, `sanitize_filename` + `.resolve()` path containment, and `MAX_CONTENT_LENGTH` (105 MB) returning HTTP `413`.
- **Rate Limiting & Proxy Handling:** Thread-safe `SlidingWindowRateLimiter` with stale-key eviction on login/register (`12/min`), uploads (`20/min`), detection (`15/min`), and TI lookups (`30/min`), plus `ProxyFix` gated by `TRUSTED_PROXY_COUNT`.
- **CORS, Redirects & Headers:** Production CORS restricted strictly to `FRONTEND_URL`; `validate_redirect_url` blocks open redirects during registration; `@app.after_request` sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, and `Content-Security-Policy`.

---

## 12. Testing Architecture

- **Backend (`backend/tests/`):** 30 pytest files using `InMemoryRepository` mocks and Flask `test_client()` covering health, dataset security, ML preprocessing/inference, all 10 modules, security remediation, and Stage B regression suites (`104 passed, 1 skipped` in latest verified run; `test_phase07_5_live_integration.py` skips unless `RUN_LIVE_SUPABASE_TESTS=1`).
- **Frontend (`frontend/`):** Verified via Vite production build (`npm --prefix frontend run build`, `2,166` modules, `0` chunk warnings). No automated frontend unit/E2E framework (Vitest/Playwright) is currently installed.

---

## 13. Environment and Configuration

- **Required Backend Variables (`.env`):** `SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY`, `SUPABASE_SECRET_KEY` (or `SUPABASE_SERVICE_ROLE_KEY`), `FLASK_ENV`, `FLASK_DEBUG`, `FRONTEND_URL`.
- **Optional / Operational Backend Variables:** `TRUSTED_PROXY_COUNT`, `SUPABASE_TIMEOUT_SECONDS`, `MAX_CONTENT_LENGTH`, `UPLOAD_ROOT`, `AVATAR_UPLOAD_ROOT`, `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `THREAT_INTEL_CACHE_TTL_HOURS`, `THREAT_INTEL_AUTO_ENRICH_LIMIT`, `THREAT_INTEL_REQUEST_TIMEOUT`.
- **Required Frontend Variables (`frontend/.env`):** `VITE_SUPABASE_URL`, `VITE_SUPABASE_PUBLISHABLE_KEY`, `VITE_API_BASE_URL`.
- **Local Commands:** `backend\.venv\Scripts\python.exe backend\app.py` (port `5000`) and `npm --prefix frontend run dev` (port `5173`).

---

## 14. Deployment Architecture

Prepared configurations (not yet deployed):
- **Frontend (Vercel):** `frontend/vercel.json` rewrites all SPA routes to `/index.html`; `vite.config.js` splits vendor chunks (`react-vendor`, `supabase`, `charts`, `icons`). Build with `VITE_API_BASE_URL=https://<backend-host>/api`.
- **Backend (Separate WSGI Host):** `Procfile` and `backend/Procfile` launch `gunicorn app:app --workers 2 --threads 4 --timeout 120 --bind 0.0.0.0:$PORT`. Requires `FLASK_ENV=production`, `FLASK_DEBUG=false`, `TRUSTED_PROXY_COUNT=1`, a persistent volume at `UPLOAD_ROOT`/`AVATAR_UPLOAD_ROOT`, and provisioning of `ml/saved_models/production/`.
- **Database (Supabase):** Apply migrations `001` through `010` (11 files) and configure production Auth redirect URLs.

---

## 15. Limitations and Proposed Future Improvements

### Current Limitations
- In-memory `SlidingWindowRateLimiter` is per-worker under multi-worker Gunicorn.
- Uploaded logs and avatars use local disk storage (`UPLOAD_ROOT` / `AVATAR_UPLOAD_ROOT`) rather than Supabase Storage buckets.
- `ml/saved_models/production/` is gitignored and must be provisioned onto the backend host.
- List/summary services load up to `500`–`1,000` rows for Python-side filtering/aggregation in several endpoints, and no automated frontend Vitest/Playwright suite exists yet.

### Proposed Future Improvements (Not Yet Implemented)
- Migrate `SlidingWindowRateLimiter` to Redis / Flask-Limiter for cluster-wide enforcement.
- Migrate log uploads and profile avatars to Supabase Storage buckets with signed URLs.
- Add database-side SQL RPCs / PostgREST `count="exact"` queries across all list/summary endpoints.
- Add automated Playwright end-to-end tests and Vitest component tests in `frontend/`.

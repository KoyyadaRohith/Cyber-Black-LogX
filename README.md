# Cyber Black LogX

**Academic Project Title:** *Intelligent Security Log Analysis and Incident Recommendation System Using Decision Tree and Random Forest*

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.1.3-000000?logo=flask&logoColor=white)
![React](https://img.shields.io/badge/React-18.3.1-61DAFB?logo=react&logoColor=black)
![Vite](https://img.shields.io/badge/Vite-6.0.7-646CFF?logo=vite&logoColor=white)
![Supabase](https://img.shields.io/badge/Supabase-PostgreSQL%20%26%20Auth-3ECF8E?logo=supabase&logoColor=white)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)

Cyber Black LogX is a full-stack Security Operations Center (SOC) web platform for parsing security logs, detecting suspicious authentication behavior using an ensemble of Machine Learning models, enriching indicators of compromise (IoCs) with external Threat Intelligence, assessing operational risk, generating rule-grounded recommendations, managing incident lifecycles, and exporting PDF/CSV security reports.

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Key Features](#2-key-features)
3. [Application Modules](#3-application-modules)
4. [Technology Stack](#4-technology-stack)
5. [System Architecture](#5-system-architecture)
6. [Complete Application Workflow](#6-complete-application-workflow)
7. [Machine Learning Implementation](#7-machine-learning-implementation)
8. [Threat Intelligence Integration](#8-threat-intelligence-integration)
9. [Database and Data Management](#9-database-and-data-management)
10. [Project Directory Structure](#10-project-directory-structure)
11. [Installation and Setup](#11-installation-and-setup)
12. [Environment Configuration](#12-environment-configuration)
13. [Backend Execution](#13-backend-execution)
14. [Frontend Execution](#14-frontend-execution)
15. [Database Setup](#15-database-setup)
16. [API Documentation](#16-api-documentation)
17. [Testing and Verification](#17-testing-and-verification)
18. [Security Considerations](#18-security-considerations)
19. [Deployment Guide](#19-deployment-guide)
20. [Limitations](#20-limitations)
21. [Future Improvements](#21-future-improvements)
22. [Screenshots](#22-screenshots)
23. [Contribution Guidelines](#23-contribution-guidelines)
24. [License](#24-license)
25. [Acknowledgements](#25-acknowledgements)
26. [Author and Project Information](#26-author-and-project-information)

---

## 1. Project Overview

Modern organizations generate high volumes of authentication and system telemetry (Windows, Linux/SSH, firewall, and web logs). Manual triage of raw log files is slow, error-prone, and difficult to correlate with external threat feeds or incident response workflows.

**Cyber Black LogX** addresses this problem by combining:
- **Automated Log Parsing & Normalization:** Converts `.log`, `.csv`, and `.txt` files into structured telemetry records.
- **ML-Assisted Anomaly & Threat Detection:** Evaluates events using a Positive-Unlabeled (PU) Bagging Random Forest, Isolation Forest, and Frequency Baseline trained on causal behavioral features.
- **Threat Intelligence Enrichment:** Queries VirusTotal and AbuseIPDB for suspicious public IP addresses while filtering private/reserved IP ranges and caching results.
- **End-to-End SOC Triage:** Connects detections to risk assessments, actionable investigation recommendations, stateful incident management, and executive/incident PDF & CSV reports.

---

## 2. Key Features

- **Security Log Analysis:** Drag-and-drop or file-picker uploads (`.log`, `.csv`, `.txt` up to 100 MB), strict MIME/magic-byte/null-byte validation, built-in sample log generation, duplicate `record_id` preservation, paginated parsed record inspection, and original file download.
- **Machine Learning-Based Threat Detection:** Multi-model scoring pipeline (`pu_bagging_random_forest`, `isolation_forest`, `frequency_baseline`), model disagreement calculation, explicit handling of `NaN`/non-finite scores (`INVALID`/`INDETERMINATE`), and bulk analyst alert triage.
- **Threat Intelligence Integration:** Single and bulk (up to 10 IPs) lookups against VirusTotal v3 and AbuseIPDB v2, automatic enrichment of suspicious IPs during log upload, 24-hour Supabase caching, in-flight request deduplication, and provider cooldown circuit breakers.
- **Risk Assessment:** Operational risk classification (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), evidence strength scoring, behavioral risk factor breakdowns, and model disagreement explanations.
- **Security Recommendations:** Rule-grounded investigation steps, remediation actions, and prevention guidance linked to alerts, with single and bulk workflow status updates (`PENDING`, `IN_PROGRESS`, `COMPLETED`, `DISMISSED`).
- **Incident Management:** Escalate alerts or create incidents manually, enforce valid status transitions (`OPEN` → `INVESTIGATING` → `CONTAINED` → `RESOLVED` → `CLOSED`), assign analysts, log investigation notes, and inspect full activity history.
- **Security Reports and Analytics:** Generate `SECURITY_OVERVIEW` and `INCIDENT_REPORT` snapshots, preview structured JSON reports, and export formatted PDF (`reportlab`) or CSV deliverables.
- **Authentication and Authorization:** Email/username login, registration with password strength & redirect allowlist checks, Google OAuth (`/auth/callback`), JWKS-verified JWTs, single-flight 401 token refresh, `@require_auth`/`@require_role` guards, and PostgreSQL Row Level Security (RLS).
- **User Profile Management:** Edit profile metadata, enforce unique usernames, upload/replace/remove avatars (PNG/JPG/WEBP ≤ 5 MB), inspect account activity, and delete accounts.
- **Application Settings:** Configure timezone, date/time format, default landing page, UI density, reduced motion, sidebar state, notifications, table page size, and default report format with JSONB section preservation.

---

## 3. Application Modules

| # | Module | Frontend Route & Components | Backend Service | Primary Database Tables | Inputs → Processing → Outputs |
|---|---|---|---|---|---|
| 1 | **Dashboard** | `/dashboard` (`DashboardPage.jsx`) | `DashboardService` | `log_analysis_jobs`, `detection_alerts`, `incidents`, `security_recommendations`, `parsed_log_records` | Authenticated user ID → Aggregates KPIs, 24h/7d/30d timelines, risk distribution, recent alerts & incidents → Dashboard summary JSON & charts |
| 2 | **Log Analysis** | `/log-analysis` (`LogAnalysisPage.jsx`, `LogJobDetailsView.jsx`) | `LogAnalysisService` | `log_analysis_jobs`, `parsed_log_records`, `detection_alerts`, `security_recommendations` | `.log`/`.csv`/`.txt` file → Validation, parsing, normalization, ML inference, TI enrichment → Persisted job, parsed rows, alerts, and recommendations |
| 3 | **Threat Detection** | `/threat-detection` (`ThreatDetectionPage.jsx`, `ThreatDetectionDetailsView.jsx`, `BulkActionToolbar.jsx`) | `ThreatDetectionService` | `detection_alerts`, `parsed_log_records`, `log_analysis_jobs` | Pending parsed records or filter queries → Batch ML inference & grouped status updates → Detection results, model scores, and bulk triage status |
| 4 | **Threat Intelligence** | `/threat-intelligence` (`ThreatIntelligencePage.jsx`, `ThreatIntelDetailsView.jsx`) | `ThreatIntelligenceService` | `threat_intelligence_lookups`, `detection_alerts`, `parsed_log_records`, `incidents` | Single/bulk IPv4/IPv6 addresses → Private-IP filtering, DB cache check, VT/AbuseIPDB API calls → Reputation verdict, confidence, and cached history |
| 5 | **Risk Assessment** | `/risk-assessment` (`RiskAssessmentPage.jsx`, `RiskAssessmentDetailsView.jsx`) | `RiskAssessmentService` | `detection_alerts`, `parsed_log_records` | Detection alerts & filter params → Operational risk tiering & factor extraction → Risk distribution, severity counts, and explanations |
| 6 | **Recommendations** | `/recommendations` (`RecommendationsPage.jsx`, `RecommendationDetailsView.jsx`, `BulkActionToolbar.jsx`) | `RecommendationService` | `security_recommendations`, `detection_alerts`, `parsed_log_records` | Alerts & analyst status payloads → Rule matching & status validation → Prioritized remediation steps and updated workflow status |
| 7 | **Incident Management** | `/incidents` (`IncidentManagementPage.jsx`, `IncidentDetailsView.jsx`) | `IncidentManagementService` | `incidents`, `incident_investigation_notes`, `incident_activity_history`, `detection_alerts` | Incident payload, status transition, or note → Lifecycle transition validation & history logging → Updated incident, notes, and audit trail |
| 8 | **Reports** | `/reports` (`ReportsPage.jsx`, `ReportPreviewView.jsx`) | `ReportService` | `security_reports` + all module tables | Report type (`SECURITY_OVERVIEW`/`INCIDENT_REPORT`) & date preset → Cross-module aggregation → Stored report, JSON preview, PDF/CSV download |
| 9 | **Profile** | `/profile` (`ProfilePage.jsx`) | `ProfileService` | `profiles`, `audit_logs` | Profile fields, avatar image, or preference patch → Validation, atomic avatar write, JSONB merge → Updated profile, avatar stream, activity log |
| 10 | **Settings** | `/settings` (`SettingsPage.jsx`, `SettingsContext.jsx`) | `SettingsService` | `profiles` (`preferences` JSONB) | Section updates (`general`, `appearance`, `notifications`, `application`) → Section validation & JSONB merge → Persisted user preferences |

---

## 4. Technology Stack

| Layer | Technology | Version / Spec | Purpose |
|---|---|---|---|
| **Frontend UI** | React, React DOM | `^18.3.1` | Single-Page Application (SPA) component rendering |
| **Build Tooling** | Vite, `@vitejs/plugin-react` | `^6.0.7`, `^4.3.4` | Development server, `/api` proxy, `manualChunks` production bundling |
| **Routing** | `react-router-dom` | `^7.1.1` | Route-level `React.lazy` code-splitting & auth route guards |
| **Styling & Icons** | Bootstrap 5, Custom CSS (`index.css`), `lucide-react` | `^5.3.3`, `^0.469.0` | Responsive grid/components, glassmorphism UI, vector icons |
| **Charts** | Recharts | `^2.15.0` | Activity timelines and risk distribution charts |
| **Frontend HTTP & Auth** | Axios, `@supabase/supabase-js` | `^1.7.9`, `^2.49.1` | API client with single-flight 401 refresh; Supabase Auth & Google OAuth |
| **Backend Web** | Python, Flask, Flask-Cors, Werkzeug | `3.11+`, `>=3.0.0`, `>=5.0.0` | REST API blueprints, CORS, `ProxyFix`, structured JSON errors |
| **WSGI Servers** | Gunicorn (Linux), Waitress (Windows) | `>=22.0.0`, `>=3.0.0` | Production multi-worker / threaded WSGI serving |
| **Database & Auth SDK** | `supabase`, `postgrest`, `PyJWT[crypto]`, `python-dotenv` | `>=2.10.0` (`2.34.1`), `>=2.9.0`, `>=1.0.1` | PostgREST DB access, Auth admin API, JWKS JWT signature verification |
| **HTTP Client (Backend)** | `httpx` | `>=0.27.0` | Pooled HTTPS connections to VirusTotal and AbuseIPDB |
| **Machine Learning** | `scikit-learn`, `pandas`, `numpy`, `joblib` | `>=1.5.0`, `>=2.2.0`, `>=1.26.0`, `>=1.4.0` | Preprocessing (`ColumnTransformer`), PU-Bagging RF, Isolation Forest, model loading |
| **Reporting** | `reportlab` | `>=4.2.0` | Server-side PDF security report generation |
| **Testing** | `pytest` | `>=8.3.0` | Backend unit, integration, ML, and security regression tests |

---

## 5. System Architecture

```mermaid
flowchart LR
    User["SOC Analyst Browser"] -->|"HTTPS / SPA"| Frontend["React 18 + Vite 6 Frontend"]
    Frontend <-->|"Supabase Auth / Google OAuth"| SupaAuth["Supabase Auth (JWKS)"]
    Frontend -->|"REST API (/api/v1/*) + Bearer JWT"| Backend["Flask 3 REST API (Gunicorn / Waitress)"]
    Backend -->|"JWKS Signature Verification"| SupaAuth
    Backend -->|"User-Scoped PostgREST + RLS"| SupaDB["Supabase PostgreSQL"]
    Backend -->|"Inference Pipeline"| MLEngine["ThreatDetectionEngine (ml/saved_models/production)"]
    Backend -->|"Pooled httpx + Circuit Breaker"| TI["VirusTotal v3 & AbuseIPDB v2"]
    Backend -->|"Local Persistent Volume"| Disk["Disk Storage (UPLOAD_ROOT / AVATAR_UPLOAD_ROOT)"]
```

### Layer Responsibilities
- **Frontend (`frontend/`):** Handles routing, auth state (`AuthContext`), user preferences (`SettingsContext`), debounced search/filtering, `AbortController` cancellation, and single-flight JWT refresh (`refreshSessionSingleFlight` in `api.js`).
- **Backend (`backend/`):** Flask application factory (`create_app`) registering 5 blueprints (`health_bp`, `info_bp`, `datasets_bp`, `v1_bp`, `ti_bp`), security headers, `ProxyFix`, sliding-window rate limiters, and `@require_auth`/`@require_role` decorators.
- **Database (`backend/database/`):** `SupabaseRepository` enforces explicit `user_id` scoping, query-builder factory retries with exponential backoff + jitter, and chunked batch writes/updates.
- **ML Engine (`ml/` & `backend/services/threat_detection/`):** Loads serialized production artifacts once per process (protected by `_engines_lock`), computes causal `< event_time` features, and maps model outputs to alerts, risk assessments, and rule-based recommendations.

---

## 6. Complete Application Workflow

```mermaid
flowchart TD
    A["1. User Login / Register / Google OAuth"] --> B["2. Protected Dashboard (/dashboard)"]
    B --> C["3. Upload Log File (.log, .csv, .txt)"]
    C --> D["4. Validate Extension, Size, MIME & Null Bytes"]
    D --> E["5. Parse & Normalize Records (Unique record_id)"]
    E --> F["6. Store Job & Parsed Rows in Supabase"]
    F --> G["7. Causal Feature Extraction (< event_time, 300s window)"]
    G --> H["8. ML Prediction (PU-RF, Isolation Forest, Frequency Baseline)"]
    H --> I["9. Classify Suspicious / Normal & Assess Risk"]
    I --> J["10. Persist Detection Alerts & Rule Recommendations"]
    I --> K["11. Auto-Enrich Suspicious Public IPs (VT + AbuseIPDB)"]
    J --> L["12. Analyst Triages Alerts & Recommendations"]
    K --> L
    L --> M["13. Create & Investigate Incident (Notes & Transitions)"]
    M --> N["14. Generate & Export PDF / CSV Security Report"]
```

---

## 7. Machine Learning Implementation

### Dataset and Feature Engineering (`ml/preprocessing/auth_feature_engineering.py`)
- **Training Source:** Chronological splits of `dataset/processed/LANL/auth/auth_ml_sample.jsonl.gz` derived from LANL authentication telemetry.
- **Raw & Transformed Features (`ml/saved_models/production/feature_schema_v1.0.0.json`):** Extracts **15 raw columns** (`auth_type`, `logon_type`, `auth_orientation`, `success_or_failure`, `is_auth_failure`, `auth_type_is_unknown`, `logon_type_is_unknown`, `is_same_src_dst_computer`, `is_machine_account_src`, `is_anonymous_logon`, `src_auth_count_300s`, `src_failed_auth_count_300s`, `src_unique_dest_300s`, `src_unique_users_300s`, `time_since_last_src_auth`) using strictly causal `< event_time` 300-second lookback windows, transformed by `auth_preprocessor_v1.0.0.joblib` into **40 features**.

### Production Models (`ml/saved_models/production/registry.json`)
1. **PU-Bagging Random Forest (`pu_bagging_random_forest_v1.0.0.joblib`):** Primary classifier implementing Mordelet & Vert (2014) PU-Bagging (`20` bags, `2,000` unlabeled bag size, `n_estimators=100`, `max_depth=8`, `min_samples_leaf=10`). Recorded metadata evaluation summary: `val_recall_5pct = 1.0`, `test_recall_5pct = 1.0`, `test_pu_ap_retrieval = 0.739665`. Risk thresholds: `medium = 0.5`, `high = 0.9`.
2. **Isolation Forest (`isolation_forest_v1.0.0.joblib`):** Unsupervised anomaly detector scoring `-decision_function(X)`.
3. **Frequency Baseline (`frequency_baseline_v1.0.0.joblib`):** Statistical rarity baseline scoring `score_samples(X)`.
4. **PU-Bagging Decision Tree (`pu_bagging_decision_tree_v1.0.0.joblib`):** Registered in `registry.json` alongside the primary production ensemble for baseline/comparison.

### Inference & Score Interpretation
- `AlertService._get_ml_engines()` initializes `ThreatDetectionEngine`, `RiskAssessmentEngine`, and `SecurityRecommendationEngine` once under a `threading.Lock`, sharing a single loaded `auth_preprocessor_v1.0.0.joblib` instance.
- `AuthSuspicionPredictor._classify_suspicion` and `ThreatDetectionEngine._tier` explicitly validate `None` and `math.isfinite`, returning `"INVALID"` / `"INDETERMINATE"` for `NaN` or non-finite scores rather than defaulting to `LOW` or `NORMAL`.
- **Important Caveat:** Model outputs are **PU suspicion ranking and anomaly signals**, **not** calibrated attack probabilities. Known-positive LANL training records are 100% NTLM, and unlabeled LANL records do not represent confirmed benign ground truth.

---

## 8. Threat Intelligence Integration

- **Providers:** `VirusTotalService` (v3 IP report API) and `AbuseIPDBService` (v2 check endpoint), extending `BaseThreatIntelProvider` (`backend/services/threat_intelligence/`).
- **Privacy & Input Filtering:** Private, loopback, link-local, multicast, and reserved IPs are filtered locally (`SKIPPED_PRIVATE`) and never sent to external APIs.
- **Caching & Deduplication:** `IntelligenceCacheService` caches lookups in `threat_intelligence_lookups` using `expires_at` (configurable via `THREAT_INTEL_CACHE_TTL_HOURS`, default `24` hours) and coordinates `threading.Event` slots so concurrent requests for the same IP share a single upstream call.
- **Resilience:** `ThreatIntelligenceService` runs as a thread-safe singleton in `threat_intelligence_routes.py`, reusing pooled `httpx.Client` instances with explicit timeouts (`THREAT_INTEL_REQUEST_TIMEOUT`), bounded retries (`max_retries=2`), and `_cooldown_until` circuit breakers on rate limits or provider failures.

---

## 9. Database and Data Management

Supabase PostgreSQL stores all application state across 11 migrations (`backend/database/migrations/001` through `010`), enforcing `user_id` ownership at both the repository layer and PostgreSQL RLS (`auth.uid()`).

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

### Core Tables
- `profiles`: Analyst profile metadata, `role` (protected by `prevent_role_self_escalation()` trigger), `username` (case-insensitive unique index), `avatar_path`, and `preferences` JSONB.
- `log_analysis_jobs` & `parsed_log_records`: Uploaded job metadata, processing status, and normalized log rows (`ON DELETE CASCADE`).
- `detection_alerts` & `analyst_feedback`: ML scores, detection categories, risk levels, and analyst review feedback.
- `security_recommendations`: Rule-grounded remediation guidance and workflow status (`PENDING`, `IN_PROGRESS`, `COMPLETED`, `DISMISSED`).
- `incidents`, `incident_investigation_notes`, & `incident_activity_history`: Stateful incident tracking, notes, and immutable activity trail.
- `security_reports`: Generated report metadata and serialized `report_content` JSONB.
- `threat_intelligence_lookups`: Cached VirusTotal and AbuseIPDB responses with TTL `expires_at`.
- `audit_logs`: Immutable security audit trail for authentication, uploads, detections, recommendations, incidents, and profile changes.

---

## 10. Project Directory Structure

```text
Cyber Black LogX/
├── .env.example                 # Root/backend environment variable template
├── .gitignore                   # Excludes .env, .venv, node_modules, dataset raw/processed, ml/saved_models
├── LICENSE                      # MIT License
├── Procfile                     # Root Gunicorn entrypoint (--chdir backend app:app)
├── README.md                    # Project documentation (this file)
├── backend/
│   ├── app.py                   # Flask application factory (CORS, ProxyFix, security headers)
│   ├── config.py                # Environment configuration loader
│   ├── Procfile                 # Backend-directory Gunicorn entrypoint
│   ├── requirements.txt         # Python dependencies
│   ├── database/
│   │   ├── supabase_client.py   # Singleton Supabase client & ClientOptions
│   │   ├── repositories/        # SupabaseRepository (retries, user_id scoping, bulk_update_for_user)
│   │   └── migrations/          # 11 SQL migrations (001_initial_schema.sql .. 010_role_grants_phase09.sql)
│   ├── middleware/              # JWKS JWT verification, @require_auth, @require_role
│   ├── routes/                  # health.py, info.py, datasets.py, v1.py, threat_intelligence_routes.py
│   ├── services/                # Business logic for all 10 modules + threat_detection/ & threat_intelligence/
│   ├── tests/                   # 30 pytest test modules (unit, integration, security, Stage B regressions)
│   ├── uploads/                 # Local log & avatar upload storage (gitignored contents)
│   └── utils/                   # Structured JSON error handlers & logging helpers
├── frontend/
│   ├── .env.example             # Frontend Vite environment template
│   ├── package.json             # React 18, Vite 6, Bootstrap 5, Recharts, Supabase JS, Axios
│   ├── vercel.json              # Vercel SPA rewrite rules
│   ├── vite.config.js           # Vite proxy (/api -> :5000), autoStartFlaskBackend, manualChunks
│   └── src/
│       ├── components/          # Auth, common (BulkActionToolbar), dashboard, and module detail views
│       ├── context/             # AuthContext.jsx & SettingsContext.jsx
│       ├── hooks/               # useAuth, useDebouncedValue, useAuthenticatedAvatarUrl
│       ├── pages/               # Landing, Auth pages, and all 10 module pages
│       └── services/            # api.js (Axios + single-flight refresh) & supabase.js
├── ml/
│   ├── evaluation/              # Offline evaluation utilities
│   ├── inference/               # Predictor wrappers
│   ├── preprocessing/           # Causal feature engineering
│   ├── saved_models/production/ # Production .joblib models, preprocessor, metadata & registry.json
│   └── training/                # PU-Bagging, Isolation Forest & baseline training scripts
├── dataset/                     # Local LANL & SOCBED datasets (raw/processed excluded from Git)
├── scripts/                     # Dataset inspection, sampling, training & evaluation CLI scripts
└── docs/
    ├── COMPLETE_APPLICATION_DOCUMENTATION.md
    └── COMPLETE_APPLICATION_WORKFLOW.md
```

---

## 11. Installation and Setup

### Prerequisites
- **Python:** 3.11+ (verified with Python 3.11 / 3.12 in `backend/.venv`)
- **Node.js & npm:** Node.js 18+ and npm
- **Git**
- **Supabase Project:** Required for authentication and PostgreSQL persistence
- **Threat Intelligence Accounts (Optional):** VirusTotal and AbuseIPDB API keys for live external IP lookups

### Clone the Repository
```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd "Cyber Black LogX"
```

---

## 12. Environment Configuration

Create `.env` at the repository root (from `.env.example`) and `frontend/.env` (from `frontend/.env.example`). **Never commit `.env` files or real secrets.**

### Backend Variables (`.env`)

| Variable | Required | Example / Default | Purpose |
|---|---|---|---|
| `SUPABASE_URL` | Yes | `https://your-project-id.supabase.co` | Supabase project URL |
| `SUPABASE_PUBLISHABLE_KEY` | Yes | `your-supabase-publishable-key` | Public anon/publishable key |
| `SUPABASE_SECRET_KEY` | Yes | `your-supabase-secret-key` | Backend service-role/secret key (`SUPABASE_SERVICE_ROLE_KEY` also supported) |
| `FLASK_ENV` | Yes | `development` | `development` or `production` |
| `FLASK_DEBUG` | Yes | `true` | Set `false` in production |
| `FRONTEND_URL` | Yes | `http://localhost:5173` | Allowed CORS & OAuth redirect origin(s) |
| `BACKEND_URL` | No | `http://localhost:5000` | Backend base URL |
| `VIRUSTOTAL_API_KEY` | No | `your-virustotal-api-key` | Backend-only VirusTotal v3 API key |
| `ABUSEIPDB_API_KEY` | No | `your-abuseipdb-api-key` | Backend-only AbuseIPDB v2 API key |
| `THREAT_INTEL_CACHE_TTL_HOURS` | No | `24` | Cache TTL for TI lookups |
| `THREAT_INTEL_AUTO_ENRICH_LIMIT` | No | `5` | Max suspicious IPs auto-enriched per upload |
| `THREAT_INTEL_REQUEST_TIMEOUT` | No | `10` | External TI HTTP timeout (seconds) |
| `MAX_CONTENT_LENGTH` | No | `110100480` | Max HTTP request size (~105 MB) |
| `TRUSTED_PROXY_COUNT` | No | `0` | Reverse proxy hops for `ProxyFix` |
| `SUPABASE_TIMEOUT_SECONDS` | No | `15` | PostgREST/Supabase client timeout |
| `UPLOAD_ROOT` / `AVATAR_UPLOAD_ROOT` | No | `""` (defaults to `backend/uploads`) | Persistent upload & avatar directory paths |

### Frontend Variables (`frontend/.env`)

| Variable | Required | Example / Default | Purpose |
|---|---|---|---|
| `VITE_SUPABASE_URL` | Yes | `https://your-project-id.supabase.co` | Supabase URL for frontend SDK |
| `VITE_SUPABASE_PUBLISHABLE_KEY` | Yes | `your-supabase-publishable-key` | Supabase public key (`VITE_SUPABASE_ANON_KEY` fallback) |
| `VITE_API_BASE_URL` | Yes | `http://localhost:5000/api` | Backend API base URL |

---

## 13. Backend Execution

### Windows (PowerShell)
```powershell
python -m venv backend\.venv
backend\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
copy .env.example .env
# Edit .env with your Supabase credentials
backend\.venv\Scripts\python.exe backend\app.py
```

### Linux / macOS
```bash
python3 -m venv backend/.venv
source backend/.venv/bin/activate
pip install -r backend/requirements.txt
cp .env.example .env
# Edit .env with your Supabase credentials
backend/.venv/bin/python backend/app.py
```

The Flask server starts on `http://localhost:5000`.

---

## 14. Frontend Execution

```bash
cd frontend
npm install
cp .env.example .env   # On Windows PowerShell: copy .env.example .env
# Edit frontend/.env with your VITE_SUPABASE_* and VITE_API_BASE_URL values
```

Available npm scripts (`frontend/package.json`):
- **Development server** (port `5173`; proxies `/api` to `http://127.0.0.1:5000` and auto-starts Flask if port `5000` is closed):
  ```bash
  npm --prefix frontend run dev
  ```
- **Production build** (outputs to `frontend/dist/`):
  ```bash
  npm --prefix frontend run build
  ```
- **Preview production build:**
  ```bash
  npm --prefix frontend run preview
  ```

---

## 15. Database Setup

1. Create a new project in [Supabase](https://supabase.com/).
2. Open the **Supabase SQL Editor** and execute the 11 migration files in `backend/database/migrations/` **in exact order**:
   1. `001_initial_schema.sql` *(Required)*
   2. `002_rls_policies.sql` *(Required)*
   3. `003_profiles_username_and_avatar.sql` *(Required)*
   4. `003_role_grants.sql` *(Required)*
   5. `004_log_analysis_phase09_2.sql` *(Required)*
   6. `005_recommendations_phase09_5.sql` *(Required)*
   7. `006_incident_management_phase09_6.sql` *(Required)*
   8. `007_reports_phase09_7.sql` *(Required)*
   9. `008_profile_phase09_8.sql` *(Required)*
   10. `009_threat_intelligence_phase.sql` *(Required)*
   11. `010_role_grants_phase09.sql` *(Required)*
3. **Authentication Configuration:**
   - Enable Email/Password authentication in Supabase Auth.
   - *(Optional)* Enable Google OAuth provider and add `http://localhost:5173/auth/callback` (and your production Vercel `/auth/callback` URL) to Supabase Auth **Redirect URLs**.
4. **Storage Note:** Avatars are currently stored on the backend filesystem (`AVATAR_UPLOAD_ROOT`) and served through `/api/v1/profile/avatar/image`, so Supabase Storage bucket setup is not required by the current implementation.

---

## 16. API Documentation

All `/api/v1/*` routes return JSON and standardize error responses as:
```json
{
  "error": "Bad Request",
  "message": "Descriptive error message",
  "detail": "Descriptive error message",
  "status_code": 400
}
```

### Health, Info & Datasets

| Method | Endpoint | Purpose | Authentication |
|---|---|---|---|
| `GET` | `/api/health` | Basic API health check | Public |
| `GET` | `/api/health/db` | Supabase database connectivity check | Public |
| `GET` | `/api/info` | Application & ML registry metadata | Public |
| `GET` | `/api/datasets/status` | Dataset availability status | `@require_auth` |
| `GET` | `/api/datasets/inventory` | Local dataset file inventory | `@require_auth` |
| `GET` | `/api/datasets/reports` | Generated dataset report list | `@require_auth` |
| `POST` | `/api/datasets/inspect` | Trigger dataset inspection CLI | `@require_role("admin")` |

### Authentication & Profile

| Method | Endpoint | Purpose | Authentication |
|---|---|---|---|
| `POST` | `/api/v1/auth/login` | Email or username sign-in | Public (Rate-limited) |
| `POST` | `/api/v1/auth/register` | Account registration with redirect validation | Public (Rate-limited) |
| `GET` | `/api/v1/auth/me` | Current authenticated user & profile | `@require_auth` |
| `GET` / `PUT` / `PATCH` | `/api/v1/profile` | Retrieve or update profile fields | `@require_auth` |
| `GET` / `DELETE` | `/api/v1/profile/account` | Account summary or permanent account deletion | `@require_auth` |
| `GET` / `PATCH` | `/api/v1/profile/preferences` | Read or merge user preferences JSONB | `@require_auth` |
| `POST` / `DELETE` | `/api/v1/profile/avatar` | Upload (PNG/JPG/WEBP ≤ 5 MB) or delete avatar | `@require_auth` |
| `GET` | `/api/v1/profile/avatar/image` | Stream authenticated user's avatar image | `@require_auth` |
| `GET` | `/api/v1/profile/activity` | User profile audit activity | `@require_auth` |

### Dashboard & Log Analysis

| Method | Endpoint | Purpose | Authentication |
|---|---|---|---|
| `GET` | `/api/v1/dashboard/summary` | KPI summary metrics | `@require_auth` |
| `GET` | `/api/v1/dashboard/activity-timeline` | Time-bucketed alert/activity series | `@require_auth` |
| `GET` | `/api/v1/dashboard/risk-distribution` | Severity/risk breakdown | `@require_auth` |
| `GET` | `/api/v1/dashboard/recent-alerts` | Latest detection alerts | `@require_auth` |
| `GET` | `/api/v1/dashboard/recent-incidents` | Latest incidents | `@require_auth` |
| `POST` | `/api/v1/logs/upload` | Upload & analyze `.log`/`.csv`/`.txt` file | `@require_auth` (20/min) |
| `GET` | `/api/v1/logs/sample` | Download built-in sample CSV telemetry | `@require_auth` |
| `GET` | `/api/v1/logs/jobs` | Paginated/filtered list of log jobs | `@require_auth` |
| `GET` / `DELETE` | `/api/v1/logs/jobs/<job_id>` | Paginated job records or job deletion | `@require_auth` |
| `GET` | `/api/v1/logs/jobs/<job_id>/download` | Download original uploaded log file | `@require_auth` |

### Threat Detection, Risk Assessment & Threat Intelligence

| Method | Endpoint | Purpose | Authentication |
|---|---|---|---|
| `GET` | `/api/v1/threat-detection/summary` | Detection KPIs | `@require_auth` |
| `GET` | `/api/v1/threat-detection/results` | Paginated/filtered detection results | `@require_auth` |
| `GET` | `/api/v1/threat-detection/results/<detection_id>` | Single detection detail & per-model scores | `@require_auth` |
| `POST` | `/api/v1/threat-detection/run` | Run ML detection on pending parsed logs | `@require_auth` (15/min) |
| `GET` | `/api/v1/threat-detection/analysis` | Model agreement & pattern analytics | `@require_auth` |
| `GET` | `/api/v1/risk-assessment/summary` | Risk KPIs | `@require_auth` |
| `GET` | `/api/v1/risk-assessment/distribution` | Risk tier distribution | `@require_auth` |
| `GET` | `/api/v1/risk-assessment/results` | Paginated risk assessment records | `@require_auth` |
| `GET` | `/api/v1/risk-assessment/results/<assessment_id>` | Single risk assessment & factors | `@require_auth` |
| `GET` | `/api/v1/threat-intelligence/summary` | TI lookup summary | `@require_auth` |
| `GET` | `/api/v1/threat-intelligence/history` | Paginated TI lookup history | `@require_auth` |
| `GET` | `/api/v1/threat-intelligence/<lookup_id>` | Single TI lookup detail | `@require_auth` |
| `POST` | `/api/v1/threat-intelligence/lookup` | Single IP reputation lookup | `@require_auth` (30/min) |
| `POST` | `/api/v1/threat-intelligence/bulk-lookup` | Bulk IP lookup (≤ 10 IPs) | `@require_auth` (30/min) |
| `POST` | `/api/v1/threat-intelligence/<lookup_id>/refresh` | Force-refresh cached TI lookup | `@require_auth` (30/min) |

### Alerts, Recommendations, Incidents, Reports & Settings

| Method | Endpoint | Purpose | Authentication |
|---|---|---|---|
| `GET` / `GET` | `/api/v1/alerts`, `/api/v1/alerts/<alert_id>` | List or inspect detection alerts | `@require_auth` |
| `PATCH` | `/api/v1/alerts/<alert_id>/status` | Update alert analyst status | `@require_auth` |
| `POST` | `/api/v1/alerts/bulk-action` | Bulk alert analyst triage | `@require_auth` |
| `GET` / `POST` | `/api/v1/alerts/<alert_id>/feedback` | Read or submit analyst feedback | `@require_auth` |
| `GET` / `POST` | `/api/v1/alerts/<alert_id>/recommendations` | Get or generate alert recommendations | `@require_auth` |
| `GET` | `/api/v1/recommendations/{summary,distribution,'',<rec_id>}` | Recommendation metrics, list & detail | `@require_auth` |
| `POST` | `/api/v1/recommendations/generate` | Generate recommendations for alerts | `@require_auth` |
| `PATCH` | `/api/v1/recommendations/<rec_id>/status` | Update single recommendation status | `@require_auth` |
| `POST` | `/api/v1/recommendations/bulk-action` | Bulk recommendation status update | `@require_auth` |
| `GET` / `POST` | `/api/v1/incidents/{summary,distribution,'',<incident_id>}` | Incident metrics, list, create & detail | `@require_auth` |
| `PUT` / `PATCH` | `/api/v1/incidents/<incident_id>` | Update incident fields/status via transition rules | `@require_auth` |
| `PATCH` | `/api/v1/incidents/<incident_id>/status` | Transition incident lifecycle status | `@require_auth` |
| `PATCH` | `/api/v1/incidents/<incident_id>/assignment` | Assign incident analyst | `@require_auth` |
| `GET` / `POST` | `/api/v1/incidents/<incident_id>/notes` | List or add investigation notes | `@require_auth` |
| `GET` | `/api/v1/incidents/<incident_id>/activity` | Incident activity audit trail | `@require_auth` |
| `GET` | `/api/v1/reports/{summary,'',<report_id>,<report_id>/preview}` | Report metrics, list, detail & JSON preview | `@require_auth` |
| `POST` | `/api/v1/reports/generate` | Generate `SECURITY_OVERVIEW` or `INCIDENT_REPORT` | `@require_auth` |
| `GET` | `/api/v1/reports/<report_id>/export/{pdf,csv}` | Download report as PDF or CSV | `@require_auth` |
| `DELETE` | `/api/v1/reports/<report_id>` | Delete a stored report | `@require_auth` |
| `GET` | `/api/v1/settings` | Fetch merged user settings | `@require_auth` |
| `PATCH` | `/api/v1/settings/{general,appearance,notifications,application}` | Update individual settings sections | `@require_auth` |
| `POST` | `/api/v1/settings/reset` | Reset settings sections to defaults | `@require_auth` |
| `GET` | `/api/v1/audit-logs` | List user audit logs | `@require_auth` |

---

## 17. Testing and Verification

### Commands
```powershell
# Backend test suite (30 test files under backend/tests/)
backend\.venv\Scripts\python.exe -m pytest backend\tests -q

# Python dependency consistency check
backend\.venv\Scripts\python.exe -m pip check

# Frontend production build
npm --prefix frontend run build

# Frontend production dependency vulnerability check
npm --prefix frontend audit --omit=dev
```

### Latest Verified Local Audit Results (Batch 5 — 2026-12-17)
- **Backend Pytest:** `104 passed, 1 skipped, 1 warning` (`104.91s`). `test_phase07_5_live_integration.py` skips unless `RUN_LIVE_SUPABASE_TESTS=1`.
- **Frontend Production Build:** `✓ built in 24.75s` (`2,166` modules transformed, `0` chunk warnings).
- **Dependency Audits:** `pip check` reported `No broken requirements found.`; `npm audit --omit=dev` reported `0 vulnerabilities`.
- **Lint / Frontend Unit Tests:** `frontend/package.json` does not currently define a `lint` or `test` script.

See the test commands above to reproduce the current verification state locally.

---

## 18. Security Considerations

- **JWT & Role Enforcement:** Backend routes verify Supabase `ES256`/`RS256` JWTs locally via JWKS (`aud="authenticated"`, `iss`, `exp`, `sub`) and enforce `@require_auth` and `@require_role("admin")`.
- **Defense-in-Depth Ownership:** `SupabaseRepository` explicitly filters queries by `user_id`, backed by PostgreSQL RLS policies and the `prevent_role_self_escalation()` trigger.
- **Upload & Path Containment:** Log and avatar uploads enforce extension, size, MIME, magic-byte, and null-byte validation, `sanitize_filename()`, and `.resolve()` path containment.
- **HTTP Hardening:** `backend/app.py` sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, and `Content-Security-Policy`, restricts production CORS to `FRONTEND_URL`, and validates OAuth `redirect_to` origins against configured origins.
- **Rate Limiting:** Thread-safe `SlidingWindowRateLimiter` protects login/registration, log uploads, detection runs, and TI lookups.

> **Security Warning:** Never commit `.env` files, Supabase service-role/secret keys, VirusTotal/AbuseIPDB API keys, private uploaded logs, or raw datasets to version control.

---

## 19. Deployment Guide

The repository includes prepared deployment configurations for a split hosting architecture (not yet deployed):

- **Frontend (Vercel):**
  - Root directory: `frontend`
  - SPA rewrites configured in `frontend/vercel.json` (`/(.*)` → `/index.html`)
  - Build command: `npm run build` | Output directory: `dist`
  - Set `VITE_SUPABASE_URL`, `VITE_SUPABASE_PUBLISHABLE_KEY`, and `VITE_API_BASE_URL=https://<your-backend-domain>/api`
- **Backend (Gunicorn-compatible Python Host):**
  - `Procfile`: `web: gunicorn --chdir backend app:app --workers 2 --threads 4 --timeout 120 --bind 0.0.0.0:$PORT`
  - `backend/Procfile`: `web: gunicorn app:app --workers 2 --threads 4 --timeout 120 --bind 0.0.0.0:$PORT`
  - Set `FLASK_ENV=production`, `FLASK_DEBUG=false`, `FRONTEND_URL=https://<your-vercel-domain>`, and `TRUSTED_PROXY_COUNT` matching the host's reverse-proxy hop count.
- **Required Pre-Deployment Provisioning:**
  1. Supply `ml/saved_models/production/` artifacts to the backend host (excluded in `.gitignore`).
  2. Mount persistent storage for `UPLOAD_ROOT` and `AVATAR_UPLOAD_ROOT` on ephemeral hosts.
  3. Apply all 11 Supabase migrations (`001`–`010`) and configure production OAuth redirect URLs.
  4. Verify live OAuth and multi-worker behavior in the target environment.

---

## 20. Limitations

- **Gitignored ML Artifacts:** Production models in `ml/saved_models/production/` are not tracked in Git and must be provisioned separately on deployment.
- **Local Disk Storage:** Uploaded logs and avatars default to local disk (`backend/uploads/`) rather than Supabase Storage buckets, which requires persistent volume mounting on ephemeral hosts.
- **Process-Local Rate Limiter:** `SlidingWindowRateLimiter` stores state in Python memory per worker; multi-worker Gunicorn deployments do not share counters without an external store such as Redis.
- **ML Score Semantics:** PU-Bagging scores reflect ranking confidence on LANL-derived patterns (100% NTLM positives; unlabeled records are not confirmed benign) rather than calibrated probabilities.
- **Frontend Automated Tests:** No Vitest or Playwright test suite is currently configured in `frontend/`.

---

## 21. Future Improvements

*(Proposed enhancements — not yet implemented)*
- Replace the in-memory `SlidingWindowRateLimiter` with Redis / Flask-Limiter for cluster-wide multi-worker rate limiting.
- Migrate uploaded log files and user avatars to Supabase Storage buckets with signed URLs.
- Push remaining Python-side list/summary filtering and `count="exact"` pagination into PostgreSQL RPCs/queries.
- Add Vitest component tests and Playwright end-to-end browser tests in `frontend/`.

---

## 22. Screenshots

No application UI screenshots are currently stored in the repository. Add captured screenshots under `docs/screenshots/` and reference them below:

| Module / View | Placeholder |
|---|---|
| **Landing & Authentication** | `<!-- Add screenshot: docs/screenshots/auth-login.png -->` |
| **SOC Dashboard** | `<!-- Add screenshot: docs/screenshots/dashboard.png -->` |
| **Log Analysis & Parsed Records** | `<!-- Add screenshot: docs/screenshots/log-analysis.png -->` |
| **Threat Detection & ML Scores** | `<!-- Add screenshot: docs/screenshots/threat-detection.png -->` |
| **Incident Management & Reports** | `<!-- Add screenshot: docs/screenshots/incidents-reports.png -->` |

---

## 23. Contribution Guidelines

1. Fork the repository.
2. Create a feature branch (`git checkout -b feature/your-change`).
3. Make focused changes following existing backend service/repository and React component conventions.
4. Run verification before opening a pull request:
   ```powershell
   backend\.venv\Scripts\python.exe -m pytest backend\tests -q
   npm --prefix frontend run build
   ```
5. Submit a pull request describing the change, motivation, and test evidence.

---

## 24. License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

## 25. Acknowledgements

- [React](https://react.dev/), [Vite](https://vite.dev/), [Bootstrap](https://getbootstrap.com/), [Recharts](https://recharts.org/), and [Lucide Icons](https://lucide.dev/)
- [Flask](https://flask.palletsprojects.com/), [scikit-learn](https://scikit-learn.org/), [pandas](https://pandas.pydata.org/), [ReportLab](https://www.reportlab.com/), and [HTTPX](https://www.python-httpx.org/)
- [Supabase](https://supabase.com/) for PostgreSQL, Row Level Security, and Auth
- [VirusTotal](https://www.virustotal.com/) and [AbuseIPDB](https://www.abuseipdb.com/) for Threat Intelligence APIs
- Los Alamos National Laboratory (LANL) and SOCBED datasets used for offline ML research and training

---

## 26. Author and Project Information

- **Project:** Cyber Black LogX
- **Academic Title:** *Intelligent Security Log Analysis and Incident Recommendation System Using Decision Tree and Random Forest*
- **Additional Documentation:**
  - [Complete Application Documentation](docs/COMPLETE_APPLICATION_DOCUMENTATION.md)
  - [Complete Application Workflow](docs/COMPLETE_APPLICATION_WORKFLOW.md)

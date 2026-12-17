# Cyber Black LogX — Complete Application Workflow

**Document Version:** 1.0  
**Last Updated:** 2026-12-17  
**Companion Document:** [COMPLETE_APPLICATION_DOCUMENTATION.md](./COMPLETE_APPLICATION_DOCUMENTATION.md)

---

## 1. Overall Application Workflow

Cyber Black LogX processes security telemetry through a deterministic end-to-end pipeline from authentication and log ingestion to ML detection, threat intelligence enrichment, risk scoring, recommendations, incident management, and reporting.

```mermaid
flowchart TD
    A["1. User Opens App (React SPA)"] --> B["2. AuthContext Checks Local Supabase Session"]
    B -->|Unauthenticated| C["3. Login / Register / Google OAuth"]
    C --> D["4. Backend Validates Credentials & Syncs Profile"]
    B -->|Authenticated| E["5. ProtectedRoute Renders immediately; Settings & Profile Load"]
    D --> E
    E --> F["6. Dashboard Aggregates KPIs, Timeline & Risk Chart"]
    F --> G["7. Upload Log File (.log/.csv/.txt) or Load Sample"]
    G --> H["8. Parse, Normalize & Persist parsed_log_records"]
    H --> I["9. ThreatDetectionEngine (PU-RF, IsoForest, Freq) + RiskAssessmentEngine"]
    I --> J["10. Auto-Enrich Suspicious Public IPs (VirusTotal + AbuseIPDB)"]
    I --> K["11. Generate Rule-Grounded Recommendations"]
    J --> L["12. Analyst Triages Alerts, Escalates Incidents & Investigates"]
    K --> L
    L --> M["13. Generate & Export Security / Incident PDF or CSV Reports"]
```

---

## 2. Registration and Login Workflow

### Email / Username Login & Registration

```mermaid
sequenceDiagram
    participant U as User Browser
    participant FE as AuthContext / Login.jsx
    participant API as Flask /api/v1/auth/*
    participant DB as Supabase PostgreSQL (profiles)
    participant Auth as Supabase Auth

    U->>FE: Submit identifier (email or username) + password
    FE->>API: POST /api/v1/auth/login
    API->>API: SlidingWindowRateLimiter.check(login:ip)
    alt Username provided
        API->>DB: Query profiles.email by normalized username
    end
    API->>Auth: sign_in_with_password(email, password)
    Auth-->>API: access_token + refresh_token + user
    API->>DB: get_or_create_profile(user_id, email, metadata)
    API-->>FE: 200 { session, user, profile }
    FE->>Auth: supabase.auth.setSession(access_token, refresh_token)
    FE->>FE: Set AuthToken & redirect to default_landing_page (/dashboard)
```

### Google OAuth & Protected Route Initialization
1. `Login.jsx` / `Register.jsx` triggers `supabase.auth.signInWithOAuth({ provider: 'google', options: { redirectTo: '${origin}/auth/callback' } })`.
2. Google redirects back to `/auth/callback` (`AuthCallbackPage.jsx`), rendered standalone without the landing navbar (`MainLayout.jsx` `AUTH_PATHS`).
3. `AuthCallbackPage.jsx` exchanges the auth code via `supabase.auth.exchangeCodeForSession`, syncs the backend profile (`GET /api/v1/auth/me`), and redirects to the user's `default_landing_page`.
4. On subsequent page reloads, `AuthContext` resolves `supabase.auth.getSession()` from local storage and immediately sets `loading = false` so `ProtectedRoute` renders the page while `syncBackendProfile` runs in parallel.

---

## 3. Dashboard Workflow

1. `DashboardPage.jsx` fires parallel `GET` requests to `/api/v1/dashboard/summary`, `/recent-alerts`, `/risk-distribution`, `/recent-incidents`, and `/activity-timeline?range=24h|7d|30d`.
2. `DashboardService` (`dashboard_service.py`) queries `detection_alerts` (`limit=1000` consistently in both `get_summary` and `get_risk_distribution`), `incidents`, `log_analysis_jobs`, `security_recommendations`, and `parsed_log_records` scoped to `user_id`.
3. Recent alerts are enriched with `source_ip`, `destination_ip`, and `title` from `parsed_log_records` and rendered alongside KPI cards, the Recharts timeline, and the risk distribution donut chart.

---

## 4. Log Analysis Workflow

1. **Client Validation (`LogAnalysisPage.jsx`):** Checks extension (`.log`, `.csv`, `.txt`), non-empty size, and `<= 100 MB`.
2. **Upload (`POST /api/v1/logs/upload`):** Rate-limited (`20/min` per user). `LogAnalysisService.validate_upload` checks sanitized filename, disallowed MIME types, and binary null bytes (`\x00`).
3. **Parsing & Normalization:**
   - `.csv` files are parsed via `_parse_csv` using case-insensitive column aliases (`CSV_FIELD_ALIASES`).
   - `.log`/`.txt` files are parsed via `_parse_text_lines` supporting JSON Lines (JSONL), syslog-style lines, and key=value lines.
   - `_unique_record_id` guarantees every row has a collision-free `record_id` so duplicate IDs in source files never overwrite earlier rows or detections.
   - Validation runs **before** `_store_uploaded_file` writes to `UPLOAD_ROOT`, preventing orphan files if 0 valid rows parse.
4. **Job & Record Persistence:** Creates a `RUNNING` row in `log_analysis_jobs`, runs ML detection + risk + recommendations + TI auto-enrichment, batch-inserts `parsed_log_records` (`insert_many`, `batch_size=200`), and updates the job to `COMPLETED` (or `FAILED` with `error_message` on exception).
5. **Job Inspection & Removal:** `LogJobDetailsView.jsx` fetches `GET /api/v1/logs/jobs/<id>` (with debounced search, `AbortController`, and direct DB pagination past 1,000 rows). Analysts can download the original file (`GET .../download`) or remove unwanted/failed jobs (`DELETE /api/v1/logs/jobs/<id>`).

---

## 5. Threat Detection Workflow

1. **Input Preparation:** Valid parsed records are converted to LANL-format feature dictionaries via `_to_ml_record` (either inline during log upload or via `POST /api/v1/threat-detection/run`, rate-limited `15/min`).
2. **Causal Feature Engineering (`ml/preprocessing/auth_feature_engineering.py`):** Records are sorted chronologically by `event_time` while preserving original indices. `compute_causal_auth_features` computes 300-second sliding-window counts (`src_auth_count_300s`, `src_failed_auth_count_300s`, `src_unique_dest_300s`, `src_unique_users_300s`, `time_since_last_src_auth`) strictly from prior events (`< event_time`).
3. **Multi-Model Inference (`ThreatDetectionEngine.detect`):**
   - `auth_preprocessor_v1.0.0.joblib` (shared across all 3 predictors) transforms 15 raw columns into 40 numeric features.
   - **PU-Bagging Random Forest:** `rf_predictor.model.predict_pu_score(X)`
   - **Isolation Forest:** `-iso_predictor.model.decision_function(X)`
   - **Frequency Baseline:** `freq_predictor.model.score_samples(X)`
4. **Tiering & Invalid-Score Guard:** `_tier` checks `None`/`math.isfinite` first (mapping invalid/`NaN` scores to `"INVALID"`), then compares against model thresholds (`LOW`, `MEDIUM`, `HIGH`).
5. **Pattern & Status Assignment:** `_extract_patterns_and_evidence` derives human-readable behavioral evidence. Status is `SUSPICIOUS` if RF or IsoForest is `MEDIUM`/`HIGH` or patterns exist; `INDETERMINATE` if invalid scores occur without suspicious triggers; otherwise `BASELINE`.
6. **Persistence:** Results are batch-inserted into `detection_alerts` via `insert_many` and linked to `parsed_log_records`.

---

## 6. Threat Intelligence Workflow

1. **Trigger:** Automatically runs for up to `THREAT_INTEL_AUTO_ENRICH_LIMIT` (default `5`) unique public IPs flagged `SUSPICIOUS` during log upload, or manually via `POST /api/v1/threat-intelligence/lookup` / `/bulk-lookup` (rate-limited `30/min`).
2. **IP Validation:** `validate_public_ip` rejects invalid strings (`400`) and skips private/loopback/reserved IPs (`SKIPPED_PRIVATE`).
3. **Cache & In-Flight Deduplication (`IntelligenceCacheService`):** Checks `threat_intelligence_lookups` for non-expired cached records (`expires_at > now`). If uncached, acquires an in-flight `threading.Event` slot so concurrent requests for the same IP wait for the first lookup rather than calling external APIs twice.
4. **Provider Queries (`VirusTotalService`, `AbuseIPDBService`):** Queries VirusTotal v3 and AbuseIPDB v2 via shared `httpx.Client` instances with explicit timeouts, bounded retries (`max_retries=2`), and `_cooldown_until` circuit breakers on `401`/`403`/`429`/repeated errors.
5. **Persistence:** `build_combined_assessment` normalizes both provider payloads into a unified verdict and stores the lookup in `threat_intelligence_lookups` alongside `related_alert_ids` and `related_incident_ids`.

---

## 7. Risk Assessment Workflow

1. `RiskAssessmentEngine.assess` (`risk_assessor.py`) evaluates each detection's `random_forest_tier`, `isolation_forest_tier`, `frequency_baseline_tier`, and behavioral `evidence` count.
2. **Evidence Strength:** `INVALID` tier → `INDETERMINATE`; both RF & IsoForest `MEDIUM`/`HIGH` → `STRONG_MULTI_MODEL`; one `MEDIUM`/`HIGH` → `MODERATE_SINGLE_MODEL`; Freq `MEDIUM`/`HIGH` or behavioral evidence → `CONTEXTUAL_ONLY`; else `BASELINE`.
3. **Operational Priority:**
   - `CRITICAL`: `rf_tier == HIGH` and `iso_tier == HIGH` and `behavioral_evidence_count >= 2`
   - `HIGH`: `rf_tier == HIGH`, or (`rf_tier == MEDIUM` and `iso_tier == HIGH`), or (`iso_tier == HIGH` and `behavioral_evidence_count >= 2`)
   - `MEDIUM`: `rf_tier == MEDIUM`, or `iso_tier in (MEDIUM, HIGH)`, or `freq_tier == HIGH`, or any `"INVALID"` score
   - `LOW`: All other baseline telemetry
4. `RiskAssessmentPage.jsx` displays risk KPIs, severity distribution charts, and per-alert risk factor breakdowns.

---

## 8. Recommendation Workflow

1. `SecurityRecommendationEngine` (`recommender.py`) maps each alert's `risk_level`, `all_detected_patterns`, and `supporting_evidence` to rule-grounded `matched_rule_ids`, `investigation_steps`, `recommended_actions`, `prevention_guidance`, and `limitations`.
2. Recommendations are persisted in `security_recommendations` automatically during log upload / threat detection or on demand via `POST /api/v1/recommendations/generate` (which skips alerts already covered).
3. Analysts filter/review recommendations on `RecommendationsPage.jsx` and update `workflow_status` (`PENDING`, `IN_PROGRESS`, `COMPLETED`, `DISMISSED`) and `analyst_notes` via `PATCH /api/v1/recommendations/<id>/status` (supporting both UUID `id` and `external_recommendation_id`).

---

## 9. Incident Management Workflow

1. **Creation:** Analysts create incidents from an existing alert or manually via `POST /api/v1/incidents`.
2. **Allowed State Machine (`IncidentManagementService`):**

```mermaid
stateDiagram-v2
    [*] --> OPEN
    OPEN --> INVESTIGATING : "Status: In Progress"
    OPEN --> RESOLVED : "Status: Resolved (sets resolved_at)"
    INVESTIGATING --> CONTAINED : "Status: Contained"
    INVESTIGATING --> RESOLVED : "Status: Resolved (sets resolved_at)"
    CONTAINED --> RESOLVED : "Status: Resolved (sets resolved_at)"
    RESOLVED --> OPEN : "Reopen"
    RESOLVED --> CLOSED : "Close (sets closed_at)"
    CLOSED --> [*] : "Terminal State"
```

3. **Updates, Notes & Audit Trail:** Both `PATCH /api/v1/incidents/<id>/status` and `PUT/PATCH /api/v1/incidents/<id>` enforce `ALLOWED_TRANSITIONS`, set `resolved_at`/`closed_at`, and append entries to `incident_activity_history`. Analysts can also assign owners (`PATCH .../assignment`) and add notes (`POST .../notes`).

---

## 10. Reports Workflow

1. `ReportsPage.jsx` triggers `POST /api/v1/reports/generate` with `report_type` (`SECURITY_OVERVIEW` or `INCIDENT_REPORT`), `export_format` (`PDF` or `CSV`), and optional `incident_id` / date range.
2. `ReportService` aggregates data across user-scoped tables, saves the structured report snapshot in `security_reports`, and returns metadata.
3. Analysts preview the report (`GET /api/v1/reports/<id>/preview` in `ReportPreviewView.jsx`), export a formatted PDF (`reportlab`) or CSV (`GET .../export/pdf` or `/export/csv`), or delete old reports (`DELETE /api/v1/reports/<id>`).

---

## 11. Profile and Settings Workflow

- **Profile (`ProfilePage.jsx` + `ProfileService`):** Analysts update personal fields and unique `username` (`PUT /api/v1/profile`), upload/remove PNG/JPG/WEBP avatars (`POST`/`DELETE /api/v1/profile/avatar`, writing new file before DB update and cleaning up old file only on success), view account activity (`GET /api/v1/profile/activity`), or delete their account (`DELETE /api/v1/profile/account`, deleting Auth user before profile row).
- **Preferences Merge:** `PATCH /api/v1/profile/preferences` merges legacy profile preference keys into `profiles.preferences` JSONB without overwriting `SettingsService` sections.
- **Settings (`SettingsPage.jsx` + `SettingsContext.jsx`):** Updates `general` (`timezone`, `date_format`, `time_format`, `default_landing_page`), `appearance` (`density`, `reduced_motion`, `sidebar_collapsed`), `notifications`, and `application` (`table_page_size`, `default_report_format`). `SettingsContext.formatDateTime` applies `timezone`, `time_format`, and `date_format`, while module tables read `table_page_size` (default `25`).

---

## 12. Complete Cross-Module Data Flow

```text
Log Analysis (log_analysis_jobs, parsed_log_records)
    │
    ├──► Threat Detection (detection_alerts)
    │        │
    │        ├──► Threat Intelligence (threat_intelligence_lookups via suspicious IPs)
    │        │
    │        ├──► Risk Assessment (risk_level, evidence_strength, model_disagreement)
    │        │
    │        ├──► Recommendations (security_recommendations linked by alert_id)
    │        │
    │        └──► Incident Management (incidents linked by alert_id + notes + activity_history)
    │
    └──► Reports (security_reports aggregating jobs, alerts, recommendations, incidents)
             │
             └──► Dashboard (KPIs, timeline, risk distribution, recent alerts & incidents)
```

---

## 13. Database Data Flow

```mermaid
flowchart LR
    LogSvc["LogAnalysisService"] -->|write| Jobs[("log_analysis_jobs")]
    LogSvc -->|batch write| Parsed[("parsed_log_records")]
    LogSvc & DetSvc["ThreatDetectionService"] & AlertSvc["AlertService"] -->|batch write| Alerts[("detection_alerts")]
    LogSvc & DetSvc & RecSvc["RecommendationService"] -->|batch write| Recs[("security_recommendations")]
    TISvc["ThreatIntelligenceService"] -->|read/write| TI[("threat_intelligence_lookups")]
    IMSvc["IncidentManagementService"] -->|read/write| Inc[("incidents, notes, activity_history")]
    RepSvc["ReportService"] -->|read all & write| Rep[("security_reports")]
    DashSvc["DashboardService"] -->|read| Jobs & Alerts & Recs & Inc
    ProfSvc["ProfileService / SettingsService"] -->|read/write| Prof[("profiles, audit_logs")]
```

Every table except `profiles` (`id = auth.uid()`) carries a `user_id` foreign key to `public.profiles(id)` with `ON DELETE CASCADE`. `SupabaseRepository` scopes all reads/updates/deletes by `user_id`, reinforced by PostgreSQL RLS.

---

## 14. Error Handling and Recovery Workflow

- **Frontend 401 Token Refresh (`api.js`):** Concurrent `401` responses share a single `refreshPromise` (`refreshSessionSingleFlight`). If refresh succeeds, failed requests retry once (`_retry = true`); if refresh fails due to an invalid/expired token, the user is signed out cleanly.
- **Search Debouncing & Cancellation:** List pages debounce search inputs (`280 ms`) and attach `AbortController.signal` to cancel superseded requests without overwriting newer state.
- **Backend Error Standardization:** `v1.py`, `threat_intelligence_routes.py`, `datasets.py`, and `error_handlers.py` return `{"error", "message", "detail", "status_code"}`. Raw upstream Supabase Auth errors are mapped to safe user messages without logging credentials.
- **Supabase Retry (`SupabaseRepository._execute`):** Rebuilds queries from a factory on fresh clients with bounded exponential backoff + jitter. Idempotent reads/updates/deletes retry transient network errors; non-idempotent inserts only retry pre-send connection failures.
- **TI Provider Resilience:** Timeouts/429s/5xx trigger bounded retries and circuit-breaker cooldowns; unavailable providers degrade gracefully (`UNAVAILABLE` / `PARTIAL`) without failing log uploads.

---

## 15. Complete User Journey (End-to-End Example)

1. **Sign In:** A SOC analyst opens `/login`, enters their username and password, and signs in (`AuthService.login_with_identifier` → Supabase Auth → `AuthContext` redirects to `/dashboard`).
2. **Overview:** `DashboardPage` loads `DashboardService` KPIs, 24h activity timeline, and risk distribution.
3. **Upload Logs:** The analyst navigates to `/log-analysis` and uploads `auth_events.csv`. `LogAnalysisService.upload_and_process` validates, parses, and assigns unique `record_id`s.
4. **Detection & Enrichment:** `ThreatDetectionEngine` scores the batch (PU-RF, Isolation Forest, Frequency Baseline), `RiskAssessmentEngine` assigns `HIGH`/`CRITICAL` priorities, `SecurityRecommendationEngine` generates action plans, and `ThreatIntelligenceService` enriches suspicious public IPs via VirusTotal and AbuseIPDB.
5. **Triage & Risk Review:** On `/threat-detection` and `/risk-assessment`, the analyst inspects model scores, behavioral evidence, and TI verdicts, and marks confirmed malicious alerts.
6. **Recommendations & Incident Escalation:** On `/recommendations`, the analyst marks a recommendation `IN_PROGRESS` and escalates the alert to an incident on `/incidents` (`OPEN` → `INVESTIGATING` → `CONTAINED` → `RESOLVED` → `CLOSED`), adding investigation notes along the way.
7. **Reporting:** On `/reports`, the analyst generates a `SECURITY_OVERVIEW` or `INCIDENT_REPORT` PDF, previews it in-app, and downloads the exported PDF for compliance records.

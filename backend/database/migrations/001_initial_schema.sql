-- Cyber Black LogX — Phase 07 Migration 001: Initial Application Schema
-- Target: Supabase PostgreSQL (UTC timestamps, UUID keys, strict constraints)

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Trigger helper to keep updated_at in UTC
CREATE OR REPLACE FUNCTION public.set_updated_at_utc()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = timezone('utc', now());
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- A. profiles
CREATE TABLE IF NOT EXISTS public.profiles (
    id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    full_name TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL DEFAULT 'analyst' CHECK (role IN ('analyst', 'admin')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE TRIGGER trg_profiles_updated_at
    BEFORE UPDATE ON public.profiles
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at_utc();

-- B. log_analysis_jobs
CREATE TABLE IF NOT EXISTS public.log_analysis_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    dataset_source TEXT NOT NULL CHECK (dataset_source IN ('LANL', 'SOCBED', 'CUSTOM_AUTH')),
    dataset_name TEXT NOT NULL,
    analysis_status TEXT NOT NULL DEFAULT 'PENDING'
        CHECK (analysis_status IN ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED')),
    records_processed INTEGER NOT NULL DEFAULT 0 CHECK (records_processed >= 0),
    records_flagged INTEGER NOT NULL DEFAULT 0 CHECK (records_flagged >= 0),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE INDEX IF NOT EXISTS idx_jobs_user_created ON public.log_analysis_jobs(user_id, created_at DESC);

-- C. detection_alerts (Phase 05 output schema)
CREATE TABLE IF NOT EXISTS public.detection_alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    external_alert_id TEXT NOT NULL,
    user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    analysis_job_id UUID REFERENCES public.log_analysis_jobs(id) ON DELETE SET NULL,
    record_id TEXT NOT NULL,
    event_timestamp BIGINT NOT NULL CHECK (event_timestamp >= 0),
    source_computer TEXT,
    destination_computer TEXT,
    source_user_domain TEXT,
    detection_status TEXT NOT NULL CHECK (detection_status IN ('SUSPICIOUS', 'BASELINE')),
    detection_categories JSONB NOT NULL DEFAULT '[]'::jsonb,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    evidence_strength TEXT NOT NULL CHECK (
        evidence_strength IN ('STRONG_MULTI_MODEL', 'MODERATE_SINGLE_MODEL', 'CONTEXTUAL_ONLY', 'BASELINE')
    ),
    random_forest_suspicion_score DOUBLE PRECISION NOT NULL,
    isolation_forest_anomaly_score DOUBLE PRECISION NOT NULL,
    frequency_baseline_score DOUBLE PRECISION,
    model_disagreement BOOLEAN NOT NULL DEFAULT FALSE,
    evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    model_name TEXT NOT NULL,
    model_version TEXT NOT NULL,
    analyst_status TEXT NOT NULL DEFAULT 'PENDING_REVIEW'
        CHECK (analyst_status IN ('PENDING_REVIEW', 'CONFIRMED_MALICIOUS', 'CONFIRMED_BENIGN', 'INCONCLUSIVE')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE INDEX IF NOT EXISTS idx_alerts_user_created ON public.detection_alerts(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_risk_level ON public.detection_alerts(user_id, risk_level);
CREATE INDEX IF NOT EXISTS idx_alerts_analyst_status ON public.detection_alerts(user_id, analyst_status);
CREATE INDEX IF NOT EXISTS idx_alerts_job_id ON public.detection_alerts(analysis_job_id);

CREATE TRIGGER trg_alerts_updated_at
    BEFORE UPDATE ON public.detection_alerts
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at_utc();

-- D. security_recommendations (Phase 06 output schema)
CREATE TABLE IF NOT EXISTS public.security_recommendations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    external_recommendation_id TEXT NOT NULL,
    alert_id UUID NOT NULL REFERENCES public.detection_alerts(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    recommendation_priority TEXT NOT NULL,
    recommendation_title TEXT NOT NULL,
    reason TEXT NOT NULL,
    matched_rule_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    supporting_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    investigation_steps JSONB NOT NULL DEFAULT '[]'::jsonb,
    recommended_actions JSONB NOT NULL DEFAULT '[]'::jsonb,
    prevention_guidance JSONB NOT NULL DEFAULT '[]'::jsonb,
    limitations JSONB NOT NULL DEFAULT '[]'::jsonb,
    analyst_status TEXT NOT NULL DEFAULT 'PENDING_REVIEW'
        CHECK (analyst_status IN ('PENDING_REVIEW', 'CONFIRMED_MALICIOUS', 'CONFIRMED_BENIGN', 'INCONCLUSIVE')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE INDEX IF NOT EXISTS idx_recs_alert_id ON public.security_recommendations(alert_id);
CREATE INDEX IF NOT EXISTS idx_recs_user_id ON public.security_recommendations(user_id, created_at DESC);

-- E. incidents
CREATE TABLE IF NOT EXISTS public.incidents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    alert_id UUID REFERENCES public.detection_alerts(id) ON DELETE SET NULL,
    incident_title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    status TEXT NOT NULL DEFAULT 'OPEN'
        CHECK (status IN ('OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED', 'CLOSED')),
    assigned_to UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
    investigation_notes TEXT NOT NULL DEFAULT '',
    resolution_summary TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    resolved_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_incidents_user_status ON public.incidents(user_id, status);
CREATE INDEX IF NOT EXISTS idx_incidents_alert_id ON public.incidents(alert_id);

CREATE TRIGGER trg_incidents_updated_at
    BEFORE UPDATE ON public.incidents
    FOR EACH ROW EXECUTE FUNCTION public.set_updated_at_utc();

-- F. analyst_feedback
CREATE TABLE IF NOT EXISTS public.analyst_feedback (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    alert_id UUID NOT NULL REFERENCES public.detection_alerts(id) ON DELETE CASCADE,
    feedback_status TEXT NOT NULL
        CHECK (feedback_status IN ('CONFIRMED_MALICIOUS', 'CONFIRMED_BENIGN', 'INCONCLUSIVE')),
    feedback_notes TEXT NOT NULL DEFAULT '',
    reviewed_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE INDEX IF NOT EXISTS idx_feedback_alert_id ON public.analyst_feedback(alert_id);
CREATE INDEX IF NOT EXISTS idx_feedback_user_id ON public.analyst_feedback(user_id, created_at DESC);

-- G. audit_logs
CREATE TABLE IF NOT EXISTS public.audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE INDEX IF NOT EXISTS idx_audit_user_created ON public.audit_logs(user_id, created_at DESC);

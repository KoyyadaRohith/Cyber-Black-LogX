-- Cyber Black LogX — Migration 013: Backend Reliability, Atomic Deletion, Durable Queue & Risk Methodology
-- Additive, idempotent migration. Review and approve before executing in Supabase SQL Editor.

-- 1. Job provenance, SHA-256 deduplication, and truthful processing metadata
ALTER TABLE public.log_analysis_jobs
    ADD COLUMN IF NOT EXISTS file_sha256 TEXT,
    ADD COLUMN IF NOT EXISTS processing_stage TEXT DEFAULT 'COMPLETED',
    ADD COLUMN IF NOT EXISTS processing_warnings JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS failure_reason TEXT,
    ADD COLUMN IF NOT EXISTS skipped_records INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_log_analysis_jobs_user_sha256
    ON public.log_analysis_jobs(user_id, file_sha256)
    WHERE file_sha256 IS NOT NULL;

-- 2. Composite risk score & methodology versioning on detection_alerts
ALTER TABLE public.detection_alerts
    ADD COLUMN IF NOT EXISTS composite_risk_score DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS risk_methodology_version TEXT DEFAULT 'v2.0.0',
    ADD COLUMN IF NOT EXISTS domain_applicability TEXT DEFAULT 'APPLICABLE';

-- 3. Durable DB-backed task queue for asynchronous log analysis
CREATE TABLE IF NOT EXISTS public.analysis_task_queue (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    log_set_id UUID REFERENCES public.log_sets(id) ON DELETE CASCADE,
    analysis_job_id UUID NOT NULL REFERENCES public.log_analysis_jobs(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'QUEUED'
        CHECK (status IN ('QUEUED', 'RUNNING', 'COMPLETED', 'COMPLETED_WITH_WARNINGS', 'PARTIALLY_FAILED', 'FAILED', 'CANCELLED')),
    stage TEXT NOT NULL DEFAULT 'Upload received',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    worker_id TEXT,
    locked_at TIMESTAMPTZ,
    error_message TEXT,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE INDEX IF NOT EXISTS idx_analysis_task_queue_status_created
    ON public.analysis_task_queue(status, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_analysis_task_queue_user_job
    ON public.analysis_task_queue(user_id, analysis_job_id);

ALTER TABLE public.analysis_task_queue ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
        WHERE schemaname = 'public'
          AND tablename = 'analysis_task_queue'
          AND policyname = 'analysis_task_queue_own_all'
    ) THEN
        CREATE POLICY analysis_task_queue_own_all ON public.analysis_task_queue
            FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());
    END IF;
END $$;

GRANT ALL ON public.analysis_task_queue TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.analysis_task_queue TO authenticated;

-- 4. Durable shared Threat Intelligence provider cooldown state
CREATE TABLE IF NOT EXISTS public.ti_provider_state (
    provider_name TEXT PRIMARY KEY,
    cooldown_until TIMESTAMPTZ,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

GRANT ALL ON public.ti_provider_state TO service_role;

-- 5. Atomic PostgreSQL RPC for deleting an analysis job and its exclusive dependents
CREATE OR REPLACE FUNCTION public.delete_analysis_job_atomic(
    p_job_id UUID,
    p_user_id UUID
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    v_log_set_id UUID;
    v_remaining_jobs INTEGER := 0;
    v_deleted_job BOOLEAN := FALSE;
BEGIN
    SELECT log_set_id
    INTO v_log_set_id
    FROM public.log_analysis_jobs
    WHERE id = p_job_id AND user_id = p_user_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN jsonb_build_object('deleted', FALSE, 'log_set_id', NULL, 'remaining_jobs', 0);
    END IF;

    -- Delete child records tied to alerts of this job
    DELETE FROM public.analyst_feedback
    WHERE user_id = p_user_id
      AND alert_id IN (
          SELECT id FROM public.detection_alerts
          WHERE analysis_job_id = p_job_id AND user_id = p_user_id
      );

    DELETE FROM public.incident_investigation_notes
    WHERE user_id = p_user_id
      AND incident_id IN (
          SELECT id FROM public.incidents
          WHERE user_id = p_user_id
            AND alert_id IN (
                SELECT id FROM public.detection_alerts
                WHERE analysis_job_id = p_job_id AND user_id = p_user_id
            )
      );

    DELETE FROM public.incident_activity_history
    WHERE user_id = p_user_id
      AND incident_id IN (
          SELECT id FROM public.incidents
          WHERE user_id = p_user_id
            AND alert_id IN (
                SELECT id FROM public.detection_alerts
                WHERE analysis_job_id = p_job_id AND user_id = p_user_id
            )
      );

    DELETE FROM public.incidents
    WHERE user_id = p_user_id
      AND alert_id IN (
          SELECT id FROM public.detection_alerts
          WHERE analysis_job_id = p_job_id AND user_id = p_user_id
      );

    DELETE FROM public.security_recommendations
    WHERE user_id = p_user_id
      AND alert_id IN (
          SELECT id FROM public.detection_alerts
          WHERE analysis_job_id = p_job_id AND user_id = p_user_id
      );

    DELETE FROM public.detection_alerts
    WHERE analysis_job_id = p_job_id AND user_id = p_user_id;

    DELETE FROM public.threat_intelligence_lookups
    WHERE analysis_job_id = p_job_id AND user_id = p_user_id;

    DELETE FROM public.parsed_log_records
    WHERE analysis_job_id = p_job_id AND user_id = p_user_id;

    DELETE FROM public.analysis_task_queue
    WHERE analysis_job_id = p_job_id AND user_id = p_user_id;

    DELETE FROM public.log_analysis_jobs
    WHERE id = p_job_id AND user_id = p_user_id;

    v_deleted_job := TRUE;

    IF v_log_set_id IS NOT NULL THEN
        SELECT COUNT(*)
        INTO v_remaining_jobs
        FROM public.log_analysis_jobs
        WHERE log_set_id = v_log_set_id AND user_id = p_user_id;

        IF v_remaining_jobs = 0 THEN
            DELETE FROM public.security_reports
            WHERE log_set_id = v_log_set_id AND user_id = p_user_id;

            DELETE FROM public.security_recommendations
            WHERE log_set_id = v_log_set_id AND user_id = p_user_id;

            DELETE FROM public.threat_intelligence_lookups
            WHERE log_set_id = v_log_set_id AND user_id = p_user_id;

            DELETE FROM public.log_sets
            WHERE id = v_log_set_id AND user_id = p_user_id;
        END IF;
    END IF;

    RETURN jsonb_build_object(
        'deleted', v_deleted_job,
        'log_set_id', v_log_set_id,
        'remaining_jobs', v_remaining_jobs
    );
END;
$$;

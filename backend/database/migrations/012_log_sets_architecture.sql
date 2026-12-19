-- Cyber Black LogX — Migration 012: Log Set-Based SOC Architecture
-- Additive, idempotent migration introducing public.log_sets as the parent
-- investigation container and nullable log_set_id foreign keys across child tables.

CREATE TABLE IF NOT EXISTS public.log_sets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    source_summary TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'COMPLETED',
    total_files INTEGER NOT NULL DEFAULT 0,
    total_records INTEGER NOT NULL DEFAULT 0,
    failed_records INTEGER NOT NULL DEFAULT 0,
    suspicious_count INTEGER NOT NULL DEFAULT 0,
    normal_count INTEGER NOT NULL DEFAULT 0,
    highest_risk_level TEXT NOT NULL DEFAULT 'LOW',
    set_risk_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    set_risk_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE INDEX IF NOT EXISTS idx_log_sets_user_created
    ON public.log_sets(user_id, created_at DESC);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger
        WHERE tgname = 'trg_log_sets_updated_at'
          AND tgrelid = 'public.log_sets'::regclass
    ) THEN
        CREATE TRIGGER trg_log_sets_updated_at
            BEFORE UPDATE ON public.log_sets
            FOR EACH ROW EXECUTE FUNCTION public.set_updated_at_utc();
    END IF;
END $$;

ALTER TABLE public.log_sets ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
        WHERE schemaname = 'public'
          AND tablename = 'log_sets'
          AND policyname = 'log_sets_own_all'
    ) THEN
        CREATE POLICY log_sets_own_all ON public.log_sets
            FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());
    END IF;
END $$;

GRANT ALL ON public.log_sets TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.log_sets TO authenticated;

-- Nullable parent references on existing child tables (100% backward compatible)
ALTER TABLE public.log_analysis_jobs
    ADD COLUMN IF NOT EXISTS log_set_id UUID REFERENCES public.log_sets(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS idx_log_analysis_jobs_log_set
    ON public.log_analysis_jobs(log_set_id);

ALTER TABLE public.parsed_log_records
    ADD COLUMN IF NOT EXISTS log_set_id UUID REFERENCES public.log_sets(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS idx_parsed_log_records_log_set
    ON public.parsed_log_records(log_set_id);

ALTER TABLE public.detection_alerts
    ADD COLUMN IF NOT EXISTS log_set_id UUID REFERENCES public.log_sets(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_detection_alerts_log_set
    ON public.detection_alerts(log_set_id);

ALTER TABLE public.threat_intelligence_lookups
    ADD COLUMN IF NOT EXISTS log_set_id UUID REFERENCES public.log_sets(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_ti_lookups_log_set
    ON public.threat_intelligence_lookups(log_set_id);

ALTER TABLE public.security_recommendations
    ADD COLUMN IF NOT EXISTS log_set_id UUID REFERENCES public.log_sets(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_recommendations_log_set
    ON public.security_recommendations(log_set_id);

ALTER TABLE public.incidents
    ADD COLUMN IF NOT EXISTS log_set_id UUID REFERENCES public.log_sets(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_incidents_log_set
    ON public.incidents(log_set_id);

ALTER TABLE public.security_reports
    ADD COLUMN IF NOT EXISTS log_set_id UUID REFERENCES public.log_sets(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_security_reports_log_set
    ON public.security_reports(log_set_id);

-- Idempotent historical backfill:
-- Creates one Log Set per legacy log_analysis_jobs row with log_set_id IS NULL,
-- propagates log_set_id to reliable child records (excluding security_reports),
-- and computes set-level summary metrics from actual persisted records.
DO $$
DECLARE
    rec RECORD;
    v_set_id UUID;
    v_total_records INTEGER;
    v_failed_records INTEGER;
    v_suspicious INTEGER;
    v_normal INTEGER;
    v_crit INTEGER;
    v_high INTEGER;
    v_med INTEGER;
    v_low INTEGER;
    v_total_alerts INTEGER;
    v_max_rf DOUBLE PRECISION;
    v_highest_risk TEXT;
    v_set_score DOUBLE PRECISION;
    v_susp_rate DOUBLE PRECISION;
BEGIN
    FOR rec IN
        SELECT id, user_id, dataset_name, source_label, analysis_status,
               total_records, records_processed, failed_records, created_at
        FROM public.log_analysis_jobs
        WHERE log_set_id IS NULL
    LOOP
        v_total_records := GREATEST(0, COALESCE(rec.total_records, rec.records_processed, 0));
        v_failed_records := GREATEST(0, COALESCE(rec.failed_records, 0));

        SELECT
            COUNT(*)::INTEGER,
            COUNT(*) FILTER (WHERE UPPER(COALESCE(detection_status, '')) = 'SUSPICIOUS')::INTEGER,
            COUNT(*) FILTER (WHERE UPPER(COALESCE(risk_level, '')) = 'CRITICAL')::INTEGER,
            COUNT(*) FILTER (WHERE UPPER(COALESCE(risk_level, '')) = 'HIGH')::INTEGER,
            COUNT(*) FILTER (WHERE UPPER(COALESCE(risk_level, '')) = 'MEDIUM')::INTEGER,
            COUNT(*) FILTER (WHERE UPPER(COALESCE(risk_level, '')) = 'LOW')::INTEGER,
            COALESCE(MAX(random_forest_suspicion_score), 0.0)
        INTO v_total_alerts, v_suspicious, v_crit, v_high, v_med, v_low, v_max_rf
        FROM public.detection_alerts
        WHERE analysis_job_id = rec.id
          AND user_id = rec.user_id;

        v_normal := GREATEST(0, v_total_records - v_suspicious - v_failed_records);
        v_highest_risk := CASE
            WHEN v_crit > 0 THEN 'CRITICAL'
            WHEN v_high > 0 THEN 'HIGH'
            WHEN v_med > 0 THEN 'MEDIUM'
            ELSE 'LOW'
        END;

        IF v_suspicious = 0 AND (v_crit + v_high) = 0 THEN
            v_set_score := 0.0;
        ELSE
            v_set_score := LEAST(100.0, ROUND((v_max_rf * 100.0)::numeric, 2)::DOUBLE PRECISION);
            IF v_set_score = 0.0 AND (v_crit + v_high) > 0 THEN
                v_set_score := CASE WHEN v_crit > 0 THEN 90.0 ELSE 75.0 END;
            END IF;
        END IF;

        v_susp_rate := CASE
            WHEN v_total_records > 0 THEN ROUND(((v_suspicious::numeric / v_total_records::numeric) * 100.0), 2)::DOUBLE PRECISION
            ELSE 0.0
        END;

        INSERT INTO public.log_sets (
            user_id,
            name,
            description,
            source_summary,
            status,
            total_files,
            total_records,
            failed_records,
            suspicious_count,
            normal_count,
            highest_risk_level,
            set_risk_score,
            set_risk_summary,
            created_at
        ) VALUES (
            rec.user_id,
            COALESCE(NULLIF(TRIM(rec.dataset_name), ''), 'Historical Log Analysis'),
            'Backfilled from historical log analysis job',
            COALESCE(NULLIF(TRIM(rec.source_label), ''), ''),
            CASE
                WHEN UPPER(COALESCE(rec.analysis_status, '')) = 'RUNNING' THEN 'PROCESSING'
                ELSE 'COMPLETED'
            END,
            1,
            v_total_records,
            v_failed_records,
            v_suspicious,
            v_normal,
            v_highest_risk,
            v_set_score,
            jsonb_build_object(
                'risk_counts', jsonb_build_object(
                    'CRITICAL', v_crit,
                    'HIGH', v_high,
                    'MEDIUM', v_med,
                    'LOW', v_low
                ),
                'suspicious_rate', v_susp_rate,
                'total_alerts', v_total_alerts,
                'high_and_critical_alerts', (v_crit + v_high),
                'backfilled', true
            ),
            COALESCE(rec.created_at, timezone('utc', now()))
        )
        RETURNING id INTO v_set_id;

        UPDATE public.log_analysis_jobs
        SET log_set_id = v_set_id
        WHERE id = rec.id
          AND log_set_id IS NULL;
    END LOOP;

    -- Propagate log_set_id to child records without overwriting existing valid log_set_id
    UPDATE public.parsed_log_records AS p
    SET log_set_id = j.log_set_id
    FROM public.log_analysis_jobs AS j
    WHERE p.analysis_job_id = j.id
      AND p.user_id = j.user_id
      AND j.log_set_id IS NOT NULL
      AND p.log_set_id IS NULL;

    UPDATE public.detection_alerts AS a
    SET log_set_id = j.log_set_id
    FROM public.log_analysis_jobs AS j
    WHERE a.analysis_job_id = j.id
      AND a.user_id = j.user_id
      AND j.log_set_id IS NOT NULL
      AND a.log_set_id IS NULL;

    UPDATE public.threat_intelligence_lookups AS t
    SET log_set_id = j.log_set_id
    FROM public.log_analysis_jobs AS j
    WHERE t.analysis_job_id = j.id
      AND t.user_id = j.user_id
      AND j.log_set_id IS NOT NULL
      AND t.log_set_id IS NULL;

    UPDATE public.security_recommendations AS r
    SET log_set_id = a.log_set_id
    FROM public.detection_alerts AS a
    WHERE r.alert_id = a.id
      AND r.user_id = a.user_id
      AND a.log_set_id IS NOT NULL
      AND r.log_set_id IS NULL;

    UPDATE public.incidents AS i
    SET log_set_id = a.log_set_id
    FROM public.detection_alerts AS a
    WHERE i.alert_id IS NOT NULL
      AND i.alert_id = a.id
      AND i.user_id = a.user_id
      AND a.log_set_id IS NOT NULL
      AND i.log_set_id IS NULL;
END $$;

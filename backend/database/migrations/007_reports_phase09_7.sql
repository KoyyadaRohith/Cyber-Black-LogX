-- Cyber Black LogX — Phase 09.7 Migration 007: Persistent Security Reports & History
-- Target: Supabase PostgreSQL (UTC timestamps, UUID keys, strict per-user RLS)

CREATE TABLE IF NOT EXISTS public.security_reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    external_report_id TEXT NOT NULL,
    report_name TEXT NOT NULL,
    report_type TEXT NOT NULL CHECK (
        report_type IN (
            'SECURITY_OVERVIEW',
            'LOG_ANALYSIS',
            'THREAT_DETECTION',
            'RISK_ASSESSMENT',
            'RECOMMENDATIONS',
            'INCIDENT_MANAGEMENT'
        )
    ),
    reporting_period_start TIMESTAMPTZ NOT NULL,
    reporting_period_end TIMESTAMPTZ NOT NULL,
    date_range_preset TEXT NOT NULL DEFAULT '7d',
    export_format TEXT NOT NULL DEFAULT 'PDF' CHECK (export_format IN ('PDF', 'CSV')),
    report_status TEXT NOT NULL DEFAULT 'GENERATED' CHECK (report_status IN ('GENERATED', 'FAILED')),
    generated_by TEXT NOT NULL DEFAULT 'SOC Analyst',
    report_metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    report_content JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE INDEX IF NOT EXISTS idx_reports_user_created
    ON public.security_reports(user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_reports_user_type
    ON public.security_reports(user_id, report_type);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger
        WHERE tgname = 'trg_reports_updated_at'
          AND tgrelid = 'public.security_reports'::regclass
    ) THEN
        CREATE TRIGGER trg_reports_updated_at
            BEFORE UPDATE ON public.security_reports
            FOR EACH ROW EXECUTE FUNCTION public.set_updated_at_utc();
    END IF;
END $$;

ALTER TABLE public.security_reports ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
        WHERE schemaname = 'public'
          AND tablename = 'security_reports'
          AND policyname = 'reports_own_all'
    ) THEN
        CREATE POLICY reports_own_all ON public.security_reports
            FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());
    END IF;
END $$;

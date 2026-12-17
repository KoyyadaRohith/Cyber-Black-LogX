-- Cyber Black LogX — Threat Intelligence Migration 009: VirusTotal + AbuseIPDB Lookups & Cache
-- Target: Supabase PostgreSQL (UTC timestamps, UUID keys, strict per-user RLS, idempotent)

CREATE TABLE IF NOT EXISTS public.threat_intelligence_lookups (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    ip_address TEXT NOT NULL,
    lookup_type TEXT NOT NULL DEFAULT 'manual'
        CHECK (lookup_type IN ('manual', 'automatic', 'bulk')),
    lookup_status TEXT NOT NULL
        CHECK (
            lookup_status IN (
                'SKIPPED_PRIVATE_IP',
                'SKIPPED_RESERVED_IP',
                'SKIPPED_QUOTA',
                'INVALID_IP',
                'PENDING',
                'COMPLETED',
                'PARTIAL',
                'FAILED'
            )
        ),
    verdict TEXT NOT NULL DEFAULT 'INSUFFICIENT DATA'
        CHECK (
            verdict IN (
                'HIGHLY SUSPICIOUS',
                'SUSPICIOUS',
                'LOW RISK INDICATORS',
                'NO KNOWN MALICIOUS INDICATORS',
                'INSUFFICIENT DATA',
                'PARTIAL INTELLIGENCE'
            )
        ),
    virustotal_result JSONB NOT NULL DEFAULT '{}'::jsonb,
    abuseipdb_result JSONB NOT NULL DEFAULT '{}'::jsonb,
    combined_assessment JSONB NOT NULL DEFAULT '{}'::jsonb,
    related_alert_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    related_incident_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    analysis_job_id UUID REFERENCES public.log_analysis_jobs(id) ON DELETE SET NULL,
    queried_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE INDEX IF NOT EXISTS idx_ti_lookups_user_queried
    ON public.threat_intelligence_lookups(user_id, queried_at DESC);

CREATE INDEX IF NOT EXISTS idx_ti_lookups_user_ip
    ON public.threat_intelligence_lookups(user_id, ip_address);

CREATE INDEX IF NOT EXISTS idx_ti_lookups_expires
    ON public.threat_intelligence_lookups(expires_at);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger
        WHERE tgname = 'trg_ti_lookups_updated_at'
          AND tgrelid = 'public.threat_intelligence_lookups'::regclass
    ) THEN
        CREATE TRIGGER trg_ti_lookups_updated_at
            BEFORE UPDATE ON public.threat_intelligence_lookups
            FOR EACH ROW EXECUTE FUNCTION public.set_updated_at_utc();
    END IF;
END $$;

ALTER TABLE public.threat_intelligence_lookups ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
        WHERE schemaname = 'public'
          AND tablename = 'threat_intelligence_lookups'
          AND policyname = 'ti_lookups_own_all'
    ) THEN
        CREATE POLICY ti_lookups_own_all ON public.threat_intelligence_lookups
            FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());
    END IF;
END $$;

GRANT ALL ON public.threat_intelligence_lookups TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.threat_intelligence_lookups TO authenticated;

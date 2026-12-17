-- Cyber Black LogX — Phase 09.2 Migration 004: Log Analysis Upload & Parsed Records
-- Target: Supabase PostgreSQL (UTC timestamps, UUID keys, strict per-user RLS)

ALTER TABLE public.log_analysis_jobs
    ADD COLUMN IF NOT EXISTS stored_filename TEXT,
    ADD COLUMN IF NOT EXISTS file_extension TEXT,
    ADD COLUMN IF NOT EXISTS file_size_bytes BIGINT,
    ADD COLUMN IF NOT EXISTS mime_type TEXT,
    ADD COLUMN IF NOT EXISTS source_label TEXT,
    ADD COLUMN IF NOT EXISTS total_records INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS failed_records INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS error_message TEXT;

CREATE TABLE IF NOT EXISTS public.parsed_log_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    analysis_job_id UUID NOT NULL REFERENCES public.log_analysis_jobs(id) ON DELETE CASCADE,
    row_number INTEGER NOT NULL CHECK (row_number >= 1),
    record_id TEXT NOT NULL,
    event_timestamp TIMESTAMPTZ,
    event_time_epoch BIGINT,
    source_ip TEXT,
    destination_ip TEXT,
    source_computer TEXT,
    destination_computer TEXT,
    username TEXT,
    event_type TEXT,
    protocol TEXT,
    source_port INTEGER,
    destination_port INTEGER,
    action TEXT,
    status TEXT,
    message TEXT,
    raw_content TEXT NOT NULL,
    parse_status TEXT NOT NULL DEFAULT 'PARSED'
        CHECK (parse_status IN ('PARSED', 'MALFORMED')),
    parse_error TEXT,
    detection_status TEXT
        CHECK (detection_status IS NULL OR detection_status IN ('SUSPICIOUS', 'BASELINE', 'SKIPPED')),
    risk_level TEXT
        CHECK (risk_level IS NULL OR risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE INDEX IF NOT EXISTS idx_parsed_logs_job_row
    ON public.parsed_log_records(analysis_job_id, row_number ASC);

CREATE INDEX IF NOT EXISTS idx_parsed_logs_user_created
    ON public.parsed_log_records(user_id, created_at DESC);

ALTER TABLE public.parsed_log_records ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
        WHERE schemaname = 'public'
          AND tablename = 'parsed_log_records'
          AND policyname = 'parsed_logs_own_all'
    ) THEN
        CREATE POLICY parsed_logs_own_all ON public.parsed_log_records
            FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());
    END IF;
END $$;

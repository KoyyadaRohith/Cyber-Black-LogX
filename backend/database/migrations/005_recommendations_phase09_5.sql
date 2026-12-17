-- Cyber Black LogX — Phase 09.5 Migration 005: Recommendations Workflow Status & Analyst Notes
-- Target: Supabase PostgreSQL (UTC timestamps, strict per-user RLS already enabled on security_recommendations)

ALTER TABLE public.security_recommendations
    ADD COLUMN IF NOT EXISTS workflow_status TEXT NOT NULL DEFAULT 'PENDING'
        CHECK (workflow_status IN ('PENDING', 'IN_PROGRESS', 'COMPLETED', 'DISMISSED')),
    ADD COLUMN IF NOT EXISTS analyst_notes TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now());

CREATE INDEX IF NOT EXISTS idx_recs_user_status
    ON public.security_recommendations(user_id, workflow_status);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger
        WHERE tgname = 'trg_recs_updated_at'
          AND tgrelid = 'public.security_recommendations'::regclass
    ) THEN
        CREATE TRIGGER trg_recs_updated_at
            BEFORE UPDATE ON public.security_recommendations
            FOR EACH ROW EXECUTE FUNCTION public.set_updated_at_utc();
    END IF;
END $$;

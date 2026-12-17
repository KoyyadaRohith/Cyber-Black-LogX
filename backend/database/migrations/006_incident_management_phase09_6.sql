-- Cyber Black LogX — Phase 09.6 Migration 006: Incident Management Notes & Activity History
-- Target: Supabase PostgreSQL (UTC timestamps, UUID keys, strict per-user RLS)

ALTER TABLE public.incidents
    ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'Security Alert',
    ADD COLUMN IF NOT EXISTS closed_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS external_incident_id TEXT;

CREATE INDEX IF NOT EXISTS idx_incidents_user_severity
    ON public.incidents(user_id, severity);

CREATE TABLE IF NOT EXISTS public.incident_investigation_notes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id UUID NOT NULL REFERENCES public.incidents(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    author_name TEXT NOT NULL DEFAULT 'SOC Analyst',
    note_content TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE INDEX IF NOT EXISTS idx_incident_notes_inc_created
    ON public.incident_investigation_notes(incident_id, created_at ASC);

CREATE TABLE IF NOT EXISTS public.incident_activity_history (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id UUID NOT NULL REFERENCES public.incidents(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    actor_name TEXT NOT NULL DEFAULT 'SOC Analyst',
    activity_type TEXT NOT NULL,
    previous_value TEXT,
    new_value TEXT,
    description TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE INDEX IF NOT EXISTS idx_incident_activity_inc_created
    ON public.incident_activity_history(incident_id, created_at DESC);

ALTER TABLE public.incident_investigation_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incident_activity_history ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
        WHERE schemaname = 'public'
          AND tablename = 'incident_investigation_notes'
          AND policyname = 'incident_notes_own_all'
    ) THEN
        CREATE POLICY incident_notes_own_all ON public.incident_investigation_notes
            FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
        WHERE schemaname = 'public'
          AND tablename = 'incident_activity_history'
          AND policyname = 'incident_activity_own_all'
    ) THEN
        CREATE POLICY incident_activity_own_all ON public.incident_activity_history
            FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());
    END IF;
END $$;

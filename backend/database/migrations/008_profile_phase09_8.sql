-- Cyber Black LogX — Phase 09.8 Migration 008: Extended Analyst Profile & Preferences
-- Target: Supabase PostgreSQL (safe, additive migration; existing RLS policies on public.profiles remain active)

ALTER TABLE public.profiles
    ADD COLUMN IF NOT EXISTS display_name TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS phone_number TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS location TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS professional_title TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS bio TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS avatar_path TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS preferences JSONB NOT NULL DEFAULT '{"preferred_display_name":"","dashboard_density":"comfortable","email_alerts":true,"theme":"lavender"}'::jsonb;

-- Optional Supabase Storage bucket setup (run in Supabase SQL Editor if using cloud Storage for avatars):
-- INSERT INTO storage.buckets (id, name, public) VALUES ('avatars', 'avatars', false) ON CONFLICT (id) DO NOTHING;
-- CREATE POLICY "avatars_select_own" ON storage.objects FOR SELECT USING (bucket_id = 'avatars' AND auth.uid()::text = (storage.foldername(name))[1]);
-- CREATE POLICY "avatars_insert_own" ON storage.objects FOR INSERT WITH CHECK (bucket_id = 'avatars' AND auth.uid()::text = (storage.foldername(name))[1]);
-- CREATE POLICY "avatars_update_own" ON storage.objects FOR UPDATE USING (bucket_id = 'avatars' AND auth.uid()::text = (storage.foldername(name))[1]);
-- CREATE POLICY "avatars_delete_own" ON storage.objects FOR DELETE USING (bucket_id = 'avatars' AND auth.uid()::text = (storage.foldername(name))[1]);

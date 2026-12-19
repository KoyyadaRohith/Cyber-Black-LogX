-- Cyber Black LogX — Migration 011: Private Supabase Storage Buckets & RLS Policies (Phase B)
-- Safe, idempotent migration for log-uploads and avatars private buckets.

INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES
    ('log-uploads', 'log-uploads', FALSE, 104857600, ARRAY['text/csv', 'text/plain', 'application/csv', 'application/vnd.ms-excel', 'application/octet-stream']),
    ('avatars', 'avatars', FALSE, 5242880, ARRAY['image/png', 'image/jpeg', 'image/webp'])
ON CONFLICT (id) DO UPDATE
SET public = EXCLUDED.public,
    file_size_limit = EXCLUDED.file_size_limit;

-- User-scoped RLS policies on storage.objects (first folder segment must equal auth.uid())
DROP POLICY IF EXISTS "cbl_log_uploads_owner_select" ON storage.objects;
CREATE POLICY "cbl_log_uploads_owner_select" ON storage.objects
    FOR SELECT TO authenticated
    USING (bucket_id = 'log-uploads' AND auth.uid()::text = (storage.foldername(name))[1]);

DROP POLICY IF EXISTS "cbl_log_uploads_owner_insert" ON storage.objects;
CREATE POLICY "cbl_log_uploads_owner_insert" ON storage.objects
    FOR INSERT TO authenticated
    WITH CHECK (bucket_id = 'log-uploads' AND auth.uid()::text = (storage.foldername(name))[1]);

DROP POLICY IF EXISTS "cbl_log_uploads_owner_delete" ON storage.objects;
CREATE POLICY "cbl_log_uploads_owner_delete" ON storage.objects
    FOR DELETE TO authenticated
    USING (bucket_id = 'log-uploads' AND auth.uid()::text = (storage.foldername(name))[1]);

DROP POLICY IF EXISTS "cbl_avatars_owner_select" ON storage.objects;
CREATE POLICY "cbl_avatars_owner_select" ON storage.objects
    FOR SELECT TO authenticated
    USING (bucket_id = 'avatars' AND auth.uid()::text = (storage.foldername(name))[1]);

DROP POLICY IF EXISTS "cbl_avatars_owner_insert" ON storage.objects;
CREATE POLICY "cbl_avatars_owner_insert" ON storage.objects
    FOR INSERT TO authenticated
    WITH CHECK (bucket_id = 'avatars' AND auth.uid()::text = (storage.foldername(name))[1]);

DROP POLICY IF EXISTS "cbl_avatars_owner_update" ON storage.objects;
CREATE POLICY "cbl_avatars_owner_update" ON storage.objects
    FOR UPDATE TO authenticated
    USING (bucket_id = 'avatars' AND auth.uid()::text = (storage.foldername(name))[1]);

DROP POLICY IF EXISTS "cbl_avatars_owner_delete" ON storage.objects;
CREATE POLICY "cbl_avatars_owner_delete" ON storage.objects
    FOR DELETE TO authenticated
    USING (bucket_id = 'avatars' AND auth.uid()::text = (storage.foldername(name))[1]);

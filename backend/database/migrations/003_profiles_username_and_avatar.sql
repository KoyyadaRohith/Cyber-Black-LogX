-- Cyber Black LogX — Migration 003: Add username and profile_image to public.profiles
-- Safe, additive migration preserving all existing tables, constraints, and RLS policies.

ALTER TABLE public.profiles
    ADD COLUMN IF NOT EXISTS username TEXT,
    ADD COLUMN IF NOT EXISTS profile_image TEXT NOT NULL DEFAULT '';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'chk_profiles_username_format'
    ) THEN
        ALTER TABLE public.profiles
            ADD CONSTRAINT chk_profiles_username_format
            CHECK (username IS NULL OR username ~ '^[a-z0-9_]{3,30}$');
    END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS idx_profiles_username_lower
    ON public.profiles (LOWER(username))
    WHERE username IS NOT NULL;

-- Cyber Black LogX — Phase 07.5 Migration 003: Least-Privilege Role Grants
-- Grants required schema/table privileges to service_role and authenticated
-- without disabling or weakening Row Level Security (RLS).

GRANT USAGE ON SCHEMA public TO anon, authenticated, service_role;

-- Backend privileged service_role access (backend enforces user_id scoping)
GRANT ALL ON ALL TABLES IN SCHEMA public TO service_role;
GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO service_role;

-- Authenticated user access (strictly gated by RLS policies in 002_rls_policies.sql)
GRANT SELECT, INSERT, UPDATE ON public.profiles TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.log_analysis_jobs TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.detection_alerts TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.security_recommendations TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.incidents TO authenticated;

-- Immutable feedback and audit log tables (no UPDATE or DELETE granted)
GRANT SELECT, INSERT ON public.analyst_feedback TO authenticated;
GRANT SELECT, INSERT ON public.audit_logs TO authenticated;

GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO authenticated;

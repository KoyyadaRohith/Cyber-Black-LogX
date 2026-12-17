-- Cyber Black LogX — Migration 010: Role Grants for Phase 09 & Threat Intelligence Tables
-- Grants required schema/table privileges to service_role and authenticated
-- for tables created in migrations 004, 006, 007, and 009.

GRANT USAGE ON SCHEMA public TO anon, authenticated, service_role;

-- Backend privileged service_role access across all tables and sequences
GRANT ALL ON ALL TABLES IN SCHEMA public TO service_role;
GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO service_role;

-- Authenticated user access (strictly gated by RLS policies)
GRANT SELECT, INSERT, UPDATE, DELETE ON public.parsed_log_records TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.incident_investigation_notes TO authenticated;
GRANT SELECT, INSERT ON public.incident_activity_history TO authenticated;
GRANT SELECT, INSERT, DELETE ON public.security_reports TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.threat_intelligence_lookups TO authenticated;

GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO authenticated;

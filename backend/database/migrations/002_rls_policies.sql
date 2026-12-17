-- Cyber Black LogX — Phase 07 Migration 002: Row Level Security (RLS) Policies
-- Ensures strict per-user isolation and prevents self-elevation of roles.

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.log_analysis_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.detection_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_recommendations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.analyst_feedback ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;

-- Prevent non-service-role users from modifying their own role column
CREATE OR REPLACE FUNCTION public.prevent_role_self_escalation()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.role IS DISTINCT FROM OLD.role AND auth.role() <> 'service_role' THEN
        RAISE EXCEPTION 'Only service_role may modify user roles.';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_prevent_role_escalation ON public.profiles;
CREATE TRIGGER trg_prevent_role_escalation
    BEFORE UPDATE ON public.profiles
    FOR EACH ROW EXECUTE FUNCTION public.prevent_role_self_escalation();

-- profiles
DROP POLICY IF EXISTS profiles_select_own ON public.profiles;
CREATE POLICY profiles_select_own ON public.profiles
    FOR SELECT USING (id = auth.uid());
DROP POLICY IF EXISTS profiles_insert_own ON public.profiles;
CREATE POLICY profiles_insert_own ON public.profiles
    FOR INSERT WITH CHECK (id = auth.uid() AND role = 'analyst');
DROP POLICY IF EXISTS profiles_update_own ON public.profiles;
CREATE POLICY profiles_update_own ON public.profiles
    FOR UPDATE USING (id = auth.uid()) WITH CHECK (id = auth.uid());

-- log_analysis_jobs
DROP POLICY IF EXISTS jobs_own_all ON public.log_analysis_jobs;
CREATE POLICY jobs_own_all ON public.log_analysis_jobs
    FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());

-- detection_alerts
DROP POLICY IF EXISTS alerts_own_all ON public.detection_alerts;
CREATE POLICY alerts_own_all ON public.detection_alerts
    FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());

-- security_recommendations
DROP POLICY IF EXISTS recs_own_all ON public.security_recommendations;
CREATE POLICY recs_own_all ON public.security_recommendations
    FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());

-- incidents
DROP POLICY IF EXISTS incidents_own_all ON public.incidents;
CREATE POLICY incidents_own_all ON public.incidents
    FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());

-- analyst_feedback
DROP POLICY IF EXISTS feedback_own_all ON public.analyst_feedback;
CREATE POLICY feedback_own_all ON public.analyst_feedback
    FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());

-- audit_logs (read-only for owner; insert allowed for owner or service_role; no update/delete)
DROP POLICY IF EXISTS audit_select_own ON public.audit_logs;
CREATE POLICY audit_select_own ON public.audit_logs
    FOR SELECT USING (user_id = auth.uid());
DROP POLICY IF EXISTS audit_insert_own ON public.audit_logs;
CREATE POLICY audit_insert_own ON public.audit_logs
    FOR INSERT WITH CHECK (user_id = auth.uid());

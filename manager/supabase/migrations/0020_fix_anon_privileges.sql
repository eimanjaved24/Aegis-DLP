-- Correction: revoke anon/public direct table privileges on tables created
-- in migrations 0015-0019.
--
-- Migration 0014_close_anon_read_gap.sql revoked anon/public privileges
-- on all tables existing at that time, but subsequent migrations created
-- new tables without the same hardening. The Supabase default grants anon
-- SELECT on new public tables; combined with RLS policies that only
-- target 'authenticated' (not 'anon'), this left these tables readable
-- by unauthenticated users via the anon API key -- returning empty arrays
-- only because the tables are currently empty, not because access is
-- actually blocked at the privilege level.
--
-- This migration mirrors 0014's exact pattern for the 8 tables that
-- did not exist when 0014 was written.

-- audit_logs (0015_audit_logs.sql)
REVOKE ALL PRIVILEGES ON TABLE public.audit_logs FROM anon;
REVOKE ALL PRIVILEGES ON TABLE public.audit_logs FROM public;

-- endpoint_health (0015_agent_health_and_commands.sql)
REVOKE ALL PRIVILEGES ON TABLE public.endpoint_health FROM anon;
REVOKE ALL PRIVILEGES ON TABLE public.endpoint_health FROM public;

-- remote_commands (0015_agent_health_and_commands.sql)
REVOKE ALL PRIVILEGES ON TABLE public.remote_commands FROM anon;
REVOKE ALL PRIVILEGES ON TABLE public.remote_commands FROM public;

-- agent_builds (0016_agent_updates.sql)
REVOKE ALL PRIVILEGES ON TABLE public.agent_builds FROM anon;
REVOKE ALL PRIVILEGES ON TABLE public.agent_builds FROM public;

-- agent_update_status (0016_agent_updates.sql)
REVOKE ALL PRIVILEGES ON TABLE public.agent_update_status FROM anon;
REVOKE ALL PRIVILEGES ON TABLE public.agent_update_status FROM public;

-- notification_channels (0017_notifications.sql)
REVOKE ALL PRIVILEGES ON TABLE public.notification_channels FROM anon;
REVOKE ALL PRIVILEGES ON TABLE public.notification_channels FROM public;

-- notification_rules (0017_notifications.sql)
REVOKE ALL PRIVILEGES ON TABLE public.notification_rules FROM anon;
REVOKE ALL PRIVILEGES ON TABLE public.notification_rules FROM public;

-- uninstall_tokens (0019_self_protection.sql)
REVOKE ALL PRIVILEGES ON TABLE public.uninstall_tokens FROM anon;
REVOKE ALL PRIVILEGES ON TABLE public.uninstall_tokens FROM public;

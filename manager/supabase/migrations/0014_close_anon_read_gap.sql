-- ============================================================================
-- 0014_close_anon_read_gap.sql
--
-- Security fix:
--   Close unintended anonymous/public access to application tables.
--
-- Live inspection confirmed:
--   1. Existing authenticated RLS policies are correct.
--   2. No rogue anon/public RLS policies are currently visible.
--   3. The anon role nevertheless has direct table privileges, including
--      SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES and TRIGGER.
--
-- This migration:
--   1. Removes any anon/public SELECT/ALL RLS policies defensively.
--   2. Enables RLS on the affected tables.
--   3. Revokes ALL table privileges from anon.
--   4. Revokes ALL table privileges from public.
--   5. Keeps existing authenticated application policies intact.
--   6. Makes server-only tables deny-all for anon/authenticated/public.
--
-- IMPORTANT:
--   This migration does NOT connect to or modify a live database by itself.
--   Run it manually through the Supabase SQL Editor.
-- ============================================================================


-- ============================================================================
-- 1. Affected application tables
-- ============================================================================

-- These are intentionally written explicitly rather than using a broad
-- database-wide sweep so unrelated Supabase/system tables are not affected.


-- ============================================================================
-- 2. Ensure RLS is enabled
-- ============================================================================

ALTER TABLE public.alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.endpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.endpoint_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.login_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.file_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.print_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.browser_upload_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.enrollment_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.endpoint_secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.policy_acknowledgments ENABLE ROW LEVEL SECURITY;


-- ============================================================================
-- 3. Defensive removal of anon/public SELECT or ALL RLS policies
-- ============================================================================
--
-- The live inspection currently shows no such policies, but this catches:
--
--   - historical policies such as:
--       "anon can read endpoints"
--       "anon can read endpoint_groups"
--
--   - dashboard-created policies
--   - policies with unknown names
--   - policies targeting anon
--   - policies targeting public
--   - combined anon/authenticated policies
--
-- Existing authenticated-only policies are NOT touched.
--
-- If a combined anon/authenticated policy exists, it is dropped here.
-- The intended authenticated policy already exists from the earlier
-- migrations and is therefore not recreated by this migration.
-- ============================================================================

DO $$
DECLARE
    p RECORD;
BEGIN
    FOR p IN
        SELECT
            schemaname,
            tablename,
            policyname
        FROM pg_policies
        WHERE schemaname = 'public'
          AND tablename IN (
              'alerts',
              'incidents',
              'endpoints',
              'policies',
              'endpoint_groups',
              'profiles',
              'login_history',
              'file_events',
              'print_events',
              'browser_upload_events',
              'enrollment_codes',
              'endpoint_secrets',
              'policy_acknowledgments'
          )
          AND cmd IN ('SELECT', 'ALL')
          AND (
              'anon'::name = ANY (roles)
              OR
              'public'::name = ANY (roles)
          )
    LOOP
        EXECUTE format(
            'DROP POLICY IF EXISTS %I ON %I.%I',
            p.policyname,
            p.schemaname,
            p.tablename
        );
    END LOOP;
END
$$;


-- ============================================================================
-- 4. Remove direct table privileges from anon
-- ============================================================================
--
-- The live inspection showed that anon currently has:
--
--   SELECT
--   INSERT
--   UPDATE
--   DELETE
--   TRUNCATE
--   REFERENCES
--   TRIGGER
--
-- on the application tables.
--
-- There is no reason for the unauthenticated Supabase role to have these
-- direct table privileges. RLS policies are not a substitute for removing
-- unnecessary grants, so remove them explicitly.
-- ============================================================================

REVOKE ALL PRIVILEGES ON TABLE public.alerts
    FROM anon;

REVOKE ALL PRIVILEGES ON TABLE public.incidents
    FROM anon;

REVOKE ALL PRIVILEGES ON TABLE public.endpoints
    FROM anon;

REVOKE ALL PRIVILEGES ON TABLE public.policies
    FROM anon;

REVOKE ALL PRIVILEGES ON TABLE public.endpoint_groups
    FROM anon;

REVOKE ALL PRIVILEGES ON TABLE public.profiles
    FROM anon;

REVOKE ALL PRIVILEGES ON TABLE public.login_history
    FROM anon;

REVOKE ALL PRIVILEGES ON TABLE public.file_events
    FROM anon;

REVOKE ALL PRIVILEGES ON TABLE public.print_events
    FROM anon;

REVOKE ALL PRIVILEGES ON TABLE public.browser_upload_events
    FROM anon;

REVOKE ALL PRIVILEGES ON TABLE public.enrollment_codes
    FROM anon;

REVOKE ALL PRIVILEGES ON TABLE public.endpoint_secrets
    FROM anon;

REVOKE ALL PRIVILEGES ON TABLE public.policy_acknowledgments
    FROM anon;


-- ============================================================================
-- 5. Remove PUBLIC table privileges
-- ============================================================================
--
-- PUBLIC is a PostgreSQL pseudo-role. Privileges granted to PUBLIC are
-- inherited by roles such as anon and authenticated.
--
-- Existing authenticated privileges are granted directly to authenticated,
-- so removing PUBLIC privileges does not remove those direct authenticated
-- grants.
-- ============================================================================

REVOKE ALL PRIVILEGES ON TABLE public.alerts
    FROM PUBLIC;

REVOKE ALL PRIVILEGES ON TABLE public.incidents
    FROM PUBLIC;

REVOKE ALL PRIVILEGES ON TABLE public.endpoints
    FROM PUBLIC;

REVOKE ALL PRIVILEGES ON TABLE public.policies
    FROM PUBLIC;

REVOKE ALL PRIVILEGES ON TABLE public.endpoint_groups
    FROM PUBLIC;

REVOKE ALL PRIVILEGES ON TABLE public.profiles
    FROM PUBLIC;

REVOKE ALL PRIVILEGES ON TABLE public.login_history
    FROM PUBLIC;

REVOKE ALL PRIVILEGES ON TABLE public.file_events
    FROM PUBLIC;

REVOKE ALL PRIVILEGES ON TABLE public.print_events
    FROM PUBLIC;

REVOKE ALL PRIVILEGES ON TABLE public.browser_upload_events
    FROM PUBLIC;

REVOKE ALL PRIVILEGES ON TABLE public.enrollment_codes
    FROM PUBLIC;

REVOKE ALL PRIVILEGES ON TABLE public.endpoint_secrets
    FROM PUBLIC;

REVOKE ALL PRIVILEGES ON TABLE public.policy_acknowledgments
    FROM PUBLIC;


-- ============================================================================
-- 6. Server-only tables
-- ============================================================================
--
-- enrollment_codes and endpoint_secrets must not be directly readable or
-- writable by either authenticated or anonymous users.
--
-- The application/server-side privileged role can still access them as
-- appropriate.
-- ============================================================================

REVOKE ALL PRIVILEGES ON TABLE public.enrollment_codes
    FROM authenticated;

REVOKE ALL PRIVILEGES ON TABLE public.endpoint_secrets
    FROM authenticated;


-- ============================================================================
-- 7. Verification: remaining anon/public RLS policies
-- ============================================================================
--
-- Expected result: ZERO ROWS.
-- ============================================================================

SELECT
    schemaname,
    tablename,
    policyname,
    roles,
    cmd,
    qual
FROM pg_policies
WHERE schemaname = 'public'
  AND tablename IN (
      'alerts',
      'incidents',
      'endpoints',
      'policies',
      'endpoint_groups',
      'profiles',
      'login_history',
      'file_events',
      'print_events',
      'browser_upload_events',
      'enrollment_codes',
      'endpoint_secrets',
      'policy_acknowledgments'
  )
  AND cmd IN ('SELECT', 'ALL')
  AND (
      'anon'::name = ANY (roles)
      OR
      'public'::name = ANY (roles)
  )
ORDER BY tablename, policyname;


-- ============================================================================
-- 8. Verification: table-level privileges
-- ============================================================================
--
-- Expected:
--
--   anon          -> ZERO ROWS
--   public        -> ZERO ROWS
--
-- authenticated may still have privileges on normal application tables,
-- because those privileges are required for the existing RLS-based model.
--
-- enrollment_codes and endpoint_secrets should have no authenticated grants.
-- ============================================================================

SELECT
    grantee,
    table_schema,
    table_name,
    privilege_type
FROM information_schema.role_table_grants
WHERE table_schema = 'public'
  AND table_name IN (
      'alerts',
      'incidents',
      'endpoints',
      'policies',
      'endpoint_groups',
      'profiles',
      'login_history',
      'file_events',
      'print_events',
      'browser_upload_events',
      'enrollment_codes',
      'endpoint_secrets',
      'policy_acknowledgments'
  )
  AND grantee IN ('anon', 'public', 'authenticated')
ORDER BY
    table_name,
    grantee,
    privilege_type;


-- ============================================================================
-- 9. Verification: RLS enabled
-- ============================================================================
--
-- Expected: relrowsecurity = true for every table.
-- ============================================================================

SELECT
    n.nspname AS schemaname,
    c.relname AS tablename,
    c.relrowsecurity AS rls_enabled,
    c.relforcerowsecurity AS force_rls
FROM pg_class c
JOIN pg_namespace n
    ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relname IN (
      'alerts',
      'incidents',
      'endpoints',
      'policies',
      'endpoint_groups',
      'profiles',
      'login_history',
      'file_events',
      'print_events',
      'browser_upload_events',
      'enrollment_codes',
      'endpoint_secrets',
      'policy_acknowledgments'
  )
ORDER BY c.relname;
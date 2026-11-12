-- Endpoint DLP - UEBA-Lite: align read access of the detection tables.
--
-- 0047 / 0048 let ANY authenticated role (including read_only) read
-- ueba_anomaly_results, ueba_persistent_anomalies and
-- ueba_persistent_anomaly_members. Those rows name individual users and
-- describe their behaviour, exactly like ueba_events and the baselines, which
-- only admin / auditor / super_admin may read (with the MFA mandate).
-- This replaces the three policies with the same rule. 0047 and 0048 now
-- define the strict policy themselves (so re-applying them can never reopen
-- the hole); this migration is the forward fix for databases that already
-- ran their original text, and is idempotent either way. Writes are unchanged:
-- there is no write policy and only the service role writes.

drop policy if exists "authenticated users can read ueba_anomaly_results" on public.ueba_anomaly_results;
drop policy if exists "admin/auditor/super_admin can read ueba_anomaly_results" on public.ueba_anomaly_results;
create policy "admin/auditor/super_admin can read ueba_anomaly_results"
  on public.ueba_anomaly_results
  for select
  to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());

drop policy if exists "authenticated users can read ueba_persistent_anomalies" on public.ueba_persistent_anomalies;
drop policy if exists "admin/auditor/super_admin can read ueba_persistent_anomalies" on public.ueba_persistent_anomalies;
create policy "admin/auditor/super_admin can read ueba_persistent_anomalies"
  on public.ueba_persistent_anomalies
  for select
  to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());

drop policy if exists "authenticated users can read ueba_persistent_anomaly_members" on public.ueba_persistent_anomaly_members;
drop policy if exists "admin/auditor/super_admin can read ueba_persistent_anomaly_members" on public.ueba_persistent_anomaly_members;
create policy "admin/auditor/super_admin can read ueba_persistent_anomaly_members"
  on public.ueba_persistent_anomaly_members
  for select
  to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());

-- Defense in depth: 0047 / 0048 revoked only anon and public. The Supabase
-- default grants still gave `authenticated` INSERT / UPDATE / DELETE /
-- TRUNCATE on these tables; row-level security (no write policy) blocks row
-- writes, but TRUNCATE is not subject to RLS. Same treatment as 0045.
revoke insert, update, delete, truncate on table public.ueba_anomaly_results from authenticated;
revoke insert, update, delete, truncate on table public.ueba_persistent_anomalies from authenticated;
revoke insert, update, delete, truncate on table public.ueba_persistent_anomaly_members from authenticated;

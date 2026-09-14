-- Endpoint DLP - Milestone: audit logs (spec section N)
--
-- Design notes:
--   * audit_logs records every meaningful *human admin* action in the
--     console: who (actor_id, actor_email), when (created_at), what
--     (action), what it affected (target_type/target_id), what changed
--     (old_value/new_value jsonb snapshots), and from where (ip_address).
--     Agent-side actions (policy application, enforcement events) are
--     deliberately NOT recorded here -- those are already covered by the
--     incident/event system (migration 0013); this table is specifically
--     about human admin actions.
--   * actor_id references profiles with ON DELETE SET NULL (not CASCADE)
--     and actor_email is denormalized as a plain text column: if a user
--     is later removed from Supabase Auth (which cascades profiles),
--     their audit trail survives with the email they used at the time --
--     the whole point of the denormalized email per the spec.
--   * actor_email is denormalized rather than derived from a join so the
--     trail keeps working (and stays filterable) even after the actor's
--     profile row is gone.
--   * target_id is plain text, not uuid: most targets are uuids
--     (endpoint/group/policy/incident/alert ids, profile ids), but
--     enrollment code generation has no row id to point at, so the
--     generated code itself is recorded there. Nullable for actions with
--     no sensible target id.
--   * old_value/new_value are full jsonb snapshots of the affected row
--     before/after the write (full rows, not just the changed fields) --
--     for creates old_value is null, for deletes new_value is null. For
--     complex objects like policies this means the whole stored row is
--     captured, which is what makes the console's old/new diff view
--     complete without needing per-field bookkeeping at call sites.
--   * action is a plain text check constraint, same spirit as every other
--     enumerated column in this schema (policies.type, incidents.status,
--     etc.) -- widening it later is a one-line ALTER.
--   * RLS: read only for admin/auditor/super_admin (the auditor role can
--     review the trail but never writes; admin/super_admin are the ones
--     whose actions get recorded). Mirrors the login_history read policy
--     (migration 0005) including the MFA mandate via
--     session_meets_role_requirements(). There are deliberately NO
--     insert/update/delete policies for anon/authenticated: rows are only
--     ever written by the Express service-role client (lib/auditLog.js),
--     exactly like login_history.
--   * No retention/pruning as of this milestone -- same "revisit before
--     real production use" caveat as the high-volume event tables.

-- ---------------------------------------------------------------------
-- audit_logs
-- ---------------------------------------------------------------------
create table if not exists public.audit_logs (
  id          uuid primary key default gen_random_uuid(),
  actor_id    uuid references public.profiles (id) on delete set null,
  actor_email text not null,
  action      text not null check (action in (
    'endpoint.rename',
    'endpoint.remove',
    'group.create',
    'group.rename',
    'group.remove',
    'policy.create',
    'policy.update',
    'policy.delete',
    'user.role_change',
    'enrollment_code.generate',
    'incident.update',
    'alert.acknowledge'
  )),
  target_type text not null,
  target_id   text,
  old_value   jsonb,
  new_value   jsonb,
  ip_address  text,
  created_at  timestamptz not null default now()
);

-- Descending on created_at since the Audit Log page always sorts
-- newest-first; actor_email/action independently since the query route
-- filters on each (see routes/auditLogs.js), same rationale as
-- incidents' index set (migration 0013).
create index if not exists audit_logs_created_at_idx on public.audit_logs (created_at desc);
create index if not exists audit_logs_actor_email_idx on public.audit_logs (actor_email);
create index if not exists audit_logs_action_idx on public.audit_logs (action);

alter table public.audit_logs enable row level security;

drop policy if exists "admin/auditor/super_admin can read audit_logs" on public.audit_logs;

create policy "admin/auditor/super_admin can read audit_logs"
  on public.audit_logs
  for select
  to authenticated
  using (
    public.current_user_role() in ('admin', 'auditor', 'super_admin')
    and public.session_meets_role_requirements()
  );

-- No insert/update/delete policies for anon/authenticated: only the
-- service role (Express, lib/auditLog.js) writes audit_logs.

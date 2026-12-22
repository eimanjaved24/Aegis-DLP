-- Automatic enforcement at a risk threshold (FYP-1 Module 8: "scores above 90
-- dispatch an automatic enforcement command back to the Endpoint Agent to
-- temporarily disable clipboard output and lock the workstation").
--
--   * remote command disable_clipboard: a timed paste lockdown on the agent
--     (agent/Services/ClipboardLockdownState.cs). Optional parameter
--     minutes (1-240, default 30).
--   * risk_auto_enforcements: one row per automatic action -- which entity,
--     the score and threshold, the settings version and the commands queued.
--     Append-only: rows are never changed or deleted by the application;
--     the cooldown between actions for one entity is read from here.
--
-- Off by default: nothing happens until risk settings enable it
-- (settings.enforcement.enabled). Idempotent.

alter table public.remote_commands drop constraint if exists remote_commands_command_type_check;
alter table public.remote_commands add constraint remote_commands_command_type_check check (command_type in (
  'restart_agent', 'refresh_policy', 'collect_logs', 'force_scan', 'lock_workstation', 'restart_endpoint', 'shutdown_endpoint',
  'quarantine_file', 'restore_quarantined_file', 'kill_process', 'disable_device', 'enable_device', 'notify_user',
  'disable_clipboard'
));

create table if not exists public.risk_auto_enforcements (
  id               uuid primary key default gen_random_uuid(),
  entity_kind      text not null check (entity_kind in ('user','device')),
  entity_id        text not null check (char_length(entity_id) between 1 and 200),
  endpoint_id      uuid not null references public.endpoints (id) on delete cascade,
  score            integer not null check (score between 0 and 100),
  threshold        integer not null check (threshold between 1 and 100),
  settings_version integer not null check (settings_version >= 0),
  actions          text[] not null check (cardinality(actions) between 1 and 4),
  command_ids      uuid[] not null default '{}',
  reason           jsonb not null default '{}'::jsonb check (jsonb_typeof(reason) = 'object'),
  created_at       timestamptz not null default now()
);
create index if not exists risk_auto_enforcements_entity_idx on public.risk_auto_enforcements (entity_kind, entity_id, created_at desc);
create index if not exists risk_auto_enforcements_endpoint_idx on public.risk_auto_enforcements (endpoint_id, created_at desc);
create index if not exists risk_auto_enforcements_created_idx on public.risk_auto_enforcements (created_at desc);

create or replace function public.risk_auto_enforcements_append_only() returns trigger
language plpgsql set search_path = '' as $$
begin
  -- deleting an endpoint removes its rows (on delete cascade); nothing else may change them
  if tg_op = 'DELETE' and not exists (select 1 from public.endpoints e where e.id = old.endpoint_id) then
    return old;
  end if;
  raise exception 'risk_auto_enforcements is append-only' using errcode = '23514';
end $$;
drop trigger if exists risk_auto_enforcements_append_only on public.risk_auto_enforcements;
create trigger risk_auto_enforcements_append_only before update or delete on public.risk_auto_enforcements
  for each row execute function public.risk_auto_enforcements_append_only();
revoke all on function public.risk_auto_enforcements_append_only() from public, anon, authenticated;

alter table public.risk_auto_enforcements enable row level security;
drop policy if exists "admin/auditor/super_admin can read risk_auto_enforcements" on public.risk_auto_enforcements;
create policy "admin/auditor/super_admin can read risk_auto_enforcements" on public.risk_auto_enforcements for select to authenticated
  using (public.current_user_role() in ('admin','auditor','super_admin') and public.session_meets_role_requirements());
revoke all privileges on table public.risk_auto_enforcements from anon, public;
revoke insert, update, delete, truncate on table public.risk_auto_enforcements from authenticated;
grant select on table public.risk_auto_enforcements to authenticated;

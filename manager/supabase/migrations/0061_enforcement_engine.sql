-- 0061: Central Enforcement Engine -- structured enforcement results and
-- remote enforcement commands (docs/ENFORCEMENT_RESULT_LOGGING.md,
-- docs/REMOTE_ENFORCEMENT_COMMANDS.md).
--
-- Additive. Nothing existing is renamed or removed:
--   * enforcement_results: one immutable row per enforcement result the
--     agent's engine produced (policy-driven, module-reported, agent
--     lifecycle or remote command). Written only by the manager's
--     service-role code from the agent ingest route.
--   * remote_commands: new enforcement command types, an extended status
--     lifecycle, parameters, expiry, idempotency key, integrity code and a
--     link to the structured result. The original seven command types and
--     the pending -> acknowledged -> completed/failed lifecycle are kept.
--   * remote_command_events: append-only history of every command's
--     creation and status change, written by a trigger (so it cannot be
--     skipped by a route). This is the remote-command audit trail; the shared
--     audit_logs action list is left unchanged (UEBA schema tests pin it).
--
-- Single tenant: one Supabase project is one organisation, as for every other
-- table; there is no tenant column anywhere in the schema.

-- ---------------------------------------------------------------------------
-- enforcement_results
-- ---------------------------------------------------------------------------
create table if not exists public.enforcement_results (
  id                  uuid primary key,                       -- the agent's result id (idempotent ingest)
  request_id          text not null check (char_length(request_id) between 1 and 128),
  endpoint_id         uuid not null references public.endpoints (id) on delete cascade,
  origin              text not null check (origin in ('local_policy', 'remote_command', 'module_reported', 'agent_lifecycle')),
  source_module       text not null check (source_module ~ '^[a-z][a-z0-9_]{0,63}$'),
  action              text not null check (action in (
                        'block', 'allow', 'warn_user', 'notify_user', 'quarantine_file', 'restore_quarantined_file',
                        'kill_process', 'disable_device', 'enable_device', 'remove_pairing')),
  target_type         text not null check (target_type in (
                        'usb_device_node', 'bluetooth_device_node', 'bluetooth_device', 'print_job', 'browser_upload',
                        'clipboard_paste', 'screenshot_shortcut', 'screenshot_clipboard', 'file', 'quarantine_item',
                        'process', 'user_session', 'endpoint')),
  target_id           text not null check (char_length(target_id) between 1 and 2048),
  status              text not null check (status in (
                        'pending', 'accepted', 'executing', 'succeeded', 'failed', 'unsupported', 'rejected',
                        'expired', 'cancelled', 'partially_succeeded')),
  attempted           boolean not null,
  verified            boolean not null,
  result_code         text not null check (result_code ~ '^[a-z0-9_]{1,64}$'),
  explanation         text not null check (char_length(explanation) <= 500),
  failure_reason      text check (char_length(failure_reason) <= 300),
  decision_id         text check (char_length(decision_id) <= 128),
  policy_id           uuid,
  policy_version      integer check (policy_version between 1 and 999999999),
  policy_content_hash text check (policy_content_hash ~ '^[0-9a-f]{64}$'),
  reason_code         text check (char_length(reason_code) <= 128),
  remote_command_id   uuid references public.remote_commands (id) on delete set null,
  user_sid            text check (user_sid ~ '^S-1-[0-9-]{1,180}$'),
  adapter_name        text check (char_length(adapter_name) <= 64),
  adapter_version     text check (char_length(adapter_version) <= 32),
  requested_at        timestamptz not null,
  started_at          timestamptz,
  completed_at        timestamptz not null,
  duration_ms         bigint not null check (duration_ms >= 0),
  metadata            jsonb not null default '{}'::jsonb check (jsonb_typeof(metadata) = 'object' and pg_column_size(metadata) <= 8192),
  received_at         timestamptz not null default now(),
  -- A verified result was attempted; a remote result names its command; a
  -- policy version comes with its content hash.
  check (not verified or attempted),
  check (origin <> 'remote_command' or remote_command_id is not null or result_code in ('integrity_failed', 'integrity_missing')),
  check ((policy_version is null) = (policy_content_hash is null))
);

create index if not exists enforcement_results_endpoint_idx on public.enforcement_results (endpoint_id, completed_at desc);
create index if not exists enforcement_results_completed_idx on public.enforcement_results (completed_at desc);
create index if not exists enforcement_results_policy_idx on public.enforcement_results (policy_id, policy_version) where policy_id is not null;
create index if not exists enforcement_results_decision_idx on public.enforcement_results (decision_id) where decision_id is not null;
create index if not exists enforcement_results_command_idx on public.enforcement_results (remote_command_id) where remote_command_id is not null;
create index if not exists enforcement_results_status_idx on public.enforcement_results (status, completed_at desc);

create or replace function public.enforcement_results_immutable() returns trigger
language plpgsql set search_path = '' as $$
begin
  raise exception 'enforcement_results rows are immutable';
end $$;
drop trigger if exists enforcement_results_no_update on public.enforcement_results;
create trigger enforcement_results_no_update before update on public.enforcement_results
  for each row execute function public.enforcement_results_immutable();
revoke all on function public.enforcement_results_immutable() from public, anon, authenticated;

alter table public.enforcement_results enable row level security;
drop policy if exists "admin/auditor/super_admin can read enforcement_results" on public.enforcement_results;
create policy "admin/auditor/super_admin can read enforcement_results" on public.enforcement_results
  for select to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());
revoke all privileges on table public.enforcement_results from anon, public;
revoke all privileges on table public.enforcement_results from authenticated;
grant select on table public.enforcement_results to authenticated;

-- ---------------------------------------------------------------------------
-- remote_commands: enforcement commands and the extended lifecycle
-- ---------------------------------------------------------------------------
alter table public.remote_commands
  add column if not exists parameters             jsonb not null default '{}'::jsonb,
  add column if not exists expires_at             timestamptz,
  add column if not exists idempotency_key        text,
  add column if not exists integrity_mac          text,
  add column if not exists reason                 text,
  add column if not exists requested_role         text,
  add column if not exists result_code            text,
  add column if not exists enforcement_result_id  uuid,
  add column if not exists updated_at             timestamptz not null default now(),
  add column if not exists completed_at           timestamptz,
  add column if not exists cancelled_by           uuid references public.profiles (id) on delete set null,
  add column if not exists cancelled_at           timestamptz;

alter table public.remote_commands drop constraint if exists remote_commands_command_type_check;
alter table public.remote_commands add constraint remote_commands_command_type_check check (command_type in (
  'restart_agent', 'refresh_policy', 'collect_logs', 'force_scan', 'lock_workstation', 'restart_endpoint', 'shutdown_endpoint',
  'quarantine_file', 'restore_quarantined_file', 'kill_process', 'disable_device', 'enable_device', 'notify_user'
));

alter table public.remote_commands drop constraint if exists remote_commands_status_check;
alter table public.remote_commands add constraint remote_commands_status_check check (status in (
  'pending', 'acknowledged', 'accepted', 'executing', 'completed', 'failed', 'partially_succeeded', 'expired', 'cancelled'
));

alter table public.remote_commands drop constraint if exists remote_commands_enforcement_fields_check;
alter table public.remote_commands add constraint remote_commands_enforcement_fields_check check (
  jsonb_typeof(parameters) = 'object' and pg_column_size(parameters) <= 4096
  and (idempotency_key is null or idempotency_key ~ '^[A-Za-z0-9_.:-]{1,128}$')
  and (integrity_mac is null or integrity_mac ~ '^[0-9a-f]{64}$')
  and (reason is null or char_length(reason) <= 500)
  and (result_code is null or result_code ~ '^[a-z0-9_]{1,64}$')
  -- Enforcement commands always carry an expiry and an integrity code.
  and (command_type not in ('quarantine_file', 'restore_quarantined_file', 'kill_process', 'disable_device', 'enable_device', 'notify_user')
       or (expires_at is not null and integrity_mac is not null))
);

create unique index if not exists remote_commands_idempotency_idx
  on public.remote_commands (endpoint_id, idempotency_key) where idempotency_key is not null;
create index if not exists remote_commands_pending_expiry_idx
  on public.remote_commands (endpoint_id, expires_at) where status = 'pending';

-- Status transitions (idempotent: setting the current status again is a
-- no-op that changes nothing). A finished command never changes again.
create or replace function public.remote_command_transition_allowed(from_status text, to_status text)
returns boolean language sql immutable set search_path = '' as $$
  select from_status = to_status or case from_status
    when 'pending'      then to_status in ('acknowledged', 'expired', 'cancelled')
    when 'acknowledged' then to_status in ('accepted', 'executing', 'completed', 'failed', 'partially_succeeded', 'expired', 'cancelled')
    when 'accepted'     then to_status in ('executing', 'completed', 'failed', 'partially_succeeded', 'expired', 'cancelled')
    when 'executing'    then to_status in ('completed', 'failed', 'partially_succeeded')
    else false
  end
$$;

create or replace function public.remote_commands_guard() returns trigger
language plpgsql set search_path = '' as $$
begin
  if new.id <> old.id or new.endpoint_id <> old.endpoint_id or new.command_type <> old.command_type
     or new.parameters <> old.parameters or new.expires_at is distinct from old.expires_at
     or new.integrity_mac is distinct from old.integrity_mac or new.idempotency_key is distinct from old.idempotency_key
     or new.requested_by is distinct from old.requested_by or new.requested_at <> old.requested_at then
    raise exception 'a remote command''s target and parameters cannot change' using errcode = '23514';
  end if;
  if not public.remote_command_transition_allowed(old.status, new.status) then
    raise exception 'remote command status % cannot change to %', old.status, new.status using errcode = '23514';
  end if;
  if old.status = new.status and old.status in ('completed', 'failed', 'partially_succeeded', 'expired', 'cancelled')
     and (new.result is distinct from old.result or new.result_code is distinct from old.result_code
          or new.enforcement_result_id is distinct from old.enforcement_result_id) then
    raise exception 'a finished remote command cannot be changed' using errcode = '23514';
  end if;
  new.updated_at := now();
  if new.status in ('completed', 'failed', 'partially_succeeded', 'expired', 'cancelled') and old.status <> new.status then
    new.completed_at := now();
  end if;
  return new;
end $$;
drop trigger if exists remote_commands_guard on public.remote_commands;
create trigger remote_commands_guard before update on public.remote_commands
  for each row execute function public.remote_commands_guard();
revoke all on function public.remote_commands_guard() from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- remote_command_events: append-only command history
-- ---------------------------------------------------------------------------
create table if not exists public.remote_command_events (
  id           bigint generated always as identity primary key,
  command_id   uuid not null,
  endpoint_id  uuid not null,
  command_type text not null,
  event        text not null check (event in (
                 'created', 'acknowledged', 'accepted', 'executing', 'completed', 'failed',
                 'partially_succeeded', 'expired', 'cancelled')),
  actor_id     uuid,
  result_code  text,
  created_at   timestamptz not null default now()
);
create index if not exists remote_command_events_command_idx on public.remote_command_events (command_id, id);
create index if not exists remote_command_events_created_idx on public.remote_command_events (created_at desc);

create or replace function public.remote_command_events_record() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if tg_op = 'INSERT' then
    insert into public.remote_command_events (command_id, endpoint_id, command_type, event, actor_id)
    values (new.id, new.endpoint_id, new.command_type, 'created', new.requested_by);
  elsif new.status <> old.status then
    insert into public.remote_command_events (command_id, endpoint_id, command_type, event, actor_id, result_code)
    values (new.id, new.endpoint_id, new.command_type, new.status,
            case when new.status = 'cancelled' then new.cancelled_by end, new.result_code);
  end if;
  return null;
end $$;
drop trigger if exists remote_commands_history on public.remote_commands;
create trigger remote_commands_history after insert or update on public.remote_commands
  for each row execute function public.remote_command_events_record();
revoke all on function public.remote_command_events_record() from public, anon, authenticated;

create or replace function public.remote_command_events_immutable() returns trigger
language plpgsql set search_path = '' as $$
begin
  raise exception 'remote_command_events rows are append-only';
end $$;
drop trigger if exists remote_command_events_no_change on public.remote_command_events;
create trigger remote_command_events_no_change before update or delete on public.remote_command_events
  for each row execute function public.remote_command_events_immutable();
drop trigger if exists remote_command_events_no_truncate on public.remote_command_events;
create trigger remote_command_events_no_truncate before truncate on public.remote_command_events
  for each statement execute function public.remote_command_events_immutable();
revoke all on function public.remote_command_events_immutable() from public, anon, authenticated;

alter table public.remote_command_events enable row level security;
drop policy if exists "admin/auditor/super_admin can read remote_command_events" on public.remote_command_events;
create policy "admin/auditor/super_admin can read remote_command_events" on public.remote_command_events
  for select to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());
revoke all privileges on table public.remote_command_events from anon, public;
revoke all privileges on table public.remote_command_events from authenticated;
grant select on table public.remote_command_events to authenticated;

-- Escalations of user and device risk. One open escalation per entity; every change
-- is an event row (audit). All state changes go through the two functions below,
-- which only the server (service role) can call.
create table if not exists public.risk_entity_escalations (
  id               uuid primary key default gen_random_uuid(),
  entity_kind      text not null check (entity_kind in ('user','device')),
  entity_id        text not null,
  level            text not null check (level in ('high','critical')),
  peak_level       text not null check (peak_level in ('high','critical')),
  status           text not null default 'open' check (status in ('open','acknowledged','resolved')),
  score            integer not null check (score between 0 and 100),
  config_hash      text not null,
  reason           jsonb not null,
  opened_at        timestamptz not null default now(),
  updated_at       timestamptz not null default now(),
  acknowledged_by  uuid references auth.users (id) on delete set null,
  acknowledged_at  timestamptz,
  resolved_at      timestamptz,
  resolved_by      uuid references auth.users (id) on delete set null,
  resolution       text check (resolution in ('manual','recovered')),
  resolution_note  text
);
create unique index if not exists risk_entity_escalations_one_open
  on public.risk_entity_escalations (entity_kind, entity_id) where status <> 'resolved';
create index if not exists risk_entity_escalations_status_idx on public.risk_entity_escalations (status, opened_at desc);

create table if not exists public.risk_entity_escalation_events (
  id            bigint generated always as identity primary key,
  escalation_id uuid not null references public.risk_entity_escalations (id) on delete cascade,
  event_type    text not null check (event_type in ('opened','raised','lowered','acknowledged','resolved','recovered')),
  from_level    text, to_level text, score integer,
  actor         uuid references auth.users (id) on delete set null,
  note          text,
  at            timestamptz not null default now()
);
create index if not exists risk_entity_escalation_events_idx on public.risk_entity_escalation_events (escalation_id, at);

-- p_level null means the entity is no longer at high or critical.
create or replace function public.risk_escalation_apply(p_kind text, p_entity text, p_level text, p_score integer,
  p_config_hash text, p_reason jsonb, p_now timestamptz) returns text
language plpgsql security definer set search_path = '' as $$
declare r public.risk_entity_escalations%rowtype; rank_new int; rank_old int;
begin
  select * into r from public.risk_entity_escalations where entity_kind = p_kind and entity_id = p_entity and status <> 'resolved' for update;
  if p_level is null then
    if not found then return 'none'; end if;
    update public.risk_entity_escalations set status = 'resolved', resolution = 'recovered', resolved_at = p_now, updated_at = p_now, score = coalesce(p_score, score) where id = r.id;
    insert into public.risk_entity_escalation_events (escalation_id, event_type, from_level, score, at) values (r.id, 'recovered', r.level, p_score, p_now);
    return 'recovered';
  end if;
  if not found then
    insert into public.risk_entity_escalations (entity_kind, entity_id, level, peak_level, score, config_hash, reason, opened_at, updated_at)
      values (p_kind, p_entity, p_level, p_level, p_score, p_config_hash, p_reason, p_now, p_now) returning * into r;
    insert into public.risk_entity_escalation_events (escalation_id, event_type, to_level, score, at) values (r.id, 'opened', p_level, p_score, p_now);
    return 'opened';
  end if;
  rank_new := case p_level when 'critical' then 2 else 1 end;
  rank_old := case r.level when 'critical' then 2 else 1 end;
  if rank_new > rank_old then
    -- a higher level re-opens an acknowledged escalation so it is seen again
    update public.risk_entity_escalations set level = p_level, peak_level = p_level, status = 'open', acknowledged_by = null, acknowledged_at = null,
      score = p_score, config_hash = p_config_hash, reason = p_reason, updated_at = p_now where id = r.id;
    insert into public.risk_entity_escalation_events (escalation_id, event_type, from_level, to_level, score, at) values (r.id, 'raised', r.level, p_level, p_score, p_now);
    return 'raised';
  elsif rank_new < rank_old then
    update public.risk_entity_escalations set level = p_level, score = p_score, config_hash = p_config_hash, reason = p_reason, updated_at = p_now where id = r.id;
    insert into public.risk_entity_escalation_events (escalation_id, event_type, from_level, to_level, score, at) values (r.id, 'lowered', r.level, p_level, p_score, p_now);
    return 'lowered';
  end if;
  update public.risk_entity_escalations set score = p_score, updated_at = p_now where id = r.id;
  return 'unchanged';
end $$;

create or replace function public.risk_escalation_act(p_id uuid, p_action text, p_actor uuid, p_note text, p_now timestamptz) returns text
language plpgsql security definer set search_path = '' as $$
declare r public.risk_entity_escalations%rowtype;
begin
  select * into r from public.risk_entity_escalations where id = p_id for update;
  if not found then raise exception 'escalation not found' using errcode = 'P0002'; end if;
  if p_action = 'acknowledge' and r.status = 'open' then
    update public.risk_entity_escalations set status = 'acknowledged', acknowledged_by = p_actor, acknowledged_at = p_now, updated_at = p_now where id = p_id;
    insert into public.risk_entity_escalation_events (escalation_id, event_type, actor, note, at) values (p_id, 'acknowledged', p_actor, p_note, p_now);
  elsif p_action = 'resolve' and r.status <> 'resolved' then
    update public.risk_entity_escalations set status = 'resolved', resolution = 'manual', resolved_by = p_actor, resolved_at = p_now, resolution_note = p_note, updated_at = p_now where id = p_id;
    insert into public.risk_entity_escalation_events (escalation_id, event_type, actor, note, at) values (p_id, 'resolved', p_actor, p_note, p_now);
  else
    raise exception 'cannot % an escalation that is %', p_action, r.status using errcode = '55000';
  end if;
  return p_action;
end $$;
revoke all on function public.risk_escalation_apply(text, text, text, integer, text, jsonb, timestamptz) from public, anon, authenticated;
revoke all on function public.risk_escalation_act(uuid, text, uuid, text, timestamptz) from public, anon, authenticated;

alter table public.risk_entity_escalations enable row level security;
alter table public.risk_entity_escalation_events enable row level security;
drop policy if exists "admin/auditor/super_admin can read risk_entity_escalations" on public.risk_entity_escalations;
create policy "admin/auditor/super_admin can read risk_entity_escalations" on public.risk_entity_escalations for select to authenticated
  using (public.current_user_role() in ('admin','auditor','super_admin') and public.session_meets_role_requirements());
drop policy if exists "admin/auditor/super_admin can read risk_entity_escalation_events" on public.risk_entity_escalation_events;
create policy "admin/auditor/super_admin can read risk_entity_escalation_events" on public.risk_entity_escalation_events for select to authenticated
  using (public.current_user_role() in ('admin','auditor','super_admin') and public.session_meets_role_requirements());
revoke all privileges on table public.risk_entity_escalations, public.risk_entity_escalation_events from anon, public;
revoke insert, update, delete, truncate on table public.risk_entity_escalations, public.risk_entity_escalation_events from authenticated;
grant select on table public.risk_entity_escalations, public.risk_entity_escalation_events to authenticated;

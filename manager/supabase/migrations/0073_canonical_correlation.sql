-- Central Security Event Processing Engine, Phase 5: cross-source correlation.
-- Additive, with one exception: canonical_events_prune (0069) is replaced so it
-- never deletes an event that supports a correlation group.
-- Correlation creates groups and evidence only. It creates no incident, alert
-- or notification (Phase 6) and does not change any event.
--
-- Rollback:
--   set CENTRAL_CORRELATION_ENABLED=false, then
--   drop function if exists public.canonical_correlation_prune(timestamptz, integer);
--   drop function if exists public.canonical_correlation_expire(integer);
--   drop function if exists public.canonical_correlation_store(jsonb);
--   drop function if exists public.canonical_correlation_pool(uuid, timestamptz, timestamptz, integer);
--   drop function if exists public.canonical_correlation_cursor();
--   drop function if exists public.canonical_correlation_new(timestamptz, uuid, integer);
--   drop function if exists public.canonical_correlation_advance(timestamptz, uuid, integer, integer, integer, integer, text);
--   drop table if exists public.canonical_correlation_evidence;
--   drop table if exists public.canonical_correlation_groups;
--   drop table if exists public.canonical_correlation_state;
--   then re-run the canonical_events_prune definition from 0069.

create table if not exists public.canonical_correlation_groups (
  group_id         uuid primary key default gen_random_uuid(),
  rule_id          text not null check (rule_id ~ '^[a-z0-9_]{1,64}$'),
  rule_version     integer not null check (rule_version >= 1),
  endpoint_id      uuid not null references public.endpoints (id) on delete cascade,
  anchor_event_id  uuid,
  user_id          text check (user_id is null or char_length(user_id) between 1 and 256),
  identity_status  text not null check (identity_status in ('confirmed', 'inferred', 'unresolved', 'conflict')),
  strength         text not null check (strength in ('strong', 'moderate', 'weak')),
  confidence_score integer not null check (confidence_score between 0 and 100),
  window_start     timestamptz not null,
  window_end       timestamptz not null check (window_end >= window_start),
  sources          text[] not null check (cardinality(sources) between 1 and 14),
  events_total     integer not null check (events_total >= 1),
  status           text not null default 'open' check (status in ('open', 'expired')),
  revision         integer not null default 1 check (revision >= 1),
  expires_at       timestamptz not null,
  explanation      jsonb not null check (jsonb_typeof(explanation) = 'object' and octet_length(explanation::text) <= 16384),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);
create index if not exists canonical_corr_groups_endpoint_idx on public.canonical_correlation_groups (endpoint_id, rule_id, window_end desc);
create index if not exists canonical_corr_groups_status_idx on public.canonical_correlation_groups (status, expires_at);
create index if not exists canonical_corr_groups_strength_idx on public.canonical_correlation_groups (strength, updated_at desc);

create table if not exists public.canonical_correlation_evidence (
  group_id    uuid not null references public.canonical_correlation_groups (group_id) on delete cascade,
  event_id    uuid not null references public.canonical_security_events (event_id) on delete cascade,
  role        text not null check (role ~ '^[a-z0-9_]{1,48}$'),
  sequence_no integer not null check (sequence_no >= 1),
  link_basis  text[] not null default '{}' check (array_to_string(link_basis, ',') ~ '^[a-z0-9_,]*$'),
  note        text check (note is null or char_length(note) <= 300),
  late        boolean not null default false,
  added_at    timestamptz not null default now(),
  primary key (group_id, event_id)
);
create index if not exists canonical_corr_evidence_event_idx on public.canonical_correlation_evidence (event_id);

create table if not exists public.canonical_correlation_state (
  id                   text primary key check (id = 'main'),
  cursor_ts            timestamptz,
  cursor_id            uuid,
  events_evaluated     bigint not null default 0,
  groups_created       bigint not null default 0,
  groups_updated       bigint not null default 0,
  consecutive_failures integer not null default 0,
  last_error           text check (last_error is null or char_length(last_error) <= 500),
  last_success_at      timestamptz,
  updated_at           timestamptz not null default now()
);

do $$
declare t text;
begin
  foreach t in array array['canonical_correlation_groups', 'canonical_correlation_evidence'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all privileges on table public.%I from anon, public, authenticated', t);
    execute format('grant select on table public.%I to authenticated', t);
    execute format('drop policy if exists "privileged roles can read %s" on public.%I', t, t);
    execute format('create policy "privileged roles can read %s" on public.%I for select to authenticated
      using (public.current_user_role() in (''admin'', ''auditor'', ''super_admin'') and public.session_meets_role_requirements())', t, t);
  end loop;
end $$;
alter table public.canonical_correlation_state enable row level security;
revoke all privileges on table public.canonical_correlation_state from anon, public, authenticated;
-- state: service role only, no policies.

create or replace function public.canonical_correlation_cursor()
returns table (cursor_ts timestamptz, cursor_id uuid) language plpgsql security invoker as $$
begin
  insert into public.canonical_correlation_state (id) values ('main') on conflict (id) do nothing;
  return query select s.cursor_ts, s.cursor_id from public.canonical_correlation_state s where s.id = 'main';
end $$;

-- Newly classified events after a keyset position: [{ts, id, endpoint_id, event_timestamp}].
create or replace function public.canonical_correlation_new(
  p_after_ts timestamptz, p_after_id uuid, p_limit integer default 1000)
returns jsonb language sql security invoker as $$
  select coalesce(jsonb_agg(to_jsonb(t) order by t.ts, t.id), '[]'::jsonb)
    from (
      select k.classified_at as ts, k.event_id as id, c.endpoint_id, c.event_timestamp
        from public.canonical_event_classifications k
        join public.canonical_security_events c on c.event_id = k.event_id
       where (k.classified_at, k.event_id) > (coalesce(p_after_ts, '-infinity'::timestamptz),
                                               coalesce(p_after_id, '00000000-0000-0000-0000-000000000000'::uuid))
       order by k.classified_at, k.event_id
       limit least(greatest(coalesce(p_limit, 1000), 1), 5000)
    ) t
$$;

-- Everything the rules may look at for one device in a bounded time range.
create or replace function public.canonical_correlation_pool(
  p_endpoint uuid, p_from timestamptz, p_to timestamptz, p_limit integer default 5000)
returns jsonb language sql security invoker as $$
  select coalesce(jsonb_agg(to_jsonb(t) order by t.event_timestamp, t.event_id), '[]'::jsonb)
    from (
      select c.event_id, c.source_module, c.event_type, c.event_timestamp, c.normalized_at, c.endpoint_id,
             c.user_id, c.user_sid, c.user_attribution, c.process_id, c.process_name,
             c.file_content_hash, c.file_path_hash, c.file_location_type,
             c.destination_host, host(c.destination_address) as destination_address,
             c.classification, c.risk_indicators, c.severity, k.policy_violation, k.security_category,
             en.snapshot -> 'asset' ->> 'criticality' as device_criticality,
             jsonb_strip_nulls(jsonb_build_object(
               'source_path_hash', c.metadata ->> 'source_path_hash', 'old_path_hash', c.metadata ->> 'old_path_hash',
               'bytes_sent_delta', c.metadata -> 'bytes_sent_delta')) as meta
        from public.canonical_security_events c
        join public.canonical_event_classifications k on k.event_id = c.event_id
        left join public.canonical_event_enrichments en on en.event_id = c.event_id
       where c.endpoint_id = p_endpoint and c.event_timestamp between p_from and p_to
       order by c.event_timestamp, c.event_id
       limit least(greatest(coalesce(p_limit, 5000), 1), 20000)
    ) t
$$;

-- Creates a group, or updates the existing group of the same rule on the same
-- device that already shares an event with it. Evidence is only ever added.
-- The score and strength never go down. Returns {group_id, created, changed, revision}.
create or replace function public.canonical_correlation_store(p_group jsonb)
returns jsonb language plpgsql security invoker as $$
declare
  v_endpoint uuid := (p_group ->> 'endpoint_id')::uuid;
  v_rule     text := p_group ->> 'rule_id';
  v_ids      uuid[];
  v_gid      uuid;
  v_old      public.canonical_correlation_groups%rowtype;
  v_created  boolean := false;
  v_added    integer;
  v_better   boolean;
  v_rank     constant text[] := array['weak', 'moderate', 'strong'];
begin
  if jsonb_typeof(p_group -> 'evidence') is distinct from 'array' or jsonb_array_length(p_group -> 'evidence') not between 1 and 200 then
    raise exception 'evidence must be an array of 1 to 200 events' using errcode = '22023';
  end if;
  perform pg_advisory_xact_lock(hashtextextended(v_rule || ':' || v_endpoint::text, 0));
  select array_agg((e ->> 'event_id')::uuid) into v_ids from jsonb_array_elements(p_group -> 'evidence') e;

  select g.* into v_old from public.canonical_correlation_groups g
   where g.rule_id = v_rule and g.endpoint_id = v_endpoint
     and exists (select 1 from public.canonical_correlation_evidence ev where ev.group_id = g.group_id and ev.event_id = any (v_ids))
   order by g.created_at limit 1;

  if v_old.group_id is null then
    insert into public.canonical_correlation_groups
      (rule_id, rule_version, endpoint_id, anchor_event_id, user_id, identity_status, strength, confidence_score,
       window_start, window_end, sources, events_total, expires_at, explanation)
    values (v_rule, (p_group ->> 'rule_version')::integer, v_endpoint, (p_group ->> 'anchor_event_id')::uuid,
            p_group ->> 'user_id', p_group ->> 'identity_status', p_group ->> 'strength',
            (p_group ->> 'confidence_score')::integer, (p_group ->> 'window_start')::timestamptz,
            (p_group ->> 'window_end')::timestamptz, array(select jsonb_array_elements_text(p_group -> 'sources')),
            (p_group ->> 'events_total')::integer, (p_group ->> 'expires_at')::timestamptz, p_group -> 'explanation')
    returning group_id into v_gid;
    v_created := true;
  else
    v_gid := v_old.group_id;
  end if;

  insert into public.canonical_correlation_evidence (group_id, event_id, role, sequence_no, link_basis, note, late)
  select v_gid, (e ->> 'event_id')::uuid, e ->> 'role', (e ->> 'sequence_no')::integer,
         array(select jsonb_array_elements_text(coalesce(e -> 'link_basis', '[]'::jsonb))), e ->> 'note',
         (not v_created)
    from jsonb_array_elements(p_group -> 'evidence') e
  on conflict (group_id, event_id) do nothing;
  get diagnostics v_added = row_count;

  if v_created then
    return jsonb_build_object('group_id', v_gid, 'created', true, 'changed', true, 'revision', 1);
  end if;

  v_better := (p_group ->> 'confidence_score')::integer > v_old.confidence_score
              or ((p_group ->> 'confidence_score')::integer = v_old.confidence_score and v_added > 0);
  if v_better or v_added > 0 then
    update public.canonical_correlation_groups g set
      rule_version = case when v_better then (p_group ->> 'rule_version')::integer else g.rule_version end,
      user_id = case when v_better then p_group ->> 'user_id' else g.user_id end,
      identity_status = case when v_better then p_group ->> 'identity_status' else g.identity_status end,
      strength = case when array_position(v_rank, p_group ->> 'strength') > array_position(v_rank, g.strength)
                      then p_group ->> 'strength' else g.strength end,
      confidence_score = greatest(g.confidence_score, (p_group ->> 'confidence_score')::integer),
      window_start = least(g.window_start, (p_group ->> 'window_start')::timestamptz),
      window_end = greatest(g.window_end, (p_group ->> 'window_end')::timestamptz),
      sources = array(select distinct s from unnest(g.sources || array(select jsonb_array_elements_text(p_group -> 'sources'))) s order by s),
      events_total = (select count(*) from public.canonical_correlation_evidence ev where ev.group_id = g.group_id)
                     + greatest((p_group ->> 'events_total')::integer - jsonb_array_length(p_group -> 'evidence'), 0),
      expires_at = greatest(g.expires_at, (p_group ->> 'expires_at')::timestamptz),
      explanation = case when v_better then p_group -> 'explanation' else g.explanation end,
      revision = g.revision + 1,
      updated_at = now()
    where g.group_id = v_gid
    returning g.revision into v_added;
    return jsonb_build_object('group_id', v_gid, 'created', false, 'changed', true, 'revision', v_added);
  end if;
  return jsonb_build_object('group_id', v_gid, 'created', false, 'changed', false, 'revision', v_old.revision);
end $$;

create or replace function public.canonical_correlation_advance(
  p_cursor_ts timestamptz, p_cursor_id uuid, p_evaluated integer default 0, p_created integer default 0,
  p_updated integer default 0, p_unused integer default 0, p_error text default null)
returns void language plpgsql security invoker as $$
begin
  insert into public.canonical_correlation_state (id) values ('main') on conflict (id) do nothing;
  update public.canonical_correlation_state s set
    cursor_ts = case when p_cursor_ts is not null and (s.cursor_ts is null or (p_cursor_ts, p_cursor_id) > (s.cursor_ts, s.cursor_id))
                     then p_cursor_ts else s.cursor_ts end,
    cursor_id = case when p_cursor_ts is not null and (s.cursor_ts is null or (p_cursor_ts, p_cursor_id) > (s.cursor_ts, s.cursor_id))
                     then p_cursor_id else s.cursor_id end,
    events_evaluated = s.events_evaluated + greatest(coalesce(p_evaluated, 0), 0),
    groups_created = s.groups_created + greatest(coalesce(p_created, 0), 0),
    groups_updated = s.groups_updated + greatest(coalesce(p_updated, 0), 0),
    consecutive_failures = case when p_error is null then 0 else s.consecutive_failures + 1 end,
    last_error = left(p_error, 500),
    last_success_at = case when p_error is null then now() else s.last_success_at end,
    updated_at = now()
  where s.id = 'main';
end $$;

-- Groups whose window has closed (plus a grace for late events) stop being "open".
-- They still accept late evidence; every change bumps revision.
create or replace function public.canonical_correlation_expire(p_grace_seconds integer default 3600)
returns integer language plpgsql security invoker as $$
declare v_count integer;
begin
  update public.canonical_correlation_groups set status = 'expired', updated_at = now()
   where status = 'open' and expires_at < now() - make_interval(secs => greatest(coalesce(p_grace_seconds, 0), 0));
  get diagnostics v_count = row_count;
  return v_count;
end $$;

-- Retention: expired groups last updated before p_before (at least 7 days ago) and their evidence.
create or replace function public.canonical_correlation_prune(p_before timestamptz, p_batch integer default 5000)
returns integer language plpgsql security invoker as $$
declare v_count integer;
begin
  if p_before is null or p_before > now() - interval '7 days' then
    raise exception 'p_before must be at least 7 days in the past' using errcode = '22023';
  end if;
  with doomed as (
    select group_id from public.canonical_correlation_groups
     where status = 'expired' and updated_at < p_before order by updated_at limit least(greatest(coalesce(p_batch, 5000), 1), 100000)
  ), del as (
    delete from public.canonical_correlation_groups g using doomed d where g.group_id = d.group_id returning 1
  ) select count(*) into v_count from del;
  return v_count;
end $$;

-- 0069's prune, now keeping every event that supports a correlation group.
create or replace function public.canonical_events_prune(p_before timestamptz, p_batch integer default 10000)
returns jsonb
language plpgsql
security invoker
as $$
declare
  v_events integer;
  v_rejections integer;
begin
  if p_before is null or p_before > now() - interval '1 day' then
    raise exception 'p_before must be at least one day in the past' using errcode = '22023';
  end if;
  if p_batch is null or p_batch < 1 or p_batch > 100000 then
    raise exception 'p_batch must be between 1 and 100000' using errcode = '22023';
  end if;

  with doomed as (
    select event_id from public.canonical_security_events c
    where event_timestamp < p_before
      and not exists (select 1 from public.canonical_correlation_evidence ev where ev.event_id = c.event_id)
    order by event_timestamp
    limit p_batch
  ), del as (
    delete from public.canonical_security_events c using doomed d where c.event_id = d.event_id returning 1
  )
  select count(*) into v_events from del;

  with del as (
    delete from public.canonical_event_rejections where last_rejected_at < p_before returning 1
  )
  select count(*) into v_rejections from del;

  return jsonb_build_object('events', v_events, 'rejections', v_rejections);
end;
$$;

revoke all on function public.canonical_correlation_cursor() from public, anon, authenticated;
grant execute on function public.canonical_correlation_cursor() to service_role;
revoke all on function public.canonical_correlation_new(timestamptz, uuid, integer) from public, anon, authenticated;
revoke all on function public.canonical_correlation_pool(uuid, timestamptz, timestamptz, integer) from public, anon, authenticated;
revoke all on function public.canonical_correlation_store(jsonb) from public, anon, authenticated;
revoke all on function public.canonical_correlation_advance(timestamptz, uuid, integer, integer, integer, integer, text) from public, anon, authenticated;
revoke all on function public.canonical_correlation_expire(integer) from public, anon, authenticated;
revoke all on function public.canonical_correlation_prune(timestamptz, integer) from public, anon, authenticated;
revoke all on function public.canonical_events_prune(timestamptz, integer) from public, anon, authenticated;
grant execute on function public.canonical_correlation_new(timestamptz, uuid, integer) to service_role;
grant execute on function public.canonical_correlation_pool(uuid, timestamptz, timestamptz, integer) to service_role;
grant execute on function public.canonical_correlation_store(jsonb) to service_role;
grant execute on function public.canonical_correlation_advance(timestamptz, uuid, integer, integer, integer, integer, text) to service_role;
grant execute on function public.canonical_correlation_expire(integer) to service_role;
grant execute on function public.canonical_correlation_prune(timestamptz, integer) to service_role;
grant execute on function public.canonical_events_prune(timestamptz, integer) to service_role;

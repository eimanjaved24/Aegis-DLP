-- Central Security Event Processing Engine, Phase 3: manager-side enrichment.
-- Additive. The canonical event is never changed: context goes into a separate
-- snapshot, taken once, so later decisions can show what was known then.
-- Local data only; no external reputation service is called.
--
-- Rollback:
--   set CENTRAL_ENRICHMENT_ENABLED=false, then
--   drop function if exists public.canonical_enrich_batch(integer, integer, integer);
--   drop table if exists public.canonical_event_enrichments;
--   drop table if exists public.endpoint_asset_context;
--   (the indexes below may stay or be dropped)

-- Ownership, department and criticality exist nowhere else in the schema.
-- Empty until an administrator fills it in; nothing is guessed.
create table if not exists public.endpoint_asset_context (
  endpoint_id uuid primary key references public.endpoints (id) on delete cascade,
  owner_name  text check (owner_name is null or char_length(owner_name) between 1 and 200),
  department  text check (department is null or char_length(department) between 1 and 100),
  criticality text check (criticality is null or criticality in ('low', 'medium', 'high', 'critical')),
  updated_at  timestamptz not null default now()
);

create table if not exists public.canonical_event_enrichments (
  event_id           uuid primary key references public.canonical_security_events (event_id) on delete cascade,
  enrichment_version integer not null,
  snapshot           jsonb not null check (jsonb_typeof(snapshot) = 'object'),
  enriched_at        timestamptz not null default now()
);

create index if not exists canonical_events_normalized_idx on public.canonical_security_events (normalized_at);
create index if not exists user_activity_events_app_idx
  on public.user_activity_events (endpoint_id, lower(process_name), occurred_at desc) where publisher is not null;
create index if not exists phishing_url_events_listed_host_idx
  on public.phishing_url_events (lower(host), occurred_at) where match_type = 'blocklist';

do $$
declare t text;
begin
  foreach t in array array['endpoint_asset_context', 'canonical_event_enrichments'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all privileges on table public.%I from anon, public, authenticated', t);
    execute format('grant select on table public.%I to authenticated', t);
    execute format('drop policy if exists "privileged roles can read %s" on public.%I', t, t);
    execute format('create policy "privileged roles can read %s" on public.%I for select to authenticated
      using (public.current_user_role() in (''admin'', ''auditor'', ''super_admin'') and public.session_meets_role_requirements())', t, t);
  end loop;
end $$;

-- Enriches up to p_limit events that have no snapshot yet, in one statement.
-- p_settle_seconds lets related session data arrive first.
create or replace function public.canonical_enrich_batch(
  p_limit integer default 1000, p_settle_seconds integer default 60, p_since_days integer default 30)
returns integer language plpgsql security invoker as $$
declare v_count integer;
begin
  insert into public.canonical_event_enrichments (event_id, enrichment_version, snapshot)
  select c.event_id, 1, jsonb_build_object(
    'device', case when e.id is null then null else jsonb_build_object(
      'hostname', e.hostname, 'display_name', e.display_name, 'os_version', e.os_version,
      'agent_version', e.agent_version, 'source', 'endpoints', 'basis', 'current_at_enrichment') end,
    'group', case when g.id is null then null else jsonb_build_object(
      'name', g.name, 'source', 'endpoint_groups', 'basis', 'current_at_enrichment') end,
    'asset', case when a.endpoint_id is null then null else jsonb_build_object(
      'owner', a.owner_name, 'department', a.department, 'criticality', a.criticality,
      'source', 'endpoint_asset_context', 'basis', 'administrator_entered') end,
    'user', case
      when c.user_attribution <> 'unresolved' then jsonb_build_object(
        'user_id', c.user_id, 'attribution', c.user_attribution, 'source', 'event')
      when u.candidates = 1 then jsonb_build_object(
        'user_name', u.user_name, 'user_sid', u.user_sid, 'attribution', 'inferred', 'source', 'user_sessions',
        'basis', case when c.user_sid is not null then 'sid_match'
                      when c.windows_session_id is not null then 'session_id_match'
                      else 'only_session_on_device' end,
        'confidence', case when c.user_sid is not null then 'high'
                           when c.windows_session_id is not null then 'medium' else 'low' end)
      else jsonb_build_object('attribution', 'unresolved',
        'reason', case when u.candidates > 1 then 'several_users_active' else 'no_matching_session' end)
      end,
    'application', case when app.publisher is null then null else jsonb_build_object(
      'publisher', app.publisher, 'source', 'user_activity_events', 'basis', 'same_device_same_process_name') end,
    -- Absence means "no local evidence", never "clean".
    'domain_reputation', case when rep.blocklist_source is null then null else jsonb_build_object(
      'listed', true, 'list', rep.blocklist_source, 'source', 'phishing_url_events') end,
    'unavailable', to_jsonb(array_remove(array[
      case when a.owner_name is null then 'owner' end,
      case when a.department is null then 'department' end,
      case when a.criticality is null then 'criticality' end,
      case when g.id is null then 'group' end,
      'ip_reputation', 'threat_intelligence'], null)))
  from (
    select x.* from public.canonical_security_events x
     where x.normalized_at >= now() - make_interval(days => p_since_days)
       and x.normalized_at <= now() - make_interval(secs => p_settle_seconds)
       and not exists (select 1 from public.canonical_event_enrichments n where n.event_id = x.event_id)
     order by x.normalized_at
     limit least(greatest(coalesce(p_limit, 1000), 1), 5000)
  ) c
  left join public.endpoints e on e.id = c.endpoint_id
  left join public.endpoint_groups g on g.id = e.group_id
  left join public.endpoint_asset_context a on a.endpoint_id = c.endpoint_id
  left join lateral (
    select count(distinct coalesce(s.user_sid, lower(s.user_name))) as candidates,
           max(s.user_name) as user_name, max(s.user_sid) as user_sid
      from public.user_sessions s
     where c.user_attribution = 'unresolved'
       and s.endpoint_id = c.endpoint_id
       and (s.user_sid is not null or s.user_name is not null)
       and coalesce(s.started_at, s.first_seen_at) <= c.event_timestamp
       -- A session with no observed end counts only up to 1 hour after its last sign of life.
       and c.event_timestamp <= coalesce(s.ended_at, s.last_event_at + interval '1 hour')
       and (c.user_sid is null or s.user_sid = c.user_sid)
       and (c.user_sid is not null or c.windows_session_id is null or s.windows_session_id = c.windows_session_id)
  ) u on true
  left join lateral (
    select v.publisher from public.user_activity_events v
     where v.endpoint_id = c.endpoint_id and v.publisher is not null
       and lower(v.process_name) = lower(c.process_name) and v.occurred_at <= c.event_timestamp
     order by v.occurred_at desc limit 1
  ) app on true
  left join lateral (
    select p.blocklist_source from public.phishing_url_events p
     where p.match_type = 'blocklist' and lower(p.host) = c.destination_host
       and p.occurred_at between c.event_timestamp - interval '30 days' and c.event_timestamp + interval '1 day'
     limit 1
  ) rep on true
  on conflict (event_id) do nothing;
  get diagnostics v_count = row_count;
  return v_count;
end $$;

revoke all on function public.canonical_enrich_batch(integer, integer, integer) from public, anon, authenticated;
grant execute on function public.canonical_enrich_batch(integer, integer, integer) to service_role;

-- Central engine: keep every query short when there is a lot of data.
--
-- Finding work used to mean re-reading up to 30 days of events on every run, and
-- the Security Intelligence overview read a whole day several times. On a busy
-- database these statements were cancelled ("canceling statement due to
-- statement timeout"). Now each stage remembers how far it got, works in small
-- steps for about 2 seconds, and the overview is split into separate parts.
--
-- What is stored about an event does not change. Safe to run twice.
-- Stop the manager while this runs: building the indexes blocks new events.
--
-- Make a stage look at the last 30 days again:
--   delete from public.canonical_stage_cursors where stage = 'enrich';   -- or 'link_canonical', 'link_ueba'
-- Rollback: run the definitions in 0077, 0078, 0081 and 0082 again, then
--   drop function public.canonical_soc_overview_core(); drop table public.canonical_stage_cursors;

-- ---------------------------------------------------------------------
-- 1. Indexes
-- ---------------------------------------------------------------------
create index if not exists canonical_events_normalized_id_idx on public.canonical_security_events (normalized_at, event_id);
drop index if exists public.canonical_events_normalized_idx;            -- covered by the one above
create index if not exists canonical_events_unclassified_idx on public.canonical_security_events (normalized_at) where severity is null;
create index if not exists canonical_events_time_cover_idx
  on public.canonical_security_events (event_timestamp desc, event_id desc) include (source_module, severity, user_attribution);
drop index if exists public.canonical_events_time_idx;                  -- covered by the one above
create index if not exists canonical_classifications_time_idx on public.canonical_event_classifications (classified_at, event_id);
create index if not exists ueba_events_created_idx on public.ueba_events (created_at, event_id);

-- ---------------------------------------------------------------------
-- 2. How far each stage got
-- ---------------------------------------------------------------------
create table if not exists public.canonical_stage_cursors (
  stage      text primary key check (stage in ('enrich', 'link_canonical', 'link_ueba')),
  cursor_ts  timestamptz not null,
  cursor_id  uuid not null,
  updated_at timestamptz not null default now()
);
alter table public.canonical_stage_cursors enable row level security;
revoke all privileges on table public.canonical_stage_cursors from anon, public, authenticated;
grant select, insert, update, delete on table public.canonical_stage_cursors to service_role;

-- Existing data: start at the oldest event that still needs enrichment.
insert into public.canonical_stage_cursors (stage, cursor_ts, cursor_id)
select 'enrich', coalesce(
         (select min(c.normalized_at) - interval '1 microsecond' from public.canonical_security_events c
           where not exists (select 1 from public.canonical_event_enrichments n where n.event_id = c.event_id)),
         now() - interval '1 minute'), '00000000-0000-0000-0000-000000000000'
 where exists (select 1 from public.canonical_security_events)
on conflict (stage) do nothing;

-- Saves a position, but never within the last minute: a transaction that is still
-- open can commit rows with a slightly older time. That minute is looked at again.
create or replace function public.canonical_stage_advance(p_stage text, p_ts timestamptz, p_id uuid)
returns void language sql security invoker as $$
  insert into public.canonical_stage_cursors as s (stage, cursor_ts, cursor_id)
  select p_stage, x.ts, x.id
    from (select case when p_ts < now() - interval '1 minute' then p_ts else now() - interval '1 minute' end as ts,
                 case when p_ts < now() - interval '1 minute' then p_id else '00000000-0000-0000-0000-000000000000'::uuid end as id) x
  on conflict (stage) do update set cursor_ts = excluded.cursor_ts, cursor_id = excluded.cursor_id, updated_at = now()
   where (excluded.cursor_ts, excluded.cursor_id) > (s.cursor_ts, s.cursor_id)
$$;

-- ---------------------------------------------------------------------
-- 3. Enrichment (snapshot content as in 0077)
-- ---------------------------------------------------------------------
create or replace function public.canonical_enrich_batch(
  p_limit integer default 1000, p_settle_seconds integer default 60, p_since_days integer default 30)
returns integer language plpgsql security invoker as $$
declare
  v_limit   integer := least(greatest(coalesce(p_limit, 1000), 1), 5000);
  v_from    timestamptz := now() - make_interval(days => p_since_days);
  v_to      timestamptz := now() - make_interval(secs => p_settle_seconds);
  v_ts      timestamptz;
  v_id      uuid;
  v_ids     uuid[];
  v_last_ts timestamptz;
  v_last_id uuid;
  v_n       integer;
  v_total   integer := 0;
begin
  select cursor_ts, cursor_id into v_ts, v_id from public.canonical_stage_cursors where stage = 'enrich';
  if v_ts is null or v_ts < v_from then
    v_ts := v_from; v_id := '00000000-0000-0000-0000-000000000000';
  end if;
  loop
    select array_agg(t.event_id), (array_agg(t.normalized_at order by t.normalized_at desc, t.event_id desc))[1],
           (array_agg(t.event_id order by t.normalized_at desc, t.event_id desc))[1]
      into v_ids, v_last_ts, v_last_id
      from (select x.event_id, x.normalized_at from public.canonical_security_events x
             where (x.normalized_at, x.event_id) > (v_ts, v_id) and x.normalized_at <= v_to
             order by x.normalized_at, x.event_id limit least(v_limit - v_total, 250)) t;
    exit when v_ids is null;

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
       where x.event_id = any (v_ids)
         and not exists (select 1 from public.canonical_event_enrichments n where n.event_id = x.event_id)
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
    get diagnostics v_n = row_count;

    v_total := v_total + v_n;
    v_ts := v_last_ts; v_id := v_last_id;
    exit when v_total >= v_limit or clock_timestamp() > statement_timestamp() + interval '2 seconds';
  end loop;
  perform public.canonical_stage_advance('enrich', v_ts, v_id);
  return v_total;
end $$;

-- ---------------------------------------------------------------------
-- 4. Classification: same result as 0078, read through the partial index
-- ---------------------------------------------------------------------
create or replace function public.canonical_classify_pending(
  p_limit integer default 500, p_require_enrichment boolean default false)
returns jsonb language sql security invoker as $$
  select coalesce(jsonb_agg(to_jsonb(t) order by t.normalized_at), '[]'::jsonb)
    from (
      select c.event_id, c.source_module, c.event_type, c.classification, c.source_risk_score, c.source_risk_band,
             c.source_decision, c.risk_indicators, c.user_attribution, c.attribution_confidence, c.quality_flags,
             c.normalized_at, en.snapshot -> 'asset' ->> 'criticality' as device_criticality
        from public.canonical_security_events c
        left join public.canonical_event_enrichments en on en.event_id = c.event_id
       where c.severity is null
         and not exists (select 1 from public.canonical_event_classifications k where k.event_id = c.event_id)
         and (not p_require_enrichment or en.event_id is not null)
       order by c.normalized_at
       limit least(greatest(coalesce(p_limit, 500), 1), 1000)
    ) t
$$;

-- ---------------------------------------------------------------------
-- 5. UEBA link: two walks, so it does not matter which side arrives first
-- ---------------------------------------------------------------------
create or replace function public.canonical_ueba_link_pending(p_limit integer default 5000, p_since_days integer default 30)
returns integer language plpgsql security invoker as $$
declare
  v_limit   integer := least(greatest(coalesce(p_limit, 5000), 1), 20000);
  v_from    timestamptz := now() - make_interval(days => greatest(coalesce(p_since_days, 30), 1));
  v_stage   text;
  v_ts      timestamptz;
  v_id      uuid;
  v_ids     uuid[];
  v_last_ts timestamptz;
  v_last_id uuid;
  v_n       integer;
  v_total   integer := 0;
  v_stop    timestamptz := clock_timestamp();
begin
  foreach v_stage in array array['link_canonical', 'link_ueba'] loop
    v_stop := v_stop + interval '1 second';   -- each walk gets its share of the time
    v_ts := null;
    select cursor_ts, cursor_id into v_ts, v_id from public.canonical_stage_cursors where stage = v_stage;
    if v_ts is null or v_ts < v_from then
      v_ts := v_from; v_id := '00000000-0000-0000-0000-000000000000';
    end if;
    loop
      exit when v_total >= v_limit;
      if v_stage = 'link_canonical' then
        select array_agg(t.event_id), (array_agg(t.ts order by t.ts desc, t.event_id desc))[1], (array_agg(t.event_id order by t.ts desc, t.event_id desc))[1]
          into v_ids, v_last_ts, v_last_id
          from (select x.event_id, x.normalized_at as ts from public.canonical_security_events x
                 where (x.normalized_at, x.event_id) > (v_ts, v_id)
                 order by x.normalized_at, x.event_id limit least(v_limit - v_total, 500)) t;
        exit when v_ids is null;
        insert into public.canonical_ueba_links (ueba_event_id, canonical_event_id)
        select u.event_id, c.event_id
          from public.canonical_security_events c
          join public.ueba_events u on u.source = c.source_table and u.source_event_id = c.source_row_id::text
         where c.event_id = any (v_ids)
           and not exists (select 1 from public.canonical_ueba_links l where l.canonical_event_id = c.event_id)
        on conflict do nothing;
      else
        select array_agg(t.event_id), (array_agg(t.ts order by t.ts desc, t.event_id desc))[1], (array_agg(t.event_id order by t.ts desc, t.event_id desc))[1]
          into v_ids, v_last_ts, v_last_id
          from (select x.event_id, x.created_at as ts from public.ueba_events x
                 where (x.created_at, x.event_id) > (v_ts, v_id)
                 order by x.created_at, x.event_id limit least(v_limit - v_total, 500)) t;
        exit when v_ids is null;
        insert into public.canonical_ueba_links (ueba_event_id, canonical_event_id)
        select u.event_id, c.event_id
          from public.ueba_events u
          join public.canonical_security_events c on c.source_table = u.source
           and c.source_row_id = case when u.source_event_id ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' then u.source_event_id::uuid end
         where u.event_id = any (v_ids)
           and not exists (select 1 from public.canonical_ueba_links l where l.ueba_event_id = u.event_id)
        on conflict do nothing;
      end if;
      get diagnostics v_n = row_count;
      v_total := v_total + v_n;
      v_ts := v_last_ts; v_id := v_last_id;
      exit when clock_timestamp() > v_stop;
    end loop;
    perform public.canonical_stage_advance(v_stage, v_ts, v_id);
  end loop;
  return v_total;
end $$;

-- Same result as 0081; each table is read once instead of once per source.
create or replace function public.canonical_ueba_link_status(p_since timestamptz default now() - interval '1 day')
returns table (source_table text, ueba_ingests boolean, canonical_events bigint, linked bigint, canonical_only bigint,
               ueba_only bigint, user_mismatch bigint, time_mismatch bigint)
language sql security invoker as $$
  with s as (
    select c.source_table,
           count(*) as n,
           count(l.ueba_event_id) as linked,
           count(*) filter (where l.ueba_event_id is null) as canonical_only,
           count(*) filter (where l.ueba_event_id is not null and coalesce(u.user_id, '') <> coalesce(c.user_id, '')) as user_mismatch,
           count(*) filter (where l.ueba_event_id is not null and abs(extract(epoch from (u.occurred_at - c.event_timestamp))) > 1) as time_mismatch
      from public.canonical_security_events c
      left join public.canonical_ueba_links l on l.canonical_event_id = c.event_id
      left join public.ueba_events u on u.event_id = l.ueba_event_id
     where c.event_timestamp >= p_since
     group by c.source_table
  ), o as (
    select x.source, count(*) as n
      from public.ueba_events x
     where x.occurred_at >= p_since
       and not exists (select 1 from public.canonical_ueba_links l2 where l2.ueba_event_id = x.event_id)
     group by x.source
  ), i as (
    select s.source_table, exists (select 1 from public.ueba_events x where x.source = s.source_table) as ingests from s
  )
  select s.source_table, i.ingests, s.n, s.linked, case when i.ingests then s.canonical_only else 0 end,
         coalesce(o.n, 0), s.user_mismatch, s.time_mismatch
    from s join i on i.source_table = s.source_table left join o on o.source = s.source_table
   order by s.source_table
$$;

-- ---------------------------------------------------------------------
-- 6. Overview: the light part on its own. The API loads "sources" and
--    "ueba_link" separately, so one slow part cannot take down the page.
--    Backlog counts stop at 10000; delays come from the latest 5000 events.
-- ---------------------------------------------------------------------
create or replace function public.canonical_soc_overview_core()
returns jsonb language sql security invoker as $$
  with day as materialized (
    select source_module, severity, user_attribution, count(*) as n
      from public.canonical_security_events
     where event_timestamp >= now() - interval '1 day' group by 1, 2, 3
  ), delay as materialized (
    select extract(epoch from (r.normalized_at - r.ingestion_timestamp)) as s
      from (select normalized_at, ingestion_timestamp from public.canonical_security_events
             where normalized_at >= now() - interval '1 hour' order by normalized_at desc, event_id desc limit 5000) r
     where r.ingestion_timestamp is not null
  )
  select jsonb_build_object(
    'as_of', now(),
    'pipeline', jsonb_build_object(
      'events_24h', (select count(*) from public.canonical_security_events where normalized_at >= now() - interval '1 day'),
      'unclassified', (select count(*) from (
          select 1 from public.canonical_security_events c
           where c.severity is null and c.normalized_at >= now() - interval '1 day' and c.normalized_at < now() - interval '2 minutes'
             and not exists (select 1 from public.canonical_event_classifications k where k.event_id = c.event_id) limit 10000) x),
      'unenriched', (select count(*) from (
          select 1 from public.canonical_security_events c
           where c.normalized_at >= greatest(now() - interval '1 day', (select s.cursor_ts from public.canonical_stage_cursors s where s.stage = 'enrich'))
             and c.normalized_at < now() - interval '2 minutes'
             and not exists (select 1 from public.canonical_event_enrichments en where en.event_id = c.event_id) limit 10000) x),
      'latency_p50_seconds', (select round((percentile_cont(0.5) within group (order by s))::numeric, 1) from delay),
      'latency_p95_seconds', (select round((percentile_cont(0.95) within group (order by s))::numeric, 1) from delay)),
    'severity_24h', coalesce((select jsonb_object_agg(k, n) from (select coalesce(severity, 'unclassified') k, sum(n) n from day group by 1) x), '{}'::jsonb),
    'attribution_24h', coalesce((select jsonb_object_agg(user_attribution, n) from (select user_attribution, sum(n) n from day group by 1) x), '{}'::jsonb),
    'unresolved_by_source_24h', coalesce((select jsonb_object_agg(source_module, n) from (
        select source_module, sum(n) n from day where user_attribution = 'unresolved' group by 1) x), '{}'::jsonb),
    'correlation', jsonb_build_object(
      'state', (select to_jsonb(s) - 'id' from public.canonical_correlation_state s where s.id = 'main'),
      'groups_by_strength', coalesce((select jsonb_object_agg(strength, n) from (select strength, count(*) n from public.canonical_correlation_groups where status = 'open' group by 1) x), '{}'::jsonb),
      'open_groups', (select count(*) from public.canonical_correlation_groups where status = 'open')),
    'incidents', jsonb_build_object(
      'by_status', coalesce((select jsonb_object_agg(status, n) from (select i.status, count(*) n from public.incidents i
                                                                         join public.canonical_incident_links l on l.incident_id = i.id group by 1) x), '{}'::jsonb),
      'decisions_24h', coalesce((select jsonb_object_agg(kind, n) from (select kind, count(*) n from public.canonical_incident_history
                                                                         where created_at >= now() - interval '1 day' group by 1) x), '{}'::jsonb)),
    'rejections', jsonb_build_object(
      'count_24h', (select count(*) from public.canonical_event_rejections where last_rejected_at >= now() - interval '1 day'),
      'by_reason', coalesce((select jsonb_object_agg(reason, n) from (select reason, count(*) n from public.canonical_event_rejections
                                                                       where last_rejected_at >= now() - interval '1 day' group by 1 order by 2 desc limit 5) x), '{}'::jsonb))
  )
$$;

-- The whole overview in one document, as before.
create or replace function public.canonical_soc_overview()
returns jsonb language sql security invoker as $$
  select public.canonical_soc_overview_core() || jsonb_build_object(
    'sources', coalesce((select jsonb_agg(to_jsonb(s)) from public.canonical_sync_status(now() - interval '1 day') s), '[]'::jsonb),
    'ueba_link', coalesce((select jsonb_agg(to_jsonb(u)) from public.canonical_ueba_link_status(now() - interval '1 day') u), '[]'::jsonb))
$$;

do $$
declare f text;
begin
  foreach f in array array['canonical_soc_overview_core()', 'canonical_stage_advance(text, timestamptz, uuid)'] loop
    execute format('revoke all on function public.%s from public, anon, authenticated', f);
    execute format('grant execute on function public.%s to service_role', f);
  end loop;
end $$;

-- Fresh statistics, so the database uses the new indexes straight away.
analyze public.canonical_security_events;
analyze public.canonical_event_enrichments;
analyze public.canonical_event_classifications;
analyze public.canonical_ueba_links;
analyze public.ueba_events;

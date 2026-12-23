-- Central Security Event Processing Engine, Phase 7: UEBA integration.
-- The central engine gives UEBA CONTEXT only: references, identity confidence,
-- severity, correlation and incident membership. It adds no risk score, writes
-- to no ueba_* table, and changes no UEBA function. UEBA keeps baselines,
-- anomalies, persistence, user risk and behavioural alerts exactly as before.
-- Needs the UEBA migrations (0044 onward) and 0069 to 0074.
--
-- Rollback:
--   set CENTRAL_UEBA_LINK_ENABLED=false, then
--   drop function if exists public.canonical_incident_context(uuid);
--   drop function if exists public.canonical_ueba_context(text, timestamptz, timestamptz, integer);
--   drop function if exists public.canonical_ueba_link_status(timestamptz);
--   drop function if exists public.canonical_ueba_link_pending(integer, integer);
--   drop table if exists public.canonical_ueba_links;

-- One UEBA event is one canonical event. Unique on both sides: an event can
-- never be attached to two counterparts, so it can never be counted twice.
create table if not exists public.canonical_ueba_links (
  ueba_event_id     uuid primary key references public.ueba_events (event_id) on delete cascade,
  canonical_event_id uuid not null unique references public.canonical_security_events (event_id) on delete cascade,
  linked_at         timestamptz not null default now()
);

alter table public.canonical_ueba_links enable row level security;
revoke all privileges on table public.canonical_ueba_links from anon, public, authenticated;
grant select on table public.canonical_ueba_links to authenticated;
drop policy if exists "privileged roles can read canonical_ueba_links" on public.canonical_ueba_links;
create policy "privileged roles can read canonical_ueba_links" on public.canonical_ueba_links for select to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());

-- Links events that both systems stored from the same source row (same table, same row id).
-- Either side may arrive first; the recent window is checked each run.
create or replace function public.canonical_ueba_link_pending(p_limit integer default 5000, p_since_days integer default 30)
returns integer language plpgsql security invoker as $$
declare v_count integer;
begin
  insert into public.canonical_ueba_links (ueba_event_id, canonical_event_id)
  select u.event_id, c.event_id
    from public.canonical_security_events c
    join public.ueba_events u on u.source = c.source_table and u.source_event_id = c.source_row_id::text
   where c.normalized_at >= now() - make_interval(days => greatest(coalesce(p_since_days, 30), 1))
     and not exists (select 1 from public.canonical_ueba_links l where l.canonical_event_id = c.event_id or l.ueba_event_id = u.event_id)
   order by c.normalized_at
   limit least(greatest(coalesce(p_limit, 5000), 1), 20000)
  on conflict do nothing;
  get diagnostics v_count = row_count;
  return v_count;
end $$;

-- Per source, for events since p_since: how many are linked, how many are not, and
-- whether the two normalizations agree. A source UEBA does not ingest shows ueba_ingests = false.
create or replace function public.canonical_ueba_link_status(p_since timestamptz default now() - interval '1 day')
returns table (source_table text, ueba_ingests boolean, canonical_events bigint, linked bigint, canonical_only bigint,
               ueba_only bigint, user_mismatch bigint, time_mismatch bigint)
language sql security invoker as $$
  with s as (
    select c.source_table,
           bool_or(exists (select 1 from public.ueba_events x where x.source = c.source_table limit 1)) as ingests,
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
  )
  select s.source_table, s.ingests, s.n, s.linked,
         case when s.ingests then s.canonical_only else 0 end,
         (select count(*) from public.ueba_events x
           where x.source = s.source_table and x.occurred_at >= p_since
             and not exists (select 1 from public.canonical_ueba_links l2 where l2.ueba_event_id = x.event_id)),
         s.user_mismatch, s.time_mismatch
    from s order by s.source_table
$$;

-- What the central engine knows about the UEBA events of one user (or all users) in a bounded range.
-- The user's UEBA risk is passed through exactly as UEBA stored it; nothing is recomputed or added.
create or replace function public.canonical_ueba_context(
  p_user_id text default null, p_from timestamptz default now() - interval '1 day', p_to timestamptz default now(), p_limit integer default 200)
returns jsonb language sql security invoker as $$
  select coalesce(jsonb_agg(to_jsonb(t) order by t.occurred_at desc), '[]'::jsonb)
    from (
      select u.event_id as ueba_event_id, c.event_id as canonical_event_id, u.user_id, u.occurred_at, u.source,
             u.identity_source as ueba_identity_source,
             c.user_attribution, c.attribution_confidence,
             k.security_category, k.threat_type, k.severity, k.policy_violation, k.data_sensitivity,
             en.snapshot -> 'asset' ->> 'criticality' as device_criticality,
             coalesce((select jsonb_agg(jsonb_build_object('group_id', g.group_id, 'rule_id', g.rule_id, 'strength', g.strength,
                                                         'revision', g.revision) order by g.created_at)
                         from public.canonical_correlation_evidence ev
                         join public.canonical_correlation_groups g on g.group_id = ev.group_id
                        where ev.event_id = c.event_id), '[]'::jsonb) as correlation_groups,
             coalesce((select array_agg(distinct ig.incident_id)
                         from public.canonical_correlation_evidence ev
                         join public.canonical_incident_groups ig on ig.group_id = ev.group_id
                        where ev.event_id = c.event_id), '{}'::uuid[]) as incident_ids,
             (select jsonb_build_object('risk_level', rs.risk_level, 'score', rs.score, 'status', rs.status, 'as_of', rs.as_of)
                from public.ueba_user_risk_state rs where rs.user_id = u.user_id) as ueba_user_risk,
             'ueba'::text as risk_counted_by
        from public.canonical_ueba_links l
        join public.ueba_events u on u.event_id = l.ueba_event_id
        join public.canonical_security_events c on c.event_id = l.canonical_event_id
        left join public.canonical_event_classifications k on k.event_id = c.event_id
        left join public.canonical_event_enrichments en on en.event_id = c.event_id
       where u.occurred_at between p_from and p_to and (p_user_id is null or u.user_id = p_user_id)
       order by u.occurred_at desc
       limit least(greatest(coalesce(p_limit, 200), 1), 1000)
    ) t
$$;

-- User and device context of one correlated incident, for the analyst view.
create or replace function public.canonical_incident_context(p_incident_id uuid)
returns jsonb language sql security invoker as $$
  select jsonb_build_object(
    'incident_id', i.id, 'status', i.status, 'severity', l.severity, 'strength', l.strength,
    'device', (select jsonb_build_object('endpoint_id', e.id, 'hostname', e.hostname, 'criticality', a.criticality)
                 from public.endpoints e left join public.endpoint_asset_context a on a.endpoint_id = e.id where e.id = i.endpoint_id),
    'groups', coalesce((select jsonb_agg(jsonb_build_object('group_id', g.group_id, 'rule_id', g.rule_id, 'strength', g.strength,
                                                              'identity_status', g.identity_status) order by g.created_at)
                          from public.canonical_incident_groups ig join public.canonical_correlation_groups g on g.group_id = ig.group_id
                         where ig.incident_id = i.id), '[]'::jsonb),
    'users', coalesce((select jsonb_agg(jsonb_build_object('user_id', x.user_id, 'attribution', x.attr, 'ueba_risk_level', x.risk_level))
                         from (select distinct c.user_id, c.user_attribution as attr, rs.risk_level
                                 from public.canonical_incident_groups ig
                                 join public.canonical_correlation_evidence ev on ev.group_id = ig.group_id
                                 join public.canonical_security_events c on c.event_id = ev.event_id
                                 left join public.ueba_user_risk_state rs on rs.user_id = c.user_id
                                where ig.incident_id = i.id and c.user_id is not null) x), '[]'::jsonb))
    from public.incidents i join public.canonical_incident_links l on l.incident_id = i.id
   where i.id = p_incident_id
$$;

revoke all on function public.canonical_ueba_link_pending(integer, integer) from public, anon, authenticated;
revoke all on function public.canonical_ueba_link_status(timestamptz) from public, anon, authenticated;
revoke all on function public.canonical_ueba_context(text, timestamptz, timestamptz, integer) from public, anon, authenticated;
revoke all on function public.canonical_incident_context(uuid) from public, anon, authenticated;
grant execute on function public.canonical_ueba_link_pending(integer, integer) to service_role;
grant execute on function public.canonical_ueba_link_status(timestamptz) to service_role;
grant execute on function public.canonical_ueba_context(text, timestamptz, timestamptz, integer) to service_role;
grant execute on function public.canonical_incident_context(uuid) to service_role;

-- Central Security Event Processing Engine, Phase 8: read-only functions behind
-- the SOC screens (Security Intelligence). Additive; changes no table, trigger or
-- existing function. Each function returns one JSON document, bounded in size.
-- Only the service role can run them; the API (routes/central.js) checks the
-- caller's role (admin, auditor or super_admin, with MFA) before calling.
-- Needs migrations 0074 to 0080.
--
-- One earlier function is replaced: canonical_incident_context (0080) listed a user once per
-- attribution (confirmed and inferred), so one person appeared twice. It now lists each user once,
-- with the strongest attribution seen. Rollback for that function: re-run its definition from 0080.
--
-- Rollback:
--   drop function if exists public.canonical_soc_failures(integer);
--   drop function if exists public.canonical_soc_event(uuid);
--   drop function if exists public.canonical_soc_incident(uuid);
--   drop function if exists public.canonical_soc_incidents(text, text, timestamptz, uuid, integer);
--   drop function if exists public.canonical_soc_timeline(timestamptz, timestamptz, uuid, text, text, text, text, timestamptz, uuid, integer);
--   drop function if exists public.canonical_soc_overview();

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
    'users', coalesce((select jsonb_agg(jsonb_build_object('user_id', x.user_id, 'attribution', x.attribution, 'ueba_risk_level', x.risk_level) order by x.user_id)
                         from (select c.user_id,
                                      (array_agg(c.user_attribution order by array_position(array['confirmed', 'inferred', 'device_level', 'unresolved'], c.user_attribution)))[1] as attribution,
                                      rs.risk_level
                                 from public.canonical_incident_groups ig
                                 join public.canonical_correlation_evidence ev on ev.group_id = ig.group_id
                                 join public.canonical_security_events c on c.event_id = ev.event_id
                                 left join public.ueba_user_risk_state rs on rs.user_id = c.user_id
                                where ig.incident_id = i.id and c.user_id is not null
                                group by c.user_id, rs.risk_level) x), '[]'::jsonb))
    from public.incidents i join public.canonical_incident_links l on l.incident_id = i.id
   where i.id = p_incident_id
$$;

-- Processing health for the last 24 hours: backlog, failures, latency, coverage.
create or replace function public.canonical_soc_overview()
returns jsonb language sql security invoker as $$
  select jsonb_build_object(
    'as_of', now(),
    'sources', coalesce((select jsonb_agg(to_jsonb(s)) from public.canonical_sync_status(now() - interval '1 day') s), '[]'::jsonb),
    'pipeline', (
      select jsonb_build_object(
        'events_24h', count(*),
        'unclassified', count(*) filter (where k.event_id is null and c.normalized_at < now() - interval '2 minutes'),
        'unenriched', count(*) filter (where en.event_id is null and c.normalized_at < now() - interval '2 minutes'),
        'latency_p50_seconds', round((percentile_cont(0.5) within group (order by extract(epoch from (c.normalized_at - c.ingestion_timestamp)))
                                       filter (where c.ingestion_timestamp is not null and c.normalized_at >= now() - interval '1 hour'))::numeric, 1),
        'latency_p95_seconds', round((percentile_cont(0.95) within group (order by extract(epoch from (c.normalized_at - c.ingestion_timestamp)))
                                       filter (where c.ingestion_timestamp is not null and c.normalized_at >= now() - interval '1 hour'))::numeric, 1))
        from public.canonical_security_events c
        left join public.canonical_event_classifications k on k.event_id = c.event_id
        left join public.canonical_event_enrichments en on en.event_id = c.event_id
       where c.normalized_at >= now() - interval '1 day'),
    'severity_24h', coalesce((select jsonb_object_agg(coalesce(severity, 'unclassified'), n)
                                from (select severity, count(*) n from public.canonical_security_events
                                       where event_timestamp >= now() - interval '1 day' group by 1) x), '{}'::jsonb),
    'attribution_24h', coalesce((select jsonb_object_agg(user_attribution, n)
                                   from (select user_attribution, count(*) n from public.canonical_security_events
                                          where event_timestamp >= now() - interval '1 day' group by 1) x), '{}'::jsonb),
    'unresolved_by_source_24h', coalesce((select jsonb_object_agg(source_module, n)
                                            from (select source_module, count(*) n from public.canonical_security_events
                                                   where event_timestamp >= now() - interval '1 day' and user_attribution = 'unresolved' group by 1) x), '{}'::jsonb),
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
                                                                       where last_rejected_at >= now() - interval '1 day' group by 1 order by 2 desc limit 5) x), '{}'::jsonb)),
    'ueba_link', coalesce((select jsonb_agg(to_jsonb(u)) from public.canonical_ueba_link_status(now() - interval '1 day') u), '[]'::jsonb)
  )
$$;

-- One page of the unified event timeline, newest first. Keyset: pass the last row's
-- (event_timestamp, event_id) as p_after_*. Ask for one more row than you show to know whether there is a next page.
create or replace function public.canonical_soc_timeline(
  p_from timestamptz, p_to timestamptz, p_endpoint uuid default null, p_user_id text default null,
  p_source_module text default null, p_min_severity text default null, p_attribution text default null,
  p_after_ts timestamptz default null, p_after_id uuid default null, p_limit integer default 100)
returns jsonb language sql security invoker as $$
  select coalesce(jsonb_agg(to_jsonb(t) order by t.event_timestamp desc, t.event_id desc), '[]'::jsonb)
    from (
      select c.event_id, c.event_timestamp, c.source_module, c.event_type, c.endpoint_id, e.hostname,
             c.user_id, c.user_attribution, c.attribution_confidence, c.severity,
             k.security_category, k.threat_type, k.policy_violation,
             (select count(*) from public.canonical_correlation_evidence ev where ev.event_id = c.event_id) as group_count
        from public.canonical_security_events c
        left join public.canonical_event_classifications k on k.event_id = c.event_id
        left join public.endpoints e on e.id = c.endpoint_id
       where c.event_timestamp between p_from and p_to
         and (p_endpoint is null or c.endpoint_id = p_endpoint)
         and (p_user_id is null or c.user_id = p_user_id)
         and (p_source_module is null or c.source_module = p_source_module)
         and (p_attribution is null or c.user_attribution = p_attribution)
         and (p_min_severity is null or array_position(array['informational', 'low', 'medium', 'high', 'critical'], c.severity)
                                       >= array_position(array['informational', 'low', 'medium', 'high', 'critical'], p_min_severity))
         and (p_after_ts is null or (c.event_timestamp, c.event_id) < (p_after_ts, p_after_id))
       order by c.event_timestamp desc, c.event_id desc
       limit least(greatest(coalesce(p_limit, 100), 1), 201)
    ) t
$$;

-- Correlated incidents, newest first (keyset on created_at, id).
create or replace function public.canonical_soc_incidents(
  p_status text default null, p_min_severity text default null, p_after_ts timestamptz default null,
  p_after_id uuid default null, p_limit integer default 50)
returns jsonb language sql security invoker as $$
  select coalesce(jsonb_agg(to_jsonb(t) order by t.created_at desc, t.incident_id desc), '[]'::jsonb)
    from (
      select i.id as incident_id, i.created_at, i.updated_at, i.status, i.summary, l.severity, l.strength, l.reopen_count,
             e.hostname,
             (select count(*) from public.canonical_incident_groups ig where ig.incident_id = i.id) as group_count,
             (select coalesce(sum(g.events_total), 0) from public.canonical_incident_groups ig
                join public.canonical_correlation_groups g on g.group_id = ig.group_id where ig.incident_id = i.id) as events_total,
             (select array_agg(distinct src order by src) from public.canonical_incident_groups ig
                join public.canonical_correlation_groups g on g.group_id = ig.group_id
                cross join lateral unnest(g.sources) src where ig.incident_id = i.id) as sources
        from public.incidents i
        join public.canonical_incident_links l on l.incident_id = i.id
        left join public.endpoints e on e.id = i.endpoint_id
       where (p_status is null or i.status = p_status)
         and (p_min_severity is null or array_position(array['informational', 'low', 'medium', 'high', 'critical'], l.severity)
                                       >= array_position(array['informational', 'low', 'medium', 'high', 'critical'], p_min_severity))
         and (p_after_ts is null or (i.created_at, i.id) < (p_after_ts, p_after_id))
       order by i.created_at desc, i.id desc
       limit least(greatest(coalesce(p_limit, 50), 1), 101)
    ) t
$$;

-- Everything an analyst needs for one correlated incident: which events were correlated, why,
-- by which rule, with what evidence and confidence, how severity was decided, and what is
-- confirmed versus inferred. NULL when the incident is not a correlated one.
create or replace function public.canonical_soc_incident(p_incident_id uuid)
returns jsonb language sql security invoker as $$
  select jsonb_build_object(
    'incident', jsonb_build_object('id', i.id, 'status', i.status, 'summary', i.summary, 'created_at', i.created_at,
                                   'updated_at', i.updated_at, 'resolution_note', i.resolution_note),
    'severity', jsonb_build_object('level', l.severity, 'strength', l.strength, 'notified_severity', l.notified_severity,
                                   'reopen_count', l.reopen_count, 'reasons', coalesce(l.explanation -> 'severity_reasons', '[]'::jsonb)),
    'context', public.canonical_incident_context(i.id),
    'groups', coalesce((
      select jsonb_agg(jsonb_build_object(
        'group_id', g.group_id, 'rule_id', g.rule_id, 'rule_version', g.rule_version,
        'title', g.explanation -> 'rule' ->> 'title', 'summary', g.explanation ->> 'summary',
        'strength', g.strength, 'confidence_score', g.confidence_score, 'identity_status', g.identity_status,
        'identity_note', g.explanation -> 'identity' ->> 'note', 'score', g.explanation -> 'score',
        'limitations', coalesce(g.explanation -> 'limitations', '[]'::jsonb), 'not_listed', coalesce((g.explanation ->> 'not_listed')::int, 0),
        'revision', g.revision, 'status', g.status, 'window_start', g.window_start, 'window_end', g.window_end,
        'events_total', g.events_total, 'sources', g.sources,
        'evidence', coalesce((
          select jsonb_agg(jsonb_build_object(
            'sequence_no', ev.sequence_no, 'role', ev.role, 'late', ev.late, 'link_basis', ev.link_basis, 'note', ev.note,
            'event', jsonb_build_object(
              'event_id', c.event_id, 'event_timestamp', c.event_timestamp, 'source_module', c.source_module, 'event_type', c.event_type,
              'severity', c.severity, 'user_id', c.user_id, 'user_attribution', c.user_attribution,
              'attribution_confidence', c.attribution_confidence, 'process_name', c.process_name, 'destination_host', c.destination_host,
              'source_table', c.source_table, 'source_row_id', c.source_row_id)) order by ev.sequence_no)
            from public.canonical_correlation_evidence ev
            join public.canonical_security_events c on c.event_id = ev.event_id
           where ev.group_id = g.group_id), '[]'::jsonb)) order by g.created_at)
        from public.canonical_incident_groups ig
        join public.canonical_correlation_groups g on g.group_id = ig.group_id
       where ig.incident_id = i.id), '[]'::jsonb),
    'history', coalesce((
      select jsonb_agg(jsonb_build_object('kind', h.kind, 'revision', h.revision, 'from_severity', h.from_severity,
                                          'to_severity', h.to_severity, 'notified', h.notified, 'at', h.created_at,
                                          'rule_id', (select g2.rule_id from public.canonical_correlation_groups g2 where g2.group_id = h.group_id))
                       order by h.id)
        from public.canonical_incident_history h where h.incident_id = i.id), '[]'::jsonb))
    from public.incidents i
    join public.canonical_incident_links l on l.incident_id = i.id
   where i.id = p_incident_id
$$;

-- One canonical event with its classification reasons, enrichment snapshot, correlation, incident and UEBA references.
create or replace function public.canonical_soc_event(p_event_id uuid)
returns jsonb language sql security invoker as $$
  select jsonb_build_object(
    'event', to_jsonb(c),
    'hostname', e.hostname,
    'source_reference', jsonb_build_object('table', c.source_table, 'row_id', c.source_row_id),
    'classification', (select to_jsonb(k) - 'event_id' from public.canonical_event_classifications k where k.event_id = c.event_id),
    'enrichment', (select to_jsonb(en) - 'event_id' from public.canonical_event_enrichments en where en.event_id = c.event_id),
    'groups', coalesce((select jsonb_agg(jsonb_build_object('group_id', g.group_id, 'rule_id', g.rule_id, 'title', g.explanation -> 'rule' ->> 'title',
                                                            'strength', g.strength, 'role', ev.role) order by g.created_at)
                          from public.canonical_correlation_evidence ev join public.canonical_correlation_groups g on g.group_id = ev.group_id
                         where ev.event_id = c.event_id), '[]'::jsonb),
    'incident_ids', coalesce((select jsonb_agg(distinct ig.incident_id) from public.canonical_correlation_evidence ev
                                join public.canonical_incident_groups ig on ig.group_id = ev.group_id where ev.event_id = c.event_id), '[]'::jsonb),
    'ueba', (select jsonb_build_object('ueba_event_id', u.event_id, 'identity_source', u.identity_source,
                                       'user_risk_level', (select rs.risk_level from public.ueba_user_risk_state rs where rs.user_id = u.user_id))
               from public.canonical_ueba_links l join public.ueba_events u on u.event_id = l.ueba_event_id where l.canonical_event_id = c.event_id)
  )
    from public.canonical_security_events c
    left join public.endpoints e on e.id = c.endpoint_id
   where c.event_id = p_event_id
$$;

-- What is failing: rejected source rows (ids and reasons only, never row content), and any stage that last reported an error.
create or replace function public.canonical_soc_failures(p_limit integer default 50)
returns jsonb language sql security invoker as $$
  select jsonb_build_object(
    'rejections', coalesce((select jsonb_agg(to_jsonb(r)) from (
        select source_table, source_row_id, reason, attempts, first_rejected_at, last_rejected_at
          from public.canonical_event_rejections order by last_rejected_at desc
         limit least(greatest(coalesce(p_limit, 50), 1), 200)) r), '[]'::jsonb),
    'sync', coalesce((select jsonb_agg(jsonb_build_object('source_table', s.source_table, 'consecutive_failures', s.consecutive_failures,
                                                         'last_error', s.last_error, 'last_success_at', s.last_success_at) order by s.source_table)
                        from public.canonical_sync_state s where s.last_error is not null or s.consecutive_failures > 0), '[]'::jsonb),
    'correlation', (select jsonb_build_object('consecutive_failures', s.consecutive_failures, 'last_error', s.last_error, 'last_success_at', s.last_success_at)
                      from public.canonical_correlation_state s where s.id = 'main' and (s.last_error is not null or s.consecutive_failures > 0)),
    'skipped_decisions_24h', (select count(*) from public.canonical_incident_history where kind = 'skipped' and created_at >= now() - interval '1 day')
  )
$$;

do $$
declare f text;
begin
  foreach f in array array[
    'canonical_soc_overview()',
    'canonical_soc_timeline(timestamptz, timestamptz, uuid, text, text, text, text, timestamptz, uuid, integer)',
    'canonical_soc_incidents(text, text, timestamptz, uuid, integer)',
    'canonical_soc_incident(uuid)', 'canonical_soc_event(uuid)', 'canonical_soc_failures(integer)', 'canonical_incident_context(uuid)'] loop
    execute format('revoke all on function public.%s from public, anon, authenticated', f);
    execute format('grant execute on function public.%s to service_role', f);
  end loop;
end $$;

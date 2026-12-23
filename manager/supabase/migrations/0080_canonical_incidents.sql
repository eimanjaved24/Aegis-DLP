-- Central Security Event Processing Engine, Phase 6: incident decisions.
-- Turns correlation groups into rows of the EXISTING incidents table, once,
-- and optionally into the EXISTING alerts table (which the existing notifier
-- already delivers). No trigger is changed or removed: the per-source
-- incidentize triggers keep creating their incidents and alerts exactly as before.
--
-- Changes to existing objects (both reversible, see rollback):
--   1. incidents_source_check also accepts 'correlation'.
--   2. Correction of Phase 5 data: groups of three count-based rules that were
--      rated "strong" on user and time alone are set to "moderate" (rules v2).
--
-- Rollback:
--   set CENTRAL_INCIDENTS_ENABLED=false and CENTRAL_INCIDENT_ALERTS=false, then
--   delete from public.alerts where incident_id in (select incident_id from public.canonical_incident_links);
--   delete from public.incidents where id in (select incident_id from public.canonical_incident_links);
--   drop function if exists public.canonical_incident_apply(jsonb);
--   drop function if exists public.canonical_incident_pending(text, integer);
--   drop table if exists public.canonical_incident_history;
--   drop table if exists public.canonical_incident_groups;
--   drop table if exists public.canonical_incident_links;
--   alter table public.incidents drop constraint if exists incidents_source_check;
--   alter table public.incidents add constraint incidents_source_check check (source in
--     ('usb','file_copy','clipboard','printing','browser_upload','phishing_url','pii_discovery',
--      'screen_text','phishing_email','bluetooth','network','screenshot','webcam'));

alter table public.incidents drop constraint if exists incidents_source_check;
alter table public.incidents add constraint incidents_source_check check (source in (
  'usb', 'file_copy', 'clipboard', 'printing', 'browser_upload', 'phishing_url', 'pii_discovery',
  'screen_text', 'phishing_email', 'bluetooth', 'network', 'screenshot', 'webcam', 'email_dlp', 'correlation'));

update public.canonical_correlation_groups
   set strength = 'moderate', rule_version = 2,
       explanation = jsonb_set(explanation, '{score,limits}',
         coalesce(explanation -> 'score' -> 'limits', '[]'::jsonb)
         || '"capped at moderate: no link through a file, process or destination, only user and time (rules version 2)"'::jsonb)
 where rule_id in ('repeated_file_operations', 'repeated_violations_cross_module', 'critical_device_activity')
   and strength = 'strong';

-- One row per correlated incident: the severity the engine decided and what was already notified.
create table if not exists public.canonical_incident_links (
  incident_id       uuid primary key references public.incidents (id) on delete cascade,
  severity          text not null check (severity in ('informational', 'low', 'medium', 'high', 'critical')),
  strength          text not null check (strength in ('weak', 'moderate', 'strong')),
  notified_severity text check (notified_severity is null or notified_severity in ('informational', 'low', 'medium', 'high', 'critical')),
  reopen_count      integer not null default 0 check (reopen_count >= 0),
  explanation       jsonb not null check (jsonb_typeof(explanation) = 'object' and octet_length(explanation::text) <= 8192),
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);

-- Which groups belong to which incident. A group belongs to at most one incident.
create table if not exists public.canonical_incident_groups (
  group_id      uuid primary key references public.canonical_correlation_groups (group_id) on delete cascade,
  incident_id   uuid not null references public.canonical_incident_links (incident_id) on delete cascade,
  last_revision integer not null check (last_revision >= 1),
  attached_at   timestamptz not null default now()
);
create index if not exists canonical_incident_groups_incident_idx on public.canonical_incident_groups (incident_id);

-- Every decision, once. (group_id, revision) is the idempotency key.
create table if not exists public.canonical_incident_history (
  id            bigint generated always as identity primary key,
  incident_id   uuid references public.incidents (id) on delete cascade,
  group_id      uuid references public.canonical_correlation_groups (group_id) on delete set null,
  revision      integer not null check (revision >= 1),
  kind          text not null check (kind in ('created', 'attached', 'updated', 'escalated', 'reopened', 'skipped')),
  from_severity text check (from_severity is null or from_severity in ('informational', 'low', 'medium', 'high', 'critical')),
  to_severity   text check (to_severity is null or to_severity in ('informational', 'low', 'medium', 'high', 'critical')),
  notified      boolean not null default false,
  detail        jsonb not null default '{}'::jsonb check (jsonb_typeof(detail) = 'object' and octet_length(detail::text) <= 2048),
  created_at    timestamptz not null default now(),
  unique (group_id, revision)
);
create index if not exists canonical_incident_history_incident_idx on public.canonical_incident_history (incident_id, created_at desc);

do $$
declare t text;
begin
  foreach t in array array['canonical_incident_links', 'canonical_incident_groups', 'canonical_incident_history'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all privileges on table public.%I from anon, public, authenticated', t);
    execute format('grant select on table public.%I to authenticated', t);
    execute format('drop policy if exists "privileged roles can read %s" on public.%I', t, t);
    execute format('create policy "privileged roles can read %s" on public.%I for select to authenticated
      using (public.current_user_role() in (''admin'', ''auditor'', ''super_admin'') and public.session_meets_role_requirements())', t, t);
  end loop;
end $$;

-- Groups that need a decision: strong enough, and either never decided or changed since.
create or replace function public.canonical_incident_pending(p_min_strength text default 'moderate', p_limit integer default 100)
returns jsonb language sql security invoker as $$
  -- Strongest first, so the incident is created at the right level and weaker overlapping groups attach to it.
  select coalesce(jsonb_agg(to_jsonb(t) order by array_position(array['weak', 'moderate', 'strong'], t.strength) desc,
                            t.confidence_score desc, t.updated_at), '[]'::jsonb)
    from (
      select g.group_id, g.rule_id, g.endpoint_id, g.strength, g.confidence_score, g.revision, g.sources,
             g.events_total, g.updated_at, g.explanation -> 'rule' ->> 'title' as title,
             (select e2.severity
                from public.canonical_correlation_evidence ev
                join public.canonical_security_events e2 on e2.event_id = ev.event_id
               where ev.group_id = g.group_id and e2.severity is not null
               order by array_position(array['informational', 'low', 'medium', 'high', 'critical'], e2.severity) desc
               limit 1) as max_event_severity
        from public.canonical_correlation_groups g
        left join public.canonical_incident_groups ig on ig.group_id = g.group_id
       where array_position(array['weak', 'moderate', 'strong'], g.strength)
             >= array_position(array['weak', 'moderate', 'strong'], coalesce(p_min_strength, 'moderate'))
         and (ig.group_id is null or g.revision > ig.last_revision)
         and not exists (select 1 from public.canonical_incident_history h where h.group_id = g.group_id and h.revision = g.revision)
       order by array_position(array['weak', 'moderate', 'strong'], g.strength) desc, g.confidence_score desc, g.updated_at
       limit least(greatest(coalesce(p_limit, 100), 1), 500)
    ) t
$$;

-- Applies one decision, atomically and at most once per (group, revision).
-- p: {group_id, revision, action 'skip'|'apply', reason, severity, title, alert {enabled, min_severity, severity, text}, detail}
-- Returns {skipped?, kind, incident_id, notified}.
create or replace function public.canonical_incident_apply(p jsonb)
returns jsonb language plpgsql security invoker as $$
declare
  v_sev     constant text[] := array['informational', 'low', 'medium', 'high', 'critical'];
  v_str     constant text[] := array['weak', 'moderate', 'strong'];
  v_gid     uuid := (p ->> 'group_id')::uuid;
  v_rev     integer := (p ->> 'revision')::integer;
  g         public.canonical_correlation_groups%rowtype;
  v_inc     uuid;
  v_link    public.canonical_incident_links%rowtype;
  v_status  text;
  v_old     text;
  v_new     text := p ->> 'severity';
  v_kind    text;
  v_notify  boolean := false;
  v_alert   boolean := coalesce((p -> 'alert' ->> 'enabled')::boolean, false);
  v_summary text;
  v_groups  integer;
  v_events  integer;
  v_detail  jsonb := coalesce(p -> 'detail', '{}'::jsonb);
  v_prev_note text;
begin
  perform pg_advisory_xact_lock(hashtextextended('canonical_incident_apply', 0));
  select * into g from public.canonical_correlation_groups where group_id = v_gid;
  if not found then return jsonb_build_object('skipped', 'group_missing'); end if;
  if g.revision <> v_rev then return jsonb_build_object('skipped', 'stale'); end if;
  if exists (select 1 from public.canonical_incident_history h where h.group_id = v_gid and h.revision = v_rev) then
    return jsonb_build_object('skipped', 'already_processed');
  end if;

  if p ->> 'action' = 'skip' then
    insert into public.canonical_incident_history (group_id, revision, kind, detail)
    values (v_gid, v_rev, 'skipped', jsonb_build_object('reason', left(coalesce(p ->> 'reason', 'not_eligible'), 200)));
    return jsonb_build_object('kind', 'skipped');
  end if;

  select ig.incident_id into v_inc from public.canonical_incident_groups ig where ig.group_id = v_gid;
  if v_inc is null then
    -- Another group of this incident shares an event with this one: same incident.
    select ig.incident_id into v_inc
      from public.canonical_incident_groups ig
      join public.canonical_correlation_evidence e1 on e1.group_id = ig.group_id
      join public.canonical_correlation_evidence e2 on e2.event_id = e1.event_id and e2.group_id = v_gid
      join public.incidents i on i.id = ig.incident_id
     order by i.created_at limit 1;
  end if;

  if v_inc is null then
    v_summary := 'Correlated activity: ' || coalesce(p ->> 'title', g.rule_id) || ', ' || g.events_total
                 || ' related events from ' || cardinality(g.sources) || ' source(s) (' || g.strength || ' confidence)';
    insert into public.incidents (endpoint_id, source, summary, action_taken, status)
    values (g.endpoint_id, 'correlation', left(v_summary, 500), 'logged', 'open') returning id into v_inc;
    insert into public.canonical_incident_links (incident_id, severity, strength, explanation)
    values (v_inc, v_new, g.strength, jsonb_build_object('title', p ->> 'title', 'severity_reasons', coalesce(p -> 'reasons', '[]'::jsonb)));
    insert into public.canonical_incident_groups (group_id, incident_id, last_revision) values (v_gid, v_inc, g.revision);
    v_kind := 'created';
    v_old := null;
    v_notify := v_alert and array_position(v_sev, v_new) >= array_position(v_sev, coalesce(p -> 'alert' ->> 'min_severity', 'medium'));
  else
    select * into v_link from public.canonical_incident_links where incident_id = v_inc for update;
    select status, resolution_note into v_status, v_prev_note from public.incidents where id = v_inc for update;
    v_old := v_link.severity;
    if (select count(*) from public.canonical_incident_groups where group_id = v_gid) = 0 then
      insert into public.canonical_incident_groups (group_id, incident_id, last_revision) values (v_gid, v_inc, g.revision);
      v_kind := 'attached';
      v_detail := v_detail || jsonb_build_object('attached_to_existing_incident', true);
    else
      update public.canonical_incident_groups set last_revision = g.revision where group_id = v_gid;
      v_kind := 'updated';
    end if;
    if array_position(v_sev, v_new) > array_position(v_sev, v_old) then v_kind := 'escalated'; end if;
    if v_status = 'resolved' then v_kind := 'reopened'; end if;   -- dismissed (false_positive) incidents are never reopened

    select count(*), coalesce(sum(cg.events_total), 0) into v_groups, v_events
      from public.canonical_incident_groups ig join public.canonical_correlation_groups cg on cg.group_id = ig.group_id
     where ig.incident_id = v_inc;
    v_summary := 'Correlated activity: ' || coalesce(v_link.explanation ->> 'title', g.rule_id)
                 || case when v_groups > 1 then ' (+' || (v_groups - 1) || ' related pattern(s))' else '' end
                 || ', ' || v_events || ' related events (' || v_str[greatest(array_position(v_str, g.strength), array_position(v_str, v_link.strength))] || ' confidence)';
    v_new := v_sev[greatest(array_position(v_sev, v_new), array_position(v_sev, v_old))];   -- never goes down

    update public.incidents set
      summary = left(v_summary, 500),
      status = case when v_kind = 'reopened' then 'open' else status end,
      resolved_by = case when v_kind = 'reopened' then null else resolved_by end,
      resolution_note = case when v_kind = 'reopened' then null else resolution_note end,
      updated_at = now()
     where id = v_inc;
    if v_kind = 'reopened' then
      v_detail := v_detail || jsonb_build_object('previous_status', v_status,
        'previous_resolution_note', left(v_prev_note, 300));
    end if;
    update public.canonical_incident_links set
      severity = v_new,
      strength = v_str[greatest(array_position(v_str, g.strength), array_position(v_str, strength))],
      reopen_count = reopen_count + case when v_kind = 'reopened' then 1 else 0 end,
      explanation = explanation || jsonb_build_object('severity_reasons', coalesce(p -> 'reasons', '[]'::jsonb)),
      updated_at = now()
     where incident_id = v_inc;
    v_notify := v_alert and array_position(v_sev, v_new) >= array_position(v_sev, coalesce(p -> 'alert' ->> 'min_severity', 'medium'))
                and (v_kind = 'reopened'
                     or (v_kind = 'escalated' and array_position(v_sev, v_new) > coalesce(array_position(v_sev, v_link.notified_severity), 0)));
  end if;

  if v_notify then
    insert into public.alerts (incident_id, type, message, severity)
    values (v_inc, 'incident_created',
            left(case v_kind when 'escalated' then 'Correlated incident escalated to ' || v_new
                             when 'reopened' then 'Correlated incident reopened'
                             else 'Correlated incident' end || ': ' || coalesce(p -> 'alert' ->> 'text', ''), 500),
            coalesce(p -> 'alert' ->> 'severity', 'warning'));
    update public.canonical_incident_links set notified_severity = v_new where incident_id = v_inc;
  end if;

  insert into public.canonical_incident_history (incident_id, group_id, revision, kind, from_severity, to_severity, notified, detail)
  values (v_inc, v_gid, v_rev, v_kind, v_old, v_new, v_notify, v_detail);
  return jsonb_build_object('kind', v_kind, 'incident_id', v_inc, 'notified', v_notify);
end $$;

revoke all on function public.canonical_incident_pending(text, integer) from public, anon, authenticated;
revoke all on function public.canonical_incident_apply(jsonb) from public, anon, authenticated;
grant execute on function public.canonical_incident_pending(text, integer) to service_role;
grant execute on function public.canonical_incident_apply(jsonb) to service_role;

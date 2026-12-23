-- Endpoint DLP - Webcam Security (phone / camera in front of the screen)
--
-- Design notes (docs/WEBCAM_INTEGRATION_ARCHITECTURE.md):
--   * New policy type monitor_webcam (off unless an admin enables it) with
--     webcam_config. LOG-ONLY: the only mode the schema accepts is 'log_only'.
--     Nothing here can turn on the blackout overlay; a later enforcing mode
--     needs its own migration.
--   * webcam_events holds metadata only. There is no column an image, frame,
--     thumbnail or bounding box could go into, and the manager refuses unknown
--     fields.
--   * One row per event_id (a re-sent batch changes nothing). A row is already
--     a summary: the agent reports the first sighting at once and then one row
--     per throttle window with recurrence_count / first_seen_at / last_seen_at.
--   * A detection raises an incident and an alert in the existing tables, at
--     most one per endpoint + session + class per incident_window_minutes; later
--     detections in that window are linked to it (incident_id). Severity, the
--     window and whether incidents are raised at all come from the stored policy
--     named by the event, never from the agent.
--   * Monitoring status events (started / stopped / unavailable / error) never
--     raise incidents.
--   * event_risk_scores accepts the source 'webcam'. The UEBA behaviour baseline
--     (ueba_events) does not read this table.
--   * policy_content() gains webcam_config only when it is set, so the content
--     hash and version of every existing policy stay exactly as they are.
--   * RLS: admin / auditor / super_admin with the MFA rule (0058). read_only
--     cannot read webcam_events. The incidents it raises follow the incidents
--     table's own rule (every console role), so their summary names no user.
--   * Retention: prune_webcam_events(days) (service role only).
--   * Re-runnable. Deploy order: this migration, then the manager, then agents.

-- ---------------------------------------------------------------------
-- 1. Policy type (full list restated from 0058) and webcam_config
-- ---------------------------------------------------------------------
alter table public.policies drop constraint if exists policies_type_check;
alter table public.policies add constraint policies_type_check check (
  type in (
    'block_usb_storage', 'block_file_copy', 'block_printing', 'pii_discovery', 'detect_phishing_url',
    'monitor_clipboard', 'block_sensitive_clipboard', 'detect_screen_text',
    'monitor_printing', 'block_sensitive_printing',
    'monitor_usb_devices', 'block_usb_devices',
    'monitor_bluetooth_devices', 'block_bluetooth_devices',
    'monitor_browser_uploads',
    'monitor_network',
    'monitor_screenshots', 'block_screenshots',
    'monitor_user_activity',
    'monitor_webcam'
  )
);

alter table public.policies add column if not exists webcam_config jsonb;

create or replace function public.webcam_config_is_valid(cfg jsonb)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(cfg) = 'object'
    and (select bool_and(
          case
            when k = 'mode' then cfg -> k = '"log_only"'::jsonb
            when k = 'raise_incidents' then jsonb_typeof(cfg -> k) = 'boolean'
            when k = 'incident_severity' then
              jsonb_typeof(cfg -> k) = 'string' and cfg ->> k in ('info', 'warning', 'critical')
            when k = 'confidence_threshold' then
              case when jsonb_typeof(cfg -> k) = 'number' then (cfg ->> k)::numeric between 0.1 and 0.95 else false end
            when k in ('camera_id', 'capture_fps', 'detection_interval_seconds', 'throttle_seconds', 'incident_window_minutes') then
              case when jsonb_typeof(cfg -> k) = 'number' then
                (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric)
                and case k
                  when 'camera_id' then (cfg ->> k)::numeric between 0 and 15
                  when 'capture_fps' then (cfg ->> k)::numeric between 2 and 5
                  when 'detection_interval_seconds' then (cfg ->> k)::numeric between 1 and 10
                  when 'throttle_seconds' then (cfg ->> k)::numeric between 10 and 3600
                  else (cfg ->> k)::numeric between 1 and 1440
                end
              else false end
            when k in ('monitored_users', 'excluded_users') then
              public.usb_string_list_is_valid(cfg -> k, '^[^\x01-\x1f]{1,128}[^\x01-\x1f]{0,128}$', 200)
            else false
          end) from jsonb_object_keys(cfg) as k) is not false;
$$;

alter table public.policies drop constraint if exists policies_webcam_config_shape;
alter table public.policies add constraint policies_webcam_config_shape check (
  webcam_config is null
  or (type = 'monitor_webcam' and public.webcam_config_is_valid(webcam_config))
);

-- ---------------------------------------------------------------------
-- 2. Versioning (0059) restated with webcam_config
-- ---------------------------------------------------------------------
create or replace function public.policy_content(p public.policies)
returns jsonb
language sql
stable
set search_path = public
as $$
  select jsonb_build_object(
    'id', p.id,
    'type', p.type,
    'enabled', p.enabled,
    'target_type', p.target_type,
    'target_id', p.target_id,
    'excluded_group_id', p.excluded_group_id,
    'extensions', to_jsonb(p.extensions),
    'discovery_config', p.discovery_config,
    'phishing_config', p.phishing_config,
    'clipboard_config', p.clipboard_config,
    'print_config', p.print_config,
    'usb_config', p.usb_config,
    'bluetooth_config', p.bluetooth_config,
    'browser_upload_config', p.browser_upload_config,
    'network_config', p.network_config,
    'screenshot_config', p.screenshot_config,
    'user_activity_config', p.user_activity_config
  )
  -- Only when set: hashes recorded before this migration must not change.
  || case when p.webcam_config is null then '{}'::jsonb
          else jsonb_build_object('webcam_config', p.webcam_config) end;
$$;

create or replace function public.policy_rollback(p_policy_id uuid, p_version integer, p_actor uuid, p_note text default null)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_current public.policies;
  v_snap jsonb;
  r public.policies;
  v_result public.policies;
begin
  select * into v_current from public.policies where id = p_policy_id for update;
  if not found then
    raise exception 'policy % not found', p_policy_id using errcode = 'P0002';
  end if;
  select snapshot into v_snap from public.policy_versions
   where policy_id = p_policy_id and version = p_version and operation <> 'delete';
  if v_snap is null then
    raise exception 'version % of policy % not found', p_version, p_policy_id using errcode = 'P0002';
  end if;
  r := jsonb_populate_record(null::public.policies, v_snap);
  if public.policy_content_hash(r) = v_current.content_hash and r.name = v_current.name then
    raise exception 'policy % already matches version %', p_policy_id, p_version using errcode = '22023';
  end if;

  perform set_config('aegis.policy_restored_from', p_version::text, true);
  update public.policies set
    name = r.name, type = r.type, enabled = r.enabled,
    target_type = r.target_type, target_id = r.target_id, excluded_group_id = r.excluded_group_id,
    extensions = r.extensions, discovery_config = r.discovery_config, phishing_config = r.phishing_config,
    clipboard_config = r.clipboard_config, print_config = r.print_config, usb_config = r.usb_config,
    bluetooth_config = r.bluetooth_config, browser_upload_config = r.browser_upload_config,
    network_config = r.network_config, screenshot_config = r.screenshot_config,
    user_activity_config = r.user_activity_config, webcam_config = r.webcam_config,
    updated_by = p_actor, change_note = coalesce(nullif(btrim(p_note), ''), format('rollback to version %s', p_version)),
    updated_at = now()
  where id = p_policy_id
  returning * into v_result;
  perform set_config('aegis.policy_restored_from', '', true);
  return to_jsonb(v_result);
end;
$$;
revoke all on function public.policy_rollback(uuid, integer, uuid, text) from public, anon, authenticated;
grant execute on function public.policy_rollback(uuid, integer, uuid, text) to service_role;
revoke all on function public.policy_content(public.policies) from anon;

-- ---------------------------------------------------------------------
-- 3. Incident and event-risk sources
-- ---------------------------------------------------------------------
alter table public.incidents drop constraint if exists incidents_source_check;
alter table public.incidents add constraint incidents_source_check check (
  source in (
    'usb', 'file_copy', 'clipboard', 'printing', 'browser_upload', 'phishing_url', 'pii_discovery',
    'screen_text', 'phishing_email', 'bluetooth', 'network', 'screenshot', 'webcam'
  )
);

alter table public.event_risk_scores drop constraint if exists event_risk_scores_source_check;
alter table public.event_risk_scores add constraint event_risk_scores_source_check check (
  source in ('pii', 'file', 'clipboard', 'print', 'usb', 'browser_upload',
    'phishing', 'screenshot', 'bluetooth', 'network', 'application', 'session', 'webcam')
);

-- ---------------------------------------------------------------------
-- 4. webcam_events
-- ---------------------------------------------------------------------
create table if not exists public.webcam_events (
  id                  uuid primary key default gen_random_uuid(),
  event_id            uuid not null unique,
  endpoint_id         uuid not null references public.endpoints (id) on delete cascade,
  schema_version      integer not null default 1 check (schema_version = 1),
  event_type          text not null check (event_type in (
                        'phone_detected', 'camera_device_detected', 'webcam_monitoring_started',
                        'webcam_monitoring_stopped', 'webcam_unavailable', 'webcam_detection_error')),
  occurred_at         timestamptz not null,
  received_at         timestamptz not null default now(),
  windows_session_id  integer check (windows_session_id between 1 and 65535),
  user_name           text check (char_length(user_name) between 1 and 256),
  user_sid            text check (user_sid ~ '^S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}$'),
  user_attribution    text not null check (user_attribution in ('console_session', 'unresolved')),
  webcam_device_id    text check (webcam_device_id ~ '^camera-([0-9]|1[0-5])$'),
  detection_class     text check (detection_class in ('phone', 'camera')),
  confidence          numeric(5, 4) check (confidence between 0 and 1),
  model_name          text check (model_name ~ '^[A-Za-z0-9._-]{1,64}$'),
  model_version       text check (model_version ~ '^[A-Za-z0-9._-]{1,64}$'),
  supported_classes   text[] check (supported_classes <@ array['phone', 'camera'] and cardinality(supported_classes) between 1 and 2),
  detection_source    text not null check (detection_source in ('webcam_model', 'agent')),
  status_reason       text check (status_reason ~ '^[a-z_]{1,40}$'),
  recurrence_count    integer check (recurrence_count between 1 and 1000000),
  first_seen_at       timestamptz,
  last_seen_at        timestamptz,
  mode                text not null default 'log_only' check (mode = 'log_only'),
  policy_id           uuid,
  policy_version      integer,
  policy_content_hash text,
  policy_decision_id  uuid,
  incident_id         uuid references public.incidents (id) on delete set null,
  constraint webcam_events_policy_provenance
    check (public.policy_provenance_is_valid(policy_version, policy_content_hash, policy_decision_id)),
  constraint webcam_events_user check (
    case when user_attribution = 'console_session' then user_name is not null and windows_session_id is not null
         else user_name is null and user_sid is null end),
  -- A detection names its class, confidence and model; a status event has none of them.
  constraint webcam_events_kind check (
    case when event_type in ('phone_detected', 'camera_device_detected') then
      detection_class is not null
      and detection_class = case event_type when 'phone_detected' then 'phone' else 'camera' end
      and confidence is not null and model_name is not null and model_version is not null
      and recurrence_count is not null and first_seen_at is not null and last_seen_at is not null and last_seen_at >= first_seen_at
      and detection_source = 'webcam_model' and status_reason is null and supported_classes is null
    else
      detection_class is null and confidence is null and recurrence_count is null and first_seen_at is null and last_seen_at is null
      and detection_source = 'agent' and incident_id is null
      and (event_type = 'webcam_monitoring_started') = (status_reason is null)
      and (event_type = 'webcam_monitoring_started' or supported_classes is null)
    end)
);

comment on table public.webcam_events is
  'Webcam security events (metadata only: never images, frames or video). confidence is the model''s own score, not a probability that a person photographed the screen.';

create index if not exists webcam_events_occurred_idx on public.webcam_events (occurred_at desc);
create index if not exists webcam_events_endpoint_idx on public.webcam_events (endpoint_id, occurred_at desc);
create index if not exists webcam_events_type_idx on public.webcam_events (event_type, occurred_at desc);
create index if not exists webcam_events_user_idx on public.webcam_events (lower(user_name), occurred_at desc) where user_name is not null;
create index if not exists webcam_events_incident_idx on public.webcam_events (incident_id) where incident_id is not null;
create index if not exists webcam_events_policy_decision_idx on public.webcam_events (policy_decision_id) where policy_decision_id is not null;

-- ---------------------------------------------------------------------
-- 5. Detection -> incident + alert, correlated
-- ---------------------------------------------------------------------
create or replace function public.incidentize_webcam_event()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_policy_id   uuid;
  v_config      jsonb;
  v_window      interval;
  v_incident_id uuid;
  v_summary     text;
begin
  select id, webcam_config into v_policy_id, v_config
    from public.policies where id = new.policy_id and type = 'monitor_webcam';
  if not coalesce((v_config ->> 'raise_incidents')::boolean, true) then
    return null;
  end if;
  v_window := make_interval(mins => coalesce((v_config ->> 'incident_window_minutes')::integer, 15));

  -- Two batches from one endpoint must not both open an incident.
  perform pg_advisory_xact_lock(hashtextextended('webcam_incident:' || new.endpoint_id::text, 0));
  select i.id into v_incident_id
    from public.incidents i
   where i.endpoint_id = new.endpoint_id and i.source = 'webcam'
     and i.created_at between new.occurred_at - v_window and new.occurred_at + v_window
     and exists (select 1 from public.webcam_events e
                  where e.incident_id = i.id and e.detection_class = new.detection_class
                    and e.windows_session_id is not distinct from new.windows_session_id)
   order by i.created_at desc limit 1;

  if v_incident_id is null then
    v_summary := format('%s seen by the webcam (%s%% model confidence)',
      case new.detection_class when 'phone' then 'Phone' else 'Camera' end, round(new.confidence * 100));
    insert into public.incidents (endpoint_id, policy_id, source, summary, file_path, action_taken, created_at)
    values (new.endpoint_id, v_policy_id, 'webcam', v_summary, null, 'logged', new.occurred_at)
    returning id into v_incident_id;
    insert into public.alerts (incident_id, type, message, severity, created_at)
    values (v_incident_id, 'incident_created', 'New incident: ' || v_summary,
            coalesce(v_config ->> 'incident_severity', 'warning'), new.occurred_at);
  end if;
  update public.webcam_events set incident_id = v_incident_id where id = new.id;
  return null;
end;
$$;
revoke all on function public.incidentize_webcam_event() from public, anon, authenticated;

drop trigger if exists webcam_events_incidentize on public.webcam_events;
create trigger webcam_events_incidentize
  after insert on public.webcam_events
  for each row when (new.detection_class is not null)
  execute function public.incidentize_webcam_event();

-- ---------------------------------------------------------------------
-- 6. Console overview: counts in a window + the last reported monitoring
--    state per endpoint (server role only; the route enforces role + MFA)
-- ---------------------------------------------------------------------
create or replace function public.webcam_security_overview(p_from timestamptz, p_to timestamptz)
returns jsonb
language sql
stable
security invoker
set search_path = public
as $$
  with e as (
    select event_type, endpoint_id, recurrence_count
      from public.webcam_events where occurred_at >= p_from and occurred_at <= p_to
  )
  select jsonb_build_object(
    'events', (select count(*) from e),
    'detections', (select count(*) from e where recurrence_count is not null),
    'sightings', (select coalesce(sum(recurrence_count), 0) from e),
    'endpoints_reporting', (select count(distinct endpoint_id) from e),
    'by_type', (select coalesce(jsonb_object_agg(event_type, n), '{}'::jsonb) from (select event_type, count(*) as n from e group by event_type) t),
    'status', (select coalesce(jsonb_agg(to_jsonb(s)), '[]'::jsonb) from (
      select p.id as endpoint_id, l.event_type, l.status_reason, l.occurred_at, l.windows_session_id, l.user_name,
             l.webcam_device_id, l.model_name, l.model_version, l.supported_classes, l.policy_id, l.policy_version
        from public.endpoints p
        cross join lateral (
          select * from public.webcam_events w
           where w.endpoint_id = p.id and w.detection_class is null
           -- a restart can report stopped and started at the same instant
           order by w.occurred_at desc, (w.event_type = 'webcam_monitoring_started') desc limit 1) l) s));
$$;
revoke all on function public.webcam_security_overview(timestamptz, timestamptz) from public, anon, authenticated;
grant execute on function public.webcam_security_overview(timestamptz, timestamptz) to service_role;

-- ---------------------------------------------------------------------
-- 7. Retention (service role only): bounded batches. Incidents stay.
-- ---------------------------------------------------------------------
create or replace function public.prune_webcam_events(p_days integer, p_limit integer default 5000)
returns integer
language plpgsql
security invoker
set search_path = public
as $$
declare
  v_deleted integer;
begin
  if p_days is null or p_days < 7 or p_days > 3650 then
    raise exception 'p_days must be between 7 and 3650' using errcode = '22023';
  end if;
  with d as (
    delete from public.webcam_events
     where id in (select id from public.webcam_events where occurred_at < now() - make_interval(days => p_days)
                  order by occurred_at limit least(greatest(coalesce(p_limit, 5000), 1), 50000))
    returning 1)
  select count(*) into v_deleted from d;
  return v_deleted;
end;
$$;
revoke all on function public.prune_webcam_events(integer, integer) from public, anon, authenticated;
grant execute on function public.prune_webcam_events(integer, integer) to service_role;

-- ---------------------------------------------------------------------
-- 8. RLS / grants: the UEBA rule (0058)
-- ---------------------------------------------------------------------
alter table public.webcam_events enable row level security;
drop policy if exists "admin/auditor/super_admin can read webcam_events" on public.webcam_events;
create policy "admin/auditor/super_admin can read webcam_events" on public.webcam_events
  for select to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());
revoke all privileges on table public.webcam_events from anon, public;
revoke insert, update, delete, truncate, references, trigger on table public.webcam_events from authenticated;
grant select on table public.webcam_events to authenticated;

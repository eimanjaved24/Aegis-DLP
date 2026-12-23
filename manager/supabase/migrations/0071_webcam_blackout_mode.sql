-- Webcam security: blackout mode (FYP-1 Module 3, "on positive detection,
-- the agent invokes a Windows display blackout overlay").
--
--   * webcam_config.mode may now be 'blackout' as well as 'log_only', with
--     blackout_seconds (5-600): the longest one blackout lasts. The agent's
--     session helper covers the screen while a phone / camera is in view
--     (agent/Services/Webcam/WebcamBlackout.cs) and always fails open.
--   * webcam_events.mode records the policy mode an event was raised under;
--     screen_blackout (detections in blackout mode only) says whether the
--     screen was covered during that event's window.
--   * A detection whose screen was covered raises its incident as 'blocked'
--     and says so in the summary.
--   * Existing log-only policies and events are unchanged. Idempotent.
--     Deploy order: this migration, then the manager, then agents.

create or replace function public.webcam_config_is_valid(cfg jsonb)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(cfg) = 'object'
    and (select bool_and(
          case
            when k = 'mode' then cfg -> k in ('"log_only"'::jsonb, '"blackout"'::jsonb)
            when k = 'raise_incidents' then jsonb_typeof(cfg -> k) = 'boolean'
            when k = 'incident_severity' then
              jsonb_typeof(cfg -> k) = 'string' and cfg ->> k in ('info', 'warning', 'critical')
            when k = 'confidence_threshold' then
              case when jsonb_typeof(cfg -> k) = 'number' then (cfg ->> k)::numeric between 0.1 and 0.95 else false end
            when k in ('camera_id', 'capture_fps', 'detection_interval_seconds', 'throttle_seconds', 'incident_window_minutes', 'blackout_seconds') then
              case when jsonb_typeof(cfg -> k) = 'number' then
                (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric)
                and case k
                  when 'camera_id' then (cfg ->> k)::numeric between 0 and 15
                  when 'capture_fps' then (cfg ->> k)::numeric between 2 and 5
                  when 'detection_interval_seconds' then (cfg ->> k)::numeric between 1 and 10
                  when 'throttle_seconds' then (cfg ->> k)::numeric between 10 and 3600
                  when 'blackout_seconds' then (cfg ->> k)::numeric between 5 and 600
                  else (cfg ->> k)::numeric between 1 and 1440
                end
              else false end
            when k in ('monitored_users', 'excluded_users') then
              public.usb_string_list_is_valid(cfg -> k, '^[^\x01-\x1f]{1,128}[^\x01-\x1f]{0,128}$', 200)
            else false
          end) from jsonb_object_keys(cfg) as k) is not false;
$$;

alter table public.webcam_events drop constraint if exists webcam_events_mode_check;
alter table public.webcam_events add constraint webcam_events_mode_check check (mode in ('log_only', 'blackout'));

alter table public.webcam_events add column if not exists screen_blackout boolean;
alter table public.webcam_events drop constraint if exists webcam_events_screen_blackout;
alter table public.webcam_events add constraint webcam_events_screen_blackout check (
  screen_blackout is null
  or (mode = 'blackout' and event_type in ('phone_detected', 'camera_device_detected'))
);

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
    v_summary := format('%s seen by the webcam (%s%% model confidence)%s',
      case new.detection_class when 'phone' then 'Phone' else 'Camera' end, round(new.confidence * 100),
      case when new.screen_blackout then '; screen blacked out' else '' end);
    insert into public.incidents (endpoint_id, policy_id, source, summary, file_path, action_taken, created_at)
    values (new.endpoint_id, v_policy_id, 'webcam', v_summary, null,
            case when new.screen_blackout then 'blocked' else 'logged' end, new.occurred_at)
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

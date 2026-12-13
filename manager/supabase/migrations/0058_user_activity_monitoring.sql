-- Endpoint DLP - User Activity Monitoring (Section 15) feeding UEBA-Lite
--
-- Design notes:
--   * New policy type monitor_user_activity (off unless an admin enables it)
--     with user_activity_config. The agent then reports, per Windows
--     interactive session:
--       session.logon / logoff / lock / unlock / disconnect / reconnect
--         -- from the Service Control Manager's session-change notifications
--            (trusted: nothing in the user's session can forge them);
--       session.observed -- a session that was already open when the agent
--         started (start time NOT known: start_confidence 'inferred');
--       session.end_unobserved -- a session that disappeared without a logoff
--         report (agent restart, Windows restart, lost notification). Its end
--         time is NOT invented: ended_at stays NULL;
--       activity.idle / activity.active -- input-idle state transitions from
--         GetLastInputInfo in the user's own session (no keystrokes, no
--         pointer positions, no input content: only "idle for N seconds");
--       app.usage -- per application, per session, per clock hour: foreground
--         seconds and activation count. Process name; executable path and
--         publisher only when the policy allows. Never window titles,
--         screenshots, keystrokes, clipboard or document contents.
--   * Identity: user_sid is the Windows account SID from the session's own
--     token (WTSQueryUserToken), user_name (DOMAIN\user) is supplementary.
--     SYSTEM / LOCAL SERVICE / NETWORK SERVICE / window-manager and font-driver
--     accounts are dropped by the agent and refused here.
--   * user_sessions is one row per logon instance (session_key, chosen by the
--     agent and kept across agent restarts), maintained by a trigger. Events may
--     arrive late or out of order: the state only moves forward in event time,
--     'ended' is terminal, a confirmed logoff wins over an unobserved end, and
--     an unobserved end never gets an invented end time.
--   * USB: usb_device_events gains a console-session attribution (agent side:
--     a USB device is plugged in physically, so it is attributed only to the
--     user of the ACTIVE, UNLOCKED CONSOLE session; never to a remote session,
--     never when the console is locked or empty). Otherwise device-level only.
--   * Browser: browser_upload_events / phishing_url_events gain the account of
--     the BROWSER PROCESS's own token. Never the console user, never "the last
--     active user".
--   * ueba_events: two new categories (session_activity, device_activity), two
--     new sources (user_activity_events, usb_device_events), identity_source
--     'inferred' (console-session attribution of USB), and the user's SID and
--     Windows session id. ueba_source_batch / ueba_ingest_batch are restated
--     with those additions only; everything else is byte-for-byte 0044/0046.
--     Idle/active transitions are NOT copied into ueba_events (they are state,
--     not activity; they would inflate the daily counts). USB metadata_updated
--     / policy_applied / discovered rows and hubs are not copied either.
--   * RLS: user_activity_events and user_sessions follow the UEBA rule
--     (admin / auditor / super_admin, MFA rule; read_only cannot read them).
--     No write policies; truncate revoked. Writes go through the server role.
--   * Retention: prune_user_activity(days) (service role only).
--   * Deploy order: this migration, then the manager, then agents. Older
--     agents keep working: every new agent field is optional.

-- ---------------------------------------------------------------------
-- Policy types: full list restated (0056), plus monitor_user_activity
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
    'monitor_user_activity'
  )
);

alter table public.policies add column if not exists user_activity_config jsonb;

create or replace function public.user_activity_config_is_valid(cfg jsonb)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(cfg) = 'object'
    and (select bool_and(
          case
            when k in ('track_sessions', 'track_idle', 'track_applications', 'record_executable_path', 'record_publisher') then
              jsonb_typeof(cfg -> k) = 'boolean'
            when k = 'idle_threshold_seconds' then
              jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 60 and 7200
              and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric)
            when k = 'sample_interval_seconds' then
              jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 5 and 300
              and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric)
            when k = 'excluded_users' then
              public.usb_string_list_is_valid(cfg -> k, '^[^\x01-\x1f]{1,128}[^\x01-\x1f]{0,128}$', 200)
            else false
          end) from jsonb_object_keys(cfg) as k) is not false;
$$;

alter table public.policies drop constraint if exists policies_user_activity_config_shape;
alter table public.policies add constraint policies_user_activity_config_shape check (
  user_activity_config is null
  or (type = 'monitor_user_activity' and public.user_activity_config_is_valid(user_activity_config))
);

-- ---------------------------------------------------------------------
-- user_activity_events
-- ---------------------------------------------------------------------
create table if not exists public.user_activity_events (
  id                 uuid primary key default gen_random_uuid(),
  endpoint_id        uuid not null references public.endpoints (id) on delete cascade,
  event_id           uuid not null unique,
  schema_version     integer not null check (schema_version = 1),
  event_type         text not null check (event_type in (
    'session.logon', 'session.logoff', 'session.lock', 'session.unlock',
    'session.disconnect', 'session.reconnect', 'session.observed', 'session.end_unobserved',
    'activity.idle', 'activity.active', 'app.usage'
  )),
  occurred_at        timestamptz not null,
  received_at        timestamptz not null default now(),
  session_key        uuid not null,
  windows_session_id integer not null check (windows_session_id between 1 and 65535),
  user_sid           text check (user_sid ~ '^S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}$'),
  user_name          text check (char_length(user_name) between 1 and 256 and user_name !~ '[\x01-\x1f]'),
  user_resolution    text not null check (user_resolution in ('session_token', 'session_query', 'unresolved')),
  account_scope      text not null check (account_scope in ('local', 'domain', 'unknown')),
  session_kind       text not null check (session_kind in ('console', 'remote', 'unknown')),
  source             text not null check (source in ('scm', 'wts_reconcile', 'helper', 'agent')),
  confidence         text not null check (confidence in ('confirmed', 'inferred')),
  started_at         timestamptz,
  ended_at           timestamptz,
  duration_seconds   integer check (duration_seconds between 0 and 2678400),
  idle_seconds       integer check (idle_seconds between 0 and 2678400),
  end_reason         text check (end_reason in ('logoff', 'agent_restart', 'system_restart', 'session_missing')),
  process_name       text check (char_length(process_name) between 1 and 260 and process_name !~ '[\x01-\x1f\\/]'),
  executable_path    text check (char_length(executable_path) between 1 and 1024 and executable_path !~ '[\x01-\x1f]'),
  publisher          text check (char_length(publisher) between 1 and 256 and publisher !~ '[\x01-\x1f]'),
  process_id         integer check (process_id > 0),
  foreground_seconds integer check (foreground_seconds between 0 and 3600),
  activations        integer check (activations between 0 and 100000),
  constraint user_activity_events_service_account check (
    user_sid is null or not (user_sid in ('S-1-5-18', 'S-1-5-19', 'S-1-5-20')
                             or user_sid like 'S-1-5-90-%' or user_sid like 'S-1-5-96-%')
  ),
  constraint user_activity_events_user_consistent check (
    (user_resolution = 'unresolved' and user_sid is null and user_name is null)
    or (user_resolution <> 'unresolved' and user_name is not null)
  ),
  constraint user_activity_events_app_shape check (
    (event_type = 'app.usage'
       and process_name is not null and foreground_seconds is not null and activations is not null
       and started_at is not null and ended_at is not null and ended_at >= started_at
       and ended_at - started_at <= interval '1 hour')
    or (event_type <> 'app.usage'
       and process_name is null and executable_path is null and publisher is null and process_id is null
       and foreground_seconds is null and activations is null)
  ),
  -- An unobserved end never carries an end time; a logoff ends at its own time.
  constraint user_activity_events_end_shape check (
    (event_type = 'session.end_unobserved' and ended_at is null
       and end_reason in ('agent_restart', 'system_restart', 'session_missing') and confidence = 'inferred')
    or (event_type = 'session.logoff' and end_reason = 'logoff' and ended_at = occurred_at)
    or (event_type not in ('session.end_unobserved', 'session.logoff', 'app.usage') and ended_at is null and end_reason is null)
    or (event_type = 'app.usage' and end_reason is null)
  ),
  -- Only the SCM reports these, so they are always confirmed; a session the
  -- agent found already open is always inferred.
  constraint user_activity_events_confidence_shape check (
    (event_type = 'session.observed' and confidence = 'inferred' and source in ('wts_reconcile', 'agent'))
    or (event_type in ('session.logon', 'session.logoff', 'session.lock', 'session.unlock', 'session.disconnect', 'session.reconnect')
        and confidence = 'confirmed' and source = 'scm')
    or (event_type in ('activity.idle', 'activity.active', 'app.usage') and source = 'helper')
    or (event_type = 'session.end_unobserved' and source in ('wts_reconcile', 'agent'))
  )
);

create index if not exists user_activity_events_endpoint_time_idx
  on public.user_activity_events (endpoint_id, occurred_at desc);
create index if not exists user_activity_events_user_time_idx
  on public.user_activity_events (lower(user_name), occurred_at desc) where user_name is not null;
create index if not exists user_activity_events_session_idx
  on public.user_activity_events (endpoint_id, session_key, occurred_at);
create index if not exists user_activity_events_received_id_idx
  on public.user_activity_events (received_at, id);

-- ---------------------------------------------------------------------
-- user_sessions: one row per logon instance, maintained by trigger
-- ---------------------------------------------------------------------
create table if not exists public.user_sessions (
  endpoint_id            uuid not null references public.endpoints (id) on delete cascade,
  session_key            uuid not null,
  windows_session_id     integer not null check (windows_session_id between 1 and 65535),
  user_sid               text,
  user_name              text,
  session_kind           text not null check (session_kind in ('console', 'remote', 'unknown')),
  -- Known only from a confirmed logon; NULL for a session the agent found open.
  started_at             timestamptz,
  start_confidence       text not null check (start_confidence in ('confirmed', 'inferred')),
  first_seen_at          timestamptz not null,
  -- Known only from a confirmed logoff; never invented.
  ended_at               timestamptz,
  end_status             text not null default 'open' check (end_status in ('open', 'ended', 'ended_unobserved')),
  end_reason             text check (end_reason in ('logoff', 'agent_restart', 'system_restart', 'session_missing', 'superseded')),
  state                  text not null check (state in ('active', 'locked', 'disconnected', 'ended', 'unknown')),
  state_at               timestamptz not null,
  last_event_at          timestamptz not null,
  lock_count             integer not null default 0,
  unlock_count           integer not null default 0,
  disconnect_count       integer not null default 0,
  reconnect_count        integer not null default 0,
  idle_seconds           bigint not null default 0,
  app_foreground_seconds bigint not null default 0,
  duration_seconds       bigint generated always as (
    case when started_at is not null and ended_at is not null and ended_at >= started_at
         then floor(extract(epoch from (ended_at - started_at)))::bigint end
  ) stored,
  updated_at             timestamptz not null default now(),
  primary key (endpoint_id, session_key),
  constraint user_sessions_end_consistent check (
    (end_status = 'open' and ended_at is null)
    or (end_status = 'ended' and ended_at is not null)
    or (end_status = 'ended_unobserved' and ended_at is null)
  )
);

create index if not exists user_sessions_user_idx on public.user_sessions (lower(user_name), first_seen_at desc) where user_name is not null;
create index if not exists user_sessions_open_idx on public.user_sessions (endpoint_id, windows_session_id) where end_status = 'open';
create index if not exists user_sessions_seen_idx on public.user_sessions (first_seen_at desc);

create or replace function public.user_activity_apply_session()
returns trigger
language plpgsql
as $$
declare
  v_state text;
  v_status text := 'open';
  v_logon boolean := new.event_type = 'session.logon';
begin
  v_state := case new.event_type
    when 'session.logon' then 'active'
    when 'session.unlock' then 'active'
    when 'session.reconnect' then 'active'
    when 'session.observed' then 'active'
    when 'session.lock' then 'locked'
    when 'session.disconnect' then 'disconnected'
    when 'session.logoff' then 'ended'
    when 'session.end_unobserved' then 'ended'
    else null end;
  if new.event_type = 'session.logoff' then v_status := 'ended';
  elsif new.event_type = 'session.end_unobserved' then v_status := 'ended_unobserved';
  end if;

  -- A Windows session id hosts one logon at a time: a NEW logon instance on
  -- the same id means any still-open older one has ended, unobserved.
  if not exists (select 1 from public.user_sessions s where s.endpoint_id = new.endpoint_id and s.session_key = new.session_key) then
    update public.user_sessions s
       set end_status = 'ended_unobserved', end_reason = 'superseded', state = 'ended',
           state_at = greatest(s.state_at, new.occurred_at), updated_at = now()
     where s.endpoint_id = new.endpoint_id and s.windows_session_id = new.windows_session_id
       and s.end_status = 'open' and s.session_key <> new.session_key and s.first_seen_at <= new.occurred_at;
  end if;

  insert into public.user_sessions as s (
    endpoint_id, session_key, windows_session_id, user_sid, user_name, session_kind,
    started_at, start_confidence, first_seen_at, ended_at, end_status, end_reason,
    state, state_at, last_event_at,
    lock_count, unlock_count, disconnect_count, reconnect_count, idle_seconds, app_foreground_seconds
  ) values (
    new.endpoint_id, new.session_key, new.windows_session_id, new.user_sid, new.user_name, new.session_kind,
    case when v_logon then new.occurred_at end,
    case when v_logon then 'confirmed' else 'inferred' end,
    new.occurred_at,
    case when v_status = 'ended' then new.occurred_at end,
    v_status, new.end_reason,
    coalesce(v_state, 'unknown'), new.occurred_at, new.occurred_at,
    (new.event_type = 'session.lock')::int, (new.event_type = 'session.unlock')::int,
    (new.event_type = 'session.disconnect')::int, (new.event_type = 'session.reconnect')::int,
    case when new.event_type = 'activity.active' then coalesce(new.idle_seconds, 0) else 0 end,
    coalesce(new.foreground_seconds, 0)
  )
  on conflict (endpoint_id, session_key) do update set
    user_sid = coalesce(s.user_sid, excluded.user_sid),
    user_name = coalesce(s.user_name, excluded.user_name),
    session_kind = case when s.session_kind = 'unknown' then excluded.session_kind else s.session_kind end,
    started_at = case
      when excluded.started_at is null then s.started_at
      when s.started_at is null then excluded.started_at
      else least(s.started_at, excluded.started_at) end,
    start_confidence = case when coalesce(s.started_at, excluded.started_at) is not null then 'confirmed' else 'inferred' end,
    first_seen_at = least(s.first_seen_at, excluded.first_seen_at),
    -- A confirmed logoff wins over an unobserved end, whatever the order.
    end_status = case
      when 'ended' in (s.end_status, excluded.end_status) then 'ended'
      when 'ended_unobserved' in (s.end_status, excluded.end_status) then 'ended_unobserved'
      else 'open' end,
    ended_at = case
      when excluded.end_status = 'ended' then coalesce(least(s.ended_at, excluded.ended_at), excluded.ended_at)
      else s.ended_at end,
    end_reason = case
      when excluded.end_status = 'ended' then 'logoff'
      when s.end_status = 'ended' then s.end_reason
      when excluded.end_status = 'ended_unobserved' then coalesce(s.end_reason, excluded.end_reason)
      else s.end_reason end,
    -- State moves forward in event time only; 'ended' is terminal.
    state = case
      when excluded.state = 'ended' then 'ended'
      when s.state = 'ended' then 'ended'
      when excluded.state <> 'unknown' and excluded.state_at >= s.state_at then excluded.state
      else s.state end,
    state_at = case
      when excluded.state = 'ended' and s.state <> 'ended' then excluded.state_at
      when s.state = 'ended' then s.state_at
      when excluded.state <> 'unknown' and excluded.state_at >= s.state_at then excluded.state_at
      else s.state_at end,
    last_event_at = greatest(s.last_event_at, excluded.last_event_at),
    lock_count = s.lock_count + excluded.lock_count,
    unlock_count = s.unlock_count + excluded.unlock_count,
    disconnect_count = s.disconnect_count + excluded.disconnect_count,
    reconnect_count = s.reconnect_count + excluded.reconnect_count,
    idle_seconds = s.idle_seconds + excluded.idle_seconds,
    app_foreground_seconds = s.app_foreground_seconds + excluded.app_foreground_seconds,
    updated_at = now();
  return null;
end;
$$;

drop trigger if exists user_activity_events_session on public.user_activity_events;
create trigger user_activity_events_session
  after insert on public.user_activity_events
  for each row execute function public.user_activity_apply_session();

-- ---------------------------------------------------------------------
-- USB: console-session attribution (agent side, see header)
-- ---------------------------------------------------------------------
alter table public.usb_device_events add column if not exists user_attribution text
  check (user_attribution in ('console_session', 'no_console_user', 'console_locked', 'unavailable'));
alter table public.usb_device_events add column if not exists attributed_user_name text
  check (char_length(attributed_user_name) between 1 and 256 and attributed_user_name !~ '[\x01-\x1f]');
alter table public.usb_device_events add column if not exists attributed_user_sid text
  check (attributed_user_sid ~ '^S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}$');
alter table public.usb_device_events add column if not exists attributed_session_id integer
  check (attributed_session_id between 1 and 65535);
alter table public.usb_device_events drop constraint if exists usb_device_events_attribution_consistent;
alter table public.usb_device_events add constraint usb_device_events_attribution_consistent check (
  (user_attribution = 'console_session' and attributed_user_name is not null and attributed_session_id is not null)
  or (coalesce(user_attribution, '') <> 'console_session'
      and attributed_user_name is null and attributed_user_sid is null and attributed_session_id is null)
);
create index if not exists usb_device_events_received_id_idx on public.usb_device_events (received_at, id);

-- ---------------------------------------------------------------------
-- Browser: the browser process's own account
-- ---------------------------------------------------------------------
do $$
declare
  t text;
begin
  foreach t in array array['browser_upload_events', 'phishing_url_events'] loop
    execute format('alter table public.%I add column if not exists user_attribution text check (user_attribution in (''process_token'', ''unresolved''))', t);
    execute format('alter table public.%I add column if not exists user_name text check (char_length(user_name) between 1 and 256 and user_name !~ ''[\x01-\x1f]'')', t);
    execute format('alter table public.%I add column if not exists user_sid text check (user_sid ~ ''^S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}$'')', t);
    execute format('alter table public.%I add column if not exists windows_session_id integer check (windows_session_id between 0 and 65535)', t);
    execute format('alter table public.%I drop constraint if exists %I', t, t || '_user_attribution_consistent');
    execute format('alter table public.%I add constraint %I check ('
      || '(user_attribution = ''process_token'' and user_name is not null)'
      || ' or (coalesce(user_attribution, '''') <> ''process_token'' and user_name is null and user_sid is null))',
      t, t || '_user_attribution_consistent');
  end loop;
end;
$$;

-- ---------------------------------------------------------------------
-- ueba_events: new categories, sources, inferred identity, SID / session
-- ---------------------------------------------------------------------
alter table public.ueba_events add column if not exists user_sid text
  check (user_sid ~ '^S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}$');
alter table public.ueba_events add column if not exists windows_session_id integer
  check (windows_session_id between 0 and 65535);

alter table public.ueba_events drop constraint if exists ueba_events_activity_category_check;
alter table public.ueba_events add constraint ueba_events_activity_category_check check (activity_category in (
  'application_usage',
  'file_access',
  'clipboard_activity',
  'customer_profile_access',
  'authentication_activity',
  'after_hours_activity',
  'other_security_activity',
  'session_activity',
  'device_activity'
));

alter table public.ueba_events drop constraint if exists ueba_events_source_check;
alter table public.ueba_events add constraint ueba_events_source_check check (source in (
  'file_events', 'print_events', 'browser_upload_events', 'pii_scan_events',
  'phishing_url_events', 'clipboard_events', 'screen_text_events',
  'customer_profile_events',
  'user_activity_events', 'usb_device_events'
));

alter table public.ueba_events drop constraint if exists ueba_events_identity_source_check;
alter table public.ueba_events add constraint ueba_events_identity_source_check
  check (identity_source in ('event', 'inferred', 'unresolved'));
alter table public.ueba_events drop constraint if exists ueba_events_identity_consistent;
alter table public.ueba_events add constraint ueba_events_identity_consistent check (
  (identity_source in ('event', 'inferred') and user_id is not null)
  or (identity_source = 'unresolved' and user_id is null)
);

-- ---------------------------------------------------------------------
-- ueba_source_batch: 0044 restated; new sources, browser/phishing users.
-- ---------------------------------------------------------------------
create or replace function public.ueba_source_batch(
  p_source   text,
  p_after_ts timestamptz,
  p_after_id uuid,
  p_limit    integer default 500,
  p_skip_existing boolean default false
)
returns jsonb
language plpgsql
security invoker
as $$
declare
  v_cols  text;
  v_ts    text;
  v_extra text := '';
  v_skip  text := '';
  v_limit integer := least(greatest(coalesce(p_limit, 500), 1), 1000);
  v_after_ts timestamptz := coalesce(p_after_ts, '-infinity'::timestamptz);
  v_after_id uuid := coalesce(p_after_id, '00000000-0000-0000-0000-000000000000'::uuid);
  v_result jsonb;
begin
  case p_source
    when 'file_events' then
      v_ts := 'synced_at';
      v_cols := 'id, endpoint_id, event_type, extension, location_type, file_size_bytes, detected_file_type, user_name, occurred_at';
      v_extra := ' and superseded_by is null';
    when 'print_events' then
      v_ts := 'synced_at';
      v_cols := 'id, endpoint_id, outcome, printer_name, page_count, user_name, occurred_at';
    when 'browser_upload_events' then
      v_ts := 'synced_at';
      v_cols := 'id, endpoint_id, browser_process_name, selected_file_extension, confidence, user_attribution, user_name, user_sid, windows_session_id, occurred_at';
    when 'pii_scan_events' then
      v_ts := 'created_at';
      v_cols := 'id, endpoint_id, detection_type, risk_score, location_type, extension, occurred_at';
    when 'phishing_url_events' then
      v_ts := 'occurred_at';
      v_cols := 'id, endpoint_id, match_type, risk_band, browser_process_name, user_attribution, user_name, user_sid, windows_session_id, occurred_at';
    when 'clipboard_events' then
      v_ts := 'created_at';
      v_cols := 'id, endpoint_id, event_type, finding_kind, content_kind, detection_type, risk_score, destination_process, user_name, occurred_at';
    when 'screen_text_events' then
      v_ts := 'created_at';
      v_cols := 'id, endpoint_id, finding_kind, detection_type, risk_score, foreground_process, user_name, occurred_at';
    when 'user_activity_events' then
      v_ts := 'received_at';
      v_cols := 'id, endpoint_id, event_type, session_kind, confidence, user_resolution, account_scope, user_name, user_sid, windows_session_id, '
             || 'duration_seconds, foreground_seconds, activations, process_name, publisher, end_reason, occurred_at';
      -- Idle/active are state transitions, not activity (see header).
      v_extra := ' and event_type not in (''activity.idle'', ''activity.active'')';
    when 'usb_device_events' then
      v_ts := 'received_at';
      v_cols := 'id, endpoint_id, event_type, device_class, decision, enforcement_status, essential, '
             || 'user_attribution, attributed_user_name as user_name, attributed_user_sid as user_sid, attributed_session_id as windows_session_id, occurred_at';
      -- Physical plug / unplug only; inventory refreshes and hubs are not activity.
      v_extra := ' and event_type in (''connected'', ''removed'') and not is_hub';
    else
      raise exception 'unknown ueba source: %', p_source using errcode = '22023';
  end case;

  if coalesce(p_skip_existing, false) then
    v_skip := ' and not exists (select 1 from public.ueba_events u where u.source = $4 and u.source_event_id = s.id::text)';
  end if;

  execute format(
    'select coalesce(jsonb_agg(t order by t.ingest_ts, t.id), ''[]''::jsonb) from (
       select %s, %I as ingest_ts from public.%I s
       where (s.%I, s.id) > ($1, $2)%s%s
       order by s.%I, s.id limit $3
     ) t',
    v_cols, v_ts, p_source, v_ts, v_extra, v_skip, v_ts
  ) into v_result using v_after_ts, v_after_id, v_limit, p_source;

  return v_result;
end;
$$;

-- ---------------------------------------------------------------------
-- ueba_ingest_batch: 0044 restated, plus user_sid and windows_session_id.
-- ---------------------------------------------------------------------
create or replace function public.ueba_ingest_batch(
  p_source        text,
  p_events        jsonb,
  p_cursor_ts     timestamptz,
  p_cursor_id     uuid,
  p_rejected      integer default 0,
  p_error         text default null
)
returns jsonb
language plpgsql
security invoker
as $$
declare
  v_inserted integer := 0;
begin
  if jsonb_typeof(coalesce(p_events, '[]'::jsonb)) <> 'array' then
    raise exception 'p_events must be a json array' using errcode = '22023';
  end if;
  if jsonb_array_length(coalesce(p_events, '[]'::jsonb)) > 1000 then
    raise exception 'batch too large' using errcode = '22023';
  end if;

  with ins as (
    insert into public.ueba_events (
      user_id, identity_source, device_id, event_type, activity_category, occurred_at,
      source, source_event_id, application_name, file_category, file_extension,
      customer_profile_id, success, metadata, quality_flags, normalizer_version,
      user_sid, windows_session_id
    )
    select
      e.user_id, e.identity_source, e.device_id, e.event_type, e.activity_category, e.occurred_at,
      p_source, e.source_event_id, e.application_name, e.file_category, e.file_extension,
      e.customer_profile_id, e.success, coalesce(e.metadata, '{}'::jsonb),
      coalesce(e.quality_flags, '{}'), coalesce(e.normalizer_version, 1),
      e.user_sid, e.windows_session_id
    from jsonb_to_recordset(coalesce(p_events, '[]'::jsonb)) as e(
      user_id text, identity_source text, device_id uuid, event_type text, activity_category text,
      occurred_at timestamptz, source_event_id text, application_name text, file_category text,
      file_extension text, customer_profile_id text, success boolean, metadata jsonb,
      quality_flags text[], normalizer_version integer, user_sid text, windows_session_id integer
    )
    on conflict (source, source_event_id) do nothing
    returning 1
  )
  select count(*) into v_inserted from ins;

  insert into public.ueba_sync_state (source, cursor_ts, cursor_id, rows_synced, rows_rejected, last_error, updated_at)
  values (p_source, p_cursor_ts, p_cursor_id, v_inserted, greatest(coalesce(p_rejected, 0), 0), left(p_error, 500), now())
  on conflict (source) do update set
    cursor_ts = case
      when excluded.cursor_ts is null then public.ueba_sync_state.cursor_ts
      when public.ueba_sync_state.cursor_ts is null then excluded.cursor_ts
      when (excluded.cursor_ts, excluded.cursor_id) > (public.ueba_sync_state.cursor_ts, coalesce(public.ueba_sync_state.cursor_id, '00000000-0000-0000-0000-000000000000'::uuid))
        then excluded.cursor_ts
      else public.ueba_sync_state.cursor_ts end,
    cursor_id = case
      when excluded.cursor_ts is null then public.ueba_sync_state.cursor_id
      when public.ueba_sync_state.cursor_ts is null then excluded.cursor_id
      when (excluded.cursor_ts, excluded.cursor_id) > (public.ueba_sync_state.cursor_ts, coalesce(public.ueba_sync_state.cursor_id, '00000000-0000-0000-0000-000000000000'::uuid))
        then excluded.cursor_id
      else public.ueba_sync_state.cursor_id end,
    rows_synced = public.ueba_sync_state.rows_synced + excluded.rows_synced,
    rows_rejected = public.ueba_sync_state.rows_rejected + excluded.rows_rejected,
    last_error = excluded.last_error,
    updated_at = now();

  return jsonb_build_object(
    'received', jsonb_array_length(coalesce(p_events, '[]'::jsonb)),
    'inserted', v_inserted
  );
end;
$$;

-- ---------------------------------------------------------------------
-- Retention (service role only). Events older than p_days, and sessions
-- whose last event is older than p_days, are deleted in bounded batches.
-- ---------------------------------------------------------------------
create or replace function public.prune_user_activity(p_days integer, p_limit integer default 5000)
returns jsonb
language plpgsql
security invoker
as $$
declare
  v_before timestamptz;
  v_events integer;
  v_sessions integer;
begin
  if p_days is null or p_days < 7 or p_days > 3650 then
    raise exception 'p_days must be between 7 and 3650' using errcode = '22023';
  end if;
  v_before := now() - make_interval(days => p_days);
  with d as (
    delete from public.user_activity_events
     where id in (select id from public.user_activity_events where occurred_at < v_before
                  limit least(greatest(coalesce(p_limit, 5000), 1), 50000))
    returning 1)
  select count(*) into v_events from d;
  with d as (
    delete from public.user_sessions
     where (endpoint_id, session_key) in (
       select endpoint_id, session_key from public.user_sessions where last_event_at < v_before
       limit least(greatest(coalesce(p_limit, 5000), 1), 50000))
    returning 1)
  select count(*) into v_sessions from d;
  return jsonb_build_object('events', v_events, 'sessions', v_sessions);
end;
$$;
revoke all on function public.prune_user_activity(integer, integer) from public, anon, authenticated;
grant execute on function public.prune_user_activity(integer, integer) to service_role;

-- ---------------------------------------------------------------------
-- RLS / grants: the UEBA rule (see header)
-- ---------------------------------------------------------------------
do $$
declare
  t text;
begin
  foreach t in array array['user_activity_events', 'user_sessions'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('drop policy if exists "admin/auditor/super_admin can read %s" on public.%I', t, t);
    execute format('create policy "admin/auditor/super_admin can read %s" on public.%I for select to authenticated'
      || ' using (public.current_user_role() in (''admin'', ''auditor'', ''super_admin'') and public.session_meets_role_requirements())', t, t);
    execute format('revoke all privileges on table public.%I from anon', t);
    execute format('revoke all privileges on table public.%I from public', t);
    execute format('revoke insert, update, delete, truncate, references, trigger on table public.%I from authenticated', t);
  end loop;
end;
$$;

-- ---------------------------------------------------------------------
-- user_sessions_list: bounded, keyset-paginated session listing for the
-- UEBA screen (server role only; the route enforces role + MFA).
-- p_user_id is the canonical UEBA user id (lower-case DOMAIN\user).
-- ---------------------------------------------------------------------
create or replace function public.user_sessions_list(
  p_from        timestamptz,
  p_to          timestamptz,
  p_user_id     text default null,
  p_endpoint_id uuid default null,
  p_limit       integer default 50,
  p_before_ts   timestamptz default null,
  p_before_key  uuid default null
)
returns jsonb
language plpgsql
stable
security invoker
as $$
declare
  v_result jsonb;
begin
  if p_from is null or p_to is null or p_to <= p_from then
    raise exception 'a valid from/to window is required' using errcode = '22023';
  end if;
  if p_to - p_from > interval '90 days' then
    raise exception 'time range may not exceed 90 days' using errcode = '22023';
  end if;
  -- A jsonb array, newest first (same convention as the 0055 read functions).
  select coalesce(jsonb_agg(to_jsonb(t) order by t.first_seen_at desc, t.session_key desc), '[]'::jsonb)
    into v_result
  from (
    select * from public.user_sessions s
    where s.first_seen_at >= p_from and s.first_seen_at < p_to
      and (p_user_id is null or lower(s.user_name) = p_user_id)
      and (p_endpoint_id is null or s.endpoint_id = p_endpoint_id)
      and (p_before_ts is null or (s.first_seen_at, s.session_key) < (p_before_ts, coalesce(p_before_key, 'ffffffff-ffff-ffff-ffff-ffffffffffff'::uuid)))
    order by s.first_seen_at desc, s.session_key desc
    limit least(greatest(coalesce(p_limit, 50), 1), 200)
  ) t;
  return v_result;
end;
$$;
revoke all on function public.user_sessions_list(timestamptz, timestamptz, text, uuid, integer, timestamptz, uuid) from public, anon, authenticated;
grant execute on function public.user_sessions_list(timestamptz, timestamptz, text, uuid, integer, timestamptz, uuid) to service_role;

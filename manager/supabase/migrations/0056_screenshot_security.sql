-- ============================================================================
-- 0056: Screenshot security -- shortcut, application and clipboard-image
--       detection, correlation, policy decisions, honest enforcement results
-- ============================================================================
--
-- Policy types (policies.type):
--   monitor_screenshots  detection only. Records capture shortcuts
--                        (PrtScn, Alt+PrtScn, Win+PrtScn, Win+Shift+S),
--                        capture-tool launches (identified by version
--                        resource, signature, hash -- not the name alone) and
--                        clipboard images, and correlates them into
--                        suspected / confirmed screenshots. Never acts.
--   block_screenshots    the same, plus OPT-IN enforcement that is off unless
--                        its config asks for it: suppressing listed
--                        shortcuts in the user's session (reported as
--                        "unverified" -- the shell may still capture) and
--                        clearing a screenshot image from the clipboard
--                        (reported "confirmed" only when the agent saw the
--                        clipboard change and the image go). Applications are
--                        never terminated in v1: a blocked tool is reported
--                        with enforcement_status 'unsupported'. Nothing here
--                        claims to prevent every screenshot.
--
-- policies.screenshot_config (both types; every key optional; when both
-- apply, block_screenshots' keys win; enforcement keys are accepted only on
-- block_screenshots):
--   detect_shortcuts / block_shortcuts  print_screen | alt_print_screen |
--       win_print_screen | win_shift_s | game_bar_print_screen
--       (block_shortcuts must be a subset of detect_shortcuts when both given)
--   monitor_applications, clipboard_image_detection, sensitive_screen_detection,
--   alerts_enabled, alert_on_application_launch, alert_on_shortcut  booleans
--   allowed_applications / blocked_applications  "app:<catalogue key>",
--       "sha256:<64 hex>", "signer:<subject CN>", "file:<original filename>";
--       <= 200 each, no rule in both lists
--   clipboard_image_action  log | clear  (clear: block_screenshots only)
--   correlation_window_seconds  1-30 (default 5)
--   confidential_keywords  <= 50 strings of 1-64 chars
--   alert_min_confidence   low | medium | high (default medium)
--   excluded_users         <= 200 user names
--
-- screenshot_events: one row per agent event (event_id unique). METADATA ONLY.
-- Never stored: screenshots, frames, clipboard image bytes, clipboard text,
-- OCR text, window titles, executable paths. Image dimensions and format
-- only; sensitivity as categories and a confidence only.
-- incidents.source gains 'screenshot'.
--
-- Additive and idempotent; no earlier migration is modified.

-- ---------------------------------------------------------------------
-- Policy types: full list restated (0043), plus the two screenshot types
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
    'monitor_screenshots', 'block_screenshots'
  )
);

alter table public.policies add column if not exists screenshot_config jsonb;

create or replace function public.screenshot_config_is_valid(cfg jsonb, p_type text)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(cfg) = 'object'
    and (select bool_and(
          case
            when k in ('detect_shortcuts', 'block_shortcuts') then
              (k = 'detect_shortcuts' or p_type = 'block_screenshots')
              and public.usb_string_list_is_valid(cfg -> k,
                '^(print_screen|alt_print_screen|win_print_screen|win_shift_s|game_bar_print_screen)$', 5)
            when k in ('allowed_applications', 'blocked_applications') then
              public.usb_string_list_is_valid(cfg -> k,
                '^(app:(snipping_tool|screen_clipping_host|sharex|greenshot|lightshot|snagit|picpick|flameshot)|sha256:[0-9a-f]{64}|signer:[^\x01-\x1f]{1,128}|file:[^\x01-\x1f\\/:*?"<>|]{1,128})$', 200)
            when k in ('monitor_applications', 'clipboard_image_detection', 'sensitive_screen_detection',
                       'alerts_enabled', 'alert_on_application_launch', 'alert_on_shortcut') then
              jsonb_typeof(cfg -> k) = 'boolean'
            when k = 'clipboard_image_action' then
              cfg ->> k = 'log' or (cfg ->> k = 'clear' and p_type = 'block_screenshots')
            when k = 'correlation_window_seconds' then
              jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 1 and 30
              and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric)
            when k = 'confidential_keywords' then
              public.usb_string_list_is_valid(cfg -> k, '^[^\x01-\x1f]{1,64}$', 50)
            when k = 'alert_min_confidence' then cfg ->> k in ('low', 'medium', 'high')
            when k = 'excluded_users' then
              -- 1-256 characters (PostgreSQL caps a repetition count at 255).
              public.usb_string_list_is_valid(cfg -> k, '^[^\x01-\x1f]{1,128}[^\x01-\x1f]{0,128}$', 200)
            else false
          end) from jsonb_object_keys(cfg) as k) is not false
    -- A shortcut can only be suppressed if it is also detected.
    and (cfg -> 'detect_shortcuts' is null or cfg -> 'block_shortcuts' is null
         or (select bool_and(b.v in (select jsonb_array_elements_text(cfg -> 'detect_shortcuts')))
               from jsonb_array_elements_text(cfg -> 'block_shortcuts') as b(v)) is not false)
    -- No rule in both lists.
    and (cfg -> 'allowed_applications' is null or cfg -> 'blocked_applications' is null
         or not exists (select 1 from jsonb_array_elements_text(cfg -> 'allowed_applications') a(v)
                        join jsonb_array_elements_text(cfg -> 'blocked_applications') b(v) on lower(a.v) = lower(b.v)));
$$;

alter table public.policies drop constraint if exists policies_screenshot_config_shape;
alter table public.policies add constraint policies_screenshot_config_shape check (
  screenshot_config is null
  or (type in ('monitor_screenshots', 'block_screenshots') and public.screenshot_config_is_valid(screenshot_config, type))
);

-- ---------------------------------------------------------------------
-- incidents.source: full list restated (0043), plus 'screenshot'
-- ---------------------------------------------------------------------
alter table public.incidents drop constraint if exists incidents_source_check;
alter table public.incidents add constraint incidents_source_check check (
  source in (
    'usb', 'file_copy', 'clipboard', 'printing', 'browser_upload', 'phishing_url', 'pii_discovery',
    'screen_text', 'phishing_email', 'bluetooth', 'network', 'screenshot'
  )
);

-- ---------------------------------------------------------------------
-- screenshot_events
-- ---------------------------------------------------------------------
create table if not exists public.screenshot_events (
  id                          uuid primary key default gen_random_uuid(),
  endpoint_id                 uuid not null references public.endpoints (id) on delete cascade,
  event_id                    uuid not null unique,
  event_type                  text not null check (event_type in (
                                'shortcut_detected', 'shortcut_blocked', 'application_detected', 'clipboard_image_detected',
                                'screenshot_suspected', 'screenshot_detected', 'clipboard_image_cleared', 'enforcement_failed')),
  occurred_at                 timestamptz not null,
  received_at                 timestamptz not null default now(),
  session_id                  integer check (session_id between 0 and 65535),
  user_name                   text check (char_length(user_name) <= 256),

  detection_source            text not null check (detection_source in ('keyboard', 'process', 'clipboard', 'correlation', 'enforcement')),
  detection_status            text not null check (detection_status in ('observed', 'suspected', 'confirmed')),
  confidence                  text not null check (confidence in ('low', 'medium', 'high')),
  correlation_id              uuid not null,
  signals                     text[] not null default '{}' check (cardinality(signals) <= 16
                                and array_to_string(signals, '') !~ '[\x01-\x1f]'),
  correlation_window_seconds  integer check (correlation_window_seconds between 1 and 30),

  shortcut                    text check (shortcut in ('print_screen', 'alt_print_screen', 'win_print_screen', 'win_shift_s', 'game_bar_print_screen')),
  input_injected              boolean,
  foreground_process          text check (char_length(foreground_process) <= 260),

  app_key                     text check (app_key in ('snipping_tool', 'screen_clipping_host', 'sharex', 'greenshot', 'lightshot',
                                                      'snagit', 'picpick', 'flameshot', 'custom')),
  app_name                    text check (char_length(app_name) <= 128),
  app_match_basis             text check (app_match_basis ~ '^[a-z_+]{1,64}$'),
  process_name                text check (char_length(process_name) <= 260),
  original_filename           text check (char_length(original_filename) <= 128),
  product_name                text check (char_length(product_name) <= 128),
  company_name                text check (char_length(company_name) <= 128),
  file_version                text check (char_length(file_version) <= 64),
  sha256                      text check (sha256 ~ '^[0-9a-f]{64}$'),
  signature_status            text check (signature_status in ('valid', 'unsigned', 'invalid', 'unavailable')),
  signer                      text check (char_length(signer) <= 128),
  already_running             boolean,

  -- Dimensions and format only; the image itself never leaves the endpoint.
  image_format                text check (image_format in ('dib', 'dibv5', 'bitmap', 'png')),
  image_width                 integer check (image_width between 0 and 100000),
  image_height                integer check (image_height between 0 and 100000),
  image_bits_per_pixel        integer check (image_bits_per_pixel between 0 and 64),
  clipboard_owner_process     text check (char_length(clipboard_owner_process) <= 260),

  sensitive_status            text check (sensitive_status in ('not_requested', 'unavailable', 'classified', 'none_found', 'failed')),
  sensitive_categories        text[] check (sensitive_categories <@ array['personal', 'financial', 'credentials', 'confidential']::text[]),
  sensitive_confidence        numeric(3, 2) check (sensitive_confidence between 0 and 1),
  sensitive_source            text check (sensitive_source in ('ocr')),

  policy_id                   uuid,
  policy_type                 text check (policy_type in ('monitor_screenshots', 'block_screenshots')),
  policy_hash                 text check (char_length(policy_hash) <= 128),
  decision                    text not null check (decision in ('allow', 'alert', 'block', 'would_block')),
  decision_reason             text check (char_length(decision_reason) <= 64),
  enforcement_mode            text not null check (enforcement_mode in ('detect_only', 'alert', 'enforce')),
  enforcement_action          text not null check (enforcement_action in ('none', 'suppress_shortcut', 'clear_clipboard_image', 'terminate_application')),
  enforcement_status          text not null check (enforcement_status in ('not_requested', 'confirmed', 'unverified', 'failed', 'unsupported')),
  failure_reason              text check (failure_reason in ('helper_unavailable', 'hook_not_installed', 'capture_after_block', 'clipboard_busy',
                                                             'clipboard_changed', 'clear_not_confirmed', 'termination_not_supported', 'key_up_only')),
  alert                       boolean not null default false,

  -- A failure (or an unsupported action) always says why, and only then.
  constraint screenshot_events_failure_reason_consistent check (
    (enforcement_status in ('failed', 'unsupported')) = (failure_reason is not null)),
  -- Nothing is recorded as enforced without an enforcement action.
  constraint screenshot_events_enforcement_consistent check (
    enforcement_status = 'not_requested' or enforcement_action <> 'none'),
  -- Only a clipboard clear the agent saw happen is "confirmed".
  constraint screenshot_events_confirmed_only_for_clear check (
    enforcement_status <> 'confirmed' or (event_type = 'clipboard_image_cleared' and enforcement_action = 'clear_clipboard_image')),
  -- Applications are never terminated in v1.
  constraint screenshot_events_no_termination check (
    enforcement_action <> 'terminate_application' or enforcement_status = 'unsupported'),
  constraint screenshot_events_failure_type check (
    event_type <> 'enforcement_failed' or enforcement_status = 'failed')
);

create index if not exists screenshot_events_endpoint_idx on public.screenshot_events (endpoint_id, occurred_at desc);
create index if not exists screenshot_events_occurred_idx on public.screenshot_events (occurred_at desc);
create index if not exists screenshot_events_type_idx on public.screenshot_events (event_type, occurred_at desc);
create index if not exists screenshot_events_user_idx on public.screenshot_events (lower(user_name), occurred_at desc);
create index if not exists screenshot_events_decision_idx on public.screenshot_events (decision, occurred_at desc);
create index if not exists screenshot_events_source_idx on public.screenshot_events (detection_source, occurred_at desc);
create index if not exists screenshot_events_correlation_idx on public.screenshot_events (correlation_id);

-- ---------------------------------------------------------------------
-- Incidents: alerting events, and every enforcement failure
-- ---------------------------------------------------------------------
create or replace function public.screenshot_incident_summary(
  p_event_type text, p_shortcut text, p_app_name text, p_process text, p_confidence text,
  p_enforcement_action text, p_enforcement_status text, p_failure_reason text, p_sensitive text[], p_decision text)
returns text
language sql
immutable
as $$
  select left(
    case p_event_type
      when 'screenshot_detected' then 'Screenshot detected'
      when 'screenshot_suspected' then 'Possible screenshot'
      when 'shortcut_detected' then 'Screenshot shortcut used'
      when 'shortcut_blocked' then 'Screenshot shortcut suppressed (unverified)'
      when 'application_detected' then 'Screenshot application detected'
      when 'clipboard_image_detected' then 'Image copied to clipboard'
      when 'clipboard_image_cleared' then 'Screenshot removed from clipboard'
      when 'enforcement_failed' then 'Screenshot enforcement failed'
      else 'Screenshot event'
    end
    || coalesce(' via ' || replace(p_shortcut, '_', ' '), '')
    || coalesce(' with ' || coalesce(p_app_name, p_process), '')
    || coalesce(' (' || p_confidence || ' confidence)', '')
    || case when p_failure_reason is not null then ': ' || replace(p_failure_reason, '_', ' ') else '' end
    || case when p_decision = 'would_block' then ' [would block]' else '' end
    || case when cardinality(p_sensitive) > 0 then ' [sensitive: ' || array_to_string(p_sensitive, ', ') || ']' else '' end,
    500);
$$;

create or replace function public.incidentize_screenshot_event()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_incident_id uuid;
  v_summary     text;
  v_severity    text;
  v_action      text;
  v_policy_id   uuid;
begin
  if not new.alert and new.event_type <> 'enforcement_failed' then
    return new;
  end if;
  v_severity := case
    when new.event_type = 'enforcement_failed' then 'critical'
    when new.decision in ('block', 'would_block') or cardinality(new.sensitive_categories) > 0 then 'warning'
    when new.event_type = 'screenshot_detected' and new.confidence = 'high' then 'warning'
    else 'info'
  end;
  -- 'blocked' only for an outcome the agent confirmed.
  v_action := case
    when new.enforcement_status = 'confirmed' then 'blocked'
    when new.decision in ('block', 'would_block', 'alert') or new.enforcement_status <> 'not_requested' then 'logged'
    else 'allowed'
  end;
  v_summary := public.screenshot_incident_summary(
    new.event_type, new.shortcut, new.app_name, new.process_name, new.confidence,
    new.enforcement_action, new.enforcement_status, new.failure_reason, new.sensitive_categories, new.decision);
  select id into v_policy_id from public.policies where id = new.policy_id;

  insert into public.incidents (endpoint_id, policy_id, source, summary, file_path, action_taken, created_at)
  values (new.endpoint_id, v_policy_id, 'screenshot', v_summary, null, v_action, new.occurred_at)
  returning id into v_incident_id;
  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (v_incident_id, 'incident_created', 'New incident: ' || v_summary, v_severity, new.occurred_at);
  return new;
end;
$$;

drop trigger if exists screenshot_events_incidentize on public.screenshot_events;
create trigger screenshot_events_incidentize
  after insert on public.screenshot_events
  for each row execute function public.incidentize_screenshot_event();

-- ---------------------------------------------------------------------
-- RLS / grants: same as the other event tables (0031 / 0039 / 0040).
-- ---------------------------------------------------------------------
alter table public.screenshot_events enable row level security;
drop policy if exists "authenticated users can read screenshot_events" on public.screenshot_events;
create policy "authenticated users can read screenshot_events"
  on public.screenshot_events for select to authenticated
  using (public.session_meets_role_requirements());
revoke all privileges on table public.screenshot_events from anon;
revoke all privileges on table public.screenshot_events from public;

-- Central Security Event Processing Engine: email_dlp_events (migrations 0074,
-- 0083) becomes the 15th source. Needs 0058, 0074, 0075, 0076, 0079, 0083 and
-- 0085. Safe to run twice. Apply it before starting a manager that knows this
-- source; without it only the email sync reports an error and every other
-- source carries on.
--
-- email_dlp_events also gains the four user columns browser events have
-- (0058): a Gmail check carries the account that runs the browser. Mail from
-- the pickup folder stays device-level (all four null). The email incident
-- trigger is not touched. If 0075, 0076, 0079 or 0085 is ever run again, run
-- this one again after it.
--
-- Rollback (first go back to a manager without the email source):
--   delete from public.canonical_security_events where source_table = 'email_dlp_events';
--   delete from public.canonical_event_rejections where source_table = 'email_dlp_events';
--   delete from public.canonical_sync_state where source_table = 'email_dlp_events';
--   then run 0085 again (it restores the checks and the two functions).
--   (the user columns and email_dlp_events_canonical_idx may stay or be dropped)

-- ---------------------------------------------------------------------
-- email_dlp_events: the browser process's own account (as 0058)
-- ---------------------------------------------------------------------
alter table public.email_dlp_events add column if not exists user_attribution text
  check (user_attribution in ('process_token', 'unresolved'));
alter table public.email_dlp_events add column if not exists user_name text
  check (char_length(user_name) between 1 and 256 and user_name !~ '[\x01-\x1f]');
alter table public.email_dlp_events add column if not exists user_sid text
  check (user_sid ~ '^S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}$');
alter table public.email_dlp_events add column if not exists windows_session_id integer
  check (windows_session_id between 0 and 65535);
alter table public.email_dlp_events
  drop constraint if exists email_dlp_events_user_attribution_consistent,
  add constraint email_dlp_events_user_attribution_consistent check (
    -- coalesce: a CHECK that evaluates to null would let the row through
    (coalesce(user_attribution, '') = 'process_token' and user_name is not null)
    or (coalesce(user_attribution, '') <> 'process_token' and user_name is null and user_sid is null));

-- ---------------------------------------------------------------------
-- Central engine objects
-- ---------------------------------------------------------------------
-- Each table is changed in one statement, so it is never without its checks.
alter table public.canonical_security_events
  drop constraint if exists canonical_security_events_source_module_check,
  drop constraint if exists canonical_security_events_source_table_check,
  drop constraint if exists canonical_events_table_module,
  add constraint canonical_security_events_source_module_check check (source_module in (
    'file_activity', 'file_classification', 'pii_discovery', 'clipboard', 'screen_text',
    'print', 'usb', 'bluetooth', 'browser_upload', 'phishing_url', 'phishing_email',
    'screenshot', 'network', 'user_activity', 'webcam', 'email_dlp')),
  add constraint canonical_security_events_source_table_check check (source_table in (
    'file_events', 'file_classifications', 'pii_scan_events', 'clipboard_events',
    'screen_text_events', 'print_events', 'usb_device_events', 'bluetooth_device_events',
    'browser_upload_events', 'phishing_url_events', 'screenshot_events', 'network_events',
    'user_activity_events', 'webcam_events', 'email_dlp_events')),
  add constraint canonical_events_table_module check (
    (source_table = 'file_events' and source_module = 'file_activity')
    or (source_table = 'file_classifications' and source_module = 'file_classification')
    or (source_table = 'pii_scan_events' and source_module = 'pii_discovery')
    or (source_table = 'clipboard_events' and source_module = 'clipboard')
    or (source_table = 'screen_text_events' and source_module = 'screen_text')
    or (source_table = 'print_events' and source_module = 'print')
    or (source_table = 'usb_device_events' and source_module = 'usb')
    or (source_table = 'bluetooth_device_events' and source_module = 'bluetooth')
    or (source_table = 'browser_upload_events' and source_module = 'browser_upload')
    or (source_table = 'phishing_url_events' and source_module in ('phishing_url', 'phishing_email'))
    or (source_table = 'screenshot_events' and source_module = 'screenshot')
    or (source_table = 'network_events' and source_module = 'network')
    or (source_table = 'user_activity_events' and source_module = 'user_activity')
    or (source_table = 'webcam_events' and source_module = 'webcam')
    or (source_table = 'email_dlp_events' and source_module = 'email_dlp')
  );

alter table public.canonical_event_rejections
  drop constraint if exists canonical_event_rejections_source_table_check,
  add constraint canonical_event_rejections_source_table_check check (source_table in (
    'file_events', 'file_classifications', 'pii_scan_events', 'clipboard_events',
    'screen_text_events', 'print_events', 'usb_device_events', 'bluetooth_device_events',
    'browser_upload_events', 'phishing_url_events', 'screenshot_events', 'network_events',
    'user_activity_events', 'webcam_events', 'email_dlp_events'));

-- A group may now name 16 different modules.
alter table public.canonical_correlation_groups
  drop constraint if exists canonical_correlation_groups_sources_check,
  add constraint canonical_correlation_groups_sources_check check (cardinality(sources) between 1 and 16);

-- Keyset index for the sync cursor.
create index if not exists email_dlp_events_canonical_idx on public.email_dlp_events (received_at, id);

-- As in 0085, plus email_dlp_events.
create or replace function public.canonical_sync_clock(p_source text)
returns text language plpgsql immutable security invoker as $$
begin
  case p_source
    when 'file_events', 'print_events', 'browser_upload_events' then return 'synced_at';
    when 'pii_scan_events', 'clipboard_events', 'screen_text_events' then return 'created_at';
    when 'file_classifications', 'usb_device_events', 'bluetooth_device_events', 'screenshot_events',
         'network_events', 'user_activity_events', 'phishing_url_events', 'webcam_events',
         'email_dlp_events' then return 'received_at';
    else raise exception 'unknown canonical source: %', p_source using errcode = '22023';
  end case;
end $$;

-- As in 0085, plus email_dlp_events.
create or replace function public.canonical_sync_status(p_since timestamptz default now() - interval '1 day')
returns table (source_table text, source_rows bigint, canonical bigint, rejected bigint, missing bigint,
               last_success_at timestamptz, consecutive_failures integer, last_error text)
language plpgsql security invoker as $$
declare
  v_source text;
  v_extra  text;
begin
  foreach v_source in array array[
    'file_events', 'file_classifications', 'pii_scan_events', 'clipboard_events', 'screen_text_events',
    'print_events', 'usb_device_events', 'bluetooth_device_events', 'browser_upload_events',
    'phishing_url_events', 'screenshot_events', 'network_events', 'user_activity_events',
    'webcam_events', 'email_dlp_events']
  loop
    v_extra := case when v_source = 'file_events' then ' and s.superseded_by is null' else '' end;
    return query execute format(
      'select $2, count(*), count(c.source_row_id), count(x.source_row_id) filter (where c.source_row_id is null),
              count(*) filter (where c.source_row_id is null and x.source_row_id is null),
              (select t.last_success_at from public.canonical_sync_state t where t.source_table = $2),
              (select t.consecutive_failures from public.canonical_sync_state t where t.source_table = $2),
              (select t.last_error from public.canonical_sync_state t where t.source_table = $2)
         from public.%I s
         left join public.canonical_security_events c on c.source_table = $2 and c.source_row_id = s.id
         left join public.canonical_event_rejections x on x.source_table = $2 and x.source_row_id = s.id
        where s.%I >= $1%s',
      v_source, public.canonical_sync_clock(v_source), v_extra)
    using p_since, v_source;
  end loop;
end $$;

revoke all on function public.canonical_sync_clock(text) from public, anon, authenticated;
revoke all on function public.canonical_sync_status(timestamptz) from public, anon, authenticated;
grant execute on function public.canonical_sync_clock(text) to service_role;
grant execute on function public.canonical_sync_status(timestamptz) to service_role;

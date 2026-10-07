-- Endpoint DLP - UEBA-Lite Round 1: UEBA data foundation
--
-- Design notes:
--   * Foundation only. Nothing here computes baselines, z-scores, anomalies
--     or risk -- it gives later rounds one consistent, indexed, privacy-
--     minimal event stream to compute them from.
--   * Why a new table instead of reusing an existing one: the activity
--     lives in seven differently-shaped tables (file_events, print_events,
--     browser_upload_events, pii_scan_events, phishing_url_events,
--     clipboard_events, screen_text_events). Each has its own CHECK
--     constraints (see the notes in 0012 and 0031 on why those tables are
--     deliberately narrow), three of them carry no user at all, and only
--     file_events has a user index. Per-user, per-category, per-hour
--     queries across all seven would need a seven-way UNION on every call.
--     ueba_events is the single, compact, normalized projection of them.
--   * What is deliberately NOT copied: file paths and names, document
--     names, masked values, URLs, window titles, clipboard/OCR text. The
--     source row stays the system of record (source + source_event_id
--     point back to it). Only coarse categories (location type, extension,
--     process name, detector type, outcome) are kept.
--   * Population is asynchronous and pull-based: a background sync in the
--     manager reads new source rows in bounded keyset batches
--     (ueba_source_batch), normalizes them in Node, and writes them with
--     ueba_ingest_batch. The endpoint agent and the agent ingest routes are
--     untouched -- no per-event work is added to the ingest path.
--   * user_id is a canonical lowercase Windows account ("domain\user") taken
--     only from the event's own user_name. It is NULL (identity_source =
--     'unresolved') when the source has no user, which is true of
--     browser_upload_events, pii_scan_events and phishing_url_events today.
--     endpoints.logged_in_user is the CURRENT user and is deliberately not
--     used to back-fill (see 0023's note on misattribution). Unresolved
--     rows are kept, not discarded, and are excluded from per-user queries.
--   * device_id is the endpoints.id as recorded at event time, with no
--     foreign key: source events cascade-delete with their endpoint, but
--     behavioural history should survive a decommissioned device.
--   * quality_flags records every judgement the normalizer made instead of
--     silently correcting data (user_unresolved, timestamp_missing,
--     timestamp_future, device_unknown, unknown_event_type, pre_ueba, ...).
--   * RLS/grants: read for admin / auditor / super_admin only (behavioural
--     data about named people is more sensitive than the detection logs,
--     which any authenticated role may read) with the same MFA mandate as
--     audit_logs. No write policies; only the service-role client writes.
--   * The RPC functions are security invoker and executable by service_role
--     only; the Express routes are the sole access path and enforce role
--     and MFA via requireRole.
--   * No retention/pruning, same open follow-up as every other event table.
--   * Migration numbers: 0021 has never existed in this folder; 0036 is the
--     next unused number after 0035.

-- ---------------------------------------------------------------------
-- ueba_events
-- ---------------------------------------------------------------------
create table if not exists public.ueba_events (
  event_id          uuid primary key default gen_random_uuid(),
  user_id           text check (user_id is null or char_length(user_id) between 1 and 256),
  identity_source   text not null check (identity_source in ('event', 'unresolved')),
  device_id         uuid,
  event_type        text not null check (event_type ~ '^[a-z0-9_]+\.[a-z0-9_]+$' and char_length(event_type) <= 64),
  activity_category text not null check (activity_category in (
    'application_usage',
    'file_access',
    'clipboard_activity',
    'customer_profile_access',
    'authentication_activity',
    'after_hours_activity',
    'other_security_activity'
  )),
  occurred_at       timestamptz not null,
  source            text not null check (source in (
    'file_events', 'print_events', 'browser_upload_events', 'pii_scan_events',
    'phishing_url_events', 'clipboard_events', 'screen_text_events'
  )),
  source_event_id   text not null check (char_length(source_event_id) between 1 and 64),
  application_name  text check (application_name is null or char_length(application_name) <= 260),
  file_category     text check (file_category is null or char_length(file_category) <= 64),
  file_extension    text check (file_extension is null or char_length(file_extension) <= 32),
  customer_profile_id text check (customer_profile_id is null or char_length(customer_profile_id) <= 128),
  success           boolean,
  metadata          jsonb not null default '{}'::jsonb check (octet_length(metadata::text) <= 2048),
  quality_flags     text[] not null default '{}',
  normalizer_version integer not null default 1,
  created_at        timestamptz not null default now(),
  -- Duplicate protection: a source row can be normalized once, however many
  -- times the sync's overlap window re-reads it.
  constraint ueba_events_source_unique unique (source, source_event_id),
  constraint ueba_events_identity_consistent check (
    (identity_source = 'event' and user_id is not null)
    or (identity_source = 'unresolved' and user_id is null)
  )
);

-- The queries baselines will run are all "this user, this window":
-- by time, by category, by event type. Partial on user_id is not null since
-- unresolved rows are never queried per user.
create index if not exists ueba_events_user_time_idx
  on public.ueba_events (user_id, occurred_at desc, event_id desc) where user_id is not null;
create index if not exists ueba_events_user_category_time_idx
  on public.ueba_events (user_id, activity_category, occurred_at desc, event_id desc) where user_id is not null;
create index if not exists ueba_events_user_type_time_idx
  on public.ueba_events (user_id, event_type, occurred_at desc) where user_id is not null;
create index if not exists ueba_events_device_time_idx
  on public.ueba_events (device_id, occurred_at desc) where device_id is not null;
-- Unfiltered admin listing and time-window scans across all users.
create index if not exists ueba_events_time_idx
  on public.ueba_events (occurred_at desc, event_id desc);

alter table public.ueba_events enable row level security;

drop policy if exists "admin/auditor/super_admin can read ueba_events" on public.ueba_events;
create policy "admin/auditor/super_admin can read ueba_events"
  on public.ueba_events
  for select
  to authenticated
  using (
    public.current_user_role() in ('admin', 'auditor', 'super_admin')
    and public.session_meets_role_requirements()
  );

revoke all privileges on table public.ueba_events from anon;
revoke all privileges on table public.ueba_events from public;

-- ---------------------------------------------------------------------
-- ueba_sync_state: one row per source, the keyset cursor of the sync.
-- ---------------------------------------------------------------------
create table if not exists public.ueba_sync_state (
  source        text primary key,
  cursor_ts     timestamptz,
  cursor_id     uuid,
  -- When the sync first ran for this source. Rows ingested into the source
  -- before this instant are flagged 'pre_ueba' on their ueba_events row.
  enabled_at    timestamptz not null default now(),
  rows_synced   bigint not null default 0,
  rows_rejected bigint not null default 0,
  last_error    text check (last_error is null or char_length(last_error) <= 500),
  updated_at    timestamptz not null default now()
);

alter table public.ueba_sync_state enable row level security;
revoke all privileges on table public.ueba_sync_state from anon;
revoke all privileges on table public.ueba_sync_state from public;
revoke all privileges on table public.ueba_sync_state from authenticated;
-- No policies: service role only.

-- ---------------------------------------------------------------------
-- Indexes on the SOURCE tables for the sync's keyset scan. Without these the
-- sync's "next batch after cursor" would sort the whole source table. Purely
-- additive; no existing constraint or query changes.
--   phishing_url_events already has occurred_at desc, which serves its scan.
-- ---------------------------------------------------------------------
create index if not exists file_events_synced_at_id_idx on public.file_events (synced_at, id);
create index if not exists print_events_synced_at_id_idx on public.print_events (synced_at, id);
create index if not exists browser_upload_events_synced_at_id_idx on public.browser_upload_events (synced_at, id);
create index if not exists pii_scan_events_created_at_id_idx on public.pii_scan_events (created_at, id);
create index if not exists clipboard_events_created_at_id_idx on public.clipboard_events (created_at, id);
create index if not exists screen_text_events_created_at_id_idx on public.screen_text_events (created_at, id);
create index if not exists phishing_url_events_occurred_at_id_idx on public.phishing_url_events (occurred_at, id);

-- ---------------------------------------------------------------------
-- ueba_cursor(source): where the sync left off, plus its first-run time.
-- ---------------------------------------------------------------------
create or replace function public.ueba_cursor(p_source text)
returns table (cursor_ts timestamptz, cursor_id uuid, enabled_at timestamptz)
language plpgsql
security invoker
as $$
begin
  insert into public.ueba_sync_state (source) values (p_source) on conflict (source) do nothing;
  return query
    select s.cursor_ts, s.cursor_id, s.enabled_at from public.ueba_sync_state s where s.source = p_source;
end;
$$;

-- ---------------------------------------------------------------------
-- ueba_source_batch: the next bounded batch of source rows after a keyset
-- cursor, as a jsonb array of a fixed, privacy-minimal projection. `ingest_ts`
-- is the column the cursor walks (when the row reached the manager).
-- ---------------------------------------------------------------------
create or replace function public.ueba_source_batch(
  p_source   text,
  p_after_ts timestamptz,
  p_after_id uuid,
  p_limit    integer default 500,
  -- true: leave out rows already normalized. The sync restarts a short
  -- overlap window behind its cursor to catch late-committed rows; without
  -- this filter a dense overlap window could fill every batch with rows
  -- that are already done and the sync would never move forward.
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
      -- A delete folded into a correlated move is represented by the move row.
      v_extra := ' and superseded_by is null';
    when 'print_events' then
      v_ts := 'synced_at';
      v_cols := 'id, endpoint_id, outcome, printer_name, page_count, user_name, occurred_at';
    when 'browser_upload_events' then
      v_ts := 'synced_at';
      v_cols := 'id, endpoint_id, browser_process_name, selected_file_extension, confidence, occurred_at';
    when 'pii_scan_events' then
      v_ts := 'created_at';
      v_cols := 'id, endpoint_id, detection_type, risk_score, location_type, extension, occurred_at';
    when 'phishing_url_events' then
      -- No ingest timestamp on this table; occurred_at is the only clock.
      v_ts := 'occurred_at';
      v_cols := 'id, endpoint_id, match_type, risk_band, browser_process_name, occurred_at';
    when 'clipboard_events' then
      v_ts := 'created_at';
      v_cols := 'id, endpoint_id, event_type, finding_kind, content_kind, detection_type, risk_score, destination_process, user_name, occurred_at';
    when 'screen_text_events' then
      v_ts := 'created_at';
      v_cols := 'id, endpoint_id, finding_kind, detection_type, risk_score, foreground_process, user_name, occurred_at';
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
-- ueba_ingest_batch: write one normalized batch and advance the cursor in a
-- single transaction. Re-ingesting a row is a no-op (unique source key). The
-- cursor only ever moves forward, so the sync's overlap re-read cannot rewind it.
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
      customer_profile_id, success, metadata, quality_flags, normalizer_version
    )
    select
      e.user_id, e.identity_source, e.device_id, e.event_type, e.activity_category, e.occurred_at,
      p_source, e.source_event_id, e.application_name, e.file_category, e.file_extension,
      e.customer_profile_id, e.success, coalesce(e.metadata, '{}'::jsonb),
      coalesce(e.quality_flags, '{}'), coalesce(e.normalizer_version, 1)
    from jsonb_to_recordset(coalesce(p_events, '[]'::jsonb)) as e(
      user_id text, identity_source text, device_id uuid, event_type text, activity_category text,
      occurred_at timestamptz, source_event_id text, application_name text, file_category text,
      file_extension text, customer_profile_id text, success boolean, metadata jsonb,
      quality_flags text[], normalizer_version integer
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
-- ueba_list_events: bounded, keyset-paginated event listing. The time window
-- is mandatory and capped so no call can scan the table unbounded.
-- p_user_id NULL = all users (resolved or not); a value = that user only.
-- ---------------------------------------------------------------------
create or replace function public.ueba_list_events(
  p_from        timestamptz,
  p_to          timestamptz,
  p_user_id     text default null,
  p_category    text default null,
  p_event_type  text default null,
  p_device_id   uuid default null,
  p_application text default null,
  p_limit       integer default 100,
  p_before_ts   timestamptz default null,
  p_before_id   uuid default null
)
returns setof public.ueba_events
language plpgsql
stable
security invoker
as $$
begin
  if p_from is null or p_to is null then
    raise exception 'from and to are required' using errcode = '22023';
  end if;
  if p_to <= p_from then
    raise exception 'to must be after from' using errcode = '22023';
  end if;
  if p_to - p_from > interval '90 days' then
    raise exception 'time range may not exceed 90 days' using errcode = '22023';
  end if;

  return query
    select * from public.ueba_events e
    where e.occurred_at >= p_from and e.occurred_at < p_to
      and (p_user_id is null or e.user_id = p_user_id)
      and (p_category is null or e.activity_category = p_category)
      and (p_event_type is null or e.event_type = p_event_type)
      and (p_device_id is null or e.device_id = p_device_id)
      and (p_application is null or lower(e.application_name) = lower(p_application))
      and (p_before_ts is null or (e.occurred_at, e.event_id) < (p_before_ts, coalesce(p_before_id, 'ffffffff-ffff-ffff-ffff-ffffffffffff'::uuid)))
    order by e.occurred_at desc, e.event_id desc
    limit least(greatest(coalesce(p_limit, 100), 1), 500);
end;
$$;

-- ---------------------------------------------------------------------
-- ueba_activity_buckets: event counts per hour or day (in a caller-chosen
-- time zone; default UTC) per category. Counting only -- no statistics.
-- ---------------------------------------------------------------------
create or replace function public.ueba_activity_buckets(
  p_user_id  text,
  p_from     timestamptz,
  p_to       timestamptz,
  p_bucket   text default 'hour',
  p_category text default null,
  p_tz       text default 'UTC'
)
returns table (bucket_start timestamptz, activity_category text, event_count bigint)
language plpgsql
stable
security invoker
as $$
declare
  v_max interval;
begin
  if p_user_id is null or p_from is null or p_to is null then
    raise exception 'user, from and to are required' using errcode = '22023';
  end if;
  if p_bucket not in ('hour', 'day') then
    raise exception 'bucket must be hour or day' using errcode = '22023';
  end if;
  if p_to <= p_from then
    raise exception 'to must be after from' using errcode = '22023';
  end if;
  v_max := case when p_bucket = 'hour' then interval '31 days' else interval '366 days' end;
  if p_to - p_from > v_max then
    raise exception 'time range too large for bucket' using errcode = '22023';
  end if;
  if not exists (select 1 from pg_timezone_names where name = p_tz) then
    raise exception 'unknown time zone' using errcode = '22023';
  end if;

  return query
    select (date_trunc(p_bucket, e.occurred_at at time zone p_tz) at time zone p_tz) as bucket_start,
           e.activity_category,
           count(*) as event_count
    from public.ueba_events e
    where e.user_id = p_user_id
      and e.occurred_at >= p_from and e.occurred_at < p_to
      and (p_category is null or e.activity_category = p_category)
    group by 1, 2
    order by 1, 2;
end;
$$;

revoke all on function public.ueba_cursor(text) from public, anon, authenticated;
revoke all on function public.ueba_source_batch(text, timestamptz, uuid, integer, boolean) from public, anon, authenticated;
revoke all on function public.ueba_ingest_batch(text, jsonb, timestamptz, uuid, integer, text) from public, anon, authenticated;
revoke all on function public.ueba_list_events(timestamptz, timestamptz, text, text, text, uuid, text, integer, timestamptz, uuid) from public, anon, authenticated;
revoke all on function public.ueba_activity_buckets(text, timestamptz, timestamptz, text, text, text) from public, anon, authenticated;
grant execute on function public.ueba_cursor(text) to service_role;
grant execute on function public.ueba_source_batch(text, timestamptz, uuid, integer, boolean) to service_role;
grant execute on function public.ueba_ingest_batch(text, jsonb, timestamptz, uuid, integer, text) to service_role;
grant execute on function public.ueba_list_events(timestamptz, timestamptz, text, text, text, uuid, text, integer, timestamptz, uuid) to service_role;
grant execute on function public.ueba_activity_buckets(text, timestamptz, timestamptz, text, text, text) to service_role;

-- Central Security Event Processing Engine, Phase 2: cursor sync from the
-- existing source tables into canonical_security_events (migration 0074).
-- Additive only. No trigger is added and no ingest route changes: a source
-- row is the durable queue, so a failed run is simply read again.
--
-- Rollback:
--   set CENTRAL_SYNC_ENABLED=false, then
--   drop function if exists public.canonical_sync_status(timestamptz);
--   drop function if exists public.canonical_sync_replay(text);
--   drop function if exists public.canonical_sync_advance(text, timestamptz, uuid, integer, integer, integer, text);
--   drop function if exists public.canonical_source_batch(text, timestamptz, uuid, integer);
--   drop function if exists public.canonical_sync_cursor(text);
--   drop function if exists public.canonical_sync_clock(text);
--   drop table if exists public.canonical_sync_state;
--   alter table public.phishing_url_events drop column if exists received_at;
--   (the *_canonical_idx indexes may stay or be dropped)

-- phishing_url_events had no server-side receipt time. occurred_at is the
-- agent's clock, so a cursor on it would miss late (offline) rows.
do $$
begin
  if not exists (select 1 from information_schema.columns
                 where table_schema = 'public' and table_name = 'phishing_url_events' and column_name = 'received_at') then
    alter table public.phishing_url_events add column received_at timestamptz;
    update public.phishing_url_events set received_at = least(occurred_at, now());
    alter table public.phishing_url_events alter column received_at set default now();
    alter table public.phishing_url_events alter column received_at set not null;
  end if;
end $$;

-- Keyset indexes for the sources that did not have one.
create index if not exists file_classifications_canonical_idx on public.file_classifications (received_at, id);
create index if not exists bluetooth_device_events_canonical_idx on public.bluetooth_device_events (received_at, id);
create index if not exists screenshot_events_canonical_idx on public.screenshot_events (received_at, id);
create index if not exists network_events_canonical_idx on public.network_events (received_at, id);
create index if not exists phishing_url_events_canonical_idx on public.phishing_url_events (received_at, id);

create table if not exists public.canonical_sync_state (
  source_table         text primary key,
  cursor_ts            timestamptz,
  cursor_id            uuid,
  rows_read            bigint not null default 0,
  rows_inserted        bigint not null default 0,
  rows_rejected        bigint not null default 0,
  consecutive_failures integer not null default 0,
  last_error           text check (last_error is null or char_length(last_error) <= 500),
  last_success_at      timestamptz,
  updated_at           timestamptz not null default now()
);
alter table public.canonical_sync_state enable row level security;
revoke all privileges on table public.canonical_sync_state from anon, public, authenticated;
-- No policies: service role only.

-- The server-side "when did this row reach the manager" column of each
-- source. Also the allow-list: any other name is refused.
create or replace function public.canonical_sync_clock(p_source text)
returns text language plpgsql immutable security invoker as $$
begin
  case p_source
    when 'file_events', 'print_events', 'browser_upload_events' then return 'synced_at';
    when 'pii_scan_events', 'clipboard_events', 'screen_text_events' then return 'created_at';
    when 'file_classifications', 'usb_device_events', 'bluetooth_device_events', 'screenshot_events',
         'network_events', 'user_activity_events', 'phishing_url_events' then return 'received_at';
    else raise exception 'unknown canonical source: %', p_source using errcode = '22023';
  end case;
end $$;

create or replace function public.canonical_sync_cursor(p_source text)
returns table (cursor_ts timestamptz, cursor_id uuid)
language plpgsql security invoker as $$
begin
  perform public.canonical_sync_clock(p_source);
  insert into public.canonical_sync_state (source_table) values (p_source) on conflict (source_table) do nothing;
  return query select s.cursor_ts, s.cursor_id from public.canonical_sync_state s where s.source_table = p_source;
end $$;

-- Next bounded batch after a keyset position: [{ts, id, row}]. Rows already
-- stored or already in the rejection ledger are left out, so re-reading an
-- overlap window costs nothing and cannot stall progress.
create or replace function public.canonical_source_batch(
  p_source text, p_after_ts timestamptz, p_after_id uuid, p_limit integer default 500)
returns jsonb language plpgsql security invoker as $$
declare
  v_ts     text := public.canonical_sync_clock(p_source);
  v_extra  text := '';
  v_result jsonb;
begin
  -- A delete folded into a correlated move is represented by the move row.
  if p_source = 'file_events' then v_extra := ' and s.superseded_by is null'; end if;
  execute format(
    'select coalesce(jsonb_agg(jsonb_build_object(''ts'', t.ts, ''id'', t.id, ''row'', t.r) order by t.ts, t.id), ''[]''::jsonb)
       from (select s.%I as ts, s.id, to_jsonb(s) as r from public.%I s
              where (s.%I, s.id) > ($1, $2)%s
                and not exists (select 1 from public.canonical_security_events c
                                 where c.source_table = $4 and c.source_row_id = s.id)
                and not exists (select 1 from public.canonical_event_rejections x
                                 where x.source_table = $4 and x.source_row_id = s.id)
              order by s.%I, s.id limit $3) t',
    v_ts, p_source, v_ts, v_extra, v_ts)
  into v_result
  using coalesce(p_after_ts, '-infinity'::timestamptz),
        coalesce(p_after_id, '00000000-0000-0000-0000-000000000000'::uuid),
        least(greatest(coalesce(p_limit, 500), 1), 1000), p_source;
  return v_result;
end $$;

-- Records the outcome of one batch (or a failure). The cursor only moves forward.
create or replace function public.canonical_sync_advance(
  p_source text, p_cursor_ts timestamptz, p_cursor_id uuid,
  p_read integer default 0, p_inserted integer default 0, p_rejected integer default 0, p_error text default null)
returns void language plpgsql security invoker as $$
begin
  perform public.canonical_sync_clock(p_source);
  insert into public.canonical_sync_state (source_table) values (p_source) on conflict (source_table) do nothing;
  update public.canonical_sync_state s set
    cursor_ts = case when p_cursor_ts is not null and (s.cursor_ts is null or (p_cursor_ts, p_cursor_id) > (s.cursor_ts, s.cursor_id))
                     then p_cursor_ts else s.cursor_ts end,
    cursor_id = case when p_cursor_ts is not null and (s.cursor_ts is null or (p_cursor_ts, p_cursor_id) > (s.cursor_ts, s.cursor_id))
                     then p_cursor_id else s.cursor_id end,
    rows_read = s.rows_read + greatest(coalesce(p_read, 0), 0),
    rows_inserted = s.rows_inserted + greatest(coalesce(p_inserted, 0), 0),
    rows_rejected = s.rows_rejected + greatest(coalesce(p_rejected, 0), 0),
    consecutive_failures = case when p_error is null then 0 else s.consecutive_failures + 1 end,
    last_error = left(p_error, 500),
    last_success_at = case when p_error is null then now() else s.last_success_at end,
    updated_at = now()
  where s.source_table = p_source;
end $$;

-- After fixing a normalizer: forget this source's rejections and cursor so
-- the next run reads its backfill window again (stored events are skipped).
create or replace function public.canonical_sync_replay(p_source text)
returns void language plpgsql security invoker as $$
begin
  perform public.canonical_sync_clock(p_source);
  delete from public.canonical_event_rejections where source_table = p_source;
  update public.canonical_sync_state set cursor_ts = null, cursor_id = null, updated_at = now()
   where source_table = p_source;
end $$;

-- Reconciliation: for rows received since p_since, how many are stored,
-- rejected, or still missing (the queue depth), per source.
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
    'phishing_url_events', 'screenshot_events', 'network_events', 'user_activity_events']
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
revoke all on function public.canonical_sync_cursor(text) from public, anon, authenticated;
revoke all on function public.canonical_source_batch(text, timestamptz, uuid, integer) from public, anon, authenticated;
revoke all on function public.canonical_sync_advance(text, timestamptz, uuid, integer, integer, integer, text) from public, anon, authenticated;
revoke all on function public.canonical_sync_replay(text) from public, anon, authenticated;
revoke all on function public.canonical_sync_status(timestamptz) from public, anon, authenticated;
grant execute on function public.canonical_sync_clock(text) to service_role;
grant execute on function public.canonical_sync_cursor(text) to service_role;
grant execute on function public.canonical_source_batch(text, timestamptz, uuid, integer) to service_role;
grant execute on function public.canonical_sync_advance(text, timestamptz, uuid, integer, integer, integer, text) to service_role;
grant execute on function public.canonical_sync_replay(text) to service_role;
grant execute on function public.canonical_sync_status(timestamptz) to service_role;

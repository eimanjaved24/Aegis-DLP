-- Endpoint DLP - UEBA-Lite Round 3: specialized behavioural baselines
--
-- Extends the Round 2 baseline engine (0037); nothing is replaced. Four new
-- baseline modules are computed in the same pass as the core baseline and
-- stored in the same ueba_baseline_stats table, so the statistical/anomaly
-- engine reads one contract:
--
--   activity_type            module                    metrics (per-day counts)
--   clipboard_activity       clipboard_frequency       total, event:<type>, block:<hh-hh>
--   customer_profile_access  customer_profile_access   total, outcome:<x>, distinct_profiles, block:*
--   after_hours_activity     after_hours               total, non_workday, outside_hours, daily_share
--   daily_activity           daily_activity            total, category:<cat>, block:<hh-hh>
--
-- Like Round 2 this DESCRIBES history only: no z-scores, anomaly detection,
-- risk scores or alerts.
--
-- THE CENTRAL DESIGN POINT: a missing day is not a zero day.
--   Round 2 zero-fills every local day from the user's first event. That is
--   right for "how active is this user overall", but it cannot tell "the user
--   did nothing" from "nothing was being recorded". The specialized modules
--   only count a day when there is EVIDENCE it was observed:
--     * the day has at least one relevant event, or
--     * agent liveness evidence covers the day (ueba_endpoint_liveness: the
--       agent heartbeated in >= N distinct hours that local day on a device
--       the user was seen on), and for clipboard, the clipboard policy was
--       effective during those hours, or
--     * customer profile: the upstream feed demonstrably delivered events for
--       SOME user that day (the feed was alive).
--   Days with none of these are GAPS: excluded from mean/stddev, counted in
--   gap_days, and reported. Liveness evidence accumulates from the moment this
--   migration is deployed; earlier quiet days stay gaps (never invented zeros).
--
-- Privacy: counts and metadata only. No clipboard content, no customer
-- profile data. Profile identifiers are only ever stored as a keyed hash
-- (see lib/ueba/customerProfile.js) and the baseline keeps only distinct
-- counts and an access-frequency histogram, never the identifiers.

-- ---------------------------------------------------------------------
-- ueba_events: allow the customer-profile feed as a source, and index the
-- "is the profile feed alive on day X" lookup.
-- ---------------------------------------------------------------------
alter table public.ueba_events drop constraint if exists ueba_events_source_check;
alter table public.ueba_events add constraint ueba_events_source_check check (source in (
  'file_events', 'print_events', 'browser_upload_events', 'pii_scan_events',
  'phishing_url_events', 'clipboard_events', 'screen_text_events',
  'customer_profile_events'
));

create index if not exists ueba_events_profile_feed_idx
  on public.ueba_events (occurred_at)
  where activity_category = 'customer_profile_access';

-- ---------------------------------------------------------------------
-- ueba_baseline_stats: new activity types; max_daily may be fractional
-- (daily_share is a 0..1 fraction).
-- ---------------------------------------------------------------------
alter table public.ueba_baseline_stats drop constraint if exists ueba_baseline_stats_activity_type_check;
alter table public.ueba_baseline_stats add constraint ueba_baseline_stats_activity_type_check check (activity_type in (
  'overall_activity', 'application_usage', 'file_access',
  'clipboard_activity', 'customer_profile_access', 'after_hours_activity', 'daily_activity'
));
alter table public.ueba_baseline_stats alter column max_daily type numeric;

-- ---------------------------------------------------------------------
-- ueba_endpoint_liveness: evidence the agent was running.
-- One row per endpoint per UTC hour, written from the heartbeat route.
-- endpoint_health / endpoints.last_seen_at only keep the LATEST heartbeat,
-- so without this ledger past monitoring coverage cannot be proven.
--   clipboard_monitored  true only if the clipboard policy was effective for
--                        the endpoint at every heartbeat the ledger recorded
--                        for that hour (the first of each hour per manager
--                        process; see lib/ueba/liveness.js).
-- ---------------------------------------------------------------------
create table if not exists public.ueba_endpoint_liveness (
  endpoint_id         uuid not null references public.endpoints (id) on delete cascade,
  hour_start          timestamptz not null,
  clipboard_monitored boolean not null default false,
  primary key (endpoint_id, hour_start)
);
create index if not exists ueba_endpoint_liveness_hour_idx on public.ueba_endpoint_liveness (hour_start);

-- ---------------------------------------------------------------------
-- ueba_working_hours: configurable working schedule (no universal default).
--   scope 'org'       one organisation-wide schedule
--   scope 'user'      per user (user_id = canonical lower-cased account)
--   scope 'endpoint'  per device
-- Resolution per event: user > endpoint (the device the event came from) >
-- org > none ("unconfigured"). workdays are ISO weekdays (1=Mon..7=Sun) in
-- the schedule's own IANA time zone. start_time is inclusive, end_time
-- exclusive; end_time < start_time means an overnight shift (22:00-06:00).
-- ---------------------------------------------------------------------
create table if not exists public.ueba_working_hours (
  id          uuid primary key default gen_random_uuid(),
  scope       text not null check (scope in ('org', 'user', 'endpoint')),
  user_id     text check (user_id is null or char_length(user_id) between 1 and 256),
  endpoint_id uuid references public.endpoints (id) on delete cascade,
  tz          text not null check (char_length(tz) between 1 and 64),
  workdays    smallint[] not null check (
    cardinality(workdays) between 1 and 7 and workdays <@ array[1, 2, 3, 4, 5, 6, 7]::smallint[]
  ),
  start_time  time not null,
  end_time    time not null,
  updated_at  timestamptz not null default now(),
  constraint ueba_working_hours_scope_shape check (
    (scope = 'org' and user_id is null and endpoint_id is null)
    or (scope = 'user' and user_id is not null and endpoint_id is null)
    or (scope = 'endpoint' and endpoint_id is not null and user_id is null)
  ),
  constraint ueba_working_hours_times check (start_time <> end_time)
);
create unique index if not exists ueba_working_hours_org_uq on public.ueba_working_hours (scope) where scope = 'org';
create unique index if not exists ueba_working_hours_user_uq on public.ueba_working_hours (user_id) where scope = 'user';
create unique index if not exists ueba_working_hours_endpoint_uq on public.ueba_working_hours (endpoint_id) where scope = 'endpoint';

-- ---------------------------------------------------------------------
-- ueba_baseline_modules: per-module status of a baseline, so consumers can
-- tell "no source" / "unconfigured" / "insufficient" / "ready".
-- ---------------------------------------------------------------------
create table if not exists public.ueba_baseline_modules (
  baseline_id      uuid not null,
  user_id          text not null,
  module           text not null check (module in ('clipboard_frequency', 'customer_profile_access', 'after_hours', 'daily_activity')),
  activity_type    text not null check (char_length(activity_type) between 1 and 64),
  status           text not null check (status in ('ready', 'insufficient_data', 'unavailable', 'unconfigured')),
  status_reason    text check (status_reason is null or char_length(status_reason) <= 200),
  -- verified: every day in the span is observed; partial: some gap days;
  -- none: no evidence at all; no_source: upstream feed absent;
  -- unconfigured: needs configuration (working hours).
  telemetry_status text not null check (telemetry_status in ('verified', 'partial', 'none', 'no_source', 'unconfigured')),
  observed_days    integer not null default 0 check (observed_days >= 0),
  active_days      integer not null default 0 check (active_days >= 0),
  gap_days         integer not null default 0 check (gap_days >= 0),
  event_count      integer not null default 0 check (event_count >= 0),
  details          jsonb not null default '{}'::jsonb check (octet_length(details::text) <= 2048),
  primary key (baseline_id, module),
  constraint ueba_baseline_modules_baseline_fk
    foreign key (baseline_id, user_id)
    references public.ueba_user_baselines (baseline_id, user_id) on delete cascade
);

-- audit_logs: working-hours changes are admin actions worth recording.
alter table public.audit_logs drop constraint if exists audit_logs_action_check;
alter table public.audit_logs add constraint audit_logs_action_check check (action in (
  'endpoint.rename', 'endpoint.remove', 'group.create', 'group.rename', 'group.remove',
  'policy.create', 'policy.update', 'policy.delete', 'user.role_change',
  'enrollment_code.generate', 'incident.update', 'alert.acknowledge',
  'ueba.working_hours_set', 'ueba.working_hours_delete'
));

-- RLS: same posture as the other UEBA tables.
alter table public.ueba_endpoint_liveness enable row level security;
alter table public.ueba_working_hours enable row level security;
alter table public.ueba_baseline_modules enable row level security;

drop policy if exists "admin/auditor/super_admin can read ueba_working_hours" on public.ueba_working_hours;
create policy "admin/auditor/super_admin can read ueba_working_hours"
  on public.ueba_working_hours for select to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());

drop policy if exists "admin/auditor/super_admin can read ueba_baseline_modules" on public.ueba_baseline_modules;
create policy "admin/auditor/super_admin can read ueba_baseline_modules"
  on public.ueba_baseline_modules for select to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());

-- Liveness is operational data read only by the service role.
revoke all privileges on table public.ueba_endpoint_liveness from anon, authenticated, public;
revoke all privileges on table public.ueba_working_hours from anon, public;
revoke all privileges on table public.ueba_baseline_modules from anon, public;
revoke insert, update, delete, truncate on table public.ueba_working_hours from authenticated;
revoke insert, update, delete, truncate on table public.ueba_baseline_modules from authenticated;

-- ---------------------------------------------------------------------
-- Liveness ledger functions
-- ---------------------------------------------------------------------
create or replace function public.ueba_liveness_record(p_endpoint_id uuid, p_at timestamptz, p_clipboard boolean)
returns void
language sql
security invoker
as $$
  insert into public.ueba_endpoint_liveness (endpoint_id, hour_start, clipboard_monitored)
  values (p_endpoint_id, date_trunc('hour', p_at at time zone 'UTC') at time zone 'UTC', coalesce(p_clipboard, false))
  on conflict (endpoint_id, hour_start) do update
    set clipboard_monitored = public.ueba_endpoint_liveness.clipboard_monitored and excluded.clipboard_monitored;
$$;

create or replace function public.ueba_liveness_prune(p_before timestamptz)
returns integer
language plpgsql
security invoker
as $$
declare v_n integer;
begin
  delete from public.ueba_endpoint_liveness where hour_start < p_before;
  get diagnostics v_n = row_count;
  return v_n;
end;
$$;

-- ---------------------------------------------------------------------
-- Working-hours functions. p_subject: user id (scope user), endpoint uuid as
-- text (scope endpoint), ignored for org.
-- ---------------------------------------------------------------------
create or replace function public.ueba_working_hours_set(
  p_scope text, p_subject text, p_tz text, p_workdays jsonb, p_start time, p_end time
)
returns jsonb
language plpgsql
security invoker
as $$
declare
  v_row public.ueba_working_hours%rowtype;
  v_wd  smallint[];
begin
  if p_scope not in ('org', 'user', 'endpoint') then
    raise exception 'unknown scope' using errcode = '22023';
  end if;
  if not exists (select 1 from pg_timezone_names where name = p_tz) then
    raise exception 'unknown time zone' using errcode = '22023';
  end if;
  -- p_workdays is a JSON array of ISO weekdays (jsonb so every client sends it the same way).
  if p_workdays is null or jsonb_typeof(p_workdays) <> 'array' or jsonb_array_length(p_workdays) < 1
     or jsonb_array_length(p_workdays) > 14
     or exists (select 1 from jsonb_array_elements(p_workdays) w
                where jsonb_typeof(w) <> 'number' or (w #>> '{}') !~ '^[1-7]$') then
    raise exception 'workdays must be ISO weekdays 1-7' using errcode = '22023';
  end if;
  if p_start is null or p_end is null or p_start = p_end then
    raise exception 'start and end times must differ' using errcode = '22023';
  end if;
  select array_agg(distinct (w #>> '{}')::smallint order by (w #>> '{}')::smallint) into v_wd from jsonb_array_elements(p_workdays) w;

  if p_scope = 'org' then
    update public.ueba_working_hours set tz = p_tz, workdays = v_wd, start_time = p_start, end_time = p_end, updated_at = now()
      where scope = 'org' returning * into v_row;
    if not found then
      insert into public.ueba_working_hours (scope, tz, workdays, start_time, end_time)
        values ('org', p_tz, v_wd, p_start, p_end) returning * into v_row;
    end if;
  elsif p_scope = 'user' then
    if p_subject is null or p_subject = '' then raise exception 'user is required' using errcode = '22023'; end if;
    update public.ueba_working_hours set tz = p_tz, workdays = v_wd, start_time = p_start, end_time = p_end, updated_at = now()
      where scope = 'user' and user_id = p_subject returning * into v_row;
    if not found then
      insert into public.ueba_working_hours (scope, user_id, tz, workdays, start_time, end_time)
        values ('user', p_subject, p_tz, v_wd, p_start, p_end) returning * into v_row;
    end if;
  else
    if not exists (select 1 from public.endpoints where id = p_subject::uuid) then
      raise exception 'endpoint not found' using errcode = 'P0002';
    end if;
    update public.ueba_working_hours set tz = p_tz, workdays = v_wd, start_time = p_start, end_time = p_end, updated_at = now()
      where scope = 'endpoint' and endpoint_id = p_subject::uuid returning * into v_row;
    if not found then
      insert into public.ueba_working_hours (scope, endpoint_id, tz, workdays, start_time, end_time)
        values ('endpoint', p_subject::uuid, p_tz, v_wd, p_start, p_end) returning * into v_row;
    end if;
  end if;

  return jsonb_build_object('scope', v_row.scope, 'tz', v_row.tz, 'workdays', to_jsonb(v_row.workdays),
    'start', to_char(v_row.start_time, 'HH24:MI'), 'end', to_char(v_row.end_time, 'HH24:MI'), 'updated_at', v_row.updated_at);
end;
$$;

create or replace function public.ueba_working_hours_get(p_scope text, p_subject text)
returns jsonb
language sql
stable
security invoker
as $$
  select jsonb_build_object('scope', w.scope, 'tz', w.tz, 'workdays', to_jsonb(w.workdays),
    'start', to_char(w.start_time, 'HH24:MI'), 'end', to_char(w.end_time, 'HH24:MI'), 'updated_at', w.updated_at)
  from public.ueba_working_hours w
  where w.scope = p_scope
    and (   (p_scope = 'org')
         or (p_scope = 'user' and w.user_id = p_subject)
         or (p_scope = 'endpoint' and w.endpoint_id::text = p_subject))
  limit 1;
$$;

create or replace function public.ueba_working_hours_delete(p_scope text, p_subject text)
returns boolean
language plpgsql
security invoker
as $$
declare v_n integer;
begin
  delete from public.ueba_working_hours w
  where w.scope = p_scope
    and (   (p_scope = 'org')
         or (p_scope = 'user' and w.user_id = p_subject)
         or (p_scope = 'endpoint' and w.endpoint_id::text = p_subject));
  get diagnostics v_n = row_count;
  return v_n > 0;
end;
$$;

-- ---------------------------------------------------------------------
-- ueba_specialized_aggregate: facts + statistics for the four modules of one
-- user over the same window as ueba_baseline_aggregate (same day arithmetic).
-- Read-only; returns { stats: [...], modules: [...] }. Sufficiency decisions
-- are made by the application rules, as in Round 2.
-- ---------------------------------------------------------------------
create or replace function public.ueba_specialized_aggregate(
  p_user_id        text,
  p_to             timestamptz,
  p_window_days    integer default 30,
  p_tz             text default 'UTC',
  p_min_live_hours integer default 4
)
returns jsonb
language plpgsql
stable
security invoker
as $$
declare
  v_bad       text[] := array['timestamp_missing', 'timestamp_future', 'timestamp_implausible'];
  v_end_day   date;
  v_start_day date;
  v_start_ts  timestamptz;
  v_end_ts    timestamptz;
  v_grid      jsonb;
  v_out       jsonb;
begin
  if p_user_id is null or p_user_id = '' then
    raise exception 'user is required' using errcode = '22023';
  end if;
  if p_to is null then
    raise exception 'to is required' using errcode = '22023';
  end if;
  if p_window_days is null or p_window_days < 7 or p_window_days > 90 then
    raise exception 'window_days must be between 7 and 90' using errcode = '22023';
  end if;
  if p_min_live_hours is null or p_min_live_hours < 1 or p_min_live_hours > 24 then
    raise exception 'min_live_hours must be between 1 and 24' using errcode = '22023';
  end if;
  if not exists (select 1 from pg_timezone_names where name = p_tz) then
    raise exception 'unknown time zone' using errcode = '22023';
  end if;

  v_end_day   := (p_to at time zone p_tz)::date;
  v_start_day := v_end_day - p_window_days;
  v_start_ts  := v_start_day::timestamp at time zone p_tz;
  v_end_ts    := v_end_day::timestamp at time zone p_tz;

  -- Day grid: every local day from the first evidence of this user to the
  -- window end, with the evidence flags each module uses to decide whether
  -- the day was observed.
  with ev as (
    select (e.occurred_at at time zone p_tz)::date as d, e.device_id, e.activity_category as cat
    from public.ueba_events e
    where e.user_id = p_user_id and e.occurred_at >= v_start_ts and e.occurred_at < v_end_ts
      and not (e.quality_flags && v_bad)
  ),
  evd as (
    select d, bool_or(cat = 'clipboard_activity') as clip, bool_or(cat = 'customer_profile_access') as prof
    from ev group by d
  ),
  devs as (select distinct device_id from ev where device_id is not null),
  lv as (
    select (l.hour_start at time zone p_tz)::date as d,
           count(*) as hrs,
           count(*) filter (where l.clipboard_monitored) as chrs
    from public.ueba_endpoint_liveness l
    where l.endpoint_id in (select device_id from devs)
      and l.hour_start >= v_start_ts and l.hour_start < v_end_ts
    group by 1
  ),
  lvq as (select d, (hrs >= p_min_live_hours) as live, (chrs >= p_min_live_hours) as clip_live from lv),
  feed as (
    select distinct (e.occurred_at at time zone p_tz)::date as d
    from public.ueba_events e
    where e.activity_category = 'customer_profile_access'
      and e.occurred_at >= v_start_ts and e.occurred_at < v_end_ts
      and not (e.quality_flags && v_bad)
  ),
  first_day as (
    select min(d) as d from (select d from evd union all select d from lvq where live or clip_live) x
  ),
  days as (
    select gs::date as d
    from first_day f, generate_series(f.d::timestamp, (v_end_day - 1)::timestamp, interval '1 day') gs
    where f.d is not null
  )
  select coalesce(jsonb_agg(jsonb_build_object(
           'd', days.d,
           'any_events', evd.d is not null,
           'clip_events', coalesce(evd.clip, false),
           'profile_events', coalesce(evd.prof, false),
           'live', coalesce(lvq.live, false),
           'clip_live', coalesce(lvq.clip_live, false),
           'feed_alive', feed.d is not null
         ) order by days.d), '[]'::jsonb)
  into v_grid
  from days
  left join evd on evd.d = days.d
  left join lvq on lvq.d = days.d
  left join feed on feed.d = days.d;

  with g as (
    select * from jsonb_to_recordset(v_grid) as x(
      d date, any_events boolean, clip_events boolean, profile_events boolean,
      live boolean, clip_live boolean, feed_alive boolean)
  ),
  -- Observed days per module (see the header comment).
  obsd as (
    select 'daily_activity'::text as atype, d from g where any_events or live
    union all select 'after_hours_activity', d from g where any_events or live
    union all select 'clipboard_activity', d from g where clip_events or clip_live
    union all select 'customer_profile_access', d from g where profile_events or feed_alive
  ),
  ev as materialized (
    select (e.occurred_at at time zone p_tz)::date as d,
           extract(hour from e.occurred_at at time zone p_tz)::int as h,
           e.activity_category as cat, e.event_type as et, e.success, e.customer_profile_id as pid,
           e.device_id, e.occurred_at
    from public.ueba_events e
    where e.user_id = p_user_id and e.occurred_at >= v_start_ts and e.occurred_at < v_end_ts
      and not (e.quality_flags && v_bad)
  ),
  blk as (
    select ev.*, case when h < 6 then '00-06' when h < 12 then '06-12' when h < 18 then '12-18' else '18-24' end as b
    from ev
  ),
  -- Working-hours schedule per event: user > endpoint > org.
  wu as (select * from public.ueba_working_hours where scope = 'user' and user_id = p_user_id limit 1),
  wo as (select * from public.ueba_working_hours where scope = 'org' limit 1),
  sch as (
    select ev.d, ev.occurred_at,
           coalesce(wu.id, wd.id, wo.id) as sid,
           coalesce(wu.tz, wd.tz, wo.tz) as stz,
           coalesce(wu.workdays, wd.workdays, wo.workdays) as wdays,
           coalesce(wu.start_time, wd.start_time, wo.start_time) as wst,
           coalesce(wu.end_time, wd.end_time, wo.end_time) as wet,
           case when wu.id is not null then 'user' when wd.id is not null then 'endpoint' when wo.id is not null then 'org' end as src
    from ev
    left join wu on true
    left join public.ueba_working_hours wd on wd.scope = 'endpoint' and wd.endpoint_id = ev.device_id
    left join wo on true
  ),
  loc as (select sch.*, (sch.occurred_at at time zone sch.stz) as lt from sch where sid is not null),
  cls as (
    select d, src, stz,
           (extract(isodow from lt)::int = any(wdays)) as is_wd,
           case when wst < wet
                then ((extract(isodow from lt)::int = any(wdays)) and lt::time >= wst and lt::time < wet)
                else (((extract(isodow from lt)::int = any(wdays)) and lt::time >= wst)
                      or ((extract(isodow from (lt - interval '1 day'))::int = any(wdays)) and lt::time < wet))
           end as in_win
    from loc
  ),
  ahd as (
    select d, count(*) as sched_n,
           count(*) filter (where not in_win) as ah_n,
           count(*) filter (where not in_win and not is_wd) as nwd_n,
           count(*) filter (where not in_win and is_wd) as oh_n
    from cls group by d
  ),
  raw as (
    select 'daily_activity'::text as atype, 'total'::text as k, d, count(*) as n from blk group by d
    union all select 'daily_activity', 'category:' || cat, d, count(*) from blk group by 2, 3
    union all select 'daily_activity', 'block:' || b, d, count(*) from blk group by 2, 3
    union all select 'clipboard_activity', 'total', d, count(*) from blk where cat = 'clipboard_activity' group by d
    union all select 'clipboard_activity', 'event:' || split_part(et, '.', 2), d, count(*) from blk where cat = 'clipboard_activity' group by 2, 3
    union all select 'clipboard_activity', 'block:' || b, d, count(*) from blk where cat = 'clipboard_activity' group by 2, 3
    union all select 'customer_profile_access', 'total', d, count(*) from blk where cat = 'customer_profile_access' group by d
    union all select 'customer_profile_access',
                     'outcome:' || case when success is true then 'success' when success is false then 'failed' else 'unknown' end,
                     d, count(*)
              from blk where cat = 'customer_profile_access' group by 2, 3
    union all select 'customer_profile_access', 'distinct_profiles', d, count(distinct pid)
              from blk where cat = 'customer_profile_access' and pid is not null group by d
    union all select 'customer_profile_access', 'block:' || b, d, count(*) from blk where cat = 'customer_profile_access' group by 2, 3
    union all select 'after_hours_activity', 'total', d, ah_n from ahd
    union all select 'after_hours_activity', 'non_workday', d, nwd_n from ahd
    union all select 'after_hours_activity', 'outside_hours', d, oh_n from ahd
  ),
  summed as (select atype, k, d, sum(n) as n from raw group by 1, 2, 3),
  keys as (
    select distinct atype, k from summed
    union select * from (values
      ('daily_activity', 'total'), ('clipboard_activity', 'total'),
      ('customer_profile_access', 'total'), ('after_hours_activity', 'total')) s(atype, k)
  ),
  grid as (
    select kk.atype, kk.k, o.d, coalesce(s.n, 0) as n
    from keys kk
    join obsd o on o.atype = kk.atype
    left join summed s on s.atype = kk.atype and s.k = kk.k and s.d = o.d
  ),
  agg as (
    select atype, k,
           sum(n)::bigint as total,
           count(*)::bigint as span,
           (count(*) filter (where n > 0))::bigint as active_days,
           avg(n)::numeric as mean,
           stddev_samp(n)::numeric as sd,
           max(n)::numeric as mx,
           (percentile_cont(0.95) within group (order by n))::numeric as p95
    from grid group by atype, k
  ),
  shaped as (
    select agg.*,
           case when k ~ '^(category|event|outcome|block):'
                then total::numeric / nullif(sum(total) over (partition by atype, split_part(k, ':', 1)), 0)
           end as share
    from agg
  ),
  -- Mean daily fraction of scheduled events that fall outside working hours,
  -- over observed days that had scheduled events.
  shr as (
    select (sum(ah_n))::bigint as total, count(*)::bigint as span,
           (count(*) filter (where ah_n > 0))::bigint as active_days,
           avg(ah_n::numeric / sched_n) as mean, stddev_samp(ah_n::numeric / sched_n) as sd,
           max(ah_n::numeric / sched_n) as mx,
           (percentile_cont(0.95) within group (order by (ah_n::numeric / sched_n)::double precision))::numeric as p95
    from ahd join obsd o on o.atype = 'after_hours_activity' and o.d = ahd.d
    where sched_n > 0
  ),
  stats_json as (
    select coalesce(jsonb_agg(jsonb_build_object(
             'activity_type', atype, 'metric_key', k,
             'baseline_mean', round(mean, 6), 'baseline_stddev', round(sd, 6),
             'sample_count', span, 'event_count', total, 'active_days', active_days,
             'max_daily', round(mx, 6), 'p95_daily', round(p95, 6), 'share', round(share, 6)
           ) order by atype, k), '[]'::jsonb) as j
    from (
      select atype, k, mean, sd, span, total, active_days, mx, p95, share from shaped
      union all
      select 'after_hours_activity', 'daily_share', mean, sd, span, total, active_days, mx, p95, null::numeric
      from shr where span > 0
    ) u
  ),
  -- Module facts.
  mev as (
    select 'daily_activity'::text as atype, d, h from ev
    union all select 'clipboard_activity', d, h from ev where cat = 'clipboard_activity'
    union all select 'customer_profile_access', d, h from ev where cat = 'customer_profile_access'
  ),
  obs_n as (select atype, count(*) as n from obsd group by atype),
  me as (select atype, count(*) as ev_n, count(distinct d) as act from mev group by atype),
  hr as (
    select m.atype, m.h, count(*) as n
    from mev m join obsd o on o.atype = m.atype and o.d = m.d
    group by 1, 2
  ),
  hourly as (
    select a.atype,
           to_jsonb(array_agg(round(coalesce(hr.n, 0)::numeric / greatest(coalesce(ob.n, 0), 1), 4) order by hh)) as j
    from (values ('daily_activity'), ('clipboard_activity'), ('customer_profile_access')) a(atype)
    cross join generate_series(0, 23) hh
    left join hr on hr.atype = a.atype and hr.h = hh
    left join obs_n ob on ob.atype = a.atype
    group by a.atype
  ),
  profile_x as (
    select
      (select count(*) from ev where cat = 'customer_profile_access' and pid is null) as no_pid,
      (select count(distinct pid) from ev where cat = 'customer_profile_access') as distinct_pids,
      (select count(*) from ev where cat = 'customer_profile_access' and success is false) as failed,
      (select count(*) from ev where cat = 'customer_profile_access' and success is true) as succeeded,
      (select count(*) filter (where c = 1) from (select pid, count(*) c from ev where cat = 'customer_profile_access' and pid is not null group by pid) p) as h1,
      (select count(*) filter (where c between 2 and 5) from (select pid, count(*) c from ev where cat = 'customer_profile_access' and pid is not null group by pid) p) as h2_5,
      (select count(*) filter (where c >= 6) from (select pid, count(*) c from ev where cat = 'customer_profile_access' and pid is not null group by pid) p) as h6,
      exists (select 1 from public.ueba_events e
              where e.activity_category = 'customer_profile_access'
                and e.occurred_at >= v_start_ts and e.occurred_at < v_end_ts) as feed_present
  ),
  after_x as (
    select
      (select count(*) from cls) as scheduled,
      (select count(*) from ev) - (select count(*) from cls) as unscheduled,
      (select count(*) from cls where not in_win) as ah_events,
      (select count(*) from cls where not in_win and not is_wd) as nwd_events,
      (select count(distinct d) from cls where not in_win) as ah_days,
      (select count(*) from cls where src = 'user') as src_user,
      (select count(*) from cls where src = 'endpoint') as src_endpoint,
      (select count(*) from cls where src = 'org') as src_org,
      (select count(distinct stz) from cls) as tz_count
  ),
  g_n as (
    select count(*) as span,
           count(*) filter (where clip_live) as clip_live_days,
           count(*) filter (where live) as live_days
    from g
  ),
  mods as (
    select jsonb_agg(m order by (m->>'module')) as j from (
      select jsonb_build_object(
        'module', 'daily_activity', 'activity_type', 'daily_activity',
        'observed_days', coalesce((select n from obs_n where atype = 'daily_activity'), 0),
        'active_days', coalesce((select act from me where atype = 'daily_activity'), 0),
        'gap_days', (select span from g_n) - coalesce((select n from obs_n where atype = 'daily_activity'), 0),
        'event_count', coalesce((select ev_n from me where atype = 'daily_activity'), 0),
        'extra', jsonb_build_object('hourly_mean', (select j from hourly where atype = 'daily_activity'),
                                    'liveness_days', (select live_days from g_n))
      ) as m
      union all
      select jsonb_build_object(
        'module', 'clipboard_frequency', 'activity_type', 'clipboard_activity',
        'observed_days', coalesce((select n from obs_n where atype = 'clipboard_activity'), 0),
        'active_days', coalesce((select act from me where atype = 'clipboard_activity'), 0),
        'gap_days', (select span from g_n) - coalesce((select n from obs_n where atype = 'clipboard_activity'), 0),
        'event_count', coalesce((select ev_n from me where atype = 'clipboard_activity'), 0),
        'extra', jsonb_build_object('hourly_mean', (select j from hourly where atype = 'clipboard_activity'),
                                    'monitored_days', (select clip_live_days from g_n))
      )
      union all
      select jsonb_build_object(
        'module', 'customer_profile_access', 'activity_type', 'customer_profile_access',
        'observed_days', coalesce((select n from obs_n where atype = 'customer_profile_access'), 0),
        'active_days', coalesce((select act from me where atype = 'customer_profile_access'), 0),
        'gap_days', (select span from g_n) - coalesce((select n from obs_n where atype = 'customer_profile_access'), 0),
        'event_count', coalesce((select ev_n from me where atype = 'customer_profile_access'), 0),
        'extra', jsonb_build_object('hourly_mean', (select j from hourly where atype = 'customer_profile_access'),
                                    'feed_present', px.feed_present, 'events_without_profile_id', px.no_pid,
                                    'distinct_profiles', px.distinct_pids, 'failed_events', px.failed,
                                    'successful_events', px.succeeded,
                                    'profile_access_histogram', jsonb_build_object('once', px.h1, 'two_to_five', px.h2_5, 'six_plus', px.h6))
      ) from profile_x px
      union all
      select jsonb_build_object(
        'module', 'after_hours', 'activity_type', 'after_hours_activity',
        'observed_days', coalesce((select n from obs_n where atype = 'after_hours_activity'), 0),
        'active_days', ax.ah_days,
        'gap_days', (select span from g_n) - coalesce((select n from obs_n where atype = 'after_hours_activity'), 0),
        'event_count', ax.ah_events,
        'extra', jsonb_build_object('scheduled_events', ax.scheduled, 'unscheduled_events', ax.unscheduled,
                                    'non_workday_events', ax.nwd_events,
                                    'schedule_sources', jsonb_build_object('user', ax.src_user, 'endpoint', ax.src_endpoint, 'org', ax.src_org),
                                    'schedule_time_zones', ax.tz_count)
      ) from after_x ax
    ) q
  )
  select jsonb_build_object('stats', (select j from stats_json), 'modules', (select j from mods))
  into v_out;

  return coalesce(v_out, jsonb_build_object('stats', '[]'::jsonb, 'modules', '[]'::jsonb));
end;
$$;

-- ---------------------------------------------------------------------
-- ueba_baseline_store: now also persists module rows. Same atomic contract
-- as 0037; statistics are written exactly as passed (the application decides
-- which rows a ready core baseline / ready module is entitled to), and old
-- statistics and modules are always replaced.
-- ---------------------------------------------------------------------
drop function if exists public.ueba_baseline_store(text, text, text, text, integer, text, timestamptz, timestamptz, timestamptz, timestamptz, integer, integer, integer, integer, jsonb, integer, timestamptz, timestamptz, jsonb);

create or replace function public.ueba_baseline_store(
  p_mode                 text,
  p_user_id              text,
  p_status               text,
  p_status_reason        text,
  p_window_days          integer,
  p_tz                   text,
  p_observation_start    timestamptz,
  p_observation_end      timestamptz,
  p_first_event_at       timestamptz,
  p_last_event_at        timestamptz,
  p_sample_count         integer,
  p_active_days          integer,
  p_observed_days        integer,
  p_excluded_event_count integer,
  p_thresholds           jsonb,
  p_rules_version        integer,
  p_next_refresh_at      timestamptz,
  p_calculated_at        timestamptz,
  p_stats                jsonb default '[]'::jsonb,
  p_modules              jsonb default '[]'::jsonb
)
returns jsonb
language plpgsql
security invoker
as $$
declare
  v_id       uuid;
  v_revision integer;
  v_created  boolean := false;
begin
  if p_mode not in ('create', 'update', 'upsert') then
    raise exception 'unknown mode' using errcode = '22023';
  end if;
  if jsonb_typeof(coalesce(p_stats, '[]'::jsonb)) <> 'array' or jsonb_typeof(coalesce(p_modules, '[]'::jsonb)) <> 'array' then
    raise exception 'p_stats and p_modules must be json arrays' using errcode = '22023';
  end if;
  if jsonb_array_length(coalesce(p_stats, '[]'::jsonb)) > 600 then
    raise exception 'too many statistics rows' using errcode = '22023';
  end if;
  if jsonb_array_length(coalesce(p_modules, '[]'::jsonb)) > 8 then
    raise exception 'too many module rows' using errcode = '22023';
  end if;

  if p_mode = 'create' then
    insert into public.ueba_user_baselines (
      user_id, status, status_reason, window_days, tz, observation_start, observation_end,
      first_event_at, last_event_at, calculated_at, next_refresh_at, sample_count, active_days,
      observed_days, excluded_event_count, thresholds, rules_version
    ) values (
      p_user_id, p_status, p_status_reason, p_window_days, p_tz, p_observation_start, p_observation_end,
      p_first_event_at, p_last_event_at, p_calculated_at, p_next_refresh_at, p_sample_count, p_active_days,
      p_observed_days, p_excluded_event_count, coalesce(p_thresholds, '{}'::jsonb), p_rules_version
    ) returning baseline_id, revision into v_id, v_revision;
    v_created := true;
  else
    update public.ueba_user_baselines set
      status = p_status, status_reason = p_status_reason, window_days = p_window_days, tz = p_tz,
      observation_start = p_observation_start, observation_end = p_observation_end,
      first_event_at = p_first_event_at, last_event_at = p_last_event_at,
      calculated_at = p_calculated_at, next_refresh_at = p_next_refresh_at, sample_count = p_sample_count,
      active_days = p_active_days, observed_days = p_observed_days,
      excluded_event_count = p_excluded_event_count, thresholds = coalesce(p_thresholds, '{}'::jsonb),
      rules_version = p_rules_version, revision = revision + 1
    where user_id = p_user_id
    returning baseline_id, revision into v_id, v_revision;

    if v_id is null then
      if p_mode = 'update' then
        raise exception 'no baseline for user' using errcode = 'P0002';
      end if;
      insert into public.ueba_user_baselines (
        user_id, status, status_reason, window_days, tz, observation_start, observation_end,
        first_event_at, last_event_at, calculated_at, next_refresh_at, sample_count, active_days,
        observed_days, excluded_event_count, thresholds, rules_version
      ) values (
        p_user_id, p_status, p_status_reason, p_window_days, p_tz, p_observation_start, p_observation_end,
        p_first_event_at, p_last_event_at, p_calculated_at, p_next_refresh_at, p_sample_count, p_active_days,
        p_observed_days, p_excluded_event_count, coalesce(p_thresholds, '{}'::jsonb), p_rules_version
      ) returning baseline_id, revision into v_id, v_revision;
      v_created := true;
    end if;
  end if;

  delete from public.ueba_baseline_stats where baseline_id = v_id;
  delete from public.ueba_baseline_modules where baseline_id = v_id;

  insert into public.ueba_baseline_stats (
    baseline_id, user_id, activity_type, metric_key, baseline_mean, baseline_stddev,
    sample_count, event_count, active_days, max_daily, p95_daily, share
  )
  select v_id, p_user_id, s.activity_type, s.metric_key, s.baseline_mean, s.baseline_stddev,
         s.sample_count, s.event_count, s.active_days, s.max_daily, s.p95_daily, s.share
  from jsonb_to_recordset(coalesce(p_stats, '[]'::jsonb)) as s(
    activity_type text, metric_key text, baseline_mean numeric, baseline_stddev numeric,
    sample_count integer, event_count integer, active_days integer, max_daily numeric,
    p95_daily numeric, share numeric
  );

  insert into public.ueba_baseline_modules (
    baseline_id, user_id, module, activity_type, status, status_reason, telemetry_status,
    observed_days, active_days, gap_days, event_count, details
  )
  select v_id, p_user_id, m.module, m.activity_type, m.status, m.status_reason, m.telemetry_status,
         m.observed_days, m.active_days, m.gap_days, m.event_count, coalesce(m.details, '{}'::jsonb)
  from jsonb_to_recordset(coalesce(p_modules, '[]'::jsonb)) as m(
    module text, activity_type text, status text, status_reason text, telemetry_status text,
    observed_days integer, active_days integer, gap_days integer, event_count integer, details jsonb
  );

  return jsonb_build_object('baseline_id', v_id, 'revision', v_revision, 'created', v_created);
end;
$$;

-- ---------------------------------------------------------------------
-- ueba_baseline_get: as 0037, plus the module rows.
-- ---------------------------------------------------------------------
create or replace function public.ueba_baseline_get(
  p_user_id       text,
  p_activity_type text default null,
  p_metric_key    text default null
)
returns jsonb
language plpgsql
stable
security invoker
as $$
declare
  v_row public.ueba_user_baselines%rowtype;
begin
  select * into v_row from public.ueba_user_baselines b where b.user_id = p_user_id;
  if not found then
    return null;
  end if;

  return jsonb_build_object(
    'baseline_id', v_row.baseline_id,
    'user_id', v_row.user_id,
    'status', v_row.status,
    'status_reason', v_row.status_reason,
    'window_days', v_row.window_days,
    'tz', v_row.tz,
    'observation_start', v_row.observation_start,
    'observation_end', v_row.observation_end,
    'first_event_at', v_row.first_event_at,
    'last_event_at', v_row.last_event_at,
    'calculated_at', v_row.calculated_at,
    'next_refresh_at', v_row.next_refresh_at,
    'sample_count', v_row.sample_count,
    'active_days', v_row.active_days,
    'observed_days', v_row.observed_days,
    'excluded_event_count', v_row.excluded_event_count,
    'thresholds', v_row.thresholds,
    'rules_version', v_row.rules_version,
    'revision', v_row.revision,
    'stats', coalesce((
      select jsonb_agg(jsonb_build_object(
               'activity_type', s.activity_type,
               'metric_key', s.metric_key,
               'baseline_mean', s.baseline_mean,
               'baseline_stddev', s.baseline_stddev,
               'sample_count', s.sample_count,
               'event_count', s.event_count,
               'active_days', s.active_days,
               'max_daily', s.max_daily,
               'p95_daily', s.p95_daily,
               'share', s.share
             ) order by s.activity_type, s.metric_key)
      from public.ueba_baseline_stats s
      where s.baseline_id = v_row.baseline_id
        and (p_activity_type is null or s.activity_type = p_activity_type)
        and (p_metric_key is null or s.metric_key = p_metric_key)
    ), '[]'::jsonb),
    'modules', coalesce((
      select jsonb_agg(jsonb_build_object(
               'module', m.module,
               'activity_type', m.activity_type,
               'status', m.status,
               'status_reason', m.status_reason,
               'telemetry_status', m.telemetry_status,
               'observed_days', m.observed_days,
               'active_days', m.active_days,
               'gap_days', m.gap_days,
               'event_count', m.event_count,
               'details', m.details
             ) order by m.module)
      from public.ueba_baseline_modules m
      where m.baseline_id = v_row.baseline_id
        and (p_activity_type is null or m.activity_type = p_activity_type)
    ), '[]'::jsonb)
  );
end;
$$;

-- ---------------------------------------------------------------------
-- ueba_baseline_candidates: as 0037, plus baselines built by older rules
-- (rules_version < p_rules_version) are always due, so a rules upgrade
-- rebuilds everything without waiting for each refresh date.
-- ---------------------------------------------------------------------
drop function if exists public.ueba_baseline_candidates(integer, interval, timestamptz);

create or replace function public.ueba_baseline_candidates(
  p_limit         integer default 25,
  p_lookback      interval default interval '1 day',
  p_now           timestamptz default null,
  p_rules_version integer default null
)
returns table (user_id text, reason text, window_days integer, tz text)
language plpgsql
stable
security invoker
as $$
declare
  v_limit integer := least(greatest(coalesce(p_limit, 25), 1), 200);
  v_now   timestamptz := coalesce(p_now, now());
begin
  return query
  with due as (
    select b.user_id, 'due'::text as reason, b.window_days, b.tz, b.next_refresh_at as ord
    from public.ueba_user_baselines b
    where b.next_refresh_at <= v_now
       or (p_rules_version is not null and b.rules_version < p_rules_version)
    order by b.next_refresh_at
    limit v_limit
  ),
  fresh as (
    select e.user_id, 'new'::text as reason, null::integer as window_days, null::text as tz, v_now as ord
    from public.ueba_events e
    where e.user_id is not null
      and e.occurred_at >= v_now - least(p_lookback, interval '7 days')
      and e.occurred_at < v_now + interval '5 minutes'
      and not exists (select 1 from public.ueba_user_baselines b where b.user_id = e.user_id)
    group by e.user_id
    limit v_limit
  )
  select u.user_id, u.reason, u.window_days, u.tz
  from (select * from due union all select * from fresh) u
  order by (u.reason = 'due') desc, u.ord
  limit v_limit;
end;
$$;

-- ---------------------------------------------------------------------
-- ueba_ingest_profile_events: the entry point for the (future) customer
-- profile access feed. Idempotent on (source, source_event_id). Deliberately
-- separate from ueba_ingest_batch, which tracks a sync cursor per Aegis source
-- table; the profile feed is pushed by an upstream module, not read from a
-- table. customer_profile_id must already be a keyed hash (see
-- lib/ueba/customerProfile.js): this function never sees a raw identifier.
-- ---------------------------------------------------------------------
create or replace function public.ueba_ingest_profile_events(p_events jsonb)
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
      source, source_event_id, customer_profile_id, success, metadata, quality_flags, normalizer_version
    )
    select
      e.user_id, e.identity_source, e.device_id, 'customer_profile.access', 'customer_profile_access', e.occurred_at,
      'customer_profile_events', e.source_event_id, e.customer_profile_id, e.success,
      coalesce(e.metadata, '{}'::jsonb), coalesce(e.quality_flags, '{}'), coalesce(e.normalizer_version, 1)
    from jsonb_to_recordset(coalesce(p_events, '[]'::jsonb)) as e(
      user_id text, identity_source text, device_id uuid, occurred_at timestamptz, source_event_id text,
      customer_profile_id text, success boolean, metadata jsonb, quality_flags text[], normalizer_version integer
    )
    on conflict (source, source_event_id) do nothing
    returning 1
  )
  select count(*) into v_inserted from ins;

  return jsonb_build_object('received', jsonb_array_length(coalesce(p_events, '[]'::jsonb)), 'inserted', v_inserted);
end;
$$;

-- Functions are service-role only, like 0037.
revoke all on function public.ueba_ingest_profile_events(jsonb) from public, anon, authenticated;
grant execute on function public.ueba_ingest_profile_events(jsonb) to service_role;
revoke all on function public.ueba_liveness_record(uuid, timestamptz, boolean) from public, anon, authenticated;
revoke all on function public.ueba_liveness_prune(timestamptz) from public, anon, authenticated;
revoke all on function public.ueba_working_hours_set(text, text, text, jsonb, time, time) from public, anon, authenticated;
revoke all on function public.ueba_working_hours_get(text, text) from public, anon, authenticated;
revoke all on function public.ueba_working_hours_delete(text, text) from public, anon, authenticated;
revoke all on function public.ueba_specialized_aggregate(text, timestamptz, integer, text, integer) from public, anon, authenticated;
revoke all on function public.ueba_baseline_store(text, text, text, text, integer, text, timestamptz, timestamptz, timestamptz, timestamptz, integer, integer, integer, integer, jsonb, integer, timestamptz, timestamptz, jsonb, jsonb) from public, anon, authenticated;
revoke all on function public.ueba_baseline_get(text, text, text) from public, anon, authenticated;
revoke all on function public.ueba_baseline_candidates(integer, interval, timestamptz, integer) from public, anon, authenticated;
grant execute on function public.ueba_liveness_record(uuid, timestamptz, boolean) to service_role;
grant execute on function public.ueba_liveness_prune(timestamptz) to service_role;
grant execute on function public.ueba_working_hours_set(text, text, text, jsonb, time, time) to service_role;
grant execute on function public.ueba_working_hours_get(text, text) to service_role;
grant execute on function public.ueba_working_hours_delete(text, text) to service_role;
grant execute on function public.ueba_specialized_aggregate(text, timestamptz, integer, text, integer) to service_role;
grant execute on function public.ueba_baseline_store(text, text, text, text, integer, text, timestamptz, timestamptz, timestamptz, timestamptz, integer, integer, integer, integer, jsonb, integer, timestamptz, timestamptz, jsonb, jsonb) to service_role;
grant execute on function public.ueba_baseline_get(text, text, text) to service_role;
grant execute on function public.ueba_baseline_candidates(integer, interval, timestamptz, integer) to service_role;

-- Endpoint DLP - UEBA-Lite Round 2: user & core activity baselines
--
-- Design notes:
--   * A baseline DESCRIBES a user's normal behaviour from ueba_events (0036).
--     It does not judge anything: no z-scores, anomaly detection, risk scores
--     or alerts live here. Those consume the statistics stored below.
--   * Two tables, deliberately relational (not one JSON blob):
--       ueba_user_baselines  one CURRENT row per user: who, when calculated,
--                            observation window, how many events, data
--                            quality status, when to refresh.
--       ueba_baseline_stats  one row per measured behaviour: mean / standard
--                            deviation of a per-day count, plus supporting
--                            figures. This is the table the anomaly engine
--                            reads: its columns are the statistical input
--                            contract (user_id, activity_type, mean, stddev,
--                            sample_count, observation window).
--   * "Per-day count" statistics are computed over EVERY local day from the
--     user's first valid event in the window to the window end, zero-filled:
--     days the user was simply inactive count as 0. Averaging only active
--     days would overstate normal activity. A user whose history starts
--     mid-window is measured from their first day, not penalised for days
--     before they existed.
--   * The window is whole local days [start_day, end_day): the in-progress
--     current day is excluded so a partial day never drags a mean down.
--   * Events whose timestamp the normalizer had to guess (quality flags
--     timestamp_missing / timestamp_future / timestamp_implausible: occurred_at
--     is the ingest time, not the real time) are left out of day-based
--     statistics and COUNTED in excluded_event_count. Nothing else is
--     filtered: unusual-but-real behaviour stays in the baseline.
--   * Duplicates are already impossible in ueba_events (unique on
--     source + source_event_id, 0036), so the aggregation does not dedupe.
--   * Aggregation happens in the database in one pass per user over the
--     (user_id, occurred_at) index range; raw events are never loaded into
--     the application. Only the user being (re)built is read.
--   * Cardinality is bounded: application, file location and file type
--     breakdowns keep the top N (default 20, max 50) and fold the rest into
--     an '__other__' row; missing values become '__unknown__'.
--   * Privacy: nothing new is stored about content. Application names are
--     process names already in ueba_events; file breakdowns use the coarse
--     location type and extension only (0036 never stored paths or names,
--     so distinct FILES cannot be counted; distinct location/extension
--     combinations are counted instead).
--   * Statistics exist only for status = 'ready'. insufficient_data and
--     inactive baselines keep their header row (so consumers can tell "no
--     baseline" from "not enough data") and have no statistics rows.
--   * RLS/grants: same as ueba_events: read for admin / auditor / super_admin
--     with the MFA mandate, no write policies; functions are service-role only.

-- ---------------------------------------------------------------------
-- ueba_user_baselines
-- ---------------------------------------------------------------------
create table if not exists public.ueba_user_baselines (
  baseline_id          uuid primary key default gen_random_uuid(),
  user_id              text not null check (char_length(user_id) between 1 and 256),
  status               text not null check (status in ('ready', 'insufficient_data', 'inactive')),
  status_reason        text check (status_reason is null or char_length(status_reason) <= 200),
  window_days          integer not null check (window_days between 7 and 90),
  tz                   text not null default 'UTC' check (char_length(tz) between 1 and 64),
  observation_start    timestamptz not null,
  observation_end      timestamptz not null,
  first_event_at       timestamptz,
  last_event_at        timestamptz,
  calculated_at        timestamptz not null default now(),
  next_refresh_at      timestamptz not null,
  -- Events that contributed to the statistics (valid timestamp, in window).
  sample_count         integer not null default 0 check (sample_count >= 0),
  active_days          integer not null default 0 check (active_days >= 0),
  -- Days from the user's first valid event in the window to the window end:
  -- the denominator of every per-day mean.
  observed_days        integer not null default 0 check (observed_days >= 0),
  excluded_event_count integer not null default 0 check (excluded_event_count >= 0),
  -- The sufficiency thresholds in force when this was calculated.
  thresholds           jsonb not null default '{}'::jsonb check (octet_length(thresholds::text) <= 1024),
  rules_version        integer not null default 1,
  -- Incremented by every recalculation of this user's baseline.
  revision             integer not null default 1,
  created_at           timestamptz not null default now(),
  constraint ueba_user_baselines_user_unique unique (user_id),
  constraint ueba_user_baselines_id_user_unique unique (baseline_id, user_id),
  constraint ueba_user_baselines_window_order check (observation_end > observation_start)
);

-- The refresh scheduler's "who is due" scan.
create index if not exists ueba_user_baselines_next_refresh_idx
  on public.ueba_user_baselines (next_refresh_at);

-- ---------------------------------------------------------------------
-- ueba_baseline_stats: the statistical input for the anomaly engine.
--   activity_type  overall_activity | application_usage | file_access
--   metric_key     what is measured within it, e.g.
--                    total, category:file_access, block:06-12
--                    total, distinct_apps, app:excel.exe, app:__other__
--                    total, operation:create, location:desktop, type:docx
--   baseline_mean / baseline_stddev  mean and SAMPLE standard deviation of the
--                    daily count of this behaviour over `sample_count` days
--                    (zero-filled). stddev is NULL when sample_count = 1.
-- ---------------------------------------------------------------------
create table if not exists public.ueba_baseline_stats (
  baseline_id     uuid not null,
  user_id         text not null,
  activity_type   text not null check (activity_type in ('overall_activity', 'application_usage', 'file_access')),
  metric_key      text not null check (char_length(metric_key) between 1 and 300),
  baseline_mean   numeric not null check (baseline_mean >= 0),
  baseline_stddev numeric check (baseline_stddev is null or baseline_stddev >= 0),
  -- Number of daily observations behind the mean/stddev (NOT events).
  sample_count    integer not null check (sample_count >= 1),
  -- Events of this behaviour in the window.
  event_count     integer not null check (event_count >= 0),
  active_days     integer not null check (active_days >= 0),
  max_daily       integer not null check (max_daily >= 0),
  p95_daily       numeric not null check (p95_daily >= 0),
  -- Fraction of its group (e.g. one application's share of all application
  -- events). NULL for metrics that are not part of a partition.
  share           numeric check (share is null or (share >= 0 and share <= 1)),
  primary key (baseline_id, activity_type, metric_key),
  -- Keeps the denormalised user_id honest: it must be the baseline's user.
  constraint ueba_baseline_stats_baseline_fk
    foreign key (baseline_id, user_id)
    references public.ueba_user_baselines (baseline_id, user_id) on delete cascade
);

-- The anomaly engine's lookup: "this user, this behaviour".
create unique index if not exists ueba_baseline_stats_lookup_idx
  on public.ueba_baseline_stats (user_id, activity_type, metric_key);

alter table public.ueba_user_baselines enable row level security;
alter table public.ueba_baseline_stats enable row level security;

drop policy if exists "admin/auditor/super_admin can read ueba_user_baselines" on public.ueba_user_baselines;
create policy "admin/auditor/super_admin can read ueba_user_baselines"
  on public.ueba_user_baselines
  for select
  to authenticated
  using (
    public.current_user_role() in ('admin', 'auditor', 'super_admin')
    and public.session_meets_role_requirements()
  );

drop policy if exists "admin/auditor/super_admin can read ueba_baseline_stats" on public.ueba_baseline_stats;
create policy "admin/auditor/super_admin can read ueba_baseline_stats"
  on public.ueba_baseline_stats
  for select
  to authenticated
  using (
    public.current_user_role() in ('admin', 'auditor', 'super_admin')
    and public.session_meets_role_requirements()
  );

revoke all privileges on table public.ueba_user_baselines from anon, public;
revoke all privileges on table public.ueba_baseline_stats from anon, public;
revoke insert, update, delete, truncate on table public.ueba_user_baselines from authenticated;
revoke insert, update, delete, truncate on table public.ueba_baseline_stats from authenticated;

-- ---------------------------------------------------------------------
-- ueba_baseline_aggregate: one user's baseline statistics for the window
-- ending at the start of the local day containing p_to. Read-only; returns
-- jsonb. No decisions about sufficiency here -- the application applies the
-- (configurable) rules to the facts returned.
-- ---------------------------------------------------------------------
create or replace function public.ueba_baseline_aggregate(
  p_user_id     text,
  p_to          timestamptz,
  p_window_days integer default 30,
  p_tz          text default 'UTC',
  p_top_n       integer default 20
)
returns jsonb
language plpgsql
stable
security invoker
as $$
declare
  v_bad       text[] := array['timestamp_missing', 'timestamp_future', 'timestamp_implausible'];
  v_top       integer := least(greatest(coalesce(p_top_n, 20), 1), 50);
  v_end_day   date;
  v_start_day date;
  v_start_ts  timestamptz;
  v_end_ts    timestamptz;
  v_first_at  timestamptz;
  v_last_at   timestamptz;
  v_first_day date;
  v_span      integer := 0;
  v_events    integer := 0;
  v_excluded  integer := 0;
  v_active    integer := 0;
  v_last_any  timestamptz;
  v_stats     jsonb := '[]'::jsonb;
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
  if not exists (select 1 from pg_timezone_names where name = p_tz) then
    raise exception 'unknown time zone' using errcode = '22023';
  end if;

  v_end_day   := (p_to at time zone p_tz)::date;
  v_start_day := v_end_day - p_window_days;
  v_start_ts  := v_start_day::timestamp at time zone p_tz;
  v_end_ts    := v_end_day::timestamp at time zone p_tz;

  -- Does this user exist in the event stream at all, and when were they last seen?
  select max(e.occurred_at) into v_last_any
  from public.ueba_events e where e.user_id = p_user_id;

  select
    count(*) filter (where not (e.quality_flags && v_bad)),
    count(*) filter (where e.quality_flags && v_bad),
    min(e.occurred_at) filter (where not (e.quality_flags && v_bad)),
    max(e.occurred_at) filter (where not (e.quality_flags && v_bad)),
    count(distinct (e.occurred_at at time zone p_tz)::date) filter (where not (e.quality_flags && v_bad))
  into v_events, v_excluded, v_first_at, v_last_at, v_active
  from public.ueba_events e
  where e.user_id = p_user_id and e.occurred_at >= v_start_ts and e.occurred_at < v_end_ts;

  if v_events > 0 then
    v_first_day := (v_first_at at time zone p_tz)::date;
    v_span := v_end_day - v_first_day;

    with ev as materialized (
      select (e.occurred_at at time zone p_tz)::date as d,
             extract(hour from e.occurred_at at time zone p_tz)::int as h,
             e.activity_category as cat,
             e.event_type as et,
             lower(nullif(btrim(e.application_name), '')) as app,
             e.file_category as loc,
             e.file_extension as ext
      from public.ueba_events e
      where e.user_id = p_user_id
        and e.occurred_at >= v_start_ts and e.occurred_at < v_end_ts
        and not (e.quality_flags && v_bad)
    ),
    raw as (
      -- overall activity
      select 'overall_activity'::text as atype, 'total'::text as k, d, count(*) as n from ev group by d
      union all
      select 'overall_activity', 'category:' || cat, d, count(*) from ev group by 2, 3
      union all
      select 'overall_activity',
             'block:' || case when h < 6 then '00-06' when h < 12 then '06-12' when h < 18 then '12-18' else '18-24' end,
             d, count(*)
      from ev group by 2, 3
      -- application usage: events that name an application, plus events in the
      -- application_usage category that do not (those are '__unknown__').
      union all
      select 'application_usage', 'total', d, count(*) from ev where app is not null or cat = 'application_usage' group by d
      union all
      select 'application_usage', 'app:' || coalesce(app, '__unknown__'), d, count(*)
      from ev where app is not null or cat = 'application_usage' group by 2, 3
      union all
      select 'application_usage', 'distinct_apps', d, count(distinct app) from ev where app is not null group by d
      -- file access
      union all
      select 'file_access', 'total', d, count(*) from ev where cat = 'file_access' group by d
      union all
      select 'file_access', 'operation:' || split_part(et, '.', 2), d, count(*) from ev where cat = 'file_access' group by 2, 3
      union all
      select 'file_access', 'location:' || coalesce(loc, '__unknown__'), d, count(*) from ev where cat = 'file_access' group by 2, 3
      union all
      select 'file_access', 'type:' || coalesce(ext, '__unknown__'), d, count(*) from ev where cat = 'file_access' group by 2, 3
      union all
      select 'file_access', 'distinct_types', d, count(distinct coalesce(loc, '?') || '/' || coalesce(ext, '?'))
      from ev where cat = 'file_access' group by d
    ),
    -- Bound the unbounded breakdowns: rank by total, fold the tail into __other__.
    totals as (
      select atype, k, sum(n) as tot
      from raw
      where split_part(k, ':', 1) in ('app', 'location', 'type')
        and substr(k, strpos(k, ':') + 1) <> '__unknown__'
      group by atype, k
    ),
    ranked as (
      select atype, k, row_number() over (partition by atype, split_part(k, ':', 1) order by tot desc, k) as rn
      from totals
    ),
    capped as (
      select r.atype,
             case when rk.rn > v_top then split_part(r.k, ':', 1) || ':__other__' else r.k end as k,
             r.d,
             sum(r.n) as n
      from raw r
      left join ranked rk on rk.atype = r.atype and rk.k = r.k
      group by 1, 2, 3
    ),
    keys as (select distinct atype, k from capped),
    days as (select (v_first_day + g)::date as d from generate_series(0, v_span - 1) g),
    grid as (
      select kk.atype, kk.k, dd.d, coalesce(c.n, 0) as n
      from keys kk
      cross join days dd
      left join capped c on c.atype = kk.atype and c.k = kk.k and c.d = dd.d
    ),
    agg as (
      select atype, k,
             sum(n)::bigint as total,
             count(*) as span,
             count(*) filter (where n > 0) as active_days,
             avg(n) as mean,
             stddev_samp(n) as sd,
             max(n) as mx,
             percentile_cont(0.95) within group (order by n) as p95
      from grid group by atype, k
    ),
    shaped as (
      select agg.*,
             case when position(':' in k) > 0
                  then total::numeric / nullif(sum(total) over (partition by atype, split_part(k, ':', 1)), 0)
             end as share
      from agg
    )
    select coalesce(jsonb_agg(jsonb_build_object(
             'activity_type', atype,
             'metric_key', k,
             'baseline_mean', round(mean::numeric, 6),
             'baseline_stddev', round(sd::numeric, 6),
             'sample_count', span,
             'event_count', total,
             'active_days', active_days,
             'max_daily', mx,
             'p95_daily', round(p95::numeric, 6),
             'share', round(share, 6)
           ) order by atype, k), '[]'::jsonb)
    into v_stats
    from shaped;
  end if;

  return jsonb_build_object(
    'user_id', p_user_id,
    'user_known', v_last_any is not null,
    'window_days', p_window_days,
    'tz', p_tz,
    'observation_start', v_start_ts,
    'observation_end', v_end_ts,
    'first_event_at', v_first_at,
    'last_event_at', v_last_at,
    'last_event_any_at', v_last_any,
    'observed_days', v_span,
    'active_days', v_active,
    'event_count', v_events,
    'excluded_bad_timestamp', v_excluded,
    'stats', v_stats
  );
end;
$$;

-- ---------------------------------------------------------------------
-- ueba_baseline_store: persist one baseline (header + statistics) atomically.
--   p_mode 'create'  insert only; 23505 if the user already has a baseline
--          'update'  replace an existing baseline; P0002 if there is none
--          'upsert'  either (used by the background refresh)
-- Statistics are written only for status 'ready'; any older statistics for
-- the user are always removed, so a baseline that is no longer ready can
-- never leave stale numbers behind.
-- ---------------------------------------------------------------------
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
  -- The manager's clock at calculation time (not the database's now()), so
  -- calculated_at, next_refresh_at and the observation window share one clock.
  p_calculated_at        timestamptz,
  p_stats                jsonb default '[]'::jsonb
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
  if jsonb_typeof(coalesce(p_stats, '[]'::jsonb)) <> 'array' then
    raise exception 'p_stats must be a json array' using errcode = '22023';
  end if;
  if jsonb_array_length(coalesce(p_stats, '[]'::jsonb)) > 400 then
    raise exception 'too many statistics rows' using errcode = '22023';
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

  if p_status = 'ready' then
    insert into public.ueba_baseline_stats (
      baseline_id, user_id, activity_type, metric_key, baseline_mean, baseline_stddev,
      sample_count, event_count, active_days, max_daily, p95_daily, share
    )
    select v_id, p_user_id, s.activity_type, s.metric_key, s.baseline_mean, s.baseline_stddev,
           s.sample_count, s.event_count, s.active_days, s.max_daily, s.p95_daily, s.share
    from jsonb_to_recordset(coalesce(p_stats, '[]'::jsonb)) as s(
      activity_type text, metric_key text, baseline_mean numeric, baseline_stddev numeric,
      sample_count integer, event_count integer, active_days integer, max_daily integer,
      p95_daily numeric, share numeric
    );
  end if;

  return jsonb_build_object('baseline_id', v_id, 'revision', v_revision, 'created', v_created);
end;
$$;

-- ---------------------------------------------------------------------
-- ueba_baseline_get: a user's current baseline with its statistics, or NULL.
-- Optional filters narrow the statistics (the header is always returned).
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
    ), '[]'::jsonb)
  );
end;
$$;

-- ---------------------------------------------------------------------
-- ueba_baseline_candidates: who the background refresh should (re)build next,
-- bounded by p_limit. 'due' = has a baseline whose next_refresh_at has passed;
-- 'new' = has events in the lookback but no baseline yet. Due users first.
-- ---------------------------------------------------------------------
create or replace function public.ueba_baseline_candidates(
  p_limit    integer default 25,
  p_lookback interval default interval '1 day',
  -- The manager's clock; defaults to the database's.
  p_now      timestamptz default null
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

revoke all on function public.ueba_baseline_aggregate(text, timestamptz, integer, text, integer) from public, anon, authenticated;
revoke all on function public.ueba_baseline_store(text, text, text, text, integer, text, timestamptz, timestamptz, timestamptz, timestamptz, integer, integer, integer, integer, jsonb, integer, timestamptz, timestamptz, jsonb) from public, anon, authenticated;
revoke all on function public.ueba_baseline_get(text, text, text) from public, anon, authenticated;
revoke all on function public.ueba_baseline_candidates(integer, interval, timestamptz) from public, anon, authenticated;
grant execute on function public.ueba_baseline_aggregate(text, timestamptz, integer, text, integer) to service_role;
grant execute on function public.ueba_baseline_store(text, text, text, text, integer, text, timestamptz, timestamptz, timestamptz, timestamptz, integer, integer, integer, integer, jsonb, integer, timestamptz, timestamptz, jsonb) to service_role;
grant execute on function public.ueba_baseline_get(text, text, text) to service_role;
grant execute on function public.ueba_baseline_candidates(integer, interval, timestamptz) to service_role;

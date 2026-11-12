-- Endpoint DLP - UEBA-Lite daily pipeline, Round 1: daily observation aggregation
--
-- Design notes:
--   * A baseline (0045/0046) describes DAILY counts. Detection needs the
--     matching number for ONE completed local day: the "observed value".
--     ueba_daily_observation computes it from ueba_events with the SAME
--     filters, user ids, activity types, metric keys, local-day boundaries and
--     counting rules as ueba_baseline_aggregate / ueba_specialized_aggregate.
--     Those functions are not modified; this one mirrors them for a single day.
--   * Day boundary: [p_day 00:00, p_day+1 00:00) in p_tz, built with the same
--     `date::timestamp at time zone tz` expression the baselines use, so a
--     local day is 23-25 hours long across DST changes exactly as it is there.
--   * Excluded exactly as the baselines exclude them: events whose timestamp
--     the normalizer guessed (timestamp_missing / timestamp_future /
--     timestamp_implausible). They are counted in excluded_bad_timestamp.
--     Duplicates cannot exist (unique on source + source_event_id).
--   * Breakdown keys (app:, location:, type:) fold into '<prefix>:__other__'
--     when they are not among the keys the BASELINE kept (p_keys), because the
--     baseline folded its own tail into __other__. '__unknown__' is never
--     folded. A key absent from the baseline is reported with in_baseline =
--     false and is never scoreable.
--   * Zero is not "missing": every metric row carries `evidence`, true only
--     when there is proof the day was observed (the same rule the baselines
--     use for observed days, see 0046; core metrics, which the baseline
--     zero-fills unconditionally, are held to the stricter daily_activity
--     rule on purpose -- a laptop that was off must not look like a user who
--     suddenly stopped working). The caller must not score a zero without
--     evidence.
--   * Read-only (STABLE, security invoker). No hosted objects are touched.
--   * Also added: ueba_sync_status(), service-role read of the sync cursors so
--     the caller can tell "no events" from "events not synced yet".

create or replace function public.ueba_daily_observation(
  p_user_id        text,
  p_day            date,
  p_tz             text default 'UTC',
  p_keys           jsonb default null,
  p_min_live_hours integer default 4,
  p_lookback_days  integer default 30,
  p_now            timestamptz default now(),
  p_settle_seconds integer default 0
)
returns jsonb
language plpgsql
stable
security invoker
as $$
declare
  v_bad       text[] := array['timestamp_missing', 'timestamp_future', 'timestamp_implausible'];
  v_start_ts  timestamptz;
  v_end_ts    timestamptz;
  v_lb_ts     timestamptz;
  v_any       boolean;
  v_clip      boolean;
  v_prof      boolean;
  v_hrs       bigint := 0;
  v_chrs      bigint := 0;
  v_live      boolean;
  v_clip_live boolean;
  v_feed      boolean;
  v_events    integer := 0;
  v_excluded  integer := 0;
  v_maxc      timestamptz;
  v_late      integer := 0;
  v_known     boolean;
  v_sched     integer := 0;
  v_metrics   jsonb := '[]'::jsonb;
begin
  if p_user_id is null or p_user_id = '' or char_length(p_user_id) > 256 then
    raise exception 'user is required' using errcode = '22023';
  end if;
  if p_day is null or p_day < date '2000-01-01' or p_day > date '2100-01-01' then
    raise exception 'day is out of range' using errcode = '22023';
  end if;
  if p_min_live_hours is null or p_min_live_hours < 1 or p_min_live_hours > 24 then
    raise exception 'min_live_hours must be between 1 and 24' using errcode = '22023';
  end if;
  if p_lookback_days is null or p_lookback_days < 1 or p_lookback_days > 90 then
    raise exception 'lookback_days must be between 1 and 90' using errcode = '22023';
  end if;
  if p_settle_seconds is null or p_settle_seconds < 0 or p_settle_seconds > 604800 then
    raise exception 'settle_seconds must be between 0 and 604800' using errcode = '22023';
  end if;
  if p_keys is not null and (jsonb_typeof(p_keys) <> 'array' or jsonb_array_length(p_keys) > 2000) then
    raise exception 'keys must be a json array of at most 2000 entries' using errcode = '22023';
  end if;
  if p_tz is null or not exists (select 1 from pg_timezone_names where name = p_tz) then
    raise exception 'unknown time zone' using errcode = '22023';
  end if;

  v_start_ts := p_day::timestamp at time zone p_tz;
  v_end_ts   := (p_day + 1)::timestamp at time zone p_tz;
  v_lb_ts    := v_start_ts - make_interval(days => p_lookback_days);

  select exists (select 1 from public.ueba_events e where e.user_id = p_user_id) into v_known;

  select
    count(*) filter (where not (e.quality_flags && v_bad)),
    count(*) filter (where e.quality_flags && v_bad),
    max(e.created_at) filter (where not (e.quality_flags && v_bad)),
    count(*) filter (where not (e.quality_flags && v_bad)
                       and e.created_at > v_end_ts + make_interval(secs => p_settle_seconds)),
    coalesce(bool_or(e.activity_category = 'clipboard_activity') filter (where not (e.quality_flags && v_bad)), false),
    coalesce(bool_or(e.activity_category = 'customer_profile_access') filter (where not (e.quality_flags && v_bad)), false)
  into v_events, v_excluded, v_maxc, v_late, v_clip, v_prof
  from public.ueba_events e
  where e.user_id = p_user_id and e.occurred_at >= v_start_ts and e.occurred_at < v_end_ts;
  v_any := v_events > 0;

  -- Liveness evidence: heartbeat rows (one per endpoint-hour) on devices the
  -- user was seen on in the lookback window. Counted with count(*) exactly as
  -- ueba_specialized_aggregate does.
  select count(*), count(*) filter (where l.clipboard_monitored)
  into v_hrs, v_chrs
  from public.ueba_endpoint_liveness l
  where l.endpoint_id in (
          select distinct e.device_id from public.ueba_events e
          where e.user_id = p_user_id and e.device_id is not null
            and e.occurred_at >= v_lb_ts and e.occurred_at < v_end_ts
            and not (e.quality_flags && v_bad))
    and l.hour_start >= v_start_ts and l.hour_start < v_end_ts;
  v_live      := v_hrs >= p_min_live_hours;
  v_clip_live := v_chrs >= p_min_live_hours;

  select exists (
    select 1 from public.ueba_events e
    where e.activity_category = 'customer_profile_access'
      and e.occurred_at >= v_start_ts and e.occurred_at < v_end_ts
      and not (e.quality_flags && v_bad)) into v_feed;

  with ev as materialized (
    select extract(hour from e.occurred_at at time zone p_tz)::int as h,
           e.activity_category as cat, e.event_type as et,
           lower(nullif(btrim(e.application_name), '')) as app,
           e.file_category as loc, e.file_extension as ext, e.success,
           e.customer_profile_id as pid, e.device_id, e.occurred_at
    from public.ueba_events e
    where e.user_id = p_user_id and e.occurred_at >= v_start_ts and e.occurred_at < v_end_ts
      and not (e.quality_flags && v_bad)
  ),
  blk as (
    select ev.*, case when h < 6 then '00-06' when h < 12 then '06-12' when h < 18 then '12-18' else '18-24' end as b
    from ev
  ),
  -- Working-hours schedule per event: user > endpoint > org (as in 0046).
  wu as (select * from public.ueba_working_hours where scope = 'user' and user_id = p_user_id limit 1),
  wo as (select * from public.ueba_working_hours where scope = 'org' limit 1),
  sch as (
    select ev.occurred_at,
           coalesce(wu.id, wd.id, wo.id) as sid,
           coalesce(wu.tz, wd.tz, wo.tz) as stz,
           coalesce(wu.workdays, wd.workdays, wo.workdays) as wdays,
           coalesce(wu.start_time, wd.start_time, wo.start_time) as wst,
           coalesce(wu.end_time, wd.end_time, wo.end_time) as wet
    from ev
    left join wu on true
    left join public.ueba_working_hours wd on wd.scope = 'endpoint' and wd.endpoint_id = ev.device_id
    left join wo on true
  ),
  loc as (select sch.*, (sch.occurred_at at time zone sch.stz) as lt from sch where sid is not null),
  cls as (
    select (extract(isodow from lt)::int = any(wdays)) as is_wd,
           case when wst < wet
                then ((extract(isodow from lt)::int = any(wdays)) and lt::time >= wst and lt::time < wet)
                else (((extract(isodow from lt)::int = any(wdays)) and lt::time >= wst)
                      or ((extract(isodow from (lt - interval '1 day'))::int = any(wdays)) and lt::time < wet))
           end as in_win
    from loc
  ),
  ahd as (
    select count(*) as sched_n,
           count(*) filter (where not in_win) as ah_n,
           count(*) filter (where not in_win and not is_wd) as nwd_n,
           count(*) filter (where not in_win and is_wd) as oh_n
    from cls
  ),
  raw as (
    -- core: overall activity
    select 'overall_activity'::text as atype, 'total'::text as k, count(*) as n from ev
    union all select 'overall_activity', 'category:' || cat, count(*) from ev group by cat
    union all select 'overall_activity', 'block:' || b, count(*) from blk group by b
    -- core: application usage
    union all select 'application_usage', 'total', count(*) from ev where app is not null or cat = 'application_usage'
    union all select 'application_usage', 'app:' || coalesce(app, '__unknown__'), count(*)
              from ev where app is not null or cat = 'application_usage' group by app
    union all select 'application_usage', 'distinct_apps', count(distinct app) from ev where app is not null
    -- core: file access
    union all select 'file_access', 'total', count(*) from ev where cat = 'file_access'
    union all select 'file_access', 'operation:' || split_part(et, '.', 2), count(*) from ev where cat = 'file_access' group by et
    union all select 'file_access', 'location:' || coalesce(loc, '__unknown__'), count(*) from ev where cat = 'file_access' group by loc
    union all select 'file_access', 'type:' || coalesce(ext, '__unknown__'), count(*) from ev where cat = 'file_access' group by ext
    union all select 'file_access', 'distinct_types', count(distinct coalesce(loc, '?') || '/' || coalesce(ext, '?'))
              from ev where cat = 'file_access'
    -- specialized
    union all select 'daily_activity', 'total', count(*) from blk
    union all select 'daily_activity', 'category:' || cat, count(*) from blk group by cat
    union all select 'daily_activity', 'block:' || b, count(*) from blk group by b
    union all select 'clipboard_activity', 'total', count(*) from blk where cat = 'clipboard_activity'
    union all select 'clipboard_activity', 'event:' || split_part(et, '.', 2), count(*) from blk where cat = 'clipboard_activity' group by et
    union all select 'clipboard_activity', 'block:' || b, count(*) from blk where cat = 'clipboard_activity' group by b
    union all select 'customer_profile_access', 'total', count(*) from blk where cat = 'customer_profile_access'
    union all select 'customer_profile_access',
                     'outcome:' || case when success is true then 'success' when success is false then 'failed' else 'unknown' end,
                     count(*)
              from blk where cat = 'customer_profile_access' group by success
    union all select 'customer_profile_access', 'distinct_profiles', count(distinct pid)
              from blk where cat = 'customer_profile_access' and pid is not null
    union all select 'customer_profile_access', 'block:' || b, count(*) from blk where cat = 'customer_profile_access' group by b
    union all select 'after_hours_activity', 'total', ah_n from ahd
    union all select 'after_hours_activity', 'non_workday', nwd_n from ahd
    union all select 'after_hours_activity', 'outside_hours', oh_n from ahd
  ),
  keyset as (
    select k->>'activity_type' as atype, k->>'metric_key' as mk
    from jsonb_array_elements(coalesce(p_keys, '[]'::jsonb)) k
    where jsonb_typeof(k) = 'object'
  ),
  folded as (
    select r.atype,
           case when p_keys is not null
                 and split_part(r.k, ':', 1) in ('app', 'location', 'type')
                 and substr(r.k, strpos(r.k, ':') + 1) <> '__unknown__'
                 and not exists (select 1 from keyset ks where ks.atype = r.atype and ks.mk = r.k)
                then split_part(r.k, ':', 1) || ':__other__'
                else r.k end as k,
           r.n
    from raw r
  ),
  summed as (select atype, k, sum(n)::numeric as n from folded group by atype, k),
  allkeys as (
    select atype, k from summed
    union
    -- zero-fill every key the baseline has, except daily_share (below)
    select atype, mk from keyset where not (atype = 'after_hours_activity' and mk = 'daily_share')
  ),
  metrics as (
    select a.atype, a.k, coalesce(s.n, 0) as n,
           (p_keys is null or exists (select 1 from keyset ks where ks.atype = a.atype and ks.mk = a.k)) as in_baseline
    from allkeys a left join summed s on s.atype = a.atype and s.k = a.k
    union all
    -- after-hours daily share: a day without scheduled events has no value
    select 'after_hours_activity', 'daily_share', (ah_n::numeric / sched_n),
           (p_keys is null or exists (select 1 from keyset ks where ks.atype = 'after_hours_activity' and ks.mk = 'daily_share'))
    from ahd where sched_n > 0
  )
  select coalesce(jsonb_agg(jsonb_build_object(
           'activity_type', m.atype,
           'metric_key', m.k,
           'observed_value', round(m.n, 6),
           'in_baseline', m.in_baseline,
           'evidence', case m.atype
                         when 'clipboard_activity' then (v_clip or v_clip_live)
                         when 'customer_profile_access' then (v_prof or v_feed)
                         else (v_any or v_live) end
         ) order by m.atype, m.k), '[]'::jsonb),
         coalesce((select sched_n from ahd), 0)
  into v_metrics, v_sched
  from metrics m;

  return jsonb_build_object(
    'user_id', p_user_id,
    'user_known', v_known,
    'day', p_day,
    'tz', p_tz,
    -- Always UTC, whatever the session time zone is.
    'day_start', to_char(v_start_ts at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'day_end', to_char(v_end_ts at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'day_complete', v_end_ts <= p_now,
    'event_count', v_events,
    'excluded_bad_timestamp', v_excluded,
    'max_ingested_at', case when v_maxc is null then null else to_char(v_maxc at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') end,
    'late_event_count', v_late,
    'scheduled_events', v_sched,
    'evidence', jsonb_build_object(
      'any_events', v_any, 'live', v_live, 'live_hours', v_hrs,
      'clip_events', v_clip, 'clip_live', v_clip_live,
      'profile_events', v_prof, 'feed_alive', v_feed),
    'metrics', v_metrics
  );
end;
$$;

-- ---------------------------------------------------------------------
-- ueba_sync_status: the sync cursor per source (service role only), so a
-- caller can tell whether the event stream has reached a given instant.
-- ---------------------------------------------------------------------
create or replace function public.ueba_sync_status()
returns jsonb
language sql
stable
security invoker
as $$
  select coalesce(jsonb_agg(jsonb_build_object(
           'source', s.source, 'cursor_ts', s.cursor_ts, 'cursor_id', s.cursor_id,
           'enabled_at', s.enabled_at, 'updated_at', s.updated_at,
           'has_error', s.last_error is not null) order by s.source), '[]'::jsonb)
  from public.ueba_sync_state s;
$$;

revoke all on function public.ueba_daily_observation(text, date, text, jsonb, integer, integer, timestamptz, integer) from public, anon, authenticated;
revoke all on function public.ueba_sync_status() from public, anon, authenticated;
grant execute on function public.ueba_daily_observation(text, date, text, jsonb, integer, integer, timestamptz, integer) to service_role;
grant execute on function public.ueba_sync_status() to service_role;
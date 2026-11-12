-- ============================================================================
-- 0040: UEBA-Lite persistent anomalies (Round 3 -- persistent anomaly detection)
-- ============================================================================
--
-- Turns repeated ANOMALOUS (optionally SUSPICIOUS) observations of one user
-- and one activity into a single "persistence episode" a later round (risk
-- scoring) can read. It does NOT classify anything, compute any statistic,
-- raise alerts or score users: it only counts the Round 2 results that
-- already exist in public.ueba_anomaly_results (migration 0039).
--
-- Numbering: 0040 follows 0039 (Round 2). 0037/0038 stay free for migrations
-- written in parallel; the runner applies files in filename order.
--
-- How counting stays correct (the core design decision)
--   The count is never an incrementing counter. Every evaluation RE-DERIVES
--   it from stored anomaly results inside one transaction:
--       qualifying results of this user + activity, with
--       window_start < occurred_at <= evaluation time, level in the counted
--       levels, and not already claimed by a DIFFERENT episode.
--   So processing the same anomaly twice, delivering it out of order, or
--   replaying after a crash cannot change the answer: the same rows give the
--   same count. A result belongs to at most one episode
--   (ueba_persistent_anomaly_members.anomaly_result_id is UNIQUE), so a
--   recovered episode's anomalies can never be counted again toward the next
--   one. A failed evaluation loses nothing: the anomaly result is already
--   stored and the next evaluation (any event, or the scheduled sweep)
--   reconciles the episode.
--
-- States (documented in docs/ueba-persistence-contract.md)
--   TRACKING    >= 1 qualifying anomaly in the window, threshold not reached
--   PERSISTENT  threshold reached (count >= persistence_threshold AND anomalies
--               in >= min_distinct_periods distinct periods)
--   RECOVERED   closed: enough consecutive NORMAL observations after the last
--               anomaly (only for episodes that are or were persistent)
--   EXPIRED     closed: no qualifying anomaly left in the rolling window
--   Closed episodes are never deleted or rewritten, and keep their members:
--   recovery does not erase evidence. At most ONE open (TRACKING/PERSISTENT)
--   episode exists per (user_id, activity_type) -- enforced by a partial
--   unique index, not only by code.
--
-- Time: everything is timestamptz (UTC). The function takes the evaluation
-- time as a parameter and never reads now(), so the server clock is injected
-- and tests are deterministic. No working-hours assumption exists here.
--
-- Concurrency: one transaction-scoped advisory lock per (user, activity)
-- serialises evaluations of the same key; different keys never block.
--
-- Writes: an evaluation that changes nothing writes nothing (no row update,
-- updated_at untouched). observation_window_* describe the window of the
-- evaluation that last CHANGED the row.
--
-- RLS / grants: same as 0039 -- authenticated + session_meets_role_
-- requirements() may read; nobody but the server (service_role) writes;
-- default anon/public grants revoked; function EXECUTE only for service_role.
-- Additive and idempotent.

create table if not exists public.ueba_persistent_anomalies (
  id uuid primary key default gen_random_uuid(),

  user_id text not null check (char_length(user_id) between 1 and 128),
  activity_type text not null check (char_length(activity_type) between 1 and 128),

  status text not null check (status in ('TRACKING', 'PERSISTENT', 'RECOVERED', 'EXPIRED')),

  first_detected_at timestamptz not null,
  last_detected_at timestamptz not null,
  became_persistent_at timestamptz,
  closed_at timestamptz,
  close_reason text check (close_reason is null or close_reason in ('returned_to_normal', 'window_elapsed')),

  -- the window of the evaluation that last changed this row
  observation_window_start timestamptz not null,
  observation_window_end timestamptz not null,

  -- the rule this episode was evaluated under (explains the status later)
  window_seconds integer not null check (window_seconds > 0),
  persistence_threshold integer not null check (persistence_threshold >= 2),
  min_distinct_periods integer not null default 1 check (min_distinct_periods >= 1),

  -- counts for the current window (see header); total is for the whole episode
  qualifying_anomaly_count integer not null check (qualifying_anomaly_count >= 0),
  anomalous_count integer not null check (anomalous_count >= 0),
  suspicious_count integer not null check (suspicious_count >= 0),
  distinct_period_count integer not null check (distinct_period_count >= 0),
  total_anomaly_count integer not null check (total_anomaly_count >= 1),

  latest_anomaly_level text not null check (latest_anomaly_level in ('SUSPICIOUS', 'ANOMALOUS')),
  latest_anomaly_result_id uuid references public.ueba_anomaly_results(id) on delete set null,

  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),

  constraint ueba_persistent_anomalies_detected_order_check check (first_detected_at <= last_detected_at),
  constraint ueba_persistent_anomalies_window_order_check check (observation_window_start < observation_window_end),
  constraint ueba_persistent_anomalies_count_split_check check (
    qualifying_anomaly_count = anomalous_count + suspicious_count
  ),
  constraint ueba_persistent_anomalies_total_check check (total_anomaly_count >= qualifying_anomaly_count),
  -- open episodes are not closed; closed ones say when and why
  constraint ueba_persistent_anomalies_open_closed_check check (
    case
      when status in ('TRACKING', 'PERSISTENT') then closed_at is null and close_reason is null
      when status = 'RECOVERED' then closed_at is not null and close_reason = 'returned_to_normal'
      else closed_at is not null and close_reason = 'window_elapsed'
    end
  ),
  constraint ueba_persistent_anomalies_persistent_check check (
    status <> 'PERSISTENT' or became_persistent_at is not null
  ),
  constraint ueba_persistent_anomalies_persistent_time_check check (
    became_persistent_at is null or became_persistent_at >= first_detected_at
  )
);

-- At most one OPEN episode per user + activity (the engine relies on this).
create unique index if not exists ueba_persistent_anomalies_one_open_key
  on public.ueba_persistent_anomalies (user_id, activity_type)
  where status in ('TRACKING', 'PERSISTENT');

-- Scheduled evaluation: open episodes, oldest last detection first.
create index if not exists ueba_persistent_anomalies_open_sweep_idx
  on public.ueba_persistent_anomalies (last_detected_at)
  where status in ('TRACKING', 'PERSISTENT');

-- "Active persistent anomalies" without scanning tracking/closed rows.
create index if not exists ueba_persistent_anomalies_persistent_idx
  on public.ueba_persistent_anomalies (last_detected_at desc)
  where status = 'PERSISTENT';

-- Late-arrival watermark: newest closed episode of a user + activity.
create index if not exists ueba_persistent_anomalies_closed_key_idx
  on public.ueba_persistent_anomalies (user_id, activity_type, last_detected_at desc)
  where status in ('RECOVERED', 'EXPIRED');

-- "Everything for this user", newest first.
create index if not exists ueba_persistent_anomalies_user_idx
  on public.ueba_persistent_anomalies (user_id, first_detected_at desc);

-- Which anomaly results belong to which episode. The UNIQUE constraint is the
-- guarantee that one result is never counted by two episodes.
create table if not exists public.ueba_persistent_anomaly_members (
  persistence_id uuid not null references public.ueba_persistent_anomalies(id) on delete cascade,
  anomaly_result_id uuid not null references public.ueba_anomaly_results(id) on delete cascade,
  added_at timestamptz not null default now(),
  primary key (persistence_id, anomaly_result_id),
  constraint ueba_persistent_anomaly_members_result_key unique (anomaly_result_id)
);

-- The window count reads one user's flagged observations of one activity in a
-- time range. Round 2's indexes serve it only as a filter over all users (the
-- flagged index is ordered by time alone) or through every NORMAL row (the
-- observation key). This partial index holds just SUSPICIOUS/ANOMALOUS rows,
-- led by user and activity, so the count stays a small bounded range scan no
-- matter how many normal observations or users there are. Additive: 0039 is
-- not touched.
create index if not exists ueba_anomaly_results_flagged_key_idx
  on public.ueba_anomaly_results (user_id, activity_type, occurred_at)
  where anomaly_level in ('SUSPICIOUS', 'ANOMALOUS');

alter table public.ueba_persistent_anomalies enable row level security;
alter table public.ueba_persistent_anomaly_members enable row level security;

drop policy if exists "authenticated users can read ueba_persistent_anomalies" on public.ueba_persistent_anomalies;
drop policy if exists "admin/auditor/super_admin can read ueba_persistent_anomalies" on public.ueba_persistent_anomalies;
create policy "admin/auditor/super_admin can read ueba_persistent_anomalies"
  on public.ueba_persistent_anomalies
  for select
  to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());

drop policy if exists "authenticated users can read ueba_persistent_anomaly_members" on public.ueba_persistent_anomaly_members;
drop policy if exists "admin/auditor/super_admin can read ueba_persistent_anomaly_members" on public.ueba_persistent_anomaly_members;
create policy "admin/auditor/super_admin can read ueba_persistent_anomaly_members"
  on public.ueba_persistent_anomaly_members
  for select
  to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());

revoke all privileges on table public.ueba_persistent_anomalies from anon;
revoke all privileges on table public.ueba_persistent_anomalies from public;
revoke all privileges on table public.ueba_persistent_anomaly_members from anon;
revoke all privileges on table public.ueba_persistent_anomaly_members from public;
-- Reads are restricted to admin / auditor / super_admin (see 0050); no client writes at all.
revoke insert, update, delete, truncate on table public.ueba_persistent_anomalies from authenticated;
revoke insert, update, delete, truncate on table public.ueba_persistent_anomaly_members from authenticated;

-- ----------------------------------------------------------------------------
-- ueba_evaluate_persistence: evaluate ONE user + activity as of p_now.
--
-- Called by the server for every processed anomaly result and by the scheduled
-- sweep. Returns jsonb:
--   { "episode": <row as json> | null,
--     "changed": boolean,
--     "transition": null | 'created' | 'became_persistent' | 'updated'
--                        | 'recovered' | 'expired' }
-- "episode" is null only when there is nothing to track (no open episode and
-- no qualifying anomaly in the window).
-- ----------------------------------------------------------------------------
create or replace function public.ueba_evaluate_persistence(
  p_user_id text,
  p_activity_type text,
  p_now timestamptz,
  p_window_seconds integer,
  p_min_anomalies integer,
  p_counted_levels text[],
  p_recovery_normals integer,
  p_period_seconds integer,
  p_min_distinct_periods integer
)
returns jsonb
language plpgsql
set search_path = public, pg_temp
as $$
declare
  v_window_start timestamptz;
  v_open public.ueba_persistent_anomalies%rowtype;
  v_has_open boolean;
  v_watermark timestamptz;

  v_cnt integer;
  v_anom integer;
  v_susp integer;
  v_periods integer;
  v_cand_first timestamptz;
  v_cand_last timestamptz;
  v_cand_latest_id uuid;
  v_cand_latest_level text;

  v_first timestamptz;
  v_last timestamptz;
  v_latest_id uuid;
  v_latest_level text;

  v_meets boolean;
  v_normals integer;
  v_status text;
  v_became timestamptz;
  v_closed_at timestamptz;
  v_close_reason text;
  v_transition text;

  v_new_members integer := 0;
  v_total integer;
  v_id uuid;
  v_result public.ueba_persistent_anomalies%rowtype;
begin
  if p_user_id is null or char_length(p_user_id) not between 1 and 128
     or p_activity_type is null or char_length(p_activity_type) not between 1 and 128 then
    raise exception 'ueba_evaluate_persistence: user_id and activity_type must be 1-128 characters' using errcode = '22023';
  end if;
  if p_now is null then
    raise exception 'ueba_evaluate_persistence: p_now is required' using errcode = '22023';
  end if;
  if p_window_seconds is null or p_window_seconds not between 1 and 2592000 then
    raise exception 'ueba_evaluate_persistence: window must be 1 to 2592000 seconds' using errcode = '22023';
  end if;
  if p_min_anomalies is null or p_min_anomalies < 2 then
    raise exception 'ueba_evaluate_persistence: threshold must be at least 2 (one anomaly is never persistent)' using errcode = '22023';
  end if;
  if p_counted_levels is null or cardinality(p_counted_levels) = 0
     or not (p_counted_levels <@ array['SUSPICIOUS', 'ANOMALOUS']::text[]) then
    raise exception 'ueba_evaluate_persistence: counted levels must be a non-empty subset of SUSPICIOUS, ANOMALOUS' using errcode = '22023';
  end if;
  if p_recovery_normals is null or p_recovery_normals not between 1 and 1000 then
    raise exception 'ueba_evaluate_persistence: recovery normals must be 1 to 1000' using errcode = '22023';
  end if;
  if p_period_seconds is null or p_period_seconds not between 1 and 2592000 then
    raise exception 'ueba_evaluate_persistence: period must be 1 to 2592000 seconds' using errcode = '22023';
  end if;
  if p_min_distinct_periods is null or p_min_distinct_periods < 1 then
    raise exception 'ueba_evaluate_persistence: min distinct periods must be at least 1' using errcode = '22023';
  end if;

  -- One evaluation at a time per user + activity (released at commit).
  perform pg_advisory_xact_lock(hashtextextended(p_user_id || chr(31) || p_activity_type, 0));

  v_window_start := p_now - make_interval(secs => p_window_seconds);

  select * into v_open
    from public.ueba_persistent_anomalies
   where user_id = p_user_id and activity_type = p_activity_type
     and status in ('TRACKING', 'PERSISTENT');
  v_has_open := found;

  -- Late-arrival watermark: anomalies not newer than the last closed episode's
  -- last detection belong to history and must not start a new episode.
  select last_detected_at into v_watermark
    from public.ueba_persistent_anomalies
   where user_id = p_user_id and activity_type = p_activity_type
     and status in ('RECOVERED', 'EXPIRED')
   order by last_detected_at desc
   limit 1;

  -- Qualifying anomalies in the rolling window (lower bound exclusive, upper
  -- inclusive): this episode's own members plus results nobody has claimed.
  select count(*),
         count(*) filter (where r.anomaly_level = 'ANOMALOUS'),
         count(*) filter (where r.anomaly_level = 'SUSPICIOUS'),
         count(distinct floor(extract(epoch from r.occurred_at) / p_period_seconds)),
         min(r.occurred_at),
         max(r.occurred_at),
         (array_agg(r.id order by r.occurred_at desc, r.id desc))[1],
         (array_agg(r.anomaly_level order by r.occurred_at desc, r.id desc))[1]
    into v_cnt, v_anom, v_susp, v_periods, v_cand_first, v_cand_last, v_cand_latest_id, v_cand_latest_level
    from public.ueba_anomaly_results r
    left join public.ueba_persistent_anomaly_members m on m.anomaly_result_id = r.id
   where r.user_id = p_user_id
     and r.activity_type = p_activity_type
     and r.anomaly_level = any (p_counted_levels)
     and r.occurred_at > v_window_start
     and r.occurred_at <= p_now
     and (
       (m.anomaly_result_id is null and (v_watermark is null or r.occurred_at > v_watermark))
       or (v_has_open and m.persistence_id = v_open.id)
     );

  if v_cnt = 0 and not v_has_open then
    return jsonb_build_object('episode', null, 'changed', false, 'transition', null);
  end if;

  -- Whole-episode bounds: older members that left the window still count for
  -- "first" and "last" detection, and a delayed event can only widen them.
  if v_has_open then
    v_first := least(v_open.first_detected_at, coalesce(v_cand_first, v_open.first_detected_at));
    v_last := greatest(v_open.last_detected_at, coalesce(v_cand_last, v_open.last_detected_at));
    if v_cnt > 0 and v_cand_last > v_open.last_detected_at then
      v_latest_id := v_cand_latest_id;
      v_latest_level := v_cand_latest_level;
    else
      v_latest_id := v_open.latest_anomaly_result_id;
      v_latest_level := v_open.latest_anomaly_level;
    end if;
    v_status := v_open.status;
    v_became := v_open.became_persistent_at;
  else
    v_first := v_cand_first;
    v_last := v_cand_last;
    v_latest_id := v_cand_latest_id;
    v_latest_level := v_cand_latest_level;
    v_status := 'TRACKING';
    v_became := null;
  end if;

  v_meets := v_cnt >= p_min_anomalies and v_periods >= p_min_distinct_periods;

  -- Consecutive NORMAL observations after the last anomaly (bounded read:
  -- stops counting at p_recovery_normals).
  select count(*) into v_normals
    from (
      select 1
        from public.ueba_anomaly_results n
       where n.user_id = p_user_id
         and n.activity_type = p_activity_type
         and n.anomaly_level = 'NORMAL'
         and n.occurred_at > v_last
         and n.occurred_at <= p_now
       limit p_recovery_normals
    ) s;

  if (v_status = 'PERSISTENT' or v_meets) and v_normals >= p_recovery_normals then
    v_status := 'RECOVERED';
    v_closed_at := p_now;
    v_close_reason := 'returned_to_normal';
    v_transition := 'recovered';
    if v_became is null and v_meets then v_became := p_now; end if;
  elsif v_cnt = 0 then
    v_status := 'EXPIRED';
    v_closed_at := p_now;
    v_close_reason := 'window_elapsed';
    v_transition := 'expired';
  elsif v_meets then
    if v_status <> 'PERSISTENT' then
      v_transition := 'became_persistent';
      v_became := p_now;
    end if;
    v_status := 'PERSISTENT';
  end if;

  if not v_has_open then
    insert into public.ueba_persistent_anomalies (
      user_id, activity_type, status,
      first_detected_at, last_detected_at, became_persistent_at, closed_at, close_reason,
      observation_window_start, observation_window_end,
      window_seconds, persistence_threshold, min_distinct_periods,
      qualifying_anomaly_count, anomalous_count, suspicious_count, distinct_period_count, total_anomaly_count,
      latest_anomaly_level, latest_anomaly_result_id, created_at, updated_at
    ) values (
      p_user_id, p_activity_type, v_status,
      v_first, v_last, v_became, v_closed_at, v_close_reason,
      v_window_start, p_now,
      p_window_seconds, p_min_anomalies, p_min_distinct_periods,
      v_cnt, v_anom, v_susp, v_periods, v_cnt,
      v_latest_level, v_latest_id, p_now, p_now
    ) returning id into v_id;

    insert into public.ueba_persistent_anomaly_members (persistence_id, anomaly_result_id, added_at)
    select v_id, r.id, p_now
      from public.ueba_anomaly_results r
      left join public.ueba_persistent_anomaly_members m on m.anomaly_result_id = r.id
     where r.user_id = p_user_id
       and r.activity_type = p_activity_type
       and r.anomaly_level = any (p_counted_levels)
       and r.occurred_at > v_window_start
       and r.occurred_at <= p_now
       and m.anomaly_result_id is null
       and (v_watermark is null or r.occurred_at > v_watermark)
    on conflict (anomaly_result_id) do nothing;

    select * into v_result from public.ueba_persistent_anomalies where id = v_id;
    if v_transition is null then v_transition := 'created'; end if;
    return jsonb_build_object('episode', to_jsonb(v_result), 'changed', true, 'transition', v_transition);
  end if;

  -- Existing open episode: claim newly seen results, then write only if
  -- something actually changed.
  insert into public.ueba_persistent_anomaly_members (persistence_id, anomaly_result_id, added_at)
  select v_open.id, r.id, p_now
    from public.ueba_anomaly_results r
    left join public.ueba_persistent_anomaly_members m on m.anomaly_result_id = r.id
   where r.user_id = p_user_id
     and r.activity_type = p_activity_type
     and r.anomaly_level = any (p_counted_levels)
     and r.occurred_at > v_window_start
     and r.occurred_at <= p_now
     and m.anomaly_result_id is null
     and (v_watermark is null or r.occurred_at > v_watermark)
  on conflict (anomaly_result_id) do nothing;
  get diagnostics v_new_members = row_count;
  v_total := v_open.total_anomaly_count + v_new_members;

  if v_open.status = v_status
     and v_open.qualifying_anomaly_count = v_cnt
     and v_open.anomalous_count = v_anom
     and v_open.suspicious_count = v_susp
     and v_open.distinct_period_count = v_periods
     and v_open.total_anomaly_count = v_total
     and v_open.first_detected_at = v_first
     and v_open.last_detected_at = v_last
     and v_open.latest_anomaly_result_id is not distinct from v_latest_id
     and v_open.latest_anomaly_level = v_latest_level
     and v_open.window_seconds = p_window_seconds
     and v_open.persistence_threshold = p_min_anomalies
     and v_open.min_distinct_periods = p_min_distinct_periods then
    return jsonb_build_object('episode', to_jsonb(v_open), 'changed', false, 'transition', null);
  end if;

  if v_transition is null then v_transition := 'updated'; end if;

  update public.ueba_persistent_anomalies
     set status = v_status,
         first_detected_at = v_first,
         last_detected_at = v_last,
         became_persistent_at = v_became,
         closed_at = v_closed_at,
         close_reason = v_close_reason,
         observation_window_start = v_window_start,
         observation_window_end = p_now,
         window_seconds = p_window_seconds,
         persistence_threshold = p_min_anomalies,
         min_distinct_periods = p_min_distinct_periods,
         qualifying_anomaly_count = v_cnt,
         anomalous_count = v_anom,
         suspicious_count = v_susp,
         distinct_period_count = v_periods,
         total_anomaly_count = v_total,
         latest_anomaly_level = v_latest_level,
         latest_anomaly_result_id = v_latest_id,
         updated_at = p_now
   where id = v_open.id
  returning * into v_result;

  return jsonb_build_object('episode', to_jsonb(v_result), 'changed', true, 'transition', v_transition);
end;
$$;

revoke all on function public.ueba_evaluate_persistence(text, text, timestamptz, integer, integer, text[], integer, integer, integer) from public, anon, authenticated;
grant execute on function public.ueba_evaluate_persistence(text, text, timestamptz, integer, integer, text[], integer, integer, integer) to service_role;

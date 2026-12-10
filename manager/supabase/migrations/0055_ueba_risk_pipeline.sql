-- ============================================================================
-- 0055: UEBA-Lite risk pipeline orchestration and read API (UEBA completion, Phase 5)
-- ============================================================================
--
-- Phase 5 connects the three engines of Phases 2-4 (risk score -> behavioural
-- alerts -> risk escalation) in one scheduled job and exposes them through the
-- manager API. This migration adds only what that needs and the existing
-- schema cannot provide. See docs/ueba-risk-pipeline.md.
--
-- 1. public.ueba_risk_pipeline_progress -- one row per user: the snapshot the
--    job last carried through ALL three stages, and an evidence watermark.
--    Without it a run interrupted between "score stored" and "escalation
--    evaluated" could not be detected: the score's own state row already
--    looks current, so the transition would be lost.
-- 2. Job functions (service_role only):
--      ueba_risk_pipeline_candidates  which users need a run (bounded scan)
--      ueba_risk_pipeline_mark        record a completed run
--      ueba_risk_pipeline_users       list scored-or-observed users (back-fill)
--      ueba_risk_backfill_instants    distinct evidence instants of one user
-- 3. Read functions for the API (service_role only): keyset-paginated lists
--    with a stable (time desc, id desc) or (score desc, user_id) order, and a
--    bounded overview aggregate. PostgREST can neither group nor express a
--    two-column keyset safely, hence functions, as ueba_list_events (0044).
-- 4. Two supporting indexes on existing UEBA tables (additive).
--
-- Nothing here changes a Phase 2-4 table, function, constraint or policy.
-- No CHECK constraint is restated. No tenant column (single tenant).
-- All functions: caller's rights (no security definer), pinned search_path,
-- execute for service_role only. The progress table is service-only, exactly
-- like ueba_job_locks (0051): RLS on, no policy, every client grant revoked.
-- Additive and idempotent. Not applied to any hosted project by being added.

-- ---------------------------------------------------------------------------
-- Progress
-- ---------------------------------------------------------------------------
create table if not exists public.ueba_risk_pipeline_progress (
  user_id text primary key check (char_length(user_id) between 1 and 128),
  -- completed: scored, alerts and escalations evaluated for score_id.
  -- no_evidence: nothing to score (no observation at or before the run time).
  outcome text not null check (outcome in ('completed', 'no_evidence')),
  score_id uuid references public.ueba_user_risk_scores (id) on delete set null,
  score_revision integer check (score_revision is null or score_revision >= 1),
  config_hash text check (config_hash is null or config_hash ~ '^[0-9a-f]{64}$'),
  -- Evidence watermark (database time, already lowered by the overlap margin
  -- when the candidate scan handed it out). Rows created or episodes updated
  -- after it make the user a candidate again. Never moves backwards.
  checked_at timestamptz not null,
  completed_at timestamptz not null,
  updated_at timestamptz not null,
  constraint ueba_risk_pipeline_progress_shape_check check (
    case outcome
      when 'completed' then score_revision is not null and config_hash is not null
      else score_id is null and score_revision is null and config_hash is null
    end
  )
);

alter table public.ueba_risk_pipeline_progress enable row level security;
revoke all on public.ueba_risk_pipeline_progress from public, anon, authenticated;

-- The candidate scan asks "anything created / updated for this user after the
-- watermark?" per user.
create index if not exists ueba_anomaly_results_user_created_idx
  on public.ueba_anomaly_results (user_id, created_at);
create index if not exists ueba_persistent_anomalies_user_updated_idx
  on public.ueba_persistent_anomalies (user_id, updated_at);
-- Stable keyset order for the alert list.
create index if not exists ueba_behavioral_alerts_created_idx
  on public.ueba_behavioral_alerts (created_at desc, id desc);

-- ---------------------------------------------------------------------------
-- Job: which users need a run
-- ---------------------------------------------------------------------------
-- Walks the distinct users of ueba_anomaly_results in user_id order after
-- p_after (a loose index scan on the (user_id, ...) indexes, at most
-- p_max_scan users per call) and returns those that need the pipeline:
--   * never processed (no progress row);
--   * a result row created, or an episode updated, after the watermark;
--   * the current risk state points at a snapshot (or revision) the pipeline
--     did not carry through all stages -- an interrupted run, a back-fill,
--     or a score written outside the job;
--   * the current state was scored under another configuration than
--     p_config_hash (the active one).
-- -> { users: [text], next_after: text|null, more: bool, checkpoint: timestamptz }
-- checkpoint = clock_timestamp() - p_overlap_seconds, read BEFORE the caller
-- evaluates anything; the caller passes it back to ueba_risk_pipeline_mark.
-- The overlap absorbs rows whose transaction started (created_at) before the
-- scan but committed after it: re-processing is idempotent, missing is not.
create or replace function public.ueba_risk_pipeline_candidates(
  p_after text,
  p_limit integer,
  p_max_scan integer,
  p_overlap_seconds integer,
  p_config_hash text
)
returns jsonb
language plpgsql
volatile -- reads clock_timestamp()
set search_path = public, pg_temp
as $$
declare
  v_checkpoint timestamptz := clock_timestamp() - make_interval(secs => coalesce(p_overlap_seconds, 0));
  v_user text := p_after;
  v_users text[] := '{}';
  v_scanned integer := 0;
  v_progress public.ueba_risk_pipeline_progress%rowtype;
  v_has_progress boolean;
  v_state public.ueba_user_risk_state%rowtype;
  v_has_state boolean;
  v_revision integer;
  v_needed boolean;
begin
  if p_limit is null or p_limit not between 1 and 500
     or p_max_scan is null or p_max_scan not between 1 and 10000
     or p_overlap_seconds is null or p_overlap_seconds not between 0 and 3600
     or (p_after is not null and char_length(p_after) not between 1 and 128)
     or p_config_hash is null or p_config_hash !~ '^[0-9a-f]{64}$' then
    raise exception 'ueba_risk_pipeline_candidates: invalid arguments' using errcode = '22023';
  end if;

  loop
    exit when coalesce(array_length(v_users, 1), 0) >= p_limit or v_scanned >= p_max_scan;
    select r.user_id into v_user
      from public.ueba_anomaly_results r
     where v_user is null or r.user_id > v_user
     order by r.user_id
     limit 1;
    if not found then
      return jsonb_build_object('users', to_jsonb(v_users), 'next_after', null, 'more', false, 'checkpoint', v_checkpoint);
    end if;
    v_scanned := v_scanned + 1;

    select * into v_progress from public.ueba_risk_pipeline_progress where user_id = v_user;
    v_has_progress := found;
    select * into v_state from public.ueba_user_risk_state where user_id = v_user;
    v_has_state := found;

    if not v_has_progress then
      v_needed := true;
    elsif exists (select 1 from public.ueba_anomaly_results r
                   where r.user_id = v_user and r.created_at > v_progress.checked_at)
       or exists (select 1 from public.ueba_persistent_anomalies e
                   where e.user_id = v_user and e.updated_at > v_progress.checked_at) then
      v_needed := true;
    elsif v_has_state then
      select s.revision into v_revision from public.ueba_user_risk_scores s where s.id = v_state.latest_score_id;
      v_needed := v_progress.score_id is distinct from v_state.latest_score_id
               or v_progress.score_revision is distinct from v_revision
               or v_state.config_hash <> p_config_hash;
    else
      v_needed := false;
    end if;

    if v_needed then
      v_users := v_users || v_user;
    end if;
  end loop;

  return jsonb_build_object('users', to_jsonb(v_users), 'next_after', v_user, 'more', true, 'checkpoint', v_checkpoint);
end;
$$;

-- Records a run that carried the user through every stage. The score must be
-- the user's own. checked_at never moves backwards.
create or replace function public.ueba_risk_pipeline_mark(
  p_user_id text,
  p_outcome text,
  p_score_id uuid,
  p_checked_at timestamptz,
  p_now timestamptz
)
returns jsonb
language plpgsql
set search_path = public, pg_temp
as $$
declare
  v_score public.ueba_user_risk_scores%rowtype;
  v_row public.ueba_risk_pipeline_progress%rowtype;
begin
  if p_user_id is null or char_length(p_user_id) not between 1 and 128
     or p_outcome is null or p_outcome not in ('completed', 'no_evidence')
     or p_checked_at is null or p_now is null
     or (p_outcome = 'completed') <> (p_score_id is not null) then
    raise exception 'ueba_risk_pipeline_mark: invalid arguments' using errcode = '22023';
  end if;
  if p_score_id is not null then
    select * into v_score from public.ueba_user_risk_scores where id = p_score_id and user_id = p_user_id;
    if not found then
      raise exception 'ueba_risk_pipeline_mark: score not found for this user' using errcode = 'P0002';
    end if;
  end if;

  insert into public.ueba_risk_pipeline_progress as p (
    user_id, outcome, score_id, score_revision, config_hash, checked_at, completed_at, updated_at
  ) values (
    p_user_id, p_outcome, p_score_id, v_score.revision, v_score.config_hash, p_checked_at, p_now, p_now
  )
  on conflict (user_id) do update
    set outcome = excluded.outcome,
        score_id = excluded.score_id,
        score_revision = excluded.score_revision,
        config_hash = excluded.config_hash,
        checked_at = greatest(p.checked_at, excluded.checked_at),
        completed_at = excluded.completed_at,
        updated_at = excluded.updated_at
  returning * into v_row;
  return to_jsonb(v_row);
end;
$$;

-- Distinct users with stored observations, in user_id order (back-fill --all).
create or replace function public.ueba_risk_pipeline_users(p_after text, p_limit integer)
returns jsonb
language plpgsql
stable
set search_path = public, pg_temp
as $$
declare
  v_user text := p_after;
  v_users text[] := '{}';
begin
  if p_limit is null or p_limit not between 1 and 1000
     or (p_after is not null and char_length(p_after) not between 1 and 128) then
    raise exception 'ueba_risk_pipeline_users: invalid arguments' using errcode = '22023';
  end if;
  loop
    exit when coalesce(array_length(v_users, 1), 0) >= p_limit;
    select r.user_id into v_user
      from public.ueba_anomaly_results r
     where v_user is null or r.user_id > v_user
     order by r.user_id
     limit 1;
    if not found then
      return jsonb_build_object('users', to_jsonb(v_users), 'more', false);
    end if;
    v_users := v_users || v_user;
  end loop;
  return jsonb_build_object('users', to_jsonb(v_users), 'more', true);
end;
$$;

-- The distinct observation instants (occurred_at: the end of each scored
-- local day) of one user in [p_from, p_to), oldest first. These are exactly
-- the instants scoreUser uses as as_of, so a back-fill reproduces the
-- snapshots a daily run would have stored.
-- -> { instants: [timestamptz], more: bool }
create or replace function public.ueba_risk_backfill_instants(
  p_user_id text,
  p_from timestamptz,
  p_to timestamptz,
  p_limit integer
)
returns jsonb
language plpgsql
stable
set search_path = public, pg_temp
as $$
declare
  v_instants timestamptz[];
begin
  if p_user_id is null or char_length(p_user_id) not between 1 and 128
     or p_from is null or p_to is null or p_to <= p_from
     or p_to - p_from > interval '366 days'
     or p_limit is null or p_limit not between 1 and 400 then
    raise exception 'ueba_risk_backfill_instants: invalid arguments' using errcode = '22023';
  end if;
  select coalesce(array_agg(t order by t), '{}') into v_instants from (
    select distinct r.occurred_at as t
      from public.ueba_anomaly_results r
     where r.user_id = p_user_id and r.occurred_at >= p_from and r.occurred_at < p_to
     order by 1
     limit p_limit + 1
  ) x;
  return jsonb_build_object(
    'instants', to_jsonb(v_instants[1:p_limit]),
    'more', coalesce(array_length(v_instants, 1), 0) > p_limit
  );
end;
$$;

-- ---------------------------------------------------------------------------
-- Read API
-- ---------------------------------------------------------------------------
-- All lists: limit 1..500, keyset cursor = the last row's sort key.

-- Current scores, highest first; ties by user_id. Scored users only.
create or replace function public.ueba_api_risk_users(
  p_levels text[],
  p_min_score integer,
  p_limit integer,
  p_after_score integer,
  p_after_user text
)
returns jsonb
language plpgsql
stable
set search_path = public, pg_temp
as $$
begin
  if p_limit is null or p_limit not between 1 and 500
     or (p_min_score is not null and p_min_score not between 0 and 100)
     or ((p_after_score is null) <> (p_after_user is null))
     or (p_levels is not null and not (p_levels <@ array['low', 'medium', 'high', 'critical'])) then
    raise exception 'ueba_api_risk_users: invalid arguments' using errcode = '22023';
  end if;
  return coalesce((
    select jsonb_agg(to_jsonb(x) order by x.score desc, x.user_id asc)
      from (select * from public.ueba_user_risk_state s
     where s.status = 'scored'
       and (p_levels is null or s.risk_level = any (p_levels))
       and (p_min_score is null or s.score >= p_min_score)
       and (p_after_score is null or s.score < p_after_score
            or (s.score = p_after_score and s.user_id > p_after_user))
     order by s.score desc, s.user_id asc
     limit p_limit) x
  ), '[]'::jsonb);
end;
$$;

-- One user's snapshots in [p_from, p_to), newest first.
create or replace function public.ueba_api_risk_history(
  p_user_id text,
  p_from timestamptz,
  p_to timestamptz,
  p_limit integer,
  p_before_ts timestamptz,
  p_before_id uuid
)
returns jsonb
language plpgsql
stable
set search_path = public, pg_temp
as $$
begin
  if p_user_id is null or p_from is null or p_to is null or p_to <= p_from
     or p_to - p_from > interval '366 days'
     or p_limit is null or p_limit not between 1 and 500
     or ((p_before_ts is null) <> (p_before_id is null)) then
    raise exception 'ueba_api_risk_history: invalid arguments' using errcode = '22023';
  end if;
  return coalesce((
    select jsonb_agg(to_jsonb(x) order by x.as_of desc, x.id desc)
      from (select * from public.ueba_user_risk_scores s
     where s.user_id = p_user_id and s.as_of >= p_from and s.as_of < p_to
       and (p_before_ts is null or (s.as_of, s.id) < (p_before_ts, p_before_id))
     order by s.as_of desc, s.id desc
     limit p_limit) x
  ), '[]'::jsonb);
end;
$$;

-- Flagged anomaly rows (SUSPICIOUS / ANOMALOUS) in [p_from, p_to), newest
-- first. p_family: the activity family (activity_type up to the first ':' or
-- '#', as the risk engine's familyOf()).
create or replace function public.ueba_api_anomalies(
  p_from timestamptz,
  p_to timestamptz,
  p_user_id text,
  p_levels text[],
  p_family text,
  p_limit integer,
  p_before_ts timestamptz,
  p_before_id uuid
)
returns jsonb
language plpgsql
stable
set search_path = public, pg_temp
as $$
begin
  if p_from is null or p_to is null or p_to <= p_from or p_to - p_from > interval '90 days'
     or p_limit is null or p_limit not between 1 and 500
     or ((p_before_ts is null) <> (p_before_id is null))
     or (p_levels is not null and not (p_levels <@ array['SUSPICIOUS', 'ANOMALOUS']))
     or (p_family is not null and p_family !~ '^[a-z][a-z0-9_]{0,63}$') then
    raise exception 'ueba_api_anomalies: invalid arguments' using errcode = '22023';
  end if;
  return coalesce((
    select jsonb_agg(to_jsonb(x) order by x.occurred_at desc, x.id desc)
      from (select * from public.ueba_anomaly_results r
     where r.anomaly_level in ('SUSPICIOUS', 'ANOMALOUS')
       and (p_levels is null or r.anomaly_level = any (p_levels))
       and r.occurred_at >= p_from and r.occurred_at < p_to
       and (p_user_id is null or r.user_id = p_user_id)
       and (p_family is null or r.activity_type = p_family
            or left(r.activity_type, char_length(p_family) + 1) in (p_family || ':', p_family || '#'))
       and (p_before_ts is null or (r.occurred_at, r.id) < (p_before_ts, p_before_id))
     order by r.occurred_at desc, r.id desc
     limit p_limit) x
  ), '[]'::jsonb);
end;
$$;

-- Persistence episodes, newest first (created_at: immutable, so pages are stable).
create or replace function public.ueba_api_persistent_anomalies(
  p_statuses text[],
  p_user_id text,
  p_limit integer,
  p_before_ts timestamptz,
  p_before_id uuid
)
returns jsonb
language plpgsql
stable
set search_path = public, pg_temp
as $$
begin
  if p_limit is null or p_limit not between 1 and 500
     or ((p_before_ts is null) <> (p_before_id is null))
     or (p_statuses is not null and not (p_statuses <@ array['TRACKING', 'PERSISTENT', 'RECOVERED', 'EXPIRED'])) then
    raise exception 'ueba_api_persistent_anomalies: invalid arguments' using errcode = '22023';
  end if;
  return coalesce((
    select jsonb_agg(to_jsonb(x) order by x.created_at desc, x.id desc)
      from (select * from public.ueba_persistent_anomalies e
     where (p_statuses is null or e.status = any (p_statuses))
       and (p_user_id is null or e.user_id = p_user_id)
       and (p_before_ts is null or (e.created_at, e.id) < (p_before_ts, p_before_id))
     order by e.created_at desc, e.id desc
     limit p_limit) x
  ), '[]'::jsonb);
end;
$$;

-- Behavioural alerts, newest first (created_at: immutable, so pages are stable).
create or replace function public.ueba_api_alerts(
  p_statuses text[],
  p_severities text[],
  p_triggers text[],
  p_user_id text,
  p_limit integer,
  p_before_ts timestamptz,
  p_before_id uuid
)
returns jsonb
language plpgsql
stable
set search_path = public, pg_temp
as $$
begin
  if p_limit is null or p_limit not between 1 and 500
     or ((p_before_ts is null) <> (p_before_id is null))
     or (p_statuses is not null and not (p_statuses <@ array['open', 'acknowledged', 'resolved', 'dismissed']))
     or (p_severities is not null and not (p_severities <@ array['low', 'medium', 'high', 'critical']))
     or (p_triggers is not null and not (p_triggers <@ array['persistent_anomaly', 'extreme_anomaly', 'risk_threshold', 'risk_escalation'])) then
    raise exception 'ueba_api_alerts: invalid arguments' using errcode = '22023';
  end if;
  return coalesce((
    select jsonb_agg(to_jsonb(x) order by x.created_at desc, x.id desc)
      from (select * from public.ueba_behavioral_alerts a
     where (p_statuses is null or a.status = any (p_statuses))
       and (p_severities is null or a.severity = any (p_severities))
       and (p_triggers is null or a.trigger_type = any (p_triggers))
       and (p_user_id is null or a.user_id = p_user_id)
       and (p_before_ts is null or (a.created_at, a.id) < (p_before_ts, p_before_id))
     order by a.created_at desc, a.id desc
     limit p_limit) x
  ), '[]'::jsonb);
end;
$$;

-- Escalation history in [p_from, p_to) by created_at, newest first.
create or replace function public.ueba_api_escalations(
  p_user_id text,
  p_triggers text[],
  p_from timestamptz,
  p_to timestamptz,
  p_limit integer,
  p_before_ts timestamptz,
  p_before_id uuid
)
returns jsonb
language plpgsql
stable
set search_path = public, pg_temp
as $$
begin
  if p_from is null or p_to is null or p_to <= p_from or p_to - p_from > interval '366 days'
     or p_limit is null or p_limit not between 1 and 500
     or ((p_before_ts is null) <> (p_before_id is null))
     or (p_triggers is not null and not (p_triggers <@ array['level_increase', 'score_jump', 'sustained_critical', 'de_escalation'])) then
    raise exception 'ueba_api_escalations: invalid arguments' using errcode = '22023';
  end if;
  return coalesce((
    select jsonb_agg(to_jsonb(x) order by x.created_at desc, x.id desc)
      from (select * from public.ueba_risk_escalations x
     where (p_user_id is null or x.user_id = p_user_id)
       and (p_triggers is null or x.trigger_type = any (p_triggers))
       and x.created_at >= p_from and x.created_at < p_to
       and (p_before_ts is null or (x.created_at, x.id) < (p_before_ts, p_before_id))
     order by x.created_at desc, x.id desc
     limit p_limit) x
  ), '[]'::jsonb);
end;
$$;

-- Counts for the overview. Bounded: one pass over the state table (one row
-- per user), open alerts, open episodes, and p_trend_days of snapshots.
-- trend: per UTC day of as_of, the distinct users with a high or critical
-- snapshot that day (any configuration). stale_config: current states scored
-- under another configuration than p_config_hash.
create or replace function public.ueba_api_risk_overview(
  p_now timestamptz,
  p_trend_days integer,
  p_config_hash text
)
returns jsonb
language plpgsql
stable
set search_path = public, pg_temp
as $$
declare
  v_since timestamptz;
  v_levels jsonb;
  v_users jsonb;
  v_alerts jsonb;
  v_episodes jsonb;
  v_trend jsonb;
begin
  if p_now is null or p_trend_days is null or p_trend_days not between 1 and 90
     or p_config_hash is null or p_config_hash !~ '^[0-9a-f]{64}$' then
    raise exception 'ueba_api_risk_overview: invalid arguments' using errcode = '22023';
  end if;
  v_since := date_trunc('day', p_now at time zone 'UTC') at time zone 'UTC' - make_interval(days => p_trend_days - 1);

  select jsonb_build_object(
           'low', count(*) filter (where risk_level = 'low'),
           'medium', count(*) filter (where risk_level = 'medium'),
           'high', count(*) filter (where risk_level = 'high'),
           'critical', count(*) filter (where risk_level = 'critical')),
         jsonb_build_object(
           'total', count(*),
           'scored', count(*) filter (where status = 'scored'),
           'insufficient_data', count(*) filter (where status = 'insufficient_data'),
           'stale_config', count(*) filter (where config_hash <> p_config_hash),
           'oldest_as_of', min(as_of),
           'newest_as_of', max(as_of))
    into v_levels, v_users
    from public.ueba_user_risk_state;

  select jsonb_build_object(
           'total', count(*),
           'low', count(*) filter (where severity = 'low'),
           'medium', count(*) filter (where severity = 'medium'),
           'high', count(*) filter (where severity = 'high'),
           'critical', count(*) filter (where severity = 'critical'),
           'acknowledged', count(*) filter (where status = 'acknowledged'))
    into v_alerts
    from public.ueba_behavioral_alerts
   where status in ('open', 'acknowledged');

  select jsonb_build_object(
           'persistent', count(*) filter (where status = 'PERSISTENT'),
           'tracking', count(*) filter (where status = 'TRACKING'))
    into v_episodes
    from public.ueba_persistent_anomalies
   where status in ('TRACKING', 'PERSISTENT');

  select coalesce(jsonb_agg(jsonb_build_object('day', d.day, 'high', coalesce(t.high, 0), 'critical', coalesce(t.critical, 0)) order by d.day), '[]'::jsonb)
    into v_trend
    from (select ((v_since + make_interval(days => g)) at time zone 'UTC')::date as day
            from generate_series(0, p_trend_days - 1) g) d
    left join (
      select (s.as_of at time zone 'UTC')::date as day,
             count(distinct s.user_id) filter (where s.risk_level = 'high') as high,
             count(distinct s.user_id) filter (where s.risk_level = 'critical') as critical
        from public.ueba_user_risk_scores s
       where s.as_of >= v_since and s.as_of < p_now + interval '1 day'
         and s.risk_level in ('high', 'critical')
       group by 1
    ) t on t.day = d.day;

  return jsonb_build_object(
    'levels', v_levels, 'users', v_users, 'open_alerts', v_alerts,
    'active_episodes', v_episodes, 'trend', v_trend, 'trend_days', p_trend_days);
end;
$$;

-- ---------------------------------------------------------------------------
-- Grants: service_role only
-- ---------------------------------------------------------------------------
revoke all on function public.ueba_risk_pipeline_candidates(text, integer, integer, integer, text) from public, anon, authenticated;
revoke all on function public.ueba_risk_pipeline_mark(text, text, uuid, timestamptz, timestamptz) from public, anon, authenticated;
revoke all on function public.ueba_risk_pipeline_users(text, integer) from public, anon, authenticated;
revoke all on function public.ueba_risk_backfill_instants(text, timestamptz, timestamptz, integer) from public, anon, authenticated;
revoke all on function public.ueba_api_risk_users(text[], integer, integer, integer, text) from public, anon, authenticated;
revoke all on function public.ueba_api_risk_history(text, timestamptz, timestamptz, integer, timestamptz, uuid) from public, anon, authenticated;
revoke all on function public.ueba_api_anomalies(timestamptz, timestamptz, text, text[], text, integer, timestamptz, uuid) from public, anon, authenticated;
revoke all on function public.ueba_api_persistent_anomalies(text[], text, integer, timestamptz, uuid) from public, anon, authenticated;
revoke all on function public.ueba_api_alerts(text[], text[], text[], text, integer, timestamptz, uuid) from public, anon, authenticated;
revoke all on function public.ueba_api_escalations(text, text[], timestamptz, timestamptz, integer, timestamptz, uuid) from public, anon, authenticated;
revoke all on function public.ueba_api_risk_overview(timestamptz, integer, text) from public, anon, authenticated;

grant execute on function public.ueba_risk_pipeline_candidates(text, integer, integer, integer, text) to service_role;
grant execute on function public.ueba_risk_pipeline_mark(text, text, uuid, timestamptz, timestamptz) to service_role;
grant execute on function public.ueba_risk_pipeline_users(text, integer) to service_role;
grant execute on function public.ueba_risk_backfill_instants(text, timestamptz, timestamptz, integer) to service_role;
grant execute on function public.ueba_api_risk_users(text[], integer, integer, integer, text) to service_role;
grant execute on function public.ueba_api_risk_history(text, timestamptz, timestamptz, integer, timestamptz, uuid) to service_role;
grant execute on function public.ueba_api_anomalies(timestamptz, timestamptz, text, text[], text, integer, timestamptz, uuid) to service_role;
grant execute on function public.ueba_api_persistent_anomalies(text[], text, integer, timestamptz, uuid) to service_role;
grant execute on function public.ueba_api_alerts(text[], text[], text[], text, integer, timestamptz, uuid) to service_role;
grant execute on function public.ueba_api_escalations(text, text[], timestamptz, timestamptz, integer, timestamptz, uuid) to service_role;
grant execute on function public.ueba_api_risk_overview(timestamptz, integer, text) to service_role;

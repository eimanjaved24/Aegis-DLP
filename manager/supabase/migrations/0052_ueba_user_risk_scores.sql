-- ============================================================================
-- 0052: UEBA-Lite user risk score (UEBA completion, Phase 2)
-- ============================================================================
--
-- An explainable, user-level behavioural risk score from 0 to 100, derived
-- from evidence the pipeline already stored:
--   * public.ueba_anomaly_results      (0047) SUSPICIOUS / ANOMALOUS rows
--   * public.ueba_persistent_anomalies (0048) episodes that were PERSISTENT
-- The score itself is computed in the server (lib/ueba/risk/riskScore.js) so
-- every factor stays readable and testable; this migration stores it and
-- serves the bounded evidence read. See docs/ueba-risk-scoring.md.
--
-- This is NOT the per-event DLP risk_score of the source tables (0022, 0031,
-- 0033, 0035-0038). Nothing here reads that column.
--
-- Tables
--   ueba_user_risk_scores  history: one row per (user, as_of, config_hash).
--                          as_of is an evidence instant (normally the end of
--                          the user's latest scored local day), never the
--                          wall clock, so a rerun over the same evidence finds
--                          the same row. If evidence for that instant changes
--                          (a late anomaly row), the row is re-derived in
--                          place and `revision` is incremented; a rerun over
--                          unchanged evidence (same evidence_hash) writes
--                          nothing. Rows are never deleted by the server.
--   ueba_user_risk_state   one current row per user: the newest snapshot by
--                          as_of. A snapshot older than the current one is
--                          kept as history but never moves the state back.
--
-- Functions (service_role only)
--   ueba_risk_inputs(user, as_of, window_seconds, max_rows)  bounded evidence
--   ueba_risk_store(snapshot jsonb, now)                     atomic write
--
-- Single tenant: one Supabase project is one organisation, as for every other
-- table; there is no tenant column anywhere in the schema.
--
-- RLS / grants: identical to the UEBA detection tables after 0050 -- read for
-- admin / auditor / super_admin (with the MFA mandate), no client writes,
-- anon/public revoked, TRUNCATE etc. revoked from authenticated.
-- Additive and idempotent. Not applied to any hosted project by being added.

-- ---------------------------------------------------------------------------
-- History
-- ---------------------------------------------------------------------------
create table if not exists public.ueba_user_risk_scores (
  id uuid primary key default gen_random_uuid(),

  -- 128, not 256: anomaly rows (0047) cap user_id at 128, and a score is only
  -- ever derived from them.
  user_id text not null check (char_length(user_id) between 1 and 128),
  as_of timestamptz not null,
  window_start timestamptz not null,

  -- scored: at least one classified observation or persistent episode in the
  -- window (a score of 0 then means "observed, nothing unusual").
  -- insufficient_data: nothing classifiable -- no score, never a 0.
  status text not null check (status in ('scored', 'insufficient_data')),
  score smallint check (score is null or score between 0 and 100),
  risk_level text check (risk_level is null or risk_level in ('low', 'medium', 'high', 'critical')),

  -- The level bands in force when this row was calculated (configurable).
  threshold_medium smallint not null,
  threshold_high smallint not null,
  threshold_critical smallint not null,

  raw_score double precision not null check (raw_score >= 0 and raw_score <= 1e308),
  anomaly_component double precision not null check (anomaly_component >= 0 and anomaly_component <= 1e308),
  persistence_component double precision not null check (persistence_component >= 0 and persistence_component <= 1e308),
  diversity_multiplier double precision not null check (diversity_multiplier >= 1 and diversity_multiplier <= 1e308),

  classified_count integer not null check (classified_count >= 0),
  flagged_count integer not null check (flagged_count >= 0),
  anomalous_count integer not null check (anomalous_count >= 0),
  suspicious_count integer not null check (suspicious_count >= 0),
  persistent_episode_count integer not null check (persistent_episode_count >= 0),
  family_count integer not null check (family_count >= 0),

  -- Explanation: per-family totals, top contributors (anomaly ids + numbers),
  -- persistent episodes. Ids and numbers only, never event content.
  components jsonb not null default '{}'::jsonb
    check (jsonb_typeof(components) = 'object' and octet_length(components::text) <= 8192),

  evidence_hash text not null check (evidence_hash ~ '^[0-9a-f]{64}$'),
  scoring_version integer not null check (scoring_version >= 1),
  config_hash text not null check (config_hash ~ '^[0-9a-f]{64}$'),
  revision integer not null default 1 check (revision >= 1),

  calculated_at timestamptz not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),

  constraint ueba_user_risk_scores_window_check check (window_start < as_of),
  constraint ueba_user_risk_scores_bands_check check (
    threshold_medium >= 1 and threshold_medium < threshold_high
    and threshold_high < threshold_critical and threshold_critical <= 100
  ),
  constraint ueba_user_risk_scores_counts_check check (
    flagged_count = anomalous_count + suspicious_count
    and flagged_count <= classified_count
  ),
  -- scored rows are complete; insufficient rows carry no score and no evidence
  constraint ueba_user_risk_scores_complete_check check (
    case status
      when 'scored' then score is not null and risk_level is not null
      else score is null and risk_level is null and raw_score = 0
           and classified_count = 0 and persistent_episode_count = 0
    end
  ),
  -- the level always agrees with the score and the bands it was decided on
  constraint ueba_user_risk_scores_level_matches_score_check check (
    case risk_level
      when 'critical' then score >= threshold_critical
      when 'high' then score >= threshold_high and score < threshold_critical
      when 'medium' then score >= threshold_medium and score < threshold_high
      when 'low' then score < threshold_medium
      else true
    end
  ),
  -- one row per user, evidence instant and configuration
  constraint ueba_user_risk_scores_snapshot_key unique (user_id, as_of, config_hash)
);

-- "this user's history, newest first"
create index if not exists ueba_user_risk_scores_user_time_idx
  on public.ueba_user_risk_scores (user_id, as_of desc);

-- "all scores in a period" (overview trend)
create index if not exists ueba_user_risk_scores_time_idx
  on public.ueba_user_risk_scores (as_of desc);

-- ---------------------------------------------------------------------------
-- Current state, one row per user
-- ---------------------------------------------------------------------------
create table if not exists public.ueba_user_risk_state (
  user_id text primary key check (char_length(user_id) between 1 and 128),
  latest_score_id uuid not null references public.ueba_user_risk_scores (id) on delete cascade,

  status text not null check (status in ('scored', 'insufficient_data')),
  score smallint check (score is null or score between 0 and 100),
  risk_level text check (risk_level is null or risk_level in ('low', 'medium', 'high', 'critical')),
  as_of timestamptz not null,
  scoring_version integer not null check (scoring_version >= 1),
  config_hash text not null check (config_hash ~ '^[0-9a-f]{64}$'),

  -- as_of of the first snapshot at the current level (null without a level)
  level_since timestamptz,

  -- the state this row replaced when it last moved to a new snapshot
  previous_status text check (previous_status is null or previous_status in ('scored', 'insufficient_data')),
  previous_score smallint check (previous_score is null or previous_score between 0 and 100),
  previous_level text check (previous_level is null or previous_level in ('low', 'medium', 'high', 'critical')),
  previous_as_of timestamptz,

  updated_at timestamptz not null,

  constraint ueba_user_risk_state_complete_check check (
    case status
      when 'scored' then score is not null and risk_level is not null and level_since is not null
      else score is null and risk_level is null and level_since is null
    end
  ),
  constraint ueba_user_risk_state_level_since_check check (level_since is null or level_since <= as_of),
  constraint ueba_user_risk_state_previous_check check (previous_as_of is null or previous_as_of <= as_of)
);

-- leaderboard: highest current score first
create index if not exists ueba_user_risk_state_score_idx
  on public.ueba_user_risk_state (score desc nulls last, user_id);

create index if not exists ueba_user_risk_state_level_idx
  on public.ueba_user_risk_state (risk_level);

-- ---------------------------------------------------------------------------
-- RLS and grants (same rule as 0050)
-- ---------------------------------------------------------------------------
alter table public.ueba_user_risk_scores enable row level security;
alter table public.ueba_user_risk_state enable row level security;

drop policy if exists "admin/auditor/super_admin can read ueba_user_risk_scores" on public.ueba_user_risk_scores;
create policy "admin/auditor/super_admin can read ueba_user_risk_scores"
  on public.ueba_user_risk_scores
  for select
  to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());

drop policy if exists "admin/auditor/super_admin can read ueba_user_risk_state" on public.ueba_user_risk_state;
create policy "admin/auditor/super_admin can read ueba_user_risk_state"
  on public.ueba_user_risk_state
  for select
  to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());

revoke all privileges on table public.ueba_user_risk_scores from anon;
revoke all privileges on table public.ueba_user_risk_scores from public;
revoke all privileges on table public.ueba_user_risk_state from anon;
revoke all privileges on table public.ueba_user_risk_state from public;
revoke insert, update, delete, truncate on table public.ueba_user_risk_scores from authenticated;
revoke insert, update, delete, truncate on table public.ueba_user_risk_state from authenticated;

-- ---------------------------------------------------------------------------
-- ueba_risk_inputs: the evidence one score is computed from, as of p_as_of.
--
-- Returns jsonb:
--   { user_id, as_of, window_start,
--     classified_count   NORMAL + SUSPICIOUS + ANOMALOUS rows in the window
--     flagged_total      SUSPICIOUS + ANOMALOUS rows in the window
--     truncated          flagged_total > p_max_rows
--     flagged   [ { id, activity_type, occurred_at, anomaly_level, absolute_score,
--                   threshold_suspicious, threshold_anomalous, sample_count, method } ]
--     episodes  [ { id, activity_type, status, first_detected_at, last_detected_at,
--                   became_persistent_at, closed_at, window_seconds,
--                   persistence_trigger_at } ] }
-- Window: window_start < occurred_at <= as_of (same convention as 0048).
--
-- "Persistent as of T": became_persistent_at and closed_at are evaluation
-- times (p_now of ueba_evaluate_persistence), not evidence times. The
-- evidence that made an episode persistent is the newest member added in or
-- before that evaluation (members are added with added_at = p_now in the same
-- call). An episode counts at T only when ALL of:
--   1. that evidence is <= T                      (it was persistent by T)
--   2. closed_at is null or > T                   (it was not closed by T)
--   3. last_detected_at > T - window_seconds      (its own rolling window
--      still holds a qualifying anomaly at T)
-- Rule 3 is the engine's own expiry rule (0048: no qualifying anomaly left in
-- the window -> EXPIRED) applied at T, using the episode's own window. Without
-- it, an episode nothing re-evaluates -- the activity stopped being observed
-- and the opt-in sweeper is off -- would stay PERSISTENT and count forever.
-- The boundary matches 0048 (a row at exactly T - window is outside).
-- A closure is an evaluation time too, so an episode closed a few hours after
-- T still counts at T: conservative, and still deterministic.
-- Mirrored exactly by acceptEpisode() in lib/ueba/risk/riskScore.js.
-- ---------------------------------------------------------------------------
create or replace function public.ueba_risk_inputs(
  p_user_id text,
  p_as_of timestamptz,
  p_window_seconds integer,
  p_max_rows integer
)
returns jsonb
language plpgsql
stable
set search_path = public, pg_temp
as $$
declare
  v_window_start timestamptz;
  v_classified integer;
  v_flagged_total integer;
  v_flagged jsonb;
  v_episodes jsonb;
begin
  if p_user_id is null or char_length(p_user_id) not between 1 and 128 then
    raise exception 'ueba_risk_inputs: user_id must be 1-128 characters' using errcode = '22023';
  end if;
  if p_as_of is null then
    raise exception 'ueba_risk_inputs: p_as_of is required' using errcode = '22023';
  end if;
  if p_window_seconds is null or p_window_seconds not between 86400 and 7776000 then
    raise exception 'ueba_risk_inputs: window must be 1 to 90 days' using errcode = '22023';
  end if;
  if p_max_rows is null or p_max_rows not between 1 and 10000 then
    raise exception 'ueba_risk_inputs: max rows must be 1 to 10000' using errcode = '22023';
  end if;

  v_window_start := p_as_of - make_interval(secs => p_window_seconds);

  select count(*) filter (where anomaly_level in ('NORMAL', 'SUSPICIOUS', 'ANOMALOUS')),
         count(*) filter (where anomaly_level in ('SUSPICIOUS', 'ANOMALOUS'))
    into v_classified, v_flagged_total
    from public.ueba_anomaly_results
   where user_id = p_user_id
     and occurred_at > v_window_start
     and occurred_at <= p_as_of;

  -- Newest first, so a truncated read keeps the evidence that weighs most.
  select coalesce(jsonb_agg(f order by f.occurred_at desc, f.id), '[]'::jsonb)
    into v_flagged
    from (
      select r.id, r.activity_type, r.occurred_at, r.anomaly_level, r.absolute_score,
             r.threshold_suspicious, r.threshold_anomalous, r.sample_count, r.method
        from public.ueba_anomaly_results r
       where r.user_id = p_user_id
         and r.anomaly_level in ('SUSPICIOUS', 'ANOMALOUS')
         and r.occurred_at > v_window_start
         and r.occurred_at <= p_as_of
       order by r.occurred_at desc, r.id
       limit p_max_rows
    ) f;

  select coalesce(jsonb_agg(e order by e.activity_type, e.id), '[]'::jsonb)
    into v_episodes
    from (
      select p.id, p.activity_type, p.status, p.first_detected_at, p.last_detected_at,
             p.became_persistent_at, p.closed_at, p.window_seconds,
             t.trigger_at as persistence_trigger_at
        from public.ueba_persistent_anomalies p
        cross join lateral (
          select max(r.occurred_at) as trigger_at
            from public.ueba_persistent_anomaly_members m
            join public.ueba_anomaly_results r on r.id = m.anomaly_result_id
           where m.persistence_id = p.id
             and m.added_at <= p.became_persistent_at
        ) t
       where p.user_id = p_user_id
         and p.became_persistent_at is not null
         and p.first_detected_at <= p_as_of
         and (p.closed_at is null or p.closed_at > p_as_of)
         and p.last_detected_at > p_as_of - make_interval(secs => p.window_seconds)
         and t.trigger_at is not null
         and t.trigger_at <= p_as_of
       order by p.activity_type, p.id
       limit 200
    ) e;

  return jsonb_build_object(
    'user_id', p_user_id,
    'as_of', p_as_of,
    'window_start', v_window_start,
    'classified_count', v_classified,
    'flagged_total', v_flagged_total,
    'truncated', v_flagged_total > p_max_rows,
    'flagged', v_flagged,
    'episodes', v_episodes
  );
end;
$$;

-- ---------------------------------------------------------------------------
-- ueba_risk_store: write one computed snapshot and move the user's state.
--
-- One transaction, serialised per user by an advisory lock:
--   1. snapshot key (user_id, as_of, config_hash):
--        absent                    -> insert (revision 1)
--        present, same evidence    -> nothing (a rerun cannot change anything)
--        present, other evidence   -> re-derive in place, revision + 1
--   2. state: moves to this snapshot only if as_of >= the current as_of
--      (never backwards) and something actually changed.
-- Returns jsonb:
--   { snapshot, snapshot_changed, state_changed,
--     previous: state before (null for a first score), current: state after }
-- p_now stamps created_at/updated_at; the function never reads the clock.
-- ---------------------------------------------------------------------------
create or replace function public.ueba_risk_store(p_snapshot jsonb, p_now timestamptz)
returns jsonb
language plpgsql
set search_path = public, pg_temp
as $$
declare
  v_user text;
  v_as_of timestamptz;
  v_config text;
  v_evidence text;
  v_existing public.ueba_user_risk_scores%rowtype;
  v_snap public.ueba_user_risk_scores%rowtype;
  v_snap_changed boolean := false;
  v_state public.ueba_user_risk_state%rowtype;
  v_has_state boolean;
  v_new_state public.ueba_user_risk_state%rowtype;
  v_state_changed boolean := false;
  v_level_since timestamptz;
begin
  if p_snapshot is null or jsonb_typeof(p_snapshot) <> 'object' then
    raise exception 'ueba_risk_store: snapshot must be a json object' using errcode = '22023';
  end if;
  if p_now is null then
    raise exception 'ueba_risk_store: p_now is required' using errcode = '22023';
  end if;
  v_user := p_snapshot ->> 'user_id';
  v_as_of := (p_snapshot ->> 'as_of')::timestamptz;
  v_config := p_snapshot ->> 'config_hash';
  v_evidence := p_snapshot ->> 'evidence_hash';
  if v_user is null or char_length(v_user) not between 1 and 128 or v_as_of is null
     or v_config is null or v_evidence is null then
    raise exception 'ueba_risk_store: user_id, as_of, config_hash and evidence_hash are required' using errcode = '22023';
  end if;
  if jsonb_typeof(coalesce(p_snapshot -> 'components', '{}'::jsonb)) <> 'object' then
    raise exception 'ueba_risk_store: components must be a json object' using errcode = '22023';
  end if;

  perform pg_advisory_xact_lock(hashtextextended('ueba_risk' || chr(31) || v_user, 0));

  select * into v_existing
    from public.ueba_user_risk_scores
   where user_id = v_user and as_of = v_as_of and config_hash = v_config;

  if not found then
    insert into public.ueba_user_risk_scores (
      user_id, as_of, window_start, status, score, risk_level,
      threshold_medium, threshold_high, threshold_critical,
      raw_score, anomaly_component, persistence_component, diversity_multiplier,
      classified_count, flagged_count, anomalous_count, suspicious_count,
      persistent_episode_count, family_count, components,
      evidence_hash, scoring_version, config_hash, revision,
      calculated_at, created_at, updated_at
    ) values (
      v_user, v_as_of, (p_snapshot ->> 'window_start')::timestamptz, p_snapshot ->> 'status',
      (p_snapshot ->> 'score')::smallint, p_snapshot ->> 'risk_level',
      (p_snapshot ->> 'threshold_medium')::smallint, (p_snapshot ->> 'threshold_high')::smallint,
      (p_snapshot ->> 'threshold_critical')::smallint,
      (p_snapshot ->> 'raw_score')::double precision, (p_snapshot ->> 'anomaly_component')::double precision,
      (p_snapshot ->> 'persistence_component')::double precision, (p_snapshot ->> 'diversity_multiplier')::double precision,
      (p_snapshot ->> 'classified_count')::integer, (p_snapshot ->> 'flagged_count')::integer,
      (p_snapshot ->> 'anomalous_count')::integer, (p_snapshot ->> 'suspicious_count')::integer,
      (p_snapshot ->> 'persistent_episode_count')::integer, (p_snapshot ->> 'family_count')::integer,
      coalesce(p_snapshot -> 'components', '{}'::jsonb),
      v_evidence, (p_snapshot ->> 'scoring_version')::integer, v_config, 1,
      (p_snapshot ->> 'calculated_at')::timestamptz, p_now, p_now
    ) returning * into v_snap;
    v_snap_changed := true;
  elsif v_existing.evidence_hash = v_evidence then
    v_snap := v_existing;
  else
    update public.ueba_user_risk_scores
       set window_start = (p_snapshot ->> 'window_start')::timestamptz,
           status = p_snapshot ->> 'status',
           score = (p_snapshot ->> 'score')::smallint,
           risk_level = p_snapshot ->> 'risk_level',
           threshold_medium = (p_snapshot ->> 'threshold_medium')::smallint,
           threshold_high = (p_snapshot ->> 'threshold_high')::smallint,
           threshold_critical = (p_snapshot ->> 'threshold_critical')::smallint,
           raw_score = (p_snapshot ->> 'raw_score')::double precision,
           anomaly_component = (p_snapshot ->> 'anomaly_component')::double precision,
           persistence_component = (p_snapshot ->> 'persistence_component')::double precision,
           diversity_multiplier = (p_snapshot ->> 'diversity_multiplier')::double precision,
           classified_count = (p_snapshot ->> 'classified_count')::integer,
           flagged_count = (p_snapshot ->> 'flagged_count')::integer,
           anomalous_count = (p_snapshot ->> 'anomalous_count')::integer,
           suspicious_count = (p_snapshot ->> 'suspicious_count')::integer,
           persistent_episode_count = (p_snapshot ->> 'persistent_episode_count')::integer,
           family_count = (p_snapshot ->> 'family_count')::integer,
           components = coalesce(p_snapshot -> 'components', '{}'::jsonb),
           evidence_hash = v_evidence,
           scoring_version = (p_snapshot ->> 'scoring_version')::integer,
           revision = v_existing.revision + 1,
           calculated_at = (p_snapshot ->> 'calculated_at')::timestamptz,
           updated_at = p_now
     where id = v_existing.id
    returning * into v_snap;
    v_snap_changed := true;
  end if;

  select * into v_state from public.ueba_user_risk_state where user_id = v_user;
  v_has_state := found;

  if v_has_state and v_state.as_of > v_snap.as_of then
    -- an older instant (back-fill or late rerun): history only
    null;
  elsif v_has_state and v_state.latest_score_id = v_snap.id and not v_snap_changed then
    -- rerun over unchanged evidence
    null;
  else
    if v_snap.risk_level is null then
      v_level_since := null;
    elsif v_has_state and v_state.risk_level is not distinct from v_snap.risk_level and v_state.level_since is not null then
      v_level_since := v_state.level_since;
    else
      v_level_since := v_snap.as_of;
    end if;

    if not v_has_state then
      insert into public.ueba_user_risk_state (
        user_id, latest_score_id, status, score, risk_level, as_of, scoring_version, config_hash,
        level_since, previous_status, previous_score, previous_level, previous_as_of, updated_at
      ) values (
        v_user, v_snap.id, v_snap.status, v_snap.score, v_snap.risk_level, v_snap.as_of,
        v_snap.scoring_version, v_snap.config_hash, v_level_since, null, null, null, null, p_now
      ) returning * into v_new_state;
    elsif v_state.latest_score_id = v_snap.id then
      -- the same instant was re-derived: the "previous" state is unchanged
      update public.ueba_user_risk_state
         set status = v_snap.status, score = v_snap.score, risk_level = v_snap.risk_level,
             scoring_version = v_snap.scoring_version, level_since = v_level_since, updated_at = p_now
       where user_id = v_user
      returning * into v_new_state;
    else
      update public.ueba_user_risk_state
         set latest_score_id = v_snap.id, status = v_snap.status, score = v_snap.score,
             risk_level = v_snap.risk_level, as_of = v_snap.as_of,
             scoring_version = v_snap.scoring_version, config_hash = v_snap.config_hash,
             level_since = v_level_since,
             previous_status = v_state.status, previous_score = v_state.score,
             previous_level = v_state.risk_level, previous_as_of = v_state.as_of,
             updated_at = p_now
       where user_id = v_user
      returning * into v_new_state;
    end if;
    v_state_changed := true;
  end if;

  if not v_state_changed and v_has_state then
    v_new_state := v_state;
  elsif not v_state_changed then
    v_new_state := null;
  end if;

  return jsonb_build_object(
    'snapshot', to_jsonb(v_snap),
    'snapshot_changed', v_snap_changed,
    'state_changed', v_state_changed,
    'previous', case when v_has_state then to_jsonb(v_state) else null end,
    'current', case when v_new_state.user_id is null then null else to_jsonb(v_new_state) end
  );
end;
$$;

revoke all on function public.ueba_risk_inputs(text, timestamptz, integer, integer) from public, anon, authenticated;
revoke all on function public.ueba_risk_store(jsonb, timestamptz) from public, anon, authenticated;
grant execute on function public.ueba_risk_inputs(text, timestamptz, integer, integer) to service_role;
grant execute on function public.ueba_risk_store(jsonb, timestamptz) to service_role;

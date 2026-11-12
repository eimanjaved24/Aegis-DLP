-- ============================================================================
-- 0039: UEBA-Lite anomaly results (Round 2 -- anomaly detection)
-- ============================================================================
--
-- One row per classified observation produced by the anomaly detector
-- (manager/server/src/lib/ueba/anomalyDetector.js). It is the input the
-- later persistent-anomaly round reads: how many anomalies a user produced,
-- how many in the last X hours, how many in a row, for the same activity, and
-- when the most recent one was.
--
-- Numbering: this file is deliberately 0039. 0037 and 0038 are left free for
-- migrations being written in parallel; the migration runner (and the test
-- helper) apply files in filename order, so the gap is harmless. If this is
-- merged after another migration took 0039, renumber this file.
--
-- What is stored (minimum needed to query and explain a result):
--   * identity + time: user_id, activity_type, occurred_at (the observation
--     time, or the end of its window), optional window_start/window_end
--   * the numbers the decision used: observed value, baseline mean/sigma,
--     sample_count, deviation, the signed z_score and the primary score the
--     level was decided on, plus the thresholds used and where they came from
--   * the anomaly_level and, for the non-classified levels, a short reason code
--   Never raw event content: only numbers and codes.
--
-- Every level is stored, including NORMAL, INSUFFICIENT_DATA and ZERO_VARIANCE.
-- "Consecutive anomalies" is only answerable if the normal observations that
-- break a streak are on record too, and a missing baseline must be visible as
-- such rather than as a gap. INVALID_INPUT results are stored when they still
-- carry an identity and a time; ones without are the caller's to log.
--
-- Integrity enforced here, not just in code:
--   * the level always matches its score and thresholds (an ANOMALOUS row
--     cannot hold a score below its own anomalous threshold)
--   * classified rows are complete; non-classified rows carry no score
--   * no NaN or +/-Infinity in any number
--   * one row per (user_id, activity_type, occurred_at): re-processing the
--     same observation cannot double-count (first classification wins)
--
-- source_event_id is a plain nullable uuid with no foreign key, so it can
-- point at the canonical UEBA event table without this migration depending on
-- it. No retention/pruning, same as every other event table at this point.
--
-- RLS / grants: same as 0025/0031 -- authenticated + session_meets_role_
-- requirements() read, no anon/authenticated write policy, explicit REVOKE of
-- the default anon/public grants (see 0020). Only the server (service-role
-- client) writes. Additive and idempotent.

create table if not exists public.ueba_anomaly_results (
  id uuid primary key default gen_random_uuid(),

  user_id text not null check (char_length(user_id) between 1 and 128),
  activity_type text not null check (char_length(activity_type) between 1 and 128),

  occurred_at timestamptz not null,
  window_start timestamptz,
  window_end timestamptz,

  observed_value double precision check (observed_value is null or observed_value between -1e308 and 1e308),
  baseline_mean double precision check (baseline_mean is null or baseline_mean between -1e308 and 1e308),
  baseline_standard_deviation double precision
    check (baseline_standard_deviation is null or (baseline_standard_deviation >= 0 and baseline_standard_deviation <= 1e308)),
  sample_count integer check (sample_count is null or sample_count >= 0),
  deviation double precision check (deviation is null or deviation between -1e308 and 1e308),
  deviation_direction text check (deviation_direction is null or deviation_direction in ('above', 'below', 'equal')),

  z_score double precision check (z_score is null or z_score between -1e308 and 1e308),
  method text check (method is null or method in ('zscore', 'robust_z')),
  primary_score double precision check (primary_score is null or primary_score between -1e308 and 1e308),
  absolute_score double precision check (absolute_score is null or (absolute_score >= 0 and absolute_score <= 1e308)),

  anomaly_level text not null check (
    anomaly_level in ('NORMAL', 'SUSPICIOUS', 'ANOMALOUS', 'INSUFFICIENT_DATA', 'ZERO_VARIANCE', 'INVALID_INPUT')
  ),
  threshold_suspicious double precision check (threshold_suspicious is null or (threshold_suspicious > 0 and threshold_suspicious <= 1e308)),
  threshold_anomalous double precision check (threshold_anomalous is null or threshold_anomalous <= 1e308),
  threshold_source text check (threshold_source is null or threshold_source in ('default', 'activity_override')),
  reason text check (reason is null or char_length(reason) <= 80),

  source_event_id uuid,
  calculated_at timestamptz not null,
  created_at timestamptz not null default now(),

  -- a window is both ends or neither, and not backwards
  constraint ueba_anomaly_results_window_check check (
    (window_start is null) = (window_end is null)
    and (window_start is null or window_start <= window_end)
  ),
  constraint ueba_anomaly_results_thresholds_check check (
    (threshold_suspicious is null) = (threshold_anomalous is null)
    and (threshold_suspicious is null or threshold_anomalous > threshold_suspicious)
  ),
  -- classified rows are complete
  constraint ueba_anomaly_results_classified_complete_check check (
    anomaly_level not in ('NORMAL', 'SUSPICIOUS', 'ANOMALOUS')
    or (
      primary_score is not null and absolute_score is not null and method is not null
      and threshold_suspicious is not null and threshold_source is not null
      and absolute_score = abs(primary_score)
    )
  ),
  -- non-classified rows carry no score: a missing baseline is not a number
  constraint ueba_anomaly_results_unclassified_no_score_check check (
    anomaly_level in ('NORMAL', 'SUSPICIOUS', 'ANOMALOUS')
    or (primary_score is null and absolute_score is null)
  ),
  -- the level must agree with the score and the thresholds it was decided on
  constraint ueba_anomaly_results_level_matches_score_check check (
    case anomaly_level
      when 'ANOMALOUS' then absolute_score >= threshold_anomalous
      when 'SUSPICIOUS' then absolute_score >= threshold_suspicious and absolute_score < threshold_anomalous
      when 'NORMAL' then absolute_score < threshold_suspicious
      else true
    end
  )
);

-- Re-processing the same observation must not double-count. The server
-- inserts with ON CONFLICT (user_id, activity_type, occurred_at) DO NOTHING.
create unique index if not exists ueba_anomaly_results_observation_key
  on public.ueba_anomaly_results (user_id, activity_type, occurred_at);

-- "everything for this user, newest first" across activities
create index if not exists ueba_anomaly_results_user_time_idx
  on public.ueba_anomaly_results (user_id, occurred_at desc);

-- "recent anomalies" without scanning the (much larger) normal rows
create index if not exists ueba_anomaly_results_flagged_time_idx
  on public.ueba_anomaly_results (occurred_at desc)
  where anomaly_level in ('SUSPICIOUS', 'ANOMALOUS');

alter table public.ueba_anomaly_results enable row level security;

drop policy if exists "authenticated users can read ueba_anomaly_results" on public.ueba_anomaly_results;
drop policy if exists "admin/auditor/super_admin can read ueba_anomaly_results" on public.ueba_anomaly_results;
create policy "admin/auditor/super_admin can read ueba_anomaly_results"
  on public.ueba_anomaly_results
  for select
  to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());

revoke all privileges on table public.ueba_anomaly_results from anon;
revoke all privileges on table public.ueba_anomaly_results from public;
-- Reads are restricted to admin / auditor / super_admin (see 0050); no client writes at all.
revoke insert, update, delete, truncate on table public.ueba_anomaly_results from authenticated;

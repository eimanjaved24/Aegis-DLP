-- ============================================================================
-- 0054: UEBA-Lite behavioural risk escalation (UEBA completion, Phase 4)
-- ============================================================================
--
-- Records, append-only and verified against stored history, when a person's
-- behavioural risk (Phase 2, 0052) needs a higher level of attention, and
-- raises a 'risk_escalation' behavioural alert (Phase 3, 0053) for it.
-- See docs/ueba-risk-escalation.md.
--
-- Evidence: two stored snapshots of ueba_user_risk_scores -- "to" (named by
-- the caller) and "from", which this function derives itself: the user's
-- latest snapshot under the SAME config_hash with an earlier as_of (none for
-- a first score). Nothing about the transition is trusted from the caller.
--
-- Triggers (master plan section 11; parameters from the policy, stored on
-- every row):
--   level_increase      to is scored, rank(to) > rank(from) (no earlier scored
--                       level counts as rank 0), to >= min_escalation_level
--                       key 'level:' || to_level || ':' || to_score_id
--   score_jump          to.score - from.score >= jump_points and
--                       to.as_of - from.as_of <= jump_days
--                       key 'jump:' || from_score_id || ':' || to_score_id
--   sustained_critical  to is the user's CURRENT snapshot, critical, and
--                       to.as_of - level_since >= sustained_days (evidence time,
--                       never wall-clock time); once per critical period
--                       key 'sustained:' || level_since || ':' || user
--   de_escalation       both scored, rank(to) < rank(from); history only
--                       key 'deesc:' || to_level || ':' || to_score_id
--
-- What happens to the alert (alert_effect), decided here under the lock:
--   none        de_escalation: history only; open alerts are left untouched
--   covered     level_increase / score_jump whose transition is an entry into
--               a level Phase 3 already alerts on (risk_threshold,
--               >= risk_alert_min_level): history only, linked to that
--               risk_threshold alert when it exists -- one notification per
--               event (owner decision)
--   suppressed  an alerting escalation of the same user and trigger lies
--               within cooldown_hours, measured between the snapshots'
--               as_of (evidence time, so reruns agree) -- the row is kept,
--               only the alert is skipped (owner decision)
--   created | grouped | severity_raised
--               the outcome of ueba_alert_upsert for the 'risk_escalation'
--               alert (one open per user; severity = to_level, critical for
--               sustained_critical; bridge notification on create and rise)
--
-- Append-only: a guard trigger refuses DELETE and every UPDATE except
-- (a) finalising the alert link of a row inserted 'pending' in the same
-- transaction and (b) foreign keys being set null when the referenced score
-- or alert is deleted. A deferred constraint trigger refuses to commit a
-- 'pending' row. (TRUNCATE is not a client privilege; it stays available to
-- the database owner for maintenance.)
--
-- Phase 3 objects changed (additively):
--   ueba_behavioral_alerts / _occurrences trigger_type checks: the live
--     0053 lists restated in full + 'risk_escalation' only
--   ueba_behavioral_alerts_activity_check: risk_escalation is user-level
--   ueba_behavioral_alert_occurrences.escalation_id (new, nullable)
--   ueba_alert_upsert: one new branch for 'risk_escalation'; every existing
--     branch is unchanged. That branch accepts only an escalation row that
--     is still 'pending', i.e. one being recorded in this same transaction,
--     so it cannot be called directly to fabricate an escalation alert.
-- No new values in alerts / notification_rules / audit_logs: the bridge row
-- reuses 'ueba_behavioral_alert'; automated escalations are recorded in
-- ueba_risk_escalations (source 'system'), and triage of the resulting alert
-- is audited by ueba_alert_transition (0053).
-- Re-running 0053 by hand after this migration would restore its older
-- function and lists (and fail once risk_escalation rows exist) -- inherent
-- to the restate pattern; migrations run once, in order.
--
-- Single tenant: one Supabase project is one organisation; no tenant column.
-- RLS / grants: UEBA read rule (admin / auditor / super_admin, MFA mandate),
-- no client writes, anon/public revoked, functions service_role only.
-- Additive and idempotent. Not applied to any hosted project by being added.

-- ---------------------------------------------------------------------------
-- Escalation history
-- ---------------------------------------------------------------------------
create table if not exists public.ueba_risk_escalations (
  id uuid primary key default gen_random_uuid(),

  user_id text not null check (char_length(user_id) between 1 and 128),
  trigger_type text not null check (trigger_type in ('level_increase', 'score_jump', 'sustained_critical', 'de_escalation')),
  escalation_key text not null check (char_length(escalation_key) between 1 and 300),
  -- the escalation alert's severity (to_level; critical for sustained);
  -- null for de_escalation, which never alerts
  severity text check (severity is null or severity in ('low', 'medium', 'high', 'critical')),

  -- the transition, copied from the two snapshots (the ids may be set null
  -- by a history clean-up; the copied values stay)
  from_score_id uuid references public.ueba_user_risk_scores (id) on delete set null,
  from_status text check (from_status is null or from_status in ('scored', 'insufficient_data')),
  from_level text check (from_level is null or from_level in ('low', 'medium', 'high', 'critical')),
  from_score smallint check (from_score is null or from_score between 0 and 100),
  from_as_of timestamptz,
  to_score_id uuid references public.ueba_user_risk_scores (id) on delete set null,
  to_status text not null check (to_status in ('scored', 'insufficient_data')),
  to_level text check (to_level is null or to_level in ('low', 'medium', 'high', 'critical')),
  to_score smallint check (to_score is null or to_score between 0 and 100),
  to_as_of timestamptz not null,
  delta smallint check (delta is null or delta between -100 and 100),
  -- start of the critical period (sustained_critical)
  level_since timestamptz,
  scoring_version integer not null check (scoring_version >= 1),
  config_hash text not null check (config_hash ~ '^[0-9a-f]{64}$'),

  -- the policy the decision was made under
  policy_version integer not null check (policy_version >= 1),
  policy_hash text not null check (policy_hash ~ '^[0-9a-f]{64}$'),
  policy jsonb not null check (jsonb_typeof(policy) = 'object' and octet_length(policy::text) <= 2048),
  risk_alert_min_level text not null check (risk_alert_min_level in ('high', 'critical')),

  -- codes and numbers only: never event content, never the person's name
  summary text not null check (char_length(summary) between 1 and 1000),
  details jsonb not null default '{}'::jsonb check (
    jsonb_typeof(details) = 'object' and octet_length(details::text) <= 4096
  ),

  alert_id uuid references public.ueba_behavioral_alerts (id) on delete set null,
  alert_effect text not null check (alert_effect in (
    'pending', 'created', 'grouped', 'severity_raised', 'covered', 'suppressed', 'none'
  )),
  -- automated evaluation; there is no manual escalation in this phase
  source text not null default 'system' check (source = 'system'),
  created_at timestamptz not null,

  constraint ueba_risk_escalations_key unique (escalation_key),
  constraint ueba_risk_escalations_from_check check (
    (from_status is null) = (from_as_of is null)
    and (from_as_of is null or from_as_of < to_as_of)
    and (from_status is not null or (from_level is null and from_score is null))
  ),
  constraint ueba_risk_escalations_to_check check (
    (to_status = 'scored') = (to_score is not null and to_level is not null)
  ),
  constraint ueba_risk_escalations_delta_matches_check check (
    delta is null or (from_score is not null and to_score is not null and delta = to_score - from_score)
  ),
  -- de-escalation never alerts; every other trigger has a severity
  constraint ueba_risk_escalations_effect_check check (
    (trigger_type = 'de_escalation') = (alert_effect = 'none')
    and (trigger_type = 'de_escalation') = (severity is null)
  ),
  constraint ueba_risk_escalations_shape_check check (
    case trigger_type
      when 'level_increase' then to_level is not null and severity = to_level
      when 'score_jump' then delta is not null and to_level is not null and severity = to_level
      when 'sustained_critical' then to_level = 'critical' and level_since is not null
                                     and level_since <= to_as_of and severity = 'critical'
      else from_level is not null and to_level is not null           -- de_escalation
    end
  )
);

create index if not exists ueba_risk_escalations_user_idx
  on public.ueba_risk_escalations (user_id, created_at desc);
create index if not exists ueba_risk_escalations_time_idx
  on public.ueba_risk_escalations (created_at desc);
-- cooldown lookup
create index if not exists ueba_risk_escalations_cooldown_idx
  on public.ueba_risk_escalations (user_id, trigger_type, to_as_of);

-- Append-only guard (see header).
create or replace function public.ueba_risk_escalations_guard()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
declare
  v_keep text[] := array['alert_id', 'alert_effect', 'from_score_id', 'to_score_id'];
begin
  if tg_op = 'DELETE' then
    raise exception 'ueba_risk_escalations is append-only' using errcode = '55000';
  end if;
  if (to_jsonb(new) - v_keep) is distinct from (to_jsonb(old) - v_keep) then
    raise exception 'ueba_risk_escalations is append-only' using errcode = '55000';
  end if;
  -- references may only ever be cleared (their target was deleted)
  if (new.from_score_id is distinct from old.from_score_id and new.from_score_id is not null)
     or (new.to_score_id is distinct from old.to_score_id and new.to_score_id is not null) then
    raise exception 'ueba_risk_escalations is append-only' using errcode = '55000';
  end if;
  if new.alert_effect is distinct from old.alert_effect then
    -- finalising a row recorded in this transaction
    if old.alert_effect <> 'pending' or new.alert_effect not in ('created', 'grouped', 'severity_raised') then
      raise exception 'ueba_risk_escalations is append-only' using errcode = '55000';
    end if;
  elsif new.alert_id is distinct from old.alert_id and new.alert_id is not null then
    raise exception 'ueba_risk_escalations is append-only' using errcode = '55000';
  end if;
  return new;
end;
$$;

drop trigger if exists ueba_risk_escalations_append_only on public.ueba_risk_escalations;
create trigger ueba_risk_escalations_append_only
  before update or delete on public.ueba_risk_escalations
  for each row execute function public.ueba_risk_escalations_guard();

-- A row is inserted 'pending' and finalised in the same transaction; this
-- makes it impossible to commit one that was not.
create or replace function public.ueba_risk_escalations_no_pending()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
begin
  if exists (select 1 from public.ueba_risk_escalations where id = new.id and alert_effect = 'pending') then
    raise exception 'ueba_risk_escalations: a pending escalation cannot be committed' using errcode = '23514';
  end if;
  return null;
end;
$$;

drop trigger if exists ueba_risk_escalations_no_pending on public.ueba_risk_escalations;
create constraint trigger ueba_risk_escalations_no_pending
  after insert or update on public.ueba_risk_escalations
  deferrable initially deferred
  for each row execute function public.ueba_risk_escalations_no_pending();

-- ---------------------------------------------------------------------------
-- Phase 3 alerts: accept the risk_escalation trigger (live 0053 lists
-- restated in full + the one new value)
-- ---------------------------------------------------------------------------
alter table public.ueba_behavioral_alerts drop constraint if exists ueba_behavioral_alerts_trigger_type_check;
alter table public.ueba_behavioral_alerts add constraint ueba_behavioral_alerts_trigger_type_check
  check (trigger_type in ('persistent_anomaly', 'extreme_anomaly', 'risk_threshold',
                          'risk_escalation'));

alter table public.ueba_behavioral_alert_occurrences drop constraint if exists ueba_behavioral_alert_occurrences_trigger_type_check;
alter table public.ueba_behavioral_alert_occurrences add constraint ueba_behavioral_alert_occurrences_trigger_type_check
  check (trigger_type in ('persistent_anomaly', 'extreme_anomaly', 'risk_threshold',
                          'risk_escalation'));

-- user-level triggers have no activity; behaviour-level ones always do
alter table public.ueba_behavioral_alerts drop constraint if exists ueba_behavioral_alerts_activity_check;
alter table public.ueba_behavioral_alerts add constraint ueba_behavioral_alerts_activity_check
  check ((trigger_type in ('risk_threshold', 'risk_escalation')) = (activity_type = ''));

alter table public.ueba_behavioral_alert_occurrences
  add column if not exists escalation_id uuid references public.ueba_risk_escalations (id) on delete set null;

-- ---------------------------------------------------------------------------
-- RLS and grants (same rule as 0050 / 0052 / 0053)
-- ---------------------------------------------------------------------------
alter table public.ueba_risk_escalations enable row level security;

drop policy if exists "admin/auditor/super_admin can read ueba_risk_escalations" on public.ueba_risk_escalations;
create policy "admin/auditor/super_admin can read ueba_risk_escalations"
  on public.ueba_risk_escalations
  for select
  to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());

revoke all privileges on table public.ueba_risk_escalations from anon;
revoke all privileges on table public.ueba_risk_escalations from public;
revoke insert, update, delete, truncate on table public.ueba_risk_escalations from authenticated;

-- ---------------------------------------------------------------------------
-- ueba_alert_upsert (0053) + the risk_escalation branch. Every other branch
-- and step is byte-for-byte the 0053 logic.
-- ---------------------------------------------------------------------------
create or replace function public.ueba_alert_upsert(p_candidate jsonb, p_now timestamptz)
returns jsonb
language plpgsql
set search_path = public, pg_temp
as $$
declare
  v_user text;
  v_trigger text;
  v_severity text;
  v_title text;
  v_summary text;
  v_details jsonb;
  v_activity text := '';
  v_dedupe text;
  v_evidence_at timestamptz;
  v_persistence_id uuid;
  v_anomaly_id uuid;
  v_escalation_id uuid;
  v_occurrence_score_id uuid;
  v_risk_level text;
  v_state public.ueba_user_risk_state;
  v_episode public.ueba_persistent_anomalies;
  v_anomaly public.ueba_anomaly_results;
  v_escalation public.ueba_risk_escalations;
  v_alert public.ueba_behavioral_alerts;
  v_existing uuid;
  v_notification uuid;
  v_outcome text;
begin
  if p_candidate is null or jsonb_typeof(p_candidate) <> 'object' then
    raise exception 'ueba_alert_upsert: candidate must be an object' using errcode = '22023';
  end if;
  if p_now is null then
    raise exception 'ueba_alert_upsert: p_now is required' using errcode = '22023';
  end if;
  v_user := p_candidate ->> 'user_id';
  v_trigger := p_candidate ->> 'trigger_type';
  v_severity := p_candidate ->> 'severity';
  v_title := p_candidate ->> 'title';
  v_summary := p_candidate ->> 'summary';
  v_details := coalesce(p_candidate -> 'details', '{}'::jsonb);
  if v_user is null or char_length(v_user) not between 1 and 128 then
    raise exception 'ueba_alert_upsert: user_id must be 1-128 characters' using errcode = '22023';
  end if;
  if v_trigger is null or v_trigger not in ('persistent_anomaly', 'extreme_anomaly', 'risk_threshold', 'risk_escalation') then
    raise exception 'ueba_alert_upsert: unknown trigger_type' using errcode = '22023';
  end if;
  if v_severity is null or public.ueba_alert_severity_rank(v_severity) is null then
    raise exception 'ueba_alert_upsert: unknown severity' using errcode = '22023';
  end if;
  if jsonb_typeof(v_details) <> 'object' then
    raise exception 'ueba_alert_upsert: details must be an object' using errcode = '22023';
  end if;

  perform pg_advisory_xact_lock(hashtextextended('ueba_alert' || chr(31) || v_user, 0));

  select * into v_state from public.ueba_user_risk_state where user_id = v_user;

  -- Resolve and verify the evidence; derive key, activity and evidence time.
  if v_trigger = 'persistent_anomaly' then
    begin
      v_persistence_id := (p_candidate ->> 'persistence_id')::uuid;
    exception when invalid_text_representation then
      raise exception 'ueba_alert_upsert: persistence_id must be a uuid' using errcode = '22023';
    end;
    if v_persistence_id is null then
      raise exception 'ueba_alert_upsert: persistence_id is required' using errcode = '22023';
    end if;
    select * into v_episode from public.ueba_persistent_anomalies where id = v_persistence_id;
    if not found or v_episode.user_id <> v_user or v_episode.became_persistent_at is null then
      raise exception 'ueba_alert_upsert: no persistent episode of this user with that id' using errcode = 'P0002';
    end if;
    v_activity := v_episode.activity_type;
    v_evidence_at := v_episode.became_persistent_at;
    v_dedupe := 'persistent:' || v_episode.id::text;
  elsif v_trigger = 'extreme_anomaly' then
    begin
      v_anomaly_id := (p_candidate ->> 'anomaly_result_id')::uuid;
    exception when invalid_text_representation then
      raise exception 'ueba_alert_upsert: anomaly_result_id must be a uuid' using errcode = '22023';
    end;
    if v_anomaly_id is null then
      raise exception 'ueba_alert_upsert: anomaly_result_id is required' using errcode = '22023';
    end if;
    select * into v_anomaly from public.ueba_anomaly_results where id = v_anomaly_id;
    if not found or v_anomaly.user_id <> v_user or v_anomaly.anomaly_level <> 'ANOMALOUS'
       or v_anomaly.absolute_score is null or v_anomaly.threshold_anomalous is null
       or v_anomaly.absolute_score < v_anomaly.threshold_anomalous then
      raise exception 'ueba_alert_upsert: no ANOMALOUS result of this user with that id' using errcode = 'P0002';
    end if;
    v_activity := v_anomaly.activity_type;
    v_evidence_at := v_anomaly.occurred_at;
    v_dedupe := 'extreme:' || v_anomaly.id::text;
  elsif v_trigger = 'risk_escalation' then
    -- Phase 4 (0054): only an escalation being recorded in THIS transaction
    -- by ueba_escalation_record (still 'pending'); a committed one never is.
    begin
      v_escalation_id := (p_candidate ->> 'escalation_id')::uuid;
    exception when invalid_text_representation then
      raise exception 'ueba_alert_upsert: escalation_id must be a uuid' using errcode = '22023';
    end;
    if v_escalation_id is null then
      raise exception 'ueba_alert_upsert: escalation_id is required' using errcode = '22023';
    end if;
    select * into v_escalation from public.ueba_risk_escalations where id = v_escalation_id;
    if not found or v_escalation.user_id <> v_user or v_escalation.alert_effect <> 'pending' then
      raise exception 'ueba_alert_upsert: no escalation of this user awaiting an alert' using errcode = 'P0002';
    end if;
    if v_escalation.severity is distinct from v_severity then
      raise exception 'ueba_alert_upsert: severity must be the escalation''s severity' using errcode = '22023';
    end if;
    v_evidence_at := v_escalation.to_as_of;
    v_occurrence_score_id := v_escalation.to_score_id;
    v_dedupe := 'escalation:' || v_escalation.id::text;
  else
    v_risk_level := p_candidate ->> 'risk_level';
    if v_risk_level is null or v_risk_level not in ('high', 'critical') then
      raise exception 'ueba_alert_upsert: risk_level must be high or critical' using errcode = '22023';
    end if;
    -- the user's CURRENT state must be at that level (no alert for a level
    -- the user has already left)
    if v_state.user_id is null or v_state.status <> 'scored' or v_state.risk_level is distinct from v_risk_level
       or v_state.level_since is null then
      raise exception 'ueba_alert_upsert: the current risk state is not at that level' using errcode = 'P0002';
    end if;
    v_evidence_at := v_state.as_of;
    -- user last: level and time have fixed formats, so the key is unambiguous
    v_dedupe := 'risk:' || v_risk_level || ':'
      || to_char(v_state.level_since at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || ':' || v_user;
  end if;

  -- Already recorded: nothing to do, whatever happened to the alert since.
  select alert_id into v_existing from public.ueba_behavioral_alert_occurrences where dedupe_key = v_dedupe;
  if found then
    return jsonb_build_object('outcome', 'duplicate', 'alert_id', v_existing, 'dedupe_key', v_dedupe,
                              'notification_alert_id', null);
  end if;

  select * into v_alert
    from public.ueba_behavioral_alerts
   where user_id = v_user and trigger_type = v_trigger and activity_type = v_activity
     and status in ('open', 'acknowledged')
   for update;

  if found then
    -- Group into the open alert; severity only ever rises.
    if public.ueba_alert_severity_rank(v_severity) > public.ueba_alert_severity_rank(v_alert.severity) then
      v_outcome := 'severity_raised';
      v_notification := public.ueba_alert_notify(v_severity, true, p_now);
    else
      v_outcome := 'grouped';
    end if;
    update public.ueba_behavioral_alerts
       set last_seen_at = greatest(last_seen_at, v_evidence_at),
           first_seen_at = least(first_seen_at, v_evidence_at),
           occurrence_count = occurrence_count + 1,
           severity = case when v_outcome = 'severity_raised' then v_severity else severity end,
           notification_alert_id = coalesce(v_notification, notification_alert_id),
           updated_at = p_now
     where id = v_alert.id;
  else
    if v_title is null or char_length(v_title) not between 1 and 200
       or v_summary is null or char_length(v_summary) not between 1 and 1000 then
      raise exception 'ueba_alert_upsert: title (1-200) and summary (1-1000) are required' using errcode = '22023';
    end if;
    v_outcome := 'created';
    v_notification := public.ueba_alert_notify(v_severity, false, p_now);
    insert into public.ueba_behavioral_alerts (
      user_id, trigger_type, activity_type, severity, status, title, summary, dedupe_key,
      first_seen_at, last_seen_at, occurrence_count,
      risk_score_id, risk_status, risk_score, risk_level, risk_as_of, scoring_version, config_hash,
      persistence_id, notification_alert_id, created_at, updated_at
    ) values (
      v_user, v_trigger, v_activity, v_severity, 'open', v_title, v_summary, v_dedupe,
      v_evidence_at, v_evidence_at, 1,
      v_state.latest_score_id, v_state.status, v_state.score, v_state.risk_level, v_state.as_of,
      v_state.scoring_version, v_state.config_hash,
      v_persistence_id, v_notification, p_now, p_now
    )
    returning * into v_alert;
  end if;

  insert into public.ueba_behavioral_alert_occurrences (
    dedupe_key, alert_id, trigger_type, severity, evidence_at,
    persistence_id, anomaly_result_id, risk_score_id, escalation_id, details, effect, created_at
  ) values (
    v_dedupe, v_alert.id, v_trigger, v_severity, v_evidence_at,
    v_persistence_id, v_anomaly_id, coalesce(v_occurrence_score_id, v_state.latest_score_id), v_escalation_id,
    v_details, v_outcome, p_now
  );

  return jsonb_build_object('outcome', v_outcome, 'alert_id', v_alert.id, 'dedupe_key', v_dedupe,
                            'notification_alert_id', v_notification);
end;
$$;

-- ---------------------------------------------------------------------------
-- ueba_escalation_record: verify and record one escalation candidate.
--
-- p_candidate jsonb:
--   { user_id, trigger_type, to_score_id,
--     from_score_id         the predecessor the server saw (null for none);
--                           must equal the one derived here, so a snapshot
--                           stored in between makes the candidate stale
--     policy: { version, hash, min_escalation_level, jump_points, jump_days,
--               sustained_days, cooldown_hours }
--     risk_alert_min_level  Phase 3's riskMinLevel ('high' | 'critical')
--     title, summary, details }
-- One transaction, serialised per user by the same advisory lock as
-- ueba_alert_upsert / ueba_alert_transition.
-- Returns jsonb:
--   { outcome: 'recorded' | 'duplicate', escalation_id, escalation_key,
--     alert_effect, alert_id, notification_alert_id }
-- Raises 22023 for a malformed candidate or policy, P0002 when the snapshots
-- are missing, belong to someone else, are stale, or do not qualify.
-- ---------------------------------------------------------------------------
create or replace function public.ueba_escalation_record(p_candidate jsonb, p_now timestamptz)
returns jsonb
language plpgsql
set search_path = public, pg_temp
as $$
declare
  v_user text;
  v_trigger text;
  v_to_id uuid;
  v_from_id uuid;
  v_policy jsonb;
  v_policy_version integer;
  v_policy_hash text;
  v_min_level text;
  v_jump_points numeric;
  v_jump_days numeric;
  v_sustained_days numeric;
  v_cooldown_hours numeric;
  v_risk_min text;
  v_title text;
  v_summary text;
  v_details jsonb;
  v_to public.ueba_user_risk_scores;
  v_from public.ueba_user_risk_scores;
  v_has_from boolean;
  v_state public.ueba_user_risk_state;
  v_to_rank integer;
  v_from_rank integer;
  v_entry boolean;
  v_delta integer;
  v_level_since timestamptz;
  v_severity text;
  v_key text;
  v_existing public.ueba_risk_escalations;
  v_escalation public.ueba_risk_escalations;
  v_effect text;
  v_alert_id uuid;
  v_notification uuid;
  v_result jsonb;
  v_risk_since timestamptz;
begin
  if p_candidate is null or jsonb_typeof(p_candidate) <> 'object' then
    raise exception 'ueba_escalation_record: candidate must be an object' using errcode = '22023';
  end if;
  if p_now is null then
    raise exception 'ueba_escalation_record: p_now is required' using errcode = '22023';
  end if;
  v_user := p_candidate ->> 'user_id';
  v_trigger := p_candidate ->> 'trigger_type';
  v_title := p_candidate ->> 'title';
  v_summary := p_candidate ->> 'summary';
  v_details := coalesce(p_candidate -> 'details', '{}'::jsonb);
  v_policy := p_candidate -> 'policy';
  v_risk_min := p_candidate ->> 'risk_alert_min_level';
  if v_user is null or char_length(v_user) not between 1 and 128 then
    raise exception 'ueba_escalation_record: user_id must be 1-128 characters' using errcode = '22023';
  end if;
  if v_trigger is null or v_trigger not in ('level_increase', 'score_jump', 'sustained_critical', 'de_escalation') then
    raise exception 'ueba_escalation_record: unknown trigger_type' using errcode = '22023';
  end if;
  if jsonb_typeof(v_details) <> 'object' then
    raise exception 'ueba_escalation_record: details must be an object' using errcode = '22023';
  end if;
  if v_title is null or char_length(v_title) not between 1 and 200
     or v_summary is null or char_length(v_summary) not between 1 and 1000 then
    raise exception 'ueba_escalation_record: title (1-200) and summary (1-1000) are required' using errcode = '22023';
  end if;
  if v_risk_min is null or v_risk_min not in ('high', 'critical') then
    raise exception 'ueba_escalation_record: risk_alert_min_level must be high or critical' using errcode = '22023';
  end if;
  begin
    v_to_id := (p_candidate ->> 'to_score_id')::uuid;
    v_from_id := (p_candidate ->> 'from_score_id')::uuid;
  exception when invalid_text_representation then
    raise exception 'ueba_escalation_record: score ids must be uuids' using errcode = '22023';
  end;
  if v_to_id is null then
    raise exception 'ueba_escalation_record: to_score_id is required' using errcode = '22023';
  end if;

  -- The policy: same bounds as escalationPolicy.js.
  if v_policy is null or jsonb_typeof(v_policy) <> 'object' then
    raise exception 'ueba_escalation_record: policy must be an object' using errcode = '22023';
  end if;
  begin
    v_policy_version := (v_policy ->> 'version')::integer;
    v_jump_points := (v_policy ->> 'jump_points')::numeric;
    v_jump_days := (v_policy ->> 'jump_days')::numeric;
    v_sustained_days := (v_policy ->> 'sustained_days')::numeric;
    v_cooldown_hours := (v_policy ->> 'cooldown_hours')::numeric;
  exception when invalid_text_representation or numeric_value_out_of_range then
    raise exception 'ueba_escalation_record: policy values must be numbers' using errcode = '22023';
  end;
  v_policy_hash := v_policy ->> 'hash';
  v_min_level := v_policy ->> 'min_escalation_level';
  if v_policy_version is null or v_policy_version < 1
     or v_policy_hash is null or v_policy_hash !~ '^[0-9a-f]{64}$'
     or v_min_level is null or v_min_level not in ('medium', 'high', 'critical')
     or v_jump_points is null or v_jump_points <> trunc(v_jump_points) or v_jump_points not between 1 and 100
     or v_jump_days is null or v_jump_days <= 0 or v_jump_days > 90
     or v_sustained_days is null or v_sustained_days <= 0 or v_sustained_days > 90
     or v_cooldown_hours is null or v_cooldown_hours < 0 or v_cooldown_hours > 720 then
    raise exception 'ueba_escalation_record: invalid policy' using errcode = '22023';
  end if;

  perform pg_advisory_xact_lock(hashtextextended('ueba_alert' || chr(31) || v_user, 0));

  select * into v_to from public.ueba_user_risk_scores where id = v_to_id;
  if not found or v_to.user_id <> v_user then
    raise exception 'ueba_escalation_record: no risk snapshot of this user with that id' using errcode = 'P0002';
  end if;
  -- The predecessor is derived here, never taken from the caller.
  select * into v_from
    from public.ueba_user_risk_scores
   where user_id = v_user and config_hash = v_to.config_hash and as_of < v_to.as_of
   order by as_of desc
   limit 1;
  v_has_from := found;
  if (v_has_from and v_from_id is distinct from v_from.id) or (not v_has_from and v_from_id is not null) then
    raise exception 'ueba_escalation_record: the previous snapshot is not the one evaluated (stale candidate)' using errcode = 'P0002';
  end if;
  select * into v_state from public.ueba_user_risk_state where user_id = v_user;

  v_to_rank := coalesce(public.ueba_alert_severity_rank(v_to.risk_level), 0);
  v_from_rank := case when v_has_from then coalesce(public.ueba_alert_severity_rank(v_from.risk_level), 0) else 0 end;
  v_entry := v_to.status = 'scored' and v_to_rank > v_from_rank;
  v_delta := case when v_has_from and v_from.score is not null and v_to.score is not null
                  then v_to.score - v_from.score end;

  if v_trigger = 'level_increase' then
    if not (v_entry and v_to_rank >= public.ueba_alert_severity_rank(v_min_level)) then
      raise exception 'ueba_escalation_record: no level increase to the minimum level' using errcode = 'P0002';
    end if;
    v_severity := v_to.risk_level;
    v_key := 'level:' || v_to.risk_level || ':' || v_to.id::text;
  elsif v_trigger = 'score_jump' then
    if not (v_delta is not null and v_delta >= v_jump_points
            and v_to.as_of - v_from.as_of <= make_interval(secs => v_jump_days * 86400)) then
      raise exception 'ueba_escalation_record: no score jump within the policy' using errcode = 'P0002';
    end if;
    v_severity := v_to.risk_level;
    v_key := 'jump:' || v_from.id::text || ':' || v_to.id::text;
  elsif v_trigger = 'sustained_critical' then
    if not (v_state.user_id is not null and v_state.latest_score_id = v_to.id
            and v_to.risk_level = 'critical' and v_state.risk_level = 'critical'
            and v_state.level_since is not null
            and v_to.as_of - v_state.level_since >= make_interval(secs => v_sustained_days * 86400)) then
      raise exception 'ueba_escalation_record: not critical for the sustained period' using errcode = 'P0002';
    end if;
    v_level_since := v_state.level_since;
    v_severity := 'critical';
    -- once per critical period; user last (fixed-format time before it)
    v_key := 'sustained:' || to_char(v_level_since at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || ':' || v_user;
  else
    if not (v_has_from and v_from.status = 'scored' and v_to.status = 'scored' and v_to_rank < v_from_rank) then
      raise exception 'ueba_escalation_record: no level decrease' using errcode = 'P0002';
    end if;
    v_severity := null;
    v_key := 'deesc:' || v_to.risk_level || ':' || v_to.id::text;
  end if;

  -- Already recorded: nothing to do.
  select * into v_existing from public.ueba_risk_escalations where escalation_key = v_key;
  if found then
    return jsonb_build_object('outcome', 'duplicate', 'escalation_id', v_existing.id, 'escalation_key', v_key,
                              'alert_effect', v_existing.alert_effect, 'alert_id', v_existing.alert_id,
                              'notification_alert_id', null);
  end if;

  if v_trigger = 'de_escalation' then
    v_effect := 'none';
  elsif v_trigger in ('level_increase', 'score_jump') and v_entry
        and v_to_rank >= public.ueba_alert_severity_rank(v_risk_min) then
    -- Phase 3's risk_threshold alert covers this level entry.
    v_effect := 'covered';
    v_risk_since := case when v_state.latest_score_id = v_to.id and v_state.risk_level = v_to.risk_level
                         then v_state.level_since else v_to.as_of end;
    select alert_id into v_alert_id
      from public.ueba_behavioral_alert_occurrences
     where dedupe_key = 'risk:' || v_to.risk_level || ':'
             || to_char(v_risk_since at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || ':' || v_user;
  elsif v_cooldown_hours > 0 and exists (
    select 1 from public.ueba_risk_escalations e
     where e.user_id = v_user and e.trigger_type = v_trigger
       and e.alert_effect in ('created', 'grouped', 'severity_raised')
       and e.to_as_of > v_to.as_of - make_interval(secs => v_cooldown_hours * 3600)
       and e.to_as_of < v_to.as_of + make_interval(secs => v_cooldown_hours * 3600)
  ) then
    v_effect := 'suppressed';
  else
    v_effect := 'pending';
  end if;

  insert into public.ueba_risk_escalations (
    user_id, trigger_type, escalation_key, severity,
    from_score_id, from_status, from_level, from_score, from_as_of,
    to_score_id, to_status, to_level, to_score, to_as_of, delta, level_since,
    scoring_version, config_hash, policy_version, policy_hash, policy, risk_alert_min_level,
    summary, details, alert_id, alert_effect, source, created_at
  ) values (
    v_user, v_trigger, v_key, v_severity,
    case when v_has_from then v_from.id end, case when v_has_from then v_from.status end,
    case when v_has_from then v_from.risk_level end, case when v_has_from then v_from.score end,
    case when v_has_from then v_from.as_of end,
    v_to.id, v_to.status, v_to.risk_level, v_to.score, v_to.as_of, v_delta, v_level_since,
    v_to.scoring_version, v_to.config_hash, v_policy_version, v_policy_hash,
    jsonb_build_object('version', v_policy_version, 'min_escalation_level', v_min_level,
                       'jump_points', v_jump_points, 'jump_days', v_jump_days,
                       'sustained_days', v_sustained_days, 'cooldown_hours', v_cooldown_hours),
    v_risk_min, v_summary, v_details, v_alert_id, v_effect, 'system', p_now
  )
  returning * into v_escalation;

  if v_effect = 'pending' then
    v_result := public.ueba_alert_upsert(jsonb_build_object(
      'user_id', v_user, 'trigger_type', 'risk_escalation', 'severity', v_severity,
      'escalation_id', v_escalation.id, 'title', v_title, 'summary', v_summary,
      'details', v_details || jsonb_build_object('escalation_trigger', v_trigger)
    ), p_now);
    update public.ueba_risk_escalations
       set alert_id = (v_result ->> 'alert_id')::uuid,
           alert_effect = v_result ->> 'outcome'
     where id = v_escalation.id
    returning * into v_escalation;
    v_notification := (v_result ->> 'notification_alert_id')::uuid;
  end if;

  return jsonb_build_object('outcome', 'recorded', 'escalation_id', v_escalation.id, 'escalation_key', v_key,
                            'alert_effect', v_escalation.alert_effect, 'alert_id', v_escalation.alert_id,
                            'notification_alert_id', v_notification);
end;
$$;

revoke all on function public.ueba_risk_escalations_guard() from public, anon, authenticated;
revoke all on function public.ueba_risk_escalations_no_pending() from public, anon, authenticated;
revoke all on function public.ueba_alert_upsert(jsonb, timestamptz) from public, anon, authenticated;
revoke all on function public.ueba_escalation_record(jsonb, timestamptz) from public, anon, authenticated;
grant execute on function public.ueba_alert_upsert(jsonb, timestamptz) to service_role;
grant execute on function public.ueba_escalation_record(jsonb, timestamptz) to service_role;

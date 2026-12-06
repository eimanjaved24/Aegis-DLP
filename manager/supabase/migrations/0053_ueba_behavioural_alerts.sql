-- ============================================================================
-- 0053: UEBA-Lite behavioural alerts (UEBA completion, Phase 3)
-- ============================================================================
--
-- Turns qualifying, already-stored UEBA conditions into person-level alerts
-- that admins and auditors review. See docs/ueba-behavioral-alerts.md.
--
-- Why a dedicated table (master plan section 10.1):
--   * incidents.endpoint_id is NOT NULL; a behavioural alert concerns a person
--     across devices. No incident is created for a UEBA alert.
--   * public.alerts is readable by every signed-in role, read_only included,
--     and is delivered verbatim to email/webhook channels. UEBA detail (who,
--     which behaviour, which score) must stay behind the UEBA read rule.
-- So the case lives here; public.alerts only receives a thin, NON-IDENTIFYING
-- notification row ("bridge") so the Alert Center bell, realtime and
-- lib/notifier.js keep working without exposing anyone.
--
-- Triggers (all derived from stored rows; the server proposes, this
-- migration verifies against the stored evidence):
--   persistent_anomaly  an episode of 0048 that became PERSISTENT
--                       dedupe 'persistent:' || episode id      (once, ever)
--   extreme_anomaly     one ANOMALOUS result of 0047 far past its threshold
--                       dedupe 'extreme:' || anomaly result id  (once, ever)
--   risk_threshold      the user's current risk level (0052 state) is high or
--                       critical; dedupe 'risk:' || level || ':' ||
--                       level_since || ':' || user  (once per entry into the
--                       level)
--   ('risk_escalation' is Phase 4 and is added by its own migration.)
--
-- Deduplication and grouping:
--   ueba_behavioral_alert_occurrences  one row per dedupe key, ever. A
--     condition already recorded is a no-op, whatever the alert's status --
--     so reruns and concurrent evaluations never repeat an alert.
--   While an alert of the same (user, trigger, activity) group is open or
--     acknowledged, a NEW condition is added to it as another occurrence
--     (last_seen_at, occurrence_count, severity = max) instead of opening a
--     second alert. A partial unique index enforces one open alert per group.
--
-- Lifecycle: open -> acknowledged -> resolved | dismissed;
--            open -> resolved | dismissed (acknowledging is optional);
--            resolved | dismissed -> open (reopen, refused while another
--            alert of the same group is open).
--   Every change is made by ueba_alert_transition, which checks the actor is
--   an admin or super_admin and writes the audit_logs row in the same
--   transaction (actions 'ueba.alert_acknowledge|resolve|dismiss|reopen').
--
-- Notification bridge: one public.alerts row (type 'ueba_behavioral_alert')
--   when an alert is created and each time an open alert's severity rises.
--   Its message names no person, behaviour or score.
--
-- Allowed-value restatements (drop-then-add, as 0019 and 0046 do). Each list
-- below is the FULL current list, read from the live definitions of the
-- latest migrations that set them, plus the new values only:
--   alerts_type_check                    0019 + 'ueba_behavioral_alert'
--   notification_rules_alert_type_check  0017 + 'ueba_behavioral_alert'
--     (the two older alert types it has never accepted are NOT added here --
--      master plan R12; that would be a behaviour change of its own)
--   audit_logs_action_check              0046 + 'ueba.alert_acknowledge',
--     'ueba.alert_resolve', 'ueba.alert_dismiss', 'ueba.alert_reopen'
--   Note: re-running 0017/0019/0046 by hand AFTER rows with the new values
--   exist would fail -- inherent to the restate pattern; migrations run once.
--
-- Single tenant: one Supabase project is one organisation; no tenant column.
-- RLS / grants: UEBA read rule (admin / auditor / super_admin, MFA mandate),
-- no client writes, anon/public revoked, functions service_role only.
-- Additive and idempotent. Not applied to any hosted project by being added.

-- ---------------------------------------------------------------------------
-- Alerts
-- ---------------------------------------------------------------------------
create table if not exists public.ueba_behavioral_alerts (
  id uuid primary key default gen_random_uuid(),

  -- 128: the subjects of 0047/0048/0052 rows, which alerts are derived from.
  user_id text not null check (char_length(user_id) between 1 and 128),
  trigger_type text not null check (trigger_type in ('persistent_anomaly', 'extreme_anomaly', 'risk_threshold')),
  -- grouping: '' for user-level triggers (risk_threshold)
  activity_type text not null default '' check (char_length(activity_type) <= 128),
  severity text not null check (severity in ('low', 'medium', 'high', 'critical')),
  status text not null default 'open' check (status in ('open', 'acknowledged', 'resolved', 'dismissed')),

  -- codes and counts only: never event content, never the person's name
  title text not null check (char_length(title) between 1 and 200),
  summary text not null check (char_length(summary) between 1 and 1000),

  -- the condition that opened the alert (also its first occurrence)
  dedupe_key text not null check (char_length(dedupe_key) between 1 and 300),
  first_seen_at timestamptz not null,
  last_seen_at timestamptz not null,
  occurrence_count integer not null default 1 check (occurrence_count >= 1),

  -- the user's risk context when the alert was created (0052), copied so the
  -- alert stays interpretable after a config change or history clean-up
  risk_score_id uuid references public.ueba_user_risk_scores (id) on delete set null,
  risk_status text check (risk_status is null or risk_status in ('scored', 'insufficient_data')),
  risk_score smallint check (risk_score is null or risk_score between 0 and 100),
  risk_level text check (risk_level is null or risk_level in ('low', 'medium', 'high', 'critical')),
  risk_as_of timestamptz,
  scoring_version integer check (scoring_version is null or scoring_version >= 1),
  config_hash text check (config_hash is null or config_hash ~ '^[0-9a-f]{64}$'),

  -- the first episode for persistent_anomaly (all evidence ids: occurrences)
  persistence_id uuid references public.ueba_persistent_anomalies (id) on delete set null,
  -- the latest non-identifying bridge row in public.alerts
  notification_alert_id uuid references public.alerts (id) on delete set null,

  acknowledged_at timestamptz,
  acknowledged_by uuid references public.profiles (id) on delete set null,
  resolved_at timestamptz,
  resolved_by uuid references public.profiles (id) on delete set null,
  resolution text check (resolution is null or resolution in ('true_positive', 'benign', 'false_positive')),
  resolution_note text check (resolution_note is null or char_length(resolution_note) between 1 and 2000),

  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),

  constraint ueba_behavioral_alerts_dedupe_key unique (dedupe_key),
  constraint ueba_behavioral_alerts_seen_order_check check (first_seen_at <= last_seen_at),
  -- user-level triggers have no activity; behaviour-level ones always do
  constraint ueba_behavioral_alerts_activity_check check (
    (trigger_type = 'risk_threshold') = (activity_type = '')
  ),
  -- status, timestamps, actors and resolution agree (as 0048 does for episodes)
  constraint ueba_behavioral_alerts_lifecycle_check check (
    case status
      when 'open' then acknowledged_at is null and resolved_at is null
                   and resolution is null and resolution_note is null
      when 'acknowledged' then acknowledged_at is not null and resolved_at is null
                   and resolution is null and resolution_note is null
      when 'resolved' then resolved_at is not null and resolution is not null
      else resolved_at is not null and resolution is null      -- dismissed
    end
  ),
  constraint ueba_behavioral_alerts_actor_check check (
    (acknowledged_at is not null or acknowledged_by is null)
    and (resolved_at is not null or resolved_by is null)
  ),
  constraint ueba_behavioral_alerts_risk_context_check check (
    (risk_status is null) = (risk_as_of is null)
    and (risk_status = 'scored') = (risk_score is not null and risk_level is not null)
  )
);

-- One open (or acknowledged) alert per user + trigger + activity.
create unique index if not exists ueba_behavioral_alerts_one_open_key
  on public.ueba_behavioral_alerts (user_id, trigger_type, activity_type)
  where status in ('open', 'acknowledged');

-- Triage queue and per-person history.
create index if not exists ueba_behavioral_alerts_queue_idx
  on public.ueba_behavioral_alerts (status, severity, last_seen_at desc);
create index if not exists ueba_behavioral_alerts_user_idx
  on public.ueba_behavioral_alerts (user_id, created_at desc);

-- ---------------------------------------------------------------------------
-- Occurrences: every condition an alert was raised or updated for, once.
-- ---------------------------------------------------------------------------
create table if not exists public.ueba_behavioral_alert_occurrences (
  dedupe_key text primary key check (char_length(dedupe_key) between 1 and 300),
  alert_id uuid not null references public.ueba_behavioral_alerts (id) on delete cascade,
  trigger_type text not null check (trigger_type in ('persistent_anomaly', 'extreme_anomaly', 'risk_threshold')),
  severity text not null check (severity in ('low', 'medium', 'high', 'critical')),
  evidence_at timestamptz not null,
  -- evidence references: ids only
  persistence_id uuid references public.ueba_persistent_anomalies (id) on delete set null,
  anomaly_result_id uuid references public.ueba_anomaly_results (id) on delete set null,
  risk_score_id uuid references public.ueba_user_risk_scores (id) on delete set null,
  -- numbers and codes explaining the condition (no event content)
  details jsonb not null default '{}'::jsonb check (
    jsonb_typeof(details) = 'object' and octet_length(details::text) <= 4096
  ),
  -- whether this occurrence opened the alert, raised it, or was grouped
  effect text not null check (effect in ('created', 'severity_raised', 'grouped')),
  created_at timestamptz not null default now()
);

create index if not exists ueba_behavioral_alert_occurrences_alert_idx
  on public.ueba_behavioral_alert_occurrences (alert_id, evidence_at desc);

-- ---------------------------------------------------------------------------
-- Allowed values (restated from the live definitions; see header)
-- ---------------------------------------------------------------------------
alter table public.alerts drop constraint if exists alerts_type_check;
alter table public.alerts add constraint alerts_type_check
  check (type in ('incident_created', 'agent_offline', 'policy_changed', 'uninstall_token_generated', 'tamper_attempt',
                  'ueba_behavioral_alert'));

alter table public.notification_rules drop constraint if exists notification_rules_alert_type_check;
alter table public.notification_rules add constraint notification_rules_alert_type_check
  check (alert_type in ('incident_created', 'agent_offline', 'policy_changed',
                        'ueba_behavioral_alert'));

alter table public.audit_logs drop constraint if exists audit_logs_action_check;
alter table public.audit_logs add constraint audit_logs_action_check check (action in (
  'endpoint.rename', 'endpoint.remove', 'group.create', 'group.rename', 'group.remove',
  'policy.create', 'policy.update', 'policy.delete', 'user.role_change',
  'enrollment_code.generate', 'incident.update', 'alert.acknowledge',
  'ueba.working_hours_set', 'ueba.working_hours_delete',
  'ueba.alert_acknowledge', 'ueba.alert_resolve', 'ueba.alert_dismiss', 'ueba.alert_reopen'
));

-- ---------------------------------------------------------------------------
-- RLS and grants (same rule as 0050 / 0052)
-- ---------------------------------------------------------------------------
alter table public.ueba_behavioral_alerts enable row level security;
alter table public.ueba_behavioral_alert_occurrences enable row level security;

drop policy if exists "admin/auditor/super_admin can read ueba_behavioral_alerts" on public.ueba_behavioral_alerts;
create policy "admin/auditor/super_admin can read ueba_behavioral_alerts"
  on public.ueba_behavioral_alerts
  for select
  to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());

drop policy if exists "admin/auditor/super_admin can read ueba_behavioral_alert_occurrences" on public.ueba_behavioral_alert_occurrences;
create policy "admin/auditor/super_admin can read ueba_behavioral_alert_occurrences"
  on public.ueba_behavioral_alert_occurrences
  for select
  to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());

revoke all privileges on table public.ueba_behavioral_alerts from anon;
revoke all privileges on table public.ueba_behavioral_alerts from public;
revoke all privileges on table public.ueba_behavioral_alert_occurrences from anon;
revoke all privileges on table public.ueba_behavioral_alert_occurrences from public;
revoke insert, update, delete, truncate on table public.ueba_behavioral_alerts from authenticated;
revoke insert, update, delete, truncate on table public.ueba_behavioral_alert_occurrences from authenticated;

-- ---------------------------------------------------------------------------
-- Shared helpers (internal; not executable by clients)
-- ---------------------------------------------------------------------------
create or replace function public.ueba_alert_severity_rank(p_severity text)
returns integer
language sql
immutable
set search_path = public, pg_temp
as $$
  select case p_severity when 'low' then 1 when 'medium' then 2 when 'high' then 3 when 'critical' then 4 end;
$$;

-- The non-identifying bridge row. Names no person, behaviour, score or id.
create or replace function public.ueba_alert_notify(p_severity text, p_raised boolean, p_now timestamptz)
returns uuid
language plpgsql
set search_path = public, pg_temp
as $$
declare
  v_id uuid;
begin
  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (
    null,
    'ueba_behavioral_alert',
    case when p_raised
      then 'UEBA: a behavioral alert was raised to ' || p_severity || ' severity -- review it in the UEBA console'
      else 'UEBA: new ' || p_severity || '-severity behavioral alert -- review it in the UEBA console'
    end,
    case p_severity when 'low' then 'info' when 'medium' then 'warning' else 'critical' end,
    p_now
  )
  returning id into v_id;
  return v_id;
end;
$$;

-- ---------------------------------------------------------------------------
-- ueba_alert_upsert: record one candidate condition.
--
-- p_candidate jsonb:
--   { user_id, trigger_type, severity, title, summary, details,
--     persistence_id      (persistent_anomaly)
--     anomaly_result_id   (extreme_anomaly)
--     risk_level          (risk_threshold: 'high' | 'critical') }
-- Everything else is read from the stored evidence, not trusted from the
-- caller: the activity, the evidence time, the dedupe key and the risk
-- context. The referenced evidence must exist and belong to the user.
--
-- One transaction, serialised per user by an advisory lock (as 0048/0052).
-- Returns jsonb:
--   { outcome: 'created' | 'grouped' | 'severity_raised' | 'duplicate',
--     alert_id, dedupe_key, notification_alert_id (null unless written now) }
-- Raises 22023 for a malformed candidate, P0002 when the evidence is missing
-- or does not qualify (wrong user, not persistent, not ANOMALOUS, level moved).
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
  v_risk_level text;
  v_state public.ueba_user_risk_state;
  v_episode public.ueba_persistent_anomalies;
  v_anomaly public.ueba_anomaly_results;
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
  if v_trigger is null or v_trigger not in ('persistent_anomaly', 'extreme_anomaly', 'risk_threshold') then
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
    persistence_id, anomaly_result_id, risk_score_id, details, effect, created_at
  ) values (
    v_dedupe, v_alert.id, v_trigger, v_severity, v_evidence_at,
    v_persistence_id, v_anomaly_id, v_state.latest_score_id, v_details, v_outcome, p_now
  );

  return jsonb_build_object('outcome', v_outcome, 'alert_id', v_alert.id, 'dedupe_key', v_dedupe,
                            'notification_alert_id', v_notification);
end;
$$;

-- ---------------------------------------------------------------------------
-- ueba_alert_transition: one lifecycle change, audited in the same
-- transaction.
--
--   p_action      'acknowledge' | 'resolve' | 'dismiss' | 'reopen'
--   p_actor       { id (profiles.id), ip (optional, <= 64 chars) } -- the
--                 server passes the VERIFIED token's user; the email recorded
--                 in audit_logs is read from profiles, not trusted
--   p_resolution  'true_positive' | 'benign' | 'false_positive' (resolve only)
--   p_note        optional free text, 1-2000 (resolve / dismiss only)
--
-- Allowed: open -> acknowledged; open|acknowledged -> resolved|dismissed;
--          resolved|dismissed -> open (refused while another alert of the
--          same group is open). Repeating a change into the state the alert
--          is already in is a no-op (no write, no audit row) so a retried
--          request is harmless.
-- The actor must be an admin or super_admin (raises 42501 otherwise). MFA is
-- enforced by the server route before it calls this (requireRole).
-- Returns jsonb { ok, changed, reason?, alert }.
-- ---------------------------------------------------------------------------
create or replace function public.ueba_alert_transition(
  p_alert_id uuid,
  p_action text,
  p_actor jsonb,
  p_resolution text,
  p_note text,
  p_now timestamptz
)
returns jsonb
language plpgsql
set search_path = public, pg_temp
as $$
declare
  v_actor_id uuid;
  v_ip text;
  v_profile public.profiles;
  v_alert public.ueba_behavioral_alerts;
  v_after public.ueba_behavioral_alerts;
  v_target text;
begin
  if p_alert_id is null or p_now is null then
    raise exception 'ueba_alert_transition: alert id and p_now are required' using errcode = '22023';
  end if;
  if p_action is null or p_action not in ('acknowledge', 'resolve', 'dismiss', 'reopen') then
    raise exception 'ueba_alert_transition: unknown action' using errcode = '22023';
  end if;
  if p_actor is null or jsonb_typeof(p_actor) <> 'object' then
    raise exception 'ueba_alert_transition: actor is required' using errcode = '22023';
  end if;
  begin
    v_actor_id := (p_actor ->> 'id')::uuid;
  exception when invalid_text_representation then
    raise exception 'ueba_alert_transition: actor id must be a uuid' using errcode = '22023';
  end;
  v_ip := p_actor ->> 'ip';
  if v_ip is not null and char_length(v_ip) > 64 then
    raise exception 'ueba_alert_transition: actor ip too long' using errcode = '22023';
  end if;
  if p_action = 'resolve' and (p_resolution is null or p_resolution not in ('true_positive', 'benign', 'false_positive')) then
    raise exception 'ueba_alert_transition: resolve needs a resolution' using errcode = '22023';
  end if;
  if p_action <> 'resolve' and p_resolution is not null then
    raise exception 'ueba_alert_transition: only resolve takes a resolution' using errcode = '22023';
  end if;
  if p_note is not null and (p_action not in ('resolve', 'dismiss') or char_length(p_note) not between 1 and 2000) then
    raise exception 'ueba_alert_transition: a note (1-2000) is only for resolve or dismiss' using errcode = '22023';
  end if;

  select * into v_profile from public.profiles where id = v_actor_id;
  if not found or v_profile.role not in ('admin', 'super_admin') then
    raise exception 'ueba_alert_transition: actor may not change behavioural alerts' using errcode = '42501';
  end if;

  -- Same per-user lock as ueba_alert_upsert, so a reopen and a concurrent
  -- upsert cannot both open an alert of the same group.
  select user_id into v_target from public.ueba_behavioral_alerts where id = p_alert_id;
  if not found then
    return jsonb_build_object('ok', false, 'changed', false, 'reason', 'not_found', 'alert', null);
  end if;
  perform pg_advisory_xact_lock(hashtextextended('ueba_alert' || chr(31) || v_target, 0));
  select * into v_alert from public.ueba_behavioral_alerts where id = p_alert_id for update;
  if not found then
    return jsonb_build_object('ok', false, 'changed', false, 'reason', 'not_found', 'alert', null);
  end if;

  v_target := case p_action when 'acknowledge' then 'acknowledged' when 'resolve' then 'resolved'
                            when 'dismiss' then 'dismissed' else 'open' end;
  if v_alert.status = v_target then
    return jsonb_build_object('ok', true, 'changed', false, 'alert', to_jsonb(v_alert));
  end if;
  if not (
       (p_action = 'acknowledge' and v_alert.status = 'open')
    or (p_action in ('resolve', 'dismiss') and v_alert.status in ('open', 'acknowledged'))
    or (p_action = 'reopen' and v_alert.status in ('resolved', 'dismissed'))
  ) then
    return jsonb_build_object('ok', false, 'changed', false, 'reason', 'invalid_transition', 'alert', to_jsonb(v_alert));
  end if;
  if p_action = 'reopen' and exists (
    select 1 from public.ueba_behavioral_alerts
     where user_id = v_alert.user_id and trigger_type = v_alert.trigger_type
       and activity_type = v_alert.activity_type and status in ('open', 'acknowledged')
       and id <> v_alert.id
  ) then
    return jsonb_build_object('ok', false, 'changed', false, 'reason', 'group_already_open', 'alert', to_jsonb(v_alert));
  end if;

  update public.ueba_behavioral_alerts
     set status = v_target,
         acknowledged_at = case p_action when 'acknowledge' then p_now when 'reopen' then null else acknowledged_at end,
         acknowledged_by = case p_action when 'acknowledge' then v_actor_id when 'reopen' then null else acknowledged_by end,
         resolved_at = case when p_action in ('resolve', 'dismiss') then p_now else null end,
         resolved_by = case when p_action in ('resolve', 'dismiss') then v_actor_id else null end,
         resolution = case when p_action = 'resolve' then p_resolution else null end,
         resolution_note = case when p_action in ('resolve', 'dismiss') then p_note else null end,
         updated_at = p_now
   where id = v_alert.id
  returning * into v_after;

  insert into public.audit_logs (actor_id, actor_email, action, target_type, target_id, old_value, new_value, ip_address, created_at)
  values (
    v_actor_id, v_profile.email, 'ueba.alert_' || p_action, 'ueba_behavioral_alert', v_alert.id::text,
    jsonb_build_object('status', v_alert.status, 'severity', v_alert.severity, 'resolution', v_alert.resolution),
    jsonb_build_object('status', v_after.status, 'severity', v_after.severity, 'resolution', v_after.resolution,
                       'resolution_note', v_after.resolution_note),
    v_ip, p_now
  );

  return jsonb_build_object('ok', true, 'changed', true, 'alert', to_jsonb(v_after));
end;
$$;

revoke all on function public.ueba_alert_severity_rank(text) from public, anon, authenticated;
revoke all on function public.ueba_alert_notify(text, boolean, timestamptz) from public, anon, authenticated;
revoke all on function public.ueba_alert_upsert(jsonb, timestamptz) from public, anon, authenticated;
revoke all on function public.ueba_alert_transition(uuid, text, jsonb, text, text, timestamptz) from public, anon, authenticated;
grant execute on function public.ueba_alert_severity_rank(text) to service_role;
grant execute on function public.ueba_alert_notify(text, boolean, timestamptz) to service_role;
grant execute on function public.ueba_alert_upsert(jsonb, timestamptz) to service_role;
grant execute on function public.ueba_alert_transition(uuid, text, jsonb, text, text, timestamptz) to service_role;

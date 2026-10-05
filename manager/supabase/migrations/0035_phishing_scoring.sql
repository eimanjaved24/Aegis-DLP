-- ============================================================================
-- 0035: phishing detection -- ML / lexical scoring, PhishTank, evidence,
--       per-policy thresholds, idempotent ingest
-- ============================================================================
--
-- The agent now analyzes every observed URL with one pipeline
-- (agent/Services/PhishingAnalyzer.cs): threat feeds (URLhaus and, new,
-- PhishTank), the existing typosquat heuristic, lexical URL features and a
-- local logistic-regression classifier. Each detection now carries:
--   confidence   0-1   how sure the agent is the URL is phishing
--                      (noisy-OR over structured evidence; not a probability
--                      from one model)
--   risk_score   0-100 how dangerous the detection is (confidence plus
--                      credential/financial/download/feed/repeat signals),
--   risk_band          low 0-24 / medium 25-49 / high 50-74 / critical 75-100
--   ml_score     0-1   the classifier's own probability (null when the model
--                      is disabled or unavailable on that endpoint)
--   model_version, feature_version
--   evidence           [{code, weight, detail}] -- why it was flagged
--                      (indicator codes and short details, never the URL)
-- All nullable: rows from before this migration and from older agents keep
-- working unchanged.
--
-- match_type gains 'ml': no rule matched, the classifier's score crossed
-- the model's high-precision threshold. blocklist_source may now also be
-- 'phishtank'.
--
-- policies.phishing_config (detect_phishing_url only, all optional):
--   ml_enabled         default true
--   phishtank_enabled  default true
--   min_confidence     0-1, default 0  -- agent: detections below are not reported
--   min_alert_risk     0-100, default 0 -- trigger: rows below raise no incident/alert
-- Absent = defaults = exactly the behavior before this migration for every
-- rule-based detection.
--
-- Alert severity (phishing_url_events, and URL findings on clipboard /
-- screen-text events) now follows the risk band when the row has one:
-- critical -> 'critical', high/medium -> 'warning', low -> 'info'. Rows
-- without a risk score (older agents) stay 'warning', as before.
--
-- event_id (uuid, unique): agent-generated idempotency key; the manager
-- inserts with ON CONFLICT (event_id) DO NOTHING, so a re-sent batch never
-- creates a second row, incident or alert.
--
-- Additive and idempotent. Earlier constraint values are all kept.

-- ---------------------------------------------------------------------
-- policies.phishing_config
-- ---------------------------------------------------------------------
alter table public.policies
  add column if not exists phishing_config jsonb;

alter table public.policies drop constraint if exists policies_phishing_config_shape;
alter table public.policies add constraint policies_phishing_config_shape check (
  phishing_config is null
  or (
    type = 'detect_phishing_url'
    and jsonb_typeof(phishing_config) = 'object'
    and (not (phishing_config ? 'ml_enabled') or jsonb_typeof(phishing_config -> 'ml_enabled') in ('boolean', 'null'))
    and (not (phishing_config ? 'phishtank_enabled') or jsonb_typeof(phishing_config -> 'phishtank_enabled') in ('boolean', 'null'))
    and (
      not (phishing_config ? 'min_confidence')
      or jsonb_typeof(phishing_config -> 'min_confidence') = 'null'
      or (jsonb_typeof(phishing_config -> 'min_confidence') = 'number'
          and (phishing_config ->> 'min_confidence')::numeric between 0 and 1)
    )
    and (
      not (phishing_config ? 'min_alert_risk')
      or jsonb_typeof(phishing_config -> 'min_alert_risk') = 'null'
      or (jsonb_typeof(phishing_config -> 'min_alert_risk') = 'number'
          and (phishing_config ->> 'min_alert_risk')::numeric between 0 and 100
          and (phishing_config ->> 'min_alert_risk')::numeric = trunc((phishing_config ->> 'min_alert_risk')::numeric))
    )
  )
);

-- ---------------------------------------------------------------------
-- phishing_url_events: scores, evidence, policy, idempotency
-- ---------------------------------------------------------------------
alter table public.phishing_url_events add column if not exists confidence numeric(3,2);
alter table public.phishing_url_events add column if not exists risk_score integer;
alter table public.phishing_url_events add column if not exists risk_band text;
alter table public.phishing_url_events add column if not exists ml_score numeric(5,4);
alter table public.phishing_url_events add column if not exists model_version text;
alter table public.phishing_url_events add column if not exists feature_version text;
alter table public.phishing_url_events add column if not exists evidence jsonb;
alter table public.phishing_url_events add column if not exists policy_id uuid references public.policies (id) on delete set null;
alter table public.phishing_url_events add column if not exists event_id uuid;

alter table public.phishing_url_events drop constraint if exists phishing_url_events_event_id_key;
alter table public.phishing_url_events add constraint phishing_url_events_event_id_key unique (event_id);

alter table public.phishing_url_events drop constraint if exists phishing_url_events_match_type_check;
alter table public.phishing_url_events add constraint phishing_url_events_match_type_check
  check (match_type in ('blocklist', 'typosquat', 'ml'));

-- 0025's unnamed shape check, restated with 'ml' under an explicit name.
alter table public.phishing_url_events drop constraint if exists phishing_url_events_check;
alter table public.phishing_url_events drop constraint if exists phishing_url_events_match_shape;
alter table public.phishing_url_events add constraint phishing_url_events_match_shape check (
  (match_type = 'blocklist' and blocklist_source is not null and matched_brand is null) or
  (match_type = 'typosquat' and matched_brand is not null and blocklist_source is null) or
  (match_type = 'ml' and blocklist_source is null and confidence is not null)
);

alter table public.phishing_url_events drop constraint if exists phishing_url_events_scores;
alter table public.phishing_url_events add constraint phishing_url_events_scores check (
  (confidence is null) = (risk_score is null)
  and (risk_score is null) = (risk_band is null)
  and (confidence is null or confidence between 0 and 1)
  and (risk_score is null or risk_score between 0 and 100)
  and (risk_band is null or risk_band = case
        when risk_score >= 75 then 'critical' when risk_score >= 50 then 'high'
        when risk_score >= 25 then 'medium' else 'low' end)
  and (ml_score is null or ml_score between 0 and 1)
  and (model_version is null or char_length(model_version) <= 64)
  and (feature_version is null or char_length(feature_version) <= 32)
  and (evidence is null or (jsonb_typeof(evidence) = 'array' and octet_length(evidence::text) <= 8192))
);

create index if not exists phishing_url_events_risk_idx on public.phishing_url_events (risk_score desc, occurred_at desc);

create or replace function public.phishing_url_incident_summary_scored(
  p_host text, p_match_type text, p_matched_brand text, p_blocklist_source text,
  p_confidence numeric, p_risk_score int, p_risk_band text
)
returns text
language sql
immutable
as $$
  select case p_match_type
      when 'blocklist' then
        format('Suspicious URL detected: "%s" matches the %s live blocklist', p_host, coalesce(p_blocklist_source, '(unknown)'))
      when 'typosquat' then
        format('Suspicious URL detected: "%s" looks like a typosquat of "%s"', p_host, coalesce(p_matched_brand, '(unknown brand)'))
      else
        format('Suspicious URL detected: "%s" scored as phishing by the URL classifier%s', p_host,
          case when p_matched_brand is not null then format(' (mentions "%s")', p_matched_brand) else '' end)
    end
    || case when p_risk_score is not null
         then format(' -- risk %s (%s), confidence %s.', p_risk_score, p_risk_band, p_confidence)
         else '.' end;
$$;

-- Severity from the risk band; rows without one (older agents) keep 0025's
-- 'warning'. min_alert_risk from the detect_phishing_url policy the event
-- names: below it the row is stored but raises no incident or alert.
create or replace function public.phishing_alert_severity(p_risk_score int)
returns text
language sql
immutable
as $$
  select case
    when p_risk_score is null then 'warning'
    when p_risk_score >= 75 then 'critical'
    when p_risk_score >= 25 then 'warning'
    else 'info'
  end;
$$;

create or replace function public.incidentize_phishing_url_event()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_incident_id uuid;
  v_summary     text;
  v_min_risk    numeric;
begin
  if new.risk_score is not null and new.policy_id is not null then
    select case when jsonb_typeof(p.phishing_config -> 'min_alert_risk') = 'number'
                then (p.phishing_config ->> 'min_alert_risk')::numeric end
      into v_min_risk
      from public.policies p
     where p.id = new.policy_id;
    if v_min_risk is not null and new.risk_score < v_min_risk then
      return new;
    end if;
  end if;

  v_summary := public.phishing_url_incident_summary_scored(
    new.host, new.match_type, new.matched_brand, new.blocklist_source, new.confidence, new.risk_score, new.risk_band);

  insert into public.incidents (endpoint_id, policy_id, source, summary, file_path, action_taken, created_at)
  values (new.endpoint_id, new.policy_id, 'phishing_url', v_summary, null, 'logged', new.occurred_at)
  returning id into v_incident_id;

  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (v_incident_id, 'incident_created', 'New incident: ' || v_summary,
          public.phishing_alert_severity(new.risk_score), new.occurred_at);

  return new;
end;
$$;

-- ---------------------------------------------------------------------
-- clipboard_events / screen_text_events: URL findings may carry the same
-- confidence / risk_score, and match_type 'ml'
-- ---------------------------------------------------------------------
alter table public.clipboard_events drop constraint if exists clipboard_events_match_type_check;
alter table public.clipboard_events add constraint clipboard_events_match_type_check
  check (match_type in ('blocklist', 'typosquat', 'ml'));
alter table public.screen_text_events drop constraint if exists screen_text_events_match_type_check;
alter table public.screen_text_events add constraint screen_text_events_match_type_check
  check (match_type in ('blocklist', 'typosquat', 'ml'));

alter table public.clipboard_events drop constraint if exists clipboard_events_finding_shape;
alter table public.clipboard_events add constraint clipboard_events_finding_shape check (
  (finding_kind = 'pii'
    and detection_type is not null and masked_value is not null
    and confidence is not null and risk_score is not null
    and host is null and match_type is null and blocklist_source is null and matched_brand is null)
  or
  (finding_kind = 'phishing_url'
    and host is not null and match_type is not null
    and detection_type is null and rule_name is null and masked_value is null
    and (confidence is null) = (risk_score is null)
    and has_checksum = false and checksum_valid = false
    and ((match_type = 'blocklist' and blocklist_source is not null and matched_brand is null)
      or (match_type = 'typosquat' and matched_brand is not null and blocklist_source is null)
      or (match_type = 'ml' and blocklist_source is null and confidence is not null)))
);

alter table public.screen_text_events drop constraint if exists screen_text_events_finding_shape;
alter table public.screen_text_events add constraint screen_text_events_finding_shape check (
  (finding_kind = 'pii'
    and detection_type is not null and masked_value is not null
    and confidence is not null and risk_score is not null
    and host is null and match_type is null and blocklist_source is null and matched_brand is null)
  or
  (finding_kind = 'phishing_url'
    and host is not null and match_type is not null
    and detection_type is null and rule_name is null and masked_value is null
    and (confidence is null) = (risk_score is null)
    and has_checksum = false and checksum_valid = false
    and ((match_type = 'blocklist' and blocklist_source is not null and matched_brand is null)
      or (match_type = 'typosquat' and matched_brand is not null and blocklist_source is null)
      or (match_type = 'ml' and blocklist_source is null and confidence is not null)))
);

create or replace function public.text_finding_description(
  p_finding_kind text, p_detection_type text, p_rule_name text, p_risk_score int,
  p_host text, p_match_type text, p_blocklist_source text, p_matched_brand text
)
returns text
language sql
immutable
as $$
  select case
    when p_finding_kind = 'phishing_url' then
      case p_match_type
        when 'blocklist' then format('suspicious URL host "%s" (matches the %s live blocklist)', p_host, coalesce(p_blocklist_source, '(unknown)'))
        when 'typosquat' then format('suspicious URL host "%s" (looks like a typosquat of "%s")', p_host, coalesce(p_matched_brand, '(unknown brand)'))
        else format('suspicious URL host "%s" (scored as phishing by the URL classifier)', p_host)
      end
      || case when p_risk_score is not null then format(', risk %s', p_risk_score) else '' end
    when p_detection_type in ('custom_regex', 'custom_keyword') and p_rule_name is not null then
      format('sensitive data: custom rule "%s" (risk %s)', p_rule_name, p_risk_score)
    else
      format('sensitive data: %s (risk %s)', p_detection_type, p_risk_score)
  end;
$$;

create or replace function public.incidentize_clipboard_event()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_incident_id uuid;
  v_summary     text;
  v_severity    text;
begin
  v_summary := public.clipboard_incident_summary(
    new.event_type, new.content_kind, new.file_name, new.destination_label, new.destination_process,
    public.text_finding_description(new.finding_kind, new.detection_type, new.rule_name, new.risk_score,
      new.host, new.match_type, new.blocklist_source, new.matched_brand));

  -- A paste (blocked or not) is 'warning'; a flagged URL follows its risk
  -- band (no score: 'warning', as before); a copied PII match follows
  -- pii_scan_events' rule (checksum-validated -> 'warning').
  v_severity := case
    when new.event_type in ('paste', 'paste_blocked') then 'warning'
    when new.finding_kind = 'phishing_url' then public.phishing_alert_severity(new.risk_score)
    when new.checksum_valid then 'warning'
    else 'info'
  end;

  insert into public.incidents (endpoint_id, policy_id, source, summary, file_path, action_taken, created_at)
  values (
    new.endpoint_id, new.policy_id, 'clipboard', v_summary, null,
    case when new.event_type = 'paste_blocked' then 'blocked' else 'logged' end,
    new.occurred_at
  )
  returning id into v_incident_id;

  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (v_incident_id, 'incident_created', 'New incident: ' || v_summary, v_severity, new.occurred_at);

  return new;
end;
$$;

create or replace function public.incidentize_screen_text_event()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_incident_id uuid;
  v_summary     text;
  v_severity    text;
begin
  v_summary := public.screen_text_incident_summary(
    new.foreground_process,
    public.text_finding_description(new.finding_kind, new.detection_type, new.rule_name, new.risk_score,
      new.host, new.match_type, new.blocklist_source, new.matched_brand));

  v_severity := case
    when new.finding_kind = 'phishing_url' then public.phishing_alert_severity(new.risk_score)
    when new.checksum_valid then 'warning'
    else 'info'
  end;

  -- Seeing data on screen is observation, never enforcement.
  insert into public.incidents (endpoint_id, policy_id, source, summary, file_path, action_taken, created_at)
  values (new.endpoint_id, new.policy_id, 'screen_text', v_summary, null, 'logged', new.occurred_at)
  returning id into v_incident_id;

  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (v_incident_id, 'incident_created', 'New incident: ' || v_summary, v_severity, new.occurred_at);

  return new;
end;
$$;

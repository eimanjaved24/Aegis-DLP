-- ============================================================================
-- 0089: phishing "suspicious" level (match_type ml_suspicious)
-- ============================================================================
--
-- The URL classifier reports a phishing detection only at its high-precision
-- threshold (0.975: 99.1% precision, 63.4% recall on the test set). From 0.5
-- (92.1% precision, 86.3% recall, 5.7% false positives) the agent now also
-- reports a browser address as suspicious. That is a warning, not a verdict:
--
--   * match_type 'ml_suspicious', browser source only, risk always low;
--   * the row is stored and reaches the central timeline as low severity;
--   * no incident and no alert are created, and it adds no risk score.
--
-- Everything else behaves as in 0036. Needs 0025, 0035 and 0036. Safe to run
-- twice; if 0036 is ever run again, run this one again after it.
--
-- Deploy order: this migration, then the manager, then agents. An older
-- manager refuses the whole batch when it holds an ml_suspicious event.
--
-- Rollback (first go back to agents and a manager without this level):
--   delete from public.phishing_url_events where match_type = 'ml_suspicious';
--   then restore the two CHECKs and incidentize_phishing_url_event() from 0036.

-- One statement, so the table is never without its checks.
alter table public.phishing_url_events
  drop constraint if exists phishing_url_events_match_type_check,
  drop constraint if exists phishing_url_events_match_shape,
  add constraint phishing_url_events_match_type_check
    check (match_type in ('blocklist', 'typosquat', 'ml', 'email_model', 'ml_suspicious')),
  add constraint phishing_url_events_match_shape check (
    (match_type = 'blocklist' and blocklist_source is not null and matched_brand is null) or
    (match_type = 'typosquat' and matched_brand is not null and blocklist_source is null) or
    (match_type = 'ml' and blocklist_source is null and confidence is not null) or
    (match_type = 'email_model' and source = 'email' and blocklist_source is null and confidence is not null) or
    (match_type = 'ml_suspicious' and source = 'browser' and blocklist_source is null and confidence is not null)
  );

-- As in 0036, plus the early return for a warning.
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
  v_key         text := case when new.source = 'email' then 'email_min_alert_risk' else 'min_alert_risk' end;
begin
  -- A warning only: recorded, but no incident and no alert.
  if new.match_type = 'ml_suspicious' then
    return new;
  end if;

  if new.risk_score is not null and new.policy_id is not null then
    select case when jsonb_typeof(p.phishing_config -> v_key) = 'number'
                then (p.phishing_config ->> v_key)::numeric end
      into v_min_risk
      from public.policies p
     where p.id = new.policy_id;
    if v_min_risk is not null and new.risk_score < v_min_risk then
      return new;
    end if;
  end if;

  if new.source = 'email' then
    v_summary := public.phishing_email_incident_summary(
      new.email_sender_domain, new.email_subject, new.match_type, new.blocklist_source, new.matched_brand,
      new.confidence, new.risk_score, new.risk_band);
  else
    v_summary := public.phishing_url_incident_summary_scored(
      new.host, new.match_type, new.matched_brand, new.blocklist_source, new.confidence, new.risk_score, new.risk_band);
  end if;

  insert into public.incidents (endpoint_id, policy_id, source, summary, file_path, action_taken, created_at)
  values (new.endpoint_id, new.policy_id,
          case when new.source = 'email' then 'phishing_email' else 'phishing_url' end,
          v_summary, null, 'logged', new.occurred_at)
  returning id into v_incident_id;

  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (v_incident_id, 'incident_created', 'New incident: ' || v_summary,
          public.phishing_alert_severity(new.risk_score), new.occurred_at);

  return new;
end;
$$;

-- Endpoint DLP - Outbound email DLP in Gmail web (pre-send block)
--
-- Design notes (docs/EMAIL_DLP.md):
--   * The browser extension holds Gmail's Send click and asks the agent; the
--     agent applies the email_dlp policy's own rules (detection types,
--     confidence, internal / trusted / learned domains). Only a message with
--     sensitive data for an untrusted recipient is stopped -- before it is
--     sent -- and only while the policy's action is quarantine. Clean mail and
--     mail to trusted recipients go untouched.
--   * New decision 'blocked': stopped in the browser. It has no quarantine
--     id (nothing was moved) and names at least one untrusted domain.
--   * New column channel: where the message was judged, 'pickup_folder'
--     (0074's outbox filter, the default for every existing row) or
--     'gmail_web'.
--   * A blocked message raises an incident (action blocked) and an alert, as
--     a quarantine does.
--   * Re-runnable. Deploy order: this migration, then the manager, then
--     agents and the browser extension. Older agents never send 'blocked' or
--     channel, so they keep working before they are upgraded.

-- ---------------------------------------------------------------------
-- 1. Decision, channel and the consistency rule
-- ---------------------------------------------------------------------
alter table public.email_dlp_events drop constraint if exists email_dlp_events_decision_check;
alter table public.email_dlp_events add constraint email_dlp_events_decision_check
  check (decision in ('quarantined', 'released', 'alerted', 'blocked'));

alter table public.email_dlp_events add column if not exists channel text not null default 'pickup_folder';
alter table public.email_dlp_events drop constraint if exists email_dlp_events_channel_check;
alter table public.email_dlp_events add constraint email_dlp_events_channel_check
  check (channel in ('pickup_folder', 'gmail_web'));

-- Only a quarantine has a quarantine id; a release for trusted recipients
-- names no untrusted domain, the other three name at least one.
alter table public.email_dlp_events drop constraint if exists email_dlp_events_decision;
alter table public.email_dlp_events add constraint email_dlp_events_decision check (
  (decision = 'quarantined') = (quarantine_id is not null)
  and case when decision = 'released'
           then decision_reason = 'trusted_recipients' and cardinality(untrusted_domains) = 0
           else decision_reason = 'untrusted_recipient' and cardinality(untrusted_domains) >= 1 end);

create index if not exists email_dlp_events_channel_idx on public.email_dlp_events (channel, occurred_at desc);

-- ---------------------------------------------------------------------
-- 2. Quarantine / block / alert -> incident + alert
-- ---------------------------------------------------------------------
create or replace function public.incidentize_email_dlp_event()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_policy_id   uuid;
  v_config      jsonb;
  v_incident_id uuid;
  v_summary     text;
  v_stopped     boolean := new.decision in ('quarantined', 'blocked');
begin
  select id, email_dlp_config into v_policy_id, v_config
    from public.policies where id = new.policy_id and type = 'email_dlp';
  v_summary := format('%s with %s (%s) to %s %s',
    case new.channel when 'gmail_web' then 'Gmail message' else 'Outbound email' end,
    array_to_string(array(select replace(t, '_', ' ') from unnest(new.detection_types) t), ', '),
    case when new.finding_count = 1 then '1 finding' else new.finding_count || ' findings' end,
    case when cardinality(new.untrusted_domains) = 1 then 'untrusted domain ' || new.untrusted_domains[1]
         else cardinality(new.untrusted_domains) || ' untrusted domains' end,
    case new.decision when 'quarantined' then 'quarantined'
                      when 'blocked' then 'blocked before sending'
                      else 'sent (alert only)' end);
  insert into public.incidents (endpoint_id, policy_id, source, summary, file_path, action_taken, created_at)
  values (new.endpoint_id, v_policy_id, 'email_dlp', v_summary, null,
          case when v_stopped then 'blocked' else 'logged' end, new.occurred_at)
  returning id into v_incident_id;
  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (v_incident_id, 'incident_created', 'New incident: ' || v_summary,
          coalesce(v_config ->> 'incident_severity', case when v_stopped then 'critical' else 'warning' end),
          new.occurred_at);
  update public.email_dlp_events set incident_id = v_incident_id where id = new.id;
  return null;
end;
$$;
revoke all on function public.incidentize_email_dlp_event() from public, anon, authenticated;

drop trigger if exists email_dlp_events_incidentize on public.email_dlp_events;
create trigger email_dlp_events_incidentize
  after insert on public.email_dlp_events
  for each row when (new.decision in ('quarantined', 'alerted', 'blocked'))
  execute function public.incidentize_email_dlp_event();

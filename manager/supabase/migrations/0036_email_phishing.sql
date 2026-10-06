-- ============================================================================
-- 0036: email phishing detection (CEAS-trained email classifier)
-- ============================================================================
--
-- The agent can now scan email messages (.eml dropped into its email inbox
-- folder -- agent/Services/EmailPhishingWorker.cs) with
-- EmailPhishingAnalyzer: a defensive MIME parser, an email classifier
-- trained on the CEAS_08 corpus (plus Nazario, SpamAssassin and Enron; see
-- tools/phishing-model/email-model-card.md), deterministic email indicators,
-- and every URL in the message through the existing URL pipeline (0035).
-- One message = at most one event, on the existing phishing_url_events
-- table:
--
--   source               'browser' (every existing row, default) | 'email'
--   email_sender_domain  the From domain
--   email_subject        subject with addresses, URLs and digit runs masked
--   email_message_hash   SHA-256 of the Message-ID (else of the message
--                        bytes); the identifier itself is not stored
--   email_model_score    the email classifier's probability (0-1)
--   email_model_version
--   email_url_count
--   email_attachments    [{file_name, extension, size, mime_type, dangerous}]
--                        static metadata only, never contents
--
-- Never stored: message bodies, addresses other than the sender's domain,
-- attachment contents. url (the strongest URL in the message, redacted the
-- same way as browser URLs) may be null for email rows; the browser process
-- columns are null for email rows and still required for browser rows.
--
-- match_type gains 'email_model' (the email classifier above its threshold
-- plus a concrete phishing indicator). Email incidents use the new incident
-- source 'phishing_email'.
--
-- policies.phishing_config gains (all optional, detect_phishing_url only):
--   email_scanning_enabled   default false -- reading mail content is opt-in
--   email_model_enabled      default true
--   email_url_checks_enabled default true
--   email_min_confidence     0-1, default 0
--   email_min_alert_risk     0-100, default 0 (trigger: below it, no incident)
--
-- event_id (0035) stays the idempotency key: for email it is derived from the
-- message hash, so the same message submitted twice is one event.
--
-- Additive and idempotent; every earlier constraint value is kept.

-- ---------------------------------------------------------------------
-- policies.phishing_config: restated with the email keys
-- ---------------------------------------------------------------------
create or replace function public.phishing_config_is_valid(cfg jsonb)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(cfg) = 'object'
    and (select bool_and(
          case
            when k in ('ml_enabled', 'phishtank_enabled', 'email_scanning_enabled', 'email_model_enabled', 'email_url_checks_enabled')
              then jsonb_typeof(cfg -> k) in ('boolean', 'null')
            when k in ('min_confidence', 'email_min_confidence')
              then jsonb_typeof(cfg -> k) = 'null'
                or (jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 0 and 1)
            when k in ('min_alert_risk', 'email_min_alert_risk')
              then jsonb_typeof(cfg -> k) = 'null'
                or (jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 0 and 100
                    and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric))
            else false
          end)
        from jsonb_object_keys(cfg) as k) is not false;
$$;

alter table public.policies drop constraint if exists policies_phishing_config_shape;
alter table public.policies add constraint policies_phishing_config_shape check (
  phishing_config is null
  or (type = 'detect_phishing_url' and public.phishing_config_is_valid(phishing_config))
);

-- ---------------------------------------------------------------------
-- phishing_url_events: email source
-- ---------------------------------------------------------------------
alter table public.phishing_url_events add column if not exists source text not null default 'browser';
alter table public.phishing_url_events add column if not exists email_sender_domain text;
alter table public.phishing_url_events add column if not exists email_subject text;
alter table public.phishing_url_events add column if not exists email_message_hash text;
alter table public.phishing_url_events add column if not exists email_model_score numeric(5,4);
alter table public.phishing_url_events add column if not exists email_model_version text;
alter table public.phishing_url_events add column if not exists email_url_count integer;
alter table public.phishing_url_events add column if not exists email_attachments jsonb;

alter table public.phishing_url_events alter column url drop not null;
alter table public.phishing_url_events alter column browser_process_name drop not null;
alter table public.phishing_url_events alter column browser_process_id drop not null;

alter table public.phishing_url_events drop constraint if exists phishing_url_events_source_shape;
alter table public.phishing_url_events add constraint phishing_url_events_source_shape check (
  (source = 'browser'
    and url is not null and browser_process_name is not null and browser_process_id is not null
    and email_sender_domain is null and email_subject is null and email_message_hash is null
    and email_model_score is null and email_model_version is null and email_url_count is null and email_attachments is null)
  or
  (source = 'email'
    and browser_process_name is null and browser_process_id is null
    and email_message_hash ~ '^[0-9a-f]{64}$'
    and (email_sender_domain is null or char_length(email_sender_domain) <= 253)
    and (email_subject is null or char_length(email_subject) <= 150)
    and (email_model_score is null or email_model_score between 0 and 1)
    and (email_model_version is null or char_length(email_model_version) <= 64)
    and (email_url_count is null or email_url_count >= 0)
    and (email_attachments is null or (jsonb_typeof(email_attachments) = 'array' and octet_length(email_attachments::text) <= 8192)))
);

alter table public.phishing_url_events drop constraint if exists phishing_url_events_match_type_check;
alter table public.phishing_url_events add constraint phishing_url_events_match_type_check
  check (match_type in ('blocklist', 'typosquat', 'ml', 'email_model'));

alter table public.phishing_url_events drop constraint if exists phishing_url_events_match_shape;
alter table public.phishing_url_events add constraint phishing_url_events_match_shape check (
  (match_type = 'blocklist' and blocklist_source is not null and matched_brand is null) or
  (match_type = 'typosquat' and matched_brand is not null and blocklist_source is null) or
  (match_type = 'ml' and blocklist_source is null and confidence is not null) or
  (match_type = 'email_model' and source = 'email' and blocklist_source is null and confidence is not null)
);

create index if not exists phishing_url_events_source_idx on public.phishing_url_events (source, occurred_at desc);
create index if not exists phishing_url_events_email_hash_idx on public.phishing_url_events (email_message_hash)
  where email_message_hash is not null;

-- ---------------------------------------------------------------------
-- incidents.source: full list restated (0031), plus 'phishing_email'
-- ---------------------------------------------------------------------
alter table public.incidents drop constraint if exists incidents_source_check;
alter table public.incidents add constraint incidents_source_check check (
  source in (
    'usb', 'file_copy', 'clipboard', 'printing', 'browser_upload', 'phishing_url', 'pii_discovery',
    'screen_text', 'phishing_email'
  )
);

-- ---------------------------------------------------------------------
-- Trigger: email summaries, email alert minimum
-- ---------------------------------------------------------------------
create or replace function public.phishing_email_incident_summary(
  p_sender_domain text, p_subject text, p_match_type text, p_blocklist_source text, p_matched_brand text,
  p_confidence numeric, p_risk_score int, p_risk_band text
)
returns text
language sql
immutable
as $$
  select format('Phishing email from "%s"%s: ',
           coalesce(nullif(p_sender_domain, ''), '(no sender)'),
           case when nullif(p_subject, '') is not null then format(' ("%s")', p_subject) else '' end)
    || case p_match_type
         when 'blocklist' then format('contains a URL on the %s live blocklist', coalesce(p_blocklist_source, '(unknown)'))
         when 'typosquat' then format('impersonates "%s" (look-alike domain)', coalesce(p_matched_brand, '(unknown brand)'))
         when 'ml' then 'contains a URL the URL classifier scores as phishing'
         else 'scored as phishing by the email classifier'
       end
    || format(' -- risk %s (%s), confidence %s.', p_risk_score, p_risk_band, p_confidence);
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
  v_key         text := case when new.source = 'email' then 'email_min_alert_risk' else 'min_alert_risk' end;
begin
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

-- ============================================================================
-- 0037: clipboard security -- independent detection, policy settings, risk,
--       destination rules, one explainable event per clipboard operation
-- ============================================================================
--
-- Clipboard security no longer borrows the PII discovery engine: the agent
-- judges clipboard content with its own detector (credentials, secrets,
-- financial, identity, authentication codes, sensitive file names,
-- suspicious URLs), its own classifier and risk scorer, and is configured
-- only by the two clipboard policies. pii_discovery does not need to be
-- enabled for any of it.
--
-- policies.clipboard_config (monitor_clipboard / block_sensitive_clipboard
-- only; every key optional, absent = default):
--   detectors           clipboard detectors to run (default: all)
--   min_confidence      0-1, findings below are dropped (default 0.5)
--   min_risk            0-100, events below are not reported (default 0;
--                       blocked pastes are always reported)
--   handling            {category: ignore | log | block} for credentials,
--                       secrets, financial, identity, authentication, urls,
--                       files, images (defaults: block secrets/credentials/
--                       financial/authentication, log identity/urls/files,
--                       ignore images)
--   paste_block_mode    everywhere (default) | listed_apps_only
--   allowed_apps        executable names, e.g. ["code.exe"]
--   blocked_apps        executable names; blocked beats allowed
--   include_file_names  report copied files' base names (default false)
--   paste_enforcement   keyboard | keyboard_and_clipboard (default)
-- The detection keys are read from monitor_clipboard's config (else
-- block_sensitive_clipboard's); the paste keys from block_sensitive_
-- clipboard's (else monitor_clipboard's).
--
-- clipboard_events gains finding_kind 'clipboard': one row per clipboard
-- operation (copy / paste / paste_blocked) with
--   event_id              agent idempotency key (ON CONFLICT DO NOTHING)
--   content_kind          text | url | files | image | html | rtf | mixed |
--                         unknown | excluded (pii/phishing_url rows keep
--                         text | files)
--   text_type             semantic type (credential, api_key, card, ...)
--   sensitivity           restricted | confidential | internal
--   primary_detector      the most severe finding's detector
--   findings              [{detector, category, confidence, masked_value,
--                         reason}] -- masked values only, never raw content
--   confidence/risk_score the event's confidence (noisy-OR) and risk 0-100
--   risk_band, risk_reasons [{code, points}]
--   decision              logged (copy) | allowed | blocked
--   decision_reason       copy | blocking_off | handling_log | allowed_app |
--                         blocked_app | default_allow | default_block |
--                         not_intercepted | helper_policy
--   destination_category  browser | terminal | remote_desktop | messaging |
--                         email | cloud_storage | office | ide | other |
--                         unknown
--   paste_method          keyboard | clipboard_read
--   policy_hash           the resolved policy version the agent applied
--   content_meta          sizes, formats, file count/extensions (names only
--                         when the policy allows), image dimensions
-- Never stored: clipboard text, raw passwords/tokens/keys, full card
-- numbers, file paths, window titles, image pixels.
--
-- Rows with finding_kind 'pii' / 'phishing_url' (older agents) are accepted
-- exactly as before. Additive and idempotent; no earlier migration changes.

-- ---------------------------------------------------------------------
-- policies.clipboard_config
-- ---------------------------------------------------------------------
alter table public.policies add column if not exists clipboard_config jsonb;

create or replace function public.clipboard_app_list_is_valid(v jsonb)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(v) = 'null'
    or (jsonb_typeof(v) = 'array'
        and jsonb_array_length(v) <= 200
        and (select bool_and(jsonb_typeof(e) = 'string' and (e #>> '{}') ~ '^[a-z0-9._+ -]{1,60}\.exe$')
               from jsonb_array_elements(v) as e) is not false);
$$;

create or replace function public.clipboard_config_is_valid(cfg jsonb)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(cfg) = 'object'
    and (select bool_and(
          case
            when k = 'detectors' then
              jsonb_typeof(cfg -> k) = 'null'
              or (jsonb_typeof(cfg -> k) = 'array'
                  and (select bool_and(jsonb_typeof(e) = 'string' and (e #>> '{}') in (
                         'card_number', 'iban', 'bank_account', 'national_id', 'phone', 'email', 'password',
                         'connection_string', 'api_key', 'secret', 'jwt', 'bearer_token', 'private_key', 'otp',
                         'recovery_codes', 'suspicious_url', 'sensitive_file', 'image'))
                       from jsonb_array_elements(cfg -> k) as e) is not false)
            when k = 'min_confidence' then
              jsonb_typeof(cfg -> k) = 'null'
              or (jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 0 and 1)
            when k = 'min_risk' then
              jsonb_typeof(cfg -> k) = 'null'
              or (jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 0 and 100
                  and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric))
            when k = 'handling' then
              jsonb_typeof(cfg -> k) = 'null'
              or (jsonb_typeof(cfg -> k) = 'object'
                  and (select bool_and(
                         c in ('credentials', 'secrets', 'financial', 'identity', 'authentication', 'urls', 'files', 'images')
                         and (cfg -> k ->> c) in ('ignore', 'log', 'block'))
                       from jsonb_object_keys(cfg -> k) as c) is not false)
            when k = 'paste_block_mode' then
              jsonb_typeof(cfg -> k) = 'null' or (cfg ->> k) in ('everywhere', 'listed_apps_only')
            when k in ('allowed_apps', 'blocked_apps') then
              public.clipboard_app_list_is_valid(cfg -> k)
            when k = 'include_file_names' then
              jsonb_typeof(cfg -> k) in ('boolean', 'null')
            when k = 'paste_enforcement' then
              jsonb_typeof(cfg -> k) = 'null' or (cfg ->> k) in ('keyboard', 'keyboard_and_clipboard')
            else false
          end)
        from jsonb_object_keys(cfg) as k) is not false;
$$;

alter table public.policies drop constraint if exists policies_clipboard_config_shape;
alter table public.policies add constraint policies_clipboard_config_shape check (
  clipboard_config is null
  or (type in ('monitor_clipboard', 'block_sensitive_clipboard') and public.clipboard_config_is_valid(clipboard_config))
);

-- ---------------------------------------------------------------------
-- clipboard_events: clipboard security columns
-- ---------------------------------------------------------------------
alter table public.clipboard_events add column if not exists event_id uuid;
alter table public.clipboard_events add column if not exists text_type text;
alter table public.clipboard_events add column if not exists sensitivity text;
alter table public.clipboard_events add column if not exists primary_detector text;
alter table public.clipboard_events add column if not exists findings jsonb;
alter table public.clipboard_events add column if not exists risk_band text;
alter table public.clipboard_events add column if not exists risk_reasons jsonb;
alter table public.clipboard_events add column if not exists decision text;
alter table public.clipboard_events add column if not exists decision_reason text;
alter table public.clipboard_events add column if not exists destination_category text;
alter table public.clipboard_events add column if not exists paste_method text;
alter table public.clipboard_events add column if not exists policy_hash text;
alter table public.clipboard_events add column if not exists content_meta jsonb;

alter table public.clipboard_events drop constraint if exists clipboard_events_event_id_key;
alter table public.clipboard_events add constraint clipboard_events_event_id_key unique (event_id);

alter table public.clipboard_events drop constraint if exists clipboard_events_finding_kind_check;
alter table public.clipboard_events add constraint clipboard_events_finding_kind_check
  check (finding_kind in ('pii', 'phishing_url', 'clipboard'));

alter table public.clipboard_events drop constraint if exists clipboard_events_content_kind_check;
alter table public.clipboard_events add constraint clipboard_events_content_kind_check
  check (content_kind in ('text', 'url', 'files', 'image', 'html', 'rtf', 'mixed', 'unknown', 'excluded'));

alter table public.clipboard_events drop constraint if exists clipboard_events_text_type_check;
alter table public.clipboard_events add constraint clipboard_events_text_type_check check (text_type in (
  'ordinary_text', 'email', 'phone', 'national_id', 'card', 'iban', 'bank_account', 'credential', 'secret', 'api_key',
  'token', 'private_key', 'otp', 'source_code', 'url', 'structured_data', 'none', 'unknown'
));

alter table public.clipboard_events drop constraint if exists clipboard_events_sensitivity_check;
alter table public.clipboard_events add constraint clipboard_events_sensitivity_check
  check (sensitivity in ('restricted', 'confidential', 'internal'));

alter table public.clipboard_events drop constraint if exists clipboard_events_primary_detector_check;
alter table public.clipboard_events add constraint clipboard_events_primary_detector_check check (primary_detector in (
  'card_number', 'iban', 'bank_account', 'national_id', 'phone', 'email', 'password', 'connection_string', 'api_key',
  'secret', 'jwt', 'bearer_token', 'private_key', 'otp', 'recovery_codes', 'suspicious_url', 'sensitive_file', 'image'
));

alter table public.clipboard_events drop constraint if exists clipboard_events_risk_band_check;
alter table public.clipboard_events add constraint clipboard_events_risk_band_check
  check (risk_band in ('low', 'medium', 'high', 'critical'));

alter table public.clipboard_events drop constraint if exists clipboard_events_decision_check;
alter table public.clipboard_events add constraint clipboard_events_decision_check
  check (decision in ('logged', 'allowed', 'blocked'));

alter table public.clipboard_events drop constraint if exists clipboard_events_decision_reason_check;
alter table public.clipboard_events add constraint clipboard_events_decision_reason_check check (decision_reason in (
  'copy', 'blocking_off', 'handling_log', 'allowed_app', 'blocked_app', 'default_allow', 'default_block',
  'not_intercepted', 'helper_policy'
));

alter table public.clipboard_events drop constraint if exists clipboard_events_destination_category_check;
alter table public.clipboard_events add constraint clipboard_events_destination_category_check check (destination_category in (
  'browser', 'terminal', 'remote_desktop', 'messaging', 'email', 'cloud_storage', 'office', 'ide', 'other', 'unknown'
));

alter table public.clipboard_events drop constraint if exists clipboard_events_paste_method_check;
alter table public.clipboard_events add constraint clipboard_events_paste_method_check
  check (paste_method in ('keyboard', 'clipboard_read'));

alter table public.clipboard_events drop constraint if exists clipboard_events_policy_hash_check;
alter table public.clipboard_events add constraint clipboard_events_policy_hash_check
  check (char_length(policy_hash) <= 128);

-- findings: 1-50 masked findings, each exactly {detector, category,
-- confidence, masked_value, reason}; a masked value always shows it is
-- masked ('*' or the word "masked").
create or replace function public.clipboard_findings_are_valid(v jsonb)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(v) = 'array'
    and jsonb_array_length(v) between 1 and 50
    and octet_length(v::text) <= 32768
    and (select bool_and(
           jsonb_typeof(f) = 'object'
           and (select count(*) from jsonb_object_keys(f)) = 5
           and f ? 'detector' and f ? 'category' and f ? 'confidence' and f ? 'masked_value' and f ? 'reason'
           and (f ->> 'detector') in (
             'card_number', 'iban', 'bank_account', 'national_id', 'phone', 'email', 'password', 'connection_string',
             'api_key', 'secret', 'jwt', 'bearer_token', 'private_key', 'otp', 'recovery_codes', 'suspicious_url',
             'sensitive_file', 'image')
           and (f ->> 'category') in ('credentials', 'secrets', 'financial', 'identity', 'authentication', 'urls', 'files', 'images')
           and jsonb_typeof(f -> 'confidence') = 'number' and (f ->> 'confidence')::numeric between 0 and 1
           and jsonb_typeof(f -> 'masked_value') = 'string' and char_length(f ->> 'masked_value') between 1 and 128
           and ((f ->> 'masked_value') like '%*%' or (f ->> 'masked_value') ilike '%masked%')
           and jsonb_typeof(f -> 'reason') = 'string' and char_length(f ->> 'reason') between 1 and 160)
         from jsonb_array_elements(v) as f) is not false;
$$;

create or replace function public.clipboard_risk_reasons_are_valid(v jsonb)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(v) = 'array'
    and jsonb_array_length(v) <= 20
    and (select bool_and(
           jsonb_typeof(r) = 'object'
           and (select count(*) from jsonb_object_keys(r)) = 2
           and jsonb_typeof(r -> 'code') = 'string' and (r ->> 'code') ~ '^[a-z_]{1,24}:[a-z0-9_]{1,40}$'
           and jsonb_typeof(r -> 'points') = 'number' and (r ->> 'points')::numeric between -100 and 100
           and (r ->> 'points')::numeric = trunc((r ->> 'points')::numeric))
         from jsonb_array_elements(v) as r) is not false;
$$;

-- Restated from 0035 with the clipboard branch.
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
  or
  (finding_kind = 'clipboard'
    and event_id is not null
    and findings is not null and public.clipboard_findings_are_valid(findings)
    and primary_detector is not null and text_type is not null and sensitivity is not null
    and confidence is not null and risk_score is not null and risk_band is not null
    and risk_reasons is not null and public.clipboard_risk_reasons_are_valid(risk_reasons)
    and decision is not null and decision_reason is not null
    and (content_meta is null or (jsonb_typeof(content_meta) = 'object' and octet_length(content_meta::text) <= 8192))
    and detection_type is null and rule_name is null and masked_value is null
    and host is null and match_type is null and blocklist_source is null and matched_brand is null
    and has_checksum = false and checksum_valid = false)
);

-- The clipboard-security columns belong to clipboard rows only.
alter table public.clipboard_events drop constraint if exists clipboard_events_clipboard_columns;
alter table public.clipboard_events add constraint clipboard_events_clipboard_columns check (
  finding_kind = 'clipboard'
  or (text_type is null and sensitivity is null and primary_detector is null and findings is null and risk_band is null
      and risk_reasons is null and decision is null and decision_reason is null and destination_category is null
      and paste_method is null and policy_hash is null and content_meta is null
      and content_kind in ('text', 'files'))
);

-- What a clipboard row's decision can be for its operation.
alter table public.clipboard_events drop constraint if exists clipboard_events_decision_shape;
alter table public.clipboard_events add constraint clipboard_events_decision_shape check (
  finding_kind <> 'clipboard'
  or (event_type = 'copy' and decision = 'logged' and decision_reason = 'copy')
  or (event_type = 'paste' and decision = 'allowed'
      and decision_reason in ('blocking_off', 'handling_log', 'allowed_app', 'default_allow', 'not_intercepted'))
  or (event_type = 'paste_blocked' and decision = 'blocked'
      and decision_reason in ('blocked_app', 'default_block', 'helper_policy'))
);

-- Restated from 0031: pastes may carry clipboard findings too.
alter table public.clipboard_events drop constraint if exists clipboard_events_paste_shape;
alter table public.clipboard_events add constraint clipboard_events_paste_shape check (
  (event_type = 'copy' and destination_process is null and destination_label is null
    and destination_category is null and paste_method is null)
  or (event_type in ('paste', 'paste_blocked') and finding_kind in ('pii', 'clipboard') and destination_process is not null)
);

-- Restated from 0031: clipboard rows never name a file (base names, when
-- allowed, are in content_meta).
alter table public.clipboard_events drop constraint if exists clipboard_events_file_shape;
alter table public.clipboard_events add constraint clipboard_events_file_shape check (
  (finding_kind = 'clipboard' and file_name is null)
  or (finding_kind <> 'clipboard'
      and ((content_kind = 'text' and file_name is null)
        or (content_kind = 'files' and finding_kind = 'pii' and file_name is not null)))
);

create index if not exists clipboard_events_risk_idx on public.clipboard_events (risk_score desc, occurred_at desc)
  where finding_kind = 'clipboard';

-- ---------------------------------------------------------------------
-- Conversion: clipboard rows -> incident + alert
-- ---------------------------------------------------------------------
-- Alert severity from the clipboard risk band: critical -> critical,
-- medium/high -> warning, low -> info; a blocked paste is at least warning.
create or replace function public.clipboard_alert_severity(p_event_type text, p_risk_score int)
returns text
language sql
immutable
as $$
  select case
    when p_risk_score >= 75 then 'critical'
    when p_risk_score >= 25 or p_event_type = 'paste_blocked' then 'warning'
    else 'info'
  end;
$$;

create or replace function public.clipboard_security_summary(
  p_event_type text, p_primary_detector text, p_findings jsonb, p_sensitivity text, p_risk_score int, p_risk_band text,
  p_destination_label text, p_destination_process text, p_decision_reason text
)
returns text
language sql
immutable
as $$
  select case p_event_type
      when 'paste_blocked' then format('Paste into %s was blocked: ', coalesce(nullif(p_destination_label, ''), p_destination_process))
      when 'paste' then format('Sensitive clipboard content was pasted into %s: ', coalesce(nullif(p_destination_label, ''), p_destination_process))
      else 'Sensitive content copied to the clipboard: '
    end
    || replace(p_primary_detector, '_', ' ')
    || case when jsonb_array_length(p_findings) > 1 then format(' (+%s more finding(s))', jsonb_array_length(p_findings) - 1) else '' end
    || format(' [%s, risk %s %s', p_sensitivity, p_risk_score, p_risk_band)
    || case when p_event_type = 'copy' then ']' else format(', %s]', replace(p_decision_reason, '_', ' ')) end
    || '.';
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
  if new.finding_kind = 'clipboard' then
    v_summary := public.clipboard_security_summary(
      new.event_type, new.primary_detector, new.findings, new.sensitivity, new.risk_score, new.risk_band,
      new.destination_label, new.destination_process, new.decision_reason);
    v_severity := public.clipboard_alert_severity(new.event_type, new.risk_score);
  else
    -- Unchanged from 0035 for pii / phishing_url rows.
    v_summary := public.clipboard_incident_summary(
      new.event_type, new.content_kind, new.file_name, new.destination_label, new.destination_process,
      public.text_finding_description(new.finding_kind, new.detection_type, new.rule_name, new.risk_score,
        new.host, new.match_type, new.blocklist_source, new.matched_brand));
    v_severity := case
      when new.event_type in ('paste', 'paste_blocked') then 'warning'
      when new.finding_kind = 'phishing_url' then public.phishing_alert_severity(new.risk_score)
      when new.checksum_valid then 'warning'
      else 'info'
    end;
  end if;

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

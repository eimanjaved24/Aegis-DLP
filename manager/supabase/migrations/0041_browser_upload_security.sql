-- ============================================================================
-- 0041: Browser upload security, Phase 1 -- file-selection evidence, SHA-256,
--       content-aware classification and PII counts, destination evidence,
--       a dedicated policy with warn-only evaluation, risk
-- ============================================================================
--
-- What a row means: a file was SELECTED in a browser's file-picker dialog.
-- The dialog may have been cancelled and nothing observes an upload, so
-- upload_status is always 'unknown' -- this schema has no way to store
-- 'confirmed'. Phase 1 blocks nothing: policy_decision may be 'block', but
-- effective_action is only ever 'monitor' or 'warn', and a block decision
-- always carries enforcement_status = 'block_not_supported'.
--
-- Policy type (policies.type):
--   monitor_browser_uploads  analyze files selected in browser upload dialogs
--                            and evaluate them against browser_upload_config.
--                            Never blocks (Phase 1).
--
-- policies.browser_upload_config (every key optional; absent = default):
--   action                      monitor | warn (default) | block
--                               (block is recorded as the decision only)
--   scope                       monitored_extensions (default) | all_files
--   monitored_extensions        extensions, with scope monitored_extensions
--   min_classification          confidential (default) | restricted
--   pii_detectors               built-in PII detectors (default: all)
--   pii_min_confidence          0-1 (default 0)
--   pii_min_findings            1-100000 (default 1)
--   blocked_file_categories / allowed_file_categories
--   blocked_destinations / allowed_destinations   host names (subdomains match)
--   unknown_destination_action  allow (default) | warn | block
--   incomplete_scan_action      allow | warn (default) | block
--   alert_min_risk              0-100 (default 50)
--
-- browser_upload_events gains the Phase 1 columns. Rows written before
-- this migration, and rows from agents older than Phase 1, keep every new
-- column null (schema_version is null) and keep their previous meaning and
-- incident behavior. Phase 1 rows (schema_version = 2) must be complete and
-- internally consistent. Never stored: file contents, raw PII values (only
-- categories and counts), full URLs (only the page host). The full file
-- path is only present when the agent is configured to send it.
--
-- Additive and idempotent; no earlier migration is modified.

-- ---------------------------------------------------------------------
-- Policy type and browser_upload_config
-- ---------------------------------------------------------------------
alter table public.policies drop constraint if exists policies_type_check;
alter table public.policies add constraint policies_type_check check (
  type in (
    'block_usb_storage', 'block_file_copy', 'block_printing', 'pii_discovery', 'detect_phishing_url',
    'monitor_clipboard', 'block_sensitive_clipboard', 'detect_screen_text',
    'monitor_printing', 'block_sensitive_printing',
    'monitor_usb_devices', 'block_usb_devices',
    'monitor_bluetooth_devices', 'block_bluetooth_devices',
    'monitor_browser_uploads'
  )
);

alter table public.policies add column if not exists browser_upload_config jsonb;

create or replace function public.browser_upload_config_is_valid(cfg jsonb)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(cfg) = 'object'
    and (select bool_and(
          case
            when k = 'action' then cfg ->> k in ('monitor', 'warn', 'block')
            when k = 'scope' then cfg ->> k in ('monitored_extensions', 'all_files')
            when k = 'monitored_extensions' then
              public.usb_string_list_is_valid(cfg -> k, '^[a-z0-9]{1,16}$', 200) and coalesce(cfg ->> 'scope', '') <> 'all_files'
            when k = 'min_classification' then cfg ->> k in ('confidential', 'restricted')
            when k = 'pii_detectors' then
              public.usb_string_list_is_valid(cfg -> k,
                '^(card_number|iban|bank_account|national_id|phone|email|passport_number|customer_id|order_id|address|date_of_birth)$', 11)
              and jsonb_array_length(cfg -> k) > 0
            when k = 'pii_min_confidence' then jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 0 and 1
            when k = 'pii_min_findings' then jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 1 and 100000
              and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric)
            when k in ('blocked_file_categories', 'allowed_file_categories') then
              public.usb_string_list_is_valid(cfg -> k,
                '^(document|spreadsheet|presentation|pdf|text|archive|executable|image|legacy_office|empty|unknown)$', 11)
            when k in ('blocked_destinations', 'allowed_destinations') then
              public.usb_string_list_is_valid(cfg -> k,
                '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$', 500)
            when k in ('unknown_destination_action', 'incomplete_scan_action') then cfg ->> k in ('allow', 'warn', 'block')
            when k = 'alert_min_risk' then jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 0 and 100
              and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric)
            else false
          end) from jsonb_object_keys(cfg) as k) is not false
    -- A category or destination can't be both blocked and allowed.
    and not exists (
      select 1 from jsonb_array_elements_text(coalesce(cfg -> 'blocked_file_categories', '[]'::jsonb)) b
      join jsonb_array_elements_text(coalesce(cfg -> 'allowed_file_categories', '[]'::jsonb)) a on a = b)
    and not exists (
      select 1 from jsonb_array_elements_text(coalesce(cfg -> 'blocked_destinations', '[]'::jsonb)) b
      join jsonb_array_elements_text(coalesce(cfg -> 'allowed_destinations', '[]'::jsonb)) a on a = b);
$$;

alter table public.policies drop constraint if exists policies_browser_upload_config_shape;
alter table public.policies add constraint policies_browser_upload_config_shape check (
  browser_upload_config is null
  or (type = 'monitor_browser_uploads' and public.browser_upload_config_is_valid(browser_upload_config))
);

-- ---------------------------------------------------------------------
-- browser_upload_events: Phase 1 columns
-- ---------------------------------------------------------------------
alter table public.browser_upload_events
  add column if not exists event_id                uuid unique,
  add column if not exists schema_version          int,
  add column if not exists browser_family          text,
  add column if not exists evidence                text[],
  add column if not exists upload_status           text,
  add column if not exists destination_host        text,
  add column if not exists destination_source      text,
  add column if not exists destination_confidence  text,
  add column if not exists destination_category    text,
  add column if not exists path_hash               text,
  add column if not exists file_location           text,
  add column if not exists file_size               bigint,
  add column if not exists file_modified_at        timestamptz,
  add column if not exists detected_format         text,
  add column if not exists file_category           text,
  add column if not exists file_category_source    text,
  add column if not exists extension_mismatch      boolean,
  add column if not exists monitored_extension     boolean,
  add column if not exists is_link                 boolean,
  add column if not exists metadata_status         text,
  add column if not exists hash_algorithm          text,
  add column if not exists sha256                  text,
  add column if not exists hash_status             text,
  add column if not exists hash_skip_reason        text,
  add column if not exists content_scan_status     text,
  add column if not exists content_scan_detail     text,
  add column if not exists content_source          text,
  add column if not exists scan_attempts           int,
  add column if not exists scanned_at              timestamptz,
  add column if not exists classification          text,
  add column if not exists classification_basis    text,
  add column if not exists classification_evidence text[],
  add column if not exists pii_scan_status         text,
  add column if not exists pii_findings            jsonb,
  add column if not exists pii_total               int,
  add column if not exists policy_source           text,
  add column if not exists policy_id               uuid,
  add column if not exists policy_version          text,
  add column if not exists policy_hash             text,
  add column if not exists configured_action       text,
  add column if not exists policy_decision         text,
  add column if not exists decision_reason         text,
  add column if not exists matched_rule            text,
  add column if not exists effective_action        text,
  add column if not exists enforcement_status      text,
  add column if not exists evaluated_at            timestamptz,
  add column if not exists risk_score              int,
  add column if not exists risk_band               text,
  add column if not exists risk_factors            jsonb,
  add column if not exists alert                   boolean;

-- Categories and counts only: {type, count, max_confidence}, no value of any kind.
create or replace function public.browser_upload_pii_findings_are_valid(v jsonb, p_total int)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(v) = 'array'
    and jsonb_array_length(v) <= 16
    and (select bool_and(jsonb_typeof(f) = 'object'
                         and (select count(*) from jsonb_object_keys(f)) = 3
                         and (f ->> 'type') ~ '^(card_number|iban|bank_account|national_id|phone|email|passport_number|customer_id|order_id|address|date_of_birth)$'
                         and jsonb_typeof(f -> 'count') = 'number' and (f ->> 'count')::numeric between 1 and 10000000
                         and (f ->> 'count')::numeric = trunc((f ->> 'count')::numeric)
                         and jsonb_typeof(f -> 'max_confidence') = 'number' and (f ->> 'max_confidence')::numeric between 0 and 1)
           from jsonb_array_elements(v) as f) is not false
    and (select count(distinct f ->> 'type') from jsonb_array_elements(v) as f) = jsonb_array_length(v)
    and coalesce((select sum((f ->> 'count')::int) from jsonb_array_elements(v) as f), 0) = p_total;
$$;

alter table public.browser_upload_events drop constraint if exists browser_upload_events_phase1_shape;
alter table public.browser_upload_events add constraint browser_upload_events_phase1_shape check (
  -- Legacy row: none of the Phase 1 columns.
  (schema_version is null and event_id is null and evidence is null and upload_status is null and sha256 is null
   and hash_status is null and policy_decision is null and effective_action is null and enforcement_status is null
   and risk_score is null and alert is null and pii_findings is null and classification is null)
  or coalesce((
    schema_version = 2 and event_id is not null
    and browser_family in ('chrome', 'edge', 'firefox', 'other')

    -- Evidence: what was observed. Never an upload confirmation.
    and evidence <@ array['observed_file_selection', 'browser_page_observed', 'destination_inferred']::text[]
    and 'observed_file_selection' = any (evidence)
    and upload_status = 'unknown'
    and destination_source in ('address_bar', 'none')
    and destination_confidence in ('none', 'low', 'medium')
    and (destination_host is null) = (destination_source = 'none')
    and (destination_host is null) = (destination_confidence = 'none')
    and (destination_host is null) = (destination_category is null)
    and (destination_host is null or (char_length(destination_host) <= 253
         and destination_host ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'))
    and (destination_category is null or destination_category in ('known_upload_service', 'other'))
    and (destination_confidence = 'medium') = (destination_category is not distinct from 'known_upload_service')
    and ('browser_page_observed' = any (evidence)) = (destination_host is not null)
    and ('destination_inferred' = any (evidence)) = (destination_category is not distinct from 'known_upload_service')

    -- File metadata.
    and (path_hash is null or path_hash ~ '^p-[0-9a-f]{32}$')
    and file_location in ('user_profile', 'local', 'network', 'removable', 'unknown')
    and (file_size is null or file_size >= 0)
    and (detected_format is null or detected_format in (
      'empty', 'text', 'csv', 'json', 'pdf', 'png', 'jpeg', 'gif', 'zip', 'docx', 'xlsx', 'pptx', 'ole2', 'exe', 'dll', 'unknown'))
    and file_category in ('document', 'spreadsheet', 'presentation', 'pdf', 'text', 'archive', 'executable', 'image',
                          'legacy_office', 'empty', 'unknown')
    and file_category_source in ('content', 'extension', 'none')
    and extension_mismatch is not null and monitored_extension is not null and is_link is not null
    and metadata_status in ('complete', 'partial', 'unavailable')

    -- Hash: a digest only when hashing completed, and then always one.
    and hash_algorithm = 'sha256'
    and hash_status in ('completed', 'failed', 'skipped', 'not_attempted')
    and (hash_status = 'completed') = (sha256 is not null)
    and (sha256 is null or sha256 ~ '^[0-9a-f]{64}$')
    and (hash_status = 'completed') = (hash_skip_reason is null)
    and (hash_skip_reason is null or hash_skip_reason in (
      'gone', 'too_large', 'locked', 'access_denied', 'changed_while_hashing', 'disabled', 'error',
      'path_unavailable', 'not_regular_file', 'not_analyzed'))

    -- Content scan, classification and PII.
    and content_scan_status in ('completed', 'partial', 'not_enabled', 'unsupported_format', 'encrypted', 'corrupt', 'too_large',
                                'unreadable', 'timeout', 'stale', 'failed')
    and (content_scan_detail is null or char_length(content_scan_detail) <= 200)
    and (content_source is null or content_source in ('text', 'docx', 'xlsx', 'pdf'))
    and scan_attempts between 0 and 10
    and scanned_at is not null
    and classification in ('restricted', 'confidential', 'internal', 'unknown')
    and classification_basis in ('content', 'extension_only', 'none')
    and cardinality(classification_evidence) <= 16
    and pii_scan_status in ('completed', 'partial', 'not_performed', 'not_enabled')
    and pii_total >= 0
    and public.browser_upload_pii_findings_are_valid(pii_findings, pii_total)
    and (pii_scan_status not in ('not_performed', 'not_enabled') or pii_total = 0)
    -- "internal" means a complete scan found nothing; findings mean confidential or restricted.
    and (classification <> 'internal' or (content_scan_status = 'completed' and pii_total = 0))
    and ((classification in ('restricted', 'confidential')) = (pii_total > 0))
    and ((classification_basis = 'content') = (classification <> 'unknown'))
    -- Content is only read under a browser upload policy.
    and ((policy_source = 'none') = (content_scan_status = 'not_enabled'))
    and ((policy_source = 'none') = (pii_scan_status = 'not_enabled'))

    -- Policy decision versus what Phase 1 did.
    and policy_source in ('monitor_browser_uploads', 'none')
    and (policy_hash is null or char_length(policy_hash) <= 128)
    and (policy_version is null or char_length(policy_version) <= 64)
    and policy_decision in ('allow', 'warn', 'block')
    and decision_reason in ('no_policy', 'blocked_destination', 'blocked_file_category', 'allowed_destination', 'sensitive_content',
                            'allowed_file_category', 'incomplete_scan', 'unknown_destination', 'default_allow')
    and (matched_rule is null or char_length(matched_rule) <= 100)
    and (policy_source = 'none') = (decision_reason = 'no_policy')
    and (policy_source = 'none') = (configured_action is null)
    and (configured_action is null or configured_action in ('monitor', 'warn', 'block'))
    and (decision_reason not in ('no_policy', 'default_allow', 'allowed_destination', 'allowed_file_category') or policy_decision = 'allow')
    and effective_action in ('monitor', 'warn')
    and effective_action = case
      when policy_decision = 'allow' or configured_action is distinct from 'warn' and configured_action is distinct from 'block' then 'monitor'
      else 'warn' end
    and enforcement_status = case when policy_decision = 'block' then 'block_not_supported' else 'not_requested' end
    and evaluated_at is not null

    -- Risk: factors add up to the score; a warning always alerts.
    and risk_score between 0 and 100
    and risk_band = case when risk_score >= 75 then 'critical' when risk_score >= 50 then 'high' when risk_score >= 25 then 'medium' else 'low' end
    and public.bluetooth_risk_factors_are_valid(risk_factors, risk_score)
    and alert is not null
    and (effective_action <> 'warn' or alert)
  ), false)
);

create index if not exists browser_upload_events_decision_idx on public.browser_upload_events (policy_decision, occurred_at desc);
create index if not exists browser_upload_events_classification_idx on public.browser_upload_events (classification, occurred_at desc);
create index if not exists browser_upload_events_risk_idx on public.browser_upload_events (risk_band, occurred_at desc);
create index if not exists browser_upload_events_sha256_idx on public.browser_upload_events (sha256) where sha256 is not null;

comment on column public.browser_upload_events.upload_status is
  'Always ''unknown'': a file-picker observation is not an upload, and Phase 1 has no signal that confirms one.';
comment on column public.browser_upload_events.effective_action is
  'What Phase 1 did: monitor (recorded) or warn (recorded and alerted). Never block -- see enforcement_status.';
comment on column public.browser_upload_events.enforcement_status is
  'not_requested, or block_not_supported when the policy decided block: upload blocking is not implemented in Phase 1.';
comment on column public.browser_upload_events.destination_host is
  'Host of the page the browser showed when the dialog closed (no path or query). Where the user was, not proof of where bytes went.';

-- ---------------------------------------------------------------------
-- Incidents: legacy rows as before; Phase 1 rows when they alert
-- ---------------------------------------------------------------------
-- Phase 1 incidents describe an observed file SELECTION and the policy's
-- decision; action_taken is always 'logged' (never 'blocked').
--   risk band critical                       critical
--   decision block, or risk band high        warning
--   otherwise                                info
create or replace function public.browser_upload_phase1_summary(
  p_file text, p_category text, p_host text, p_dest_category text, p_classification text, p_pii jsonb, p_scan text,
  p_decision text, p_effective text, p_reason text, p_rule text, p_risk int, p_band text
)
returns text
language sql
immutable
as $$
  select format('File selected in a browser upload dialog (upload not confirmed): "%s" (%s)',
           coalesce(nullif(p_file, ''), '(unknown file)'), replace(p_category, '_', ' '))
    || case when p_host is null then ', page unknown'
            else format(' on %s%s', p_host, case when p_dest_category = 'known_upload_service' then ' (file-sharing service)' else '' end) end
    || case
         when p_classification in ('restricted', 'confidential') then format(' -- %s content: %s', p_classification,
           (select string_agg(replace(f ->> 'type', '_', ' ') || ' x' || (f ->> 'count'), ', ' order by f ->> 'type')
              from jsonb_array_elements(p_pii) as f))
         when p_classification = 'internal' then ' -- no sensitive data found'
         else format(' -- content not fully scanned (%s)', replace(p_scan, '_', ' '))
       end
    || case p_decision
         when 'block' then '; policy would block it (not enforced: upload blocking is not implemented in Phase 1)'
         when 'warn' then case when p_effective = 'warn' then '; policy warning' else '; policy violation (monitor mode)' end
         else ''
       end
    || format(' [%s%s; risk %s %s].', replace(p_reason, '_', ' '), coalesce('; ' || p_rule, ''), p_risk, p_band);
$$;

create or replace function public.incidentize_browser_upload_event()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_incident_id uuid;
  v_summary     text;
  v_severity    text;
  v_policy_id   uuid;
begin
  if new.schema_version is null then
    -- Legacy rows (agents before Phase 1): unchanged from migration 0013.
    if new.confidence not in ('medium', 'high') then
      return new;
    end if;
    v_summary := public.browser_upload_incident_summary(new.selected_file_name, new.confidence, new.corroborating_domain);
    insert into public.incidents (endpoint_id, source, summary, file_path, action_taken, created_at)
    values (new.endpoint_id, 'browser_upload', v_summary, new.selected_file_path, 'logged', new.occurred_at)
    returning id into v_incident_id;
    insert into public.alerts (incident_id, type, message, severity, created_at)
    values (v_incident_id, 'incident_created', 'New incident: ' || v_summary, 'info', new.occurred_at);
    return new;
  end if;

  if not new.alert then
    return new;
  end if;
  v_severity := case
    when new.risk_band = 'critical' then 'critical'
    when new.policy_decision = 'block' or new.risk_band = 'high' then 'warning'
    else 'info'
  end;
  v_summary := public.browser_upload_phase1_summary(
    new.selected_file_name, new.file_category, new.destination_host, new.destination_category, new.classification, new.pii_findings,
    new.content_scan_status, new.policy_decision, new.effective_action, new.decision_reason, new.matched_rule, new.risk_score, new.risk_band);
  select id into v_policy_id from public.policies where id = new.policy_id;

  insert into public.incidents (endpoint_id, policy_id, source, summary, file_path, action_taken, created_at)
  values (new.endpoint_id, v_policy_id, 'browser_upload', v_summary, new.selected_file_path, 'logged', new.occurred_at)
  returning id into v_incident_id;
  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (v_incident_id, 'incident_created', 'New incident: ' || v_summary, v_severity, new.occurred_at);
  return new;
end;
$$;

-- The trigger from 0013 already calls incidentize_browser_upload_event();
-- re-created here so this migration is self-contained.
drop trigger if exists incidentize_browser_upload_trigger on public.browser_upload_events;
create trigger incidentize_browser_upload_trigger
  after insert on public.browser_upload_events
  for each row execute function public.incidentize_browser_upload_event();

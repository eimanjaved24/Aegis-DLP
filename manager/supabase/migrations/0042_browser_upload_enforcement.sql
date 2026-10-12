-- ============================================================================
-- 0042: Browser upload security, Phase 2 -- enforcement by the managed
--       browser extension, upload-attempt states, extension health
-- ============================================================================
--
-- Phase 2 rows (schema_version = 3, source = 'extension') describe an upload
-- ATTEMPT the Aegis-DLP browser extension intercepted: the selected files
-- were kept from the page until the agent decided, then handed over or
-- kept back. What is (and is not) claimed:
--   * upload_status is 'prevented' only when the attempt ended in
--     upload_blocked -- the extension kept the files from the page, so that
--     attempt could not send them. Otherwise 'unknown'. Nothing here can say
--     an upload COMPLETED: there is no reliable completion signal, and
--     'upload_completed' is not an accepted state.
--   * enforcement_status 'blocked' requires a block decision, a "withheld"
--     outcome and outcome_verified (the extension returned the agent's
--     decision token). A "withheld" without the token is
--     'outcome_unverified', never 'blocked'.
--   * a fallback (no decision: agent / native host unavailable, decision
--     timeout) is recorded as such, with the policy's fallback_mode.
--
-- policies.browser_upload_config gains (all optional):
--   enforcement          off (default: Phase 1, nothing blocked) | extension
--   fallback_mode        fail_open (default) | fail_closed
--   decision_timeout_ms  1000-60000 (default 15000)
--   warn_mode            confirm (default) | notify
--   max_file_size_mb     1-1000000 (files over it violate the policy)
--
-- browser_extension_status: the latest health per endpoint and browser
-- (extension / native host versions, connected or not), reported by the
-- agent.
--
-- Phase 1 rows (schema_version 2) and legacy rows keep their meaning; their
-- checks are restated below with one addition: decision_reason
-- 'file_too_large' (the new max_file_size_mb rule).
--
-- Additive and idempotent; no earlier migration is modified.

-- ---------------------------------------------------------------------
-- browser_upload_config: Phase 2 keys
-- ---------------------------------------------------------------------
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
            -- Phase 2 (0042)
            when k = 'enforcement' then cfg ->> k in ('off', 'extension')
            when k = 'fallback_mode' then cfg ->> k in ('fail_open', 'fail_closed')
            when k = 'decision_timeout_ms' then jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 1000 and 60000
              and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric)
            when k = 'warn_mode' then cfg ->> k in ('confirm', 'notify')
            when k = 'max_file_size_mb' then jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 1 and 1000000
              and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric)
            else false
          end) from jsonb_object_keys(cfg) as k) is not false
    and not exists (
      select 1 from jsonb_array_elements_text(coalesce(cfg -> 'blocked_file_categories', '[]'::jsonb)) b
      join jsonb_array_elements_text(coalesce(cfg -> 'allowed_file_categories', '[]'::jsonb)) a on a = b)
    and not exists (
      select 1 from jsonb_array_elements_text(coalesce(cfg -> 'blocked_destinations', '[]'::jsonb)) b
      join jsonb_array_elements_text(coalesce(cfg -> 'allowed_destinations', '[]'::jsonb)) a on a = b);
$$;

-- ---------------------------------------------------------------------
-- browser_upload_events: Phase 2 columns
-- ---------------------------------------------------------------------
alter table public.browser_upload_events
  add column if not exists source               text,
  add column if not exists attempt_id           uuid,
  add column if not exists attempt_file_index   int,
  add column if not exists attempt_file_count   int,
  add column if not exists mechanism            text,
  add column if not exists frame_type           text,
  add column if not exists top_destination_host text,
  add column if not exists browser_version      text,
  add column if not exists extension_version    text,
  add column if not exists host_version         text,
  add column if not exists protocol_version     int,
  add column if not exists enforcement_mode     text,
  add column if not exists fallback_mode        text,
  add column if not exists decision_source      text,
  add column if not exists attempt_decision     text,
  add column if not exists file_identity        text,
  add column if not exists upload_state         text,
  add column if not exists state_history        jsonb,
  add column if not exists outcome              text,
  add column if not exists outcome_verified     boolean,
  add column if not exists decided_at           timestamptz,
  add column if not exists decision_expires_at  timestamptz,
  add column if not exists enforced_at          timestamptz,
  add column if not exists enforcement_detail   text;

-- Upload-attempt state machine (agent: BrowserUploadStates). There is no
-- transition into upload_completed: no Phase 2 mechanism can confirm one.
create or replace function public.browser_upload_history_is_valid(h jsonb, p_final text)
returns boolean
language sql
immutable
as $$
  with steps as (
    select e.i, e.value ->> 'state' as state, e.value ->> 'at' as at,
           case when jsonb_typeof(e.value) = 'object' then (select count(*) from jsonb_object_keys(e.value)) else 0 end as nkeys
    from jsonb_array_elements(case when jsonb_typeof(h) = 'array' then h else '[]'::jsonb end) with ordinality as e(value, i)
  ),
  allowed(a, b) as (values
    ('file_selected', 'upload_attempt_observed'),
    ('upload_attempt_observed', 'decision_requested'), ('upload_attempt_observed', 'decision_timeout'),
    ('upload_attempt_observed', 'enforcement_unavailable'),
    ('decision_requested', 'decision_returned'), ('decision_requested', 'decision_timeout'),
    ('decision_requested', 'upload_outcome_unknown'),
    ('decision_returned', 'upload_allowed_to_proceed'), ('decision_returned', 'upload_blocked'),
    ('decision_returned', 'enforcement_failed'), ('decision_returned', 'decision_timeout'),
    ('decision_returned', 'upload_outcome_unknown'),
    ('decision_timeout', 'upload_allowed_to_proceed'), ('decision_timeout', 'upload_blocked'),
    ('enforcement_unavailable', 'upload_allowed_to_proceed'), ('enforcement_unavailable', 'upload_blocked'),
    ('upload_allowed_to_proceed', 'upload_outcome_unknown')
  )
  select jsonb_typeof(h) = 'array'
    and jsonb_array_length(h) between 2 and 12
    and (select bool_and(nkeys = 2 and state is not null and at is not null and at ~ '^\d{4}-\d{2}-\d{2}T') from steps)
    and (select state from steps where i = 1) in ('file_selected', 'upload_attempt_observed')
    and (select state from steps order by i desc limit 1) = p_final
    and p_final in ('upload_blocked', 'upload_outcome_unknown', 'enforcement_failed')
    and not exists (
      select 1 from steps s1 join steps s2 on s2.i = s1.i + 1
      where not exists (select 1 from allowed where a = s1.state and b = s2.state));
$$;

alter table public.browser_upload_events drop constraint if exists browser_upload_events_phase1_shape;
alter table public.browser_upload_events drop constraint if exists browser_upload_events_shape;
alter table public.browser_upload_events add constraint browser_upload_events_shape check (
  -- Legacy row: none of the Phase 1 / Phase 2 columns.
  (schema_version is null and event_id is null and evidence is null and upload_status is null and sha256 is null
   and hash_status is null and policy_decision is null and effective_action is null and enforcement_status is null
   and risk_score is null and alert is null and pii_findings is null and classification is null
   and source is null and attempt_id is null and upload_state is null and state_history is null and outcome is null)
  or coalesce((
    schema_version in (2, 3) and event_id is not null
    and browser_family in ('chrome', 'edge', 'firefox', 'other')

    -- File metadata (both versions).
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
    and (classification <> 'internal' or (content_scan_status = 'completed' and pii_total = 0))
    and ((classification in ('restricted', 'confidential')) = (pii_total > 0))
    and ((classification_basis = 'content') = (classification <> 'unknown'))
    and ((policy_source = 'none') = (content_scan_status = 'not_enabled'))
    and ((policy_source = 'none') = (pii_scan_status = 'not_enabled'))

    -- Policy.
    and policy_source in ('monitor_browser_uploads', 'none')
    and (policy_hash is null or char_length(policy_hash) <= 128)
    and (policy_version is null or char_length(policy_version) <= 64)
    and policy_decision in ('allow', 'warn', 'block')
    and (matched_rule is null or char_length(matched_rule) <= 100)
    and (policy_source = 'none') = (configured_action is null)
    and (configured_action is null or configured_action in ('monitor', 'warn', 'block'))
    and evaluated_at is not null

    -- Risk.
    and risk_score between 0 and 100
    and risk_band = case when risk_score >= 75 then 'critical' when risk_score >= 50 then 'high' when risk_score >= 25 then 'medium' else 'low' end
    and public.bluetooth_risk_factors_are_valid(risk_factors, risk_score)
    and alert is not null

    and (
      -- ------------------------------------------------ Phase 1 (schema 2)
      (schema_version = 2
        and source is null and attempt_id is null and upload_state is null and state_history is null and outcome is null
        and outcome_verified is null and decision_source is null and mechanism is null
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
        and decision_reason in ('no_policy', 'blocked_destination', 'blocked_file_category', 'file_too_large', 'allowed_destination',
                                'sensitive_content', 'allowed_file_category', 'incomplete_scan', 'unknown_destination', 'default_allow')
        and (policy_source = 'none') = (decision_reason = 'no_policy')
        and (decision_reason not in ('no_policy', 'default_allow', 'allowed_destination', 'allowed_file_category') or policy_decision = 'allow')
        and effective_action in ('monitor', 'warn')
        and effective_action = case
          when policy_decision = 'allow' or configured_action is distinct from 'warn' and configured_action is distinct from 'block' then 'monitor'
          else 'warn' end
        and enforcement_status = case when policy_decision = 'block' then 'block_not_supported' else 'not_requested' end
        and (effective_action <> 'warn' or alert))
      or
      -- ------------------------------------------------ Phase 2 (schema 3)
      (schema_version = 3
        and source = 'extension'
        and attempt_id is not null
        and attempt_file_count between 1 and 32 and attempt_file_index between 0 and attempt_file_count - 1
        and mechanism in ('file_input', 'drag_drop', 'paste')
        and frame_type in ('top', 'subframe')
        and (top_destination_host is null or (char_length(top_destination_host) <= 253
             and top_destination_host ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'))
        and browser_version ~ '^[0-9][0-9.]{0,31}$' and extension_version ~ '^[0-9][0-9.]{0,31}$' and host_version ~ '^[0-9][0-9.]{0,31}$'
        and protocol_version = 1
        and enforcement_mode in ('off', 'extension')
        and fallback_mode in ('fail_open', 'fail_closed')
        and decision_source in ('agent', 'fallback')
        and file_identity in ('verified_hash', 'metadata_match', 'unverified', 'mismatch')
        and (decision_source = 'agent' or file_identity = 'unverified')
        -- Evidence: what the extension and host observed.
        and evidence <@ array['observed_file_selection', 'upload_attempt_observed', 'destination_from_extension', 'file_dialog_path']::text[]
        and 'upload_attempt_observed' = any (evidence) and 'destination_from_extension' = any (evidence)
        and ('observed_file_selection' = any (evidence)) = (mechanism = 'file_input')
        and ('file_dialog_path' = any (evidence)) = (file_identity <> 'unverified')
        -- Destination: the origin of the frame the file was given to.
        and destination_source in ('extension', 'none')
        and (destination_host is null) = (destination_source = 'none')
        and destination_confidence = case when destination_host is null then 'none' else 'high' end
        and (destination_host is null) = (destination_category is null)
        and (destination_host is null or (char_length(destination_host) <= 253
             and destination_host ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'))
        and (destination_category is null or destination_category in ('known_upload_service', 'other'))
        -- Decision.
        and attempt_decision in ('allow', 'warn', 'block')
        and (case attempt_decision when 'block' then 2 when 'warn' then 1 else 0 end)
            >= (case policy_decision when 'block' then 2 when 'warn' then 1 else 0 end)
        and decision_reason in ('no_policy', 'blocked_destination', 'blocked_file_category', 'file_too_large', 'allowed_destination',
                                'sensitive_content', 'allowed_file_category', 'incomplete_scan', 'unknown_destination', 'default_allow',
                                'decision_unavailable')
        and (decision_reason = 'decision_unavailable') = (decision_source = 'fallback')
        and (decision_source = 'fallback' or (policy_source = 'none') = (decision_reason = 'no_policy'))
        and (decision_reason not in ('no_policy', 'default_allow', 'allowed_destination', 'allowed_file_category') or policy_decision = 'allow')
        and (decided_at is not null) = (decision_source = 'agent')
        and (decision_expires_at is not null) = (decision_source = 'agent')
        and (enforced_at is null) = (outcome is null)
        and (enforcement_detail is null or char_length(enforcement_detail) <= 300)
        and outcome_verified is not null
        and (not outcome_verified or (decision_source = 'agent' and outcome is not null))
        and (outcome is null or outcome in ('withheld', 'released', 'user_proceeded', 'user_cancelled', 'superseded', 'release_failed', 'withhold_failed'))
        -- What the extension did.
        and effective_action in ('allow', 'warn', 'block', 'monitor')
        and effective_action = case
          when decision_source = 'fallback' then attempt_decision
          when policy_source = 'none' or enforcement_mode = 'off' or configured_action = 'monitor' then 'monitor'
          else attempt_decision end
        and (decision_source = 'agent' or (attempt_decision = policy_decision
             and attempt_decision = case fallback_mode when 'fail_closed' then 'block' else 'allow' end))
        and public.browser_upload_history_is_valid(state_history, upload_state)
        and upload_status = case upload_state when 'upload_blocked' then 'prevented' else 'unknown' end
        and enforcement_status in ('blocked', 'allowed', 'monitor_only', 'not_enforced', 'warned_notified', 'warned_proceeded',
          'warned_cancelled', 'fallback_blocked', 'fallback_allowed', 'enforcement_failed', 'outcome_not_reported', 'outcome_unverified', 'superseded')
        and case enforcement_status
          when 'blocked' then effective_action = 'block' and outcome = 'withheld' and outcome_verified and upload_state = 'upload_blocked'
          when 'allowed' then effective_action = 'allow' and outcome = 'released' and upload_state = 'upload_outcome_unknown'
          when 'monitor_only' then effective_action = 'monitor' and policy_source <> 'none' and enforcement_mode = 'extension'
            and outcome = 'released' and upload_state = 'upload_outcome_unknown'
          when 'not_enforced' then effective_action = 'monitor' and (policy_source = 'none' or enforcement_mode = 'off')
            and outcome = 'released' and upload_state = 'upload_outcome_unknown'
          when 'warned_notified' then effective_action = 'warn' and outcome = 'released' and upload_state = 'upload_outcome_unknown'
          when 'warned_proceeded' then effective_action = 'warn' and outcome = 'user_proceeded' and upload_state = 'upload_outcome_unknown'
          when 'warned_cancelled' then effective_action = 'warn' and outcome = 'user_cancelled' and upload_state = 'upload_blocked'
          when 'fallback_blocked' then decision_source = 'fallback' and outcome = 'withheld' and upload_state = 'upload_blocked'
          when 'fallback_allowed' then decision_source = 'fallback' and outcome = 'released' and upload_state = 'upload_outcome_unknown'
          when 'enforcement_failed' then decision_source = 'agent' and outcome is not null and upload_state = 'enforcement_failed'
          when 'outcome_not_reported' then decision_source = 'agent' and outcome is null and upload_state = 'upload_outcome_unknown'
          when 'outcome_unverified' then effective_action = 'block' and outcome = 'withheld' and not outcome_verified
            and upload_state = 'upload_outcome_unknown'
          when 'superseded' then outcome = 'superseded' and upload_state = 'upload_outcome_unknown'
        end
        -- Every prevention, warning, fallback or failure raises an alert.
        and (alert or enforcement_status in ('allowed', 'monitor_only', 'not_enforced', 'superseded')))
    )
  ), false)
);

create index if not exists browser_upload_events_attempt_idx on public.browser_upload_events (attempt_id) where attempt_id is not null;
create index if not exists browser_upload_events_enforcement_idx on public.browser_upload_events (enforcement_status, occurred_at desc);

comment on column public.browser_upload_events.upload_status is
  'unknown | prevented (schema 3: the extension kept the files from the page). Never confirmed: no mechanism observes an upload completing.';
comment on column public.browser_upload_events.outcome_verified is
  'The extension''s reported outcome carried the agent''s decision token for this attempt. A block counts only when verified.';

-- ---------------------------------------------------------------------
-- browser_extension_status: extension / native host health
-- ---------------------------------------------------------------------
create table if not exists public.browser_extension_status (
  endpoint_id             uuid not null references public.endpoints (id) on delete cascade,
  browser                 text not null check (browser in ('chrome', 'edge')),
  extension_version       text not null check (extension_version ~ '^[0-9][0-9.]{0,31}$'),
  host_version            text not null check (host_version ~ '^[0-9][0-9.]{0,31}$'),
  protocol_version        int not null check (protocol_version between 1 and 100),
  status                  text not null check (status in ('connected', 'disconnected')),
  connections             int not null check (connections between 0 and 64),
  enforcement_configured  boolean not null,
  last_seen_at            timestamptz not null,
  reported_at             timestamptz not null,
  updated_at              timestamptz not null default now(),
  primary key (endpoint_id, browser),
  constraint browser_extension_status_connections check ((status = 'connected') = (connections > 0))
);

alter table public.browser_extension_status enable row level security;
drop policy if exists "authenticated users can read browser_extension_status" on public.browser_extension_status;
create policy "authenticated users can read browser_extension_status"
  on public.browser_extension_status for select to authenticated
  using (public.session_meets_role_requirements());
revoke all privileges on table public.browser_extension_status from anon;
revoke all privileges on table public.browser_extension_status from public;

-- ---------------------------------------------------------------------
-- Incidents: Phase 2 attempts
-- ---------------------------------------------------------------------
-- action_taken 'blocked' only for a VERIFIED prevention (enforcement_status
-- 'blocked', or a confirmed warning the user cancelled with the decision
-- token); a fail-closed fallback is 'logged' and says it was the
-- extension's fallback.
--   enforcement_failed                      critical
--   blocked / warned / fallback / unverified warning (or critical by risk)
--   otherwise by risk band
create or replace function public.browser_upload_attempt_summary(
  p_file text, p_host text, p_mechanism text, p_classification text, p_pii jsonb, p_scan text, p_status text,
  p_reason text, p_detail text, p_risk int, p_band text
)
returns text
language sql
immutable
as $$
  select format('Browser upload attempt (%s) on %s: "%s"',
           replace(p_mechanism, '_', ' '), coalesce(p_host, 'an unidentified page'), coalesce(nullif(p_file, ''), '(unknown file)'))
    || case
         when p_classification in ('restricted', 'confidential') then format(' -- %s content: %s', p_classification,
           (select string_agg(replace(f ->> 'type', '_', ' ') || ' x' || (f ->> 'count'), ', ' order by f ->> 'type')
              from jsonb_array_elements(p_pii) as f))
         when p_classification = 'internal' then ' -- no sensitive data found'
         else format(' -- content not fully scanned (%s)', replace(p_scan, '_', ' '))
       end
    || case p_status
         when 'blocked' then '; Aegis-DLP blocked it (the browser extension kept the file from the page)'
         when 'warned_cancelled' then '; the user cancelled after an Aegis-DLP warning'
         when 'warned_proceeded' then '; the user continued after an Aegis-DLP warning (upload outcome unknown)'
         when 'warned_notified' then '; Aegis-DLP warned the user (upload outcome unknown)'
         when 'fallback_blocked' then '; stopped by the extension''s fail-closed fallback (no decision was available)'
         when 'fallback_allowed' then '; allowed by the extension''s fail-open fallback (no decision was available; upload outcome unknown)'
         when 'enforcement_failed' then '; ENFORCEMENT FAILED -- the file may have reached the page'
         when 'outcome_unverified' then '; reported as blocked, but without the agent''s decision token (unverified)'
         when 'outcome_not_reported' then '; the extension did not report what it did'
         else '; allowed (upload outcome unknown)'
       end
    || format(' [%s; risk %s %s].', replace(p_reason, '_', ' '), p_risk, p_band);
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
  v_action      text;
  v_policy_id   uuid;
begin
  if new.schema_version is null then
    -- Legacy rows: unchanged from migration 0013.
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
  select id into v_policy_id from public.policies where id = new.policy_id;

  if new.schema_version = 2 then
    -- Phase 1: unchanged from migration 0041.
    v_severity := case
      when new.risk_band = 'critical' then 'critical'
      when new.policy_decision = 'block' or new.risk_band = 'high' then 'warning'
      else 'info'
    end;
    v_summary := public.browser_upload_phase1_summary(
      new.selected_file_name, new.file_category, new.destination_host, new.destination_category, new.classification, new.pii_findings,
      new.content_scan_status, new.policy_decision, new.effective_action, new.decision_reason, new.matched_rule, new.risk_score, new.risk_band);
    v_action := 'logged';
  else
    v_severity := case
      when new.enforcement_status = 'enforcement_failed' or new.risk_band = 'critical' then 'critical'
      when new.enforcement_status in ('blocked', 'warned_cancelled', 'warned_proceeded', 'warned_notified', 'fallback_blocked',
                                      'fallback_allowed', 'outcome_unverified', 'outcome_not_reported') or new.risk_band = 'high' then 'warning'
      else 'info'
    end;
    v_action := case
      when new.enforcement_status = 'blocked' or (new.enforcement_status = 'warned_cancelled' and new.outcome_verified) then 'blocked'
      when new.upload_state = 'upload_outcome_unknown' and new.enforcement_status in ('allowed', 'monitor_only', 'not_enforced') then 'allowed'
      else 'logged'
    end;
    v_summary := public.browser_upload_attempt_summary(
      new.selected_file_name, new.destination_host, new.mechanism, new.classification, new.pii_findings, new.content_scan_status,
      new.enforcement_status, new.decision_reason, new.enforcement_detail, new.risk_score, new.risk_band);
  end if;

  insert into public.incidents (endpoint_id, policy_id, source, summary, file_path, action_taken, created_at)
  values (new.endpoint_id, v_policy_id, 'browser_upload', v_summary, new.selected_file_path, v_action, new.occurred_at)
  returning id into v_incident_id;
  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (v_incident_id, 'incident_created', 'New incident: ' || v_summary, v_severity, new.occurred_at);
  return new;
end;
$$;

drop trigger if exists incidentize_browser_upload_trigger on public.browser_upload_events;
create trigger incidentize_browser_upload_trigger
  after insert on public.browser_upload_events
  for each row execute function public.incidentize_browser_upload_event();

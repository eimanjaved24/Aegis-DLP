-- ============================================================================
-- 0038: print security -- monitoring separate from enforcement, per-job
--       decisions, printer/destination identification, spool content
--       inspection, masked findings, print risk, enforcement outcomes
-- ============================================================================
--
-- Policy types (policies.type):
--   monitor_printing          watch every print job and log it (allowed and
--                             blocked). Never pauses or deletes anything.
--   block_sensitive_printing  decide each job (rules, content, risk) and delete
--                             the ones the decision blocks. Without
--                             monitor_printing it reports only the jobs it acts on.
--   block_printing            UNCHANGED legacy behavior: every job is deleted,
--                             content is never read. Existing deployments keep
--                             exactly this posture; it also wins over the two
--                             types above when both apply.
--
-- policies.print_config (monitor_printing / block_sensitive_printing only;
-- every key optional, absent = default; when both policies apply, keys from
-- block_sensitive_printing's config win, then monitor_printing's):
--   inspect_content           read spool content (default: on when
--                             block_sensitive_printing is on, else off)
--   detectors                 print detectors to run (default all)
--   min_confidence            0-1, findings below are dropped (default 0.6)
--   block_min_risk            0-100, findings at/above -> "sensitive" (default 50)
--   alert_min_risk            0-100, findings at/above -> "suspicious" (default 25)
--   sensitive_action / suspicious_action / unclassified_action / default_action
--                             allow | block (defaults block / allow / allow / allow)
--   allow_rules_override_sensitive  an allow rule may exempt sensitive content
--                             (default false: sensitive content is blocked even
--                             on an allowed printer/user/destination)
--   allowed_printers / blocked_printers   names or '*' patterns (<= 200)
--   allowed_users / blocked_users         user names (domain ignored) or patterns
--   allowed_apps / blocked_apps           executable names -- only applied when
--                             the agent can attribute the submitting app, which
--                             the Windows spooler does not report today
--   allowed_destinations / blocked_destinations
--                             local_physical | network | file | pdf_virtual |
--                             xps_virtual | other_virtual | unknown
--   hold_jobs_for_inspection  pause a job while it is judged (default true)
--   max_inspect_mb            1-200 (default 50)
--   inspect_timeout_seconds   5-120 (default 30)
--
-- print_events: rows from 0012 (outcome blocked/attempted, no event_id) stay
-- valid unchanged. Rows from this agent version carry event_id (ingested ON
-- CONFLICT DO NOTHING, so a re-sent batch never duplicates a row or an
-- incident) and the columns below. outcome gains 'allowed'.
-- Never stored: document text, raw card numbers / passwords / tokens / keys
-- (findings hold masked values only), spool data, source file paths (the
-- spooler does not report them; they are not guessed from the title).
--
-- Additive and idempotent; no earlier migration is modified.

-- ---------------------------------------------------------------------
-- Policy types
-- ---------------------------------------------------------------------
alter table public.policies drop constraint if exists policies_type_check;
alter table public.policies add constraint policies_type_check check (
  type in (
    'block_usb_storage', 'block_file_copy', 'block_printing', 'pii_discovery', 'detect_phishing_url',
    'monitor_clipboard', 'block_sensitive_clipboard', 'detect_screen_text',
    'monitor_printing', 'block_sensitive_printing'
  )
);

-- ---------------------------------------------------------------------
-- policies.print_config
-- ---------------------------------------------------------------------
alter table public.policies add column if not exists print_config jsonb;

-- A list of 0-200 short strings without control characters, each matching `pattern`.
create or replace function public.print_string_list_is_valid(v jsonb, pattern text, max_len int)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(v) = 'null'
    or (jsonb_typeof(v) = 'array'
        and jsonb_array_length(v) <= 200
        and (select bool_and(jsonb_typeof(e) = 'string'
                             and char_length(e #>> '{}') between 1 and max_len
                             and (e #>> '{}') !~ '[[:cntrl:]]'
                             and (e #>> '{}') ~ pattern)
               from jsonb_array_elements(v) as e) is not false);
$$;

create or replace function public.print_config_is_valid(cfg jsonb)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(cfg) = 'object'
    and (select bool_and(
          case
            when k in ('inspect_content', 'allow_rules_override_sensitive', 'hold_jobs_for_inspection') then
              jsonb_typeof(cfg -> k) in ('boolean', 'null')
            when k = 'detectors' then
              jsonb_typeof(cfg -> k) = 'null'
              or (jsonb_typeof(cfg -> k) = 'array'
                  and (select bool_and(jsonb_typeof(e) = 'string' and (e #>> '{}') in (
                         'card_number', 'iban', 'bank_account', 'national_id', 'phone', 'email', 'password',
                         'connection_string', 'api_key', 'secret', 'jwt', 'bearer_token', 'private_key'))
                       from jsonb_array_elements(cfg -> k) as e) is not false)
            when k = 'min_confidence' then
              jsonb_typeof(cfg -> k) = 'null'
              or (jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 0 and 1)
            when k in ('block_min_risk', 'alert_min_risk') then
              jsonb_typeof(cfg -> k) = 'null'
              or (jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 0 and 100
                  and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric))
            when k = 'max_inspect_mb' then
              jsonb_typeof(cfg -> k) = 'null'
              or (jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 1 and 200
                  and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric))
            when k = 'inspect_timeout_seconds' then
              jsonb_typeof(cfg -> k) = 'null'
              or (jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 5 and 120
                  and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric))
            when k in ('sensitive_action', 'suspicious_action', 'unclassified_action', 'default_action') then
              jsonb_typeof(cfg -> k) = 'null' or (cfg ->> k) in ('allow', 'block')
            when k in ('allowed_printers', 'blocked_printers') then
              public.print_string_list_is_valid(cfg -> k, '.', 260)
            when k in ('allowed_users', 'blocked_users') then
              public.print_string_list_is_valid(cfg -> k, '^[A-Za-z0-9._$@*\\ -]+$', 104)
            when k in ('allowed_apps', 'blocked_apps') then
              public.print_string_list_is_valid(cfg -> k, '^[a-z0-9._+ *-]{1,60}\.exe$', 64)
            when k in ('allowed_destinations', 'blocked_destinations') then
              jsonb_typeof(cfg -> k) = 'null'
              or (jsonb_typeof(cfg -> k) = 'array'
                  and (select bool_and(jsonb_typeof(e) = 'string' and (e #>> '{}') in (
                         'local_physical', 'network', 'file', 'pdf_virtual', 'xps_virtual', 'other_virtual', 'unknown'))
                       from jsonb_array_elements(cfg -> k) as e) is not false)
            else false
          end)
        from jsonb_object_keys(cfg) as k) is not false;
$$;

alter table public.policies drop constraint if exists policies_print_config_shape;
alter table public.policies add constraint policies_print_config_shape check (
  print_config is null
  or (type in ('monitor_printing', 'block_sensitive_printing') and public.print_config_is_valid(print_config))
);

-- ---------------------------------------------------------------------
-- print_events: print security columns
-- ---------------------------------------------------------------------
alter table public.print_events add column if not exists event_id uuid;
alter table public.print_events add column if not exists job_key text;
alter table public.print_events add column if not exists job_id bigint;
alter table public.print_events add column if not exists lifecycle text;
alter table public.print_events add column if not exists decision text;
alter table public.print_events add column if not exists decision_reason text;
alter table public.print_events add column if not exists matched_rule text;
alter table public.print_events add column if not exists would_block boolean;
alter table public.print_events add column if not exists policy_source text;
alter table public.print_events add column if not exists policy_hash text;
-- Not a foreign key: the policy may have been deleted since the agent
-- applied it; the incident trigger links only a policy that still exists.
alter table public.print_events add column if not exists policy_id uuid;
alter table public.print_events add column if not exists enforcement_result text;
alter table public.print_events add column if not exists enforcement_detail text;
alter table public.print_events add column if not exists possible_leakage boolean;
alter table public.print_events add column if not exists hold_result text;
alter table public.print_events add column if not exists destination_type text;
alter table public.print_events add column if not exists destination_confidence text;
alter table public.print_events add column if not exists destination_evidence text;
alter table public.print_events add column if not exists printer_meta jsonb;
alter table public.print_events add column if not exists document_meta jsonb;
alter table public.print_events add column if not exists user_context jsonb;
alter table public.print_events add column if not exists inspection_status text;
alter table public.print_events add column if not exists inspection_detail text;
alter table public.print_events add column if not exists findings jsonb;
alter table public.print_events add column if not exists verdict text;
alter table public.print_events add column if not exists confidence numeric(3, 2);
alter table public.print_events add column if not exists risk_score integer;
alter table public.print_events add column if not exists risk_band text;
alter table public.print_events add column if not exists risk_reasons jsonb;
alter table public.print_events add column if not exists submitted_at timestamptz;
alter table public.print_events add column if not exists observed_at timestamptz;

alter table public.print_events drop constraint if exists print_events_event_id_key;
alter table public.print_events add constraint print_events_event_id_key unique (event_id);

alter table public.print_events drop constraint if exists print_events_outcome_check;
alter table public.print_events add constraint print_events_outcome_check
  check (outcome in ('allowed', 'blocked', 'attempted'));

-- findings: 0-50 masked findings, each exactly {detector, category,
-- confidence, masked_value, count, reason}. A masked value shows it is
-- masked ('*' or "masked") and never contains a run of 9+ digits.
create or replace function public.print_findings_are_valid(v jsonb)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(v) = 'array'
    and jsonb_array_length(v) <= 50
    and octet_length(v::text) <= 32768
    and (select bool_and(
           jsonb_typeof(f) = 'object'
           and (select count(*) from jsonb_object_keys(f)) = 6
           and f ? 'detector' and f ? 'category' and f ? 'confidence' and f ? 'masked_value' and f ? 'count' and f ? 'reason'
           and (f ->> 'detector') in (
             'card_number', 'iban', 'bank_account', 'national_id', 'phone', 'email', 'password', 'connection_string',
             'api_key', 'secret', 'jwt', 'bearer_token', 'private_key')
           and (f ->> 'category') in ('financial', 'identity', 'contact', 'credentials', 'secrets')
           and jsonb_typeof(f -> 'confidence') = 'number' and (f ->> 'confidence')::numeric between 0 and 1
           and jsonb_typeof(f -> 'count') = 'number' and (f ->> 'count')::numeric between 1 and 1000000
           and jsonb_typeof(f -> 'masked_value') = 'string' and char_length(f ->> 'masked_value') between 1 and 128
           and ((f ->> 'masked_value') like '%*%' or (f ->> 'masked_value') ilike '%masked%')
           and (f ->> 'masked_value') !~ '[0-9]{9,}'
           and jsonb_typeof(f -> 'reason') = 'string' and char_length(f ->> 'reason') between 1 and 160)
         from jsonb_array_elements(v) as f) is not false;
$$;

create or replace function public.print_risk_reasons_are_valid(v jsonb)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(v) = 'array'
    and jsonb_array_length(v) <= 20
    and (select bool_and(
           jsonb_typeof(r) = 'object'
           and (select count(*) from jsonb_object_keys(r)) = 3
           and jsonb_typeof(r -> 'code') = 'string' and (r ->> 'code') ~ '^[a-z_]{1,24}:[a-z0-9_]{1,40}$'
           and jsonb_typeof(r -> 'points') = 'number' and (r ->> 'points')::numeric between -100 and 100
           and (r ->> 'points')::numeric = trunc((r ->> 'points')::numeric)
           and jsonb_typeof(r -> 'description') = 'string' and char_length(r ->> 'description') between 1 and 160)
         from jsonb_array_elements(v) as r) is not false;
$$;

-- A metadata object: only the listed keys, bounded size.
create or replace function public.print_meta_is_valid(v jsonb, keys text[])
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(v) = 'object'
    and octet_length(v::text) <= 4096
    and (select bool_and(k = any(keys)) from jsonb_object_keys(v) as k) is not false;
$$;

alter table public.print_events drop constraint if exists print_events_security_shape;
alter table public.print_events add constraint print_events_security_shape check (
  -- 0012-shape rows (older agents): none of the new columns.
  (event_id is null
    and outcome in ('blocked', 'attempted')
    and job_key is null and job_id is null and lifecycle is null and decision is null and decision_reason is null
    and matched_rule is null and would_block is null and policy_source is null and policy_hash is null and policy_id is null
    and enforcement_result is null and enforcement_detail is null and possible_leakage is null and hold_result is null
    and destination_type is null and destination_confidence is null and destination_evidence is null
    and printer_meta is null and document_meta is null and user_context is null
    and inspection_status is null and inspection_detail is null and findings is null and verdict is null
    and confidence is null and risk_score is null and risk_band is null and risk_reasons is null
    and submitted_at is null and observed_at is null)
  or
  (event_id is not null
    and job_key is not null and char_length(job_key) <= 400
    and (job_id is null or job_id >= 0)
    and lifecycle in ('spooling', 'queued', 'paused', 'printing', 'printed', 'deleting', 'error', 'gone')
    and decision in ('allow', 'block')
    and decision_reason in (
      'legacy_block_all', 'blocked_printer', 'blocked_user', 'blocked_app', 'blocked_destination', 'sensitive_content',
      'suspicious_content', 'unclassified_content', 'allowed_printer', 'allowed_user', 'allowed_app', 'allowed_destination',
      'default_allow', 'default_block')
    and (matched_rule is null or char_length(matched_rule) <= 300)
    and would_block is not null
    and policy_source in ('monitor_printing', 'block_sensitive_printing', 'block_printing')
    and (policy_hash is null or char_length(policy_hash) <= 128)
    and enforcement_result in ('not_requested', 'succeeded', 'failed', 'unconfirmed', 'too_late')
    and (enforcement_detail is null or char_length(enforcement_detail) <= 300)
    and possible_leakage is not null
    and hold_result in ('none', 'released', 'release_failed', 'hold_failed', 'deleted')
    and destination_type in ('local_physical', 'network', 'file', 'pdf_virtual', 'xps_virtual', 'other_virtual', 'unknown')
    and destination_confidence in ('high', 'medium', 'low')
    and (destination_evidence is null or char_length(destination_evidence) <= 300)
    and printer_meta is not null and public.print_meta_is_valid(printer_meta, array[
      'printer_id', 'server_name', 'share_name', 'port_name', 'port_monitor', 'driver_name', 'datatype', 'is_network',
      'is_shared', 'is_local', 'starts_after_last_page', 'metadata_status', 'metadata_error'])
    and document_meta is not null and public.print_meta_is_valid(document_meta, array[
      'size_bytes', 'total_pages', 'pages_printed', 'copies', 'datatype', 'spool_format', 'source_path_status', 'title_available'])
    and user_context is not null and public.print_meta_is_valid(user_context, array[
      'user_name', 'submitting_machine', 'session_id', 'session_attribution', 'application', 'application_attribution'])
    and inspection_status in ('inspected', 'partially_inspected', 'unsupported_format', 'source_unavailable', 'inspection_failed', 'not_enabled')
    and (inspection_detail is null or char_length(inspection_detail) <= 300)
    and findings is not null and public.print_findings_are_valid(findings)
    and verdict in ('sensitive', 'suspicious', 'low_risk', 'clean', 'unclassified')
    and confidence is not null and confidence between 0 and 1
    and risk_score is not null and risk_score between 0 and 100
    and risk_band in ('low', 'medium', 'high', 'critical')
    and risk_band = case when risk_score >= 75 then 'critical' when risk_score >= 50 then 'high' when risk_score >= 25 then 'medium' else 'low' end
    and risk_reasons is not null and public.print_risk_reasons_are_valid(risk_reasons)
    and (jsonb_array_length(findings) > 0 or (risk_score = 0 and verdict in ('clean', 'unclassified')))
    and observed_at is not null)
);

-- Outcome, decision and enforcement result must agree: a job is "blocked"
-- only when deletion was confirmed; anything uncertain is "attempted".
alter table public.print_events drop constraint if exists print_events_decision_shape;
alter table public.print_events add constraint print_events_decision_shape check (
  event_id is null
  or (outcome = 'allowed' and enforcement_result = 'not_requested' and possible_leakage = false
      and (decision = 'allow' or would_block = true))
  or (outcome = 'blocked' and decision = 'block' and would_block = false and enforcement_result = 'succeeded' and possible_leakage = false)
  or (outcome = 'attempted' and decision = 'block' and would_block = false
      and enforcement_result in ('failed', 'unconfirmed', 'too_late') and possible_leakage = true)
);

-- The console's Print Activity page filters by verdict next to the existing
-- outcome / endpoint / time indexes.
create index if not exists print_events_verdict_idx on public.print_events (verdict, occurred_at desc) where event_id is not null;

-- ---------------------------------------------------------------------
-- Conversion: print_events -> incidents + alert
-- ---------------------------------------------------------------------
-- Which rows become incidents (one per row; a duplicate event_id is never
-- inserted, so never re-incidentized):
--   0012-shape rows       unchanged: blocked / attempted.
--   blocked               a confirmed block.
--   attempted             a block that failed or could not be confirmed --
--                         the job may have printed.
--   allowed + sensitive / suspicious verdict
--                         printed (monitoring only, or allowed by rule/action)
--                         with sensitive content.
--   allowed + clean / low_risk / unclassified -> no incident (just the log).
create or replace function public.print_security_summary(
  p_outcome text, p_document text, p_printer text, p_destination text, p_verdict text, p_findings jsonb,
  p_risk_score int, p_risk_band text, p_reason text, p_enforcement text, p_would_block boolean
)
returns text
language sql
immutable
as $$
  select format('Print job "%s" on "%s" (%s) ',
           coalesce(nullif(p_document, ''), '(untitled)'), p_printer, replace(p_destination, '_', ' '))
    || case p_outcome
         when 'blocked' then 'was blocked'
         when 'attempted' then format('was to be blocked but %s -- it may have printed',
           case p_enforcement when 'failed' then 'deletion failed' when 'unconfirmed' then 'deletion could not be confirmed' else 'it was too late' end)
         else case when p_would_block then 'was allowed (blocking is off; policy would block it)' else 'was allowed' end
       end
    || format(' [%s', replace(p_reason, '_', ' '))
    || case when jsonb_array_length(p_findings) > 0
         then format('; %s content: %s%s', p_verdict, replace(p_findings -> 0 ->> 'detector', '_', ' '),
                case when jsonb_array_length(p_findings) > 1 then format(' +%s more', jsonb_array_length(p_findings) - 1) else '' end)
         else '' end
    || format('; risk %s %s].', p_risk_score, p_risk_band);
$$;

create or replace function public.print_alert_severity(p_outcome text, p_verdict text, p_risk_score int)
returns text
language sql
immutable
as $$
  select case
    when p_outcome = 'attempted' and p_verdict = 'sensitive' then 'critical'
    when p_risk_score >= 75 then 'critical'
    when p_outcome in ('blocked', 'attempted') or p_risk_score >= 25 then 'warning'
    else 'info'
  end;
$$;

create or replace function public.incidentize_print_event()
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
  if new.event_id is null then
    -- Unchanged from 0013 for older agents' rows.
    if new.outcome not in ('blocked', 'attempted') then
      return new;
    end if;
    v_summary := public.print_incident_summary(new.outcome, new.document_name, new.printer_name);
    insert into public.incidents (endpoint_id, source, summary, file_path, action_taken, created_at)
    values (new.endpoint_id, 'printing', v_summary, null, 'blocked', new.occurred_at)
    returning id into v_incident_id;
    insert into public.alerts (incident_id, type, message, severity, created_at)
    values (v_incident_id, 'incident_created', 'New incident: ' || v_summary, 'warning', new.occurred_at);
    return new;
  end if;

  if new.outcome = 'allowed' and new.verdict not in ('sensitive', 'suspicious') then
    return new;
  end if;

  v_summary := public.print_security_summary(
    new.outcome, new.document_name, new.printer_name, new.destination_type, new.verdict, new.findings,
    new.risk_score, new.risk_band, new.decision_reason, new.enforcement_result, new.would_block);
  v_severity := public.print_alert_severity(new.outcome, new.verdict, new.risk_score);
  select id into v_policy_id from public.policies where id = new.policy_id;

  insert into public.incidents (endpoint_id, policy_id, source, summary, file_path, action_taken, created_at)
  values (
    new.endpoint_id, v_policy_id, 'printing', v_summary, null,
    case when new.outcome = 'allowed' then 'allowed' else 'blocked' end,
    new.occurred_at
  )
  returning id into v_incident_id;

  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (v_incident_id, 'incident_created', 'New incident: ' || v_summary, v_severity, new.occurred_at);

  return new;
end;
$$;

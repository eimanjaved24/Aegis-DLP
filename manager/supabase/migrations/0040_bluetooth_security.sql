-- ============================================================================
-- 0040: Bluetooth device security -- paired-device inventory, identification,
--       evidence-based classification, allow/block rules, risk, and
--       post-pairing remediation results
-- ============================================================================
--
-- Policy types (policies.type):
--   monitor_bluetooth_devices  inventory of paired Bluetooth devices (Classic
--                              and LE) and their lifecycle: discovered,
--                              paired, removed, connected / disconnected,
--                              details changed, policy decisions, risk.
--                              Never acts on a device.
--   block_bluetooth_devices    after a device pairs, remediates the ones the
--                              decision blocks: disables its device node
--                              (reversible) or removes the pairing. This is
--                              POST-PAIRING remediation -- Windows does not let
--                              a service intercept pairing requests, and
--                              nothing here claims to block before pairing.
--                              Keyboards, mice and other input devices are
--                              never remediated.
--
-- policies.bluetooth_config (both types; every key optional; when both apply,
-- block_bluetooth_devices' keys win):
--   allowed_devices / blocked_devices  "bt-<24 hex>" (a device key = hash of
--       the address; the API accepts "address=AA:BB:CC:DD:EE:FF" and stores
--       only the key), "vendor:sig:vvvv" / "vendor:usb:vvvv[:pppp]" (Device ID
--       vendor[:product]). <= 500 each, no rule in both lists.
--   allowed_categories / blocked_categories  device categories; keyboard,
--       mouse and input can't be blocked.
--   unknown_device_action  allow | alert | block (default alert)
--   require_approval       devices must match an allow rule (default false)
--   unapproved_device_action  alert | block (default alert)
--   remediation            disable_device (default) | remove_pairing
--                          (block_bluetooth_devices only)
--   alert_min_risk         0-100 (default 50)
--   apply_to_paired_devices  apply a change to already-paired devices (default true)
--
-- bluetooth_device_events: one row per agent event (event_id unique). Never
-- stored: Bluetooth addresses (device_key is a hash; address_suffix holds the
-- last two bytes), device instance paths, pairing / link keys or PINs (the
-- agent never reads them). Risk factors must add up to the risk score.
-- bluetooth_devices: latest state per (endpoint, device_key), kept by trigger.
-- incidents.source gains 'bluetooth'.
--
-- Additive and idempotent; no earlier migration is modified.

-- ---------------------------------------------------------------------
-- Policy types and bluetooth_config
-- ---------------------------------------------------------------------
alter table public.policies drop constraint if exists policies_type_check;
alter table public.policies add constraint policies_type_check check (
  type in (
    'block_usb_storage', 'block_file_copy', 'block_printing', 'pii_discovery', 'detect_phishing_url',
    'monitor_clipboard', 'block_sensitive_clipboard', 'detect_screen_text',
    'monitor_printing', 'block_sensitive_printing',
    'monitor_usb_devices', 'block_usb_devices',
    'monitor_bluetooth_devices', 'block_bluetooth_devices'
  )
);

alter table public.policies add column if not exists bluetooth_config jsonb;

create or replace function public.bluetooth_config_is_valid(cfg jsonb, p_type text)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(cfg) = 'object'
    and (select bool_and(
          case
            when k in ('allowed_devices', 'blocked_devices') then
              public.usb_string_list_is_valid(cfg -> k, '^(bt-[0-9a-f]{24}|vendor:(sig|usb):[0-9a-f]{4}(:[0-9a-f]{4})?)$', 500)
            when k = 'allowed_categories' then
              public.usb_string_list_is_valid(cfg -> k,
                '^(audio|keyboard|mouse|input|phone|file_transfer|serial|network|computer|imaging|wearable|health|peripheral|unknown)$', 20)
            when k = 'blocked_categories' then
              public.usb_string_list_is_valid(cfg -> k,
                '^(audio|phone|file_transfer|serial|network|computer|imaging|wearable|health|peripheral|unknown)$', 20)
            when k = 'unknown_device_action' then cfg ->> k in ('allow', 'alert', 'block')
            when k = 'unapproved_device_action' then cfg ->> k in ('alert', 'block')
            when k = 'require_approval' or k = 'apply_to_paired_devices' then jsonb_typeof(cfg -> k) = 'boolean'
            when k = 'remediation' then p_type = 'block_bluetooth_devices' and cfg ->> k in ('disable_device', 'remove_pairing')
            when k = 'alert_min_risk' then jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 0 and 100
              and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric)
            else false
          end) from jsonb_object_keys(cfg) as k) is not false;
$$;

alter table public.policies drop constraint if exists policies_bluetooth_config_shape;
alter table public.policies add constraint policies_bluetooth_config_shape check (
  bluetooth_config is null
  or (type in ('monitor_bluetooth_devices', 'block_bluetooth_devices') and public.bluetooth_config_is_valid(bluetooth_config, type))
);

-- ---------------------------------------------------------------------
-- incidents.source: full list restated (0036), plus 'bluetooth'
-- ---------------------------------------------------------------------
alter table public.incidents drop constraint if exists incidents_source_check;
alter table public.incidents add constraint incidents_source_check check (
  source in (
    'usb', 'file_copy', 'clipboard', 'printing', 'browser_upload', 'phishing_url', 'pii_discovery',
    'screen_text', 'phishing_email', 'bluetooth'
  )
);

-- ---------------------------------------------------------------------
-- bluetooth_device_events
-- ---------------------------------------------------------------------
create or replace function public.bluetooth_risk_factors_are_valid(v jsonb, p_score int)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(v) = 'array'
    and jsonb_array_length(v) <= 16
    and (select bool_and(jsonb_typeof(f) = 'object'
                         and (f ->> 'code') ~ '^[a-z_]{1,24}:[a-z0-9_]{1,40}$'
                         and jsonb_typeof(f -> 'points') = 'number' and (f ->> 'points')::int between -100 and 100
                         and char_length(f ->> 'description') between 1 and 160
                         and (select count(*) from jsonb_object_keys(f)) = 3)
           from jsonb_array_elements(v) as f) is not false
    and coalesce((select sum((f ->> 'points')::int) from jsonb_array_elements(v) as f), 0) = p_score;
$$;

create table if not exists public.bluetooth_device_events (
  id                    uuid primary key default gen_random_uuid(),
  endpoint_id           uuid not null references public.endpoints (id) on delete cascade,
  event_id              uuid not null unique,
  event_type            text not null check (event_type in ('discovered', 'paired', 'removed', 'connected', 'disconnected', 'metadata_updated', 'policy_applied')),
  device_key            text not null check (device_key ~ '^bt-[0-9a-f]{24}$'),
  occurred_at           timestamptz not null,
  received_at           timestamptz not null default now(),
  reconciled            boolean not null,
  seen_before           boolean not null,

  identity_status       text not null check (identity_status in ('address', 'instance_only')),
  address_suffix        text check (address_suffix ~ '^…:[0-9A-F]{2}:[0-9A-F]{2}$'),
  transport             text not null check (transport in ('classic', 'le', 'unknown')),
  name                  text check (char_length(name) <= 128),
  vendor_id             text check (vendor_id ~ '^[0-9a-f]{4}$'),
  vendor_id_source      text check (vendor_id_source in ('bluetooth_sig', 'usb_if')),
  product_id            text check (product_id ~ '^[0-9a-f]{4}$'),
  manufacturer          text not null check (char_length(manufacturer) <= 64),
  class_of_device       text check (class_of_device ~ '^[0-9a-f]{6}$'),
  categories            text[] not null check (cardinality(categories) between 1 and 14 and categories <@ array[
    'audio', 'keyboard', 'mouse', 'input', 'phone', 'file_transfer', 'serial', 'network', 'computer', 'imaging', 'wearable',
    'health', 'peripheral', 'unknown']),
  capabilities          jsonb not null check (jsonb_typeof(capabilities) = 'array' and jsonb_array_length(capabilities) <= 64 and octet_length(capabilities::text) <= 8192),
  service_uuids         text[] not null check (cardinality(service_uuids) <= 64),
  paired                text not null check (paired in ('yes', 'no', 'unknown')),
  connected             text not null check (connected in ('yes', 'no', 'unknown')),
  protected             boolean not null,
  first_seen_at         timestamptz not null,
  last_seen_at          timestamptz not null,
  last_changed_at       timestamptz not null,
  metadata_sources      text[] not null check (metadata_sources <@ array['device_tree', 'bluetooth_api']),
  metadata_status       text not null check (metadata_status in ('complete', 'partial', 'unavailable')),
  metadata_errors       text[] not null check (cardinality(metadata_errors) <= 8),
  previous_state        jsonb check (previous_state is null or (jsonb_typeof(previous_state) = 'object' and octet_length(previous_state::text) <= 1024)),

  decision              text not null check (decision in ('allow', 'alert', 'block')),
  decision_reason       text not null check (decision_reason in (
    'blocked_device_rule', 'allowed_device_rule', 'blocked_category', 'allowed_category', 'unknown_device', 'unapproved_device', 'default_allow')),
  matched_rule          text check (char_length(matched_rule) <= 100),
  would_block           boolean not null,
  policy_source         text not null check (policy_source in ('monitor_bluetooth_devices', 'block_bluetooth_devices', 'none')),
  policy_hash           text check (char_length(policy_hash) <= 128),
  policy_id             uuid,
  enforcement_stage     text not null check (enforcement_stage in ('none', 'post_pairing_remediation')),
  remediation_action    text not null check (remediation_action in ('none', 'disable_device', 'remove_pairing')),
  enforcement_status    text not null check (enforcement_status in (
    'not_requested', 'remediated_confirmed', 'already_remediated', 'remediation_unverified', 'remediation_failed',
    'remediation_unsupported', 'protected_input', 'backoff', 'restored', 'restore_failed')),
  enforcement_detail    text check (char_length(enforcement_detail) <= 300),
  risk_score            int not null check (risk_score between 0 and 100),
  risk_band             text not null check (risk_band in ('low', 'medium', 'high', 'critical')),
  risk_factors          jsonb not null,
  alert                 boolean not null,

  constraint bluetooth_events_identity_shape check ((identity_status = 'address') = (address_suffix is not null) or event_type = 'removed'),
  constraint bluetooth_events_risk_shape check (
    risk_band = case when risk_score >= 75 then 'critical' when risk_score >= 50 then 'high' when risk_score >= 25 then 'medium' else 'low' end
    and public.bluetooth_risk_factors_are_valid(risk_factors, risk_score)
  ),
  -- Remediation claims must agree with the decision, policy and device;
  -- post-pairing remediation is the only enforcement stage there is.
  constraint bluetooth_events_enforcement_shape check (
    (enforcement_stage = 'none') = (enforcement_status in ('not_requested', 'protected_input'))
    and (
      (enforcement_status in ('remediated_confirmed', 'already_remediated', 'remediation_unverified', 'remediation_failed', 'backoff')
         and decision = 'block' and would_block = false and policy_source = 'block_bluetooth_devices' and protected = false
         and remediation_action in ('disable_device', 'remove_pairing'))
      or (enforcement_status = 'remediation_unsupported' and decision = 'block' and policy_source = 'block_bluetooth_devices' and protected = false)
      or (enforcement_status = 'protected_input' and decision = 'block' and protected = true and remediation_action = 'none')
      or (enforcement_status in ('restored', 'restore_failed') and remediation_action = 'disable_device' and (decision <> 'block' or would_block))
      or (enforcement_status = 'not_requested' and remediation_action = 'none')
    )
  ),
  constraint bluetooth_events_would_block_shape check (
    not would_block or (decision = 'block' and policy_source <> 'block_bluetooth_devices' and event_type <> 'removed')
  ),
  -- A block decision, an alert action or a remediation problem always alerts.
  constraint bluetooth_events_alert_shape check (
    alert
    or event_type = 'removed'
    or (decision = 'allow' and enforcement_status not in ('remediation_failed', 'remediation_unverified', 'remediation_unsupported', 'restore_failed'))
  )
);

create index if not exists bluetooth_events_endpoint_idx on public.bluetooth_device_events (endpoint_id, occurred_at desc);
create index if not exists bluetooth_events_occurred_idx on public.bluetooth_device_events (occurred_at desc);
create index if not exists bluetooth_events_device_idx on public.bluetooth_device_events (endpoint_id, device_key, occurred_at desc);
create index if not exists bluetooth_events_risk_idx on public.bluetooth_device_events (risk_band, occurred_at desc);

-- ---------------------------------------------------------------------
-- bluetooth_devices: latest known state per endpoint and device
-- ---------------------------------------------------------------------
create table if not exists public.bluetooth_devices (
  endpoint_id              uuid not null references public.endpoints (id) on delete cascade,
  device_key               text not null check (device_key ~ '^bt-[0-9a-f]{24}$'),
  identity_status          text not null,
  address_suffix           text,
  transport                text not null,
  name                     text,
  manufacturer             text not null,
  categories               text[] not null,
  capabilities             jsonb not null,
  paired                   text not null,
  connected                text not null,
  protected                boolean not null,
  last_event_type          text not null,
  last_decision            text not null,
  last_decision_reason     text not null,
  last_matched_rule        text,
  last_enforcement_status  text not null,
  last_enforcement_detail  text,
  remediation_action       text not null,
  risk_score               int not null,
  risk_band                text not null,
  risk_factors             jsonb not null,
  first_seen_at            timestamptz not null,
  last_seen_at             timestamptz not null,
  updated_at               timestamptz not null default now(),
  primary key (endpoint_id, device_key)
);

create index if not exists bluetooth_devices_last_seen_idx on public.bluetooth_devices (last_seen_at desc);

create or replace function public.track_bluetooth_device()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_seen timestamptz := greatest(new.last_seen_at, new.occurred_at);
begin
  insert into public.bluetooth_devices as d (
    endpoint_id, device_key, identity_status, address_suffix, transport, name, manufacturer, categories, capabilities,
    paired, connected, protected, last_event_type, last_decision, last_decision_reason, last_matched_rule,
    last_enforcement_status, last_enforcement_detail, remediation_action, risk_score, risk_band, risk_factors,
    first_seen_at, last_seen_at, updated_at)
  values (
    new.endpoint_id, new.device_key, new.identity_status, new.address_suffix, new.transport, new.name, new.manufacturer,
    new.categories, new.capabilities, new.paired, new.connected, new.protected, new.event_type, new.decision,
    new.decision_reason, new.matched_rule, new.enforcement_status, new.enforcement_detail, new.remediation_action,
    new.risk_score, new.risk_band, new.risk_factors, new.first_seen_at, v_seen, now())
  on conflict (endpoint_id, device_key) do update set
    -- A removal keeps the identifying details from before.
    identity_status = case when excluded.last_event_type = 'removed' then d.identity_status else excluded.identity_status end,
    address_suffix = coalesce(excluded.address_suffix, d.address_suffix),
    transport = case when excluded.transport = 'unknown' then d.transport else excluded.transport end,
    name = coalesce(excluded.name, d.name),
    manufacturer = case when excluded.last_event_type = 'removed' then d.manufacturer else excluded.manufacturer end,
    categories = excluded.categories,
    capabilities = case when excluded.last_event_type = 'removed' then d.capabilities else excluded.capabilities end,
    paired = excluded.paired, connected = excluded.connected, protected = excluded.protected,
    last_event_type = excluded.last_event_type, last_decision = excluded.last_decision,
    last_decision_reason = excluded.last_decision_reason, last_matched_rule = excluded.last_matched_rule,
    last_enforcement_status = excluded.last_enforcement_status, last_enforcement_detail = excluded.last_enforcement_detail,
    remediation_action = excluded.remediation_action, risk_score = excluded.risk_score, risk_band = excluded.risk_band,
    risk_factors = excluded.risk_factors, first_seen_at = least(d.first_seen_at, excluded.first_seen_at),
    last_seen_at = excluded.last_seen_at, updated_at = now()
  where d.last_seen_at <= excluded.last_seen_at;
  return new;
end;
$$;

drop trigger if exists bluetooth_device_events_track on public.bluetooth_device_events;
create trigger bluetooth_device_events_track
  after insert on public.bluetooth_device_events
  for each row execute function public.track_bluetooth_device();

-- ---------------------------------------------------------------------
-- Conversion: bluetooth_device_events -> incidents + alert (source 'bluetooth')
-- ---------------------------------------------------------------------
-- One incident per alerting discovered / paired / policy_applied row (a
-- duplicate event_id is never inserted). Connection changes, detail updates
-- and removals are logged only (a removal by the agent follows the paired
-- event that was already an incident).
--   remediation_failed                                  critical
--   remediated / unverified / unsupported / backoff /
--   protected_input / restore_failed                    warning
--   otherwise by risk band: critical -> critical, high -> warning, else info
create or replace function public.bluetooth_incident_summary(
  p_name text, p_categories text[], p_transport text, p_event text, p_status text, p_reason text, p_rule text,
  p_would_block boolean, p_decision text, p_risk int, p_band text, p_action text
)
returns text
language sql
immutable
as $$
  select format('Bluetooth %sdevice %s(%s) ', case p_transport when 'le' then 'LE ' when 'classic' then 'Classic ' else '' end,
           coalesce('"' || p_name || '" ', ''), replace(array_to_string(p_categories, ', '), '_', ' '))
    || case
         when p_status = 'remediated_confirmed' then format('was %s after pairing (post-pairing remediation)',
           case p_action when 'remove_pairing' then 'unpaired' else 'disabled' end)
         when p_status = 'already_remediated' then 'stays disabled (post-pairing remediation)'
         when p_status = 'remediation_unverified' then 'was to be remediated after pairing; the result could not be verified'
         when p_status = 'remediation_failed' then 'was to be remediated after pairing but it failed -- the device may still work'
         when p_status = 'remediation_unsupported' then 'matched a block decision but could not be remediated safely'
         when p_status = 'backoff' then 'still violates policy; remediation is retried later after repeated failures'
         when p_status = 'protected_input' then 'matched a block decision but was not remediated (input device)'
         when p_status = 'restore_failed' then 'could not be re-enabled after a policy change'
         when p_would_block then 'is paired (blocking is off; policy would block it)'
         when p_decision = 'alert' then 'was flagged'
         else 'is paired'
       end
    || format(' [%s%s; risk %s %s]', replace(p_reason, '_', ' '), coalesce('; ' || p_rule, ''), p_risk, p_band)
    || case when p_event = 'discovered' then ' (found in the existing inventory)' else '' end || '.';
$$;

create or replace function public.incidentize_bluetooth_event()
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
  if not new.alert or new.event_type not in ('discovered', 'paired', 'policy_applied') then
    return new;
  end if;
  if new.enforcement_status = 'remediation_failed' then
    v_severity := 'critical';
  elsif new.enforcement_status in ('remediated_confirmed', 'already_remediated', 'remediation_unverified', 'remediation_unsupported',
                                   'backoff', 'protected_input', 'restore_failed') then
    v_severity := 'warning';
  else
    v_severity := case new.risk_band when 'critical' then 'critical' when 'high' then 'warning' else 'info' end;
  end if;
  v_action := case
    when new.enforcement_status in ('remediated_confirmed', 'already_remediated') then 'blocked'
    when new.decision = 'block' or new.enforcement_status <> 'not_requested' then 'logged'
    else 'allowed'
  end;
  v_summary := public.bluetooth_incident_summary(
    new.name, new.categories, new.transport, new.event_type, new.enforcement_status, new.decision_reason, new.matched_rule,
    new.would_block, new.decision, new.risk_score, new.risk_band, new.remediation_action);
  select id into v_policy_id from public.policies where id = new.policy_id;

  insert into public.incidents (endpoint_id, policy_id, source, summary, file_path, action_taken, created_at)
  values (new.endpoint_id, v_policy_id, 'bluetooth', v_summary, null, v_action, new.occurred_at)
  returning id into v_incident_id;
  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (v_incident_id, 'incident_created', 'New incident: ' || v_summary, v_severity, new.occurred_at);
  return new;
end;
$$;

drop trigger if exists bluetooth_device_events_incidentize on public.bluetooth_device_events;
create trigger bluetooth_device_events_incidentize
  after insert on public.bluetooth_device_events
  for each row execute function public.incidentize_bluetooth_event();

-- ---------------------------------------------------------------------
-- RLS / grants: same as the other event tables (0031 / 0039).
-- ---------------------------------------------------------------------
alter table public.bluetooth_device_events enable row level security;
drop policy if exists "authenticated users can read bluetooth_device_events" on public.bluetooth_device_events;
create policy "authenticated users can read bluetooth_device_events"
  on public.bluetooth_device_events for select to authenticated
  using (public.session_meets_role_requirements());
revoke all privileges on table public.bluetooth_device_events from anon;
revoke all privileges on table public.bluetooth_device_events from public;

alter table public.bluetooth_devices enable row level security;
drop policy if exists "authenticated users can read bluetooth_devices" on public.bluetooth_devices;
create policy "authenticated users can read bluetooth_devices"
  on public.bluetooth_devices for select to authenticated
  using (public.session_meets_role_requirements());
revoke all privileges on table public.bluetooth_devices from anon;
revoke all privileges on table public.bluetooth_devices from public;

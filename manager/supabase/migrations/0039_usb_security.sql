-- ============================================================================
-- 0039: USB device security -- device inventory, identification, per-device
--       and per-class policy, per-device enforcement, device lifecycle events
-- ============================================================================
--
-- Policy types (policies.type):
--   monitor_usb_devices   inventory every USB device and log its lifecycle
--                         (discovered / connected / removed / metadata /
--                         policy decisions). Never disables anything; a
--                         block decision is reported as would_block.
--   block_usb_devices     disable matching devices / interfaces (Windows
--                         CM_Disable_DevNode). Keyboards, mice and other
--                         HID, hubs, Bluetooth radios and the system disk are
--                         never disabled ("protected_essential").
--   block_usb_storage     UNCHANGED legacy behavior: the USBSTOR driver is
--                         disabled for every USBSTOR-backed device. It does
--                         not cover UASP (UASPStor) storage -- events say so.
--
-- policies.usb_config (monitor_usb_devices / block_usb_devices; every key
-- optional; when both apply, block_usb_devices' keys win):
--   allowed_devices / blocked_devices  rules: "vvvv" (vendor), "vvvv:pppp"
--       (vendor:product), "vvvv:pppp:sn-<32 hex>" (serial hash), "dev-<24
--       hex>" (one device key). The API accepts "vvvv:pppp:serial=<serial>"
--       and stores only the hash. <= 500 each.
--   allowed_classes / blocked_classes  usb classes; hid, hub and
--       wireless_controller can't be blocked.
--   unknown_device_action  allow | alert | block (default alert) for devices
--       without vendor/product ids or without a USB class.
--   apply_to_connected_devices  apply a change to devices already plugged in
--       (default true).
--
-- usb_device_events: one row per agent event (event_id unique: re-sent
-- batches are ignored). Never stored: Windows instance paths (device_key is a
-- hash of the path), raw serial numbers (serial_hash + the last 4 characters).
-- usb_devices: latest state per (endpoint, device_key), kept by trigger.
--
-- Additive and idempotent; no earlier migration is modified.

-- ---------------------------------------------------------------------
-- Policy types and usb_config
-- ---------------------------------------------------------------------
alter table public.policies drop constraint if exists policies_type_check;
alter table public.policies add constraint policies_type_check check (
  type in (
    'block_usb_storage', 'block_file_copy', 'block_printing', 'pii_discovery', 'detect_phishing_url',
    'monitor_clipboard', 'block_sensitive_clipboard', 'detect_screen_text',
    'monitor_printing', 'block_sensitive_printing',
    'monitor_usb_devices', 'block_usb_devices'
  )
);

alter table public.policies add column if not exists usb_config jsonb;

create or replace function public.usb_string_list_is_valid(v jsonb, pattern text, max_items int)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(v) = 'array'
    and jsonb_array_length(v) <= max_items
    and (select bool_and(jsonb_typeof(e) = 'string' and (e #>> '{}') ~ pattern)
           from jsonb_array_elements(v) as e) is not false;
$$;

create or replace function public.usb_config_is_valid(cfg jsonb)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(cfg) = 'object'
    and (select bool_and(
          case
            when k in ('allowed_devices', 'blocked_devices') then
              public.usb_string_list_is_valid(cfg -> k, '^([0-9a-f]{4}(:[0-9a-f]{4}(:sn-[0-9a-f]{32})?)?|dev-[0-9a-f]{24})$', 500)
            when k = 'allowed_classes' then
              public.usb_string_list_is_valid(cfg -> k,
                '^(mass_storage|hid|communication|hub|audio|video|image|printer|smart_card|wireless_controller|vendor_specific|other|unknown)$', 20)
            when k = 'blocked_classes' then
              public.usb_string_list_is_valid(cfg -> k,
                '^(mass_storage|communication|audio|video|image|printer|smart_card|vendor_specific|other|unknown)$', 20)
            when k = 'unknown_device_action' then cfg ->> k in ('allow', 'alert', 'block')
            when k = 'apply_to_connected_devices' then jsonb_typeof(cfg -> k) = 'boolean'
            else false
          end) from jsonb_object_keys(cfg) as k) is not false;
$$;

alter table public.policies drop constraint if exists policies_usb_config_shape;
alter table public.policies add constraint policies_usb_config_shape check (
  usb_config is null
  or (type in ('monitor_usb_devices', 'block_usb_devices') and public.usb_config_is_valid(usb_config))
);

-- ---------------------------------------------------------------------
-- usb_device_events
-- ---------------------------------------------------------------------
create table if not exists public.usb_device_events (
  id                   uuid primary key default gen_random_uuid(),
  endpoint_id          uuid not null references public.endpoints (id) on delete cascade,
  event_id             uuid not null unique,
  event_type           text not null check (event_type in ('discovered', 'connected', 'removed', 'metadata_updated', 'policy_applied')),
  device_key           text not null check (device_key ~ '^dev-[0-9a-f]{24}$'),
  connection_id        uuid not null,
  occurred_at          timestamptz not null,
  received_at          timestamptz not null default now(),

  vendor_id            text check (vendor_id ~ '^[0-9a-f]{4}$'),
  product_id           text check (product_id ~ '^[0-9a-f]{4}$'),
  revision             text check (revision ~ '^[0-9a-f]{4}$'),
  serial_status        text not null check (serial_status in ('device_reported', 'not_reported', 'unavailable')),
  serial_hash          text check (serial_hash ~ '^[0-9a-f]{32}$'),
  serial_suffix        text check (char_length(serial_suffix) <= 5),
  device_class         text not null check (device_class in (
    'mass_storage', 'hid', 'communication', 'hub', 'audio', 'video', 'image', 'printer', 'smart_card',
    'wireless_controller', 'vendor_specific', 'other', 'composite', 'unknown')),
  classes              text[] not null check (cardinality(classes) <= 32),
  interfaces           jsonb not null check (jsonb_typeof(interfaces) = 'array' and jsonb_array_length(interfaces) <= 32 and octet_length(interfaces::text) <= 8192),
  is_composite         boolean not null,
  is_hub               boolean not null,
  parent_device_key    text check (parent_device_key ~ '^dev-[0-9a-f]{24}$'),
  friendly_name        text check (char_length(friendly_name) <= 128),
  manufacturer         text check (char_length(manufacturer) <= 128),
  service              text check (char_length(service) <= 64),
  setup_class          text check (char_length(setup_class) <= 64),
  storage_driver       text check (storage_driver in ('usbstor', 'uaspstor', 'other')),
  is_system_disk       boolean not null,
  essential            boolean not null,
  essential_reasons    text[] not null check (essential_reasons <@ array['hub', 'input_device', 'wireless_controller', 'system_disk']),
  problem_code         int not null check (problem_code between 0 and 1000),
  metadata_source      text not null check (metadata_source = 'windows_device_record'),
  descriptor_access    text not null check (descriptor_access = 'not_attempted'),
  metadata_status      text not null check (metadata_status in ('complete', 'partial', 'unavailable')),
  metadata_errors      text[] not null check (cardinality(metadata_errors) <= 8),

  decision             text not null check (decision in ('allow', 'alert', 'block')),
  decision_reason      text not null check (decision_reason in (
    'blocked_device_rule', 'allowed_device_rule', 'blocked_class', 'allowed_class', 'unknown_device',
    'legacy_usbstor_driver', 'default_allow', 'not_monitored')),
  matched_rule         text check (char_length(matched_rule) <= 100),
  would_block          boolean not null,
  policy_source        text not null check (policy_source in ('monitor_usb_devices', 'block_usb_devices', 'block_usb_storage', 'none')),
  policy_hash          text check (char_length(policy_hash) <= 128),
  policy_id            uuid,
  enforcement_status   text not null check (enforcement_status in (
    'not_requested', 'disabled_confirmed', 'already_disabled', 'disable_unconfirmed', 'disable_failed',
    'protected_essential', 'unsupported', 'legacy_driver_disabled', 'legacy_not_covered', 'restored', 'restore_failed')),
  enforcement_detail   text check (char_length(enforcement_detail) <= 300),
  enforcement_scope    text not null check (enforcement_scope in ('none', 'device', 'interfaces', 'partial', 'driver_wide')),
  mount_prevention     text not null check (mount_prevention in (
    'not_storage', 'none', 'pre_enumeration_driver_block',
    'disabled_after_arrival_volume_may_have_mounted_briefly', 'disabled_while_connected_volume_dismounted')),
  charging_status      text not null check (charging_status in (
    'not_affected', 'data_disabled_port_power_unchanged_charging_not_guaranteed',
    'storage_driver_disabled_device_powered_charging_not_guaranteed')),

  -- A serial hash only for a device-reported serial.
  constraint usb_device_events_serial_shape check (
    (serial_status = 'device_reported') = (serial_suffix is not null)
    and (serial_hash is null or serial_status = 'device_reported')
  ),
  -- Enforcement claims must agree with the decision and the device.
  constraint usb_device_events_enforcement_shape check (
    -- A whole device only when nothing on it is essential; a device with an
    -- essential function (e.g. a keyboard that also exposes storage) only
    -- interface by interface; a hub never.
    (enforcement_status in ('disabled_confirmed', 'already_disabled', 'disable_unconfirmed')
       and decision = 'block' and would_block = false and policy_source = 'block_usb_devices' and is_hub = false
       and ((enforcement_scope = 'device' and essential = false) or enforcement_scope in ('interfaces', 'partial')))
    or (enforcement_status = 'disable_failed'
       and ((decision = 'block' and would_block = false and enforcement_scope in ('device', 'interfaces', 'partial'))
            or (enforcement_scope = 'driver_wide' and storage_driver = 'usbstor')))
    or (enforcement_status = 'protected_essential' and decision = 'block' and (essential or is_hub) and enforcement_scope = 'none')
    or (enforcement_status = 'unsupported' and decision = 'block' and enforcement_scope = 'none')
    or (enforcement_status = 'legacy_driver_disabled' and storage_driver = 'usbstor' and enforcement_scope = 'driver_wide')
    or (enforcement_status = 'legacy_not_covered' and storage_driver in ('uaspstor', 'other') and enforcement_scope = 'none')
    -- Re-enabled because blocking stopped (a monitoring policy may still
    -- decide "block": that is would_block).
    or (enforcement_status in ('restored', 'restore_failed') and (decision <> 'block' or would_block) and enforcement_scope = 'none')
    or (enforcement_status = 'not_requested' and enforcement_scope = 'none')
  ),
  -- would_block: decided block, but blocking is off, so nothing per-device
  -- was disabled.
  constraint usb_device_events_would_block_shape check (
    not would_block
    or (decision = 'block' and policy_source <> 'block_usb_devices'
        and enforcement_status not in ('disabled_confirmed', 'already_disabled', 'disable_unconfirmed', 'protected_essential', 'unsupported'))
  )
);

create index if not exists usb_device_events_endpoint_idx on public.usb_device_events (endpoint_id, occurred_at desc);
create index if not exists usb_device_events_occurred_idx on public.usb_device_events (occurred_at desc);
create index if not exists usb_device_events_device_idx on public.usb_device_events (endpoint_id, device_key, occurred_at desc);
create index if not exists usb_device_events_enforcement_idx on public.usb_device_events (enforcement_status, occurred_at desc)
  where enforcement_status <> 'not_requested';

-- ---------------------------------------------------------------------
-- usb_devices: latest known state per endpoint and device
-- ---------------------------------------------------------------------
create table if not exists public.usb_devices (
  endpoint_id              uuid not null references public.endpoints (id) on delete cascade,
  device_key               text not null check (device_key ~ '^dev-[0-9a-f]{24}$'),
  vendor_id                text,
  product_id               text,
  serial_status            text not null,
  serial_hash              text,
  serial_suffix            text,
  device_class             text not null,
  classes                  text[] not null,
  interfaces               jsonb not null,
  is_composite             boolean not null,
  is_hub                   boolean not null,
  parent_device_key        text,
  friendly_name            text,
  manufacturer             text,
  storage_driver           text,
  essential                boolean not null,
  essential_reasons        text[] not null,
  metadata_status          text not null,
  present                  boolean not null,
  connection_id            uuid not null,
  last_event_type          text not null,
  last_decision            text not null,
  last_decision_reason     text not null,
  last_matched_rule        text,
  last_enforcement_status  text not null,
  last_enforcement_detail  text,
  first_seen_at            timestamptz not null,
  last_seen_at             timestamptz not null,
  updated_at               timestamptz not null default now(),
  primary key (endpoint_id, device_key)
);

create index if not exists usb_devices_last_seen_idx on public.usb_devices (last_seen_at desc);

create or replace function public.track_usb_device()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.usb_devices as d (
    endpoint_id, device_key, vendor_id, product_id, serial_status, serial_hash, serial_suffix, device_class, classes, interfaces,
    is_composite, is_hub, parent_device_key, friendly_name, manufacturer, storage_driver, essential, essential_reasons,
    metadata_status, present, connection_id, last_event_type, last_decision, last_decision_reason, last_matched_rule,
    last_enforcement_status, last_enforcement_detail, first_seen_at, last_seen_at, updated_at)
  values (
    new.endpoint_id, new.device_key, new.vendor_id, new.product_id, new.serial_status, new.serial_hash, new.serial_suffix,
    new.device_class, new.classes, new.interfaces, new.is_composite, new.is_hub, new.parent_device_key, new.friendly_name,
    new.manufacturer, new.storage_driver, new.essential, new.essential_reasons, new.metadata_status,
    new.event_type <> 'removed', new.connection_id, new.event_type, new.decision, new.decision_reason, new.matched_rule,
    new.enforcement_status, new.enforcement_detail, new.occurred_at, new.occurred_at, now())
  on conflict (endpoint_id, device_key) do update set
    vendor_id = excluded.vendor_id, product_id = excluded.product_id, serial_status = excluded.serial_status,
    serial_hash = excluded.serial_hash, serial_suffix = excluded.serial_suffix, device_class = excluded.device_class,
    classes = excluded.classes, interfaces = excluded.interfaces, is_composite = excluded.is_composite, is_hub = excluded.is_hub,
    parent_device_key = excluded.parent_device_key, friendly_name = excluded.friendly_name, manufacturer = excluded.manufacturer,
    storage_driver = excluded.storage_driver, essential = excluded.essential, essential_reasons = excluded.essential_reasons,
    metadata_status = excluded.metadata_status, present = excluded.present, connection_id = excluded.connection_id,
    last_event_type = excluded.last_event_type, last_decision = excluded.last_decision,
    last_decision_reason = excluded.last_decision_reason, last_matched_rule = excluded.last_matched_rule,
    last_enforcement_status = excluded.last_enforcement_status, last_enforcement_detail = excluded.last_enforcement_detail,
    last_seen_at = excluded.last_seen_at, updated_at = now()
  -- Events can arrive out of order (batches, retries): only newer ones win.
  where d.last_seen_at <= excluded.last_seen_at;
  return new;
end;
$$;

drop trigger if exists usb_device_events_track on public.usb_device_events;
create trigger usb_device_events_track
  after insert on public.usb_device_events
  for each row execute function public.track_usb_device();

-- ---------------------------------------------------------------------
-- Conversion: usb_device_events -> incidents + alert (source 'usb')
-- ---------------------------------------------------------------------
-- One incident per qualifying row (a duplicate event_id is never inserted):
--   disabled_confirmed / disable_unconfirmed   blocked              warning
--   disable_failed                             block failed         critical
--   protected_essential / unsupported          block decided, kept  warning
--   legacy_not_covered (connected/discovered)  storage not covered  warning
--   restore_failed                             re-enable failed     warning
--   would_block (monitoring only)              would be blocked     info
--   decision alert (e.g. unknown device)       flagged              info
-- Removals, metadata updates, already_disabled at discovery and plain
-- allowed devices are logged only.
create or replace function public.usb_incident_summary(
  p_vendor text, p_product text, p_name text, p_class text, p_status text, p_reason text, p_rule text, p_would_block boolean,
  p_decision text, p_detail text
)
returns text
language sql
immutable
as $$
  select format('USB device %s%s (%s) ',
           coalesce(p_vendor || ':' || p_product, 'with no vendor/product id'),
           coalesce(' "' || p_name || '"', ''), replace(p_class, '_', ' '))
    || case
         when p_status = 'disabled_confirmed' then 'was blocked (disabled)'
         when p_status = 'disable_unconfirmed' then 'was to be blocked; disabling could not be confirmed'
         when p_status = 'disable_failed' then 'was to be blocked but could not be disabled -- it may still work'
         when p_status = 'protected_essential' then 'matched a block rule but was not disabled (essential device)'
         when p_status = 'unsupported' then 'matched a block rule but could not be disabled safely'
         when p_status = 'legacy_not_covered' then 'is storage not covered by block_usb_storage (not USBSTOR) -- not blocked'
         when p_status = 'restore_failed' then 'could not be re-enabled after a policy change'
         when p_would_block then 'was allowed (blocking is off; policy would block it)'
         when p_decision = 'alert' then 'was flagged'
         else 'was seen'
       end
    || format(' [%s%s]', replace(p_reason, '_', ' '), coalesce('; ' || p_rule, ''))
    || coalesce(' -- ' || p_detail, '') || '.';
$$;

create or replace function public.incidentize_usb_event()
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
  if new.event_type in ('removed', 'metadata_updated') then
    return new;
  end if;

  if new.enforcement_status in ('disabled_confirmed', 'disable_unconfirmed') then
    v_severity := 'warning'; v_action := 'blocked';
  elsif new.enforcement_status = 'disable_failed' then
    v_severity := 'critical'; v_action := 'logged';
  elsif new.enforcement_status in ('protected_essential', 'unsupported', 'restore_failed') then
    v_severity := 'warning'; v_action := 'logged';
  elsif new.enforcement_status = 'legacy_not_covered' and new.event_type in ('connected', 'discovered') then
    v_severity := 'warning'; v_action := 'logged';
  elsif new.would_block then
    v_severity := 'info'; v_action := 'allowed';
  elsif new.decision = 'alert' then
    v_severity := 'info'; v_action := 'allowed';
  else
    return new;
  end if;

  v_summary := public.usb_incident_summary(
    new.vendor_id, new.product_id, new.friendly_name, new.device_class, new.enforcement_status, new.decision_reason,
    new.matched_rule, new.would_block, new.decision, new.enforcement_detail);
  select id into v_policy_id from public.policies where id = new.policy_id;

  insert into public.incidents (endpoint_id, policy_id, source, summary, file_path, action_taken, created_at)
  values (new.endpoint_id, v_policy_id, 'usb', v_summary, null, v_action, new.occurred_at)
  returning id into v_incident_id;

  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (v_incident_id, 'incident_created', 'New incident: ' || v_summary, v_severity, new.occurred_at);
  return new;
end;
$$;

drop trigger if exists usb_device_events_incidentize on public.usb_device_events;
create trigger usb_device_events_incidentize
  after insert on public.usb_device_events
  for each row execute function public.incidentize_usb_event();

-- ---------------------------------------------------------------------
-- RLS / grants: same as the other event tables (0031): authenticated
-- console users with session_meets_role_requirements() may read; only the
-- manager's service role writes.
-- ---------------------------------------------------------------------
alter table public.usb_device_events enable row level security;
drop policy if exists "authenticated users can read usb_device_events" on public.usb_device_events;
create policy "authenticated users can read usb_device_events"
  on public.usb_device_events for select to authenticated
  using (public.session_meets_role_requirements());
revoke all privileges on table public.usb_device_events from anon;
revoke all privileges on table public.usb_device_events from public;

alter table public.usb_devices enable row level security;
drop policy if exists "authenticated users can read usb_devices" on public.usb_devices;
create policy "authenticated users can read usb_devices"
  on public.usb_devices for select to authenticated
  using (public.session_meets_role_requirements());
revoke all privileges on table public.usb_devices from anon;
revoke all privileges on table public.usb_devices from public;

-- Linux endpoints. Additive: new nullable columns, and three provenance
-- checks that additionally accept the Linux sources. Existing rows, RLS
-- policies, roles and the register_agent function are not changed; agents
-- that send none of this keep working (platform stays null until their next
-- version reports it).

alter table public.endpoints
  add column if not exists platform text,
  add column if not exists os_name text,
  add column if not exists architecture text,
  add column if not exists kernel_version text,
  -- {module: {monitoring, enforcement, detail}} as reported by the agent;
  -- null = the agent reports no list (Windows).
  add column if not exists capabilities jsonb,
  -- [{policy_id, type, reason}] effective policies the agent refused as not
  -- possible on its platform; null = none reported.
  add column if not exists unsupported_policies jsonb;

alter table public.endpoints drop constraint if exists endpoints_platform_report_check;
alter table public.endpoints add constraint endpoints_platform_report_check check (
  (platform is null or platform in ('windows', 'linux'))
  and (os_name is null or char_length(os_name) between 1 and 200)
  and (architecture is null or architecture ~ '^[a-z0-9_]{1,20}$')
  and (kernel_version is null or char_length(kernel_version) between 1 and 200)
  and (capabilities is null or (jsonb_typeof(capabilities) = 'object' and octet_length(capabilities::text) <= 16384))
  and (unsupported_policies is null or (jsonb_typeof(unsupported_policies) = 'array' and octet_length(unsupported_policies::text) <= 65536))
);

create index if not exists endpoints_platform_idx on public.endpoints (platform);

-- USB metadata read from sysfs on Linux.
alter table public.usb_device_events drop constraint if exists usb_device_events_metadata_source_check;
alter table public.usb_device_events add constraint usb_device_events_metadata_source_check
  check (metadata_source in ('windows_device_record', 'linux_sysfs'));

-- Bluetooth metadata read from BlueZ over D-Bus.
alter table public.bluetooth_device_events drop constraint if exists bluetooth_device_events_metadata_sources_check;
alter table public.bluetooth_device_events add constraint bluetooth_device_events_metadata_sources_check
  check (metadata_sources <@ array['device_tree', 'bluetooth_api', 'bluez_dbus']);

-- Sessions reported by systemd-logind (logind: a change it reported;
-- logind_reconcile: found by comparing with its session list). The rules are
-- those of 0058: a reported change is confirmed, a found session inferred.
alter table public.user_activity_events drop constraint if exists user_activity_events_source_check;
alter table public.user_activity_events add constraint user_activity_events_source_check
  check (source in ('scm', 'wts_reconcile', 'helper', 'agent', 'logind', 'logind_reconcile'));
alter table public.user_activity_events drop constraint if exists user_activity_events_confidence_shape;
alter table public.user_activity_events add constraint user_activity_events_confidence_shape check (
  (event_type = 'session.observed' and confidence = 'inferred' and source in ('wts_reconcile', 'logind_reconcile', 'agent'))
  or (event_type in ('session.logon', 'session.logoff', 'session.lock', 'session.unlock', 'session.disconnect', 'session.reconnect')
      and confidence = 'confirmed' and source in ('scm', 'logind'))
  or (event_type in ('activity.idle', 'activity.active', 'app.usage') and source = 'helper')
  or (event_type = 'session.end_unobserved' and source in ('wts_reconcile', 'logind_reconcile', 'agent'))
);

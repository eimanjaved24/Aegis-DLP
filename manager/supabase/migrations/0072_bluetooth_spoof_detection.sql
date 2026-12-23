-- Bluetooth: declared class vs service profile (FYP-1 Module 5, "validates
-- that the declared device class matches the actual service profile,
-- flagging spoofed devices").
--
--   * The agent flags a device that declares keyboard / mouse / input (Class
--     of Device or HID service) but also offers file transfer (OBEX), Serial
--     Port or networking (PAN / DUN). Such a device is not protected as an
--     input device, and is decided by bluetooth_config.spoofed_device_action
--     (alert | block, default block) with decision_reason 'spoofed_device'.
--     An allow rule for that exact device still wins.
--   * Its risk carries the factor identity:class_mismatch.
--   * Idempotent. Deploy order: this migration, then the manager, then agents.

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
            when k = 'spoofed_device_action' then cfg ->> k in ('alert', 'block')
            when k = 'require_approval' or k = 'apply_to_paired_devices' then jsonb_typeof(cfg -> k) = 'boolean'
            when k = 'remediation' then p_type = 'block_bluetooth_devices' and cfg ->> k in ('disable_device', 'remove_pairing')
            when k = 'alert_min_risk' then jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 0 and 100
              and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric)
            else false
          end) from jsonb_object_keys(cfg) as k) is not false;
$$;

alter table public.bluetooth_device_events drop constraint if exists bluetooth_device_events_decision_reason_check;
alter table public.bluetooth_device_events add constraint bluetooth_device_events_decision_reason_check check (decision_reason in (
  'blocked_device_rule', 'allowed_device_rule', 'blocked_category', 'allowed_category', 'unknown_device', 'unapproved_device', 'default_allow',
  'spoofed_device'));

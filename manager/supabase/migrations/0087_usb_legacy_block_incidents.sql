-- 0087: an incident for every USB drive blocked by block_usb_storage.
--
-- block_usb_storage disables the USBSTOR driver, so a flash drive never
-- mounts. The agent reports each such connection with enforcement_status
-- 'legacy_driver_disabled', but incidentize_usb_event (0039) raised no
-- incident for it: the block was real but invisible on the Incidents page,
-- unlike a block by block_usb_devices.
--
-- Now a 'connected' event in that state raises a "blocked" incident with a
-- warning alert, as a disabled_confirmed block does. 'discovered' events
-- (a drive already plugged in when the agent starts) stay logged only, so a
-- restart does not raise the same incident again.
--
-- Only the two functions change; the trigger itself is unchanged.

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
         when p_status = 'legacy_driver_disabled' then 'was blocked (USB storage driver off)'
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
  elsif new.enforcement_status = 'legacy_driver_disabled' and new.event_type = 'connected' then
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

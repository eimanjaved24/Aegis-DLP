-- Endpoint DLP - Outbound email DLP (pickup-folder filter)
--
-- Design notes (docs/EMAIL_DLP.md):
--   * New policy type email_dlp (off unless an admin enables it) with
--     email_dlp_config. The agent scans outgoing RFC 5322 messages that a mail
--     relay or client drops into its outbound folder, for the PII types the
--     policy selects. No Gmail or Microsoft Graph integration.
--   * Recipient trust: internal and trusted domains from the policy, plus
--     domains the endpoint has already sent clean mail to learn_trusted_after
--     times. A message with findings addressed to any other domain is
--     quarantined (moved, never deleted) or, with action 'alert', released and
--     reported.
--   * email_dlp_events holds metadata only: domains, finding types and counts
--     with masked samples, the decision and the message hash. No subject, body,
--     address or attachment content can be stored.
--   * A quarantined or alerted message raises an incident and an alert; a
--     message released because every recipient is trusted is recorded only.
--   * policy_content() gains email_dlp_config only when it is set, so the
--     content hash and version of every existing policy stay as they are.
--   * RLS: admin / auditor / super_admin with the MFA rule, as webcam_events.
--   * Re-runnable. Deploy order: this migration, then the manager, then agents.

-- ---------------------------------------------------------------------
-- 1. Policy type (full list restated from 0067) and email_dlp_config
-- ---------------------------------------------------------------------
alter table public.policies drop constraint if exists policies_type_check;
alter table public.policies add constraint policies_type_check check (
  type in (
    'block_usb_storage', 'block_file_copy', 'block_printing', 'pii_discovery', 'detect_phishing_url',
    'monitor_clipboard', 'block_sensitive_clipboard', 'detect_screen_text',
    'monitor_printing', 'block_sensitive_printing',
    'monitor_usb_devices', 'block_usb_devices',
    'monitor_bluetooth_devices', 'block_bluetooth_devices',
    'monitor_browser_uploads',
    'monitor_network',
    'monitor_screenshots', 'block_screenshots',
    'monitor_user_activity',
    'monitor_webcam',
    'email_dlp'
  )
);

alter table public.policies add column if not exists email_dlp_config jsonb;

create or replace function public.email_dlp_domain_list_is_valid(v jsonb, max_items integer)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(v) = 'array'
     and jsonb_array_length(v) <= max_items
     and not exists (
       select 1 from jsonb_array_elements(v) d
        where jsonb_typeof(d) <> 'string'
           or not ((d #>> '{}') ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$')
           or char_length(d #>> '{}') > 253)
$$;

create or replace function public.email_dlp_config_is_valid(cfg jsonb)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(cfg) = 'object'
     and not exists (
       select 1 from jsonb_object_keys(cfg) k
        where k not in ('action', 'trusted_domains', 'internal_domains', 'learn_trusted_after',
                        'notify_sender', 'detection_types', 'min_confidence', 'incident_severity'))
     and (not cfg ? 'action' or cfg ->> 'action' in ('quarantine', 'alert'))
     and (not cfg ? 'trusted_domains' or public.email_dlp_domain_list_is_valid(cfg -> 'trusted_domains', 200))
     and (not cfg ? 'internal_domains' or public.email_dlp_domain_list_is_valid(cfg -> 'internal_domains', 50))
     and (not cfg ? 'learn_trusted_after' or (jsonb_typeof(cfg -> 'learn_trusted_after') = 'number'
          and (cfg ->> 'learn_trusted_after') ~ '^[0-9]+$' and (cfg ->> 'learn_trusted_after')::integer between 0 and 100))
     and (not cfg ? 'notify_sender' or jsonb_typeof(cfg -> 'notify_sender') = 'boolean')
     and (not cfg ? 'detection_types' or (jsonb_typeof(cfg -> 'detection_types') = 'array'
          and jsonb_array_length(cfg -> 'detection_types') between 1 and 8
          and not exists (
            select 1 from jsonb_array_elements(cfg -> 'detection_types') t
             where jsonb_typeof(t) <> 'string'
                or (t #>> '{}') not in ('card_number', 'iban', 'bank_account', 'national_id', 'phone',
                                        'email', 'passport_number', 'date_of_birth'))))
     and (not cfg ? 'min_confidence' or (jsonb_typeof(cfg -> 'min_confidence') = 'number'
          and (cfg ->> 'min_confidence')::numeric between 0 and 1))
     and (not cfg ? 'incident_severity' or cfg ->> 'incident_severity' in ('info', 'warning', 'critical'))
$$;

alter table public.policies drop constraint if exists policies_email_dlp_config_shape;
alter table public.policies add constraint policies_email_dlp_config_shape check (
  email_dlp_config is null
  or (type = 'email_dlp' and public.email_dlp_config_is_valid(email_dlp_config))
);

-- ---------------------------------------------------------------------
-- 2. Versioning (0059, last restated by 0067) with email_dlp_config
-- ---------------------------------------------------------------------
create or replace function public.policy_content(p public.policies)
returns jsonb
language sql
stable
set search_path = public
as $$
  select jsonb_build_object(
    'id', p.id,
    'type', p.type,
    'enabled', p.enabled,
    'target_type', p.target_type,
    'target_id', p.target_id,
    'excluded_group_id', p.excluded_group_id,
    'extensions', to_jsonb(p.extensions),
    'discovery_config', p.discovery_config,
    'phishing_config', p.phishing_config,
    'clipboard_config', p.clipboard_config,
    'print_config', p.print_config,
    'usb_config', p.usb_config,
    'bluetooth_config', p.bluetooth_config,
    'browser_upload_config', p.browser_upload_config,
    'network_config', p.network_config,
    'screenshot_config', p.screenshot_config,
    'user_activity_config', p.user_activity_config
  )
  -- Only when set: hashes recorded before 0067 / 0074 must not change.
  || case when p.webcam_config is null then '{}'::jsonb
          else jsonb_build_object('webcam_config', p.webcam_config) end
  || case when p.email_dlp_config is null then '{}'::jsonb
          else jsonb_build_object('email_dlp_config', p.email_dlp_config) end;
$$;

create or replace function public.policy_rollback(p_policy_id uuid, p_version integer, p_actor uuid, p_note text default null)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_current public.policies;
  v_snap jsonb;
  r public.policies;
  v_result public.policies;
begin
  select * into v_current from public.policies where id = p_policy_id for update;
  if not found then
    raise exception 'policy % not found', p_policy_id using errcode = 'P0002';
  end if;
  select snapshot into v_snap from public.policy_versions
   where policy_id = p_policy_id and version = p_version and operation <> 'delete';
  if v_snap is null then
    raise exception 'version % of policy % not found', p_version, p_policy_id using errcode = 'P0002';
  end if;
  r := jsonb_populate_record(null::public.policies, v_snap);
  if public.policy_content_hash(r) = v_current.content_hash and r.name = v_current.name then
    raise exception 'policy % already matches version %', p_policy_id, p_version using errcode = '22023';
  end if;

  perform set_config('aegis.policy_restored_from', p_version::text, true);
  update public.policies set
    name = r.name, type = r.type, enabled = r.enabled,
    target_type = r.target_type, target_id = r.target_id, excluded_group_id = r.excluded_group_id,
    extensions = r.extensions, discovery_config = r.discovery_config, phishing_config = r.phishing_config,
    clipboard_config = r.clipboard_config, print_config = r.print_config, usb_config = r.usb_config,
    bluetooth_config = r.bluetooth_config, browser_upload_config = r.browser_upload_config,
    network_config = r.network_config, screenshot_config = r.screenshot_config,
    user_activity_config = r.user_activity_config, webcam_config = r.webcam_config,
    email_dlp_config = r.email_dlp_config,
    updated_by = p_actor, change_note = coalesce(nullif(btrim(p_note), ''), format('rollback to version %s', p_version)),
    updated_at = now()
  where id = p_policy_id
  returning * into v_result;
  perform set_config('aegis.policy_restored_from', '', true);
  return to_jsonb(v_result);
end;
$$;
revoke all on function public.policy_rollback(uuid, integer, uuid, text) from public, anon, authenticated;
grant execute on function public.policy_rollback(uuid, integer, uuid, text) to service_role;
revoke all on function public.policy_content(public.policies) from anon;

-- ---------------------------------------------------------------------
-- 3. Incident source (restated from 0067)
-- ---------------------------------------------------------------------
alter table public.incidents drop constraint if exists incidents_source_check;
alter table public.incidents add constraint incidents_source_check check (
  source in (
    'usb', 'file_copy', 'clipboard', 'printing', 'browser_upload', 'phishing_url', 'pii_discovery',
    'screen_text', 'phishing_email', 'bluetooth', 'network', 'screenshot', 'webcam', 'email_dlp'
  )
);

-- ---------------------------------------------------------------------
-- 4. email_dlp_events
-- ---------------------------------------------------------------------
create table if not exists public.email_dlp_events (
  id                  uuid primary key default gen_random_uuid(),
  event_id            uuid not null unique,
  endpoint_id         uuid not null references public.endpoints (id) on delete cascade,
  occurred_at         timestamptz not null,
  received_at         timestamptz not null default now(),
  decision            text not null check (decision in ('quarantined', 'released', 'alerted')),
  decision_reason     text not null check (decision_reason in ('untrusted_recipient', 'trusted_recipients')),
  sender_domain       text check (char_length(sender_domain) between 1 and 253),
  recipient_count     integer not null check (recipient_count between 1 and 1000),
  recipient_domains   text[] not null check (cardinality(recipient_domains) between 1 and 50),
  untrusted_domains   text[] not null default '{}' check (cardinality(untrusted_domains) <= 50),
  detection_types     text[] not null check (cardinality(detection_types) between 1 and 8
                        and detection_types <@ array['card_number', 'iban', 'bank_account', 'national_id', 'phone',
                                                     'email', 'passport_number', 'date_of_birth']),
  finding_count       integer not null check (finding_count between 1 and 100000),
  findings            jsonb not null check (jsonb_typeof(findings) = 'array' and jsonb_array_length(findings) between 1 and 20),
  attachment_count    integer not null default 0 check (attachment_count between 0 and 50),
  message_hash        text not null check (message_hash ~ '^[0-9a-f]{64}$'),
  quarantine_id       text check (quarantine_id ~ '^[A-Za-z0-9._-]{1,100}$'),
  sender_notified     boolean not null default false,
  policy_id           uuid,
  incident_id         uuid references public.incidents (id) on delete set null,
  -- Only a quarantine has a quarantine id; a release for trusted recipients
  -- names no untrusted domain, the other two name at least one.
  constraint email_dlp_events_decision check (
    (decision = 'quarantined') = (quarantine_id is not null)
    and case when decision = 'released'
             then decision_reason = 'trusted_recipients' and cardinality(untrusted_domains) = 0
             else decision_reason = 'untrusted_recipient' and cardinality(untrusted_domains) >= 1 end)
);

create index if not exists email_dlp_events_occurred_idx on public.email_dlp_events (occurred_at desc);
create index if not exists email_dlp_events_endpoint_idx on public.email_dlp_events (endpoint_id, occurred_at desc);
create index if not exists email_dlp_events_decision_idx on public.email_dlp_events (decision, occurred_at desc);
create index if not exists email_dlp_events_incident_idx on public.email_dlp_events (incident_id) where incident_id is not null;

-- ---------------------------------------------------------------------
-- 5. Quarantine / alert -> incident + alert
-- ---------------------------------------------------------------------
create or replace function public.incidentize_email_dlp_event()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_policy_id   uuid;
  v_config      jsonb;
  v_incident_id uuid;
  v_summary     text;
begin
  select id, email_dlp_config into v_policy_id, v_config
    from public.policies where id = new.policy_id and type = 'email_dlp';
  v_summary := format('Outbound email with %s (%s) to %s %s',
    array_to_string(array(select replace(t, '_', ' ') from unnest(new.detection_types) t), ', '),
    case when new.finding_count = 1 then '1 finding' else new.finding_count || ' findings' end,
    case when cardinality(new.untrusted_domains) = 1 then 'untrusted domain ' || new.untrusted_domains[1]
         else cardinality(new.untrusted_domains) || ' untrusted domains' end,
    case new.decision when 'quarantined' then 'quarantined' else 'sent (alert only)' end);
  insert into public.incidents (endpoint_id, policy_id, source, summary, file_path, action_taken, created_at)
  values (new.endpoint_id, v_policy_id, 'email_dlp', v_summary, null,
          case new.decision when 'quarantined' then 'blocked' else 'logged' end, new.occurred_at)
  returning id into v_incident_id;
  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (v_incident_id, 'incident_created', 'New incident: ' || v_summary,
          coalesce(v_config ->> 'incident_severity', case new.decision when 'quarantined' then 'critical' else 'warning' end),
          new.occurred_at);
  update public.email_dlp_events set incident_id = v_incident_id where id = new.id;
  return null;
end;
$$;
revoke all on function public.incidentize_email_dlp_event() from public, anon, authenticated;

drop trigger if exists email_dlp_events_incidentize on public.email_dlp_events;
create trigger email_dlp_events_incidentize
  after insert on public.email_dlp_events
  for each row when (new.decision in ('quarantined', 'alerted'))
  execute function public.incidentize_email_dlp_event();

-- ---------------------------------------------------------------------
-- 6. RLS / grants: the UEBA rule (0058), as webcam_events
-- ---------------------------------------------------------------------
alter table public.email_dlp_events enable row level security;
drop policy if exists "admin/auditor/super_admin can read email_dlp_events" on public.email_dlp_events;
create policy "admin/auditor/super_admin can read email_dlp_events" on public.email_dlp_events
  for select to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());
revoke all privileges on table public.email_dlp_events from anon, public;
revoke insert, update, delete, truncate, references, trigger on table public.email_dlp_events from authenticated;
grant select on table public.email_dlp_events to authenticated;

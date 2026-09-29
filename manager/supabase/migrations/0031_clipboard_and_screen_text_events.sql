-- ============================================================================
-- 0031: clipboard and on-screen text detection -- policy types, event tables,
--       incident conversion
-- ============================================================================
--
-- Three new policy types, all detection/enforcement switches with no config
-- column of their own:
--   * monitor_clipboard         -- scan what is copied to the clipboard
--   * block_sensitive_clipboard -- best-effort interception of pasting
--                                  clipboard content already found sensitive
--                                  (implies monitoring on the agent: blocking
--                                  can only act on content monitoring scanned)
--   * detect_screen_text        -- periodic OCR of the foreground window
--
-- The agent runs as a LocalSystem service in Session 0 and cannot see the
-- user's clipboard, keyboard or screen, so a helper process in the user's
-- session observes them and hands the content to the service, which runs the
-- SAME detectors as the rest of the product: PiiDiscoveryDetector for
-- sensitive data (masked before a match exists), and
-- PhishingBlocklistFeed.IsKnownBad + TyposquatHeuristic for URLs.
--
-- Why new tables instead of pii_scan_events / phishing_url_events:
--   * pii_scan_events is file-shaped: file_path/file_name are NOT NULL,
--     location_type is limited to file locations, and its incident summary
--     names the file. A clipboard or screen detection has no file, and file
--     paths are never fabricated to fit.
--   * phishing_url_events is browser-shaped: browser_process_name/_id are
--     NOT NULL. It stays that way -- those rows mean "the browser navigated
--     here". A URL that was copied or was visible on screen is a different
--     fact, and the full URL is deliberately not stored here (only the
--     host; a path/query can carry tokens or personal data).
--   * Neither shipped table, constraint, trigger or summary function is
--     altered by this migration.
--
-- What is stored (minimum needed to triage):
--   * PII findings: detector output only -- detection_type, rule_name,
--     masked_value, confidence, risk_score, checksum flags. Never raw
--     clipboard text, OCR text or an unmasked value.
--   * URL findings: normalized host + which check matched (same match_type /
--     blocklist_source / matched_brand shape as phishing_url_events).
--   * Provenance: which channel, the Windows session id and user the helper
--     ran as, the destination process for pastes and the foreground process
--     for screen text. No window titles: they routinely contain document
--     names, email subjects and chat names.
--   * No screenshots, no OCR text, no clipboard text -- there is no column
--     that could hold them. Every free-text column is length-bounded.
--
-- One finding per row, so the tables' CHECKs can keep a PII row and a URL
-- row from carrying each other's fields. Every row becomes an incident +
-- alert, like pii_scan_events and phishing_url_events: the agent only ever
-- sends positive findings.
--
-- incidents.source gains 'screen_text'. 'clipboard' has been an accepted
-- value since 0013 (reserved for exactly this); it is now populated.
--
-- Both constraint lists below are restated IN FULL -- every value any
-- earlier migration added -- per 0024's rule; nothing is revoked.
--
-- RLS / grants: same as 0025 -- authenticated + session_meets_role_
-- requirements() read, no anon/authenticated write policy, explicit REVOKE
-- of the default anon/public grants (see 0020). Only the agent route
-- (service-role client) and the triggers write.
--
-- No retention/pruning, same as every other event table as of this
-- milestone. Additive and idempotent.

-- ---------------------------------------------------------------------
-- policies.type: full list + the three new types
-- ---------------------------------------------------------------------
alter table public.policies drop constraint if exists policies_type_check;
alter table public.policies add constraint policies_type_check check (
  type in (
    'block_usb_storage', 'block_file_copy', 'block_printing', 'pii_discovery', 'detect_phishing_url',
    'monitor_clipboard', 'block_sensitive_clipboard', 'detect_screen_text'
  )
);

-- ---------------------------------------------------------------------
-- incidents.source: full list + 'screen_text'
-- ---------------------------------------------------------------------
alter table public.incidents drop constraint if exists incidents_source_check;
alter table public.incidents add constraint incidents_source_check check (
  source in (
    'usb', 'file_copy', 'clipboard', 'printing', 'browser_upload', 'phishing_url', 'pii_discovery',
    'screen_text'
  )
);

-- ---------------------------------------------------------------------
-- clipboard_events
-- ---------------------------------------------------------------------
create table if not exists public.clipboard_events (
  id                 uuid primary key default gen_random_uuid(),
  endpoint_id        uuid not null references public.endpoints (id) on delete cascade,
  -- copy: sensitive content (or a flagged URL) was copied to the clipboard.
  -- paste: clipboard content already found sensitive was pasted
  --        (blocking off, or not interceptable).
  -- paste_blocked: that paste was intercepted.
  event_type         text not null check (event_type in ('copy', 'paste', 'paste_blocked')),
  finding_kind       text not null check (finding_kind in ('pii', 'phishing_url')),
  -- text: clipboard text. files: text extracted from files copied in the
  -- shell (their real base name goes in file_name).
  content_kind       text not null check (content_kind in ('text', 'files')),

  -- PII finding (PiiDiscoveryDetector output; same vocabulary and ranges as
  -- pii_scan_events)
  detection_type     text check (
    detection_type in ('card_number', 'iban', 'national_id', 'phone', 'passport_number', 'custom_regex', 'custom_keyword')
  ),
  rule_name          text check (char_length(rule_name) <= 200),
  masked_value       text check (char_length(masked_value) <= 512),
  confidence         numeric(3,2) check (confidence >= 0 and confidence <= 1),
  risk_score         int check (risk_score >= 0 and risk_score <= 100),
  has_checksum       boolean not null default false,
  checksum_valid     boolean not null default false,

  -- URL finding (same match shape as phishing_url_events, host only)
  host               text check (char_length(host) <= 253),
  match_type         text check (match_type in ('blocklist', 'typosquat')),
  blocklist_source   text check (char_length(blocklist_source) <= 64),
  matched_brand      text check (char_length(matched_brand) <= 253),

  -- Base name of a copied file the finding came from (content_kind='files').
  file_name          text check (char_length(file_name) <= 260),

  -- Paste destination: executable name and a fixed-vocabulary label
  -- (never the window title).
  destination_process text check (char_length(destination_process) <= 260),
  destination_label   text check (char_length(destination_label) <= 100),

  windows_session_id int check (windows_session_id >= 0),
  user_name          text check (char_length(user_name) <= 256),
  policy_id          uuid references public.policies (id) on delete set null,
  occurred_at        timestamptz not null,
  created_at         timestamptz not null default now(),

  constraint clipboard_events_finding_shape check (
    (finding_kind = 'pii'
      and detection_type is not null and masked_value is not null
      and confidence is not null and risk_score is not null
      and host is null and match_type is null and blocklist_source is null and matched_brand is null)
    or
    (finding_kind = 'phishing_url'
      and host is not null and match_type is not null
      and detection_type is null and rule_name is null and masked_value is null
      and confidence is null and risk_score is null
      and has_checksum = false and checksum_valid = false
      and ((match_type = 'blocklist' and blocklist_source is not null and matched_brand is null)
        or (match_type = 'typosquat' and matched_brand is not null and blocklist_source is null)))
  ),
  -- Paste interception is about sensitive data leaving via the clipboard;
  -- a URL on the clipboard is reported on copy only.
  constraint clipboard_events_paste_shape check (
    (event_type = 'copy' and destination_process is null and destination_label is null)
    or (event_type in ('paste', 'paste_blocked') and finding_kind = 'pii' and destination_process is not null)
  ),
  constraint clipboard_events_file_shape check (
    (content_kind = 'text' and file_name is null)
    or (content_kind = 'files' and finding_kind = 'pii' and file_name is not null)
  )
);

create index if not exists clipboard_events_occurred_at_idx on public.clipboard_events (occurred_at desc);
create index if not exists clipboard_events_endpoint_id_idx on public.clipboard_events (endpoint_id, occurred_at desc);

alter table public.clipboard_events enable row level security;

drop policy if exists "authenticated users can read clipboard_events" on public.clipboard_events;
create policy "authenticated users can read clipboard_events"
  on public.clipboard_events
  for select
  to authenticated
  using (public.session_meets_role_requirements());

revoke all privileges on table public.clipboard_events from anon;
revoke all privileges on table public.clipboard_events from public;

-- ---------------------------------------------------------------------
-- screen_text_events
-- ---------------------------------------------------------------------
create table if not exists public.screen_text_events (
  id                 uuid primary key default gen_random_uuid(),
  endpoint_id        uuid not null references public.endpoints (id) on delete cascade,
  finding_kind       text not null check (finding_kind in ('pii', 'phishing_url')),

  detection_type     text check (
    detection_type in ('card_number', 'iban', 'national_id', 'phone', 'passport_number', 'custom_regex', 'custom_keyword')
  ),
  rule_name          text check (char_length(rule_name) <= 200),
  masked_value       text check (char_length(masked_value) <= 512),
  confidence         numeric(3,2) check (confidence >= 0 and confidence <= 1),
  risk_score         int check (risk_score >= 0 and risk_score <= 100),
  has_checksum       boolean not null default false,
  checksum_valid     boolean not null default false,

  host               text check (char_length(host) <= 253),
  match_type         text check (match_type in ('blocklist', 'typosquat')),
  blocklist_source   text check (char_length(blocklist_source) <= 64),
  matched_brand      text check (char_length(matched_brand) <= 253),

  -- Executable name of the foreground window that was read (never its title).
  foreground_process text check (char_length(foreground_process) <= 260),

  windows_session_id int check (windows_session_id >= 0),
  user_name          text check (char_length(user_name) <= 256),
  policy_id          uuid references public.policies (id) on delete set null,
  occurred_at        timestamptz not null,
  created_at         timestamptz not null default now(),

  constraint screen_text_events_finding_shape check (
    (finding_kind = 'pii'
      and detection_type is not null and masked_value is not null
      and confidence is not null and risk_score is not null
      and host is null and match_type is null and blocklist_source is null and matched_brand is null)
    or
    (finding_kind = 'phishing_url'
      and host is not null and match_type is not null
      and detection_type is null and rule_name is null and masked_value is null
      and confidence is null and risk_score is null
      and has_checksum = false and checksum_valid = false
      and ((match_type = 'blocklist' and blocklist_source is not null and matched_brand is null)
        or (match_type = 'typosquat' and matched_brand is not null and blocklist_source is null)))
  )
);

create index if not exists screen_text_events_occurred_at_idx on public.screen_text_events (occurred_at desc);
create index if not exists screen_text_events_endpoint_id_idx on public.screen_text_events (endpoint_id, occurred_at desc);

alter table public.screen_text_events enable row level security;

drop policy if exists "authenticated users can read screen_text_events" on public.screen_text_events;
create policy "authenticated users can read screen_text_events"
  on public.screen_text_events
  for select
  to authenticated
  using (public.session_meets_role_requirements());

revoke all privileges on table public.screen_text_events from anon;
revoke all privileges on table public.screen_text_events from public;

-- ---------------------------------------------------------------------
-- Conversion: clipboard_events -> incidents + alert
-- ---------------------------------------------------------------------
-- What was found, in the same words the other sources use.
create or replace function public.text_finding_description(
  p_finding_kind text, p_detection_type text, p_rule_name text, p_risk_score int,
  p_host text, p_match_type text, p_blocklist_source text, p_matched_brand text
)
returns text
language sql
immutable
as $$
  select case
    when p_finding_kind = 'phishing_url' and p_match_type = 'blocklist' then
      format('suspicious URL host "%s" (matches the %s live blocklist)', p_host, coalesce(p_blocklist_source, '(unknown)'))
    when p_finding_kind = 'phishing_url' then
      format('suspicious URL host "%s" (looks like a typosquat of "%s")', p_host, coalesce(p_matched_brand, '(unknown brand)'))
    when p_detection_type in ('custom_regex', 'custom_keyword') and p_rule_name is not null then
      format('sensitive data: custom rule "%s" (risk %s)', p_rule_name, p_risk_score)
    else
      format('sensitive data: %s (risk %s)', p_detection_type, p_risk_score)
  end;
$$;

create or replace function public.clipboard_incident_summary(
  p_event_type text, p_content_kind text, p_file_name text, p_destination_label text, p_destination_process text,
  p_finding text
)
returns text
language sql
immutable
as $$
  select case p_event_type
    when 'paste_blocked' then
      format('Paste into %s was blocked: clipboard held %s.',
        coalesce(nullif(p_destination_label, ''), p_destination_process), p_finding)
    when 'paste' then
      format('Clipboard content with %s was pasted into %s.',
        p_finding, coalesce(nullif(p_destination_label, ''), p_destination_process))
    else
      case when p_content_kind = 'files' then
        format('File "%s" copied to the clipboard contains %s.', p_file_name, p_finding)
      else
        format('Copied to the clipboard: %s.', p_finding)
      end
  end;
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
  v_summary := public.clipboard_incident_summary(
    new.event_type, new.content_kind, new.file_name, new.destination_label, new.destination_process,
    public.text_finding_description(new.finding_kind, new.detection_type, new.rule_name, new.risk_score,
      new.host, new.match_type, new.blocklist_source, new.matched_brand));

  -- A paste (blocked or not) or a flagged URL is 'warning'; a copied PII
  -- match follows pii_scan_events' rule (checksum-validated -> 'warning').
  v_severity := case
    when new.event_type in ('paste', 'paste_blocked') then 'warning'
    when new.finding_kind = 'phishing_url' then 'warning'
    when new.checksum_valid then 'warning'
    else 'info'
  end;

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

drop trigger if exists incidentize_clipboard_event_trigger on public.clipboard_events;
create trigger incidentize_clipboard_event_trigger
  after insert on public.clipboard_events
  for each row execute function public.incidentize_clipboard_event();

-- ---------------------------------------------------------------------
-- Conversion: screen_text_events -> incidents + alert
-- ---------------------------------------------------------------------
create or replace function public.screen_text_incident_summary(p_foreground_process text, p_finding text)
returns text
language sql
immutable
as $$
  select case when nullif(p_foreground_process, '') is not null then
    format('Visible on screen in %s: %s.', p_foreground_process, p_finding)
  else
    format('Visible on screen: %s.', p_finding)
  end;
$$;

create or replace function public.incidentize_screen_text_event()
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
  v_summary := public.screen_text_incident_summary(
    new.foreground_process,
    public.text_finding_description(new.finding_kind, new.detection_type, new.rule_name, new.risk_score,
      new.host, new.match_type, new.blocklist_source, new.matched_brand));

  v_severity := case
    when new.finding_kind = 'phishing_url' then 'warning'
    when new.checksum_valid then 'warning'
    else 'info'
  end;

  -- Seeing data on screen is observation, never enforcement.
  insert into public.incidents (endpoint_id, policy_id, source, summary, file_path, action_taken, created_at)
  values (new.endpoint_id, new.policy_id, 'screen_text', v_summary, null, 'logged', new.occurred_at)
  returning id into v_incident_id;

  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (v_incident_id, 'incident_created', 'New incident: ' || v_summary, v_severity, new.occurred_at);

  return new;
end;
$$;

drop trigger if exists incidentize_screen_text_event_trigger on public.screen_text_events;
create trigger incidentize_screen_text_event_trigger
  after insert on public.screen_text_events
  for each row execute function public.incidentize_screen_text_event();

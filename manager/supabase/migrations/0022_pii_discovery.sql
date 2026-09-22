-- Endpoint DLP - PII / Sensitive Data Discovery: policy type + detection
-- results, reusing the existing incidents/alerts pipeline.
--
-- Design notes:
--   * discovery_config is a jsonb column, not another text[] like
--     migration 0008's `extensions` -- pii_discovery's config has several
--     related fields (which watched locations to scan, which detectors,
--     custom regex/keyword rules), a shape a single array can't hold.
--     Same "config only meaningful for this type, forced null otherwise"
--     convention as extensions. Shape (validated server-side in
--     routes/policies.js, not fully constrained here -- a CHECK enforcing
--     nested array/string shapes is more brittle than useful, same
--     reasoning this repo already applies to other jsonb config):
--       {
--         "location_types": ["desktop","downloads","documents","network_drive","usb"],
--         "detectors": ["card_number","iban","national_id","phone","passport_number"],
--         "custom_regex_rules": [{"name": "...", "pattern": "..."}],
--         "custom_keyword_rules": [{"name": "...", "keywords": ["...","..."]}],
--         "trigger": "on_change"
--       }
--     location_types reuses FileActivityWatcher's existing locationType
--     tags (desktop/downloads/documents/network_drive/usb) rather than
--     inventing arbitrary path config -- the agent already tags every
--     file event with one of these, so this is a filter over an existing
--     dimension, not new surface. "trigger" only supports "on_change"
--     this round (continuous, event-driven off real file writes, per
--     this round's approved scope) -- the field exists so a future
--     "on_demand" trigger (a remote-command-initiated scan of existing
--     files) is a one-line ALTER-free addition later, same
--     forward-compatibility spirit as leaving 'usb'/'file_copy'/
--     'clipboard' accepted-but-unused in incidents.source (migration
--     0013).
--   * pii_scan_events mirrors browser_upload_events (migration 0010) in
--     spirit: agent-reported detection results, converted to
--     incidents+alerts by an AFTER INSERT trigger, same as every other
--     source. Unlike browser_upload's confidence tiering (only
--     medium/high convert), EVERY row here converts: PiiDiscoveryDetector
--     already suppresses low-confidence/negative-keyword-context matches
--     itself before the agent ever reports them (see
--     agent/Services/PiiDiscoveryDetector.cs), so nothing below the bar
--     ever reaches this table. Re-tiering in SQL on top of that would be
--     redundant, not an extra safety net.
--   * masked_value is the ONLY form of the sensitive text that reaches
--     this table -- the agent's detector never constructs or transmits
--     the raw matched value at all (masking happens before a
--     DetectionMatch is even built), so there is no code path that could
--     put raw PII in this database.
--   * confidence stored as numeric(3,2) (0.00-1.00) matching the
--     detector's deterministic scoring scale (checksum-backed: 0.95;
--     shape-only built-in: 0.65; custom_regex: 0.60; custom_keyword:
--     0.50 -- see PiiDiscoveryDetector.BuildMatch).
--   * incidents.source and incidents.action_taken (migration 0013) are
--     widened to accept 'pii_discovery' / detection already implies
--     'logged' (this feature never blocks anything, matching the root
--     README's "detection/logging only" pattern used by every other
--     detection-only channel).
--   * RLS/publication conventions unchanged from every other source
--     table in this schema: authenticated + role/MFA-aware read
--     (session_meets_role_requirements(), migration 0005), no
--     insert/update/delete policies for anon/authenticated (only the
--     agent's token-authenticated report call, via the service-role
--     client, writes pii_scan_events; only the trigger function and the
--     Express service-role client write incidents/alerts).
--   * No backfill: this is new data going forward only, unlike migration
--     0013's incidents/alerts introduction which had pre-existing
--     print_events/browser_upload_events rows to convert. There is no
--     pre-existing pii_scan_events data to backfill.

-- ---------------------------------------------------------------------
-- policies: pii_discovery type + discovery_config
-- ---------------------------------------------------------------------
alter table public.policies
  drop constraint if exists policies_type_check;

-- Includes 'detect_phishing_url' -- not this feature's type, but
-- feature/phishing-url-detection's own migration (0021, not yet merged to
-- main as of this branch) already added it live to this shared dev
-- Supabase project via this exact same drop/add-constraint pattern. Since
-- that pattern rewrites the full allowed-value list rather than adding to
-- it, omitting a sibling branch's already-live value here would silently
-- revoke it the moment this migration runs -- caught live: re-running
-- this migration against a project where 0021 already ran surfaced
-- incidents_source_check violating existing 'phishing_url' rows (see
-- below), which is the same class of bug, just on the sibling constraint.
alter table public.policies
  add constraint policies_type_check check (type in ('block_usb_storage', 'block_file_copy', 'block_printing', 'detect_phishing_url', 'pii_discovery'));

alter table public.policies
  add column if not exists discovery_config jsonb;

alter table public.policies
  drop constraint if exists policies_discovery_config_required_for_pii_discovery;

alter table public.policies
  add constraint policies_discovery_config_required_for_pii_discovery check (
    type <> 'pii_discovery' or (discovery_config is not null and jsonb_typeof(discovery_config) = 'object')
  );

-- ---------------------------------------------------------------------
-- pii_scan_events
-- ---------------------------------------------------------------------
create table if not exists public.pii_scan_events (
  id              uuid primary key default gen_random_uuid(),
  endpoint_id     uuid not null references public.endpoints (id) on delete cascade,
  detection_type  text not null check (
    detection_type in ('card_number', 'iban', 'national_id', 'phone', 'passport_number', 'custom_regex', 'custom_keyword')
  ),
  -- Set only for custom_regex/custom_keyword matches -- which admin-
  -- defined rule fired, so the console can show "Custom rule: X" rather
  -- than a bare generic type.
  rule_name       text,
  masked_value    text not null,
  confidence      numeric(3,2) not null check (confidence >= 0 and confidence <= 1),
  risk_score      int not null check (risk_score >= 0 and risk_score <= 100),
  has_checksum    boolean not null default false,
  checksum_valid  boolean not null default false,
  file_path       text not null,
  file_name       text not null,
  extension       text,
  -- Matches FileActivityWatcher's existing locationType tags -- see
  -- discovery_config.location_types above.
  location_type   text not null check (
    location_type in ('desktop', 'downloads', 'documents', 'network_drive', 'usb')
  ),
  policy_id       uuid references public.policies (id) on delete set null,
  occurred_at     timestamptz not null default now(),
  created_at      timestamptz not null default now()
);

create index if not exists pii_scan_events_occurred_at_idx on public.pii_scan_events (occurred_at desc);
create index if not exists pii_scan_events_endpoint_id_idx on public.pii_scan_events (endpoint_id, occurred_at desc);
create index if not exists pii_scan_events_detection_type_idx on public.pii_scan_events (detection_type);

alter table public.pii_scan_events enable row level security;

drop policy if exists "authenticated users can read pii_scan_events" on public.pii_scan_events;

create policy "authenticated users can read pii_scan_events"
  on public.pii_scan_events
  for select
  to authenticated
  using (public.session_meets_role_requirements());

-- No insert/update/delete policies for anon/authenticated: only the
-- agent's token-authenticated report call, via the Express service-role
-- client, writes this table.

-- ---------------------------------------------------------------------
-- incidents: widen source/action_taken for pii_discovery
-- ---------------------------------------------------------------------
alter table public.incidents
  drop constraint if exists incidents_source_check;

-- Includes 'phishing_url' for the same reason policies_type_check above
-- now includes 'detect_phishing_url' -- see that comment. This is the
-- constraint whose omission actually broke live: this project already has
-- real incidents rows with source = 'phishing_url' from 0021, and this
-- statement's original (pre-fix) value list didn't carry them forward.
alter table public.incidents
  add constraint incidents_source_check
  check (source in ('usb', 'file_copy', 'clipboard', 'printing', 'browser_upload', 'phishing_url', 'pii_discovery'));

-- action_taken already accepts 'logged' (migration 0013) -- pii_discovery
-- incidents always use it, same as browser_upload; no widening needed.

-- ---------------------------------------------------------------------
-- Conversion: pii_scan_events -> incidents + alert
-- ---------------------------------------------------------------------
create or replace function public.pii_scan_incident_summary(
  p_detection_type text, p_rule_name text, p_file_name text, p_risk_score int
)
returns text
language sql
immutable
as $$
  select case
    when p_detection_type in ('custom_regex', 'custom_keyword') and p_rule_name is not null then
      format(
        'Sensitive data detected in "%s": custom rule "%s" (risk %s).',
        coalesce(nullif(p_file_name, ''), '(unknown file)'),
        p_rule_name,
        p_risk_score
      )
    else
      format(
        'Sensitive data detected in "%s": %s (risk %s).',
        coalesce(nullif(p_file_name, ''), '(unknown file)'),
        p_detection_type,
        p_risk_score
      )
  end;
$$;

create or replace function public.incidentize_pii_scan_event()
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
  v_summary := public.pii_scan_incident_summary(new.detection_type, new.rule_name, new.file_name, new.risk_score);

  -- Same severity banding as the rest of the alert center: a
  -- checksum-validated match (card/IBAN/etc.) is materially stronger
  -- evidence than a shape-only or custom-rule match, so it's surfaced as
  -- 'warning' rather than 'info' -- mirrors print_events' outcome-based
  -- severity split (migration 0013), not a new convention.
  v_severity := case when new.checksum_valid then 'warning' else 'info' end;

  insert into public.incidents (endpoint_id, policy_id, source, summary, file_path, action_taken, created_at)
  values (new.endpoint_id, new.policy_id, 'pii_discovery', v_summary, new.file_path, 'logged', new.occurred_at)
  returning id into v_incident_id;

  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (
    v_incident_id,
    'incident_created',
    'New incident: ' || v_summary,
    v_severity,
    new.occurred_at
  );

  return new;
end;
$$;

drop trigger if exists incidentize_pii_scan_event_trigger on public.pii_scan_events;

create trigger incidentize_pii_scan_event_trigger
  after insert on public.pii_scan_events
  for each row execute function public.incidentize_pii_scan_event();
-- ============================================================================
-- 0033: sensitive file classification, and on-demand scan results
-- ============================================================================
--
-- file_classifications: one row per completed PII discovery scan of a file
-- (agent/Services/FileActivityWatcher.TryScanForPii), INCLUDING scans that
-- found nothing -- pii_scan_events only ever records positive matches, so
-- "scanned and clean" was not recorded anywhere before this. Append-only:
-- the history of a file's level is kept; the CURRENT level of a file is its
-- latest row (view file_classifications_latest).
--
-- The level is derived from the existing detector's own output -- no second
-- classification system:
--   restricted   -- a checksum-validated finding (risk_score >= 90: a
--                   Luhn-valid card number, mod-97-valid IBAN) or bulk
--                   (PiiDiscoveryDetector.BulkInstanceThreshold or more
--                   instances of one detector/rule in the file)
--   confidential -- any other finding
--   internal / public -- no finding: the pii_discovery policy's
--                   discovery_config.unmatched_classification (default
--                   'internal'). "No PII found" is not proof of public, so
--                   public is only ever an admin's explicit choice.
-- Enforced below: a confidential/restricted row has findings, a public/
-- internal row has none.
--
-- Files are only classified when the existing pipeline scans them -- the
-- active pii_discovery policy's locations, the scanned extensions, the
-- existing size caps. A file that was never scanned has no classification
-- (shown as "not scanned"), never a guessed one.
--
-- scan_trigger ('on_change' | 'on_demand') on both tables: whether the scan
-- came from a file change or an admin's force_scan command (the agent's
-- OnDemandFileScanner). Nullable on pii_scan_events: older agents omit it.
--
-- Additive and idempotent; nothing existing changes.

create table if not exists public.file_classifications (
  id              uuid primary key default gen_random_uuid(),
  endpoint_id     uuid not null references public.endpoints (id) on delete cascade,
  file_path       text not null,
  file_name       text not null,
  extension       text,
  location_type   text not null check (location_type in ('desktop', 'downloads', 'documents', 'network_drive', 'usb')),
  classification  text not null check (classification in ('public', 'internal', 'confidential', 'restricted')),
  finding_count   integer not null check (finding_count >= 0),
  max_risk_score  integer check (max_risk_score between 0 and 100),
  bulk            boolean not null default false,
  policy_id       uuid references public.policies (id) on delete set null,
  scan_trigger    text not null check (scan_trigger in ('on_change', 'on_demand')),
  content_source  text check (content_source is null or content_source in ('text', 'docx', 'xlsx', 'pdf')),
  classified_at   timestamptz not null,
  received_at     timestamptz not null default now(),
  constraint file_classifications_level_matches_findings check (
    (classification in ('confidential', 'restricted')) = (finding_count > 0)
  ),
  constraint file_classifications_risk_only_with_findings check (
    (max_risk_score is null) = (finding_count = 0)
  ),
  constraint file_classifications_bulk_only_with_findings check (not bulk or finding_count > 0)
);

create index if not exists file_classifications_path_idx
  on public.file_classifications (endpoint_id, file_path, classified_at desc);
create index if not exists file_classifications_classified_at_idx
  on public.file_classifications (classified_at desc);

alter table public.file_classifications enable row level security;

drop policy if exists "authenticated users can read file_classifications" on public.file_classifications;
create policy "authenticated users can read file_classifications"
  on public.file_classifications
  for select
  to authenticated
  using (public.session_meets_role_requirements());

revoke all privileges on table public.file_classifications from anon;
revoke all privileges on table public.file_classifications from public;

-- Each file's current level: its latest scan (ties by received order).
-- security_invoker so the table's RLS applies to whoever reads the view.
create or replace view public.file_classifications_latest
  with (security_invoker = true)
as
  select distinct on (endpoint_id, file_path) *
  from public.file_classifications
  order by endpoint_id, file_path, classified_at desc, received_at desc;

revoke all privileges on table public.file_classifications_latest from anon;
revoke all privileges on table public.file_classifications_latest from public;

alter table public.pii_scan_events
  add column if not exists scan_trigger text;

alter table public.pii_scan_events drop constraint if exists pii_scan_events_scan_trigger_check;
alter table public.pii_scan_events add constraint pii_scan_events_scan_trigger_check
  check (scan_trigger is null or scan_trigger in ('on_change', 'on_demand'));

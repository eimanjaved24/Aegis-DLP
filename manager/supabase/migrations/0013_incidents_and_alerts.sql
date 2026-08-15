-- Endpoint DLP - Milestone: incident management + alert center (aggregation
-- and UX only -- no new enforcement, see root README's "Incident management
-- and alert center" section).
--
-- Design notes:
--   * incidents is the unified violation record. Only actual violations get
--     incidentized, never pure monitoring/logging events (see the
--     conversion triggers below and the milestone brief's "qualifying"
--     definition). v1 conversion sources and criteria, per the milestone
--     brief as clarified:
--       - printing  -> print_events with outcome in ('blocked','attempted')
--         (migration 0012). 'attempted' qualifies too: it means detection
--         fired but SetJob(PAUSE)/SetJob(DELETE) failed at least partially,
--         so the job may have printed -- arguably the bigger violation.
--       - browser_upload -> browser_upload_events with confidence in
--         ('medium','high') (migration 0010). Heuristic detection, so any
--         detection above the low tier qualifies; 'high' is schema-accepted
--         but not yet produced by the agent (see migration 0010's notes).
--       - usb / file_copy / clipboard are valid source values but produce
--         NOTHING in v1: USB storage enforcement is a registry toggle with
--         no event stream, block_file_copy deletions are agent-local logs
--         only (never reported to the manager), and the clipboard module is
--         not part of this branch. Wiring those sources in is a future
--         milestone (see root README) -- the check constraint already
--         accepts them so no schema migration will be needed then.
--   * action_taken mirrors the event's enforcement outcome: print events
--     map to 'blocked' (both 'blocked' and 'attempted' -- enforcement was
--     attempted either way; the summary text distinguishes the two),
--     browser_upload detections map to 'logged' (detection only, never
--     blocks -- see README "8. Browser upload detection"). 'allowed' is
--     accepted by the constraint but unused in v1 (reserved for a future
--     allow-but-log policy type).
--   * status is a plain text check constraint, same spirit as every other
--     enumerated column in this schema (file_events.event_type, policies.
--     type, etc.) -- widening it later is a one-line ALTER.
--   * policy_id is nullable and unused by the v1 conversion triggers: the
--     agent's event rows don't carry which policy (if any) was in effect at
--     the moment of the violation, and resolving that retroactively would
--     require historical policy state that doesn't exist. Reserved for a
--     future milestone where events report the effective policy id.
--   * incidents.created_at is set to the source event's occurred_at (not
--     now()) so the incident list sorts by when the violation actually
--     happened, and so the backfill below can be deduped. updated_at
--     defaults to now() and is bumped by PATCH /api/incidents/:id.
--   * resolved_by/resolution_note are set by the admin updating the
--     incident (see manager/server/src/routes/incidents.js): resolved_by
--     is stamped with the acting user's profile id when status moves to a
--     terminal value ('resolved'/'false_positive') and cleared when it
--     moves back to 'open'/'investigating'. resolution_note is free text.
--   * Conversion happens in Postgres AFTER INSERT triggers, not in Express:
--     the agent's event batches are inserted through the service-role
--     client, and a trigger guarantees every qualifying event becomes an
--     incident + alert atomically in the same transaction -- no polling
--     job, no missed events when the manager is restarting, no separate
--     "did we already convert this" bookkeeping. This matches the repo's
--     existing use of DB-side logic where atomicity across rows matters
--     (register_agent, migration 0004), even though the heavier policy
--     resolution logic deliberately lives in Node (policyResolver.js).
--   * The conversion functions are `security definer` (like
--     handle_new_user/current_user_role, migration 0005) so the trigger
--     insert into incidents/alerts isn't blocked by those tables' RLS --
--     only the trigger path can write them (plus the service-role client),
--     which is exactly the access model the RLS policies below describe.
--   * RLS: read for any authenticated role meeting session_meets_role_
--     requirements() (migration 0005 -- all roles, MFA-mandate enforced
--     for admin/super_admin), matching "read_only+ read" from the brief.
--     There are deliberately NO insert/update/delete policies for
--     anon/authenticated: incident status changes go through PATCH
--     /api/incidents/:id and alert acks through POST /api/alerts/:id/ack,
--     both Express service-role writes gated admin+ by requireRole -- the
--     "admin+ write" half of the brief, enforced at the API layer exactly
--     like every other write in this repo.
--   * alerts is published to supabase_realtime so the Alert Center bell
--     and Dashboard "Recent alerts" panel update live (unlike file_events
--     /browser_upload_events, which are deliberately plain fetches -- alert
--     volume is low and the whole point is a live feed). incidents is NOT
--     published: the Incidents page is a paginated admin fetch, refreshed
--     on demand (same reasoning as file_events).
--   * No retention/pruning of incidents or alerts as of this milestone --
--     same "revisit before real production use" caveat as the high-volume
--     event tables.
--
-- The backfill at the bottom converts qualifying events that predate this
-- migration so the feature is immediately demonstrable. It is dedupe-safe
-- (skips any event that already has a matching incident) using
-- (endpoint_id, source, created_at) as the match key -- the triggers set
-- incidents.created_at = the event's occurred_at, so an event and its
-- incident share that timestamp. occurred_at carries microsecond
-- precision from the agent, so collisions are effectively impossible.

-- ---------------------------------------------------------------------
-- incidents
-- ---------------------------------------------------------------------
create table if not exists public.incidents (
  id              uuid primary key default gen_random_uuid(),
  endpoint_id     uuid not null references public.endpoints (id) on delete cascade,
  policy_id       uuid references public.policies (id) on delete set null,
  source          text not null check (source in ('usb', 'file_copy', 'clipboard', 'printing', 'browser_upload')),
  summary         text not null,
  file_path       text,
  action_taken    text not null check (action_taken in ('blocked', 'logged', 'allowed')),
  status          text not null default 'open' check (status in ('open', 'investigating', 'resolved', 'false_positive')),
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now(),
  resolved_by     uuid references public.profiles (id) on delete set null,
  resolution_note text
);

-- Descending on created_at since the Incidents page always sorts
-- newest-first; status/source/endpoint_id independently since the admin
-- query route filters on each (see routes/incidents.js), same rationale
-- as file_events' index set.
create index if not exists incidents_created_at_idx on public.incidents (created_at desc);
create index if not exists incidents_status_idx on public.incidents (status);
create index if not exists incidents_source_idx on public.incidents (source);
create index if not exists incidents_endpoint_id_idx on public.incidents (endpoint_id, created_at desc);
create index if not exists incidents_policy_id_idx on public.incidents (policy_id);

alter table public.incidents enable row level security;

drop policy if exists "authenticated users can read incidents" on public.incidents;

create policy "authenticated users can read incidents"
  on public.incidents
  for select
  to authenticated
  using (public.session_meets_role_requirements());

-- No insert/update/delete policies for anon/authenticated: incidents are
-- only ever written by the conversion triggers below or by the Express
-- service-role client (PATCH /api/incidents/:id, admin+ gated).

-- ---------------------------------------------------------------------
-- alerts
-- ---------------------------------------------------------------------
create table if not exists public.alerts (
  id              uuid primary key default gen_random_uuid(),
  -- Nullable: not every alert is tied to an incident (e.g. "agent
  -- offline", "policy changed"). ON DELETE SET NULL so resolving/deleting
  -- an incident never takes its alerts down with it.
  incident_id     uuid references public.incidents (id) on delete set null,
  type            text not null check (type in ('incident_created', 'agent_offline', 'policy_changed')),
  message         text not null,
  severity        text not null check (severity in ('info', 'warning', 'critical')),
  created_at      timestamptz not null default now(),
  acknowledged_at timestamptz,
  acknowledged_by uuid references public.profiles (id) on delete set null
);

create index if not exists alerts_created_at_idx on public.alerts (created_at desc);
create index if not exists alerts_incident_id_idx on public.alerts (incident_id);

alter table public.alerts enable row level security;

drop policy if exists "authenticated users can read alerts" on public.alerts;

create policy "authenticated users can read alerts"
  on public.alerts
  for select
  to authenticated
  using (public.session_meets_role_requirements());

-- No insert/update/delete policies for anon/authenticated: alerts are only
-- ever written by the conversion triggers, the Express service-role
-- client (offline sweeper, policy routes, POST /api/alerts/:id/ack).

alter publication supabase_realtime add table public.alerts;

-- ---------------------------------------------------------------------
-- Conversion: summary builders (shared by triggers and backfill so live
-- and historical rows read identically).
-- ---------------------------------------------------------------------
create or replace function public.print_incident_summary(p_outcome text, p_document text, p_printer text)
returns text
language sql
immutable
as $$
  select case p_outcome
    when 'attempted' then
      format(
        'Print job "%s" on "%s" was detected but blocking may have failed -- the job may have printed.',
        coalesce(nullif(p_document, ''), '(unknown document)'),
        p_printer
      )
    else
      format(
        'Print job "%s" on "%s" was blocked.',
        coalesce(nullif(p_document, ''), '(unknown document)'),
        p_printer
      )
  end;
$$;

create or replace function public.browser_upload_incident_summary(p_file text, p_confidence text, p_domain text)
returns text
language sql
immutable
as $$
  select case
    when p_domain is not null then
      format(
        'Browser upload detected: "%s" (confidence %s, corroborated by %s).',
        coalesce(nullif(p_file, ''), '(unknown file)'),
        p_confidence,
        p_domain
      )
    else
      format(
        'Browser upload detected: "%s" (confidence %s).',
        coalesce(nullif(p_file, ''), '(unknown file)'),
        p_confidence
      )
  end;
$$;

-- ---------------------------------------------------------------------
-- Conversion: print_events -> incidents + alert
-- ---------------------------------------------------------------------
create or replace function public.incidentize_print_event()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_incident_id uuid;
  v_summary     text;
begin
  -- Only actual violations -- any enforcement outcome qualifies
  -- ('blocked' and 'attempted' are the only values this table can hold,
  -- but keep the guard explicit and future-proof).
  if new.outcome not in ('blocked', 'attempted') then
    return new;
  end if;

  v_summary := public.print_incident_summary(new.outcome, new.document_name, new.printer_name);

  insert into public.incidents (endpoint_id, source, summary, file_path, action_taken, created_at)
  values (new.endpoint_id, 'printing', v_summary, null, 'blocked', new.occurred_at)
  returning id into v_incident_id;

  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (
    v_incident_id,
    'incident_created',
    'New incident: ' || v_summary,
    'warning',
    new.occurred_at
  );

  return new;
end;
$$;

drop trigger if exists incidentize_print_event_trigger on public.print_events;

create trigger incidentize_print_event_trigger
  after insert on public.print_events
  for each row execute function public.incidentize_print_event();

-- ---------------------------------------------------------------------
-- Conversion: browser_upload_events -> incidents + alert
-- ---------------------------------------------------------------------
create or replace function public.incidentize_browser_upload_event()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_incident_id uuid;
  v_summary     text;
begin
  -- Heuristic source: any detection at or above the 'medium' confidence
  -- tier qualifies (see migration 0010 -- 'medium' is the only tier the
  -- agent currently produces; 'high' is schema-accepted for the future
  -- corroboration signal). 'low' is below the bar and stays a plain log.
  if new.confidence not in ('medium', 'high') then
    return new;
  end if;

  v_summary := public.browser_upload_incident_summary(
    new.selected_file_name,
    new.confidence,
    new.corroborating_domain
  );

  insert into public.incidents (endpoint_id, source, summary, file_path, action_taken, created_at)
  values (new.endpoint_id, 'browser_upload', v_summary, new.selected_file_path, 'logged', new.occurred_at)
  returning id into v_incident_id;

  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (
    v_incident_id,
    'incident_created',
    'New incident: ' || v_summary,
    'info',
    new.occurred_at
  );

  return new;
end;
$$;

drop trigger if exists incidentize_browser_upload_trigger on public.browser_upload_events;

create trigger incidentize_browser_upload_trigger
  after insert on public.browser_upload_events
  for each row execute function public.incidentize_browser_upload_event();

-- ---------------------------------------------------------------------
-- Backfill: convert qualifying events that predate this migration. Runs
-- once per migration apply; safe to re-run thanks to the dedupe below.
-- ---------------------------------------------------------------------
insert into public.incidents (endpoint_id, source, summary, file_path, action_taken, created_at)
select
  pe.endpoint_id,
  'printing',
  public.print_incident_summary(pe.outcome, pe.document_name, pe.printer_name),
  null,
  'blocked',
  pe.occurred_at
from public.print_events pe
where pe.outcome in ('blocked', 'attempted')
  and not exists (
    select 1
    from public.incidents i
    where i.endpoint_id = pe.endpoint_id
      and i.source = 'printing'
      and i.created_at = pe.occurred_at
  );

insert into public.incidents (endpoint_id, source, summary, file_path, action_taken, created_at)
select
  bue.endpoint_id,
  'browser_upload',
  public.browser_upload_incident_summary(bue.selected_file_name, bue.confidence, bue.corroborating_domain),
  bue.selected_file_path,
  'logged',
  bue.occurred_at
from public.browser_upload_events bue
where bue.confidence in ('medium', 'high')
  and not exists (
    select 1
    from public.incidents i
    where i.endpoint_id = bue.endpoint_id
      and i.source = 'browser_upload'
      and i.created_at = bue.occurred_at
  );

-- Endpoint DLP - URL phishing detection (URL-only scope; email phishing is
-- explicitly deferred -- see the root README's phishing-detection section).
--
-- Why this is 0025 and not 0021:
--   * feature/phishing-url-detection shipped this schema as
--     0021_phishing_url_detection.sql. By the time it was integrated, main's
--     history already ran 0022 (pii_discovery), 0023 and 0024. A file
--     numbered 0021 would then be applied OUT OF ORDER on every database
--     already at 0024 (forced `supabase db push --include-all`, or running it
--     by hand in the SQL Editor), and 0021 rewrites incidents_source_check
--     and policies_type_check WITHOUT 'pii_discovery'. That either fails
--     outright ("incidents_source_check ... is violated by some row") where
--     PII incidents exist, or silently revokes pii_discovery where none exist
--     yet. Both outcomes were reproduced on PostgreSQL 16 during integration.
--     A later follow-up cannot prevent that, because the damage happens
--     inside 0021 itself -- so 0021 is intentionally NOT part of main's
--     history, and this migration takes its place, in order, after 0024.
--   * The schema objects below are the branch's 0021 content unchanged. The
--     only differences are this header and the two constraint value lists,
--     which are the full lists (including 'pii_discovery'), same values as
--     0024.
--
-- Shared dev database (the one place the old 0021 ever ran):
--   * It may already contain phishing_url_events, its indexes, RLS policy,
--     functions and trigger from the old 0021. Every statement here is
--     convergent -- create ... if not exists, create or replace, drop-if-
--     exists-then-create, idempotent REVOKEs, drop-then-add constraints -- so
--     applying 0025 there leaves exactly the same final schema as on a
--     database that never saw 0021, without touching existing rows.
--   * Supabase CLI users on that project will see version 0021 recorded
--     remotely with no matching local file; mark it once with
--     `supabase migration repair --status reverted 0021` before `db push`.
--     SQL-Editor users need nothing extra.
--
-- Future migrations that rewrite either constraint must restate every value
-- listed here, or they will revoke one again (see 0024's header).
--
-- Original design notes (from 0021):
--   * phishing_url_events is a new raw event table, same shape/spirit as
--     print_events (0012) / browser_upload_events (0009): the agent
--     reports what PhishingUrlDetector observed, this table stores it,
--     and a trigger converts qualifying rows into incidents/alerts. This
--     is NOT a resurrection of the old (pre-Round-2) `detections` table
--     that an earlier, unmerged branch (split/phishing-detection) used --
--     that table belonged to a different, superseded PII/OCR design and
--     is not part of current main at all. Findings here go straight into
--     the real incidents/alerts schema from migration 0013.
--   * Unlike browser_upload_events (which logs every file-dialog
--     detection regardless of confidence, and the trigger below filters
--     by tier), every row in phishing_url_events already represents a
--     positive match -- PhishingUrlDetector only ever enqueues a row once
--     PhishingBlocklistFeed or TyposquatHeuristic has already flagged the
--     host (see agent/Services/PhishingUrlDetector.cs). So the conversion
--     trigger below is unconditional: every insert here becomes an
--     incident, there is no "below the bar, just log it" tier for this
--     source.
--   * match_type is a plain text check constraint (not a Postgres enum),
--     same reasoning as every other enumerated column in this schema.
--   * action_taken on the resulting incident is 'logged', never 'blocked'
--     -- this milestone is detection/logging only and never blocks
--     navigation, matching browser_upload's own action_taken choice.
--   * incidents.source needs a new allowed value, 'phishing_url' -- 0013's
--     original list didn't anticipate this source, so its check
--     constraint (default-named incidents_source_check, since it was
--     declared inline rather than with an explicit constraint name) is
--     dropped and re-added with the new value included, same "one-line
--     ALTER" extensibility 0013's own comments call out.
--   * policies.type ALSO needs widening -- easy to miss, since it's a
--     separate check constraint from incidents.source on a completely
--     different table (migration 0006, explicitly named
--     policies_type_check as of 0008/0009), but a policy with
--     type = 'detect_phishing_url' would be rejected at the database
--     level without this, regardless of what manager/server/src/routes/
--     policies.js's own VALID_TYPES set allows at the application layer.
--     Same drop-and-re-add pattern 0008/0009 already established.
--   * RLS/privileges follow 0013/0014/0020's exact established pattern:
--     authenticated + session_meets_role_requirements() read access, no
--     anon/authenticated write policies (service-role client + the
--     trigger are the only writers), and an explicit REVOKE of the
--     Supabase-default anon/public grant -- see 0020's header for why
--     that revoke is not optional.
--   * No realtime publication and no backfill: phishing_url_events has no
--     pre-existing rows (this table and the incident source value are
--     introduced in the same migration), and it follows browser_upload_
--     events' choice of a plain paginated fetch over a live feed (same
--     reasoning: this is a per-endpoint investigation view, not a
--     "watch it happen live" one).

-- ---------------------------------------------------------------------
-- phishing_url_events
-- ---------------------------------------------------------------------
create table if not exists public.phishing_url_events (
  id                   uuid primary key default gen_random_uuid(),
  endpoint_id          uuid not null references public.endpoints (id) on delete cascade,
  url                  text not null,
  host                 text not null,
  browser_process_name text not null,
  browser_process_id   integer not null,
  match_type           text not null check (match_type in ('blocklist', 'typosquat')),
  -- Populated only when match_type = 'blocklist' (currently always
  -- 'urlhaus' -- see PhishingBlocklistFeed.SourceName); null for
  -- 'typosquat' rows.
  blocklist_source     text,
  -- Populated only when match_type = 'typosquat' (which known brand
  -- domain TyposquatHeuristic matched against); null for 'blocklist' rows.
  matched_brand         text,
  notes                text not null,
  occurred_at          timestamptz not null,
  check (
    (match_type = 'blocklist' and blocklist_source is not null and matched_brand is null) or
    (match_type = 'typosquat' and matched_brand is not null and blocklist_source is null)
  )
);

create index if not exists phishing_url_events_occurred_at_idx on public.phishing_url_events (occurred_at desc);
create index if not exists phishing_url_events_endpoint_id_idx on public.phishing_url_events (endpoint_id, occurred_at desc);
create index if not exists phishing_url_events_host_idx on public.phishing_url_events (host);

alter table public.phishing_url_events enable row level security;

drop policy if exists "authenticated users can read phishing_url_events" on public.phishing_url_events;

create policy "authenticated users can read phishing_url_events"
  on public.phishing_url_events
  for select
  to authenticated
  using (public.session_meets_role_requirements());

-- Same Supabase-default-grant correction as 0014/0020 -- without this,
-- anon holds SELECT on this table at the privilege level even though no
-- RLS policy targets 'anon'.
REVOKE ALL PRIVILEGES ON TABLE public.phishing_url_events FROM anon;
REVOKE ALL PRIVILEGES ON TABLE public.phishing_url_events FROM public;

-- No insert/update/delete policies for anon/authenticated: rows are only
-- ever written by the agent's own service-role-authenticated POST
-- /api/agents/phishing-url-events call.

-- ---------------------------------------------------------------------
-- incidents.source: full list (restated -- see header), incl. 'phishing_url'
-- ---------------------------------------------------------------------
alter table public.incidents drop constraint if exists incidents_source_check;
alter table public.incidents add constraint incidents_source_check
  check (source in ('usb', 'file_copy', 'clipboard', 'printing', 'browser_upload', 'phishing_url', 'pii_discovery'));

-- ---------------------------------------------------------------------
-- policies.type: full list (restated -- see header), incl. 'detect_phishing_url'
-- ---------------------------------------------------------------------
alter table public.policies drop constraint if exists policies_type_check;
alter table public.policies add constraint policies_type_check check (
  type in ('block_usb_storage', 'block_file_copy', 'block_printing', 'pii_discovery', 'detect_phishing_url')
);

-- ---------------------------------------------------------------------
-- Conversion: phishing_url_events -> incidents + alert (unconditional --
-- see header notes on why there is no confidence-tier filter here).
-- ---------------------------------------------------------------------
create or replace function public.phishing_url_incident_summary(p_host text, p_match_type text, p_matched_brand text, p_blocklist_source text)
returns text
language sql
immutable
as $$
  select case p_match_type
    when 'blocklist' then
      format('Suspicious URL detected: "%s" matches the %s live blocklist.', p_host, coalesce(p_blocklist_source, '(unknown)'))
    else
      format('Suspicious URL detected: "%s" looks like a typosquat of "%s".', p_host, coalesce(p_matched_brand, '(unknown brand)'))
  end;
$$;

create or replace function public.incidentize_phishing_url_event()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_incident_id uuid;
  v_summary     text;
begin
  v_summary := public.phishing_url_incident_summary(new.host, new.match_type, new.matched_brand, new.blocklist_source);

  insert into public.incidents (endpoint_id, source, summary, file_path, action_taken, created_at)
  values (new.endpoint_id, 'phishing_url', v_summary, null, 'logged', new.occurred_at)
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

drop trigger if exists incidentize_phishing_url_event_trigger on public.phishing_url_events;

create trigger incidentize_phishing_url_event_trigger
  after insert on public.phishing_url_events
  for each row execute function public.incidentize_phishing_url_event();

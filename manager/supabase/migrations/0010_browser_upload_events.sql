-- Endpoint DLP - Milestone 9: browser upload detection (heuristic,
-- detection-only -- see root README's "8. Browser upload detection"
-- section before treating anything here as confirmed fact).
--
-- Design notes:
--   * This is a HEURISTIC signal, not a confirmed upload. confidence
--     reflects that explicitly (see below) -- there is no "certain" tier,
--     by design.
--   * confidence is a plain text check constraint (same spirit as
--     file_events.event_type/location_type in migration 0007, and
--     policies.type in migration 0006): 'low', 'medium', 'high'. 'high' is
--     accepted by this schema but not currently produced by the agent --
--     it's reserved for a future network-corroboration signal (see root
--     README); accepting it now means that future milestone won't need a
--     schema migration just to widen the constraint.
--   * browser_process_name/browser_process_id identify which browser
--     process had the file-open dialog, not which browser tab or site --
--     Chromium centralizes networking and, more importantly here, dialog
--     ownership at the process level, so a specific tab/URL is not
--     available from this signal (see FileDialogWatcher).
--   * selected_file_path/selected_file_name/selected_file_extension are
--     best-effort and nullable together: a dialog can close with no
--     monitored-extension filename in its field (nothing recorded at all,
--     so this row wouldn't exist) or, for multi-select, the path may be
--     filename-only with no directory -- see the agent's
--     FileDialogWatcher for exactly when each shape occurs.
--   * notes is NOT NULL -- every row must explain *why* it got its
--     confidence tier (see BrowserUploadEventItem in the agent), so a
--     reviewer never has to guess.
--   * occurred_at is the agent's local clock at the moment the dialog
--     closed, not any kind of upload-completion time (this module never
--     observes whether an upload actually happened -- only that a
--     monitored-extension file was selected in a browser's file picker).
--     synced_at is separately when Express actually inserted the row, same
--     split as file_events.
--   * No DB-level uniqueness constraint, same reasoning as file_events
--     (migration 0007): the agent's local queue can, in rare
--     crash/restart-mid-flush scenarios, resend an already-flushed event;
--     duplicates here are an accepted tradeoff for "never silently drop an
--     event" and are cheap to dedupe downstream if a future milestone
--     needs to.
--   * Like file_events, RLS grants authenticated + role/MFA-aware read
--     access (session_meets_role_requirements(), migration 0005) -- writes
--     only ever happen through the Express service-role client, from
--     POST /api/agents/browser-upload-events (agent, API-token
--     authenticated).
--   * No realtime publication, same reasoning as file_events -- the
--     Browser Activity console page is a plain paginated fetch, not a
--     live-updating table.
--   * Retention: no automated pruning as of this milestone, same open
--     follow-up as file_events (see that migration's notes) -- revisit
--     together, not separately, since both are high-volume detection logs
--     with the same lifecycle.

create table if not exists public.browser_upload_events (
  id                       uuid primary key default gen_random_uuid(),
  endpoint_id              uuid not null references public.endpoints (id) on delete cascade,
  browser_process_name     text not null,
  browser_process_id       integer not null,
  selected_file_path       text,
  selected_file_name       text,
  selected_file_extension  text,
  confidence               text not null check (confidence in ('low', 'medium', 'high')),
  notes                    text not null,
  occurred_at              timestamptz not null,
  synced_at                timestamptz not null default now()
);

-- Descending on occurred_at since the console page always sorts
-- newest-first; endpoint_id/confidence separately since the admin query
-- route filters on each independently (see
-- manager/server/src/routes/browserUploadEvents.js).
create index if not exists browser_upload_events_occurred_at_idx on public.browser_upload_events (occurred_at desc);
create index if not exists browser_upload_events_endpoint_id_idx on public.browser_upload_events (endpoint_id, occurred_at desc);
create index if not exists browser_upload_events_confidence_idx on public.browser_upload_events (confidence);

alter table public.browser_upload_events enable row level security;

drop policy if exists "authenticated users can read browser_upload_events" on public.browser_upload_events;

create policy "authenticated users can read browser_upload_events"
  on public.browser_upload_events
  for select
  to authenticated
  using (public.session_meets_role_requirements());

-- No insert/update/delete policies for anon/authenticated: all writes go
-- through POST /api/agents/browser-upload-events (service role,
-- API-token-authenticated agent calls only).

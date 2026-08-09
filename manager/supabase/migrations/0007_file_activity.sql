-- Endpoint DLP - Milestone 7: file activity monitoring (detection/logging
-- only -- no blocking behavior here, see root README).
--
-- Design notes:
--   * event_type is a plain text check constraint (same spirit as
--     policies.type in migration 0006) covering the operations Windows'
--     FileSystemWatcher can actually distinguish: 'create', 'delete',
--     'rename', 'modify', 'move'. There is no 'copy' value -- a copy is
--     indistinguishable from a create at the destination (see the agent's
--     FileActivityWatcher and the root README for the full caveat), so
--     copies are recorded as 'create'. 'move' is only ever produced when
--     the agent's own before/after-directory comparison on a Renamed event
--     says the parent directory changed; a Renamed event within the same
--     directory is 'rename'. A move *between* two separately-watched
--     locations (e.g. Desktop -> Downloads) isn't a single event at all --
--     FileSystemWatcher instances are per-root, so that shows up as an
--     unpaired 'delete' on one watcher and 'create' on the other.
--   * location_type mirrors the five watch targets from the spec: 'desktop',
--     'downloads', 'documents', 'network_drive', 'usb'.
--   * file_size_bytes is nullable -- not available for delete events (the
--     file is already gone by the time the agent handles the event), and
--     best-effort even for the others (a file can vanish between the event
--     firing and the agent reading its size, e.g. a very short-lived temp
--     file).
--   * occurred_at is the agent's local clock at the moment it handled the
--     FileSystemWatcher event, not a timestamp from Windows itself (the
--     watcher API doesn't expose one) -- expect it to lag the real
--     filesystem operation by anywhere from milliseconds to (under heavy
--     event volume, or while the agent is offline and buffering) longer.
--     synced_at is separately when Express actually inserted the row, so
--     the gap between the two also reflects any offline-buffering delay
--     from the agent's local queue (see FileEventQueue).
--   * No DB-level uniqueness constraint -- the agent's local queue can, in
--     rare crash/restart-mid-flush scenarios, resend an already-flushed
--     event; duplicates here are an accepted tradeoff for "never silently
--     drop an event" (same offline-safety principle used by heartbeat/
--     policy enforcement elsewhere in this repo) and are cheap to dedupe
--     downstream (occurred_at + endpoint_id + file_path + event_type) if a
--     future milestone needs to.
--   * Like policies/login_history, RLS grants authenticated + role/MFA-aware
--     read access (session_meets_role_requirements(), migration 0005) --
--     writes only ever happen through the Express service-role client, from
--     POST /api/agents/file-events (agent, API-token authenticated).
--   * No realtime publication -- the File Activity console page is a plain
--     paginated fetch, not a live-updating table (event volume here can be
--     much higher than endpoints/policies, where realtime is used).
--   * Retention: this table has no automated pruning as of this milestone
--     (see root README "Out of scope") -- expect it to grow quickly on a
--     busy fleet. Revisit with a scheduled cleanup (e.g. pg_cron, or a
--     retention window per location_type) before running this in
--     production for real.

create table if not exists public.file_events (
  id               uuid primary key default gen_random_uuid(),
  endpoint_id      uuid not null references public.endpoints (id) on delete cascade,
  event_type       text not null check (event_type in ('create', 'delete', 'rename', 'modify', 'move')),
  file_path        text not null,
  file_name        text not null,
  extension        text,
  location_type    text not null check (location_type in ('desktop', 'downloads', 'documents', 'network_drive', 'usb')),
  file_size_bytes  bigint,
  occurred_at      timestamptz not null,
  synced_at        timestamptz not null default now()
);

-- Descending on occurred_at since the console page always sorts
-- newest-first; endpoint_id/location_type/event_type separately since the
-- admin query route filters on each independently (see
-- manager/server/src/routes/fileEvents.js).
create index if not exists file_events_occurred_at_idx on public.file_events (occurred_at desc);
create index if not exists file_events_endpoint_id_idx on public.file_events (endpoint_id, occurred_at desc);
create index if not exists file_events_location_type_idx on public.file_events (location_type);
create index if not exists file_events_event_type_idx on public.file_events (event_type);

alter table public.file_events enable row level security;

drop policy if exists "authenticated users can read file_events" on public.file_events;

create policy "authenticated users can read file_events"
  on public.file_events
  for select
  to authenticated
  using (public.session_meets_role_requirements());

-- No insert/update/delete policies for anon/authenticated: all writes go
-- through POST /api/agents/file-events (service role, API-token-
-- authenticated agent calls only).

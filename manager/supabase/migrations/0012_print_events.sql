-- Endpoint DLP - Milestone: print job detection/enforcement events, fed by
-- IPrintEnforcer/WindowsPrintEnforcer (see agent/Services/WindowsPrintEnforcer.cs).
--
-- Design notes:
--   * Not reusing file_events (migration 0007): that table's event_type
--     and location_type check constraints are file-operation-specific
--     ('create'/'delete'/'rename'/'modify'/'move', 'desktop'/'downloads'/
--     etc.), and it has no columns for printer_name, page_count, or a
--     blocked/allowed outcome -- bending it would mean loosening
--     constraints that exist to keep that table's meaning narrow. A
--     dedicated table with its own narrow shape follows the same
--     philosophy instead of complicating a shared one.
--   * outcome captures what block_file_copy's own doc comments insist on
--     saying explicitly everywhere: this is reactive pause+delete, not
--     guaranteed prevention. 'blocked' means both SetJob(PAUSE) and
--     SetJob(DELETE) succeeded; 'attempted' means detection fired but at
--     least one of those calls failed (see WindowsPrintEnforcer.
--     LogAndBlockJob) -- the job may have printed partially or fully
--     despite detection. There is no 'allowed' value in this first
--     version: the agent does not currently log an event when
--     block_printing is disabled and a job simply goes through unblocked
--     (only PolicyWorker's own log line records that policy state) --
--     revisit if a future milestone wants a full allow/block audit trail
--     rather than just what got blocked/attempted.
--   * page_count is nullable -- TotalPages in JOB_INFO_2 is not
--     universally populated by every printer driver (see the static
--     verification report), same spirit as file_events.file_size_bytes
--     being best-effort/nullable.
--   * document_name/user_name/printer_name are free text, not validated
--     against anything -- same as file_events.file_path/file_name, these
--     come straight from the spooler and are recorded as reported, not
--     interpreted.
--   * occurred_at / synced_at follow the exact same pattern as
--     file_events: occurred_at is the agent's local clock at detection
--     time, synced_at is when Express actually inserted the row -- the
--     gap between them reflects any offline-buffering delay in the
--     agent's local print-events queue.
--   * No DB-level uniqueness constraint, for the same reason as
--     file_events: the agent's local queue can resend an already-flushed
--     event on a rare crash/restart-mid-flush, and duplicates here are an
--     accepted tradeoff for "never silently drop an event."
--   * RLS/read-access and no-realtime-publication choices mirror
--     file_events exactly -- see that migration's notes for the
--     rationale, unchanged here.
--   * No automated retention/pruning as of this milestone -- same
--     "revisit before real production use" caveat as file_events.

create table if not exists public.print_events (
  id               uuid primary key default gen_random_uuid(),
  endpoint_id      uuid not null references public.endpoints (id) on delete cascade,
  outcome          text not null check (outcome in ('blocked', 'attempted')),
  document_name    text,
  printer_name     text not null,
  user_name        text,
  page_count       integer,
  occurred_at      timestamptz not null,
  synced_at        timestamptz not null default now()
);

-- Same indexing rationale as file_events: occurred_at desc for the
-- console's newest-first sort, endpoint_id/outcome for independent
-- admin-page filters.
create index if not exists print_events_occurred_at_idx on public.print_events (occurred_at desc);
create index if not exists print_events_endpoint_id_idx on public.print_events (endpoint_id, occurred_at desc);
create index if not exists print_events_outcome_idx on public.print_events (outcome);

alter table public.print_events enable row level security;

drop policy if exists "authenticated users can read print_events" on public.print_events;

create policy "authenticated users can read print_events"
  on public.print_events
  for select
  to authenticated
  using (public.session_meets_role_requirements());

-- No insert/update/delete policies for anon/authenticated: all writes go
-- through POST /api/agents/print-events (service role, API-token-
-- authenticated agent calls only), same access model as file_events.
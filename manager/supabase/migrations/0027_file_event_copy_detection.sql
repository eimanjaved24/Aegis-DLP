-- ============================================================================
-- 0027: file copy detection -- event_type 'copy' + source_path
-- ============================================================================
--
-- Windows gives no signal that a new file arrived by copy: the agent only
-- ever sees a Created notification, recorded as 'create'. What it does
-- record since 0026 is file_hash, the SHA-256 of the file's bytes. This
-- migration uses that, plus this endpoint's own file activity history, to
-- reclassify a 'create' as 'copy' when the same content was recently
-- observed at a different path that, as far as the history shows, still
-- holds it.
--
-- WHERE: here, in the database, as a BEFORE INSERT trigger -- not in the
-- agent and not in the ingestion route. file_events is already the
-- persistent record of what each endpoint observed, so no second tracking
-- store is needed (an agent-side one would forget everything on restart),
-- and the logic lives in exactly one place. The agent keeps reporting
-- 'create' + file_hash unchanged; agents never send 'copy' or source_path
-- (the ingestion route rejects both). A row-level BEFORE trigger sees rows
-- inserted earlier in the same statement, so a source and its copy
-- uploaded in one batch still correlate.
--
-- WHEN a 'create' becomes 'copy' -- all of:
--   * it has a file_hash (a file the agent couldn't hash can't be matched),
--     and that hash isn't the empty-content digest -- every zero-byte file
--     is identical, so an empty file is never treated as a copy;
--   * a row for the SAME endpoint, at a DIFFERENT file_path, carries the
--     same file_hash, with occurred_at in the COPY_WINDOW before the new
--     row's own occurred_at (its own time, not now(), so events uploaded
--     late by an agent that was offline still correlate correctly);
--   * nothing later in that window says the candidate path stopped holding
--     that content: no delete of it, no rename/move away from it (old_path),
--     and no later event at it with a different or unknown (NULL) hash.
--     This is what keeps a cross-folder move -- which Windows reports as
--     delete + create, delete first -- from being called a copy: the old
--     path's last event is its delete. (Cross-folder move correlation is a
--     separate, later step; those stay delete + create.)
-- Any hash-bearing event can supply the source (create, copy, modify,
-- rename, move) -- deliberately including an earlier copy: if B was copied
-- from A and C is then copied from B, B is the most recently observed
-- location of that content. Classification only ever changes the row
-- being inserted, so one create yields at most one event and nothing
-- cascades.
--
-- WHICH SOURCE, if several paths qualify: the most recently observed one
-- (latest occurred_at), ties broken by file_path ascending -- deterministic.
-- Exactly one source_path is recorded.
--
-- NOT a copy: modify, delete, rename and move rows are never touched; a
-- create whose only match is its own path; a create with no match.
--
-- Known limits (see README): only sources the agent itself observed with a
-- hash within the window can match (a copy of an old, untouched file is
-- still 'create'); a destination the agent couldn't hash (over its size
-- limit, or still locked when its burst settled -- the agent retries a
-- locked create's hash once then, see FileActivityWatcher.PendingModify)
-- stays 'create'; identical content created independently is
-- indistinguishable from a copy.
--
-- COST: non-create rows return immediately. A hashed create does one index
-- range scan on (endpoint_id, file_hash, occurred_at), capped at the 100
-- most recent candidates, each checked with index lookups on
-- (endpoint_id, file_path, occurred_at) and (endpoint_id, old_path,
-- occurred_at) -- never a scan of the whole table.
--
-- Additive and idempotent: existing rows stay valid (none is 'copy', all
-- have NULL source_path); re-running is a no-op.

-- 'copy' joins the allowed event types. 0007 declared this check inline,
-- so it carries Postgres's default name.
alter table public.file_events drop constraint if exists file_events_event_type_check;
alter table public.file_events add constraint file_events_event_type_check
  check (event_type in ('create', 'delete', 'rename', 'modify', 'move', 'copy'));

-- The path the copied content was most recently observed at. Set on every
-- 'copy' and on nothing else. Kept separate from old_path, which means
-- "this file's previous name" (rename/move) -- after a copy the source
-- still exists at its own path, so reusing old_path would blur the two.
alter table public.file_events
  add column if not exists source_path text;

alter table public.file_events drop constraint if exists file_events_source_path_check;
alter table public.file_events add constraint file_events_source_path_check
  check ((event_type = 'copy') = (source_path is not null));

create index if not exists file_events_hash_lookup_idx
  on public.file_events (endpoint_id, file_hash, occurred_at desc)
  where file_hash is not null;
create index if not exists file_events_path_history_idx
  on public.file_events (endpoint_id, file_path, occurred_at desc);
create index if not exists file_events_old_path_history_idx
  on public.file_events (endpoint_id, old_path, occurred_at desc)
  where old_path is not null;

create or replace function public.classify_file_event_copy()
returns trigger
language plpgsql
set search_path = public
as $$
declare
  -- Recently observed only: long enough to cover a working week and an
  -- agent that was offline for a few days, short enough that a stale
  -- source (removed in a way this endpoint never observed) ages out.
  -- Changing it means a new migration.
  copy_window constant interval := interval '7 days';
  empty_sha256 constant text := 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  v_source text;
begin
  if new.event_type <> 'create' or new.file_hash is null or new.file_hash = empty_sha256 then
    return new;
  end if;

  with candidates as (
    select c.id, c.file_path, c.occurred_at
    from public.file_events c
    where c.endpoint_id = new.endpoint_id
      and c.file_hash = new.file_hash
      and c.file_path <> new.file_path
      and c.occurred_at >= new.occurred_at - copy_window
      and c.occurred_at <= new.occurred_at
    order by c.occurred_at desc, c.file_path asc
    limit 100
  )
  select k.file_path into v_source
  from candidates k
  where not exists (   -- deleted, or a later event at it with other/unknown content
      select 1 from public.file_events l
      where l.endpoint_id = new.endpoint_id
        and l.file_path = k.file_path
        and l.id <> k.id
        and l.occurred_at >= k.occurred_at
        and l.occurred_at <= new.occurred_at
        and (l.event_type = 'delete' or l.file_hash is distinct from new.file_hash))
    and not exists (   -- renamed or moved away
      select 1 from public.file_events l
      where l.endpoint_id = new.endpoint_id
        and l.old_path = k.file_path
        and l.occurred_at >= k.occurred_at
        and l.occurred_at <= new.occurred_at)
  order by k.occurred_at desc, k.file_path asc
  limit 1;

  if v_source is not null then
    new.event_type := 'copy';
    new.source_path := v_source;
  end if;
  return new;
end;
$$;

drop trigger if exists classify_file_event_copy_trigger on public.file_events;
create trigger classify_file_event_copy_trigger
  before insert on public.file_events
  for each row execute function public.classify_file_event_copy();

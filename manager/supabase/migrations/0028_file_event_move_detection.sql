-- ============================================================================
-- 0028: cross-folder move detection -- delete + create correlated as 'move'
-- ============================================================================
--
-- Windows reports a move between folders (even sibling folders on one
-- volume) as Deleted(old) then Created(new) -- verified on Windows 10/11 --
-- so until now such a move was stored as an unpaired delete + create. This
-- migration correlates the pair on insert of the create.
--
-- ONE CLASSIFIER. There is no second trigger: this replaces the body of
-- classify_file_event_copy() (0027), which already runs BEFORE INSERT for
-- every file_events row, so a single function decides for each create
-- whether it is a move, a copy, or a plain create -- they can't disagree.
-- Its name and its trigger's name are kept from 0027 (renaming would only
-- churn the trigger); it now classifies moves too.
--
-- MOVE RULE. A 'create' of path B with file_hash H (non-null, non-empty)
-- becomes 'move' with old_path = A when, for the same endpoint:
--   * a 'delete' of a different path A has occurred_at within MOVE_WINDOW
--     (60s) before the create's own occurred_at -- inclusive at both ends:
--     create.occurred_at - 60s <= delete.occurred_at <= create.occurred_at;
--   * A's last event before that delete says A held H: it is a non-delete
--     row at A carrying file_hash = H with nothing else at A between it and
--     the delete (deletes never carry a hash -- the file is gone -- so this
--     is the only evidence of what was deleted). Unknown (NULL) last
--     content never matches: no hash, no move;
--   * nothing happened at A between the delete and the create (A wasn't
--     recreated in between);
--   * that delete isn't already the origin of another move (superseded_by
--     is NULL) -- one delete is consumed by at most one move.
-- Several qualifying deletes: the latest one (closest before the create),
-- ties broken by path ascending -- deterministic. Times are the events' own
-- occurred_at, never now(), so a pair uploaded late still correlates; the
-- delete must already be in the table (the agent queues events in the
-- order it saw them, and a batch's rows are inserted in order).
--
-- The create row becomes the one logical 'move' (file_path = B, old_path =
-- A, file_hash = H). The delete row is kept -- it is the raw evidence -- and
-- marked superseded_by = that move's id, so readers can show the move once
-- (GET /api/file-events and the file-activity reports skip superseded
-- deletes). No foreign key on superseded_by: it is set while the move row
-- is still being inserted.
--
-- MOVE BEFORE COPY. A move needs a delete within 60s; a copy needs its
-- source to still exist. If both could apply (the same content also lives
-- elsewhere), the recent delete is the better explanation, so move wins.
-- The copy rule (0027) is unchanged and runs only when no move matched; it
-- already refuses deleted sources, so a move can never be called a copy.
--
-- Not a move: modify/delete/rename/move rows (never reclassified); a create
-- with no hash; a delete older than 60s, or whose last known content was
-- different or unknown; same path; another endpoint. A move between drives
-- (Explorer: copy, then delete the original) arrives create-first and stays
-- 'copy' + 'delete' -- see README.
--
-- COST. Starts from the hash index (endpoint_id, file_hash, occurred_at):
-- at most the 100 most recent rows carrying H, each probed through the
-- (endpoint_id, file_path, occurred_at) index for a delete in the 60s
-- window. Bounded; never a scan of the table or of all history.
--
-- Additive and idempotent: existing rows get superseded_by NULL and stay
-- valid; re-running is a no-op.

alter table public.file_events
  add column if not exists superseded_by uuid;

alter table public.file_events drop constraint if exists file_events_superseded_by_check;
alter table public.file_events add constraint file_events_superseded_by_check
  check (superseded_by is null or event_type = 'delete');

create or replace function public.classify_file_event_copy()
returns trigger
language plpgsql
set search_path = public
as $$
declare
  move_window constant interval := interval '60 seconds';
  copy_window constant interval := interval '7 days';
  empty_sha256 constant text := 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  v_delete_id uuid;
  v_moved_from text;
  v_source text;
begin
  if new.event_type <> 'create' or new.file_hash is null or new.file_hash = empty_sha256 then
    return new;
  end if;

  -- MOVE: a recent delete of a path whose last known content was this file.
  with holders as (
    select h.id, h.file_path, h.occurred_at
    from public.file_events h
    where h.endpoint_id = new.endpoint_id
      and h.file_hash = new.file_hash
      and h.file_path <> new.file_path
      and h.occurred_at <= new.occurred_at
    order by h.occurred_at desc, h.file_path asc
    limit 100
  )
  select d.id, d.file_path into v_delete_id, v_moved_from
  from holders h
  join lateral (
    select x.id, x.file_path, x.occurred_at
    from public.file_events x
    where x.endpoint_id = new.endpoint_id
      and x.file_path = h.file_path
      and x.event_type = 'delete'
      and x.occurred_at >= h.occurred_at
      and x.occurred_at >= new.occurred_at - move_window
      and x.occurred_at <= new.occurred_at
      and x.superseded_by is null
    order by x.occurred_at asc
    limit 1
  ) d on true
  where not exists (   -- h is A's last event before the delete
      select 1 from public.file_events b
      where b.endpoint_id = new.endpoint_id
        and b.file_path = h.file_path
        and b.id not in (h.id, d.id)
        and b.occurred_at >= h.occurred_at
        and b.occurred_at <= d.occurred_at)
    and not exists (   -- and A wasn't recreated before this create
      select 1 from public.file_events a
      where a.endpoint_id = new.endpoint_id
        and a.file_path = h.file_path
        and a.id <> d.id
        and a.occurred_at > d.occurred_at
        and a.occurred_at <= new.occurred_at)
  order by d.occurred_at desc, d.file_path asc
  limit 1;

  if v_delete_id is not null then
    new.event_type := 'move';
    new.old_path := v_moved_from;
    update public.file_events set superseded_by = new.id where id = v_delete_id;
    return new;
  end if;

  -- COPY (0027, unchanged): same content still held at another path.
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

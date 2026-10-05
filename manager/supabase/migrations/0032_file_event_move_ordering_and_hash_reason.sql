-- ============================================================================
-- 0032: cross-folder move detection that works on real moves, and an
--       observable reason when a file event has no hash
-- ============================================================================
--
-- Why 0028's move rule (kept below, unchanged) found no moves on a live
-- endpoint (0 of 550 deletes / 620 creates). Two independent gaps, both
-- confirmed against live data:
--
--   1. ORDER. Each watched root (Desktop, Documents, Downloads, ...) has its
--      own FileSystemWatcher, so a move from one root to another raises
--      Deleted on one watcher and Created on another, and the agent handles
--      (and timestamps) them in either order -- 25 of 51 live
--      delete/create pairs arrived create-first. 0028 only classifies a
--      create as it is inserted, against deletes already in the table: a
--      create-first move stays a 'copy' (its source still looked present)
--      and the delete that follows is never reconsidered.
--
--   2. EVIDENCE. 0028 proves a move from the old path's last known content
--      (deletes carry no hash -- the file is gone). A file that was already
--      at the old path before anything was recorded about it -- the usual
--      case for moving an existing document -- has no such row, so it can
--      never be a move.
--
-- WHAT THIS ADDS
--
--   * file_created_at: the file's own creation time (NTFS), sent by the agent
--     on create events. A move within a volume keeps it; a newly written or
--     copied file gets a fresh one. That makes "same name + creation time
--     older than the delete + exactly one such delete nearby" real evidence
--     of a move without needing the old content's hash.
--
--   * classify_file_event_copy() (the BEFORE INSERT classifier for creates)
--     gains, after 0028's hash rule and before the copy rule (a recent
--     delete is a better explanation than a still-existing copy -- same
--     "move wins" reasoning as 0028):
--       NAME RULE: a delete of a path in a DIFFERENT folder with the same
--       file name (case-insensitive -- Windows paths are), on the same
--       endpoint, within REORDER_WINDOW (10s) before the create, not already
--       a move origin, the old path not re-created in between, AND the new
--       file's file_created_at at least CTIME_MARGIN (2s) before that delete.
--       Exactly one such delete must qualify -- two candidates with the same
--       name is ambiguous and is never guessed. Works with or without a
--       hash (a large or locked file can still be moved). Vetoed when the
--       old path's last known content and the new file's content are both
--       known and differ (file_event_content_conflicts).
--
--   * pair_file_event_move_on_delete(): an AFTER INSERT trigger on deletes
--     for the create-first order. When a delete of A arrives, a create or
--     copy at another path B recorded within REORDER_WINDOW before it
--     becomes the move A -> B when either
--       (a) it is a 'copy' whose source_path is A (the copy rule already
--           proved A held this content) and nothing else happened at A
--           between them -- content evidence; or
--       (b) the same NAME RULE evidence as above (same name, other folder,
--           creation time older than the delete, exactly one candidate).
--     The latest qualifying row wins for (a) (closest before the delete,
--     ties by path); (b) needs a unique candidate. The row is updated in
--     place to event_type 'move', old_path A, source_path NULL, and the
--     delete is marked superseded_by it -- exactly the shape 0028 produces
--     for the delete-first order, so readers see one move either way.
--
--     A copy followed within 10s by deletion of its source IS a move
--     (Explorer moves across volumes exactly so: copy, then delete), so
--     (a) also turns 0028's documented cross-volume limitation into a move.
--
-- WHAT IS UNCHANGED: 0028's hash rule and window (60s, delete-first), the
-- copy rule (0027), the empty-file exclusion, endpoint identity in every
-- match, one delete consumed by at most one move, superseded deletes kept as
-- raw evidence. A delete that occurred more than 10s after a create is
-- never its origin (0028's test 9b still holds).
--
-- hash_skip_reason: why a non-delete event has no file_hash, from the agent's
-- hasher (agent/Services/FileContentHasher.cs) -- so missing hashes are
-- explainable (most are files gone before they could be read). Only
-- allowed when file_hash is NULL; never on a delete (which has nothing to
-- hash by definition).
--
-- Additive and idempotent: new columns are nullable with no default;
-- existing rows and older agents are unaffected.

alter table public.file_events
  add column if not exists file_created_at timestamptz,
  add column if not exists hash_skip_reason text;

alter table public.file_events drop constraint if exists file_events_file_created_at_check;
alter table public.file_events add constraint file_events_file_created_at_check
  check (file_created_at is null or event_type <> 'delete');

alter table public.file_events drop constraint if exists file_events_hash_skip_reason_check;
alter table public.file_events add constraint file_events_hash_skip_reason_check
  check (
    hash_skip_reason is null
    or (
      file_hash is null
      and event_type <> 'delete'
      and hash_skip_reason in ('gone', 'too_large', 'locked', 'access_denied', 'changed_while_hashing', 'disabled', 'error')
    )
  );

-- Name lookups for the name rule: (endpoint, lower(file_name), occurred_at).
create index if not exists file_events_name_lookup_idx
  on public.file_events (endpoint_id, lower(file_name), occurred_at desc);

-- A path's folder, case-insensitively (Windows): 'C:\A\f.txt' -> 'c:\a'.
create or replace function public.file_event_folder(p_path text)
returns text
language sql
immutable
as $$
  select lower(regexp_replace(p_path, '[\\/][^\\/]*$', ''));
$$;

-- NAME RULE veto: the deleted path's last known content (its latest
-- non-delete event before the delete) and the new file's content are both
-- known and differ -- then it is not the same file, whatever the name. Unknown
-- on either side is no veto (that is what the name rule is for).
create or replace function public.file_event_content_conflicts(
  p_endpoint uuid, p_old_path text, p_deleted_at timestamptz, p_new_hash text)
returns boolean
language sql
stable
set search_path = public
as $$
  select coalesce((
    select l.file_hash is not null and p_new_hash is not null and l.file_hash <> p_new_hash
    from public.file_events l
    where l.endpoint_id = p_endpoint
      and l.file_path = p_old_path
      and l.event_type <> 'delete'
      and l.occurred_at <= p_deleted_at
    order by l.occurred_at desc
    limit 1
  ), false);
$$;

create or replace function public.classify_file_event_copy()
returns trigger
language plpgsql
set search_path = public
as $$
declare
  move_window constant interval := interval '60 seconds';
  reorder_window constant interval := interval '10 seconds';
  ctime_margin constant interval := interval '2 seconds';
  copy_window constant interval := interval '7 days';
  empty_sha256 constant text := 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  v_hashable boolean;
  v_delete_id uuid;
  v_moved_from text;
  v_source text;
  v_candidates int;
begin
  if new.event_type <> 'create' then
    return new;
  end if;
  v_hashable := new.file_hash is not null and new.file_hash <> empty_sha256;

  -- MOVE (0028, unchanged): a recent delete of a path whose last known
  -- content was this file.
  if v_hashable then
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
  end if;

  -- MOVE, NAME RULE (0032): same name in another folder, deleted just
  -- before, and this file's creation time predates that delete -- it
  -- existed before, so it was moved here, not written or copied. Exactly one
  -- candidate, or no guess.
  if new.file_created_at is not null then
    select count(*), min(d.id::text)::uuid, min(d.file_path)
      into v_candidates, v_delete_id, v_moved_from
    from public.file_events d
    where d.endpoint_id = new.endpoint_id
      and d.event_type = 'delete'
      and d.superseded_by is null
      and lower(d.file_name) = lower(new.file_name)
      and public.file_event_folder(d.file_path) <> public.file_event_folder(new.file_path)
      and d.occurred_at >= new.occurred_at - reorder_window
      and d.occurred_at <= new.occurred_at
      and new.file_created_at <= d.occurred_at - ctime_margin
      and not public.file_event_content_conflicts(new.endpoint_id, d.file_path, d.occurred_at, new.file_hash)
      and not exists (   -- the old path wasn't re-created in between
        select 1 from public.file_events a
        where a.endpoint_id = new.endpoint_id
          and a.file_path = d.file_path
          and a.id <> d.id
          and a.occurred_at > d.occurred_at
          and a.occurred_at <= new.occurred_at);

    if v_candidates = 1 then
      new.event_type := 'move';
      new.old_path := v_moved_from;
      update public.file_events set superseded_by = new.id where id = v_delete_id;
      return new;
    end if;
    v_delete_id := null;
    v_moved_from := null;
  end if;

  if not v_hashable then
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

-- Create-first order: a delete arriving after the create/copy it explains.
create or replace function public.pair_file_event_move_on_delete()
returns trigger
language plpgsql
set search_path = public
as $$
declare
  reorder_window constant interval := interval '10 seconds';
  ctime_margin constant interval := interval '2 seconds';
  v_target uuid;
  v_candidates int;
begin
  if new.event_type <> 'delete' then
    return null;
  end if;
  -- NEW is the row as inserted; in a batch (one multi-row INSERT) a create
  -- later in the same statement may already have consumed this delete
  -- through the BEFORE INSERT rules. Check the stored row, not NEW.
  if exists (select 1 from public.file_events s where s.id = new.id and s.superseded_by is not null) then
    return null;
  end if;

  -- (a) Content evidence: a copy whose source is the deleted path, with
  -- nothing else at that path between the copy and the delete.
  select r.id into v_target
  from public.file_events r
  where r.endpoint_id = new.endpoint_id
    and r.event_type = 'copy'
    and r.source_path = new.file_path
    and r.file_path <> new.file_path
    and r.occurred_at >= new.occurred_at - reorder_window
    and r.occurred_at <= new.occurred_at
    and not exists (
      select 1 from public.file_events b
      where b.endpoint_id = new.endpoint_id
        and b.file_path = new.file_path
        and b.id <> new.id
        and b.occurred_at > r.occurred_at
        and b.occurred_at <= new.occurred_at)
  order by r.occurred_at desc, r.file_path asc
  limit 1;

  -- (b) Name evidence: exactly one create/copy of the same name in another
  -- folder whose creation time predates this delete.
  if v_target is null then
    select count(*), min(r.id::text)::uuid into v_candidates, v_target
    from public.file_events r
    where r.endpoint_id = new.endpoint_id
      and r.event_type in ('create', 'copy')
      and lower(r.file_name) = lower(new.file_name)
      and public.file_event_folder(r.file_path) <> public.file_event_folder(new.file_path)
      and r.occurred_at >= new.occurred_at - reorder_window
      and r.occurred_at <= new.occurred_at
      and r.file_created_at is not null
      and r.file_created_at <= new.occurred_at - ctime_margin
      and not public.file_event_content_conflicts(new.endpoint_id, new.file_path, new.occurred_at, r.file_hash);
    if v_candidates <> 1 then
      v_target := null;
    end if;
  end if;

  if v_target is not null then
    update public.file_events
      set event_type = 'move', old_path = new.file_path, source_path = null
      where id = v_target;
    update public.file_events set superseded_by = v_target where id = new.id;
  end if;
  return null;
end;
$$;

drop trigger if exists pair_file_event_move_on_delete_trigger on public.file_events;
create trigger pair_file_event_move_on_delete_trigger
  after insert on public.file_events
  for each row
  when (new.event_type = 'delete')
  execute function public.pair_file_event_move_on_delete();

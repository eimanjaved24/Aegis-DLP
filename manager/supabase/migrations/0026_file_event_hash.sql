-- ============================================================================
-- 0026: file_events.file_hash -- SHA-256 of the file's bytes
-- ============================================================================
--
-- The agent now records a SHA-256 of the actual file contents on each file
-- activity event (agent/Services/FileContentHasher.cs), sent as file_hash:
-- 64 lowercase hexadecimal characters. It is metadata about the file, never
-- its content.
--
--   * Nullable, with no default, and never required: every row written
--     before this migration has none; older agents keep sending events
--     without the field; and the agent itself sends NULL whenever it could
--     not hash the file (gone, locked, over its configured size limit, or
--     changed while being read) rather than a partial value.
--
--   * text plus a check constraint, same convention as the rest of this
--     table (event_type, location_type, old_path): the value must be
--     exactly 64 lowercase hex characters, so an uppercase or truncated
--     value from a buggy client is rejected rather than stored in a form
--     that would never compare equal to a correct one.
--
--   * A delete never carries a hash -- the file no longer exists, so any
--     value would be invented. Mirrors file_events_old_path_check (0023).
--
-- Additive and idempotent: existing rows (all NULL) satisfy the constraint,
-- and re-running this migration is a no-op.

alter table public.file_events
  add column if not exists file_hash text;

alter table public.file_events drop constraint if exists file_events_file_hash_check;
alter table public.file_events add constraint file_events_file_hash_check
  check (
    file_hash is null
    or (file_hash ~ '^[0-9a-f]{64}$' and event_type <> 'delete')
  );

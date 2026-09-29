-- ============================================================================
-- 0029: file_events.detected_file_type -- file type from the file's bytes
-- ============================================================================
--
-- The agent now identifies each file's type from its content (signatures /
-- magic bytes -- agent/Services/FileTypeDetector.cs), alongside file_hash,
-- so a renamed executable shows up as extension 'txt', detected_file_type
-- 'exe'. extension is unchanged and still recorded; this never replaces it.
--
--   * Nullable, no default: rows from before this migration, events from
--     older agents, deletes (nothing left to inspect) and files the agent
--     couldn't read all have NULL. 'unknown' is different: the bytes were
--     read and matched nothing the agent recognizes.
--
--   * text plus a check constraint listing exactly what the agent can
--     report (FileTypeDetector.Types), same convention as event_type and
--     location_type -- a new type means a new migration, never a silent
--     free-form value.
--
--   * Never on a delete, mirroring file_events_file_hash_check (0026).
--
-- Additive and idempotent: existing rows (all NULL) satisfy the constraint;
-- re-running is a no-op.

alter table public.file_events
  add column if not exists detected_file_type text;

alter table public.file_events drop constraint if exists file_events_detected_file_type_check;
alter table public.file_events add constraint file_events_detected_file_type_check
  check (
    detected_file_type is null
    or (
      detected_file_type in (
        'empty', 'text', 'csv', 'json', 'pdf', 'png', 'jpeg', 'gif',
        'zip', 'docx', 'xlsx', 'pptx', 'ole2', 'exe', 'dll', 'unknown'
      )
      and event_type <> 'delete'
    )
  );

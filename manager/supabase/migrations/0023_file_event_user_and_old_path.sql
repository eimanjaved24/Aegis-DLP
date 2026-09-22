-- Endpoint DLP - file activity: user attribution + rename/move old path
--
-- Design notes:
--   * user_name: the Windows console user ("DOMAIN\user") the agent
--     attributes the activity to -- the same LoggedInUserResolver value
--     endpoints.logged_in_user already comes from, and the same column
--     name print_events already uses for a Windows user. Unlike
--     endpoints.logged_in_user (whoever is logged in *now*), this is
--     captured at event time. It is attribution, not proof of who acted:
--     FileSystemWatcher doesn't report the acting account, so activity by
--     a service/scheduled task is still attributed to the console user.
--     Null when nobody was logged in at the console.
--   * old_path: the file's previous full path, only ever from a real
--     Windows rename notification. Null for create/modify/delete. Note
--     Windows reports most cross-folder moves as delete + create, not a
--     rename, so those rows have no old_path either (see the README's
--     file activity limitations).
--   * Both nullable with no default: existing rows keep NULL. There is no
--     trustworthy historical source for either value, so none is
--     backfilled (endpoints.logged_in_user is the *current* user, which
--     would misattribute past events).
--   * old_path is constrained to rename/move rows so a create/delete
--     with a previous path can never be stored. It is NOT required on
--     rename/move rows: agents from before this migration still send
--     renames without it, and rejecting those would wedge their queues.

alter table public.file_events
  add column if not exists user_name text,
  add column if not exists old_path  text;

alter table public.file_events drop constraint if exists file_events_old_path_check;
alter table public.file_events add constraint file_events_old_path_check
  check (old_path is null or event_type in ('rename', 'move'));

-- "What did this user do" is the main new query this enables.
create index if not exists file_events_user_name_idx
  on public.file_events (user_name, occurred_at desc);

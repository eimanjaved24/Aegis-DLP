-- Endpoint DLP - block_sensitive_clipboard policy type
--
-- Second real enforcement type, alongside block_usb_storage: when enabled,
-- the agent suppresses the paste keystroke itself (via PasteWatcher's
-- WH_KEYBOARD_LL hook returning non-zero instead of forwarding it) for
-- whatever ClipboardSensitivityTracker currently knows is a pending
-- sensitive copy. See PasteWatcher.cs for the mechanism and its documented
-- limitation (a copy-then-immediately-paste within the same scan interval
-- can still slip through once).
--
-- split/clipboard-monitoring correction: the original commit's version of
-- this migration (0009_block_sensitive_file_clipbaord.sql in ac77620,
-- note the filename typo) dropped 'block_file_copy' from the allowed
-- policy types entirely -- alter table ... check (type in
-- ('block_usb_storage', 'block_sensitive_clipboard')). That's fine on
-- ac77620's own branch, where block_file_copy's C# enforcement code was
-- deleted in the same commit, but it is NOT fine as an addition on top of
-- this codebase, where block_file_copy is still live -- applying the
-- original migration here would immediately violate the constraint for
-- any existing block_file_copy policy row. This version is purely
-- additive instead.
alter table public.policies drop constraint if exists policies_type_check;
alter table public.policies add constraint policies_type_check
  check (type in ('block_usb_storage', 'block_file_copy', 'block_sensitive_clipboard'));

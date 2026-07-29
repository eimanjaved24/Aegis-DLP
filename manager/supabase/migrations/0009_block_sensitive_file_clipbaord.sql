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
-- Exactly the one-line ALTER the original check constraint's comment
-- anticipated (see 0006_policies.sql) -- no other schema change needed,
-- since policy targeting/resolution/sync-status all already work generically
-- across types.
alter table public.policies drop constraint if exists policies_type_check;
alter table public.policies add constraint policies_type_check
  check (type in ('block_usb_storage', 'block_sensitive_clipboard'));
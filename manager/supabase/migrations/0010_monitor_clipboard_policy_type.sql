-- Endpoint DLP - monitor_clipboard policy type
--
-- Closes a gap left by 0009_block_sensitive_clipboard_policy_type.sql:
-- block_sensitive_clipboard only ever gated *blocking* (paste
-- suppression). Clipboard *monitoring* -- ClipboardMonitorWorker reading
-- every copy, scanning it, and reporting it to the manager -- ran
-- unconditionally the moment the agent started, with no policy able to
-- turn it off, unlike every other capability in this system
-- (block_usb_storage, block_file_copy, block_sensitive_clipboard itself).
--
-- monitor_clipboard is deliberately its own policy type rather than a
-- flag folded into block_sensitive_clipboard, so an admin can run
-- clipboard monitoring in an audit-only mode (visibility into what's
-- being copied, reported to the manager) without also enabling paste
-- blocking. It resolves through the exact same specificity/exclusion
-- pipeline as every other type (see policyResolver.js -- generic over
-- policies.type, no resolver code changes needed for this migration).
--
-- Purely additive, same shape as 0009.
alter table public.policies drop constraint if exists policies_type_check;
alter table public.policies add constraint policies_type_check
  check (type in ('block_usb_storage', 'block_file_copy', 'block_sensitive_clipboard', 'monitor_clipboard'));

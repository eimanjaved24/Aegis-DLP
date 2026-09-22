-- Endpoint DLP - restore phishing values dropped by 0022's constraint rewrite
--
-- Design notes:
--   * 0022_pii_discovery.sql widens policies_type_check and
--     incidents_source_check with the drop-then-re-add pattern, which
--     rewrites the *whole* allowed-value list. It lists pii_discovery but
--     not the phishing values that 0021_phishing_url_detection.sql (on
--     feature/phishing-url-detection, not yet merged to main) adds the same
--     way. Because 0021 sorts before 0022, any database that has both runs
--     0022 second, and 0022 silently revokes 'detect_phishing_url' and
--     'phishing_url' -- or fails outright if phishing incidents already
--     exist. This was first hit live on the shared dev project.
--   * 0022 has already been applied, so it is left exactly as merged; this
--     migration restores the full value lists instead of editing history.
--   * Each list is the union of every value any migration adds to it:
--       policies.type:    0006/0008/0009 (block_*), 0021 (detect_phishing_url),
--                         0022 (pii_discovery)
--       incidents.source: 0013 (usb/file_copy/clipboard/printing/
--                         browser_upload), 0021 (phishing_url),
--                         0022 (pii_discovery)
--     Listing the phishing values before 0021 itself is merged is harmless:
--     it only widens what the column accepts.
--   * Same drop-if-exists / add pattern as 0008, 0009 and 0022, so this is
--     safe to re-run and reaches the same end state whether it lands on a
--     fresh database, one where the original 0022 ran, or the shared dev
--     database where an edited 0022 (already carrying these values) ran.
--   * Any future migration that rewrites either list must include every
--     value below, or it will revoke one again.

alter table public.policies drop constraint if exists policies_type_check;
alter table public.policies add constraint policies_type_check
  check (type in ('block_usb_storage', 'block_file_copy', 'block_printing', 'detect_phishing_url', 'pii_discovery'));

alter table public.incidents drop constraint if exists incidents_source_check;
alter table public.incidents add constraint incidents_source_check
  check (source in ('usb', 'file_copy', 'clipboard', 'printing', 'browser_upload', 'phishing_url', 'pii_discovery'));

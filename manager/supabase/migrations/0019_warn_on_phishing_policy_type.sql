-- Adds 'warn_on_phishing' to the policies.type vocabulary.
--
-- Same gap as the detections table had for phishing_email (see
-- 0018_phishing_email_detection_type.sql): the manager route
-- (routes/policies.js) already validates and accepts 'warn_on_phishing'
-- against its own in-app VALID_TYPES set, and the frontend already offers
-- it as a selectable option (PolicyFormModal.jsx / PoliciesPage.jsx), but
-- the *database* still only allowed 'block_usb_storage' and
-- 'block_sensitive_clipboard' via policies_type_check -- so every create
-- attempt passed app-level validation and then failed at the Supabase
-- insert. Same one-line-ALTER pattern as 0009's block_sensitive_clipboard
-- addition.
alter table public.policies drop constraint if exists policies_type_check;
alter table public.policies add constraint policies_type_check
  check (type in ('block_usb_storage', 'block_sensitive_clipboard', 'warn_on_phishing'));
-- Endpoint DLP - Milestone 8: clipboard monitoring
--
-- Adds two things to 0007_detections.sql's table, both additive:
--
--   * detection_type gains 'sensitive_file' -- a filename/extension
--     heuristic hit on a copied file with no PII content match (see
--     SensitiveFileInspector.cs). Content-based file hits still reuse the
--     existing PII type names (card_number/iban/national_id/email/phone);
--     only a filename-only guess needed a new type.
--
--   * a nullable `context` jsonb column, carrying "what kind of event was
--     this and where did it happen" -- {source, file_name,
--     destination_app, destination_window_title}. NULL for every existing
--     screen-sourced row (source is optional exactly so that backfill
--     question doesn't need answering). This is what lets a paste event
--     into "Gmail (browser)" or "WhatsApp Desktop" show up on the SOC
--     dashboard without a second table -- a detection is still just "the
--     agent observed something", context just says which kind of
--     observation.

alter table public.detections
  drop constraint if exists detections_detection_type_check;

alter table public.detections
  add constraint detections_detection_type_check
  check (detection_type in ('card_number', 'iban', 'national_id', 'email', 'phone', 'sensitive_file'));

alter table public.detections
  add column if not exists context jsonb;

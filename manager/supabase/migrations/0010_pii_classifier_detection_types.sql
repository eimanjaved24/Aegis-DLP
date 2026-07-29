-- Endpoint DLP - new PII detection types from the ML-classifier milestone
--
-- Adds passport_number, ip_address, cloud_credential -- see PiiDetector.cs
-- for the regex/structural rules and PiiClassifierService for the ML
-- confidence-scoring stage now sitting in front of every detection type,
-- not just these three. Same one-line-ALTER pattern 0008 already used to
-- add 'sensitive_file', which that migration's own comment anticipated
-- being reused for exactly this kind of future addition.
alter table public.detections drop constraint if exists detections_detection_type_check;
alter table public.detections add constraint detections_detection_type_check
  check (detection_type in (
    'card_number', 'iban', 'national_id', 'email', 'phone', 'sensitive_file',
    'passport_number', 'ip_address', 'cloud_credential'
  ));
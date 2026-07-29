-- Endpoint DLP - e-commerce-specific detection types
--
-- Adds order_id, invoice_number, tracking_number, discount_code,
-- gift_card_code -- see PiiDetector.cs's "E-commerce-specific detection
-- types" section for the regex/structural rules (including a real UPU
-- S10 checksum for tracking_number, the same treatment card_number/iban
-- already get). None of these are PII in the classic sense, same
-- reasoning cloud_credential already established: a bearer value that's
-- either directly redeemable for money or a lookup key usable to
-- social-engineer a real customer is worth flagging even though it
-- isn't personal data. Same one-line-ALTER pattern 0008/0010 already
-- used.
alter table public.detections drop constraint if exists detections_detection_type_check;
alter table public.detections add constraint detections_detection_type_check
  check (detection_type in (
    'card_number', 'iban', 'national_id', 'email', 'phone', 'sensitive_file',
    'passport_number', 'ip_address', 'cloud_credential',
    'order_id', 'invoice_number', 'tracking_number', 'discount_code', 'gift_card_code'
  ));

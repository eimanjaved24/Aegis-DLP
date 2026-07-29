-- Endpoint DLP - insider-threat / sensitive-internal-data detection types
--
-- Adds db_connection_string, internal_cost_price, employee_salary, and
-- bulk_pii_export. The first three are regular per-value PiiDetector
-- matches (see PiiDetector.cs's "Insider-threat / sensitive-internal-data
-- types" section). bulk_pii_export is different: it's a synthetic match
-- added when 5+ distinct customer-identifying values show up in a single
-- scan (a bulk-exfiltration shape, not routine single-customer lookup) --
-- see the aggregation step at the end of PiiDetector.Scan(). It never
-- goes through PiiClassifierService, which is why score_source needs a
-- third value here: 'aggregate_heuristic', alongside the existing
-- 'ml'/'heuristic_fallback' from 0011_detection_explainability.sql.
alter table public.detections drop constraint if exists detections_detection_type_check;
alter table public.detections add constraint detections_detection_type_check
  check (detection_type in (
    'card_number', 'iban', 'national_id', 'email', 'phone', 'sensitive_file',
    'passport_number', 'ip_address', 'cloud_credential',
    'order_id', 'invoice_number', 'tracking_number', 'discount_code', 'gift_card_code',
    'product_barcode', 'sku', 'rma_number', 'wallet_transaction_id', 'loyalty_member_id',
    'db_connection_string', 'internal_cost_price', 'employee_salary', 'bulk_pii_export'
  ));

alter table public.detections drop constraint if exists detections_score_source_check;
alter table public.detections add constraint detections_score_source_check
  check (score_source is null or score_source in ('ml', 'heuristic_fallback', 'aggregate_heuristic'));

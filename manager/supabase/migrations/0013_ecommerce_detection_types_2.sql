-- Endpoint DLP - e-commerce detection types, follow-up batch
--
-- Broadens the e-commerce-specific coverage started in
-- 0012_ecommerce_detection_types.sql with five more types: product_barcode
-- (UPC-A/EAN-13, real GS1 checksum), sku, rma_number (returns/refunds),
-- wallet_transaction_id (JazzCash/Easypaisa), loyalty_member_id. See
-- PiiDetector.cs's "E-commerce-specific detection types" section for the
-- regex/structural rules. Same one-line-ALTER pattern as
-- 0008/0010/0012.
alter table public.detections drop constraint if exists detections_detection_type_check;
alter table public.detections add constraint detections_detection_type_check
  check (detection_type in (
    'card_number', 'iban', 'national_id', 'email', 'phone', 'sensitive_file',
    'passport_number', 'ip_address', 'cloud_credential',
    'order_id', 'invoice_number', 'tracking_number', 'discount_code', 'gift_card_code',
    'product_barcode', 'sku', 'rma_number', 'wallet_transaction_id', 'loyalty_member_id'
  ));

-- Adds 'phishing_email' to the detection_type vocabulary.
--
-- 0017_phishing_url_detection_type.sql deliberately left this out,
-- noting the email-capture path hadn't been decided yet (real
-- Gmail/Graph API interception vs. a lighter stand-in). That decision
-- has since been made: EmailContentExtractor.cs + ScreenIntelligenceWorker
-- capture email content via the same screen-OCR pipeline already used
-- for PII/URL detection, and phishingEmails.js (routes/phishingEmails.js)
-- has been ingesting POST /api/agents/phishing/email-scan against this
-- constraint ever since -- every phishing verdict has been failing the
-- upsert with detections_detection_type_check until now. Same
-- one-line-ALTER pattern as every prior detection-type migration
-- (0008/0010/0012/0013/0014/0015/0017).
alter table public.detections drop constraint if exists detections_detection_type_check;
alter table public.detections add constraint detections_detection_type_check
  check (detection_type in (
    'card_number', 'iban', 'national_id', 'email', 'phone', 'sensitive_file',
    'passport_number', 'ip_address', 'cloud_credential',
    'order_id', 'invoice_number', 'tracking_number', 'discount_code', 'gift_card_code',
    'product_barcode', 'sku', 'rma_number', 'wallet_transaction_id', 'loyalty_member_id',
    'db_connection_string', 'internal_cost_price', 'employee_salary', 'bulk_pii_export',
    'payment_gateway_secret_key', 'admin_credential_pair', 'vendor_payout_account', 'refund_override_code',
    'phishing_url', 'phishing_email'
  ));
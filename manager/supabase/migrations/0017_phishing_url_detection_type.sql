-- Adds 'phishing_url' to the detection_type vocabulary for the new
-- phishing-service integration (ml-models/phishing, wrapped by
-- phishing-service/app.py, ingested via routes/phishingUrls.js). Same
-- one-line-ALTER pattern as every detection-type migration before it
-- (0008/0010/0012/0013/0014/0015).
--
-- Email-side phishing detection ('phishing_email') is deliberately NOT
-- added yet -- that depends on an email-capture path (real Gmail/Graph
-- API interception vs. a lighter clipboard/paste-based stand-in) that
-- hasn't been decided yet. Add it in its own migration once that's
-- settled, rather than reserving a type now for a capture path that
-- might change shape.
alter table public.detections drop constraint if exists detections_detection_type_check;
alter table public.detections add constraint detections_detection_type_check
  check (detection_type in (
    'card_number', 'iban', 'national_id', 'email', 'phone', 'sensitive_file',
    'passport_number', 'ip_address', 'cloud_credential',
    'order_id', 'invoice_number', 'tracking_number', 'discount_code', 'gift_card_code',
    'product_barcode', 'sku', 'rma_number', 'wallet_transaction_id', 'loyalty_member_id',
    'db_connection_string', 'internal_cost_price', 'employee_salary', 'bulk_pii_export',
    'payment_gateway_secret_key', 'admin_credential_pair', 'vendor_payout_account', 'refund_override_code',
    'phishing_url'
  ));

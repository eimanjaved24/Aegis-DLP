-- Endpoint DLP - insider-threat / sensitive-internal-data detection types,
-- follow-up batch
--
-- Broadens the insider-threat coverage started in
-- 0014_insider_threat_signals.sql with four more types:
-- payment_gateway_secret_key (Stripe/Razorpay server-side secret keys --
-- a leaked one lets someone issue refunds or read transactions directly
-- against the store's live payment account), admin_credential_pair (the
-- store's own admin/back-office panel login, distinct from
-- db_connection_string's database access), vendor_payout_account
-- (domestic supplier/vendor bank account numbers -- a classic insider-
-- fraud vector when altered or leaked), and refund_override_code
-- (manager/supervisor refund-authorization codes -- a direct insider-
-- fraud enabler if it leaks). See PiiDetector.cs's "Insider-threat /
-- sensitive-internal-data types" section for the regex/structural
-- rules. Same one-line-ALTER pattern as 0008/0010/0012/0013/0014.
alter table public.detections drop constraint if exists detections_detection_type_check;
alter table public.detections add constraint detections_detection_type_check
  check (detection_type in (
    'card_number', 'iban', 'national_id', 'email', 'phone', 'sensitive_file',
    'passport_number', 'ip_address', 'cloud_credential',
    'order_id', 'invoice_number', 'tracking_number', 'discount_code', 'gift_card_code',
    'product_barcode', 'sku', 'rma_number', 'wallet_transaction_id', 'loyalty_member_id',
    'db_connection_string', 'internal_cost_price', 'employee_salary', 'bulk_pii_export',
    'payment_gateway_secret_key', 'admin_credential_pair', 'vendor_payout_account', 'refund_override_code'
  ));

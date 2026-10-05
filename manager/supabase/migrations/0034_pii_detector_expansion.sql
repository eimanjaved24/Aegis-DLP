-- ============================================================================
-- 0034: PII discovery -- full detector set, confidence threshold, idempotent
--       detection ingest
-- ============================================================================
--
-- 1. New detection types. The agent (agent/Services/PiiDiscoveryDetector.cs)
--    now also detects:
--      email          -- email addresses
--      bank_account   -- account numbers, only right after an account label
--      customer_id    -- identifiers right after a customer label
--      order_id       -- identifiers right after an order label
--      address        -- postal addresses (a conservative heuristic)
--      date_of_birth  -- real, plausible dates right after a birth-date label
--    Every table that stores a detection_type accepts them: pii_scan_events
--    (0022), clipboard_events and screen_text_events (0031). The earlier
--    values are all kept. This list is the same one the manager validates
--    against (manager/server/src/lib/piiDetectionTypes.js) and the agent
--    reports (agent/Services/PiiDetectionTypes.cs);
--    test/piiDetectionTypesConsistency.test.js checks all three agree.
--
-- 2. Confidence. pii_scan_events.confidence keeps its numeric(3,2) 0-1
--    scale, but is no longer one of four fixed values (0.95 / 0.65 / 0.60 /
--    0.50, as 0022's comment describes): it is a deterministic evidence
--    score -- detector base plus named signals (checksum, context words,
--    label strength, ambiguity), see PiiDiscoveryDetector's confidence model.
--    It is NOT a probability. Only a checksum-validated match (Luhn card,
--    mod-97 IBAN) can score 0.90 or more, so 0033's "restricted" band and
--    0022's checksum_valid-based alert severity keep their meaning.
--
-- 3. discovery_config.min_confidence (pii_discovery policies only, optional):
--    the lowest confidence the agent reports. A detection below it never
--    becomes a pii_scan_events row, so it creates no incident, no alert and
--    does not count toward the file's classification. Absent = 0 (report
--    everything -- exactly the behavior of every policy saved before this).
--    Validated in routes/policies.js; the CHECK below is the backstop for
--    any other writer.
--
-- 4. pii_scan_events.event_id: an idempotency key the agent generates once
--    per detection when it queues it. The agent re-sends a batch whose
--    response it never received; the manager inserts with ON CONFLICT
--    (event_id) DO NOTHING, so a batch that WAS stored is not stored -- or
--    turned into incidents/alerts by 0022's AFTER INSERT trigger -- twice.
--    Nullable: rows from before this migration and from older agents have
--    none, and NULLs never conflict.
--
-- No raw values: masked_value stays the only form of a finding stored
-- anywhere (unchanged from 0022/0031).
--
-- Additive and idempotent (every step drops-if-exists then re-adds). There
-- are no down migrations in this repository; reverting means restating the
-- 0022/0031 constraint lists, which would fail while rows of the new types
-- exist -- by design, so no stored finding is silently invalidated.

-- ---------------------------------------------------------------------
-- 1. detection_type
-- ---------------------------------------------------------------------
alter table public.pii_scan_events drop constraint if exists pii_scan_events_detection_type_check;
alter table public.pii_scan_events add constraint pii_scan_events_detection_type_check check (
  detection_type in (
    'card_number', 'iban', 'bank_account', 'national_id', 'phone', 'email', 'passport_number',
    'customer_id', 'order_id', 'address', 'date_of_birth', 'custom_regex', 'custom_keyword'
  )
);

alter table public.clipboard_events drop constraint if exists clipboard_events_detection_type_check;
alter table public.clipboard_events add constraint clipboard_events_detection_type_check check (
  detection_type in (
    'card_number', 'iban', 'bank_account', 'national_id', 'phone', 'email', 'passport_number',
    'customer_id', 'order_id', 'address', 'date_of_birth', 'custom_regex', 'custom_keyword'
  )
);

alter table public.screen_text_events drop constraint if exists screen_text_events_detection_type_check;
alter table public.screen_text_events add constraint screen_text_events_detection_type_check check (
  detection_type in (
    'card_number', 'iban', 'bank_account', 'national_id', 'phone', 'email', 'passport_number',
    'customer_id', 'order_id', 'address', 'date_of_birth', 'custom_regex', 'custom_keyword'
  )
);

-- ---------------------------------------------------------------------
-- 3. discovery_config.min_confidence
-- ---------------------------------------------------------------------
alter table public.policies drop constraint if exists policies_discovery_min_confidence_range;
alter table public.policies add constraint policies_discovery_min_confidence_range check (
  discovery_config is null
  or not (discovery_config ? 'min_confidence')
  or jsonb_typeof(discovery_config -> 'min_confidence') = 'null'
  or (
    jsonb_typeof(discovery_config -> 'min_confidence') = 'number'
    and (discovery_config ->> 'min_confidence')::numeric between 0 and 1
  )
);

-- ---------------------------------------------------------------------
-- 4. pii_scan_events.event_id
-- ---------------------------------------------------------------------
alter table public.pii_scan_events
  add column if not exists event_id uuid;

alter table public.pii_scan_events drop constraint if exists pii_scan_events_event_id_key;
alter table public.pii_scan_events add constraint pii_scan_events_event_id_key unique (event_id);

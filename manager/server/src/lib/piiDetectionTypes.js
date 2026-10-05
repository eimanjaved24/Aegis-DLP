// The one server-side list of PII detection types. Every place that accepts
// or filters on a detection type uses these sets:
//   - routes/policies.js       discovery_config.detectors (BUILT_IN_DETECTORS)
//   - routes/agents.js         pii_scan_events ingest (PII_DETECTION_TYPES)
//   - lib/textFindingEvents.js clipboard/screen-text ingest (PII_DETECTION_TYPES)
//   - routes/piiScanEvents.js  console filter (PII_DETECTION_TYPES)
// and the database restates the same list in its detection_type CHECK
// constraints (latest: migration 0034). The agent's list is
// agent/Services/PiiDetectionTypes.cs and the console's detector picker is
// manager/frontend/src/components/PolicyFormModal.jsx;
// test/piiDetectionTypesConsistency.test.js fails if any of those, or the
// database, disagree with this file.
//
// Names are the agent's wire names. The first five keep the names they
// shipped with (card_number, national_id = CNIC, passport_number) so stored
// rows and saved policies keep their meaning.

const BUILT_IN_DETECTORS = Object.freeze([
  'card_number',
  'iban',
  'bank_account',
  'national_id',
  'phone',
  'email',
  'passport_number',
  'customer_id',
  'order_id',
  'address',
  'date_of_birth',
]);

// Findings from the policy's own admin-defined rules; they always carry a
// rule_name.
const CUSTOM_RULE_DETECTION_TYPES = Object.freeze(['custom_regex', 'custom_keyword']);

const PII_DETECTION_TYPES = Object.freeze([...BUILT_IN_DETECTORS, ...CUSTOM_RULE_DETECTION_TYPES]);

// discovery_config.min_confidence: the lowest detection confidence the agent
// reports. Optional; absent means 0 (report everything -- the behavior
// before the setting existed). Same scale as pii_scan_events.confidence.
const MIN_CONFIDENCE_RANGE = Object.freeze({ min: 0, max: 1 });

module.exports = {
  BUILT_IN_DETECTORS,
  CUSTOM_RULE_DETECTION_TYPES,
  PII_DETECTION_TYPES,
  MIN_CONFIDENCE_RANGE,
};

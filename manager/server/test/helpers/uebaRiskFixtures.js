// TEST FIXTURES ONLY. Never import this from src/.
//
// Synthetic evidence in the shape ueba_risk_inputs() returns (after
// riskInputs.js normalisation). All ids are generated; no real data.

'use strict';

const AS_OF = '2026-10-20T00:00:00.000Z';
const DAY_MS = 86400000;
const FIXED_CLOCK = () => new Date('2026-10-20T06:00:00.000Z');

function idFactory(prefix = '0') {
  let n = 0;
  return () => {
    n += 1;
    return `0000000${prefix}-0000-4000-8000-${String(n).padStart(12, '0')}`;
  };
}

function daysBefore(days, asOf = AS_OF) {
  return new Date(Date.parse(asOf) - days * DAY_MS).toISOString();
}

// One SUSPICIOUS/ANOMALOUS evidence row. Default: ANOMALOUS at exactly the
// anomalous threshold (|z| = 3, threshold 3), full-confidence baseline.
function flaggedRow(nextId, over = {}) {
  return {
    id: nextId(),
    activity_type: 'file_access',
    occurred_at: AS_OF,
    anomaly_level: 'ANOMALOUS',
    absolute_score: 3,
    threshold_anomalous: 3,
    sample_count: 30,
    ...over,
  };
}

function episode(nextId, over = {}) {
  return {
    id: nextId(),
    activity_type: 'file_access',
    persistence_trigger_at: AS_OF,
    closed_at: null,
    last_detected_at: AS_OF,
    window_seconds: 7 * 86400,
    ...over,
  };
}

function inputs(over = {}) {
  return {
    user_id: 'acme\\alice',
    as_of: AS_OF,
    window_start: daysBefore(14),
    classified_count: 40,
    flagged_total: (over.flagged || []).length,
    truncated: false,
    flagged: [],
    episodes: [],
    ...over,
  };
}

module.exports = { AS_OF, DAY_MS, FIXED_CLOCK, idFactory, daysBefore, flaggedRow, episode, inputs };

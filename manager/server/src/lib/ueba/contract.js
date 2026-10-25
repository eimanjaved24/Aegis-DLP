// UEBA-Lite statistical foundation -- input contract and validation.
//
// This file defines what the statistical engine accepts (an Observation and
// a Baseline) and refuses everything else. It is deliberately independent of
// how any baseline producer stores its data: the engine only ever sees the
// plain objects described in docs/ueba-statistical-contract.md.
//
// Rules this file enforces (the engine never works around them):
//   - numbers must be real JS numbers and finite. No coercion: the string
//     "20", null, true, NaN and Infinity are all rejected, never converted.
//   - times must be unambiguous ISO 8601 with an explicit offset (or a Date),
//     and must be real calendar times (2026-02-31 and hour 24 are rejected --
//     Date.parse alone would silently roll those over).
//   - validation errors are stable codes ("observation.user_id.invalid"),
//     never messages that echo the offending value back.

'use strict';

// Overall status of an analysis. Precedence when more than one applies:
// INVALID_INPUT > INSUFFICIENT_DATA > ZERO_VARIANCE > VALID.
const STATISTICAL_STATUS = Object.freeze({
  VALID: 'VALID',
  INSUFFICIENT_DATA: 'INSUFFICIENT_DATA',
  ZERO_VARIANCE: 'ZERO_VARIANCE',
  INVALID_INPUT: 'INVALID_INPUT',
});

// Status of an optional supporting score (robust z, percentile). Same values
// plus NOT_PROVIDED, for a baseline that did not supply that statistic.
const SUPPORTING_STATUS = Object.freeze({
  ...STATISTICAL_STATUS,
  NOT_PROVIDED: 'NOT_PROVIDED',
});

// Which score is the "primary" one (drives statistical_status/primary_score).
// z_score and the other scores are always reported when computable.
const METHOD = Object.freeze({
  ZSCORE: 'zscore',
  ROBUST_Z: 'robust_z',
});

// The space the baseline statistics are expressed in. If a baseline was
// computed on log1p(value), it must say so; the engine then transforms the
// observed value the same way. It never transforms baseline statistics.
const TRANSFORM = Object.freeze({
  NONE: 'none',
  LOG1P: 'log1p',
});

// Statistical-layer configuration only. Anomaly thresholds (normal /
// suspicious / anomalous) are deliberately NOT here; they belong to the
// anomaly-detection round and must not be baked into the math layer.
const DEFAULT_CONFIG = Object.freeze({
  method: METHOD.ZSCORE,
  // Minimum baseline sample_count for any score to be reported. 10 matches
  // the spec's default 10-working-day warm-up. Below it, scores are null and
  // the status is INSUFFICIENT_DATA.
  minSampleCount: 10,
  // A spread (sigma or MAD) at or below max(abs, rel * |center|) is treated
  // as zero. The relative part absorbs floating-point noise on large means.
  zeroVarianceAbsEpsilon: 1e-9,
  zeroVarianceRelEpsilon: 1e-12,
});

const MAX_ID_LENGTH = 128;
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

function resolveConfig(overrides) {
  if (overrides !== undefined && (overrides === null || typeof overrides !== 'object' || Array.isArray(overrides))) {
    throw new TypeError('ueba config must be an object');
  }
  const config = { ...DEFAULT_CONFIG, ...(overrides || {}) };
  if (!Object.values(METHOD).includes(config.method)) {
    throw new TypeError('ueba config.method must be one of: ' + Object.values(METHOD).join(', '));
  }
  if (!Number.isInteger(config.minSampleCount) || config.minSampleCount < 1) {
    throw new TypeError('ueba config.minSampleCount must be an integer >= 1');
  }
  for (const key of ['zeroVarianceAbsEpsilon', 'zeroVarianceRelEpsilon']) {
    if (!isFiniteNumber(config[key]) || config[key] < 0) {
      throw new TypeError(`ueba config.${key} must be a finite number >= 0`);
    }
  }
  return Object.freeze(config);
}

function isFiniteNumber(value) {
  return typeof value === 'number' && Number.isFinite(value);
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) && !(value instanceof Date);
}

function isValidId(value) {
  return (
    typeof value === 'string' &&
    value.trim().length > 0 &&
    value.length <= MAX_ID_LENGTH &&
    !CONTROL_CHARS.test(value)
  );
}

const ISO_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,9})?)?(Z|[+-](\d{2}):(\d{2}))$/;

function daysInMonth(year, month) {
  return new Date(Date.UTC(year, month, 0)).getUTCDate();
}

// Returns an ISO string (UTC) or null. Strict about real calendar values.
function normalizeTime(value) {
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value.toISOString();
  }
  if (typeof value !== 'string') return null;
  const m = ISO_RE.exec(value);
  if (!m) return null;
  const [, y, mo, d, h, mi, s, , offH, offM] = m;
  const year = Number(y);
  const month = Number(mo);
  const day = Number(d);
  if (month < 1 || month > 12) return null;
  if (day < 1 || day > daysInMonth(year, month)) return null;
  if (Number(h) > 23 || Number(mi) > 59) return null;
  if (s !== undefined && Number(s) > 59) return null;
  if (offH !== undefined && (Number(offH) > 23 || Number(offM) > 59)) return null;
  const ms = Date.parse(value);
  if (Number.isNaN(ms)) return null;
  return new Date(ms).toISOString();
}

function normalizeWindow(value) {
  if (!isPlainObject(value)) return null;
  const start = normalizeTime(value.start);
  const end = normalizeTime(value.end);
  if (start === null || end === null) return null;
  if (Date.parse(start) > Date.parse(end)) return null;
  return Object.freeze({ start, end });
}

function validateObservation(observation) {
  const errors = [];
  if (!isPlainObject(observation)) {
    return { ok: false, errors: ['observation.not_an_object'] };
  }

  if (!isValidId(observation.user_id)) errors.push('observation.user_id.invalid');
  if (!isValidId(observation.activity_type)) errors.push('observation.activity_type.invalid');
  if (!isFiniteNumber(observation.observed_value)) errors.push('observation.observed_value.not_a_finite_number');

  let observedAt = null;
  let window = null;
  const hasAt = observation.observed_at !== undefined && observation.observed_at !== null;
  const hasWindow = observation.window !== undefined && observation.window !== null;
  if (!hasAt && !hasWindow) {
    errors.push('observation.time.missing');
  }
  if (hasAt) {
    observedAt = normalizeTime(observation.observed_at);
    if (observedAt === null) errors.push('observation.observed_at.invalid');
  }
  if (hasWindow) {
    window = normalizeWindow(observation.window);
    if (window === null) errors.push('observation.window.invalid');
  }

  if (errors.length > 0) return { ok: false, errors };
  return {
    ok: true,
    errors: [],
    value: Object.freeze({
      user_id: observation.user_id,
      activity_type: observation.activity_type,
      observed_value: observation.observed_value,
      observed_at: observedAt,
      window,
    }),
  };
}

// Percentile knots: [{ p: 0-100, value }], p strictly increasing, value
// non-decreasing, at least two knots. Returns a frozen copy or null.
function normalizePercentiles(value) {
  if (!Array.isArray(value) || value.length < 2) return null;
  const knots = [];
  for (const knot of value) {
    if (!isPlainObject(knot) || !isFiniteNumber(knot.p) || !isFiniteNumber(knot.value)) return null;
    if (knot.p < 0 || knot.p > 100) return null;
    knots.push(Object.freeze({ p: knot.p, value: knot.value }));
  }
  for (let i = 1; i < knots.length; i += 1) {
    if (!(knots[i].p > knots[i - 1].p)) return null;
    if (knots[i].value < knots[i - 1].value) return null;
  }
  return Object.freeze(knots);
}

function validateBaseline(baseline) {
  const errors = [];
  if (!isPlainObject(baseline)) {
    return { ok: false, errors: ['baseline.not_an_object'] };
  }

  if (!isFiniteNumber(baseline.baseline_mean)) errors.push('baseline.baseline_mean.not_a_finite_number');
  if (!isFiniteNumber(baseline.baseline_standard_deviation) || baseline.baseline_standard_deviation < 0) {
    errors.push('baseline.baseline_standard_deviation.invalid');
  }
  if (!Number.isSafeInteger(baseline.sample_count) || baseline.sample_count < 0) {
    errors.push('baseline.sample_count.invalid');
  }

  let baselineWindow = null;
  if (baseline.baseline_window !== undefined && baseline.baseline_window !== null) {
    baselineWindow = normalizeWindow(baseline.baseline_window);
    if (baselineWindow === null) errors.push('baseline.baseline_window.invalid');
  }

  let transform = TRANSFORM.NONE;
  if (baseline.baseline_transform !== undefined && baseline.baseline_transform !== null) {
    if (!Object.values(TRANSFORM).includes(baseline.baseline_transform)) {
      errors.push('baseline.baseline_transform.invalid');
    } else {
      transform = baseline.baseline_transform;
    }
  }

  // Robust statistics come as a pair; one without the other is a producer bug.
  const hasMedian = baseline.baseline_median !== undefined && baseline.baseline_median !== null;
  const hasMad = baseline.baseline_mad !== undefined && baseline.baseline_mad !== null;
  if (hasMedian !== hasMad) {
    errors.push('baseline.median_mad.incomplete');
  } else if (hasMedian) {
    if (!isFiniteNumber(baseline.baseline_median)) errors.push('baseline.baseline_median.not_a_finite_number');
    if (!isFiniteNumber(baseline.baseline_mad) || baseline.baseline_mad < 0) errors.push('baseline.baseline_mad.invalid');
  }

  let percentiles = null;
  if (baseline.baseline_percentiles !== undefined && baseline.baseline_percentiles !== null) {
    percentiles = normalizePercentiles(baseline.baseline_percentiles);
    if (percentiles === null) errors.push('baseline.baseline_percentiles.invalid');
  }

  // Optional identity, used only to refuse applying one user's/activity's
  // baseline to another's observation.
  let userId = null;
  if (baseline.user_id !== undefined && baseline.user_id !== null) {
    if (!isValidId(baseline.user_id)) errors.push('baseline.user_id.invalid');
    else userId = baseline.user_id;
  }
  let activityType = null;
  if (baseline.activity_type !== undefined && baseline.activity_type !== null) {
    if (!isValidId(baseline.activity_type)) errors.push('baseline.activity_type.invalid');
    else activityType = baseline.activity_type;
  }

  if (errors.length > 0) return { ok: false, errors };
  return {
    ok: true,
    errors: [],
    value: Object.freeze({
      user_id: userId,
      activity_type: activityType,
      baseline_mean: baseline.baseline_mean,
      baseline_standard_deviation: baseline.baseline_standard_deviation,
      sample_count: baseline.sample_count,
      baseline_window: baselineWindow,
      baseline_transform: transform,
      baseline_median: hasMedian ? baseline.baseline_median : null,
      baseline_mad: hasMad ? baseline.baseline_mad : null,
      baseline_percentiles: percentiles,
    }),
  };
}

module.exports = {
  STATISTICAL_STATUS,
  SUPPORTING_STATUS,
  METHOD,
  TRANSFORM,
  DEFAULT_CONFIG,
  resolveConfig,
  validateObservation,
  validateBaseline,
  // exported for the engine/tests and the anomaly layer
  isFiniteNumber,
  isPlainObject,
  isValidId,
  normalizeTime,
};

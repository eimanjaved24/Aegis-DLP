// UEBA-Lite statistical primitives. Pure functions: no I/O, no clock, no
// logging, no input validation beyond what each function documents (inputs
// are expected to have passed contract.js already).
//
// Precision: everything here is plain IEEE-754 double arithmetic and nothing
// is rounded. Rounding happens only in roundForDisplay(), which callers use
// when presenting or persisting a value, after the math is finished.
//
// A function that cannot produce a finite result returns null for that value
// rather than NaN/Infinity; the caller (analyzeBehavior) turns that into
// INVALID_INPUT. Non-finite numbers never leave this file.

'use strict';

// Consistency constant making MAD comparable to a standard deviation for
// normally distributed data: modified z = 0.6745 * (x - median) / MAD.
const MAD_SCALE = 0.6745;

function finiteOrNull(value) {
  return Number.isFinite(value) ? value : null;
}

// The space a baseline's statistics live in. The observed value is moved
// into that space; baseline statistics are never touched.
// Returns null when the value is outside the transform's domain
// (log1p needs value > -1).
function applyTransform(value, transform) {
  if (transform === 'log1p') {
    if (!(value > -1)) return null;
    return finiteOrNull(Math.log1p(value));
  }
  return finiteOrNull(value);
}

// A spread (sigma/MAD) at or below this is treated as zero.
function zeroSpreadEpsilon(center, config) {
  return Math.max(config.zeroVarianceAbsEpsilon, config.zeroVarianceRelEpsilon * Math.abs(center));
}

// deviation = x - mean (signed); absolute_deviation = |x - mean|.
// Returns null when the subtraction overflows (e.g. 1e308 - (-1e308)).
function computeDeviation(observed, mean) {
  const deviation = finiteOrNull(observed - mean);
  if (deviation === null) return null;
  return { deviation, absolute_deviation: Math.abs(deviation) };
}

// deviation / |mean|. null when the mean is (numerically) zero, because a
// relative deviation against zero is meaningless, not infinite.
function computeRelativeDeviation(deviation, mean, config) {
  if (Math.abs(mean) <= zeroSpreadEpsilon(mean, config)) return null;
  return finiteOrNull(deviation / Math.abs(mean));
}

// 'equal' when |deviation| is within the numeric tolerance, else above/below.
function computeDirection(deviation, mean, config) {
  if (Math.abs(deviation) <= zeroSpreadEpsilon(mean, config)) return 'equal';
  return deviation > 0 ? 'above' : 'below';
}

// z = (x - mean) / sigma.
//   sigma ~ 0  -> { zeroVariance: true, value: null }. z is undefined, not 0
//                 and not +/-Infinity; the caller still has the deviation and
//                 its direction (equal/above/below) to reason with.
//   overflow   -> { value: null, nonFinite: true }
function computeZScore(deviation, sigma, mean, config) {
  if (sigma <= zeroSpreadEpsilon(mean, config)) {
    return { value: null, zeroVariance: true, nonFinite: false };
  }
  const value = finiteOrNull(deviation / sigma);
  return { value, zeroVariance: false, nonFinite: value === null };
}

// Modified z = 0.6745 * (x - median) / MAD. Resistant to outliers in the
// baseline. MAD ~ 0 -> zeroVariance (no silent fallback to another spread).
function computeRobustZ(observed, median, mad, config) {
  const deviation = finiteOrNull(observed - median);
  if (deviation === null) return { value: null, zeroVariance: false, nonFinite: true };
  if (mad <= zeroSpreadEpsilon(median, config)) {
    return { value: null, zeroVariance: true, nonFinite: false };
  }
  const value = finiteOrNull((MAD_SCALE * deviation) / mad);
  return { value, zeroVariance: false, nonFinite: value === null };
}

// Percentile rank (0-100) of x against baseline percentile knots
// [{p, value}] (validated: p strictly increasing, value non-decreasing).
//   inside the knots      -> linear interpolation between neighbours
//   equal to knot value(s)-> middle of the tied p range
//   below lowest knot     -> { rank: lowest p, bound: 'at_most' }
//   above highest knot    -> { rank: highest p, bound: 'at_least' }
// bound tells the consumer the rank is a limit, not an estimate: the knots
// say nothing about how far outside the observed range x really is.
function computePercentileRank(x, knots) {
  const first = knots[0];
  const last = knots[knots.length - 1];
  if (x < first.value) return { rank: first.p, bound: 'at_most' };
  if (x > last.value) return { rank: last.p, bound: 'at_least' };

  const tied = knots.filter((k) => k.value === x);
  if (tied.length > 0) {
    return { rank: (tied[0].p + tied[tied.length - 1].p) / 2, bound: null };
  }
  for (let i = 1; i < knots.length; i += 1) {
    const lo = knots[i - 1];
    const hi = knots[i];
    if (x > lo.value && x < hi.value) {
      const fraction = (x - lo.value) / (hi.value - lo.value);
      return { rank: lo.p + fraction * (hi.p - lo.p), bound: null };
    }
  }
  /* istanbul ignore next -- unreachable for validated, sorted knots */
  return { rank: null, bound: null };
}

// Display/persistence rounding ONLY (never used inside the calculation).
// Half away from zero, at `decimals` places. Uses decimal-exponent shifting
// so 1.005 rounds to 1.01 at 2 places instead of the binary 1.00. Values
// too large for the shift trick (>= 1e15) are returned unchanged; they have
// no meaningful fractional part left to round.
function roundForDisplay(value, decimals = 4) {
  if (value === null || value === undefined) return null;
  if (!Number.isFinite(value)) return null;
  const abs = Math.abs(value);
  if (abs >= 1e15) return value;
  const text = String(abs);
  // Tiny values stringify in exponent form ("1e-7"), which the shift trick
  // can't handle; at 4-ish decimals they round to 0 anyway.
  const rounded = text.includes('e')
    ? Number(abs.toFixed(decimals))
    : Number(Math.round(Number(`${text}e${decimals}`)) + `e-${decimals}`);
  if (rounded === 0) return 0; // never return -0
  return value < 0 ? -rounded : rounded;
}

module.exports = {
  MAD_SCALE,
  applyTransform,
  zeroSpreadEpsilon,
  computeDeviation,
  computeRelativeDeviation,
  computeDirection,
  computeZScore,
  computeRobustZ,
  computePercentileRank,
  roundForDisplay,
};

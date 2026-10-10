// Dev tooling for UEBA detection-quality evaluation -- NOT used by the server.
// Seeded random numbers (so a run is reproducible) and the metrics used to
// judge false positives and false negatives.
//
// Convention for scores: higher = more anomalous. A point the detector could
// not judge (null score: insufficient data, zero variance, invalid input) is
// treated as NOT flagged -- the lowest possible score -- because that is what
// would happen in deployment. It is reported separately so it stays visible.

'use strict';

// mulberry32: small, fast, deterministic; plenty for synthetic benchmark data.
function makeRng(seed) {
  let a = seed >>> 0;
  return function rng() {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function gaussian(rng) {
  const u = 1 - rng(); // (0, 1], keeps log() finite
  const v = rng();
  return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v);
}

// Marsaglia-Tsang gamma sampler (shape > 0, scale 1).
function gammaSample(rng, shape) {
  if (shape < 1) {
    const u = rng();
    return gammaSample(rng, shape + 1) * Math.pow(u === 0 ? Number.MIN_VALUE : u, 1 / shape);
  }
  const d = shape - 1 / 3;
  const c = 1 / Math.sqrt(9 * d);
  for (;;) {
    let x;
    let v;
    do {
      x = gaussian(rng);
      v = 1 + c * x;
    } while (v <= 0);
    v = v * v * v;
    const u = rng();
    if (u < 1 - 0.0331 * x * x * x * x) return d * v;
    if (Math.log(u) < 0.5 * x * x + d * (1 - v + Math.log(v))) return d * v;
  }
}

// Poisson: Knuth for small lambda, rounded normal approximation from 50 up
// (fine for synthetic benchmark data).
function poissonSample(rng, lambda) {
  if (lambda <= 0) return 0;
  if (lambda >= 50) return Math.max(0, Math.round(lambda + Math.sqrt(lambda) * gaussian(rng)));
  const limit = Math.exp(-lambda);
  let k = 0;
  let p = 1;
  do {
    k += 1;
    p *= rng();
  } while (p > limit);
  return k - 1;
}

function mean(values) {
  return values.reduce((sum, v) => sum + v, 0) / values.length;
}

// Sample standard deviation (n - 1); 0 for fewer than two values.
function sampleStdDev(values) {
  if (values.length < 2) return 0;
  const m = mean(values);
  return Math.sqrt(values.reduce((sum, v) => sum + (v - m) * (v - m), 0) / (values.length - 1));
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = sorted.length >> 1;
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
}

// Raw (unscaled) median absolute deviation; the engine applies the 0.6745 factor.
function mad(values) {
  const m = median(values);
  return median(values.map((v) => Math.abs(v - m)));
}

function asRankable(score) {
  return score === null || score === undefined || Number.isNaN(score) ? -Infinity : score;
}

// ROC AUC via the rank-sum (Mann-Whitney) form, average ranks for ties.
// 0.5 = no better than chance, 1 = perfect. null if a class is empty.
function rocAuc(scores, labels) {
  const n = scores.length;
  const values = scores.map(asRankable);
  const order = values.map((_, i) => i).sort((i, j) => (values[i] < values[j] ? -1 : values[i] > values[j] ? 1 : 0));
  const ranks = new Array(n);
  let i = 0;
  while (i < n) {
    let j = i;
    while (j + 1 < n && values[order[j + 1]] === values[order[i]]) j += 1;
    const avgRank = (i + j) / 2 + 1;
    for (let k = i; k <= j; k += 1) ranks[order[k]] = avgRank;
    i = j + 1;
  }
  let positives = 0;
  let rankSum = 0;
  for (let k = 0; k < n; k += 1) {
    if (labels[k] === 1) {
      positives += 1;
      rankSum += ranks[k];
    }
  }
  const negatives = n - positives;
  if (positives === 0 || negatives === 0) return null;
  return (rankSum - (positives * (positives + 1)) / 2) / (positives * negatives);
}

// tp/fp/fn/tn from a boolean "flagged" per point, plus derived rates.
// recall = 1 - false-negative rate; fpr = false-positive rate.
function confusion(flagged, labels) {
  let tp = 0;
  let fp = 0;
  let fn = 0;
  let tn = 0;
  for (let i = 0; i < flagged.length; i += 1) {
    if (flagged[i] && labels[i] === 1) tp += 1;
    else if (flagged[i]) fp += 1;
    else if (labels[i] === 1) fn += 1;
    else tn += 1;
  }
  return { tp, fp, fn, tn };
}

function ratesFromCounts({ tp, fp, fn, tn }) {
  const ratio = (a, b) => (b === 0 ? null : a / b);
  const precision = ratio(tp, tp + fp);
  const recall = ratio(tp, tp + fn);
  const f1 = precision === null || recall === null || precision + recall === 0 ? null : (2 * precision * recall) / (precision + recall);
  return { precision, recall, fnr: recall === null ? null : 1 - recall, fpr: ratio(fp, fp + tn), f1 };
}

module.exports = {
  makeRng,
  gaussian,
  gammaSample,
  poissonSample,
  mean,
  sampleStdDev,
  median,
  mad,
  rocAuc,
  confusion,
  ratesFromCounts,
};

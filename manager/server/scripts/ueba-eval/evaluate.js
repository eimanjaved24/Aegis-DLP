// Dev tooling for UEBA detection-quality evaluation -- NOT used by the server.
//
// Runs the REAL pipeline (analyzeBehavior -> detectAnomaly, default
// thresholds) over labelled data and counts false positives and false
// negatives, so the thresholds are judged by outcome rather than by whether
// the code matches its own spec.
//
// Three ways of scoring "how unusual is today's count for this user":
//   plain z        z-score on the user's own training window
//   robust z       median/MAD modified z on the same window
//   z on log1p     z-score of log1p(count), for skewed count data
// For each user the baseline is built from the first `trainDays` values only
// (mean, sample sigma, median, MAD, log1p mean/sigma); every later day is
// scored. The real baseline producer does not exist yet: this is a stand-in
// computing the same statistics.
//
// Operating points (what counts as "the system raised something"):
//   ANOMALOUS               level == ANOMALOUS
//   SUSPICIOUS+             level is SUSPICIOUS or ANOMALOUS
//   ANOMALOUS (above only)  ANOMALOUS and the value was above normal
//     -> the last one shows what two-sided detection costs when the real
//        risk (exfiltration) is an increase
// A point the detector could not judge (INSUFFICIENT_DATA / ZERO_VARIANCE /
// INVALID_INPUT) is never flagged, so an anomaly on such a point is a false
// negative; those are counted separately as "unjudgeable".

'use strict';

const { analyzeBehavior, detectAnomaly, ANOMALY_LEVEL, resolveAnomalyConfig } = require('../../src/lib/ueba');
const { mean, sampleStdDev, median, mad, rocAuc, confusion, ratesFromCounts } = require('./metrics');
const { SCENARIOS, generateScenario } = require('./datasets');

const VARIANTS = Object.freeze([
  { key: 'zscore', label: 'plain z', method: 'zscore', baseline: 'raw' },
  { key: 'robust_z', label: 'robust z (MAD)', method: 'robust_z', baseline: 'raw' },
  { key: 'log_z', label: 'z on log1p', method: 'zscore', baseline: 'log' },
]);

const OPERATING_POINTS = Object.freeze([
  { key: 'anomalous', label: 'ANOMALOUS', flag: (level) => level === ANOMALY_LEVEL.ANOMALOUS },
  {
    key: 'suspicious_plus',
    label: 'SUSPICIOUS+',
    flag: (level) => level === ANOMALY_LEVEL.SUSPICIOUS || level === ANOMALY_LEVEL.ANOMALOUS,
  },
  {
    key: 'anomalous_up',
    label: 'ANOMALOUS, above only',
    flag: (level, direction) => level === ANOMALY_LEVEL.ANOMALOUS && direction === 'above',
  },
]);

const SWEEP_THRESHOLDS = Object.freeze([1.5, 2, 2.5, 3, 3.5, 4, 5]);
const UNJUDGEABLE = new Set([ANOMALY_LEVEL.INSUFFICIENT_DATA, ANOMALY_LEVEL.ZERO_VARIANCE, ANOMALY_LEVEL.INVALID_INPUT]);

function buildBaselines(userId, train) {
  const logTrain = train.map((v) => Math.log1p(v));
  return {
    raw: {
      user_id: userId,
      baseline_mean: mean(train),
      baseline_standard_deviation: sampleStdDev(train),
      sample_count: train.length,
      baseline_median: median(train),
      baseline_mad: mad(train),
    },
    log: {
      user_id: userId,
      baseline_mean: mean(logTrain),
      baseline_standard_deviation: sampleStdDev(logTrain),
      sample_count: train.length,
      baseline_transform: 'log1p',
    },
  };
}

function toTimestamp(day) {
  return day.includes('T') ? day : `${day}T00:00:00Z`;
}

// Scores every test point with every variant. Pure; no randomness.
function evaluateDataset(dataset, { anomalyConfig } = {}) {
  const config = anomalyConfig ? resolveAnomalyConfig(anomalyConfig) : undefined;
  const labels = [];
  const runs = Object.fromEntries(VARIANTS.map((v) => [v.key, { levels: [], directions: [], scores: [] }]));
  let invalid = 0;

  for (const user of dataset) {
    const baselines = buildBaselines(user.user_id, user.train);
    for (const point of user.test) {
      const observation = {
        user_id: user.user_id,
        activity_type: 'daily_activity',
        observed_value: point.value,
        observed_at: toTimestamp(point.day),
      };
      labels.push(point.label);
      for (const variant of VARIANTS) {
        const stat = analyzeBehavior(observation, baselines[variant.baseline], { config: { method: variant.method } });
        const out = detectAnomaly(stat, config ? { config } : {});
        const run = runs[variant.key];
        run.levels.push(out.anomaly_level);
        run.directions.push(out.deviation_direction);
        run.scores.push(out.absolute_score);
        if (out.anomaly_level === ANOMALY_LEVEL.INVALID_INPUT) invalid += 1;
      }
    }
  }
  return { labels, runs, invalid };
}

function summarizeVariant(run, labels) {
  const ops = {};
  for (const op of OPERATING_POINTS) {
    ops[op.key] = confusion(
      run.levels.map((level, i) => op.flag(level, run.directions[i])),
      labels,
    );
  }
  let unjudgeablePositive = 0;
  let unjudgeableNegative = 0;
  run.levels.forEach((level, i) => {
    if (!UNJUDGEABLE.has(level)) return;
    if (labels[i] === 1) unjudgeablePositive += 1;
    else unjudgeableNegative += 1;
  });
  const positives = labels.filter((l) => l === 1).length;
  const sweep = SWEEP_THRESHOLDS.map((t) =>
    confusion(
      run.scores.map((s) => s !== null && s >= t),
      labels,
    ),
  );
  return {
    auc: rocAuc(run.scores, labels),
    ops,
    sweep,
    unjudgeablePositive,
    unjudgeableNegative,
    positives,
    negatives: labels.length - positives,
  };
}

function addCounts(a, b) {
  return { tp: a.tp + b.tp, fp: a.fp + b.fp, fn: a.fn + b.fn, tn: a.tn + b.tn };
}

function meanSd(values) {
  const finite = values.filter((v) => v !== null && Number.isFinite(v));
  if (finite.length === 0) return { mean: null, sd: null };
  const m = finite.reduce((a, b) => a + b, 0) / finite.length;
  const variance = finite.reduce((a, b) => a + (b - m) * (b - m), 0) / finite.length;
  return { mean: m, sd: Math.sqrt(variance) };
}

// Pools several runs (e.g. different seeds): confusion counts are summed,
// AUC is reported as mean +/- sd across runs.
function aggregate(summaries) {
  const zero = { tp: 0, fp: 0, fn: 0, tn: 0 };
  const out = {};
  for (const variant of VARIANTS) {
    const per = summaries.map((s) => s[variant.key]);
    const ops = {};
    for (const op of OPERATING_POINTS) {
      const counts = per.reduce((acc, p) => addCounts(acc, p.ops[op.key]), zero);
      ops[op.key] = { counts, ...ratesFromCounts(counts) };
    }
    const sweep = SWEEP_THRESHOLDS.map((t, i) => {
      const counts = per.reduce((acc, p) => addCounts(acc, p.sweep[i]), zero);
      return { threshold: t, counts, ...ratesFromCounts(counts) };
    });
    out[variant.key] = {
      label: variant.label,
      auc: meanSd(per.map((p) => p.auc)),
      ops,
      sweep,
      unjudgeablePositive: per.reduce((a, p) => a + p.unjudgeablePositive, 0),
      unjudgeableNegative: per.reduce((a, p) => a + p.unjudgeableNegative, 0),
      positives: per.reduce((a, p) => a + p.positives, 0),
      negatives: per.reduce((a, p) => a + p.negatives, 0),
    };
  }
  return out;
}

function summarizeRun(run) {
  return Object.fromEntries(VARIANTS.map((v) => [v.key, summarizeVariant(run.runs[v.key], run.labels)]));
}

function runScenario(name, { seeds, users, trainDays, testDays, anomalyConfig }) {
  const summaries = [];
  let invalid = 0;
  for (const seed of seeds) {
    const run = evaluateDataset(generateScenario(name, { seed, users, trainDays, testDays }), { anomalyConfig });
    invalid += run.invalid;
    summaries.push(summarizeRun(run));
  }
  return {
    name,
    description: SCENARIOS[name].description,
    invalid,
    testDays,
    variants: aggregate(summaries),
  };
}

function runDataset(dataset, { testDays, anomalyConfig } = {}) {
  const run = evaluateDataset(dataset, { anomalyConfig });
  const positives = run.labels.filter((l) => l === 1).length;
  return {
    name: 'dataset',
    description: `${dataset.length} users, ${run.labels.length} scored days, ${positives} labelled anomalous`,
    invalid: run.invalid,
    testDays: testDays || Math.round(run.labels.length / Math.max(1, dataset.length)),
    variants: aggregate([summarizeRun(run)]),
  };
}

const pct = (v) => (v === null ? '  n/a ' : `${(v * 100).toFixed(1).padStart(5)}%`);
const num = (v, d = 2) => (v === null ? ' n/a' : v.toFixed(d));

function formatReport(results, header) {
  const lines = [];
  if (header) lines.push(header, '');
  for (const r of results) {
    lines.push(`## ${r.name}: ${r.description}`);
    if (r.invalid > 0) lines.push(`   WARNING: ${r.invalid} points hit INVALID_INPUT (check the data)`);
    lines.push('');
    lines.push('variant           AUC mean±sd    unjudgeable (anomalies / normal days)');
    for (const v of VARIANTS) {
      const s = r.variants[v.key];
      const auc = s.auc.mean === null ? 'n/a' : `${s.auc.mean.toFixed(3)}±${s.auc.sd.toFixed(3)}`;
      lines.push(
        `${s.label.padEnd(17)} ${auc.padEnd(14)} ${pct(s.positives ? s.unjudgeablePositive / s.positives : null)} / ${pct(
          s.negatives ? s.unjudgeableNegative / s.negatives : null,
        )}`,
      );
    }
    lines.push('');
    lines.push('variant           operating point         recall   miss(FN)  false-alarm rate  precision  false alerts/user/month');
    for (const v of VARIANTS) {
      const s = r.variants[v.key];
      for (const op of OPERATING_POINTS) {
        const o = s.ops[op.key];
        const perMonth = o.fpr === null ? null : o.fpr * 30;
        lines.push(
          `${s.label.padEnd(17)} ${op.label.padEnd(23)} ${pct(o.recall)}  ${pct(o.fnr)}  ${pct(o.fpr).padStart(10)}        ${pct(o.precision)}   ${num(perMonth).padStart(6)}`,
        );
      }
    }
    lines.push('');
    lines.push('threshold sweep, plain z  (flag when |z| >= t):  t    recall   false-alarm rate');
    for (const row of r.variants.zscore.sweep) {
      lines.push(`                                          ${String(row.threshold).padEnd(4)} ${pct(row.recall)}  ${pct(row.fpr).padStart(10)}`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

module.exports = {
  VARIANTS,
  OPERATING_POINTS,
  SWEEP_THRESHOLDS,
  buildBaselines,
  evaluateDataset,
  summarizeRun,
  aggregate,
  runScenario,
  runDataset,
  formatReport,
};

// Dev tooling for UEBA detection-quality evaluation -- NOT used by the server.
//
// A dataset is an array of users:
//   { user_id, train: number[],                         // baseline period, one value per day
//     test: [{ day: 'YYYY-MM-DD', value, label }] }     // label 1 = anomalous day
// Both sources below produce this shape: seeded synthetic scenarios and a
// loader for real daily-count data (e.g. derived from CERT r6.2).
//
// SYNTHETIC RESULTS SHOW HOW THE METHODS BEHAVE UNDER THE STATED ASSUMPTIONS.
// They are not evidence of performance on real users.

'use strict';

const { makeRng, gaussian, gammaSample, poissonSample } = require('./metrics');

// Each scenario states its assumptions in one place.
//   medianRate   median of the per-user daily mean count (lognormal across users)
//   rateSigma    log-scale spread across users (heterogeneous users)
//   dispersion   gamma shape k for day-to-day variation; small k = very skewed
//                counts, large k = close to normal (the daily mean is unchanged)
//   anomalyRate  fraction of test days that are anomalous
//   multiplier   anomalous days are multiplied by a uniform draw from this range
//   poison       baseline contamination: some users get huge spike days INSIDE
//                their training window (an earlier incident, a bad day)
//   drift        benign upward trend in the test window: day d is scaled by
//                1 + drift * (d + 1). Nothing is wrong, but the baseline is stale
const SCENARIOS = Object.freeze({
  near_normal: Object.freeze({
    description: 'Control: high-volume, nearly normal counts (plain z should do well)',
    medianRate: 200,
    rateSigma: 0.4,
    dispersion: 200,
    anomalyRate: 0.05,
    multiplier: [1.3, 1.6],
    poison: null,
    drift: 0,
  }),
  skewed_clean: Object.freeze({
    description: 'Skewed, over-dispersed counts; clean baselines',
    medianRate: 15,
    rateSigma: 0.8,
    dispersion: 3,
    anomalyRate: 0.05,
    multiplier: [3, 6],
    poison: null,
    drift: 0,
  }),
  skewed_poisoned: Object.freeze({
    description: 'Skewed counts; 30% of users have 1-2 huge spike days inside their baseline',
    medianRate: 15,
    rateSigma: 0.8,
    dispersion: 3,
    anomalyRate: 0.05,
    multiplier: [3, 6],
    poison: Object.freeze({ userFraction: 0.3, spikesPerUser: [1, 2], multiplier: [8, 15] }),
    drift: 0,
  }),
  sparse: Object.freeze({
    description: 'Low-volume users (mostly 0-5 events a day): constant or near-constant baselines are common',
    medianRate: 2,
    rateSigma: 1,
    dispersion: 2,
    anomalyRate: 0.05,
    multiplier: [5, 10],
    poison: null,
    drift: 0,
  }),
  drift: Object.freeze({
    description: 'Benign upward drift (+2%/day) on skewed counts: every drift-driven alert is a false positive',
    medianRate: 15,
    rateSigma: 0.8,
    dispersion: 3,
    anomalyRate: 0.05,
    multiplier: [3, 6],
    poison: null,
    drift: 0.02,
  }),
});

function uniform(rng, [lo, hi]) {
  return lo + (hi - lo) * rng();
}

function dayString(dayIndex) {
  return new Date(Date.UTC(2026, 0, 1) + dayIndex * 86400000).toISOString().slice(0, 10);
}

function dailyValue(rng, rate, dispersion, factor) {
  const noise = gammaSample(rng, dispersion) / dispersion; // mean 1
  return poissonSample(rng, rate * noise * factor);
}

function generateScenario(name, { seed, users = 200, trainDays = 20, testDays = 40 }) {
  const scenario = SCENARIOS[name];
  if (!scenario) throw new Error(`unknown scenario: ${name}`);
  const rng = makeRng(seed);
  const dataset = [];

  for (let u = 0; u < users; u += 1) {
    const rate = scenario.medianRate * Math.exp(scenario.rateSigma * gaussian(rng));
    const train = [];
    for (let d = 0; d < trainDays; d += 1) train.push(dailyValue(rng, rate, scenario.dispersion, 1));

    if (scenario.poison && rng() < scenario.poison.userFraction) {
      const [minSpikes, maxSpikes] = scenario.poison.spikesPerUser;
      const spikes = minSpikes + Math.floor(rng() * (maxSpikes - minSpikes + 1));
      for (let s = 0; s < spikes; s += 1) {
        const at = Math.floor(rng() * trainDays);
        train[at] = dailyValue(rng, rate, scenario.dispersion, uniform(rng, scenario.poison.multiplier));
      }
    }

    const test = [];
    for (let d = 0; d < testDays; d += 1) {
      const anomalous = rng() < scenario.anomalyRate;
      const factor = (anomalous ? uniform(rng, scenario.multiplier) : 1) * (1 + scenario.drift * (d + 1));
      test.push({
        day: dayString(trainDays + d),
        value: dailyValue(rng, rate, scenario.dispersion, factor),
        label: anomalous ? 1 : 0,
      });
    }
    dataset.push({ user_id: `user-${String(u).padStart(4, '0')}`, train, test });
  }
  return dataset;
}

// Minimal CSV loader (comma separated, no quoted fields) for real data.
// Required header columns: user_id, day (ISO date or timestamp), value, label (0/1).
// Per user, rows are sorted by day; the first `trainDays` rows form the
// baseline (labels in that period are ignored, as a real baseline can't know
// which of its days were bad) and the rest are scored. Users with fewer than
// trainDays + 1 rows are skipped and counted.
function parseCsvDataset(text, { trainDays }) {
  const lines = text.split(/\r?\n/).filter((line) => line.trim().length > 0);
  if (lines.length < 2) throw new Error('csv: needs a header and at least one data row');
  const header = lines[0].split(',').map((h) => h.trim());
  const col = {};
  for (const name of ['user_id', 'day', 'value', 'label']) {
    col[name] = header.indexOf(name);
    if (col[name] === -1) throw new Error(`csv: missing required column "${name}"`);
  }

  const byUser = new Map();
  for (let i = 1; i < lines.length; i += 1) {
    const cells = lines[i].split(',').map((c) => c.trim());
    const userId = cells[col.user_id];
    const day = cells[col.day];
    const valueText = cells[col.value];
    const labelText = cells[col.label];
    const value = valueText === undefined || valueText === '' ? NaN : Number(valueText);
    if (!userId || !day) throw new Error(`csv line ${i + 1}: missing user_id or day`);
    if (!Number.isFinite(value)) throw new Error(`csv line ${i + 1}: value is not a finite number`);
    if (labelText !== '0' && labelText !== '1') throw new Error(`csv line ${i + 1}: label must be 0 or 1`);
    if (!byUser.has(userId)) byUser.set(userId, []);
    byUser.get(userId).push({ day, value, label: Number(labelText) });
  }

  const dataset = [];
  let skippedUsers = 0;
  for (const [userId, rows] of byUser) {
    rows.sort((a, b) => (a.day < b.day ? -1 : a.day > b.day ? 1 : 0));
    if (rows.length <= trainDays) {
      skippedUsers += 1;
      continue;
    }
    dataset.push({
      user_id: userId,
      train: rows.slice(0, trainDays).map((r) => r.value),
      test: rows.slice(trainDays),
    });
  }
  return { dataset, skippedUsers };
}

module.exports = { SCENARIOS, generateScenario, parseCsvDataset };

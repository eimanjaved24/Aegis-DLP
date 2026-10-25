const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const {
  makeRng,
  poissonSample,
  gammaSample,
  rocAuc,
  confusion,
  ratesFromCounts,
  mean,
  sampleStdDev,
  median,
  mad,
} = require('../scripts/ueba-eval/metrics');
const { SCENARIOS, generateScenario, parseCsvDataset } = require('../scripts/ueba-eval/datasets');
const {
  VARIANTS,
  OPERATING_POINTS,
  evaluateDataset,
  summarizeRun,
  runScenario,
  runDataset,
  formatReport,
} = require('../scripts/ueba-eval/evaluate');

const CLI = path.join(__dirname, '..', 'scripts', 'ueba-evaluate.js');

describe('metrics: seeded randomness', () => {
  test('the same seed gives the same sequence, different seeds differ, values are in [0, 1)', () => {
    const a = makeRng(7);
    const b = makeRng(7);
    const c = makeRng(8);
    const seqA = Array.from({ length: 50 }, () => a());
    assert.deepEqual(seqA, Array.from({ length: 50 }, () => b()));
    assert.notDeepEqual(seqA, Array.from({ length: 50 }, () => c()));
    for (const v of seqA) assert.ok(v >= 0 && v < 1);
  });
  test('Poisson and gamma samplers have the right mean', () => {
    const rng = makeRng(42);
    const avg = (n, f) => Array.from({ length: n }, f).reduce((s, v) => s + v, 0) / n;
    assert.ok(Math.abs(avg(20000, () => poissonSample(rng, 4)) - 4) < 0.1);
    assert.ok(Math.abs(avg(20000, () => poissonSample(rng, 120)) - 120) < 1);
    assert.ok(Math.abs(avg(20000, () => gammaSample(rng, 3)) - 3) < 0.1);
    assert.ok(Math.abs(avg(20000, () => gammaSample(rng, 0.5)) - 0.5) < 0.05);
    assert.equal(poissonSample(rng, 0), 0);
  });
});

describe('metrics: summary statistics', () => {
  test('mean, sample sigma, median, MAD', () => {
    assert.equal(mean([1, 2, 3, 4]), 2.5);
    assert.ok(Math.abs(sampleStdDev([2, 4, 4, 4, 5, 5, 7, 9]) - 2.138089935299395) < 1e-12);
    assert.equal(sampleStdDev([5]), 0);
    assert.equal(median([3, 1, 2]), 2);
    assert.equal(median([4, 1, 3, 2]), 2.5);
    assert.equal(mad([1, 1, 2, 2, 4, 6, 9]), 1); // median 2, deviations 1,1,0,0,2,4,7 -> median 1
  });
});

describe('metrics: ROC AUC', () => {
  test('perfect separation is 1, reversed is 0, no information is 0.5', () => {
    assert.equal(rocAuc([1, 2, 3, 4], [0, 0, 1, 1]), 1);
    assert.equal(rocAuc([4, 3, 2, 1], [0, 0, 1, 1]), 0);
    assert.equal(rocAuc([5, 5, 5, 5], [0, 1, 0, 1]), 0.5);
  });
  test('a hand-computed mixed case', () => {
    // positives 3 and 1, negatives 2 and 0.5: pairs where pos > neg = 3/4... 3>2,3>0.5,1>0.5 yes; 1>2 no -> 3/4
    assert.equal(rocAuc([3, 1, 2, 0.5], [1, 1, 0, 0]), 0.75);
  });
  test('ties count half', () => {
    assert.equal(rocAuc([2, 2], [1, 0]), 0.5);
  });
  test('points with no score (null) rank below every scored point', () => {
    assert.equal(rocAuc([null, 1, 2], [1, 0, 0]), 0);
    assert.equal(rocAuc([null, null, 1], [0, 0, 1]), 1);
    assert.equal(rocAuc([null, undefined, NaN], [1, 0, 0]), 0.5);
  });
  test('undefined when a class is missing', () => {
    assert.equal(rocAuc([1, 2], [0, 0]), null);
    assert.equal(rocAuc([1, 2], [1, 1]), null);
  });
});

describe('metrics: confusion and rates', () => {
  test('counts', () => {
    assert.deepEqual(confusion([true, true, false, false, true], [1, 0, 1, 0, 1]), { tp: 2, fp: 1, fn: 1, tn: 1 });
  });
  test('rates, including recall + miss rate = 1', () => {
    const r = ratesFromCounts({ tp: 8, fp: 2, fn: 2, tn: 88 });
    assert.equal(r.precision, 0.8);
    assert.equal(r.recall, 0.8);
    assert.ok(Math.abs(r.fnr - 0.2) < 1e-12);
    assert.ok(Math.abs(r.fpr - 2 / 90) < 1e-12);
    assert.ok(Math.abs(r.f1 - 0.8) < 1e-12);
  });
  test('undefined rates are null, not NaN', () => {
    const r = ratesFromCounts({ tp: 0, fp: 0, fn: 0, tn: 0 });
    assert.deepEqual(r, { precision: null, recall: null, fnr: null, fpr: null, f1: null });
  });
});

describe('datasets: synthetic scenarios', () => {
  const opts = { seed: 3, users: 60, trainDays: 20, testDays: 40 };
  test('has the five scenarios', () => {
    assert.deepEqual(Object.keys(SCENARIOS).sort(), ['drift', 'near_normal', 'skewed_clean', 'skewed_poisoned', 'sparse']);
  });
  test('shape and determinism', () => {
    const a = generateScenario('skewed_clean', opts);
    assert.equal(a.length, 60);
    assert.equal(a[0].train.length, 20);
    assert.equal(a[0].test.length, 40);
    assert.deepEqual(a, generateScenario('skewed_clean', opts));
    assert.notDeepEqual(a, generateScenario('skewed_clean', { ...opts, seed: 4 }));
    for (const u of a) for (const v of [...u.train, ...u.test.map((t) => t.value)]) assert.ok(Number.isInteger(v) && v >= 0);
  });
  test('about the stated share of test days are labelled anomalous, and anomalies are larger', () => {
    const data = generateScenario('skewed_clean', { ...opts, users: 200 });
    const points = data.flatMap((u) => u.test);
    const share = points.filter((p) => p.label === 1).length / points.length;
    assert.ok(share > 0.03 && share < 0.07, `share ${share}`);
    const avg = (arr) => arr.reduce((s, p) => s + p.value, 0) / arr.length;
    assert.ok(avg(points.filter((p) => p.label === 1)) > 2 * avg(points.filter((p) => p.label === 0)));
  });
  test('the poisoned scenario puts spikes in training windows, the clean one does not', () => {
    const maxRatio = (data) => {
      let hits = 0;
      for (const u of data) {
        const m = median(u.train);
        if (Math.max(...u.train) > Math.max(25, 6 * m)) hits += 1;
      }
      return hits / data.length;
    };
    const clean = maxRatio(generateScenario('skewed_clean', { ...opts, users: 200 }));
    const poisoned = maxRatio(generateScenario('skewed_poisoned', { ...opts, users: 200 }));
    assert.ok(poisoned > clean + 0.1, `clean ${clean}, poisoned ${poisoned}`);
  });
  test('the drift scenario trends upward over the test window, the others do not', () => {
    const trend = (name) => {
      const days = generateScenario(name, { ...opts, users: 200 }).map((u) => u.test.filter((t) => t.label === 0).map((t) => t.value));
      const early = days.flatMap((d) => d.slice(0, 8));
      const late = days.flatMap((d) => d.slice(-8));
      return mean(late) / mean(early);
    };
    assert.ok(trend('drift') > 1.4);
    assert.ok(trend('skewed_clean') < 1.2);
  });
  test('unknown scenario throws', () => {
    assert.throws(() => generateScenario('nope', opts), /unknown scenario/);
  });
});

describe('datasets: CSV loader', () => {
  const csv = [
    'user_id,day,value,label',
    'u1,2026-01-03,30,1',
    'u1,2026-01-01,10,0',
    'u1,2026-01-02,12,0',
    'u1,2026-01-04,11,0',
    'u2,2026-01-01,5,0',
    '',
  ].join('\r\n');

  test('sorts by day, splits baseline from scored days, skips short users', () => {
    const { dataset, skippedUsers } = parseCsvDataset(csv, { trainDays: 2 });
    assert.equal(skippedUsers, 1); // u2 has 1 row
    assert.equal(dataset.length, 1);
    assert.deepEqual(dataset[0].train, [10, 12]); // sorted: 01, 02
    assert.deepEqual(dataset[0].test, [
      { day: '2026-01-03', value: 30, label: 1 },
      { day: '2026-01-04', value: 11, label: 0 },
    ]);
  });
  test('column order does not matter', () => {
    const { dataset } = parseCsvDataset('label,value,day,user_id\n0,5,2026-01-01,u\n1,9,2026-01-02,u', { trainDays: 1 });
    assert.deepEqual(dataset[0].test, [{ day: '2026-01-02', value: 9, label: 1 }]);
  });
  test('rejects malformed data with the line number, never guessing', () => {
    assert.throws(() => parseCsvDataset('user_id,day,value\nu,2026-01-01,5', { trainDays: 1 }), /missing required column "label"/);
    assert.throws(() => parseCsvDataset('user_id,day,value,label\nu,2026-01-01,abc,0', { trainDays: 1 }), /line 2: value is not a finite number/);
    assert.throws(() => parseCsvDataset('user_id,day,value,label\nu,2026-01-01,,0', { trainDays: 1 }), /line 2/);
    assert.throws(() => parseCsvDataset('user_id,day,value,label\nu,2026-01-01,Infinity,0', { trainDays: 1 }), /line 2/);
    assert.throws(() => parseCsvDataset('user_id,day,value,label\nu,2026-01-01,5,2', { trainDays: 1 }), /line 2: label must be 0 or 1/);
    assert.throws(() => parseCsvDataset('user_id,day,value,label\n,2026-01-01,5,0', { trainDays: 1 }), /line 2: missing user_id or day/);
    assert.throws(() => parseCsvDataset('user_id,day,value,label', { trainDays: 1 }), /header and at least one data row/);
  });
});

describe('evaluation', () => {
  test('hand-made dataset: an obvious spike is flagged ANOMALOUS and counted as a true positive', () => {
    const train = [10, 12, 11, 9, 10, 11, 13, 10, 12, 11];
    const dataset = [
      {
        user_id: 'u1',
        train,
        test: [
          { day: '2026-02-01', value: 11, label: 0 },
          { day: '2026-02-02', value: 80, label: 1 },
        ],
      },
    ];
    const summary = summarizeRun(evaluateDataset(dataset));
    const plain = summary.zscore.ops.anomalous;
    assert.deepEqual(plain, { tp: 1, fp: 0, fn: 0, tn: 1 });
    assert.equal(summary.zscore.auc, 1);
  });
  test('a constant baseline makes the anomaly unjudgeable, and it is counted as a miss, not hidden', () => {
    const dataset = [
      { user_id: 'u1', train: new Array(10).fill(5), test: [{ day: '2026-02-01', value: 500, label: 1 }, { day: '2026-02-02', value: 5, label: 0 }] },
    ];
    const s = summarizeRun(evaluateDataset(dataset)).zscore;
    assert.equal(s.unjudgeablePositive, 1);
    assert.equal(s.unjudgeableNegative, 1);
    assert.deepEqual(s.ops.anomalous, { tp: 0, fp: 0, fn: 1, tn: 1 });
  });
  test('confusion counts always add up to the number of scored points', () => {
    const data = generateScenario('skewed_clean', { seed: 5, users: 40, trainDays: 20, testDays: 30 });
    const run = evaluateDataset(data);
    const summary = summarizeRun(run);
    for (const v of VARIANTS) {
      for (const op of OPERATING_POINTS) {
        const c = summary[v.key].ops[op.key];
        assert.equal(c.tp + c.fp + c.fn + c.tn, run.labels.length);
      }
    }
  });
  test('flagging more liberally never lowers recall (SUSPICIOUS+ is a superset of ANOMALOUS)', () => {
    const summary = summarizeRun(evaluateDataset(generateScenario('skewed_clean', { seed: 6, users: 60, trainDays: 20, testDays: 30 })));
    for (const v of VARIANTS) {
      const strict = summary[v.key].ops.anomalous;
      const loose = summary[v.key].ops.suspicious_plus;
      assert.ok(loose.tp >= strict.tp);
      assert.ok(loose.fp >= strict.fp);
      assert.ok(summary[v.key].ops.anomalous_up.tp <= strict.tp);
    }
  });
  test('the threshold sweep is monotone: a higher threshold never adds alerts', () => {
    const summary = summarizeRun(evaluateDataset(generateScenario('skewed_clean', { seed: 7, users: 60, trainDays: 20, testDays: 30 })));
    const sweep = summary.zscore.sweep;
    for (let i = 1; i < sweep.length; i += 1) {
      assert.ok(sweep[i].tp <= sweep[i - 1].tp);
      assert.ok(sweep[i].fp <= sweep[i - 1].fp);
    }
  });
  test('custom thresholds reach the detector (a very high bar flags nothing)', () => {
    const data = generateScenario('near_normal', { seed: 8, users: 40, trainDays: 20, testDays: 30 });
    const strict = summarizeRun(evaluateDataset(data, { anomalyConfig: { thresholds: { zscore: { suspicious: 50, anomalous: 60 } } } }));
    assert.equal(strict.zscore.ops.suspicious_plus.tp + strict.zscore.ops.suspicious_plus.fp, 0);
  });
  test('a run is reproducible', () => {
    const args = { seeds: [1, 2], users: 30, trainDays: 20, testDays: 20 };
    assert.deepEqual(runScenario('sparse', args), runScenario('sparse', args));
  });
  test('sanity on the control scenario: plain z separates well, and robust z is unjudgeable on sparse data', () => {
    const control = runScenario('near_normal', { seeds: [1, 2, 3], users: 80, trainDays: 20, testDays: 30 });
    assert.ok(control.variants.zscore.auc.mean > 0.95);
    assert.ok(control.variants.zscore.ops.anomalous.fpr < 0.03);
    const sparse = runScenario('sparse', { seeds: [1, 2, 3], users: 80, trainDays: 20, testDays: 30 });
    assert.ok(sparse.variants.robust_z.unjudgeablePositive > 0);
    assert.ok(sparse.variants.robust_z.unjudgeablePositive > sparse.variants.zscore.unjudgeablePositive);
  });
  test('no point in any scenario hits INVALID_INPUT', () => {
    for (const name of Object.keys(SCENARIOS)) {
      assert.equal(runScenario(name, { seeds: [1], users: 30, trainDays: 20, testDays: 20 }).invalid, 0, name);
    }
  });
  test('runDataset works on a loaded dataset', () => {
    const data = generateScenario('near_normal', { seed: 9, users: 30, trainDays: 20, testDays: 20 });
    const r = runDataset(data);
    assert.equal(r.name, 'dataset');
    assert.match(r.description, /30 users/);
  });
  test('the report names every scenario and variant and never prints NaN', () => {
    const results = ['near_normal', 'drift'].map((n) => runScenario(n, { seeds: [1], users: 30, trainDays: 20, testDays: 20 }));
    const text = formatReport(results, 'header');
    for (const word of ['near_normal', 'drift', 'plain z', 'robust z', 'z on log1p', 'threshold sweep', 'header']) assert.ok(text.includes(word), word);
    assert.doesNotMatch(text, /NaN|undefined|Infinity/);
  });
});

describe('command line', () => {
  test('--json output parses and covers the requested scenario', () => {
    const out = execFileSync(process.execPath, [CLI, '--scenario', 'near_normal', '--seeds', '1', '--users', '20', '--json'], { encoding: 'utf8' });
    const parsed = JSON.parse(out);
    assert.equal(parsed.length, 1);
    assert.equal(parsed[0].name, 'near_normal');
  });
  test('bad options exit non-zero with a message', () => {
    for (const args of [['--scenario', 'nope'], ['--seeds', '0'], ['--bogus'], ['--users']]) {
      const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' });
      assert.equal(r.status, 1, args.join(' '));
      assert.match(r.stderr, /\[ueba-evaluate\]/);
    }
  });
});

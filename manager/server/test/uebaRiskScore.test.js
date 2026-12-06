// UEBA user risk score -- the pure scoring engine (src/lib/ueba/risk/riskScore.js).
// Synthetic evidence only.

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const { computeUserRisk, familyOf } = require('../src/lib/ueba/risk/riskScore');
const { resolveRiskConfig, configHash, RISK_SCORING_VERSION } = require('../src/lib/ueba/risk/riskConfig');
const { makeRng } = require('../scripts/ueba-eval/metrics');
const { AS_OF, FIXED_CLOCK, idFactory, daysBefore, flaggedRow, episode, inputs } = require('./helpers/uebaRiskFixtures');

const CONFIG = resolveRiskConfig();
const score = (inp, config = CONFIG) => computeUserRisk(inp, config, { now: FIXED_CLOCK });
const curve = (raw) => Math.round(100 * (1 - Math.exp(-raw / CONFIG.curveK)));

describe('risk score: no evidence is never invented', () => {
  test('observed, nothing flagged: scored 0, low', () => {
    const r = score(inputs());
    assert.equal(r.status, 'scored');
    assert.equal(r.score, 0);
    assert.equal(r.risk_level, 'low');
    assert.equal(r.raw_score, 0);
  });

  test('nothing classified in the window: insufficient_data, no score at all', () => {
    const r = score(inputs({ classified_count: 0 }));
    assert.equal(r.status, 'insufficient_data');
    assert.equal(r.score, null);
    assert.equal(r.risk_level, null);
    assert.equal(r.raw_score, 0);
    assert.equal(r.persistent_episode_count, 0);
  });

  test('a persistent episode alone counts as observed', () => {
    const id = idFactory();
    const r = score(inputs({ classified_count: 0, episodes: [episode(id)] }));
    assert.equal(r.status, 'scored');
    assert.equal(r.score, curve(CONFIG.persistenceWeight));
  });

  test('flagged rows with an inconsistent classified count of 0 are still scored', () => {
    const id = idFactory();
    const r = score(inputs({ classified_count: 0, flagged: [flaggedRow(id)] }));
    assert.equal(r.status, 'scored');
    assert.equal(r.classified_count, 1);
  });
});

describe('risk score: each factor', () => {
  test('one fresh ANOMALOUS row at its threshold with a full baseline: raw 1', () => {
    const id = idFactory();
    const r = score(inputs({ flagged: [flaggedRow(id)] }));
    assert.equal(r.raw_score, 1);
    assert.equal(r.score, curve(1));
    assert.equal(r.score, 18);
    assert.equal(r.risk_level, 'low');
    assert.equal(r.anomalous_count, 1);
    assert.equal(r.flagged_count, 1);
  });

  test('severity: SUSPICIOUS weighs levelWeights.SUSPICIOUS, magnitude is |score| / anomalous threshold', () => {
    const id = idFactory();
    const r = score(inputs({ flagged: [flaggedRow(id, { anomaly_level: 'SUSPICIOUS', absolute_score: 2.4 })] }));
    assert.ok(Math.abs(r.raw_score - 0.4 * (2.4 / 3)) < 1e-12);
    assert.equal(r.suspicious_count, 1);
  });

  test('severity: magnitude is capped', () => {
    const id = idFactory();
    const r = score(inputs({ flagged: [flaggedRow(id, { absolute_score: 300 })] }));
    assert.equal(r.raw_score, CONFIG.magnitudeCap);
  });

  test('confidence: sample_count / fullConfidenceSamples, capped at 1; unknown counts 0 and is reported', () => {
    const id = idFactory();
    const thin = score(inputs({ flagged: [flaggedRow(id, { sample_count: 7 })] }));
    assert.ok(Math.abs(thin.raw_score - 7 / 21) < 1e-12);
    const unknown = score(inputs({ flagged: [flaggedRow(id, { sample_count: null })] }));
    assert.equal(unknown.raw_score, 0);
    assert.equal(unknown.components.unknown_confidence, 1);
  });

  test('recency: halves every halfLifeDays', () => {
    const id = idFactory();
    const r = score(inputs({ flagged: [flaggedRow(id, { occurred_at: daysBefore(7) })] }));
    assert.ok(Math.abs(r.raw_score - 0.5) < 1e-12);
  });

  test('frequency: more anomalies, more risk, up to the family cap', () => {
    const id = idFactory();
    const two = score(inputs({ flagged: [flaggedRow(id), flaggedRow(id, { activity_type: 'file_access:type:docx' })] }));
    assert.equal(two.raw_score, 2);
    const many = [];
    for (let i = 0; i < 40; i += 1) many.push(flaggedRow(id, { activity_type: `file_access:type:t${i}` }));
    const capped = score(inputs({ flagged: many }));
    assert.equal(capped.raw_score, CONFIG.familyCap);
    assert.equal(capped.components.families[0].capped, true);
    assert.equal(capped.components.families[0].uncapped, 40);
  });

  test('aggregate families count at aggregateFamilyWeight and never add diversity', () => {
    const id = idFactory();
    const r = score(inputs({ flagged: [flaggedRow(id), flaggedRow(id, { activity_type: 'overall_activity' }), flaggedRow(id, { activity_type: 'daily_activity' })] }));
    assert.equal(r.diversity_multiplier, 1);
    assert.equal(r.raw_score, 1 + 0.5 + 0.5);
    assert.equal(r.family_count, 3);
    assert.equal(r.components.specific_family_count, 1);
  });

  test('persistence: one weight per family with a persistent episode, not per episode', () => {
    const id = idFactory();
    const one = score(inputs({ episodes: [episode(id)] }));
    const two = score(inputs({ episodes: [episode(id), episode(id, { activity_type: 'file_access:type:docx' })] }));
    assert.equal(one.persistence_component, CONFIG.persistenceWeight);
    assert.equal(two.persistence_component, CONFIG.persistenceWeight);
    assert.equal(two.persistent_episode_count, 2);
  });

  test('diversity: each extra specific family adds diversityStep, up to diversityCap', () => {
    const id = idFactory();
    const fams = ['file_access', 'clipboard_activity', 'application_usage', 'after_hours_activity', 'customer_profile_access', 'x1', 'x2'];
    const two = score(inputs({ flagged: fams.slice(0, 2).map((f) => flaggedRow(id, { activity_type: f })) }));
    assert.ok(Math.abs(two.diversity_multiplier - 1.15) < 1e-12);
    assert.ok(Math.abs(two.raw_score - 2 * 1.15) < 1e-12);
    const all = score(inputs({ flagged: fams.map((f) => flaggedRow(id, { activity_type: f })) }));
    assert.equal(all.diversity_multiplier, CONFIG.diversityCap);
  });

  test('calibration scenarios land in the documented bands', () => {
    const id = idFactory();
    const fa = (d) => flaggedRow(id, { occurred_at: daysBefore(d) });
    const persistent = score(inputs({ flagged: [fa(0), fa(1), fa(2)], episodes: [episode(id)] }));
    assert.equal(persistent.score, 57);
    assert.equal(persistent.risk_level, 'high');
    const plusOther = score(inputs({ flagged: [fa(0), fa(1), fa(2), flaggedRow(id, { activity_type: 'clipboard_activity' })], episodes: [episode(id)] }));
    assert.equal(plusOther.risk_level, 'high');
    const cl = (d) => flaggedRow(id, { activity_type: 'clipboard_activity', occurred_at: daysBefore(d) });
    const wide = score(inputs({
      flagged: [fa(0), fa(1), fa(2), cl(0), cl(1), cl(2), flaggedRow(id, { activity_type: 'after_hours_activity' })],
      episodes: [episode(id), episode(id, { activity_type: 'clipboard_activity' })],
    }));
    assert.equal(wide.risk_level, 'critical');
  });
});

describe('risk score: window, persistence-as-of and bad rows', () => {
  test('rows outside (window_start, as_of] are skipped and reported', () => {
    const id = idFactory();
    const r = score(inputs({
      flagged: [
        flaggedRow(id, { occurred_at: daysBefore(14) }), // == window_start: excluded
        flaggedRow(id, { occurred_at: '2026-10-20T00:00:00.001Z' }), // after as_of
        flaggedRow(id, { occurred_at: daysBefore(13.99) }),
      ],
    }));
    assert.equal(r.flagged_count, 1);
    assert.equal(r.components.skipped.outside_window, 2);
  });

  test('an episode closed by as_of, or made persistent by later evidence, does not count', () => {
    const id = idFactory();
    const r = score(inputs({
      episodes: [
        episode(id, { closed_at: daysBefore(1) }),
        episode(id, { closed_at: AS_OF }),
        episode(id, { persistence_trigger_at: '2026-10-21T00:00:00Z' }),
        episode(id, { closed_at: '2026-10-20T05:00:00Z' }), // closed after as_of: still counts
      ],
    }));
    assert.equal(r.persistent_episode_count, 1);
  });

  test('malformed rows are skipped, never thrown on, never counted', () => {
    const id = idFactory();
    const bad = [
      null, 'x', [], {},
      flaggedRow(id, { id: 'not-a-uuid' }),
      flaggedRow(id, { anomaly_level: 'NORMAL' }),
      flaggedRow(id, { anomaly_level: 'INSUFFICIENT_DATA' }),
      flaggedRow(id, { absolute_score: NaN }),
      flaggedRow(id, { absolute_score: -1 }),
      flaggedRow(id, { threshold_anomalous: 0 }),
      flaggedRow(id, { occurred_at: 'yesterday' }),
      flaggedRow(id, { activity_type: '' }),
    ];
    const r = score(inputs({ flagged: bad, episodes: [null, episode(id, { persistence_trigger_at: null })] }));
    assert.equal(r.flagged_count, 0);
    assert.equal(r.components.skipped.invalid_row, bad.length + 2);
    assert.equal(r.score, 0);
  });

  test('bad inputs or config are programmer errors', () => {
    assert.throws(() => score(null), TypeError);
    assert.throws(() => score(inputs({ user_id: '' })), TypeError);
    assert.throws(() => score(inputs({ window_start: AS_OF })), TypeError);
    assert.throws(() => score(inputs({ classified_count: -1 })), TypeError);
    assert.throws(() => score(inputs({ flagged: 'x' })), TypeError);
    assert.throws(() => computeUserRisk(inputs(), null), TypeError);
    assert.throws(() => computeUserRisk(inputs(), CONFIG, { now: () => 'x' }), TypeError);
  });
});

describe('risk score: duplicates cannot inflate', () => {
  test('the same anomaly id twice counts once (case-insensitive)', () => {
    const id = idFactory();
    const row = flaggedRow(id);
    const once = score(inputs({ flagged: [row] }));
    // flagged_total is what the database counted: distinct stored rows
    const twice = score(inputs({ flagged: [row, { ...row }, { ...row, id: row.id.toUpperCase() }], flagged_total: 1 }));
    assert.equal(twice.raw_score, once.raw_score);
    assert.equal(twice.evidence_hash, once.evidence_hash);
    assert.equal(twice.components.skipped.duplicate, 2);
  });

  test('the same episode twice counts once', () => {
    const id = idFactory();
    const ep = episode(id);
    assert.equal(score(inputs({ episodes: [ep, { ...ep }] })).persistent_episode_count, 1);
  });
});

describe('risk score: explanation and identity', () => {
  test('components explain the score and are bounded', () => {
    const id = idFactory();
    const flagged = [];
    for (let i = 0; i < 60; i += 1) flagged.push(flaggedRow(id, { activity_type: `fam${i % 20}:m${i}`, occurred_at: daysBefore(i % 10) }));
    const r = score(inputs({ flagged, episodes: [episode(id)] }));
    const c = r.components;
    assert.equal(c.scoring_version, RISK_SCORING_VERSION);
    assert.ok(c.top_contributors.length <= 10);
    assert.ok(c.families.length <= 16);
    assert.ok(Buffer.byteLength(JSON.stringify(c)) <= 8192, 'fits the 8 KB column limit');
    // contributors are sorted by contribution and reference stored ids
    for (let i = 1; i < c.top_contributors.length; i += 1) {
      assert.ok(c.top_contributors[i - 1].contribution >= c.top_contributors[i].contribution);
    }
    assert.ok(c.top_contributors.every((t) => /^[0-9a-f-]{36}$/.test(t.anomaly_result_id)));
  });

  test('the snapshot carries version, config hash and the bands it was decided on', () => {
    const r = score(inputs());
    assert.equal(r.scoring_version, 1);
    assert.equal(r.config_hash, configHash(CONFIG));
    assert.deepEqual([r.threshold_medium, r.threshold_high, r.threshold_critical], [25, 50, 75]);
    assert.equal(r.calculated_at, '2026-10-20T06:00:00.000Z');
    assert.match(r.evidence_hash, /^[0-9a-f]{64}$/);
  });

  test('custom bands change the level, not the score', () => {
    const id = idFactory();
    const inp = inputs({ flagged: [flaggedRow(id)] });
    const strict = score(inp, resolveRiskConfig({ levels: { medium: 10, high: 15, critical: 18 } }));
    assert.equal(strict.score, score(inp).score);
    assert.equal(strict.risk_level, 'critical');
  });

  test('evidence hash ignores the clock and row order but not the evidence', () => {
    const id = idFactory();
    const rows = [flaggedRow(id), flaggedRow(id, { activity_type: 'clipboard_activity' })];
    const a = computeUserRisk(inputs({ flagged: rows }), CONFIG, { now: () => new Date('2026-10-20T01:00:00Z') });
    const b = computeUserRisk(inputs({ flagged: [...rows].reverse() }), CONFIG, { now: () => new Date('2026-10-21T01:00:00Z') });
    assert.equal(a.evidence_hash, b.evidence_hash);
    const c = score(inputs({ flagged: [rows[0]] }));
    assert.notEqual(c.evidence_hash, a.evidence_hash);
  });

  test('family is the activity type up to the first ":" or "#"', () => {
    assert.equal(familyOf('file_access'), 'file_access');
    assert.equal(familyOf('application_usage:app:excel.exe'), 'application_usage');
    assert.equal(familyOf('file_access:type:verylong#0123456789abcdef'), 'file_access');
    assert.equal(familyOf('abc#0123'), 'abc');
  });
});

describe('risk score: properties over seeded random evidence', () => {
  const FAMILIES = ['file_access', 'application_usage', 'clipboard_activity', 'after_hours_activity', 'overall_activity', 'daily_activity', 'customer_profile_access'];
  function randomInputs(rng, id) {
    const flagged = [];
    const n = Math.floor(rng() * 25);
    for (let i = 0; i < n; i += 1) {
      const fam = FAMILIES[Math.floor(rng() * FAMILIES.length)];
      flagged.push(flaggedRow(id, {
        activity_type: rng() < 0.5 ? fam : `${fam}:m${Math.floor(rng() * 5)}`,
        occurred_at: daysBefore(rng() * 13.9),
        anomaly_level: rng() < 0.5 ? 'SUSPICIOUS' : 'ANOMALOUS',
        absolute_score: 2 + rng() * 8,
        sample_count: rng() < 0.1 ? null : Math.floor(rng() * 40),
      }));
    }
    const episodes = [];
    const m = Math.floor(rng() * 3);
    for (let i = 0; i < m; i += 1) episodes.push(episode(id, { activity_type: FAMILIES[Math.floor(rng() * FAMILIES.length)] }));
    return inputs({ flagged, episodes, classified_count: n + Math.floor(rng() * 50) });
  }

  test('score is an integer in 0..100, level matches the bands, deterministic, order-independent', () => {
    const rng = makeRng(20261206);
    for (let k = 0; k < 600; k += 1) {
      const id = idFactory(String(k % 10));
      const inp = randomInputs(rng, id);
      const r = score(inp);
      if (r.status === 'scored') {
        assert.ok(Number.isInteger(r.score) && r.score >= 0 && r.score <= 100);
        const expected = r.score >= 75 ? 'critical' : r.score >= 50 ? 'high' : r.score >= 25 ? 'medium' : 'low';
        assert.equal(r.risk_level, expected);
      }
      assert.ok(r.raw_score >= 0 && Number.isFinite(r.raw_score));
      assert.equal(r.flagged_count, r.anomalous_count + r.suspicious_count);
      const again = score(inp);
      assert.equal(again.score, r.score);
      assert.equal(again.raw_score, r.raw_score);
      const shuffled = { ...inp, flagged: [...inp.flagged].sort(() => rng() - 0.5), episodes: [...inp.episodes].reverse() };
      const s = score(shuffled);
      assert.equal(s.raw_score, r.raw_score, 'summation order must not matter');
      assert.equal(s.evidence_hash, r.evidence_hash);
    }
  });

  test('monotonic: adding evidence never lowers the score', () => {
    const rng = makeRng(77);
    for (let k = 0; k < 400; k += 1) {
      const id = idFactory(String(k % 10));
      const inp = randomInputs(rng, id);
      const base = score(inp);
      const extra = flaggedRow(id, {
        activity_type: FAMILIES[Math.floor(rng() * FAMILIES.length)],
        occurred_at: daysBefore(rng() * 13.9),
        anomaly_level: rng() < 0.5 ? 'SUSPICIOUS' : 'ANOMALOUS',
        absolute_score: 2 + rng() * 8,
      });
      const more = score({ ...inp, flagged: [...inp.flagged, extra], classified_count: inp.classified_count + 1 });
      assert.ok(more.raw_score >= base.raw_score - 1e-12, 'raw score must not drop');
      assert.ok(more.score >= (base.score === null ? 0 : base.score));
      const withEpisode = score({ ...inp, episodes: [...inp.episodes, episode(id, { activity_type: 'brand_new_family' })] });
      assert.ok(withEpisode.raw_score >= base.raw_score - 1e-12);
    }
  });

  test('older evidence never weighs more than the same evidence newer', () => {
    const id = idFactory();
    let prev = Infinity;
    for (let d = 0; d < 14; d += 0.5) {
      const r = score(inputs({ flagged: [flaggedRow(id, { occurred_at: daysBefore(d) })] }));
      assert.ok(r.raw_score <= prev);
      prev = r.raw_score;
    }
  });
});

describe('risk score: diversity needs a non-negligible contribution (N2)', () => {
  // 13 days old, SUSPICIOUS at |z| 2.4: 0.4 x 0.8 x 0.5^(13/7) = ~0.088
  const trace = (id, activity) => flaggedRow(id, { activity_type: activity, occurred_at: daysBefore(13), anomaly_level: 'SUSPICIOUS', absolute_score: 2.4 });

  test('a negligible trace of another behaviour does not raise the multiplier', () => {
    const id = idFactory();
    const base = score(inputs({ flagged: [flaggedRow(id)] }));
    const withTrace = score(inputs({ flagged: [flaggedRow(id), trace(id, 'clipboard_activity')] }));
    assert.equal(withTrace.diversity_multiplier, 1);
    assert.equal(withTrace.components.specific_family_count, 1);
    // it still adds its own (small) contribution, only that
    const traceValue = 0.4 * 0.8 * 0.5 ** (13 / 7);
    assert.ok(Math.abs(withTrace.raw_score - (base.raw_score + traceValue)) < 1e-12);
    const fam = withTrace.components.families.find((f) => f.family === 'clipboard_activity');
    assert.equal(fam.counts_for_diversity, false);
    assert.equal(withTrace.components.families.find((f) => f.family === 'file_access').counts_for_diversity, true);
    assert.equal(withTrace.family_count, 2, 'the family is still listed and counted as evidence');
  });

  test('the threshold is an inclusive lower bound', () => {
    const id = idFactory();
    // ANOMALOUS weight 1 x magnitude 0.75/3 = exactly 0.25, fresh, full confidence
    const at = score(inputs({ flagged: [flaggedRow(id), flaggedRow(id, { activity_type: 'clipboard_activity', absolute_score: 0.75 })] }));
    assert.ok(Math.abs(at.diversity_multiplier - 1.15) < 1e-12);
    const below = score(inputs({ flagged: [flaggedRow(id), flaggedRow(id, { activity_type: 'clipboard_activity', absolute_score: 0.74 })] }));
    assert.equal(below.diversity_multiplier, 1);
  });

  test('0 restores counting every family with evidence; a persistent family always counts at the default', () => {
    const id = idFactory();
    const ev = [flaggedRow(id), trace(id, 'clipboard_activity')];
    const zero = score(inputs({ flagged: ev }), resolveRiskConfig({ diversityMinContribution: 0 }));
    assert.ok(Math.abs(zero.diversity_multiplier - 1.15) < 1e-12);
    // an episode alone (persistence 1.5 >= 0.25) raises diversity
    const persistent = score(inputs({ flagged: [flaggedRow(id)], episodes: [episode(id, { activity_type: 'clipboard_activity' })] }));
    assert.ok(Math.abs(persistent.diversity_multiplier - 1.15) < 1e-12);
  });

  test('aggregate families never count, however large', () => {
    const id = idFactory();
    const r = score(inputs({ flagged: [flaggedRow(id), flaggedRow(id, { activity_type: 'overall_activity', absolute_score: 6 })] }));
    assert.equal(r.diversity_multiplier, 1);
    assert.equal(r.components.families.find((f) => f.family === 'overall_activity').counts_for_diversity, false);
  });

  test('the threshold is recorded with the parameters and changes the config hash', () => {
    const r = score(inputs());
    assert.equal(r.components.parameters.diversity_min_contribution, 0.25);
    assert.notEqual(configHash(resolveRiskConfig({ diversityMinContribution: 0.3 })), configHash(CONFIG));
  });
});

describe('risk score: configuration is normalised on entry (N1)', () => {
  test('a partial config is completed with the defaults; {} is the default config', () => {
    const id = idFactory();
    const inp = inputs({ flagged: [flaggedRow(id)] });
    const partial = computeUserRisk(inp, { curveK: 6 }, { now: FIXED_CLOCK });
    assert.equal(partial.config_hash, configHash(resolveRiskConfig({ curveK: 6 })));
    assert.equal(partial.score, Math.round(100 * (1 - Math.exp(-1 / 6))));
    assert.equal(partial.threshold_medium, 25, 'bands come from the defaults');
    const empty = computeUserRisk(inp, {}, { now: FIXED_CLOCK });
    assert.deepEqual(empty, score(inp));
  });

  test('an invalid config throws TypeError naming the setting, never a NaN score', () => {
    const inp = inputs({ flagged: [flaggedRow(idFactory())] });
    const bad = [
      [{ curveK: 0 }, /curveK/],
      [{ halfLifeDays: NaN }, /halfLifeDays/],
      [{ levelWeights: { ANOMALOUS: 'x' } }, /ANOMALOUS/],
      [{ levels: { medium: 80 } }, /ascending/],
      [{ diversityMinContribution: -0.01 }, /diversityMinContribution/],
      [{ typo: 1 }, /unknown setting/],
      ['config', /must be an object/],
    ];
    for (const [config, message] of bad) {
      assert.throws(() => computeUserRisk(inp, config, { now: FIXED_CLOCK }), (err) => err instanceof TypeError && message.test(err.message));
    }
  });
});

describe('risk score: an episode counts only while its own window holds evidence (C1)', () => {
  const W = 7 * 86400;
  const before = (ms) => new Date(Date.parse(AS_OF) - ms).toISOString();

  test('last_detected_at exactly as_of - window_seconds is expired; 1 ms later counts', () => {
    const id = idFactory();
    const expired = score(inputs({ classified_count: 0, episodes: [episode(id, { last_detected_at: before(W * 1000), persistence_trigger_at: before(W * 1000) })] }));
    assert.equal(expired.persistent_episode_count, 0);
    assert.equal(expired.components.skipped.expired_episode, 1);
    assert.equal(expired.status, 'insufficient_data', 'an expired episode is not evidence of observation');
    const live = score(inputs({ episodes: [episode(id, { last_detected_at: before(W * 1000 - 1), persistence_trigger_at: before(W * 1000) })] }));
    assert.equal(live.persistent_episode_count, 1);
  });

  test('each episode uses its own window_seconds, not the risk window', () => {
    const id = idFactory();
    const last = before(3 * 86400000);
    const r = score(inputs({
      episodes: [
        episode(id, { activity_type: 'file_access', last_detected_at: last, persistence_trigger_at: last, window_seconds: 2 * 86400 }),
        episode(id, { activity_type: 'clipboard_activity', last_detected_at: last, persistence_trigger_at: last, window_seconds: 4 * 86400 }),
      ],
    }));
    assert.equal(r.persistent_episode_count, 1);
    assert.equal(r.components.persistent_episodes[0].activity_type, 'clipboard_activity');
  });

  test('missing or malformed last_detected_at / window_seconds is an invalid row', () => {
    const id = idFactory();
    const r = score(inputs({
      episodes: [
        episode(id, { last_detected_at: null }),
        episode(id, { last_detected_at: 'recently' }),
        episode(id, { window_seconds: null }),
        episode(id, { window_seconds: 0 }),
        episode(id, { window_seconds: 1.5 }),
      ],
    }));
    assert.equal(r.persistent_episode_count, 0);
    assert.equal(r.components.skipped.invalid_row, 5);
  });

  test('property: an episode counts iff all three rules hold; closed and expired ones never change the score', () => {
    const rng = makeRng(4242);
    const DAY = 86400000;
    for (let k = 0; k < 500; k += 1) {
      const id = idFactory(String(k % 10));
      const flagged = [flaggedRow(id, { occurred_at: daysBefore(rng() * 5) })];
      const window = (1 + Math.floor(rng() * 10)) * 86400;
      const offset = (rng() - 0.2) * 12 * DAY; // some after as_of
      const last = before(offset);
      const trigger = before(offset + rng() * DAY - 0.3 * DAY);
      const closed = rng() < 0.4 ? before((rng() - 0.3) * 10 * DAY) : null;
      const e = episode(id, { activity_type: 'clipboard_activity', last_detected_at: last, persistence_trigger_at: trigger, closed_at: closed, window_seconds: window });
      const asOfMs = Date.parse(AS_OF);
      const want = Date.parse(trigger) <= asOfMs
        && (closed === null || Date.parse(closed) > asOfMs)
        && Date.parse(last) > asOfMs - window * 1000;
      const base = score(inputs({ flagged }));
      const r = score(inputs({ flagged, episodes: [e] }));
      assert.equal(r.persistent_episode_count, want ? 1 : 0, `case ${k}`);
      if (!want) {
        assert.equal(r.score, base.score, 'a non-counting episode changes nothing');
        assert.equal(r.raw_score, base.raw_score);
      } else {
        assert.ok(r.raw_score > base.raw_score);
      }
    }
  });
});

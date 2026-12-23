// Central engine, Phase 5: cross-source correlation. SYNTHETIC events: this is
// not validation against real USB, browser or network data.
const { describe, test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const { evaluatePool, loadCorrelationConfig, correlatePending } = require('../src/lib/central/correlation');
const { RULES, scoreGroup, identityOf, buildGroup, slidingWindows, MAX_EVIDENCE } = require('../src/lib/central/correlationRules');

const quiet = { warn() {}, error() {}, log() {} };
const T0 = Date.parse('2026-12-17T10:00:00Z');
const at = (s) => new Date(T0 + s * 1000).toISOString();
const EP = crypto.randomUUID();
const P1 = `fp1-${'a'.repeat(32)}`; // origin path
const P2 = `fp1-${'b'.repeat(32)}`; // path on the USB drive
const H = 'c'.repeat(64);
const ev = (o = {}) => ({
  event_id: crypto.randomUUID(), source_module: 'file_activity', event_type: 'file.create', event_timestamp: at(0),
  endpoint_id: EP, user_id: null, user_sid: null, user_attribution: 'unresolved', process_id: null, process_name: null,
  file_content_hash: null, file_path_hash: null, file_location_type: null, destination_host: null, destination_address: null,
  classification: null, risk_indicators: [], severity: 'informational', policy_violation: 'none',
  security_category: 'endpoint_activity', device_criticality: null, meta: {}, ...o,
});
const alice = { user_id: 'CORP\\alice', user_attribution: 'inferred' };
const config = (o = {}) => { const c = loadCorrelationConfig({}, quiet); for (const [k, v] of Object.entries(o)) Object.assign(c[k], v); return c; };
const run = (pool, cfg) => evaluatePool(pool, cfg || config());
const byRule = (r, id) => r.groups.filter((g) => g.rule_id === id);
const scan = (o = {}) => ev({ source_module: 'file_classification', event_type: 'file.classified', file_path_hash: P1, classification: 'restricted', event_timestamp: at(-30), ...o });
const usb = (o = {}) => ev({ source_module: 'usb', event_type: 'usb.connected', risk_indicators: ['class:mass_storage'], event_timestamp: at(-60), ...alice, ...o });
const copy = (o = {}) => ev({ event_type: 'file.copy', file_location_type: 'usb', file_path_hash: P2, meta: { source_path_hash: P1 }, ...alice, ...o });

describe('time windows', () => {
  test('are exactly the windows no other window contains (compared with trying every event)', () => {
    let seed = 7;
    const rnd = (n) => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % n; };
    for (let round = 0; round < 200; round += 1) {
      const list = Array.from({ length: 1 + rnd(25) }, () => ev({ event_timestamp: at(rnd(60)) }))
        .sort((a, b) => Date.parse(a.event_timestamp) - Date.parse(b.event_timestamp));
      const ms = (1 + rnd(20)) * 1000;
      const t = (e) => Date.parse(e.event_timestamp);
      const every = list.map((end) => list.filter((e) => t(e) <= t(end) && t(e) >= t(end) - ms).map((e) => e.event_id));
      const maximal = new Set(every.filter((w) => !every.some((o) => o.length > w.length && w.every((id) => o.includes(id)))).map(String));
      const { events, windows } = slidingWindows(list, ms);
      assert.deepEqual(new Set(windows.map((w) => String(events.slice(w.lo, w.hi + 1).map((e) => e.event_id)))), maximal);
    }
  });

  test('a burst does not make the work quadratic: each candidate lists a bounded number of events', () => {
    const burst = (o) => Array.from({ length: 4000 }, (_, i) => ev({ event_timestamp: at(i / 2), ...alice, ...o(i) }));
    const cases = {
      repeated_file_operations: burst(() => ({ event_type: 'file.delete', file_location_type: 'usb' })),
      repeated_violations_cross_module: burst((i) => ({ source_module: i % 2 ? 'usb' : 'print', event_type: 'x', policy_violation: 'blocked' })),
    };
    for (const [id, pool] of Object.entries(cases)) {
      const rule = RULES.find((r) => r.id === id);
      const candidates = rule.evaluate({ pool, files: pool, scansByPath: new Map(), filesByHash: new Map() }, config()[id]);
      assert.ok(candidates.length > 1, id);
      assert.ok(candidates.every((c) => c.evidence.length <= MAX_EVIDENCE + 1), id);
      const g = buildGroup(rule, candidates[0], config()[id]);
      assert.equal(g.evidence.length, MAX_EVIDENCE);
      assert.equal(g.events_total, candidates[0].total);
      assert.equal(g.explanation.not_listed, candidates[0].total - MAX_EVIDENCE);
    }
  });
});

describe('rule: sensitive file to USB', () => {
  test('finds the copy, links it to the scan and the USB connection, and explains', () => {
    const c = copy();
    const r = run([scan(), usb(), c]);
    const [g] = byRule(r, 'sensitive_file_to_usb');
    assert.equal(g.anchor_event_id, c.event_id);
    assert.deepEqual(g.evidence.map((e) => e.role).sort(), ['sensitive_scan', 'transfer', 'usb_connected']);
    const basis = g.explanation.score.breakdown.map((b) => b.basis);
    for (const b of ['source_path_match', 'usb_connected_before', 'same_user_inferred', 'cross_source']) assert.ok(basis.includes(b), b);
    assert.ok(g.window_start < g.window_end);
  });

  test('inferred identity can never make it strong', () => {
    const origin = ev({ event_timestamp: at(-40), file_path_hash: P1, file_content_hash: H, ...alice });
    const [g] = byRule(run([scan(), usb(), origin, copy({ file_content_hash: H })]), 'sensitive_file_to_usb');
    assert.ok(g.confidence_score >= 70);
    assert.equal(g.strength, 'moderate');
    assert.equal(g.identity_status, 'inferred');
    assert.ok(g.explanation.score.limits.some((l) => /not confirmed/.test(l)));
  });

  test('links through the content hash when the path is not known', () => {
    const origin = ev({ event_timestamp: at(-40), file_path_hash: P1, file_content_hash: H });
    const c = copy({ file_content_hash: H, meta: {} });
    const [g] = byRule(run([scan(), origin, c]), 'sensitive_file_to_usb');
    assert.ok(g.explanation.score.breakdown.some((b) => b.basis === 'content_hash_match'));
    assert.ok(g.evidence.some((e) => e.role === 'origin_file'));
  });

  test('no sensitive evidence, no group; a copy to USB of an unknown file is not enough', () => {
    assert.equal(run([usb(), copy()]).groups.length, 0);
  });

  test('a copy to somewhere that is not USB is ignored', () => {
    assert.equal(byRule(run([scan(), copy({ file_location_type: 'desktop' })]), 'sensitive_file_to_usb').length, 0);
  });

  test('a weak association is kept as weak, with no USB connection', () => {
    const [g] = byRule(run([scan(), copy()]), 'sensitive_file_to_usb');
    assert.equal(g.strength, 'weak');
  });

  test('a scan far before the lookback does not count', () => {
    assert.equal(run([scan({ event_timestamp: at(-3 * 86400) }), copy()]).groups.length, 0);
  });

  test('a scan that lags a little behind the copy still counts', () => {
    assert.equal(byRule(run([scan({ event_timestamp: at(120) }), copy()]), 'sensitive_file_to_usb').length, 1);
  });
});

describe('rule: sensitive file to browser upload', () => {
  const upload = (o = {}) => ev({ source_module: 'browser_upload', event_type: 'browser.upload_selected', file_content_hash: H, file_path_hash: P2,
    destination_host: 'files.example.com', process_id: 100, process_name: 'chrome.exe', classification: 'restricted',
    user_id: 'CORP\\alice', user_attribution: 'confirmed', event_timestamp: at(180), ...o });
  const origin = () => ev({ event_timestamp: at(-40), file_path_hash: P1, file_content_hash: H, ...alice });

  test('confirmed user plus a matching hash is strong', () => {
    const [g] = byRule(run([scan(), origin(), upload()]), 'sensitive_file_to_browser_upload');
    assert.equal(g.identity_status, 'confirmed');
    assert.equal(g.strength, 'strong');
  });

  test('an upload that only reports itself as sensitive is one event, not a correlation', () => {
    assert.equal(run([upload()]).groups.length, 0);
  });

  test('a different content hash does not link', () => {
    assert.equal(byRule(run([scan(), origin(), upload({ file_content_hash: 'd'.repeat(64), file_path_hash: `fp1-${'e'.repeat(32)}` })]), 'sensitive_file_to_browser_upload').length, 0);
  });
});

describe('rule: browser upload and network destination', () => {
  const up = (o = {}) => ev({ source_module: 'browser_upload', event_type: 'browser.upload_selected', destination_host: 'files.example.com', process_id: 100, process_name: 'chrome.exe', ...o });
  const net = (o = {}) => ev({ source_module: 'network', event_type: 'network.connection_observed', destination_host: 'files.example.com', process_id: 100, process_name: 'chrome.exe', event_timestamp: at(5), meta: { bytes_sent_delta: 9000 }, ...o });

  test('same host, same process, close in time', () => {
    const [g] = byRule(run([up(), net()]), 'browser_upload_network_destination');
    const basis = g.explanation.score.breakdown.map((b) => b.basis);
    for (const b of ['destination_host_match', 'process_match', 'outbound_bytes']) assert.ok(basis.includes(b), b);
    assert.equal(g.strength, 'moderate');
  });

  test('a different host or no host is not matched', () => {
    assert.equal(run([up(), net({ destination_host: 'other.example.com' })]).groups.length, 0);
    assert.equal(run([up(), net({ destination_host: null })]).groups.length, 0);
    assert.equal(run([up({ destination_host: null }), net()]).groups.length, 0);
  });

  test('traffic long after the window is not matched', () => {
    assert.equal(run([up(), net({ event_timestamp: at(5000) })]).groups.length, 0);
  });

  test('a configurable window changes the result', () => {
    const pool = [up(), net({ event_timestamp: at(900) })];
    assert.equal(run(pool).groups.length, 0);
    assert.equal(run(pool, config({ browser_upload_network_destination: { windowSeconds: 1200 } })).groups.length, 1);
  });
});

describe('rule: repeated file operations', () => {
  const op = (s, o = {}) => ev({ event_type: 'file.copy', file_location_type: 'usb', event_timestamp: at(s), ...alice, ...o });

  test('five in ten minutes make one group; four do not; unresolved users are never grouped', () => {
    assert.equal(byRule(run([0, 60, 120, 180, 240].map((s) => op(s))), 'repeated_file_operations').length, 1);
    assert.equal(run([0, 60, 120, 180].map((s) => op(s))).groups.length, 0);
    assert.equal(run([0, 60, 120, 180, 240].map((s) => op(s, { user_id: null, user_attribution: 'unresolved' }))).groups.length, 0);
  });

  test('a long burst is one group, not many', () => {
    assert.equal(byRule(run([0, 30, 60, 90, 120, 150, 180, 210].map((s) => op(s))), 'repeated_file_operations').length, 1);
  });
});

describe('rule: sensitive file after hours', () => {
  const pool = () => [scan({ event_timestamp: at(-5) }), ev({ event_type: 'file.modify', file_path_hash: P1, event_timestamp: at(0), ...alice })];
  test('is off until working hours are configured', () => {
    assert.equal(byRule(run(pool()), 'sensitive_file_after_hours').length, 0);
  });
  test('fires outside the configured hours and not inside them', () => {
    // The events are at 10:00 UTC. With a +5h offset that is 15:00 local (inside); with +10h it is 20:00 (outside).
    const hours = (utcOffsetMinutes) => config({ sensitive_file_after_hours: { enabled: true, afterHours: { startHour: 19, endHour: 7, utcOffsetMinutes } } });
    assert.equal(byRule(run(pool(), hours(300)), 'sensitive_file_after_hours').length, 0);
    assert.equal(byRule(run(pool(), hours(600)), 'sensitive_file_after_hours').length, 1);
  });
});

describe('rule: repeated violations across modules', () => {
  const bad = (m, s, o = {}) => ev({ source_module: m, event_type: 'x.y', event_timestamp: at(s), policy_violation: 'blocked', ...alice, ...o });
  test('three violations from two modules by one user', () => {
    const [g] = byRule(run([bad('print', 0), bad('usb', 60), bad('print', 120)]), 'repeated_violations_cross_module');
    assert.ok(g);
    assert.deepEqual(g.sources, ['print', 'usb']);
  });
  test('one module only, too few events or no user: nothing', () => {
    assert.equal(run([bad('print', 0), bad('print', 60), bad('print', 120)]).groups.length, 0);
    assert.equal(run([bad('print', 0), bad('usb', 60)]).groups.length, 0);
    assert.equal(run([bad('print', 0, { user_id: null, user_attribution: 'unresolved' }), bad('usb', 60, { user_id: null, user_attribution: 'unresolved' }), bad('screenshot', 90, { user_id: null, user_attribution: 'unresolved' })]).groups.length, 0);
  });
  test('a flood from one module does not outweigh the cap', () => {
    const flood = Array.from({ length: 40 }, (_, i) => bad('network', i * 10));
    const [g] = byRule(run([...flood, bad('print', 100)]), 'repeated_violations_cross_module');
    const count = g.explanation.score.breakdown.find((b) => b.basis === 'event_count');
    assert.ok(count.points <= 40);
  });
});

describe('rule: critical device activity', () => {
  const hot = (m, s, o = {}) => ev({ source_module: m, event_type: 'x.y', event_timestamp: at(s), severity: 'medium', device_criticality: 'critical', security_category: 'network_threat', ...o });
  test('needs a criticality, two events and two modules; with no user link it is only weak', () => {
    const [g] = byRule(run([hot('network', 0), hot('screenshot', 60)]), 'critical_device_activity');
    assert.equal(g.strength, 'weak');
    assert.equal(run([hot('network', 0), hot('screenshot', 60, { device_criticality: null })]).groups.length, 0);
    assert.equal(run([hot('network', 0), hot('network', 60)]).groups.length, 0);
  });
});

describe('scoring and identity', () => {
  test('time and device alone are never enough', () => {
    const e = [ev(), ev({ event_timestamp: at(5) })];
    const s = scoreGroup({ rule: RULES[0], evidence: e.map((event) => ({ event })), links: [], windowSeconds: 600 });
    assert.equal(s.strength, 'insufficient');
  });
  test('identity: confirmed, inferred, conflicting and unresolved', () => {
    const c = (o) => ev({ user_id: 'CORP\\alice', user_attribution: 'confirmed', ...o });
    assert.equal(identityOf([c(), ev({ ...alice })]).status, 'confirmed');
    assert.equal(identityOf([ev({ ...alice }), ev({ ...alice })]).status, 'inferred');
    assert.equal(identityOf([c(), ev({ user_id: 'CORP\\bob', user_attribution: 'inferred' })]).status, 'conflict');
    assert.equal(identityOf([ev()]).status, 'unresolved');
    assert.equal(identityOf([c(), ev({ user_id: 'alice', user_attribution: 'inferred' })]).status, 'inferred');
  });
  test('a conflicting user caps the group at weak', () => {
    const origin = ev({ event_timestamp: at(-40), file_path_hash: P1, file_content_hash: H });
    const [g] = byRule(run([scan(), origin, usb({ user_id: 'CORP\\bob' }), copy({ file_content_hash: H })]), 'sensitive_file_to_usb');
    assert.equal(g.strength, 'weak');
    assert.equal(g.identity_status, 'conflict');
  });
  test('evidence is capped and the rest is counted', () => {
    const many = Array.from({ length: 80 }, (_, i) => ev({ event_type: 'file.copy', file_location_type: 'usb', event_timestamp: at(i), ...alice }));
    const rule = RULES.find((r) => r.id === 'repeated_file_operations');
    const g = buildGroup(rule, { anchor: many[79], evidence: many.map((event) => ({ event, role: 'file_operation' })), links: [], extraPoints: [{ basis: 'event_count', weight: 50 }], summary: 's' }, config().repeated_file_operations);
    assert.equal(g.evidence.length, MAX_EVIDENCE);
    assert.equal(g.events_total, 80);
    assert.equal(g.explanation.not_listed, 30);
    assert.ok(g.evidence.some((e) => e.event_id === many[79].event_id));
  });
});

describe('configuration', () => {
  test('valid overrides apply, invalid ones are ignored', () => {
    const c = loadCorrelationConfig({ CENTRAL_CORRELATION_CONFIG: JSON.stringify({
      sensitive_file_to_usb: { windowSeconds: 900, lookbackSeconds: 5, bogus: 1 }, nope: { enabled: false }, critical_device_activity: { enabled: false },
    }) }, quiet);
    assert.equal(c.sensitive_file_to_usb.windowSeconds, 900);
    assert.equal(c.sensitive_file_to_usb.lookbackSeconds, 86400);
    assert.equal(c.critical_device_activity.enabled, false);
    assert.equal(loadCorrelationConfig({ CENTRAL_CORRELATION_CONFIG: '{bad' }, quiet).sensitive_file_to_usb.windowSeconds, 600);
  });
});

describe('correlatePending (migrated database)', () => {
  const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
  const { makeRpcClient } = require('./helpers/uebaDb');
  let db; let ep; let client;
  const MOD = { file_events: 'file_activity', file_classifications: 'file_classification', usb_device_events: 'usb', browser_upload_events: 'browser_upload', network_events: 'network' };
  const base = Date.now() - 40 * 60000;
  const sec = (s) => new Date(base + s * 1000).toISOString();

  before(async () => { ({ db } = await createMigratedDb()); ep = await createEndpoint(db); client = makeRpcClient(db); });
  after(async () => { await db.close(); });
  beforeEach(async () => { await db.exec('delete from public.canonical_correlation_groups; delete from public.canonical_security_events; delete from public.canonical_correlation_state;'); });

  // Inserts a canonical event and its classification, as the earlier phases would have.
  const put = async (table, type, s, o = {}) => {
    const id = crypto.randomUUID();
    const confirmed = o.attribution === 'confirmed';
    const user = o.user === undefined ? null : o.user;
    await db.query(`insert into public.canonical_security_events
      (event_id, source_module, source_table, source_row_id, event_type, event_timestamp, endpoint_id,
       user_id, user_attribution, attribution_basis, attribution_confidence, process_id, process_name,
       file_content_hash, file_path_hash, file_location_type, destination_host, classification, risk_indicators, metadata)
      values ($1,$2,$3,gen_random_uuid(),$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18::text[],$19::jsonb)`,
    [id, MOD[table], table, type, sec(s), ep, user, user ? (confirmed ? 'confirmed' : 'inferred') : 'unresolved',
      user ? (confirmed ? 'process_token' : 'console_session') : 'not_reported', user ? (confirmed ? 'high' : 'low') : 'none',
      o.pid ?? null, o.proc ?? null, o.hash ?? null, o.path ?? null, o.loc ?? null, o.host ?? null, o.cls ?? null,
      o.ind || [], JSON.stringify(o.meta || {})]);
    await db.query(`insert into public.canonical_event_classifications
      (event_id, rules_version, security_category, threat_type, data_sensitivity, policy_violation, confidence, evidence_quality, severity, risk_contribution, explanation)
      values ($1, 1, 'endpoint_activity', 'file_change', 'none_reported', $2, 'high', 'strong', 'informational', 0, '[]')`, [id, o.policy || 'none']);
    return id;
  };
  const scenario = async () => {
    const ids = {};
    ids.U = await put('usb_device_events', 'usb.connected', 0, { user: 'CORP\\alice', ind: ['class:mass_storage'] });
    ids.F = await put('file_events', 'file.modify', 10, { user: 'CORP\\alice', path: P1, hash: H, loc: 'desktop' });
    ids.S = await put('file_classifications', 'file.classified', 20, { path: P1, cls: 'restricted' });
    ids.C = await put('file_events', 'file.copy', 60, { user: 'CORP\\alice', path: P2, hash: H, loc: 'usb', meta: { source_path_hash: P1 } });
    ids.B = await put('browser_upload_events', 'browser.upload_selected', 180, { user: 'CORP\\alice', attribution: 'confirmed', path: P2, hash: H, host: 'files.example.com', pid: 100, proc: 'chrome.exe', cls: 'restricted' });
    ids.N = await put('network_events', 'network.connection_observed', 185, { host: 'files.example.com', pid: 100, proc: 'chrome.exe', meta: { bytes_sent_delta: 5000 } });
    return ids;
  };
  const groups = async () => (await db.query('select * from public.canonical_correlation_groups order by rule_id')).rows;

  test('the USB, sensitive file, copy, upload and network scenario produces linked groups with evidence', async () => {
    const ids = await scenario();
    const r = await correlatePending({ client, logger: quiet });
    assert.equal(r.error, undefined);
    assert.equal(r.created, 3);
    const g = await groups();
    assert.deepEqual(g.map((x) => x.rule_id), ['browser_upload_network_destination', 'sensitive_file_to_browser_upload', 'sensitive_file_to_usb']);
    const usbGroup = g.find((x) => x.rule_id === 'sensitive_file_to_usb');
    const upGroup = g.find((x) => x.rule_id === 'sensitive_file_to_browser_upload');
    assert.equal(usbGroup.strength, 'moderate');
    assert.equal(upGroup.strength, 'strong');
    assert.equal(upGroup.identity_status, 'confirmed');
    const ev = async (gid) => (await db.query('select event_id, role from public.canonical_correlation_evidence where group_id = $1 order by sequence_no', [gid])).rows;
    assert.ok((await ev(usbGroup.group_id)).some((e) => e.event_id === ids.U && e.role === 'usb_connected'));
    const netGroup = g.find((x) => x.rule_id === 'browser_upload_network_destination');
    assert.ok((await ev(netGroup.group_id)).some((e) => e.event_id === ids.B));
    assert.ok((await ev(upGroup.group_id)).some((e) => e.event_id === ids.B), 'the upload is shared by two groups');
    assert.ok(usbGroup.explanation.score.breakdown.length >= 3);
  });

  test('running again creates nothing and changes nothing', async () => {
    await scenario();
    await correlatePending({ client, logger: quiet });
    const before = await groups();
    const r = await correlatePending({ client, logger: quiet });
    assert.equal(r.created + r.updated, 0);
    assert.deepEqual((await groups()).map((x) => x.revision), before.map((x) => x.revision));
    assert.equal(Number((await db.query('select count(*) n from public.canonical_correlation_groups')).rows[0].n), 3);
  });

  test('more events in the overlap than one run reads do not stop it from reaching new events', async () => {
    const old = [];
    for (let i = 0; i < 12; i += 1) old.push(await put('file_events', 'file.modify', i, { path: P1 })); // eslint-disable-line no-await-in-loop
    // A bulk load: all classified within one second, 90 seconds ago.
    for (const [i, id] of old.entries()) {
      await db.query(`update public.canonical_event_classifications set classified_at = now() - interval '90 seconds' + $2 * interval '10 milliseconds' where event_id = $1`, [id, i]); // eslint-disable-line no-await-in-loop
    }
    const run = () => correlatePending({ client, logger: quiet, batchSize: 2, maxBatches: 2 });
    for (let i = 0; i < 3; i += 1) assert.equal((await run()).error, undefined); // eslint-disable-line no-await-in-loop
    await scenario();
    let created = 0;
    for (let i = 0; i < 6; i += 1) created += (await run()).created; // eslint-disable-line no-await-in-loop
    assert.equal(created, 3);
  });

  test('a busy day of older events does not hide the newest ones, or a sensitive scan hours before', async () => {
    for (let i = 0; i < 30; i += 1) await put('network_events', 'network.connection_observed', -5 * 3600 + i, { host: 'cdn.example.com', pid: 7, proc: 'x.exe' }); // eslint-disable-line no-await-in-loop
    for (let i = 0; i < 9; i += 1) await put('network_events', 'network.connection_observed', -1800, { host: 'cdn.example.com', pid: 7, proc: 'x.exe' }); // eslint-disable-line no-await-in-loop
    await correlatePending({ client, logger: quiet });
    await db.exec("update public.canonical_event_classifications set classified_at = classified_at - interval '1 hour'");
    await scenario();
    await correlatePending({ client, logger: quiet, poolPage: 4, poolCap: 1000, poolMaxPages: 20 });
    assert.deepEqual((await groups()).map((x) => x.rule_id), ['browser_upload_network_destination', 'sensitive_file_to_browser_upload', 'sensitive_file_to_usb']);
    // With room for the recent events only, the newest still win over the oldest.
    await db.exec("delete from public.canonical_correlation_groups; update public.canonical_correlation_state set cursor_ts = now() - interval '30 minutes'");
    await correlatePending({ client, logger: quiet, poolPage: 10, poolCap: 5, poolMaxPages: 5 });
    assert.equal((await groups()).length, 3);
  });

  test('a slow read of older events does not stop the recent ones; a slow recent read is retried next run', async () => {
    await scenario();
    let pools = 0;
    const failing = (which) => ({ rpc: async (fn, args) => {
      if (fn === 'canonical_correlation_pool') { pools += 1; if (which(pools)) return { data: null, error: { message: 'statement timeout' } }; }
      return client.rpc(fn, args);
    } });
    assert.match((await correlatePending({ client: failing(() => true), logger: quiet })).error, /statement timeout/);
    pools = 0;
    const r = await correlatePending({ client: failing((n) => n > 1), logger: quiet });
    assert.deepEqual([r.error, r.created], [undefined, 3]);
  });

  test('a late event joins the existing group, is marked late and bumps the revision', async () => {
    await scenario();
    await correlatePending({ client, logger: quiet });
    const late = await put('network_events', 'network.connection_observed', 200, { host: 'files.example.com', pid: 100, proc: 'chrome.exe' });
    const r = await correlatePending({ client, logger: quiet });
    assert.equal(r.created, 0);
    assert.ok(r.updated >= 1);
    const g = (await groups()).find((x) => x.rule_id === 'browser_upload_network_destination');
    assert.equal(g.revision, 2);
    const row = (await db.query('select late from public.canonical_correlation_evidence where group_id = $1 and event_id = $2', [g.group_id, late])).rows[0];
    assert.equal(row.late, true);
  });

  test('a late event for the same group does not create a second group', async () => {
    await scenario();
    await correlatePending({ client, logger: quiet });
    await put('network_events', 'network.connection_observed', 190, { host: 'files.example.com', pid: 100, proc: 'chrome.exe' });
    await correlatePending({ client, logger: quiet });
    assert.equal((await groups()).filter((x) => x.rule_id === 'browser_upload_network_destination').length, 1);
  });

  test('events on one device with no link between them make no group', async () => {
    await put('file_events', 'file.create', 0, { path: P1 });
    await put('usb_device_events', 'usb.connected', 5, { user: 'CORP\\alice', ind: ['class:mass_storage'] });
    await put('network_events', 'network.connection_observed', 10, { host: 'a.example.com' });
    const r = await correlatePending({ client, logger: quiet });
    assert.equal(r.created, 0);
    assert.equal((await groups()).length, 0);
  });

  test('groups expire, still accept late evidence, and are pruned only when old and expired', async () => {
    await scenario();
    await correlatePending({ client, logger: quiet });
    await db.exec("update public.canonical_correlation_groups set expires_at = now() - interval '2 hours'");
    await correlatePending({ client, logger: quiet });
    assert.ok((await groups()).every((g) => g.status === 'expired'));
    await put('network_events', 'network.connection_observed', 195, { host: 'files.example.com', pid: 100, proc: 'chrome.exe' });
    await correlatePending({ client, logger: quiet });
    assert.equal((await groups()).find((g) => g.rule_id === 'browser_upload_network_destination').revision, 2);
    assert.equal(Number((await db.query("select public.canonical_correlation_prune(now() - interval '7 days') n")).rows[0].n), 0);
    await db.exec("update public.canonical_correlation_groups set updated_at = now() - interval '8 days'");
    assert.equal(Number((await db.query("select public.canonical_correlation_prune(now() - interval '7 days') n")).rows[0].n), 3);
    await assert.rejects(db.query("select public.canonical_correlation_prune(now() - interval '1 day')"));
  });

  test('event pruning keeps events that support a group', async () => {
    const ids = await scenario();
    await correlatePending({ client, logger: quiet });
    const loose = await put('file_events', 'file.create', 300, {});
    await db.exec("update public.canonical_security_events set event_timestamp = now() - interval '40 days'");
    const r = (await db.query("select public.canonical_events_prune(now() - interval '30 days') r")).rows[0].r;
    assert.equal(r.events, 1);
    assert.equal(Number((await db.query('select count(*) n from public.canonical_security_events where event_id = $1', [loose])).rows[0].n), 0);
    assert.equal(Number((await db.query('select count(*) n from public.canonical_security_events where event_id = $1', [ids.C])).rows[0].n), 1);
  });

  test('storing overlapping groups merges them, and the score never goes down', async () => {
    const ids = await scenario();
    const mk = (score, strength, evidenceIds) => ({
      rule_id: 'repeated_file_operations', rule_version: 1, endpoint_id: ep, anchor_event_id: evidenceIds[0], user_id: null,
      identity_status: 'unresolved', strength, confidence_score: score, window_start: sec(0), window_end: sec(10),
      sources: ['file_activity'], events_total: evidenceIds.length, expires_at: sec(1000), explanation: { x: 1 },
      evidence: evidenceIds.map((id, i) => ({ event_id: id, role: 'file_operation', sequence_no: i + 1, link_basis: [] })),
    });
    const a = (await client.rpc('canonical_correlation_store', { p_group: mk(60, 'moderate', [ids.F, ids.C]) })).data;
    const b = (await client.rpc('canonical_correlation_store', { p_group: mk(30, 'weak', [ids.C, ids.U]) })).data;
    assert.equal(b.group_id, a.group_id);
    assert.equal(b.created, false);
    const g = (await db.query("select * from public.canonical_correlation_groups where rule_id = 'repeated_file_operations'")).rows;
    assert.equal(g.length, 1);
    assert.equal(g[0].confidence_score, 60);
    assert.equal(g[0].strength, 'moderate');
    assert.equal(Number((await db.query('select count(*) n from public.canonical_correlation_evidence where group_id = $1', [g[0].group_id])).rows[0].n), 3);
  });

  test('a database error is reported, not thrown', async () => {
    const down = { rpc: async () => ({ data: null, error: { message: 'connection refused' } }) };
    assert.match((await correlatePending({ client: down, logger: quiet })).error, /connection refused/);
  });

  test('read access is limited and the service role only can write', async () => {
    const p = (await db.query(`select
      has_function_privilege('authenticated', 'public.canonical_correlation_store(jsonb)', 'execute') a,
      has_table_privilege('authenticated', 'public.canonical_correlation_groups', 'insert') b,
      has_table_privilege('anon', 'public.canonical_correlation_evidence', 'select') c,
      has_table_privilege('authenticated', 'public.canonical_correlation_state', 'select') d`)).rows[0];
    assert.deepEqual(p, { a: false, b: false, c: false, d: false });
  });
});

describe('count-based rules cannot be strong on user and time alone (rules version 2)', () => {
  test('repeated violations by a confirmed user stay moderate', () => {
    const bad = (m, s) => ev({ source_module: m, event_type: 'x.y', event_timestamp: at(s), policy_violation: 'blocked', user_id: 'CORP\\alice', user_attribution: 'confirmed' });
    const flood = Array.from({ length: 30 }, (_, i) => bad(i % 2 ? 'network' : 'screenshot', i * 20));
    const [g] = byRule(run(flood), 'repeated_violations_cross_module');
    assert.equal(g.identity_status, 'confirmed');
    assert.ok(g.confidence_score >= 70);
    assert.equal(g.strength, 'moderate');
    assert.ok(g.explanation.score.limits.some((l) => /only user and time/.test(l)));
    assert.equal(g.rule_version, 2);
  });
});

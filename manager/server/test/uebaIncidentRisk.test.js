'use strict';
// Correlated incidents as a risk input. SYNTHETIC events; the incident comes from the
// central engine's own correlation and decision code on the migrated schema (PGlite).
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
process.env.SUPABASE_URL ||= 'http://localhost:1';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'test';
const settingsLib = require('../src/lib/ueba/risk/riskSettings');
const { loadIncidents, incidentInputs, scoreWithIncidents } = require('../src/lib/ueba/risk/incidentInput');
const { getDeviceRisk } = require('../src/lib/ueba/risk/deviceService');
const { getCompositeRisk } = require('../src/lib/ueba/risk/compositeService');
const { getRanking } = require('../src/lib/ueba/risk/rankingService');
const { explainRisk } = require('../src/lib/ueba/risk/explain');
const { decideIncidents } = require('../src/lib/central/incidentDecision');
const { correlatePending } = require('../src/lib/central/correlation');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');

const { event: eventConfig, device: config } = settingsLib.resolveSettings({});
const AT = '2026-01-10T10:00:00.000Z';
const row = (key, o = {}) => ({ key, source: 'usb', endpoint_id: 'd', occurred_at: AT, group_key: null, score: 48, ...o });
const evidence = (id, o = {}) => ({ source_module: 'usb', source_event_id: id, endpoint_id: 'd', event_timestamp: AT, ...o });
const incident = (events, o = {}, g = {}) => ({ id: 'i', severity: 'high', strength: 'strong', status: 'open', summary: 's',
  groups: [{ endpoint_id: 'd', user_id: 'alice', identity_status: 'inferred', window_end: AT, events, ...g }], ...o });
const run = (rows, incidents, scope = { endpointId: 'd' }, asOf = AT) => scoreWithIncidents({ events: rows.map((r) => ({ key: r.key, score: r.score,
  source: r.source, groupKey: r.group_key, occurredAt: r.occurred_at })) }, incidentInputs(incidents, rows, scope, eventConfig), config, { asOf });

test('events behind an incident count once, through the incident', () => {
  const rows = [row('usb:1'), row('print:2', { source: 'print', score: 40 })];
  const r = run(rows, [incident([evidence('1'), evidence('2', { source_module: 'print' })])]);
  assert.deepStrictEqual([r.score, r.event_part, r.incident_part], [65, null, 65]); // high = 65 points, strong = x1
  assert.deepStrictEqual([r.incidents[0].events, r.incidents[0].counted], [2, true]);
});

test('an incident never lowers a score', () => {
  const rows = [row('usb:1', { score: 78 }), row('print:2', { source: 'print', score: 65 }), row('file:3', { source: 'file', score: 60 })];
  const plain = run(rows, []);
  for (const severity of ['informational', 'low', 'medium', 'high', 'critical']) {
    for (const used of [['1'], ['1', '2']]) {
      const r = run(rows, [incident(used.map((id) => evidence(id, { source_module: id === '1' ? 'usb' : 'print' })), { severity, strength: 'moderate' })]);
      assert.ok(r.score >= plain.score, `${severity} ${used}: ${r.score} < ${plain.score}`);
    }
  }
});

test('the rest of an activity goes with its evidence, and file events match by device and time', () => {
  const file = (key, o) => row(key, { source: 'file', score: 28, group_key: 'file:d:g', ...o });
  const rows = [file('file:a'), file('file:b', { occurred_at: '2026-01-10T10:00:01.000Z' }), row('file:c', { source: 'file', score: 28, endpoint_id: 'other' })];
  const [i] = incidentInputs([incident([evidence(null, { source_module: 'file_activity' })])], rows, { endpointId: 'd' }, eventConfig);
  assert.deepStrictEqual(i.eventKeys.sort(), ['file:a', 'file:b']);
});

test('a user is not given an incident the engine did not tie to them', () => {
  const rows = [row('usb:1')];
  for (const g of [{ user_id: 'bob' }, { user_id: null, identity_status: 'unresolved' }, { identity_status: 'conflict' }]) {
    assert.strictEqual(run(rows, [incident([evidence('1')], {}, g)], { userId: 'alice' }).incidents.length, 0);
  }
  assert.strictEqual(run(rows, [incident([evidence('1')])], { userId: 'alice' }).score, 65);
});

test('incidents decay, leave the window, and are not used before they happened', () => {
  const i = [incident([])];
  assert.strictEqual(run([], i, undefined, '2026-01-13T10:00:00.000Z').score, 33); // one half-life
  for (const asOf of ['2026-01-18T10:00:00.000Z', '2026-01-09T10:00:00.000Z']) {
    const r = run([], i, undefined, asOf);
    assert.deepStrictEqual([r.score, r.incidents.length], [null, 0]);
  }
});

// Stand-in for the joined read, which only PostgREST can run: the same filters, order and
// limit as SQL on the migrated tables. The real query text was accepted by a Supabase project
// (read only, no rows), so a change to COLUMNS needs that check again.
function withJoin(client, db, reads = []) {
  const joined = () => {
    const [where, params] = [[], []];
    const column = { 'link.incident.status': 'i.status', 'group.window_end': 'g.window_end', 'group.user_id': 'g.user_id', 'group.endpoint_id': 'g.endpoint_id' };
    const add = (op, wrap = (x) => x) => (c, v) => { params.push(v); where.push(`${column[c]} ${op} ${wrap(`$${params.length}`)}`); return b; };
    const b = { select: () => b, eq: add('='), gte: add('>='), in: add('=', (x) => `any(${x})`),
      order: (c, o) => { assert.deepStrictEqual([c, o.ascending], ['group(window_end)', false]); return b; },
      limit: async (n) => {
        reads.push(params);
        const { rows } = await db.query(`select jsonb_build_object('group_id', cg.group_id,
          'link', jsonb_build_object('incident_id', l.incident_id, 'severity', l.severity, 'strength', l.strength,
            'incident', jsonb_build_object('id', i.id, 'status', i.status, 'summary', i.summary)),
          'group', jsonb_build_object('endpoint_id', g.endpoint_id, 'user_id', g.user_id, 'identity_status', g.identity_status, 'window_end', g.window_end,
            'evidence', coalesce((select jsonb_agg(jsonb_build_object('event', jsonb_build_object('event_id', s.event_id, 'source_module', s.source_module,
              'source_event_id', s.source_event_id, 'endpoint_id', s.endpoint_id, 'event_timestamp', s.event_timestamp)))
              from public.canonical_correlation_evidence e join public.canonical_security_events s using (event_id) where e.group_id = g.group_id), '[]'))) r
          from public.canonical_incident_groups cg join public.canonical_incident_links l using (incident_id)
          join public.incidents i on i.id = l.incident_id join public.canonical_correlation_groups g on g.group_id = cg.group_id
          where ${where.join(' and ')} order by g.window_end desc limit ${n}`, params);
        return { data: rows.map((x) => x.r), error: null };
      } };
    return b;
  };
  return { ...client, from: (t) => (t === 'canonical_incident_groups' ? joined() : client.from(t)) };
}
const ON = { enabled: true };
const answer = (result, calls = []) => { const b = { select: () => b, in: () => b, gte: () => b, eq: () => b, order: () => b, limit: async (n) => { calls.push(n); return result; } }; return { from: () => b }; };

test('off by default: nothing is read, and only true or false is accepted', async () => {
  assert.deepStrictEqual(settingsLib.resolveSettings({}).incidents, { enabled: false });
  const never = { from() { throw new Error('must not read'); } };
  for (const s of [undefined, null, { enabled: false }]) assert.deepStrictEqual(await loadIncidents(never, s, AT), { incidents: [], truncated: false });
  for (const bad of [{ enabled: 'true' }, { enabled: 1 }, { on: true }, []]) assert.throws(() => settingsLib.resolveSettings({ incidents: bad }), settingsLib.SettingsError);
});

test('a central engine that is not deployed means no incidents; a failed read is an error', async () => {
  assert.deepStrictEqual((await loadIncidents(answer({ data: null, error: { code: 'PGRST205', message: 'x' } }), ON, AT)).incidents, []);
  await assert.rejects(loadIncidents(answer({ data: null, error: { code: '57014', message: 'timeout' } }), ON, AT), /timeout/);
});

test('one read; more than 300 groups is reported, exactly 300 is not', async (t) => {
  const warn = t.mock.method(console, 'warn', () => {});
  const data = (n) => Array.from({ length: n }, (_, k) => ({ group_id: `g${k}`, link: { incident_id: `i${k}`, severity: 'low', strength: 'weak', incident: { id: `i${k}`, status: 'open' } },
    group: { endpoint_id: 'd', window_end: AT, evidence: [{ event: null }] } }));
  for (const [n, truncated] of [[300, false], [301, true]]) {
    const calls = [];
    const r = await loadIncidents(answer({ data: data(n), error: null }, calls), ON, AT);
    assert.deepStrictEqual([r.incidents.length, r.truncated, calls], [300, truncated, [301]]);
  }
  assert.strictEqual(warn.mock.callCount(), 1);
});

test('device importance raises single events, never the incident', () => {
  const { importanceOf } = require('../src/lib/ueba/risk/deviceContext');
  const resolved = settingsLib.resolveSettings({});
  const score = (rows, incidents, criticality) => scoreWithIncidents({ events: rows.map((r) => ({ key: r.key, score: r.score, source: r.source,
    groupKey: r.group_key, occurredAt: r.occurred_at })) }, incidentInputs(incidents, rows, { endpointId: 'd' }, eventConfig), config, { asOf: AT }, importanceOf(criticality, resolved));
  const linked = [incident([evidence('1')])];
  // only the incident: 65, not 65 x 1.2 = 78
  assert.deepStrictEqual([score([row('usb:1')], linked, 'critical').score, score([row('usb:1')], linked, null).score], [65, 65]);
  // an event outside the incident is still raised: 65 + 0.25 x 48 x 1.2 x 0.35 = 70
  const more = [row('usb:1'), row('print:9', { source: 'print' })];
  const r = score(more, linked, 'critical');
  assert.deepStrictEqual([r.score, r.base_score, r.incident_part, Math.round(r.event_part * 10) / 10], [70, 69, 65, 57.6]);
  // without incidents nothing changed: 48 x 1.2 = 58
  assert.deepStrictEqual([score([row('usb:1')], [], 'critical').score, score([row('usb:1')], [], 'critical').base_score], [58, 48]);
  // and linking never lowers the raised score either
  const strong = [row('usb:1', { score: 78 })];
  assert.strictEqual(score(strong, [incident([evidence('1')], { severity: 'low' })], 'critical').score, score(strong, [], 'critical').score);
});

test('an incident made by the central engine reaches device, user, ranking and explanation', async () => {
  const { db } = await createMigratedDb();
  settingsLib.resetSettingsCache();
  try {
    const ep = await createEndpoint(db);
    const reads = [];
    const client = withJoin(supabaseOverDb(db), db, reads);
    const base = Date.now() - 40 * 60000;
    const [P1, P2, H] = [`fp1-${'a'.repeat(32)}`, `fp1-${'b'.repeat(32)}`, 'c'.repeat(64)];
    const put = async (module, table, type, s, risk, o = {}) => {
      const [id, sourceId, at] = [crypto.randomUUID(), crypto.randomUUID(), new Date(base + s * 1000).toISOString()];
      const user = o.user === undefined ? 'corp\\alice' : o.user;
      await db.query(`insert into public.canonical_security_events (event_id, source_module, source_table, source_row_id, source_event_id, event_type, event_timestamp,
        endpoint_id, user_id, user_attribution, attribution_basis, attribution_confidence, file_content_hash, file_path_hash, file_location_type, classification,
        risk_indicators, metadata, severity) values ($1,$2,$3,gen_random_uuid(),$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16::text[],$17::jsonb,$18)`,
      [id, module, table, module === 'file_activity' ? null : sourceId, type, at, ep, user, user ? 'inferred' : 'unresolved', user ? 'console_session' : 'not_reported',
        user ? 'low' : 'none', o.hash || null, o.path || null, o.loc || null, o.cls || null, o.ind || [], JSON.stringify(o.meta || {}), o.sev || 'informational']);
      await db.query(`insert into public.canonical_event_classifications (event_id, rules_version, security_category, threat_type, data_sensitivity, policy_violation,
        confidence, evidence_quality, severity, risk_contribution, explanation) values ($1,1,'endpoint_activity','file_change','none_reported','none','high','strong',$2,0,'[]')`, [id, o.sev || 'informational']);
      if (risk) {
        await db.query(`insert into public.event_risk_scores (source, source_event_id, endpoint_id, occurred_at, status, score, level, formula_version, config_hash, input_hash,
          factors, missing, user_id) values ($1,$2,$3,$4,'scored',$5,'medium',2,'h','i','[]','[]',$6)`, [risk[0], sourceId, ep, at, risk[1], user]);
      }
    };
    await put('usb', 'usb_device_events', 'usb.connected', 0, ['usb', 28], { ind: ['class:mass_storage'], sev: 'low' });
    await put('file_activity', 'file_events', 'file.modify', 10, null, { path: P1, hash: H, loc: 'desktop' });
    await put('file_classification', 'file_classifications', 'file.classified', 20, null, { user: null, path: P1, cls: 'restricted', sev: 'medium' });
    await put('file_activity', 'file_events', 'file.copy', 60, ['file', 28], { path: P2, hash: H, loc: 'usb', meta: { source_path_hash: P1 } });

    const before = await getDeviceRisk(client, ep);
    assert.strictEqual(before.incidents.length, 0);
    const central = makeRpcClient(db);
    const quiet = { warn() {}, error() {}, log() {} };
    await correlatePending({ client: central, logger: quiet });
    const made = await decideIncidents({ client: central, logger: quiet, config: { enabled: true, alerts: false, minStrength: 'moderate', notifyMinSeverity: 'medium', rules: {} } });
    assert.strictEqual(made.created, 1, JSON.stringify(made));

    // the engine has an incident, but the setting is off: nothing read, nothing changed
    const off = await getDeviceRisk(client, ep);
    assert.deepStrictEqual([off.score, off.incidents.length, off.incidents_included, reads.length], [before.score, 0, false, 0]);
    const actor = (await db.query("insert into auth.users (id, email) values (gen_random_uuid(), 'a@example.test') returning id")).rows[0].id;
    await db.query("insert into public.risk_settings_versions (version, settings, event_config_hash, user_config_hash, device_config_hash, created_by) values (1, '{\"incidents\":{\"enabled\":true}}', 'a', 'b', 'c', $1)", [actor]);
    settingsLib.resetSettingsCache();

    const device = await getDeviceRisk(client, ep);
    assert.strictEqual(reads.length, 1);
    assert.strictEqual(device.incidents.length, 1);
    assert.ok(device.incidents[0].counted && device.incidents[0].events >= 1);
    assert.ok(device.score > before.score, `${device.score} > ${before.score}`);
    const user = await getCompositeRisk(client, 'corp\\alice');
    assert.strictEqual(user.incidents.length, 1);
    // every view gives the same score
    assert.strictEqual((await getRanking(client, { kind: 'devices' })).items[0].score, device.score);
    assert.strictEqual((await getRanking(client, { kind: 'users' })).items[0].score, user.score);
    assert.strictEqual((await getRanking(client, { kind: 'devices', source: 'usb' })).items[0].incidents, 0);
    const x = await explainRisk(client, 'devices', ep);
    assert.strictEqual(x.incidents[0].id, device.incidents[0].id);
    assert.ok(x.narrative.points.some((p) => p.startsWith('An open incident links')));

    for (const status of ['false_positive', 'resolved']) { // closing it returns to the single events
      await db.query("update public.incidents set status = $1 where source = 'correlation'", [status]);
      const closed = await getDeviceRisk(client, ep);
      assert.deepStrictEqual([closed.score, closed.incidents.length], [before.score, 0], status);
    }
  } finally {
    settingsLib.resetSettingsCache();
    await db.close();
  }
});

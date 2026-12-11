// Network module completion (migration 0057) against the real schema (PGlite,
// every migration applied): schema-2 events (flows, process user, protocol,
// DNS evidence) validated by API and table alike, version-1 compatibility,
// ingest of events BUILT BY THE AGENT (test/fixtures/network-agent-v2-events.json,
// written by EndpointDlp.Agent.Tests NetworkIntelligenceTests), the volume kept
// on network_connections, flow health, the daily roll-up, baselines over
// observed days, anomaly floors and direction, forwarding into UEBA without
// changing the risk formula, device incidents, idempotency, retention and
// access. Synthetic data; dummy credentials; nothing leaves the process.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { routeFileEventsToDb } = require('./helpers/agentRouteToDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');
const { supabase } = require('../src/lib/supabaseClient');
const agents = require('../src/routes/agents');
const { parseNetworkQuery, parseAnalyticsQuery, ANALYTICS_ROLES } = require('../src/routes/networkMonitoring');
const {
  validateNetworkConfig, validateNetworkEventItem, validateNetworkHealth, toNetworkRow, toNetworkHealthRow, NETWORK_CONFIG_DEFAULTS,
} = require('../src/lib/networkMonitoring');
const {
  NETWORK_METRICS, classifyNetworkObservation, runNetworkUebaDay, runNetworkUebaOnce, readNetworkUebaSettings,
} = require('../src/lib/network/networkUeba');
const { familyOf } = require('../src/lib/ueba/risk/riskScore');

const MIB = 1024 * 1024;
const FIXTURE = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', 'network-agent-v2-events.json'), 'utf8'));
const strip = (e) => JSON.parse(JSON.stringify(e));

const AT = '2026-11-20T10:00:00.000Z';
function v2(o = {}) {
  return {
    event_id: crypto.randomUUID(), schema_version: 2, event_type: 'connection_observed', source_type: 'connection_table', observed_at: AT,
    connection_key: `nc-${crypto.randomBytes(12).toString('hex')}`, protocol: 'tcp', address_family: 'ipv4', local_ip: '10.0.0.5', local_port: 50000,
    local_scope: 'private', remote_ip: '93.184.216.34', remote_port: 443, remote_scope: 'public', tcp_state: 'established', direction: 'outbound',
    first_seen_at: AT, last_seen_at: AT, observation_count: 1, sources: ['connection_table'], process_id: 4242, process_name: 'app.exe',
    process_status: 'resolved', telemetry_confidence: 'medium', policy_decision: 'allow', detections: [], risk_score: 0, risk_band: 'low',
    risk_factors: [], alert: false, process_user: 'ACME\\alice', process_user_status: 'resolved', app_protocol: 'https',
    app_protocol_basis: 'port_inferred', app_protocol_confidence: 'low', tls_status: 'not_collected', flow_status: 'access_denied', ...o,
  };
}
const measured = (sent, received, dSent = sent, dReceived = received, o = {}) => v2({
  flow_status: 'measured', flow_source: 'tcp_estats', flow_counted_since: AT, flow_coverage: 'since_first_observation', flow_basis: 'sample',
  bytes_sent: sent, bytes_received: received, segments_sent: 10, segments_received: 10, bytes_sent_delta: dSent, bytes_received_delta: dReceived,
  flow_resets: 0, ...o,
});
const flow = (sent, received, dSent, dReceived, o = {}) => measured(sent, received, dSent, dReceived, { event_type: 'connection_flow', source_type: 'tcp_estats', ...o });

describe('schema 2 validation (API)', () => {
  test('every event the agent built is accepted as is', () => {
    assert.equal(FIXTURE.length, 5);
    FIXTURE.forEach((e, i) => assert.equal(validateNetworkEventItem(e, i), null, JSON.stringify(e).slice(0, 160)));
    const types = FIXTURE.map((e) => e.event_type);
    assert.ok(types.includes('connection_flow') && types.includes('connection_closed'));
    const closed = FIXTURE.find((e) => e.event_type === 'connection_closed' && e.local_port === 50000);
    assert.equal(closed.flow_basis, 'last_sample');
  });

  test('version 1 events stay valid; new fields need version 2', () => {
    const v1 = { ...v2({ schema_version: 1 }) };
    for (const k of Object.keys(v1)) if (/^(process_user|app_protocol|tls_status|flow_status)/.test(k)) delete v1[k];
    assert.equal(validateNetworkEventItem(v1, 0), null);
    assert.match(validateNetworkEventItem({ ...v1, app_protocol: 'https' }, 0), /needs schema_version 2/);
    assert.match(validateNetworkEventItem({ ...v1, event_type: 'connection_flow', source_type: 'tcp_estats' }, 0), /need schema_version 2/);
  });

  test('forged or impossible volume / protocol / user claims are refused', () => {
    const cases = [
      [v2({ bytes_sent: 5 }), /only sent for a measured flow/],
      [measured(10, 10, 10, 10, { bytes_sent_delta: undefined }), /a measured flow carries/],
      [measured(-1, 0, 0, 0), /non-negative integer/],
      [measured(10, 10, 10, 10, { protocol: 'udp', event_type: 'udp_endpoint_observed', remote_ip: undefined, remote_port: undefined, tcp_state: undefined }), /only TCP connections are measured/],
      [measured(10, 10, 10, 10, { flow_source: 'pcap' }), /tcp_estats/],
      [measured(10, 10, 10, 10, { flow_basis: 'last_sample' }), /only reported on a closed connection/],
      [flow(10, 10, 10, 10, { source_type: 'connection_table' }), /comes from tcp_estats/],
      [v2({ event_type: 'connection_flow', source_type: 'tcp_estats' }), /a connection_flow event is a measured sample/],
      [v2({ app_protocol: 'https', app_protocol_basis: 'observed' }), /port_inferred/],
      [v2({ app_protocol: 'unknown', app_protocol_basis: 'port_inferred' }), /unknown has basis none/],
      [v2({ tls_status: 'tls1.3' }), /TLS is never inspected/],
      [v2({ tls_status: undefined }), /come all together/],
      [v2({ process_user_status: 'access_denied' }), /only sent when it was resolved/],
      [v2({ remote_domain_basis: 'dns_same_process' }), /all together/],
      [v2({ remote_domain_basis: 'dns_same_process', remote_domain_confidence: 'high', remote_domain_candidates: 1, remote_domain_observed_at: AT }), /needs a remote_domain/],
      [v2({ remote_domain: 'cdn.example', remote_domain_basis: 'guess', remote_domain_confidence: 'high', remote_domain_candidates: 1, remote_domain_observed_at: AT }), /dns_same_process/],
      [v2({ established_seen: false }), /connection_closed events only/],
      [v2({ http_path: '/upload' }), /not an accepted field/],
      [v2({ sni: 'x.example' }), /not an accepted field/],
    ];
    for (const [e, re] of cases) assert.match(validateNetworkEventItem(strip(e), 0) || 'ACCEPTED', re, JSON.stringify(strip(e)).slice(0, 100));
  });

  test('new config keys have the agent\'s ranges; defaults store nothing', () => {
    assert.deepEqual(validateNetworkConfig({ flow_statistics: true, flow_report_interval_seconds: 300, large_upload_mb: 100 }), { value: null });
    assert.deepEqual(validateNetworkConfig({ flow_statistics: false, large_upload_mb: 250, repeated_high_volume_count: 5 }).value,
      { flow_statistics: false, large_upload_mb: 250, repeated_high_volume_count: 5 });
    for (const [cfg, re] of [[{ flow_report_interval_seconds: 30 }, /between 60 and 3600/], [{ flow_max_connections: 9999 }, /16 and 4096/],
      [{ large_upload_mb: 0 }, /between 1/], [{ flow_statistics: 'yes' }, /boolean/], [{ packet_capture: true }, /not a recognized/]]) {
      assert.match(validateNetworkConfig(cfg).error, re);
    }
    // The agent applies the same defaults (NetworkSettings.From).
    const agent = fs.readFileSync(path.join(__dirname, '../../../agent/Services/NetworkMonitoring.cs'), 'utf8');
    assert.match(agent, /FlowReportIntervalSeconds: Range\(c\?\.FlowReportIntervalSeconds, 60, 3600, 300\)/);
    assert.match(agent, /LargeUploadBytes: Range\(c\?\.LargeUploadMb, 1, 102_400, 100\)/);
    assert.equal(NETWORK_CONFIG_DEFAULTS.large_upload_mb, 100);
  });

  test('health with flow statistics is accepted; older agents without it too', () => {
    const src = (status) => ({ status, consecutive_failures: 0 });
    const h = {
      reported_at: AT, monitoring_enabled: true, policy_version: 'v1', connection_table: src('healthy'), etw_kernel_network: src('access_denied'),
      etw_dns_client: src('access_denied'), threat_intel: src('not_loaded'), tracked_connections: 3, tcp_connections: 3, udp_endpoints: 0, queue_depth: 0,
      events_emitted: 5, events_dropped: 0, collector_restarts: 0, os_version: 'Windows',
    };
    assert.equal(validateNetworkHealth(h), null);
    const withFlow = { ...h, flow_statistics: { status: 'access_denied', detail: 'TCP extended statistics need administrator / LocalSystem; no byte counts', consecutive_failures: 0 }, flows_measured: 0 };
    assert.equal(validateNetworkHealth(withFlow), null);
    assert.equal(toNetworkHealthRow('e', withFlow).sources.flow_statistics.status, 'access_denied');
    assert.match(validateNetworkHealth({ ...h, flow_statistics: { status: 'great', consecutive_failures: 0 } }), /status must be one of/);
  });
});

describe('network behaviour scoring (pure)', () => {
  const base = { subject_type: 'user', subject_key: 'acme\\alice', endpoint_id: null, mean: 40 * MIB, stddev: 5 * MIB, sample_count: 20,
    window_start: '2026-10-31', window_end: '2026-11-19' };
  const score = (o) => classifyNetworkObservation({ ...base, metric: 'bytes_sent', ...o }, { day: '2026-11-20', now: new Date('2026-11-21T01:00:00Z') });

  test('an increase above the floor counts and is forwarded; the explanation says why', () => {
    const r = score({ observed: 900 * MIB });
    assert.equal(r.row.anomaly_level, 'ANOMALOUS');
    assert.equal(r.row.counted, true);
    assert.equal(r.forward, true);
    assert.equal(r.anomaly.activity_type, 'network:bytes_sent');
    assert.match(r.row.explanation, /data sent to public addresses: 900\.0 MiB on 2026-11-20 \(usual 40\.0 MiB ± 5\.0 MiB over 20 observed days/);
  });

  test('a decrease, a value under the floor, and a normal day are not counted', () => {
    const down = classifyNetworkObservation({ ...base, metric: 'connections', mean: 300, stddev: 20, observed: 10 }, { day: '2026-11-20' });
    assert.deepEqual([down.row.anomaly_level, down.row.counted, down.row.not_counted_reason, down.forward], ['ANOMALOUS', false, 'decrease', false]);
    const small = classifyNetworkObservation({ ...base, metric: 'distinct_destinations', mean: 2, stddev: 0.5, observed: 8 }, { day: '2026-11-20' });
    assert.deepEqual([small.row.counted, small.row.not_counted_reason], [false, 'below_floor']);
    const normal = score({ observed: 42 * MIB });
    assert.equal(normal.row, null);
    assert.equal(normal.forward, true); // NORMAL days go to UEBA so an episode can recover
  });

  test('outbound_share counts both ways; bytes_received is never forwarded', () => {
    const r = classifyNetworkObservation({ ...base, metric: 'outbound_share', mean: 0.6, stddev: 0.05, observed: 0.05 }, { day: '2026-11-20' });
    assert.deepEqual([r.row.direction, r.row.counted, r.forward], ['below', true, true]);
    const rx = classifyNetworkObservation({ ...base, metric: 'bytes_received', mean: 100 * MIB, stddev: 10 * MIB, observed: 5000 * MIB }, { day: '2026-11-20' });
    assert.equal(rx.row.counted, true);
    assert.equal(rx.forward, false);
    assert.equal(NETWORK_METRICS.alerts.forward, false); // alerts are already incidents
  });

  test('fewer than 10 observed days is insufficient: nothing is scored', () => {
    const r = score({ observed: 900 * MIB, sample_count: 9 });
    assert.equal(r.baseline.status, 'insufficient');
    assert.equal(r.row, null);
    assert.equal(r.forward, false);
  });

  test('network anomalies form one UEBA risk family; the formula is untouched', () => {
    assert.equal(familyOf('network:bytes_sent'), 'network');
    assert.equal(familyOf('network:new_destinations'), 'network');
  });
});

describe('migration 0057 in PostgreSQL', () => {
  let db;
  let app;
  let restore;
  let endpointId;
  let client;

  before(async () => {
    ({ db } = await createMigratedDb());
    app = express();
    app.use(express.json());
    app.use('/api/agents', agents.router);
  });
  after(async () => {
    await db.close();
  });
  beforeEach(async () => {
    await db.query('begin');
    endpointId = await createEndpoint(db);
    restore = routeFileEventsToDb(supabase, db, () => endpointId, ['network_events', 'network_health']);
    client = supabaseOverDb(db);
  });
  afterEach(async () => {
    restore();
    await db.query('rollback');
  });

  async function withServer(fn) {
    const server = app.listen(0);
    try {
      return await fn(`http://127.0.0.1:${server.address().port}`);
    } finally {
      server.close();
    }
  }
  const post = (route, body) => withServer(async (b) => {
    const res = await fetch(`${b}/api/agents/${route}`, {
      method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer test-token' }, body: JSON.stringify(body),
    });
    return { status: res.status, body: await res.json() };
  });
  async function tryInsert(e) {
    const row = toNetworkRow(endpointId, strip(e));
    const cols = Object.keys(row);
    await db.query('savepoint s');
    try {
      await db.query(`insert into public.network_events (${cols.join(', ')}) values (${cols.map((_, i) => `$${i + 1}`).join(', ')})`, cols.map((k) => row[k]));
      await db.query('release savepoint s');
      return true;
    } catch {
      await db.query('rollback to savepoint s');
      return false;
    }
  }
  const insert = async (events) => {
    for (const e of events) assert.equal(await tryInsert(e), true, JSON.stringify(strip(e)).slice(0, 160));
  };

  test('the agent\'s events are ingested once; the connection keeps its last measured volume', async () => {
    assert.deepEqual(await post('network-events', { events: FIXTURE }), { status: 200, body: { ok: true, inserted: FIXTURE.length } });
    assert.equal((await post('network-events', { events: FIXTURE })).status, 200);
    assert.equal((await db.query('select count(*)::int n from public.network_events where endpoint_id = $1', [endpointId])).rows[0].n, FIXTURE.length);
    const key = FIXTURE.find((e) => e.local_port === 50000).connection_key;
    const c = (await db.query('select * from public.network_connections where endpoint_id = $1 and connection_key = $2', [endpointId, key])).rows[0];
    assert.deepEqual([c.status, c.flow_status, Number(c.bytes_sent), Number(c.bytes_received), c.app_protocol, c.process_user],
      ['closed', 'measured', 61000, 3000, 'https', 'ACME\\alice']);
    const sum = (await db.query(
      'select sum(bytes_sent_delta)::bigint s from public.network_events where endpoint_id = $1 and connection_key = $2', [endpointId, key])).rows[0].s;
    assert.equal(Number(sum), 61000); // each byte reported once
    // A later, unmeasured event never erases the measurement.
    await insert([v2({ connection_key: key, observed_at: '2026-12-11T13:00:00.000Z', last_seen_at: '2026-12-11T13:00:00.000Z' })]);
    assert.equal(Number((await db.query('select bytes_sent from public.network_connections where connection_key = $1', [key])).rows[0].bytes_sent), 61000);
    // Old agents' events still go through the same route.
    const v1 = strip(v2({ schema_version: 1 }));
    for (const k of Object.keys(v1)) if (/^(process_user|app_protocol|tls_status|flow_status)/.test(k)) delete v1[k];
    assert.equal((await post('network-events', { events: [v1] })).status, 200);
    assert.equal((await post('network-events', { events: [{ ...v1, bytes_sent: 1 }] })).status, 400);
  });

  test('the table enforces the schema-2 shapes as well', async () => {
    assert.equal(await tryInsert(measured(10, 10)), true);
    assert.equal(await tryInsert(flow(10, 10, 10, 10)), true);
    const v1 = { ...v2({ schema_version: 1 }), bytes_sent: 5 };
    assert.equal(await tryInsert(v1), false);
    assert.equal(await tryInsert(measured(10, 10, 10, 10, { bytes_sent_delta: null })), false);
    assert.equal(await tryInsert(v2({ bytes_sent: 5 })), false);
    assert.equal(await tryInsert(flow(10, 10, 10, 10, { flow_basis: 'last_sample' })), false);
    assert.equal(await tryInsert(v2({ app_protocol_basis: 'observed' })), false);
    assert.equal(await tryInsert(v2({ app_protocol: 'unknown' })), false);
    assert.equal(await tryInsert(v2({ process_user_status: 'unknown' })), false);
    assert.equal(await tryInsert(v2({ established_seen: true })), false);
    assert.equal(await tryInsert(v2({ event_type: 'connection_flow', source_type: 'tcp_estats' })), false);
    const detection = { rule_id: 'NET-LARGE-UPLOAD', severity: 'medium', reason: 'large', evidence: 'app.exe -> x: 120 MiB' };
    assert.equal(await tryInsert(flow(120 * MIB, 0, 120 * MIB, 0, {
      detections: [detection], policy_decision: 'alert', alert: false, risk_score: 25, risk_band: 'medium',
      risk_factors: [{ code: 'volume:large_upload', points: 25, description: 'large upload on one connection' }],
    })), true);
  });

  test('flow health is stored with the other sources', async () => {
    const src = (status) => ({ status, consecutive_failures: 0 });
    const h = {
      reported_at: AT, monitoring_enabled: true, policy_version: 'v1', connection_table: src('healthy'), etw_kernel_network: src('running'),
      etw_dns_client: src('running'), threat_intel: src('healthy'), flow_statistics: src('healthy'), flows_measured: 12, tracked_connections: 40,
      tcp_connections: 30, udp_endpoints: 10, queue_depth: 0, events_emitted: 100, events_dropped: 0, collector_restarts: 0, os_version: 'Windows',
    };
    // The route upserts (update on conflict), which the test shim can't emulate: store the mapped row directly.
    assert.equal(validateNetworkHealth(h), null);
    const row0 = toNetworkHealthRow(endpointId, h);
    const cols = Object.keys(row0);
    await db.query(`insert into public.network_health (${cols.join(', ')}) values (${cols.map((_, i) => `$${i + 1}`).join(', ')})`,
      cols.map((k) => (k === 'sources' ? JSON.stringify(row0[k]) : row0[k])));
    const row = (await db.query('select sources, flows_measured from public.network_health where endpoint_id = $1', [endpointId])).rows[0];
    assert.deepEqual([row.sources.flow_statistics.status, row.flows_measured], ['healthy', 12]);
  });

  // ---- behaviour analytics ------------------------------------------------
  const DAY = '2026-11-20';
  const NOW = new Date('2026-11-21T01:00:00.000Z');
  async function seedHistory(subjectType, subjectKey, metric, values, endDay = '2026-11-19') {
    for (let i = 0; i < values.length; i++) {
      const day = new Date(Date.parse(`${endDay}T00:00:00Z`) - i * 2 * 86400000).toISOString().slice(0, 10); // every other day: gaps are not zeros
      await db.query(
        `insert into public.network_daily_metrics (subject_type, subject_key, endpoint_id, day, metric, value) values ($1, $2, $3, $4, $5, $6)`,
        [subjectType, subjectKey, subjectType === 'device' ? endpointId : null, day, metric, values[i]]);
    }
  }
  const noisy = (n, mean, spread) => Array.from({ length: n }, (_, i) => mean + ((i % 5) - 2) * spread);

  test('roll-up: per device and per person, measured volume only, service accounts excluded, idempotent', async () => {
    await insert([
      v2({ observed_at: `${DAY}T08:00:00.000Z` }),
      measured(5 * MIB, MIB, 5 * MIB, MIB, { observed_at: `${DAY}T08:05:00.000Z` }),
      flow(9 * MIB, MIB, 4 * MIB, 0, { observed_at: `${DAY}T08:10:00.000Z`, remote_ip: '198.51.100.7' }),
      measured(50 * MIB, 0, 50 * MIB, 0, { observed_at: `${DAY}T09:00:00.000Z`, remote_ip: '10.1.2.3', remote_scope: 'private' }), // LAN: not counted
      v2({ observed_at: `${DAY}T09:30:00.000Z`, process_user: 'NT AUTHORITY\\SYSTEM', process_name: 'svchost.exe' }),
      v2({ observed_at: `${DAY}T10:00:00.000Z`, event_type: 'connection_closed', closed_basis: 'inferred', established_seen: false, tcp_state: 'syn_sent' }),
      v2({ observed_at: '2026-11-21T00:00:01.000Z' }), // the next day
    ]);
    const n1 = await client.rpc('network_rollup_day', { p_day: DAY });
    const n2 = await client.rpc('network_rollup_day', { p_day: DAY });
    assert.equal(n1.data, n2.data);
    const m = Object.fromEntries((await db.query(
      `select subject_type || '/' || metric k, value from public.network_daily_metrics where day = $1`, [DAY])).rows.map((r) => [r.k, r.value]));
    assert.equal(m['user/bytes_sent'], 9 * MIB);          // public only; deltas summed
    assert.equal(m['device/bytes_sent'], 9 * MIB);
    assert.equal(m['user/connections'], 3);               // SYSTEM's connection is the device's, not alice's; a flow report is not a new connection
    assert.equal(m['device/connections'], 4);
    assert.equal(m['user/failed_connections'], 1);
    assert.equal(m['user/distinct_destinations'], 2);
    assert.equal(m['user/new_destinations'], 2);
    const subjects = (await db.query(`select distinct subject_key from public.network_daily_metrics where subject_type = 'user'`)).rows.map((r) => r.subject_key);
    assert.deepEqual(subjects, ['acme\\alice']);         // UEBA's naming; no service account
    // No flow measured at all that day: volume is null, never zero.
    await insert([v2({ observed_at: '2026-11-18T08:00:00.000Z', process_user: 'ACME\\bob' })]);
    await client.rpc('network_rollup_day', { p_day: '2026-11-18' });
    const bob = (await db.query(`select value from public.network_daily_metrics where subject_key = 'acme\\bob' and metric = 'bytes_sent'`)).rows[0];
    assert.equal(bob.value, null);
    const today = await client.rpc('network_rollup_day', { p_day: new Date().toISOString().slice(0, 10) });
    assert.match(today.error.message, /only a completed UTC day/);
  });

  test('a day is scored against observed days; anomalies are stored, explained, forwarded to UEBA and raise one device incident', async () => {
    await seedHistory('user', 'acme\\alice', 'bytes_sent', noisy(20, 40 * MIB, 2 * MIB));
    await seedHistory('device', endpointId, 'bytes_sent', noisy(20, 40 * MIB, 2 * MIB));
    await seedHistory('user', 'acme\\alice', 'connections', noisy(20, 300, 10));
    await seedHistory('user', 'acme\\alice', 'distinct_destinations', noisy(4, 3, 1)); // too few days: insufficient
    await insert([
      v2({ observed_at: `${DAY}T08:00:00.000Z`, remote_domain: 'files.example.com', remote_domain_basis: 'dns_same_process', remote_domain_confidence: 'high',
        remote_domain_candidates: 1, remote_domain_observed_at: `${DAY}T07:59:59.000Z`, process_name: 'rclone.exe' }),
      flow(900 * MIB, MIB, 900 * MIB, MIB, { observed_at: `${DAY}T09:00:00.000Z`, remote_domain: 'files.example.com', process_name: 'rclone.exe',
        remote_domain_basis: 'dns_same_process', remote_domain_confidence: 'high', remote_domain_candidates: 1, remote_domain_observed_at: `${DAY}T07:59:59.000Z` }),
    ]);

    const r1 = await runNetworkUebaDay(client, DAY, { now: NOW });
    assert.equal(r1.incidents, 1);
    const rows = (await db.query('select * from public.network_anomalies where day = $1 order by subject_type, metric', [DAY])).rows;
    const userBytes = rows.find((r) => r.subject_type === 'user' && r.metric === 'bytes_sent');
    assert.deepEqual([userBytes.anomaly_level, userBytes.counted, userBytes.ueba_activity_type], ['ANOMALOUS', true, 'network:bytes_sent']);
    assert.match(userBytes.explanation, /900\.0 MiB on 2026-11-20 \(usual 40\.0 MiB/);
    assert.equal(userBytes.evidence.top_processes[0].process, 'rclone.exe');
    assert.equal(userBytes.evidence.top_destinations[0].destination, 'files.example.com');
    const userConns = rows.find((r) => r.subject_type === 'user' && r.metric === 'connections');
    assert.deepEqual([userConns.direction, userConns.counted, userConns.not_counted_reason, userConns.ueba_activity_type], ['below', false, 'decrease', null]);
    const insufficient = (await db.query(
      `select status, sample_count from public.network_baselines where subject_key = 'acme\\alice' and metric = 'distinct_destinations' and as_of_day = $1`, [DAY])).rows[0];
    assert.deepEqual(insufficient, { status: 'insufficient', sample_count: 4 });

    // UEBA: the person's anomaly is a normal anomaly result, risk inputs see it.
    const ueba = (await db.query(`select activity_type, anomaly_level from public.ueba_anomaly_results where user_id = 'acme\\alice' order by activity_type`)).rows;
    assert.deepEqual(ueba.find((u) => u.activity_type === 'network:bytes_sent'), { activity_type: 'network:bytes_sent', anomaly_level: 'ANOMALOUS' });
    assert.equal(ueba.some((u) => u.activity_type === 'network:connections'), false); // a decrease is not evidence
    const inputs = await client.rpc('ueba_risk_inputs', { p_user_id: 'acme\\alice', p_as_of: NOW.toISOString(), p_window_seconds: 30 * 86400, p_max_rows: 100 });
    assert.equal(inputs.error, null);
    assert.match(JSON.stringify(inputs.data), /network:bytes_sent/);

    const incident = (await db.query(`select i.summary, a.severity from public.incidents i join public.alerts a on a.incident_id = i.id
      where i.endpoint_id = $1 and i.source = 'network'`, [endpointId])).rows;
    assert.equal(incident.length, 1);
    assert.match(incident[0].summary, /^Network behaviour anomaly: bytes_sent on 2026-11-20 -- .*not proof of compromise/);

    // Re-running the day changes nothing.
    const r2 = await runNetworkUebaDay(client, DAY, { now: NOW });
    assert.equal(r2.incidents, 0);
    const again = async (sql) => (await db.query(sql)).rows[0].n;
    assert.equal(await again(`select count(*)::int n from public.network_anomalies where day = '${DAY}'`), rows.length);
    assert.equal(await again(`select count(*)::int n from public.ueba_anomaly_results where user_id = 'acme\\alice'`), ueba.length);
    assert.equal(await again(`select count(*)::int n from public.incidents where endpoint_id = '${endpointId}' and source = 'network'`), 1);
  });

  test('the job takes the lease, processes completed days, and skips when the lease is held', async () => {
    const settings = readNetworkUebaSettings({ NETWORK_UEBA_JOB_ENABLED: 'true', NETWORK_UEBA_CATCHUP_DAYS: '2' });
    assert.equal(settings.enabled, true);
    assert.throws(() => readNetworkUebaSettings({ NETWORK_UEBA_CATCHUP_DAYS: '40' }), /between 1 and 14/);
    assert.equal(readNetworkUebaSettings({}).enabled, false); // opt-in
    const logs = [];
    const run = await runNetworkUebaOnce(client, settings, { now: NOW, owner: 'a', log: (e, f) => logs.push({ e, f }) });
    assert.deepEqual(run.days.map((d) => d.day), ['2026-11-19', '2026-11-20']);
    await client.rpc('ueba_job_lock_acquire', { p_job: 'network_ueba', p_owner: 'other', p_ttl_seconds: 600 });
    const held = await runNetworkUebaOnce(client, settings, { now: new Date(), owner: 'b', log: (e, f) => logs.push({ e, f }) });
    assert.equal(held.ran, false);
    assert.ok(logs.some((l) => l.e === 'network_ueba_lock_held'));
  });

  test('retention keeps the aggregates a baseline needs', async () => {
    const day = (n) => new Date(Date.now() - n * 86400000).toISOString().slice(0, 10);
    for (const [d, v] of [[day(200), 1], [day(60), 2]]) {
      await db.query(`insert into public.network_daily_metrics (subject_type, subject_key, day, metric, value) values ('user', 'acme\\alice', $1, 'connections', $2)`, [d, v]);
    }
    await db.query('select public.prune_network_data(30)');
    const kept = (await db.query(`select value from public.network_daily_metrics where subject_key = 'acme\\alice'`)).rows.map((r) => r.value);
    assert.deepEqual(kept, [2]);
  });

  test('analytics tables: not readable by anon, readable through RLS only', async () => {
    for (const t of ['network_daily_metrics', 'network_baselines', 'network_anomalies', 'network_destination_history']) {
      const r = (await db.query(`select has_table_privilege('anon', 'public.${t}', 'select') a, relrowsecurity r from pg_class where relname = $1`, [t])).rows[0];
      assert.deepEqual([r.a, r.r], [false, true], t);
    }
    for (const f of ['network_rollup_day(date)', 'network_save_results(date,jsonb,jsonb)', 'network_raise_anomaly_incident(uuid)']) {
      const r = (await db.query(`select has_function_privilege('authenticated', 'public.${f}', 'execute') x`)).rows[0];
      assert.equal(r.x, false, f);
    }
  });

  const ANALYTICS_TABLES = ['network_daily_metrics', 'network_baselines', 'network_anomalies', 'network_destination_history'];

  test('analytics tables: one SELECT policy each, with the UEBA rule (0047)', async () => {
    const policies = (await db.query('select tablename, cmd, roles::text, qual from pg_policies where tablename = any($1)', [ANALYTICS_TABLES])).rows;
    assert.deepEqual(policies.map((p) => p.tablename).sort(), [...ANALYTICS_TABLES].sort());
    for (const p of policies) {
      assert.equal(p.cmd, 'SELECT', p.tablename);
      assert.match(p.roles, /authenticated/, p.tablename);
      assert.match(p.qual, /current_user_role\(\)/, p.tablename);
      assert.match(p.qual, /admin.*auditor.*super_admin/s, p.tablename);
      assert.match(p.qual, /session_meets_role_requirements\(\)/, p.tablename);
      assert.doesNotMatch(p.qual, /read_only/, p.tablename);
    }
  });

  test('analytics tables as a signed-in session: read_only none; auditor reads; admin needs MFA (aal2)', async () => {
    await db.query(`insert into public.network_daily_metrics (subject_type, subject_key, day, metric, value) values ('user', 'acme\\alice', '2026-11-20', 'connections', 60)`);
    await db.query(`insert into public.network_baselines (subject_type, subject_key, metric, as_of_day, status, mean, stddev, sample_count, window_start, window_end)
      values ('user', 'acme\\alice', 'connections', '2026-11-20', 'ready', 10, 2, 12, '2026-11-01', '2026-11-19')`);
    await db.query(`insert into public.network_anomalies (subject_type, subject_key, day, metric, observed_value, anomaly_level, counted, explanation)
      values ('user', 'acme\\alice', '2026-11-20', 'connections', 60, 'ANOMALOUS', true, 'test')`);
    await db.query(`insert into public.network_destination_history (subject_type, subject_key, destination, first_seen_day, last_seen_day)
      values ('user', 'acme\\alice', 'example.test', '2026-11-20', '2026-11-20')`);
    const users = {};
    for (const role of ['read_only', 'auditor', 'admin', 'super_admin']) {
      // eslint-disable-next-line no-await-in-loop
      const uid = (await db.query('insert into auth.users (email) values ($1) returning id', [`${role}.network@example.test`])).rows[0].id;
      // eslint-disable-next-line no-await-in-loop
      await db.query('update public.profiles set role = $1 where id = $2', [role, uid]);
      users[role] = uid;
    }
    // Rolled back with the test's transaction.
    await db.exec("create or replace function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('test.uid', true), '')::uuid $$");
    await db.exec("create or replace function auth.jwt() returns jsonb language sql stable as $$ select jsonb_build_object('aal', nullif(current_setting('test.aal', true), '')) $$");
    const visible = async (role, aal, table) => {
      await db.exec(`set test.uid = '${users[role]}'`);
      await db.exec(`set test.aal = '${aal}'`);
      await db.exec('set role authenticated');
      try {
        return (await db.query(`select count(*)::int n from public.${table}`)).rows[0].n;
      } finally {
        await db.exec('reset role');
      }
    };
    for (const t of ANALYTICS_TABLES) {
      // eslint-disable-next-line no-await-in-loop
      assert.equal(await visible('read_only', 'aal2', t), 0, `read_only must not read ${t}`);
      // eslint-disable-next-line no-await-in-loop
      assert.equal(await visible('auditor', 'aal1', t), 1, `auditor reads ${t}`);
      // eslint-disable-next-line no-await-in-loop
      assert.equal(await visible('admin', 'aal1', t), 0, `admin without MFA reads nothing in ${t}`);
      // eslint-disable-next-line no-await-in-loop
      assert.equal(await visible('admin', 'aal2', t), 1, `admin with MFA reads ${t}`);
      // eslint-disable-next-line no-await-in-loop
      assert.equal(await visible('super_admin', 'aal2', t), 1, `super_admin with MFA reads ${t}`);
    }
  });
});

describe('console routes', () => {
  test('new filters are validated', () => {
    assert.equal(parseNetworkQuery({ app_protocol: 'https', flow_status: 'measured', user: 'ACME\\alice', min_bytes_sent: '1048576' }).error, undefined);
    assert.match(parseNetworkQuery({ app_protocol: 'tls' }).error, /app_protocol/);
    assert.match(parseNetworkQuery({ flow_status: 'guessed' }).error, /flow_status/);
    assert.match(parseNetworkQuery({ user: 'a%' }).error, /account name/);
    assert.match(parseNetworkQuery({ min_bytes_sent: '-1' }).error, /non-negative/);
    assert.equal(parseAnalyticsQuery({ subject_type: 'user', subject_key: 'ACME\\Alice ', metric: 'bytes_sent', level: 'ANOMALOUS' }).value.subjectKey, 'acme\\alice');
    assert.match(parseAnalyticsQuery({ subject_type: 'device', subject_key: 'not-a-uuid' }).error, /endpoint id/);
    assert.match(parseAnalyticsQuery({ metric: 'urls_visited' }).error, /metric/);
    assert.match(parseAnalyticsQuery({ from: '2026-13' }).error, /YYYY-MM-DD/);
  });

  test('behaviour analytics are read with the UEBA roles', () => {
    const ueba = fs.readFileSync(path.join(__dirname, '../src/routes/ueba.js'), 'utf8');
    assert.match(ueba, /requireRole\(\['admin', 'auditor', 'super_admin'\]\)/);
    assert.deepEqual(ANALYTICS_ROLES, ['admin', 'auditor', 'super_admin']);
  });
});

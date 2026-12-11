// Network monitoring, Phase 1 (migration 0043) against the real schema
// (PGlite, every migration applied): network_config validation (API and
// table), event validation (UDP has no peer, no block decision, no unknown
// fields, risk arithmetic), idempotent ingest through the agent route, the
// network_connections latest-state trigger, incidents / alerts with their
// cooldown, health rows, retention, RLS / anon grants, console query
// parsing, and the agent <-> server field contract. Synthetic data; dummy
// credentials.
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
const { supabase } = require('../src/lib/supabaseClient');
const agents = require('../src/routes/agents');
const { validatePolicyInput } = require('../src/routes/policies');
const { parseNetworkQuery } = require('../src/routes/networkMonitoring');
const {
  validateNetworkConfig, validateNetworkEventItem, validateNetworkHealth, toNetworkRow, toNetworkHealthRow, normalizeCidr, normalizeDomain,
  NET_RULES, NET_EVENT_TYPES,
} = require('../src/lib/networkMonitoring');

const AT = '2026-10-12T09:00:00.000Z';
const KEY = `nc-${'a1'.repeat(12)}`;

function conn(o = {}) {
  return {
    event_id: crypto.randomUUID(), schema_version: 1, event_type: 'connection_observed', source_type: 'connection_table', observed_at: AT,
    connection_key: KEY, protocol: 'tcp', address_family: 'ipv4', local_ip: '10.0.0.5', local_port: 50000, local_scope: 'private',
    remote_ip: '93.184.216.34', remote_port: 443, remote_scope: 'public', tcp_state: 'established', direction: 'outbound',
    first_seen_at: AT, last_seen_at: AT, observation_count: 1, sources: ['connection_table'], process_id: 4242, process_name: 'chrome.exe',
    process_start_time: '2026-10-12T08:00:00.000Z', process_status: 'resolved', telemetry_confidence: 'high',
    policy_decision: 'allow', detections: [], risk_score: 0, risk_band: 'low', risk_factors: [], alert: false, ...o,
  };
}

// Blocked IP (50) + suspicious port (20) + correlation (10) = 80.
const flagged = (o = {}) => conn({
  remote_ip: '203.0.113.9', remote_port: 4444, policy_decision: 'alert', alert: true, risk_score: 80, risk_band: 'critical',
  detections: [
    { rule_id: 'NET-BLOCKED-IP', severity: 'high', reason: 'destination is on the policy\'s blocked IP list', evidence: '203.0.113.9 in 203.0.113.0/24' },
    { rule_id: 'NET-SUSPICIOUS-PORT', severity: 'medium', reason: 'outbound connection to a suspicious port', evidence: '203.0.113.9:4444' },
  ],
  risk_factors: [
    { code: 'rule:blocked_ip', points: 50, description: 'destination on the blocked IP list' },
    { code: 'port:suspicious', points: 20, description: 'suspicious destination port' },
    { code: 'correlation:multiple', points: 10, description: 'several independent indicators' },
  ],
  ...o,
});

const udp = (o = {}) => conn({
  event_type: 'udp_endpoint_observed', protocol: 'udp', local_ip: '0.0.0.0', local_port: 5353, local_scope: 'unspecified', remote_ip: undefined,
  remote_port: undefined, remote_scope: undefined, tcp_state: undefined, direction: 'unknown', connection_key: `nc-${'b2'.repeat(12)}`, ...o,
});

const dns = (o = {}) => ({
  event_id: crypto.randomUUID(), schema_version: 1, event_type: 'dns_query', source_type: 'etw_dns_client', observed_at: AT, process_id: 4242,
  process_name: 'chrome.exe', process_status: 'resolved', dns_query_name: 'files.example.com', dns_query_type: 'A', dns_status: 0,
  dns_response_addresses: ['198.51.100.20'], telemetry_confidence: 'medium', policy_decision: 'allow', detections: [], risk_score: 0,
  risk_band: 'low', risk_factors: [], alert: false, ...o,
});

const strip = (e) => JSON.parse(JSON.stringify(e)); // drop undefined like the agent's WhenWritingNull

function health(o = {}) {
  const src = (status, extra = {}) => ({ status, consecutive_failures: 0, ...extra });
  return {
    reported_at: AT, monitoring_enabled: true, policy_version: 'v1',
    connection_table: src('healthy', { last_success_at: AT }), etw_kernel_network: src('access_denied', { detail: 'needs admin', events_lost: 0 }),
    etw_dns_client: src('access_denied', { detail: 'needs admin', events_lost: 0 }), threat_intel: src('not_loaded'),
    tracked_connections: 12, tcp_connections: 9, udp_endpoints: 3, queue_depth: 0, events_emitted: 40, events_dropped: 0, collector_restarts: 1,
    os_version: 'Microsoft Windows NT 10.0.19045.0', ...o,
  };
}

describe('network_config validation (API)', () => {
  test('defaults store nothing; lists are normalized; IP / domain conflicts and blocking keys are refused', () => {
    assert.deepEqual(validateNetworkConfig(null), { value: null });
    assert.deepEqual(validateNetworkConfig({ poll_interval_seconds: 15, protocols: ['udp', 'tcp'], alert_min_risk: 50, suspicious_ports: [4444, 23, 1337, 5555, 6667, 31337] }), { value: null });
    const { value } = validateNetworkConfig({
      blocked_ips: ['203.0.113.77/24', '203.0.113.0/24', '::ffff:198.51.100.7'], allowed_ips: ['2001:DB8::1/32'],
      blocked_domains: ['Bücher.Example.', 'evil.example'], sensitive_processes: ['PowerShell.exe'], protocols: ['tcp'], process_paths: true,
      suspicious_ports: [8081, 8081, 22],
    });
    assert.deepEqual(value, {
      protocols: ['tcp'], process_paths: true, blocked_ips: ['203.0.113.0/24', '198.51.100.7'], allowed_ips: ['2001:db8::/32'],
      blocked_domains: ['xn--bcher-kva.example', 'evil.example'], suspicious_ports: [22, 8081], sensitive_processes: ['powershell.exe'],
    });
    for (const [cfg, re] of [
      [{ blocked_ips: ['10.0.0.0/8'], allowed_ips: ['10.1.2.3/8'] }, /in both blocked_ips and allowed_ips/],
      [{ blocked_domains: ['a.example'], allowed_domains: ['A.example.'] }, /in both/],
      [{ blocked_ips: ['300.1.1.1'] }, /invalid IP/],
      [{ blocked_domains: ['https://evil.example/x'] }, /invalid host name/],
      [{ poll_interval_seconds: 1 }, /between 5 and 300/],
      [{ protocols: [] }, /non-empty/],
      [{ excluded_processes: ['C:\\Windows\\x.exe'] }, /not a path/],
      [{ block: true }, /alerting only/],
      [{ firewall: 'on' }, /never blocks traffic/],
      [{ capture_payloads: true }, /not a recognized setting/],
      [{ suspicious_ports: [0] }, /1-65535/],
      [[], /must be an object/],
    ]) {
      assert.match(validateNetworkConfig(cfg).error, re, JSON.stringify(cfg));
    }
    assert.equal(normalizeCidr('fe80::1%12'), null);
    assert.equal(normalizeDomain('has space.example'), null);
  });

  test('the policy API accepts network_config only on monitor_network', async () => {
    const base = { name: 'Net', type: 'monitor_network', enabled: true, target_type: 'all' };
    assert.equal(await validatePolicyInput({ ...base, network_config: { blocked_ips: ['203.0.113.0/24'] } }), null);
    assert.match(await validatePolicyInput({ ...base, type: 'monitor_clipboard', network_config: {} }), /only be set on a monitor_network/);
    assert.match(await validatePolicyInput({ ...base, network_config: { alert_min_risk: 101 } }), /alert_min_risk/);
  });
});

describe('network event validation (API)', () => {
  test('valid connection, UDP and DNS events pass', () => {
    for (const e of [conn(), flagged(), strip(udp()), dns(), conn({ event_type: 'connection_closed', closed_basis: 'inferred', tcp_state: 'time_wait' })]) {
      assert.equal(validateNetworkEventItem(strip(e), 0), null, JSON.stringify(e));
    }
  });

  test('forged or inconsistent events are refused', () => {
    const cases = [
      [strip(udp({ remote_ip: '8.8.8.8', remote_port: 53 })), /UDP table has no connected peer/],
      [conn({ payload: 'GET / HTTP/1.1' }), /not an accepted field/],
      // Byte counts exist only in schema 2 (0057), only when measured; never on a v1 event.
      [conn({ bytes_sent: 100 }), /needs schema_version 2/],
      [conn({ http_url: 'https://x.example/a?b=c' }), /not an accepted field/],
      [conn({ command_line: 'x' }), /not an accepted field/],
      [flagged({ policy_decision: 'block' }), /never blocks/],
      [conn({ alert: true }), /needs at least one detection/],
      [flagged({ policy_decision: 'allow' }), /exactly when there is a detection/],
      [flagged({ risk_score: 70, risk_band: 'high' }), /add up to 80/],
      [flagged({ risk_band: 'high' }), /must be critical/],
      [conn({ risk_factors: [{ code: 'rule:x', points: -5, description: 'd' }], risk_score: 0 }), /only score:clamp may be negative/],
      [flagged({ detections: [{ rule_id: 'NET-MADE-UP', severity: 'high', reason: 'r', evidence: 'e' }] }), /known rule id/],
      [conn({ local_ip: '::1' }), /must be an ipv4 address/],
      [conn({ remote_port: 70000 }), /0-65535/],
      [conn({ connection_key: 'abc' }), /nc-<24 hex>/],
      [conn({ closed_basis: 'observed' }), /exactly on a closed event/],
      [conn({ event_type: 'connection_closed' }), /exactly on a closed event/],
      [conn({ last_seen_at: '2026-10-12T08:00:00.000Z' }), /before first_seen_at/],
      [conn({ sources: ['etw_dns_client'] }), /sources must list/],
      [dns({ protocol: 'tcp' }), /does not apply to a dns_query/],
      [dns({ dns_query_name: 'Files.Example.COM' }), /normalized host name/],
      [dns({ dns_response_addresses: ['not-an-ip'] }), /up to 16 IP addresses/],
      [conn({ dns_query_name: 'x.example' }), /only applies to a dns_query/],
      [conn({ process_name: 'a\u0007b' }), /printable text/],
      [conn({ schema_version: 3 }), /schema_version must be 1 or 2/],
    ];
    for (const [e, re] of cases) {
      assert.match(validateNetworkEventItem(e, 0) || '', re, JSON.stringify(e).slice(0, 120));
    }
  });

  test('health reports: every status is explicit, unknown fields refused', () => {
    assert.equal(validateNetworkHealth(health()), null);
    assert.match(validateNetworkHealth(health({ etw_kernel_network: { status: 'fine', consecutive_failures: 0 } })), /status must be one of/);
    assert.match(validateNetworkHealth(health({ secrets: 1 })), /not an accepted field/);
    assert.match(validateNetworkHealth(health({ queue_depth: -1 })), /non-negative/);
  });

  test('console query parsing', () => {
    assert.equal(parseNetworkQuery({ remote_ip: '8.8.8.8', remote_port: '443', protocol: 'tcp', rule_id: 'NET-HIGH-RATE', min_risk: '50' }).error, undefined);
    assert.match(parseNetworkQuery({ remote_ip: 'x' }).error, /IP address/);
    assert.match(parseNetworkQuery({ process: 'a,b)' }).error, /process name/);
    assert.match(parseNetworkQuery({ domain: 'a b' }).error, /host name/);
    assert.match(parseNetworkQuery({ rule_id: 'X' }).error, /rule_id/);
    assert.match(parseNetworkQuery({ remote_port: '99999' }).error, /0-65535/);
  });
});

describe('agent <-> server contract', () => {
  const root = path.join(__dirname, '..', '..', '..');
  test('every agent event / health / config field is accepted, and the rule ids match', () => {
    const model = fs.readFileSync(path.join(root, 'agent/Models/NetworkModels.cs'), 'utf8');
    const block = (name) => model.slice(model.indexOf(`record ${name}`), model.indexOf('\n}', model.indexOf(`record ${name}`)) + 2);
    const fields = (src) => [...src.matchAll(/JsonPropertyName\("([a-z_]+)"\)/g)].map((m) => m[1]);
    const eventFields = fields(block('NetworkEventItem'));
    assert.ok(eventFields.length > 30);
    // Every field the agent can send is accepted (in a dns or a connection event).
    for (const f of eventFields) {
      const e = f.startsWith('dns_') ? dns() : conn();
      if (e[f] === undefined) e[f] = f === 'baseline' ? true : f === 'previous_state' ? 'syn_sent' : f === 'process_path' ? 'C:\\x.exe'
        : f === 'remote_domain' ? 'x.example' : f === 'policy_id' ? crypto.randomUUID() : f === 'policy_version' ? 'v' : undefined;
      assert.equal(validateNetworkEventItem(e, 0), null, f);
    }
    const security = fs.readFileSync(path.join(root, 'agent/Services/NetworkMonitoring.cs'), 'utf8');
    const agentRules = [...security.matchAll(/public const string \w+ = "(NET-[A-Z-]+)"/g)].map((m) => m[1]);
    assert.deepEqual([...agentRules].sort(), [...NET_RULES].sort());
    const typesClass = security.slice(security.indexOf('class NetworkEventTypes'), security.indexOf('class NetworkSourceTypes'));
    const agentTypes = [...typesClass.matchAll(/public const string \w+ = "((?:connection|udp_endpoint|dns)_[a-z_]+)"/g)].map((m) => m[1]);
    assert.deepEqual([...agentTypes].sort(), [...NET_EVENT_TYPES].sort());
    const policyModels = fs.readFileSync(path.join(root, 'agent/Models/PolicyModels.cs'), 'utf8');
    const cfg = policyModels.slice(policyModels.indexOf('public record NetworkConfig('), policyModels.indexOf(');', policyModels.indexOf('public record NetworkConfig(')));
    for (const key of fields(cfg)) {
      assert.doesNotMatch(validateNetworkConfig({ [key]: null }).error || '', /not a recognized/, key);
    }
    // The rule list was restated (with the volume rules) by 0057: the latest definition must name every rule.
    const migration = fs.readFileSync(path.join(root, 'manager/supabase/migrations/0057_network_intelligence.sql'), 'utf8');
    for (const r of NET_RULES) assert.match(migration, new RegExp(`'${r}'`));
  });
});

describe('migration 0043 in PostgreSQL', () => {
  let db;
  let app;
  let restore;
  let endpointId;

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
    restore = routeFileEventsToDb(supabase, db, () => endpointId, ['network_events']);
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
  const post = (events) => withServer(async (base) => {
    const res = await fetch(`${base}/api/agents/network-events`, {
      method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer test-token' }, body: JSON.stringify({ events: events.map(strip) }),
    });
    return { status: res.status, body: await res.json() };
  });
  async function tryQuery(sql, params) {
    await db.query('savepoint s');
    try {
      await db.query(sql, params);
      await db.query('release savepoint s');
      return true;
    } catch {
      await db.query('rollback to savepoint s');
      return false;
    }
  }
  const insertRow = (e) => {
    const row = toNetworkRow(endpointId, strip(e));
    const cols = Object.keys(row);
    return tryQuery(`insert into public.network_events (${cols.join(', ')}) values (${cols.map((_, i) => `$${i + 1}`).join(', ')})`, cols.map((k) => row[k]));
  };

  test('agent authentication is required', async () => {
    const original = supabase.from;
    supabase.from = () => ({ select: () => ({ eq: () => ({ maybeSingle: async () => ({ data: null, error: null }) }) }) });
    try {
      const r = await withServer(async (base) => (await fetch(`${base}/api/agents/network-events`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ events: [conn()] }) })).status);
      assert.equal(r, 401);
    } finally {
      supabase.from = original;
    }
  });

  test('events are stored once, the latest state is tracked, and alerts become incidents with a cooldown', async () => {
    const t = (s) => `2026-10-12T09:00:${String(s).padStart(2, '0')}.000Z`;
    const k2 = `nc-${'c3'.repeat(12)}`;
    const batch = [
      conn({ observed_at: t(1), first_seen_at: t(1), last_seen_at: t(1), tcp_state: 'syn_sent' }),
      conn({ observed_at: t(2), first_seen_at: t(1), last_seen_at: t(2), event_type: 'connection_state_changed', previous_state: 'syn_sent', observation_count: 2 }),
      flagged({ observed_at: t(3), first_seen_at: t(3), last_seen_at: t(3), connection_key: k2 }),
      flagged({ observed_at: t(4), first_seen_at: t(3), last_seen_at: t(4), connection_key: k2, event_type: 'connection_closed', closed_basis: 'observed',
        sources: ['connection_table', 'etw_kernel_network'] }),
      strip(udp({ observed_at: t(5) })),
      dns({ observed_at: t(6) }),
    ];
    assert.deepEqual(await post(batch), { status: 200, body: { ok: true, inserted: 6 } });
    assert.equal((await post(batch)).status, 200); // resend: no duplicates
    assert.equal((await db.query('select count(*)::int n from public.network_events where endpoint_id = $1', [endpointId])).rows[0].n, 6);

    const conns = (await db.query('select * from public.network_connections where endpoint_id = $1 order by connection_key', [endpointId])).rows;
    assert.equal(conns.length, 3); // two TCP + one UDP; DNS is not a connection
    const first = conns.find((c) => c.connection_key === KEY);
    assert.deepEqual([first.status, first.tcp_state, first.direction], ['open', 'established', 'outbound']);
    const second = conns.find((c) => c.connection_key === k2);
    assert.deepEqual([second.status, second.closed_basis, second.max_risk_score, second.risk_band], ['closed', 'observed', 80, 'critical']);
    assert.deepEqual(second.sources, ['connection_table', 'etw_kernel_network']);
    const u = conns.find((c) => c.protocol === 'udp');
    assert.equal(u.remote_ip, null);

    // Two alerting events, same rule set and target, inside 10 minutes: one incident.
    const inc = (await db.query(
      `select i.summary, i.action_taken, a.severity from public.incidents i join public.alerts a on a.incident_id = i.id
       where i.endpoint_id = $1 and i.source = 'network'`, [endpointId])).rows;
    assert.equal(inc.length, 1);
    assert.equal(inc[0].action_taken, 'logged');
    assert.equal(inc[0].severity, 'critical');
    assert.match(inc[0].summary, /^Network connection: chrome\.exe -> 203\.0\.113\.9:4444 \[NET-BLOCKED-IP, NET-SUSPICIOUS-PORT; risk 80 critical\] \(heuristic indicator/);

    // A late (older) "open" event does not reopen a closed connection.
    await post([flagged({ observed_at: t(2), first_seen_at: t(2), last_seen_at: t(2), connection_key: k2, alert: false })]);
    assert.equal((await db.query('select status from public.network_connections where connection_key = $1', [k2])).rows[0].status, 'closed');
  });

  test('the table enforces the same shapes as the API', async () => {
    assert.equal(await insertRow(conn()), true);
    assert.equal(await insertRow(udp({ remote_ip: '8.8.8.8', remote_port: 53 })), false);
    assert.equal(await insertRow(flagged({ risk_score: 70, risk_band: 'high' })), false);
    assert.equal(await insertRow(flagged({ policy_decision: 'allow' })), false);
    assert.equal(await insertRow(conn({ alert: true })), false);
    assert.equal(await insertRow(conn({ local_ip: '::1' })), false);
    assert.equal(await insertRow(conn({ closed_basis: 'observed' })), false);
    assert.equal(await insertRow(dns({ remote_ip: '1.1.1.1' })), false);
    assert.equal(await insertRow(flagged({ detections: [{ rule_id: 'NET-X', severity: 'high', reason: 'r', evidence: 'e' }] })), false);
    // Score capped at 100 with a negative clamp factor beyond -100.
    assert.equal(await insertRow(flagged({
      risk_score: 100, risk_band: 'critical',
      risk_factors: [
        { code: 'rule:blocked_ip', points: 50, description: 'a' }, { code: 'rule:blocked_domain', points: 50, description: 'b' },
        { code: 'intel:threat_feed', points: 45, description: 'c' }, { code: 'port:suspicious', points: 20, description: 'd' },
        { code: 'process:sensitive', points: 25, description: 'e' }, { code: 'correlation:multiple', points: 10, description: 'f' },
        { code: 'score:clamp', points: -100, description: 'g' },
      ],
    })), true);
    assert.equal(await insertRow(conn({ risk_score: 0, risk_factors: [{ code: 'rule:x', points: -5, description: 'x' }, { code: 'rule:y', points: 5, description: 'y' }] })), false);
  });

  test('policy rows: monitor_network with a valid network_config only', async () => {
    const ins = (type, cfg) => tryQuery(
      'insert into public.policies (name, type, enabled, target_type, network_config) values ($1, $2, true, \'all\', $3)', ['n', type, cfg]);
    assert.equal(await ins('monitor_network', null), true);
    assert.equal(await ins('monitor_network', validateNetworkConfig({ blocked_ips: ['203.0.113.0/24'], blocked_domains: ['evil.example'], suspicious_ports: [22] }).value), true);
    assert.equal(await ins('monitor_network', { blocked_ips: ['10.0.0.0/8'], allowed_ips: ['10.0.0.0/8'] }), false);
    assert.equal(await ins('monitor_network', { blocked_ips: ['not-an-ip'] }), false);
    assert.equal(await ins('monitor_network', { block: true }), false);
    assert.equal(await ins('monitor_network', { poll_interval_seconds: 2 }), false);
    assert.equal(await ins('monitor_clipboard', { poll_interval_seconds: 15 }), false);
  });

  test('health rows, retention and anon access', async () => {
    const row = toNetworkHealthRow(endpointId, health());
    const cols = Object.keys(row);
    await db.query(`insert into public.network_health (${cols.join(', ')}) values (${cols.map((_, i) => `$${i + 1}`).join(', ')})`, cols.map((k) => row[k]));
    const h = (await db.query('select sources from public.network_health where endpoint_id = $1', [endpointId])).rows[0];
    assert.equal(h.sources.etw_kernel_network.status, 'access_denied');

    assert.equal(await insertRow(conn({ observed_at: '2020-01-01T00:00:00.000Z' })), true);
    assert.equal(await insertRow(conn({ observed_at: new Date().toISOString(), connection_key: `nc-${'d4'.repeat(12)}` })), true);
    const pruned = (await db.query('select public.prune_network_data(30) n')).rows[0].n;
    assert.equal(pruned, 1);
    assert.equal(await tryQuery('select public.prune_network_data(0)'), false);

    for (const table of ['network_events', 'network_connections', 'network_health']) {
      const grants = (await db.query(
        `select privilege_type from information_schema.role_table_grants where table_schema = 'public' and table_name = $1 and grantee = 'anon'`, [table])).rows;
      assert.deepEqual(grants, [], table);
      const rls = (await db.query(`select relrowsecurity from pg_class where oid = $1::regclass`, [`public.${table}`])).rows[0];
      assert.equal(rls.relrowsecurity, true, table);
    }
  });
});

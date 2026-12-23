// Central Security Event Processing Engine, Phase 1: source rows -> canonical store.
//
// Rows come from the real migrated schema (test/helpers/centralFixtures.js
// builds them with the manager's own toXRow builders under the real check
// constraints), are read back with `select *`, and are fed through
// ingestSourceRows into the real canonical_* SQL functions (PGlite).
//
// SYNTHETIC test data. What this does NOT prove: that the live ingestion
// routes call the engine (Phase 2 wires them), anything about real Windows
// agents, or hosted Supabase.

const crypto = require('node:crypto');
const { describe, test, before, after } = require('node:test');
const assert = require('node:assert/strict');

const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const fx = require('./helpers/centralFixtures');
const central = require('../src/lib/central');

const NOW = new Date('2026-12-14T12:00:00.000Z');
const quiet = () => { const lines = []; return { lines, warn: (m) => lines.push(m), log() {} }; };

let db;
let client;
let ep;
let scenario;
const q = async (sql, params = []) => (await db.query(sql, params)).rows;

async function sourceFingerprint() {
  const out = {};
  for (const t of Object.keys(central.SOURCE_TABLES)) {
    const rows = await q(`select * from public.${t} order by id`);
    out[t] = crypto.createHash('sha256').update(JSON.stringify(rows)).digest('hex');
  }
  return out;
}
const ingestAll = async (opts = {}) => {
  const results = {};
  for (const [table, rows] of Object.entries(scenario.rows)) results[table] = await central.ingestSourceRows(table, rows, { client, now: NOW, logger: quiet(), ...opts });
  return results;
};

before(async () => {
  ({ db } = await createMigratedDb());
  ep = await createEndpoint(db);
  client = makeRpcClient(db);
  scenario = await fx.seedScenario(db, ep);
});
after(async () => { await db.close(); });

describe('all 14 source tables reach the canonical store', () => {
  let results;
  let before_;

  test('every stored row is normalised, none rejected, each becomes exactly one canonical event', async () => {
    before_ = await sourceFingerprint();
    central.resetMetrics();
    results = await ingestAll();

    assert.deepEqual(Object.keys(results).sort(), Object.keys(central.SOURCE_TABLES).sort(), 'the scenario covers every source table');
    let total = 0;
    for (const [table, r] of Object.entries(results)) {
      assert.equal(r.received, scenario.rows[table].length, table);
      assert.deepEqual(r.rejected, [], `${table} rejected rows`);
      assert.equal(r.unidentified, 0);
      assert.equal(r.normalized, r.received, table);
      assert.equal(r.inserted, r.received, table);
      assert.equal(r.duplicates, 0, table);
      total += r.inserted;
    }
    assert.equal((await q('select count(*)::int n from public.canonical_security_events'))[0].n, total);
    assert.equal((await q('select count(*)::int n from public.canonical_event_rejections'))[0].n, 0);

    const perTable = Object.fromEntries((await q('select source_table, count(*)::int n from public.canonical_security_events group by 1')).map((r) => [r.source_table, r.n]));
    for (const [table, rows] of Object.entries(scenario.rows)) assert.equal(perTable[table], rows.length, table);

    // Both detector flavours of phishing exist as separate modules.
    const modules = (await q('select distinct source_module from public.canonical_security_events order by 1')).map((r) => r.source_module);
    assert.ok(modules.includes('phishing_url'));
  });

  test('each canonical event points back at a real source row of the right table and device', async () => {
    for (const t of Object.keys(central.SOURCE_TABLES)) {
      const orphans = await q(`select c.event_id from public.canonical_security_events c
                               where c.source_table = $1 and not exists (select 1 from public.${t} s where s.id = c.source_row_id and s.endpoint_id = c.endpoint_id)`, [t]);
      assert.deepEqual(orphans, [], `${t}: canonical event without its source row`);
    }
  });

  test('the original source records are untouched (forensic evidence preserved)', async () => {
    assert.deepEqual(await sourceFingerprint(), before_);
  });

  test('re-ingesting everything is a no-op: duplicates are counted, nothing is added', async () => {
    const count = () => q('select count(*)::int n from public.canonical_security_events').then((r) => r[0].n);
    const n0 = await count();
    const again = await ingestAll();
    for (const [table, r] of Object.entries(again)) {
      assert.equal(r.inserted, 0, table);
      assert.equal(r.duplicates, r.received, table);
    }
    assert.equal(await count(), n0);
    // A restart-style overlapping read (half old rows + one repeated) is also safe.
    const rows = scenario.rows.file_events;
    const overlap = await central.ingestSourceRows('file_events', [...rows, rows[0]], { client, now: NOW, logger: quiet() });
    assert.deepEqual([overlap.inserted, overlap.duplicates], [0, rows.length + 1]);
    assert.equal(await count(), n0);
  });

  test('the canonical store holds no path, file name, URL, masked value or document name', async () => {
    const dump = JSON.stringify(await q('select * from public.canonical_security_events'));
    for (const m of [...fx.SENSITIVE_MARKERS, 'Q4-merger-plan', 'Desktop', 'alice\\\\Desktop', 'files.example.com/', 'excel.exe\\\\']) {
      assert.equal(dump.includes(m), false, `canonical store contains "${m}"`);
    }
    assert.equal(/[A-Za-z]:\\\\/.test(dump), false, 'no Windows drive path anywhere');
    // ...while the evidence it replaces is still in the source tables, as before.
    assert.ok((await q(`select count(*)::int n from public.file_events where file_path like '%Q4-merger-plan%'`))[0].n > 0);
  });

  test('attribution strength is kept, so weak identities cannot pass as confirmed later', async () => {
    const by = Object.fromEntries((await q(`select source_module || ':' || event_type || ':' || user_attribution || ':' || attribution_basis as k, count(*)::int n
                                            from public.canonical_security_events group by 1`)).map((r) => [r.k, r.n]));
    assert.ok(by['usb:usb.connected:inferred:console_session'] >= 1, 'USB plug-in: console user is an inference');
    assert.ok(by['usb:usb.removed:unresolved:not_reported'] >= 1, 'USB with nobody at the console: unresolved, not guessed');
    assert.ok(by['browser_upload:browser.upload_selected:confirmed:process_token'] >= 1, 'browser upload: process token is confirmed');
    assert.ok(by['network:network.connection_observed:confirmed:process_token'] >= 1);
    assert.ok(by['network:network.dns_query:unresolved:not_reported'] >= 1, 'process user unreadable for the DNS lookup: unresolved');
    assert.ok(by['file_activity:file.modify:inferred:console_user_at_event_time'] >= 1);
    assert.ok(by['bluetooth:bluetooth.paired:device_level:none'] >= 1, 'a radio device carries no user');
    assert.ok(by['user_activity:session.logon:confirmed:session_token'] >= 1);
    const confirmedWithoutToken = await q(`select 1 from public.canonical_security_events where user_attribution = 'confirmed' and attribution_basis not in ('session_token','process_token','session_query')`);
    assert.deepEqual(confirmedWithoutToken, []);
  });

  test('the evidence of the exfiltration scenario lines up on the canonical keys (what Phase 5 will correlate on)', async () => {
    const alice = 'acme\\alice';
    const sha = fx.SHA;
    // Same bytes seen by the file monitor and by the browser.
    const hashed = await q(`select source_module, event_type, user_id, user_attribution from public.canonical_security_events
                            where file_content_hash = $1 order by event_timestamp, source_module`, [sha]);
    assert.deepEqual(hashed.map((r) => `${r.source_module}:${r.event_type}`).sort(),
      ['browser_upload:browser.upload_selected', 'file_activity:file.copy', 'file_activity:file.modify']);
    assert.ok(hashed.every((r) => r.user_id === alice), 'one person across sources');
    // ...but only the browser's identity is a confirmed one.
    assert.deepEqual([...new Set(hashed.filter((r) => r.user_attribution === 'confirmed').map((r) => r.source_module))], ['browser_upload']);

    // The classification event and the file access share the path identity.
    const classified = await q(`select c.file_path_hash from public.canonical_security_events c where c.event_type = 'file.classified'`);
    const modified = await q(`select c.file_path_hash from public.canonical_security_events c where c.event_type = 'file.modify'`);
    assert.equal(classified[0].file_path_hash, modified[0].file_path_hash);
    assert.equal(classified[0].file_path_hash, central.hashFilePath(fx.SECRET_PATH));

    // The browser's destination is the host the network telemetry resolved.
    const dest = await q(`select distinct destination_host from public.canonical_security_events where destination_host is not null and source_module in ('browser_upload', 'network')`);
    assert.deepEqual(dest.map((r) => r.destination_host), ['files.example.com']);

    // The copy onto removable media records where it came from, as a hash.
    const copy = (await q(`select file_location_type, metadata from public.canonical_security_events where event_type = 'file.copy'`))[0];
    assert.equal(copy.file_location_type, 'usb');
    assert.equal(copy.metadata.source_path_hash, central.hashFilePath(fx.SECRET_PATH));

    // And the user's confirmed session precedes everything.
    const first = (await q(`select event_type from public.canonical_security_events order by event_timestamp limit 1`))[0];
    assert.equal(first.event_type, 'session.logon');
  });

  test('counters and structured logs describe what happened', async () => {
    const m = central.getMetrics();
    const rows = Object.values(scenario.rows).reduce((a, r) => a + r.length, 0);
    assert.equal(m.inserted, rows);
    assert.ok(m.duplicates >= rows, 'the re-ingest above was counted as duplicates');
    assert.equal(m.rejected, 0);
    assert.equal(m.persist_failures, 0);
    assert.ok(m.batches >= 26);
  });
});

describe('rows that cannot be normalised are recorded, never dropped', () => {
  test('they land in the rejection ledger with a reason and are returned to the caller; the rest still goes through', async () => {
    const good = (n) => ({ id: `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`, endpoint_id: ep, event_type: 'create', file_path: `C:\\r${n}.txt`, occurred_at: '2026-12-02T09:00:00Z', synced_at: '2026-12-02T09:00:01Z' });
    const rows = [
      good(5001),
      { ...good(5002), occurred_at: 'garbage', synced_at: 'garbage' },          // no usable clock
      { ...good(5003), endpoint_id: null },                                        // no device
      { ...good(5004), id: null },                                                 // no id: cannot be keyed
      null,                                                                        // not a row at all
      good(5005),
    ];
    const log = quiet();
    const r = await central.ingestSourceRows('file_events', rows, { client, now: NOW, logger: log });
    assert.equal(r.received, 6);
    assert.equal(r.normalized, 2);
    assert.equal(r.inserted, 2);
    assert.deepEqual(r.rejected.map((x) => x.reason).sort(), ['missing_endpoint_id', 'no_usable_timestamp']);
    assert.equal(r.unidentified, 2, 'the two rows with no id are counted even though they cannot be keyed');

    const ledger = await q(`select source_row_id, reason, attempts from public.canonical_event_rejections order by reason`);
    assert.deepEqual(ledger.map((x) => [x.source_row_id.slice(-4), x.reason, x.attempts]), [['5003', 'missing_endpoint_id', 1], ['5002', 'no_usable_timestamp', 1]]);

    // Every rejection also produced a structured log line (including the unidentified ones).
    const lines = log.lines.map((l) => JSON.parse(l));
    assert.equal(lines.length, 4);
    assert.ok(lines.every((l) => l.msg === 'canonical_event_rejected'));
    assert.ok(lines.some((l) => l.reason === 'missing_source_row_id' && l.source_row_id === null));

    // Retrying the same rows increments attempts rather than duplicating.
    await central.ingestSourceRows('file_events', rows, { client, now: NOW, logger: quiet() });
    assert.deepEqual((await q(`select attempts from public.canonical_event_rejections order by reason`)).map((x) => x.attempts), [2, 2]);
  });

  test('an unknown source table is a counted rejection of every row, not an exception', async () => {
    const r = await central.ingestSourceRows('not_a_table', [{ id: '00000000-0000-4000-8000-000000009001', endpoint_id: ep }], { client, now: NOW, logger: quiet() });
    assert.equal(r.inserted, 0);
    assert.equal(r.unidentified, 1, 'cannot be recorded in the per-table ledger, so it is counted and logged');
  });
});

describe('failure handling: no silent loss, safe retry', () => {
  const rows = (start, n) => Array.from({ length: n }, (_, i) => ({
    id: `00000000-0000-4000-8000-${String(start + i).padStart(12, '0')}`, endpoint_id: ep, event_type: 'modify', file_path: `C:\\w${start + i}.txt`,
    user_name: 'ACME\\Bob', occurred_at: '2026-12-03T09:00:00Z', synced_at: '2026-12-03T09:00:01Z',
  }));

  // Wraps the real client; fails the named function the first `times` calls.
  const flaky = (fn, times) => {
    let left = times;
    return { calls: 0, async rpc(name, args) {
      if (name === fn && left > 0) { left -= 1; this.calls += 1; return { data: null, error: { message: 'connection terminated' } }; }
      return client.rpc(name, args);
    } };
  };

  test('a database outage THROWS (the caller still holds the rows) and a retry stores each row exactly once', async () => {
    const batch = rows(6001, 5);
    const db1 = flaky('canonical_ingest_batch', 2);
    const before = central.getMetrics().persist_failures;
    await assert.rejects(() => central.ingestSourceRows('file_events', batch, { client: db1, now: NOW, logger: quiet() }), (err) => {
      assert.equal(err.name, 'CanonicalPersistError');
      assert.match(err.message, /canonical_ingest_batch failed: connection terminated/);
      return true;
    });
    assert.equal((await q(`select count(*)::int n from public.canonical_security_events where source_table = 'file_events' and source_row_id = any($1::uuid[])`, [batch.map((r) => r.id)]))[0].n, 0, 'nothing half-written');
    await assert.rejects(() => central.ingestSourceRows('file_events', batch, { client: db1, now: NOW, logger: quiet() }), /connection terminated/);
    assert.equal(central.getMetrics().persist_failures, before + 2);

    const ok = await central.ingestSourceRows('file_events', batch, { client: db1, now: NOW, logger: quiet() });
    assert.deepEqual([ok.inserted, ok.duplicates, ok.rejected.length], [5, 0, 0]);
    const again = await central.ingestSourceRows('file_events', batch, { client, now: NOW, logger: quiet() });
    assert.deepEqual([again.inserted, again.duplicates], [0, 5]);
  });

  test('if the failure happens after the rejection ledger was written, the ledger keeps the rejection', async () => {
    const bad = { id: '00000000-0000-4000-8000-000000007001', endpoint_id: ep, event_type: 'create', occurred_at: 'garbage' };
    const batch = [...rows(7002, 2), bad];
    await assert.rejects(() => central.ingestSourceRows('file_events', batch, { client: flaky('canonical_ingest_batch', 1), now: NOW, logger: quiet() }), /connection terminated/);
    assert.equal((await q(`select count(*)::int n from public.canonical_event_rejections where source_row_id = $1`, [bad.id]))[0].n, 1);
    const ok = await central.ingestSourceRows('file_events', batch, { client, now: NOW, logger: quiet() });
    assert.deepEqual([ok.inserted, ok.rejected.length], [2, 1]);
  });

  test('a failure while recording rejections also throws instead of being swallowed', async () => {
    const bad = { id: '00000000-0000-4000-8000-000000007101', endpoint_id: ep, event_type: 'create', occurred_at: 'garbage' };
    await assert.rejects(() => central.ingestSourceRows('file_events', [bad], { client: flaky('canonical_record_rejections', 1), now: NOW, logger: quiet() }), /canonical_record_rejections failed/);
  });

  test('large volumes are batched (below the SQL cap) and still land once each', async () => {
    const big = rows(10000, 1250);
    const r = await central.ingestSourceRows('file_events', big, { client, now: NOW, logger: quiet() });
    assert.deepEqual([r.received, r.normalized, r.inserted, r.duplicates], [1250, 1250, 1250, 0]);
    const r2 = await central.ingestSourceRows('file_events', big, { client, now: NOW, logger: quiet() });
    assert.deepEqual([r2.inserted, r2.duplicates], [0, 1250]);
  });

  test('an empty batch is a clean no-op', async () => {
    const r = await central.ingestSourceRows('file_events', [], { client, now: NOW, logger: quiet() });
    assert.deepEqual(r, { received: 0, normalized: 0, rejected: [], unidentified: 0, inserted: 0, duplicates: 0 });
    assert.equal((await central.ingestSourceRows('file_events', undefined, { client, now: NOW, logger: quiet() })).received, 0);
  });
});

describe('late-arriving events', () => {
  test('arrival order does not matter: the store orders by when it happened, and the lag stays visible', async () => {
    const mk = (n, occurred, synced) => ({ id: `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`, endpoint_id: ep, event_type: 'create', file_path: `C:\\late${n}.txt`, user_name: 'ACME\\Carol', occurred_at: occurred, synced_at: synced });
    const onTime = mk(8001, '2026-12-05T10:05:00Z', '2026-12-05T10:05:02Z');
    const late = mk(8002, '2026-12-05T10:01:00Z', '2026-12-05T10:30:00Z'); // happened first, arrived 29 minutes later
    await central.ingestSourceRows('file_events', [onTime], { client, now: NOW, logger: quiet() });
    await central.ingestSourceRows('file_events', [late], { client, now: NOW, logger: quiet() });
    const rows = await q(`select source_row_id, extract(epoch from (ingestion_timestamp - event_timestamp))::int as lag_s
                          from public.canonical_security_events where source_row_id = any($1::uuid[]) order by event_timestamp`, [[onTime.id, late.id]]);
    assert.deepEqual(rows.map((r) => r.source_row_id), [late.id, onTime.id]);
    assert.deepEqual(rows.map((r) => r.lag_s), [29 * 60, 2]);
  });
});

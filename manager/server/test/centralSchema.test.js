// Central Security Event Processing Engine, Phase 1: migration 0075 on the
// real migrated schema (all 0001..0075 applied to PGlite).
//
// What this proves: the table refuses what the application layer is meant to
// keep out even if the application layer regresses; the SQL functions are
// idempotent, atomic and server-only; read access follows the same RBAC/MFA
// rules as the other behavioural tables; retention works.
// What it does not prove: behaviour against hosted Supabase (not applied).

const fs = require('node:fs');
const path = require('node:path');
const { describe, test, before, after } = require('node:test');
const assert = require('node:assert/strict');

const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const central = require('../src/lib/central');

const MIGRATION = path.join(__dirname, '..', '..', 'supabase', 'migrations', '0075_canonical_security_events.sql');
const NOW = new Date('2026-12-14T12:00:00.000Z');
const ID = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;

let db;
let client;
let ep;

const q = async (sql, params = []) => (await db.query(sql, params)).rows;

// A valid canonical event for a given source row, via the real normalizer.
function eventFor(n, over = {}) {
  const r = central.normalizeSourceRow('file_events', {
    id: ID(n), endpoint_id: ep, event_type: 'create', file_path: `C:\\f${n}.txt`, user_name: 'ACME\\Alice',
    occurred_at: '2026-12-01T09:00:00Z', synced_at: '2026-12-01T09:00:01Z',
  }, { now: NOW });
  assert.equal(r.ok, true);
  return { ...r.event, ...over };
}
const ingest = (events) => client.rpc('canonical_ingest_batch', { p_events: events });

before(async () => {
  ({ db } = await createMigratedDb());
  ep = await createEndpoint(db);
  client = makeRpcClient(db);
});
after(async () => { await db.close(); });

describe('migration 0075', () => {
  test('is present, additive, and safe to apply twice', async () => {
    const files = fs.readdirSync(path.dirname(MIGRATION)).filter((f) => /^\d{4}_.*\.sql$/.test(f)).sort();
    assert.ok(files.includes('0075_canonical_security_events.sql'));
    const sql = fs.readFileSync(MIGRATION, 'utf8');
    await db.exec(sql);
    await db.exec(sql);
    // It must not touch any existing object: no ALTER/DROP of anything but its own.
    const stripped = sql.replace(/--.*$/gm, '');
    assert.equal(/alter\s+table\s+public\.(?!canonical_)/i.test(stripped), false, 'no existing table may be altered');
    assert.equal(/drop\s+(table|trigger|function)\s+(if\s+exists\s+)?public\.(?!canonical_)/i.test(stripped), false, 'no existing object may be dropped');
    assert.equal(/create\s+(or\s+replace\s+)?trigger/i.test(stripped), false, 'it must not add or replace any trigger');
  });

  test('database vocabularies match the application constants (no drift)', async () => {
    const defs = (await q(`select pg_get_constraintdef(oid) d from pg_constraint where conrelid = 'public.canonical_security_events'::regclass and contype = 'c'`)).map((r) => r.d).join('\n');
    const listIn = (col) => {
      // The column may appear in several IN-lists (e.g. the table/module pairing
      // check lists a subset); the vocabulary check is the longest one.
      const lists = [...defs.matchAll(new RegExp(`${col} = ANY \\(ARRAY\\[([^\\]]+)\\]`, 'g'))]
        .map((m) => [...m[1].matchAll(/'([a-z_]+)'::text/g)].map((x) => x[1]).sort());
      assert.ok(lists.length, `no IN-list for ${col}`);
      return lists.sort((a, b) => b.length - a.length)[0];
    };
    assert.deepEqual(listIn('source_module'), [...central.SOURCE_MODULES].sort());
    assert.deepEqual(listIn('source_table'), Object.keys(central.SOURCE_TABLES).sort());
    assert.deepEqual(listIn('classification'), [...central.CLASSIFICATIONS].sort());
    assert.deepEqual(listIn('severity'), [...central.SEVERITIES].sort());
    assert.deepEqual(listIn('source_risk_band'), [...central.RISK_BANDS].sort());
    assert.deepEqual(listIn('user_attribution'), [...central.ATTRIBUTIONS].sort());
    assert.deepEqual(listIn('attribution_basis'), Object.keys(central.ATTRIBUTION_BASES).sort());
    // Every column the application can emit exists, and nothing else is writable by it.
    const cols = (await q(`select column_name from information_schema.columns where table_schema = 'public' and table_name = 'canonical_security_events'`)).map((r) => r.column_name);
    assert.deepEqual([...central.EVENT_FIELDS].filter((f) => !cols.includes(f)), [], 'event field without a column');
    assert.deepEqual(cols.filter((c) => !central.EVENT_FIELDS.includes(c)), ['normalized_at'], 'only normalized_at is database-assigned');
    // Forbidden metadata keys are enforced in SQL too.
    for (const k of central.FORBIDDEN_METADATA_KEYS) assert.ok(defs.includes(`'${k}'`), `SQL forbids ${k}`);
  });

  test('every (table, module) pair the application can produce is accepted; a mismatched pair is refused', async () => {
    let n = 100;
    for (const [table, modules] of Object.entries(central.MODULES_FOR_TABLE)) {
      for (const mod of modules) {
        n += 1;
        const e = { ...eventFor(n), source_table: table, source_module: mod, source_row_id: ID(n), event_id: central.canonicalEventId(table, ID(n)) };
        const out = (await ingest([e])).data;
        assert.equal(out.inserted, 1, `${table}/${mod} should insert (${JSON.stringify(out)})`);
      }
    }
    const bad = { ...eventFor(500), source_table: 'file_events', source_module: 'usb', event_id: ID(9500) };
    const r = await ingest([bad]);
    assert.match(r.error.message, /canonical_events_table_module/);
  });
});

describe('the table refuses what the application layer keeps out', () => {
  const refused = async (label, over, re) => {
    const e = eventFor(900 + Math.floor(Math.random() * 1e6), over);
    const r = await ingest([e]);
    assert.ok(r.error, `${label}: should be refused`);
    assert.match(r.error.message, re, label);
  };

  test('sensitive metadata keys', async () => {
    for (const k of ['file_path', 'url', 'masked_value', 'document_name', 'window_title', 'email_subject']) {
      await refused(k, { metadata: { [k]: 'x' } }, /metadata_check|check constraint/);
    }
  });

  test('oversized, non-object or deeply loose metadata', async () => {
    await refused('size', { metadata: { blob: 'x'.repeat(5000) } }, /check constraint/);
    await refused('array', { metadata: [1] }, /check constraint|json/i);
  });

  test('inconsistent attribution', async () => {
    await refused('confirmed w/o user', { user_attribution: 'confirmed', attribution_basis: 'session_token', attribution_confidence: 'high', user_id: null }, /canonical_events_attribution_consistent/);
    await refused('device-level with user', { user_attribution: 'device_level', attribution_basis: 'none', attribution_confidence: 'none' }, /canonical_events_attribution_consistent/);
    await refused('wrong basis for attribution', { user_attribution: 'confirmed', attribution_basis: 'console_session' }, /canonical_events_attribution_basis/);
    await refused('device-level claiming confidence', { user_id: null, user_attribution: 'device_level', attribution_basis: 'none', attribution_confidence: 'high' }, /canonical_events_attribution_confidence/);
    await refused('inferred claiming no confidence', { attribution_confidence: 'none' }, /canonical_events_attribution_confidence/);
    await refused('sid without user', { user_id: null, user_sid: 'S-1-5-21-1-2-3-1001', user_attribution: 'unresolved', attribution_basis: 'not_reported', attribution_confidence: 'none' }, /canonical_events_attribution_consistent|canonical_events_sid_needs_user/);
  });

  test('paths where only hashes belong, and implausible times', async () => {
    await refused('raw path as path hash', { file_path_hash: 'C:\\Users\\a\\b.docx' }, /file_path_hash/);
    await refused('path in process name', { process_name: 'C:\\x\\y.exe' }, /process_name/);
    await refused('short content hash', { file_content_hash: 'abc' }, /file_content_hash/);
    await refused('uppercase host', { destination_host: 'Files.Example.com' }, /destination_host/);
    await refused('year 1970', { event_timestamp: '1970-01-01T00:00:00Z' }, /event_timestamp/);
    await refused('severity off the scale', { severity: 'catastrophic' }, /severity/);
    await refused('too many indicators', { risk_indicators: Array.from({ length: 17 }, (_, i) => `i${i}`) }, /risk_indicators/);
    await refused('indicator with spaces', { risk_indicators: ['has space'] }, /risk_indicators/);
  });

  test('an unknown device is refused (foreign key), and deleting a device removes its canonical events', async () => {
    const r = await ingest([eventFor(777, { endpoint_id: '99999999-9999-4999-8999-999999999999' })]);
    assert.match(r.error.message, /foreign key|endpoint_id/);
    const ep2 = await createEndpoint(db);
    assert.equal((await ingest([eventFor(778, { endpoint_id: ep2 })])).data.inserted, 1);
    await db.query('delete from public.endpoints where id = $1', [ep2]);
    assert.equal((await q('select count(*)::int n from public.canonical_security_events where endpoint_id = $1', [ep2]))[0].n, 0);
  });
});

describe('canonical_ingest_batch', () => {
  test('is idempotent: the same source row never produces a second event', async () => {
    const e = eventFor(1001);
    assert.deepEqual((await ingest([e])).data, { received: 1, inserted: 1, duplicates: 0 });
    assert.deepEqual((await ingest([e])).data, { received: 1, inserted: 0, duplicates: 1 });
    // Even a re-normalised copy with a different event_id cannot sneak in a second row for the same source row.
    assert.deepEqual((await ingest([{ ...e, event_id: ID(9001) }])).data, { received: 1, inserted: 0, duplicates: 1 });
    assert.equal((await q('select count(*)::int n from public.canonical_security_events where source_row_id = $1', [e.source_row_id]))[0].n, 1);
  });

  test('a batch is atomic: one bad row and nothing from the batch is stored', async () => {
    const a = eventFor(1101);
    const b = eventFor(1102, { severity: 'catastrophic' });
    const c = eventFor(1103);
    assert.ok((await ingest([a, b, c])).error);
    assert.equal((await q('select count(*)::int n from public.canonical_security_events where source_row_id = any($1::uuid[])', [[a.source_row_id, c.source_row_id]]))[0].n, 0);
    // ...and the retry of the good rows then works.
    assert.equal((await ingest([a, c])).data.inserted, 2);
  });

  test('counts a mixed batch correctly and enforces its size and shape limits', async () => {
    const fresh = [eventFor(1201), eventFor(1202)];
    const seen = eventFor(1001);
    assert.deepEqual((await ingest([...fresh, seen])).data, { received: 3, inserted: 2, duplicates: 1 });
    assert.deepEqual((await ingest([])).data, { received: 0, inserted: 0, duplicates: 0 });
    assert.match((await client.rpc('canonical_ingest_batch', { p_events: { not: 'array' } })).error.message, /json array/);
    const big = Array.from({ length: 1001 }, (_, i) => ({ event_id: ID(i + 1) }));
    assert.match((await ingest(big)).error.message, /too large/);
  });

  test('stores exactly what it was given, including inet and array columns', async () => {
    const e = central.normalizeSourceRow('network_events', {
      id: ID(1301), endpoint_id: ep, event_type: 'connection_observed', direction: 'outbound', local_ip: '10.0.0.5', local_port: 50000, remote_ip: '203.0.113.9', remote_port: 443,
      remote_domain: 'files.example.com', process_name: 'chrome.exe', process_id: 4242, process_user: 'ACME\\Alice', process_user_status: 'resolved',
      detections: [{ rule_id: 'NET-BLOCKED-IP' }], alert: true, observed_at: '2026-12-01T09:00:00Z', received_at: '2026-12-01T09:00:01Z',
    }, { now: NOW }).event;
    assert.equal((await ingest([e])).data.inserted, 1);
    const [row] = await q(`select host(source_address) s, host(destination_address) d, destination_port, destination_host, risk_indicators, quality_flags, user_attribution, severity, correlation_id, normalized_at is not null as stamped
                           from public.canonical_security_events where source_row_id = $1`, [e.source_row_id]);
    assert.deepEqual(row, { s: '10.0.0.5', d: '203.0.113.9', destination_port: 443, destination_host: 'files.example.com', risk_indicators: ['source_alert', 'rule:net_blocked_ip'],
      quality_flags: [], user_attribution: 'confirmed', severity: null, correlation_id: null, stamped: true });
  });
});

describe('canonical_record_rejections', () => {
  test('records a reason, and a repeat of the same row bumps attempts instead of duplicating', async () => {
    const rej = (reason) => [{ source_table: 'file_events', source_row_id: ID(2001), reason }];
    assert.equal((await client.rpc('canonical_record_rejections', { p_rejections: rej('no_usable_timestamp') })).data, 1);
    assert.equal((await client.rpc('canonical_record_rejections', { p_rejections: rej('validation:event_timestamp:invalid') })).data, 1);
    const rows = await q(`select reason, attempts from public.canonical_event_rejections where source_row_id = $1`, [ID(2001)]);
    assert.deepEqual(rows, [{ reason: 'validation:event_timestamp:invalid', attempts: 2 }]);
  });

  test('refuses a reason that could carry data, an unknown table, and an oversized batch', async () => {
    const one = (o) => client.rpc('canonical_record_rejections', { p_rejections: [{ source_table: 'file_events', source_row_id: ID(2002), reason: 'ok', ...o }] });
    assert.ok((await one({ reason: 'C:\\Users\\alice\\secret.docx' })).error, 'a path is not a reason');
    assert.ok((await one({ reason: 'x'.repeat(121) })).error);
    assert.ok((await one({ source_table: 'pg_authid' })).error);
    assert.match((await client.rpc('canonical_record_rejections', { p_rejections: {} })).error.message, /json array/);
  });
});

describe('retention', () => {
  test('canonical_events_prune removes old events and old rejections only, in bounded batches', async () => {
    const old = [eventFor(3001, { event_timestamp: '2026-01-01T00:00:00.000Z', ingestion_timestamp: '2026-01-01T00:00:01.000Z' }),
      eventFor(3002, { event_timestamp: '2026-01-02T00:00:00.000Z', ingestion_timestamp: '2026-01-02T00:00:01.000Z' }),
      eventFor(3003, { event_timestamp: '2026-01-03T00:00:00.000Z', ingestion_timestamp: '2026-01-03T00:00:01.000Z' })];
    assert.equal((await ingest(old)).data.inserted, 3);
    await client.rpc('canonical_record_rejections', { p_rejections: [{ source_table: 'file_events', source_row_id: ID(3009), reason: 'row_not_object' }] });
    await db.query(`update public.canonical_event_rejections set last_rejected_at = '2026-01-05T00:00:00Z' where source_row_id = $1`, [ID(3009)]);
    const recent = (await q('select count(*)::int n from public.canonical_security_events where event_timestamp >= $1', ['2026-06-01']))[0].n;

    const first = (await client.rpc('canonical_events_prune', { p_before: '2026-06-01T00:00:00Z', p_batch: 2 })).data;
    assert.deepEqual(first, { events: 2, rejections: 1 });
    const second = (await client.rpc('canonical_events_prune', { p_before: '2026-06-01T00:00:00Z', p_batch: 2 })).data;
    assert.deepEqual(second, { events: 1, rejections: 0 });
    assert.equal((await q('select count(*)::int n from public.canonical_security_events where event_timestamp >= $1', ['2026-06-01']))[0].n, recent, 'recent events untouched');
  });

  test('it refuses a cutoff in the last day and a nonsense batch size', async () => {
    assert.match((await client.rpc('canonical_events_prune', { p_before: new Date().toISOString(), p_batch: 10 })).error.message, /one day in the past/);
    assert.match((await client.rpc('canonical_events_prune', { p_before: null, p_batch: 10 })).error.message, /one day in the past/);
    assert.match((await client.rpc('canonical_events_prune', { p_before: '2026-01-01T00:00:00Z', p_batch: 0 })).error.message, /between 1 and 100000/);
  });
});

describe('access control', () => {
  test('the functions are server-only', async () => {
    for (const fn of ['canonical_ingest_batch(jsonb)', 'canonical_record_rejections(jsonb)', 'canonical_events_prune(timestamptz, integer)']) {
      const can = async (role) => (await q(`select has_function_privilege('${role}', 'public.${fn}', 'execute') as ok`))[0].ok;
      assert.equal(await can('service_role'), true, `${fn} service_role`);
      assert.equal(await can('authenticated'), false, `${fn} authenticated`);
      assert.equal(await can('anon'), false, `${fn} anon`);
    }
  });

  test('table privileges: anon nothing, authenticated read-only (and then only through RLS)', async () => {
    for (const t of ['canonical_security_events', 'canonical_event_rejections']) {
      for (const priv of ['select', 'insert', 'update', 'delete', 'truncate']) {
        const anon = (await q(`select has_table_privilege('anon', 'public.${t}', '${priv}') as ok`))[0].ok;
        assert.equal(anon, false, `anon ${priv} ${t}`);
        const auth = (await q(`select has_table_privilege('authenticated', 'public.${t}', '${priv}') as ok`))[0].ok;
        assert.equal(auth, priv === 'select', `authenticated ${priv} ${t}`);
      }
      const pol = await q(`select cmd, roles::text r, qual from pg_policies where schemaname = 'public' and tablename = $1`, [t]);
      assert.equal(pol.length, 1);
      assert.equal(pol[0].cmd, 'SELECT');
      assert.match(pol[0].qual, /admin.*auditor.*super_admin/s);
      assert.match(pol[0].qual, /session_meets_role_requirements/, 'MFA (aal2) rules for admin/super_admin still apply');
      assert.equal((await q(`select relrowsecurity from pg_class where oid = $1::regclass`, [`public.${t}`]))[0].relrowsecurity, true);
    }
  });

  test('as a signed-in session: read_only sees nothing, auditor reads, nobody writes', async () => {
    const users = {};
    for (const role of ['read_only', 'auditor']) {
      const uid = (await q('insert into auth.users (email) values ($1) returning id', [`${role}-central@example.test`]))[0].id;
      await db.query('update public.profiles set role = $1 where id = $2', [role, uid]);
      users[role] = uid;
    }
    await db.exec("create or replace function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('test.uid', true), '')::uuid $$");
    const as = async (role, sql) => {
      await db.exec(`set test.uid = '${users[role]}'`);
      await db.exec('set role authenticated');
      try { return await q(sql); } finally { await db.exec('reset role'); }
    };
    try {
      for (const t of ['canonical_security_events', 'canonical_event_rejections']) {
        assert.equal((await as('read_only', `select count(*)::int n from public.${t}`))[0].n, 0, `read_only must not read ${t}`);
        assert.ok((await as('auditor', `select count(*)::int n from public.${t}`))[0].n > 0, `auditor reads ${t}`);
        for (const sql of [`delete from public.${t}`, `truncate public.${t}`, `update public.${t} set source_table = source_table`]) {
          await assert.rejects(() => as('auditor', sql), /permission denied/, sql);
        }
      }
      await assert.rejects(() => as('auditor', `select public.canonical_ingest_batch('[]'::jsonb)`), /permission denied/);
    } finally {
      await db.exec('reset role');
      await db.exec("create or replace function auth.uid() returns uuid language sql stable as 'select null::uuid'");
    }
  });
});

// Migration 0031 against a real PostgreSQL (PGlite, every migration applied):
// policy/source constraint lists keep every earlier value, the new tables'
// shape checks, incident conversion, RLS/grants, and the two agent routes
// writing through to the database.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { routeFileEventsToDb } = require('./helpers/agentRouteToDb');
const { supabase } = require('../src/lib/supabaseClient');
const { router } = require('../src/routes/agents');

const ALL_POLICY_TYPES = [
  'block_usb_storage', 'block_file_copy', 'block_printing', 'pii_discovery', 'detect_phishing_url',
  'monitor_clipboard', 'block_sensitive_clipboard', 'detect_screen_text',
];
const ALL_INCIDENT_SOURCES = [
  'usb', 'file_copy', 'clipboard', 'printing', 'browser_upload', 'phishing_url', 'pii_discovery', 'screen_text',
];

let db;

before(async () => {
  ({ db } = await createMigratedDb());
});

after(async () => {
  await db.close();
});

beforeEach(async () => {
  await db.query('begin');
});

afterEach(async () => {
  await db.query('rollback');
});

// Runs one statement inside a savepoint; returns true if it succeeded.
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

function insertSql(table, row) {
  const cols = Object.keys(row);
  return [
    `insert into public.${table} (${cols.join(', ')}) values (${cols.map((_, i) => `$${i + 1}`).join(', ')})`,
    cols.map((c) => row[c]),
  ];
}

const PII = {
  finding_kind: 'pii', detection_type: 'card_number', masked_value: '4111 **** **** 1111',
  confidence: 0.95, risk_score: 90, has_checksum: true, checksum_valid: true,
};
const URL_TYPO = { finding_kind: 'phishing_url', host: 'paypa1.com', match_type: 'typosquat', matched_brand: 'paypal.com' };
const URL_BLOCK = { finding_kind: 'phishing_url', host: 'bad.test', match_type: 'blocklist', blocklist_source: 'urlhaus' };
const AT = '2026-09-30T10:00:00.000Z';

describe('constraint lists (0024 rule: every earlier value is kept)', () => {
  test('every policy type is accepted, anything else is rejected', async () => {
    for (const type of ALL_POLICY_TYPES) {
      const cfg = type === 'pii_discovery' ? '{}' : null;
      const ext = type === 'block_file_copy' ? ['pdf'] : null;
      assert.equal(await tryQuery(
        `insert into public.policies (name, type, enabled, target_type, discovery_config, extensions)
         values ($1, $2, true, 'all', $3::jsonb, $4)`, [`p-${type}`, type, cfg, ext]), true, `rejected ${type}`);
    }
    assert.equal(await tryQuery(
      `insert into public.policies (name, type, enabled, target_type) values ('x', 'screen_ocr', true, 'all')`), false);
  });

  test('every incident source is accepted, anything else is rejected', async () => {
    const ep = await createEndpoint(db);
    for (const source of ALL_INCIDENT_SOURCES) {
      assert.equal(await tryQuery(
        `insert into public.incidents (endpoint_id, source, summary, action_taken) values ($1, $2, 's', 'logged')`,
        [ep, source]), true, `rejected ${source}`);
    }
    assert.equal(await tryQuery(
      `insert into public.incidents (endpoint_id, source, summary, action_taken) values ($1, 'detections', 's', 'logged')`,
      [ep]), false);
  });

  test('shipped tables are untouched: pii_scan_events keeps its NOT NULLs; browser phishing rows still require their fields', async () => {
    const { rows } = await db.query(
      `select table_name, column_name, is_nullable from information_schema.columns
       where table_schema = 'public'
         and table_name = 'pii_scan_events' and column_name in ('file_path', 'file_name', 'location_type')`);
    assert.equal(rows.length, 3);
    assert.ok(rows.every((r) => r.is_nullable === 'NO'));
    // Migration 0036 made url / browser_process_* nullable for email rows
    // only: a browser row without them is still rejected (source_shape).
    const ep = await createEndpoint(db);
    for (const missing of ['url', 'browser_process_name', 'browser_process_id']) {
      const cols = { url: 'https://x.example/', browser_process_name: 'msedge', browser_process_id: 1 };
      cols[missing] = null;
      assert.equal(await tryQuery(
        `insert into public.phishing_url_events (endpoint_id, url, host, browser_process_name, browser_process_id, match_type, blocklist_source, notes, occurred_at)
         values ($1, $2, 'x.example', $3, $4, 'blocklist', 'urlhaus', 'n', now())`,
        [ep, cols.url, cols.browser_process_name, cols.browser_process_id]), false, `browser row without ${missing} accepted`);
    }
  });

  test('no generic detections table exists', async () => {
    const { rows } = await db.query(`select to_regclass('public.detections') as t`);
    assert.equal(rows[0].t, null);
  });
});

describe('what the new tables can hold', () => {
  const RAW_CONTENT_COLUMN = /^(text|raw_\w+|content|url|full_url|ocr_text|screenshot|image|window_title|clipboard_text)$/;
  // The only jsonb columns allowed (migration 0037), each locked to a fixed
  // shape by a CHECK -- clipboard_findings_are_valid (masked values only),
  // clipboard_risk_reasons_are_valid, and a size-capped object for
  // content_meta. clipboardSecurity.test.js proves free-form JSON is refused.
  const JSONB_ALLOWED = { clipboard_events: new Set(['findings', 'risk_reasons', 'content_meta']), screen_text_events: new Set() };

  for (const table of ['clipboard_events', 'screen_text_events']) {
    test(`${table} has no column that could hold raw text, a full URL or an image`, async () => {
      const { rows } = await db.query(
        `select column_name, data_type from information_schema.columns where table_schema = 'public' and table_name = $1`, [table]);
      assert.ok(rows.length > 0);
      for (const r of rows) {
        assert.doesNotMatch(r.column_name, RAW_CONTENT_COLUMN, `${table}.${r.column_name}`);
        assert.notEqual(r.data_type, 'bytea', `${table}.${r.column_name}`);
        if (r.data_type === 'jsonb') {
          assert.ok(JSONB_ALLOWED[table].has(r.column_name), `${table}.${r.column_name}`);
        }
      }
    });
  }
});

describe('clipboard_events shape checks', () => {
  let ep;
  beforeEach(async () => {
    ep = await createEndpoint(db);
  });

  const ok = (row) => tryQuery(...insertSql('clipboard_events', { endpoint_id: ep, occurred_at: AT, content_kind: 'text', ...row }));

  test('valid rows', async () => {
    assert.equal(await ok({ event_type: 'copy', ...PII }), true);
    assert.equal(await ok({ event_type: 'copy', ...URL_TYPO }), true);
    assert.equal(await ok({ event_type: 'copy', ...URL_BLOCK }), true);
    assert.equal(await ok({ event_type: 'paste', ...PII, destination_process: 'slack.exe', destination_label: 'Slack' }), true);
    assert.equal(await ok({ event_type: 'paste_blocked', ...PII, destination_process: 'chrome.exe' }), true);
    assert.equal(await ok({ event_type: 'copy', ...PII, content_kind: 'files', file_name: 'payroll.csv' }), true);
  });

  test('mixed or incomplete findings are rejected', async () => {
    assert.equal(await ok({ event_type: 'copy', ...PII, host: 'a.test' }), false);
    assert.equal(await ok({ event_type: 'copy', ...URL_TYPO, masked_value: '***' }), false);
    assert.equal(await ok({ event_type: 'copy', ...URL_TYPO, checksum_valid: true }), false);
    assert.equal(await ok({ event_type: 'copy', ...URL_TYPO, blocklist_source: 'urlhaus' }), false);
    assert.equal(await ok({ event_type: 'copy', ...URL_BLOCK, blocklist_source: null }), false);
    assert.equal(await ok({ event_type: 'copy', ...PII, masked_value: null }), false);
    assert.equal(await ok({ event_type: 'copy', ...PII, detection_type: 'ssn' }), false);
    assert.equal(await ok({ event_type: 'copy', ...PII, detection_type: 'date_of_birth' }), true); // migration 0034
    assert.equal(await ok({ event_type: 'copy', ...PII, masked_value: 'x'.repeat(513) }), false);
  });

  test('paste/copy/file consistency is enforced', async () => {
    assert.equal(await ok({ event_type: 'paste', ...PII }), false); // no destination
    assert.equal(await ok({ event_type: 'paste', ...URL_TYPO, destination_process: 'x.exe' }), false);
    assert.equal(await ok({ event_type: 'copy', ...PII, destination_process: 'x.exe' }), false);
    assert.equal(await ok({ event_type: 'copy', ...PII, content_kind: 'files' }), false); // no file_name
    assert.equal(await ok({ event_type: 'copy', ...PII, file_name: 'a.csv' }), false); // text with file_name
  });
});

describe('screen_text_events shape checks', () => {
  test('valid and invalid rows', async () => {
    const ep = await createEndpoint(db);
    const ok = (row) => tryQuery(...insertSql('screen_text_events', { endpoint_id: ep, occurred_at: AT, ...row }));
    assert.equal(await ok({ ...PII, foreground_process: 'excel.exe' }), true);
    assert.equal(await ok({ ...URL_BLOCK }), true);
    assert.equal(await ok({ ...PII, match_type: 'blocklist' }), false);
    assert.equal(await ok({ ...URL_TYPO, detection_type: 'phone' }), false);
    assert.equal(await ok({ ...URL_TYPO, foreground_process: 'x'.repeat(261) }), false);
  });
});

describe('incident conversion', () => {
  async function incidentFor(table, row) {
    const ep = await createEndpoint(db);
    await db.query(...insertSql(table, { endpoint_id: ep, occurred_at: AT, ...row }));
    const { rows } = await db.query(
      `select i.source, i.summary, i.action_taken, i.file_path, i.policy_id, a.severity, a.type, a.message
       from public.incidents i join public.alerts a on a.incident_id = i.id where i.endpoint_id = $1`, [ep]);
    assert.equal(rows.length, 1, 'exactly one incident + alert per event');
    return rows[0];
  }

  test('clipboard copy of checksum-valid PII -> clipboard / logged / warning, no file_path', async () => {
    const i = await incidentFor('clipboard_events', { event_type: 'copy', content_kind: 'text', ...PII });
    assert.equal(i.source, 'clipboard');
    assert.equal(i.action_taken, 'logged');
    assert.equal(i.severity, 'warning');
    assert.equal(i.file_path, null);
    assert.equal(i.type, 'incident_created');
    assert.equal(i.summary, 'Copied to the clipboard: sensitive data: card_number (risk 90).');
    assert.ok(i.message.startsWith('New incident: '));
  });

  test('shape-only PII copy is info', async () => {
    const i = await incidentFor('clipboard_events', {
      event_type: 'copy', content_kind: 'text', ...PII, detection_type: 'phone', has_checksum: false, checksum_valid: false,
    });
    assert.equal(i.severity, 'info');
  });

  test('blocked paste -> blocked / warning, names the destination label', async () => {
    const i = await incidentFor('clipboard_events', {
      event_type: 'paste_blocked', content_kind: 'text', ...PII, destination_process: 'slack.exe', destination_label: 'Slack',
    });
    assert.equal(i.action_taken, 'blocked');
    assert.equal(i.severity, 'warning');
    assert.equal(i.summary, 'Paste into Slack was blocked: clipboard held sensitive data: card_number (risk 90).');
  });

  test('allowed paste falls back to the process name', async () => {
    const i = await incidentFor('clipboard_events', {
      event_type: 'paste', content_kind: 'text', ...PII, detection_type: 'custom_keyword', rule_name: 'Project X',
      destination_process: 'notepad.exe',
    });
    assert.equal(i.action_taken, 'logged');
    assert.equal(i.summary, 'Clipboard content with sensitive data: custom rule "Project X" (risk 90) was pasted into notepad.exe.');
  });

  test('file copy names the real file, never a path', async () => {
    const i = await incidentFor('clipboard_events', {
      event_type: 'copy', content_kind: 'files', file_name: 'payroll.csv', ...PII,
    });
    assert.equal(i.summary, 'File "payroll.csv" copied to the clipboard contains sensitive data: card_number (risk 90).');
    assert.equal(i.file_path, null);
  });

  test('clipboard URL copy', async () => {
    const i = await incidentFor('clipboard_events', { event_type: 'copy', content_kind: 'text', ...URL_BLOCK });
    assert.equal(i.severity, 'warning');
    assert.equal(i.summary, 'Copied to the clipboard: suspicious URL host "bad.test" (matches the urlhaus live blocklist).');
  });

  test('screen text -> screen_text / logged', async () => {
    const i = await incidentFor('screen_text_events', { ...URL_TYPO, foreground_process: 'outlook.exe' });
    assert.equal(i.source, 'screen_text');
    assert.equal(i.action_taken, 'logged');
    assert.equal(i.summary, 'Visible on screen in outlook.exe: suspicious URL host "paypa1.com" (looks like a typosquat of "paypal.com").');

    const j = await incidentFor('screen_text_events', { ...PII, checksum_valid: false });
    assert.equal(j.summary, 'Visible on screen: sensitive data: card_number (risk 90).');
    assert.equal(j.severity, 'info');
  });

  test('policy_id is carried to the incident', async () => {
    const { rows } = await db.query(
      `insert into public.policies (name, type, enabled, target_type) values ('clip', 'monitor_clipboard', true, 'all') returning id`);
    const i = await incidentFor('clipboard_events', { event_type: 'copy', content_kind: 'text', ...PII, policy_id: rows[0].id });
    assert.equal(i.policy_id, rows[0].id);
  });
});

describe('RLS and privileges', () => {
  for (const table of ['clipboard_events', 'screen_text_events']) {
    test(`${table}: RLS on, one authenticated read policy, nothing granted to anon/public`, async () => {
      const rls = await db.query(`select relrowsecurity from pg_class where oid = $1::regclass`, [`public.${table}`]);
      assert.equal(rls.rows[0].relrowsecurity, true);

      const policies = await db.query(`select cmd, roles::text from pg_policies where schemaname = 'public' and tablename = $1`, [table]);
      assert.deepEqual(policies.rows.map((p) => [p.cmd, p.roles]), [['SELECT', '{authenticated}']]);

      const grants = await db.query(
        `select grantee, privilege_type from information_schema.role_table_grants
         where table_schema = 'public' and table_name = $1 and grantee in ('anon', 'PUBLIC')`, [table]);
      assert.deepEqual(grants.rows, []);
    });
  }
});

describe('agent routes -> PostgreSQL', () => {
  let server;
  let baseUrl;
  let restore;
  let endpointId;

  before(async () => {
    const app = express();
    app.use(express.json());
    app.use('/api/agents', router);
    server = await new Promise((resolve) => {
      const s = app.listen(0, () => resolve(s));
    });
    baseUrl = `http://127.0.0.1:${server.address().port}/api/agents`;
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  beforeEach(async () => {
    endpointId = await createEndpoint(db);
    restore = routeFileEventsToDb(supabase, db, () => endpointId, ['clipboard_events', 'screen_text_events']);
  });

  afterEach(() => restore());

  async function post(path, events, auth = 'Bearer edlp_unit-test-token') {
    const res = await fetch(`${baseUrl}/${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...(auth ? { Authorization: auth } : {}) },
      body: JSON.stringify({ events }),
    });
    return { status: res.status, body: await res.json() };
  }

  const count = async (table) =>
    (await db.query(`select count(*)::int n from public.${table} where endpoint_id = $1`, [endpointId])).rows[0].n;

  test('clipboard batch is stored under the token endpoint and incidentized', async () => {
    const r = await post('clipboard-events', [
      { event_type: 'copy', content_kind: 'text', occurred_at: AT, ...PII, windows_session_id: 3, user_name: 'CORP\\alice' },
      { event_type: 'paste_blocked', content_kind: 'text', occurred_at: AT, ...PII, destination_process: 'slack.exe' },
      { event_type: 'copy', content_kind: 'text', occurred_at: AT, ...URL_TYPO },
    ]);
    assert.deepEqual([r.status, r.body], [200, { ok: true, inserted: 3 }]);
    assert.equal(await count('clipboard_events'), 3);
    const inc = await db.query(`select count(*)::int n from public.incidents where endpoint_id = $1 and source = 'clipboard'`, [endpointId]);
    assert.equal(inc.rows[0].n, 3);
  });

  test('screen text batch is stored and incidentized', async () => {
    const r = await post('screen-text-events', [{ occurred_at: AT, ...PII, foreground_process: 'excel.exe' }]);
    assert.equal(r.status, 200);
    assert.equal(await count('screen_text_events'), 1);
  });

  test('one bad item rejects the whole batch; nothing stored', async () => {
    const r = await post('clipboard-events', [
      { event_type: 'copy', content_kind: 'text', occurred_at: AT, ...PII },
      { event_type: 'copy', content_kind: 'text', occurred_at: AT, ...PII, text: '4111 1111 1111 1111' },
    ]);
    assert.equal(r.status, 400);
    assert.match(r.body.error, /events\[1\]\.text is not an accepted field/);
    assert.equal(await count('clipboard_events'), 0);
  });

  test('body shape and size limits', async () => {
    assert.equal((await post('screen-text-events', 'nope')).status, 400);
    assert.deepEqual((await post('screen-text-events', [])).body, { ok: true, inserted: 0 });
    // Empty items: 1001 full events would exceed express.json()'s 100kb
    // default body limit before the count check is reached.
    const tooMany = Array.from({ length: 1001 }, () => ({}));
    assert.equal((await post('screen-text-events', tooMany)).status, 400);
  });

  test('an endpoint_id in the body is rejected, never used', async () => {
    const r = await post('screen-text-events', [{ occurred_at: AT, ...PII, endpoint_id: '11111111-2222-3333-4444-555555555555' }]);
    assert.equal(r.status, 400);
    assert.equal(await count('screen_text_events'), 0);
  });

  test('missing token is rejected before anything is read', async () => {
    const r = await post('clipboard-events', [{ event_type: 'copy', content_kind: 'text', occurred_at: AT, ...PII }], null);
    assert.equal(r.status, 401);
    assert.equal(await count('clipboard_events'), 0);
  });
});

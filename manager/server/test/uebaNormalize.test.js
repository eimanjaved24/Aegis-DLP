// UEBA foundation: event normalization (src/lib/ueba/normalize.js, identity.js,
// timestamps.js). Pure functions -- no database, no network.
const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const { normalizeSourceRow, normalizeBatch } = require('../src/lib/ueba/normalize');
const { normalizeUserId, normalizeDeviceId } = require('../src/lib/ueba/identity');
const { resolveOccurredAt } = require('../src/lib/ueba/timestamps');
const { ACTIVITY_CATEGORIES, SOURCES } = require('../src/lib/ueba/constants');

const NOW = new Date('2026-10-06T12:00:00.000Z');
const DEVICE = '550e8400-e29b-41d4-a716-446655440000';
const ctx = { now: NOW };

function row(overrides = {}) {
  return {
    id: '11111111-1111-4111-8111-111111111111',
    endpoint_id: DEVICE,
    occurred_at: '2026-10-06T08:00:00.000Z',
    ingest_ts: '2026-10-06T08:00:05.000Z',
    ...overrides,
  };
}

describe('event-type and category mapping', () => {
  test('file events map to file_access with file.<type>', () => {
    for (const t of ['create', 'delete', 'rename', 'modify', 'move', 'copy']) {
      const r = normalizeSourceRow('file_events', row({ event_type: t, location_type: 'usb', extension: 'PDF', user_name: 'ACME\\Alice' }), ctx);
      assert.equal(r.ok, true);
      assert.equal(r.event.event_type, `file.${t}`);
      assert.equal(r.event.activity_category, 'file_access');
      assert.equal(r.event.file_category, 'usb');
      assert.equal(r.event.file_extension, 'pdf');
    }
  });

  test('clipboard events map to clipboard_activity; success reflects interception', () => {
    const copy = normalizeSourceRow('clipboard_events', row({ event_type: 'copy', user_name: 'a\\b' }), ctx).event;
    const paste = normalizeSourceRow('clipboard_events', row({ event_type: 'paste', destination_process: 'chrome.exe', user_name: 'a\\b' }), ctx).event;
    const blocked = normalizeSourceRow('clipboard_events', row({ event_type: 'paste_blocked', destination_process: 'chrome.exe', user_name: 'a\\b' }), ctx).event;
    assert.deepEqual([copy.event_type, paste.event_type, blocked.event_type], ['clipboard.copy', 'clipboard.paste', 'clipboard.paste_blocked']);
    assert.ok([copy, paste, blocked].every((e) => e.activity_category === 'clipboard_activity'));
    assert.deepEqual([copy.success, paste.success, blocked.success], [null, true, false]);
    assert.equal(paste.application_name, 'chrome.exe');
  });

  test('print, browser upload, pii, phishing and screen text each map to a canonical category', () => {
    const cases = [
      ['print_events', { outcome: 'blocked', printer_name: 'HP' }, 'print.blocked', 'other_security_activity'],
      ['print_events', { outcome: 'attempted', printer_name: 'HP' }, 'print.attempted', 'other_security_activity'],
      ['print_events', { outcome: 'allowed', printer_name: 'HP' }, 'print.allowed', 'other_security_activity'],
      ['browser_upload_events', { browser_process_name: 'chrome.exe', selected_file_extension: '.XLSX', confidence: 'medium' }, 'browser.upload_selected', 'file_access'],
      ['pii_scan_events', { detection_type: 'card_number', risk_score: 90, location_type: 'desktop', extension: 'txt' }, 'pii.detected', 'other_security_activity'],
      ['phishing_url_events', { match_type: 'blocklist', browser_process_name: 'msedge.exe' }, 'phishing.url_detected', 'other_security_activity'],
      ['screen_text_events', { finding_kind: 'pii', foreground_process: 'excel.exe' }, 'screen_text.detected', 'application_usage'],
    ];
    for (const [source, extra, type, category] of cases) {
      const r = normalizeSourceRow(source, row(extra), ctx);
      assert.equal(r.ok, true, source);
      assert.equal(r.event.event_type, type);
      assert.equal(r.event.activity_category, category);
    }
    assert.equal(normalizeSourceRow('print_events', row({ outcome: 'blocked', printer_name: 'HP' }), ctx).event.success, false);
    assert.equal(normalizeSourceRow('print_events', row({ outcome: 'attempted', printer_name: 'HP' }), ctx).event.success, true);
    const allowed = normalizeSourceRow('print_events', row({ outcome: 'allowed', printer_name: 'HP' }), ctx).event;
    assert.equal(allowed.success, true);
    assert.deepEqual(allowed.quality_flags.filter((f) => f === 'unknown_event_type'), []);
    assert.equal(normalizeSourceRow('browser_upload_events', row({ browser_process_name: 'c', selected_file_extension: '.XLSX' }), ctx).event.file_extension, 'xlsx');
  });

  test('every emitted category and source is one the database accepts', () => {
    for (const source of SOURCES) {
      const r = normalizeSourceRow(source, row({ event_type: 'create', outcome: 'blocked', printer_name: 'p', user_name: 'a\\b' }), ctx);
      assert.equal(r.ok, true, source);
      assert.ok(ACTIVITY_CATEGORIES.includes(r.event.activity_category));
      assert.match(r.event.event_type, /^[a-z0-9_]+\.[a-z0-9_]+$/);
    }
  });
});

describe('unknown event types', () => {
  test('are kept as other.unknown in other_security_activity, flagged, with the raw type in metadata', () => {
    const r = normalizeSourceRow('file_events', row({ event_type: 'Teleport!', location_type: 'desktop', user_name: 'a\\b' }), ctx);
    assert.equal(r.ok, true);
    assert.equal(r.event.event_type, 'other.unknown');
    assert.equal(r.event.activity_category, 'other_security_activity');
    assert.ok(r.event.quality_flags.includes('unknown_event_type'));
    assert.equal(r.event.metadata.source_event_type, 'teleport_');
  });

  test('a missing type is also kept, not dropped', () => {
    const r = normalizeSourceRow('clipboard_events', row({ user_name: 'a\\b' }), ctx);
    assert.equal(r.ok, true);
    assert.equal(r.event.event_type, 'other.unknown');
    assert.equal(r.event.metadata.source_event_type, '(missing)');
  });

  test('an unknown source is rejected, not guessed at', () => {
    const r = normalizeSourceRow('mystery_table', row(), ctx);
    assert.deepEqual([r.ok, r.reason], [false, 'unknown_source']);
  });
});

describe('user and device identity', () => {
  test('users are trimmed and lower-cased so one person is one id', () => {
    assert.equal(normalizeUserId('ACME\\Alice').userId, 'acme\\alice');
    assert.equal(normalizeUserId('  acme\\ALICE ').userId, 'acme\\alice');
    assert.equal(normalizeUserId('ACME\\Alice').identitySource, 'event');
  });

  test('missing / blank / non-string users are unresolved, never invented', () => {
    for (const v of [null, undefined, '', '   ', 42, {}]) {
      const r = normalizeUserId(v);
      assert.equal(r.userId, null);
      assert.equal(r.identitySource, 'unresolved');
      assert.deepEqual(r.flags, ['user_unresolved']);
    }
  });

  test('service accounts are unresolved and flagged', () => {
    for (const v of ['SYSTEM', 'NT AUTHORITY\\SYSTEM', 'nt authority\\local service']) {
      const r = normalizeUserId(v);
      assert.equal(r.userId, null);
      assert.ok(r.flags.includes('service_account'));
    }
  });

  test('over-long user names are unresolved rather than truncated into a different id', () => {
    assert.equal(normalizeUserId('x'.repeat(300)).userId, null);
  });

  test('device ids are validated and lower-cased; invalid ones are flagged', () => {
    assert.equal(normalizeDeviceId(DEVICE.toUpperCase()).deviceId, DEVICE);
    const bad = normalizeDeviceId('not-a-uuid');
    assert.equal(bad.deviceId, null);
    assert.deepEqual(bad.flags, ['device_unknown']);
    assert.equal(normalizeDeviceId(null).deviceId, null);
  });

  test('sources without a user (browser upload, pii, phishing) are unresolved even if the row carries a stray user_name', () => {
    for (const source of ['browser_upload_events', 'pii_scan_events', 'phishing_url_events']) {
      const e = normalizeSourceRow(source, row({ user_name: 'acme\\alice' }), ctx).event;
      assert.equal(e.user_id, null, source);
      assert.equal(e.identity_source, 'unresolved');
      assert.ok(e.quality_flags.includes('user_unresolved'));
    }
  });

  test('the same person across sources gets the same user_id', () => {
    const a = normalizeSourceRow('file_events', row({ event_type: 'create', user_name: 'ACME\\Alice' }), ctx).event;
    const b = normalizeSourceRow('clipboard_events', row({ event_type: 'copy', user_name: 'acme\\alice ' }), ctx).event;
    const c = normalizeSourceRow('screen_text_events', row({ user_name: ' Acme\\ALICE' }), ctx).event;
    assert.equal(a.user_id, b.user_id);
    assert.equal(b.user_id, c.user_id);
  });
});

describe('timestamp handling', () => {
  test('the source clock is normalized to a UTC ISO instant', () => {
    const r = normalizeSourceRow('file_events', row({ event_type: 'create', occurred_at: '2026-10-06T13:00:00+05:00', user_name: 'a\\b' }), ctx);
    assert.equal(r.event.occurred_at, '2026-10-06T08:00:00.000Z');
    assert.deepEqual(r.event.quality_flags, []);
  });

  test('a missing or malformed time falls back to the ingest time, flagged', () => {
    for (const bad of [null, undefined, '', 'yesterday-ish', {}]) {
      const r = normalizeSourceRow('file_events', row({ event_type: 'create', occurred_at: bad, user_name: 'a\\b' }), ctx);
      assert.equal(r.ok, true);
      assert.equal(r.event.occurred_at, '2026-10-06T08:00:05.000Z');
      assert.ok(r.event.quality_flags.includes('timestamp_missing'));
    }
  });

  test('a future source clock is replaced by the ingest time, original preserved', () => {
    const r = normalizeSourceRow('file_events', row({ event_type: 'create', occurred_at: '2026-10-07T08:00:00Z', user_name: 'a\\b' }), ctx);
    assert.equal(r.event.occurred_at, '2026-10-06T08:00:05.000Z');
    assert.ok(r.event.quality_flags.includes('timestamp_future'));
    assert.equal(r.event.metadata.original_occurred_at, '2026-10-07T08:00:00.000Z');
  });

  test('small clock skew into the future is tolerated', () => {
    const r = resolveOccurredAt('2026-10-06T12:02:00Z', null, NOW);
    assert.equal(r.occurredAt, '2026-10-06T12:02:00.000Z');
    assert.deepEqual(r.flags, []);
  });

  test('a defaulted (year-1) clock is implausible, not trusted', () => {
    const r = normalizeSourceRow('file_events', row({ event_type: 'create', occurred_at: '0001-01-01T00:00:00Z', user_name: 'a\\b' }), ctx);
    assert.equal(r.event.occurred_at, '2026-10-06T08:00:05.000Z');
    assert.ok(r.event.quality_flags.includes('timestamp_implausible'));
  });

  test('with no usable clock at all the row is rejected (counted), not given a made-up time', () => {
    const r = normalizeSourceRow('file_events', row({ event_type: 'create', occurred_at: null, ingest_ts: null }), ctx);
    assert.deepEqual([r.ok, r.reason], [false, 'no_usable_timestamp']);
    assert.equal(r.sourceEventId, '11111111-1111-4111-8111-111111111111');
  });
});

describe('missing and malformed data', () => {
  test('a row without an id is rejected with a reason', () => {
    const r = normalizeSourceRow('file_events', { event_type: 'create', occurred_at: NOW.toISOString() }, ctx);
    assert.deepEqual([r.ok, r.reason], [false, 'missing_source_id']);
  });

  test('non-object rows are rejected, never throw', () => {
    for (const v of [null, undefined, 'x', 5]) {
      assert.equal(normalizeSourceRow('file_events', v, ctx).ok, false);
    }
  });

  test('a row with only the bare minimum still normalizes, with flags saying what was missing', () => {
    const r = normalizeSourceRow('file_events', { id: 'abc', occurred_at: NOW.toISOString() }, ctx);
    assert.equal(r.ok, true);
    assert.deepEqual(r.event.quality_flags, ['device_unknown', 'unknown_event_type', 'user_unresolved']);
    assert.equal(r.event.user_id, null);
    assert.equal(r.event.device_id, null);
  });

  test('normalizeBatch separates events from rejects and keeps going', () => {
    const { events, rejected } = normalizeBatch('file_events', [
      row({ event_type: 'create', user_name: 'a\\b' }),
      { event_type: 'create' },
      null,
      row({ id: '22222222-2222-4222-8222-222222222222', event_type: 'delete', user_name: 'a\\b' }),
    ], ctx);
    assert.equal(events.length, 2);
    assert.equal(rejected.length, 2);
    assert.equal(normalizeBatch('file_events', null, ctx).events.length, 0);
  });

  test('rows ingested before the sync was enabled are flagged pre_ueba', () => {
    const before = normalizeSourceRow('file_events', row({ event_type: 'create', user_name: 'a\\b' }), { now: NOW, enabledAt: '2026-10-06T09:00:00Z' });
    const after = normalizeSourceRow('file_events', row({ event_type: 'create', user_name: 'a\\b' }), { now: NOW, enabledAt: '2026-10-06T07:00:00Z' });
    assert.ok(before.event.quality_flags.includes('pre_ueba'));
    assert.ok(!after.event.quality_flags.includes('pre_ueba'));
  });
});

describe('determinism and privacy', () => {
  test('the same input always yields the identical event', () => {
    const input = row({ event_type: 'create', location_type: 'desktop', extension: 'docx', user_name: 'ACME\\Alice' });
    assert.deepEqual(normalizeSourceRow('file_events', input, ctx), normalizeSourceRow('file_events', { ...input }, ctx));
  });

  test('the event never carries paths, names, document names or content, even if the row smuggles them in', () => {
    const e = normalizeSourceRow('file_events', row({
      event_type: 'create', location_type: 'desktop', extension: 'docx', user_name: 'a\\b',
      file_path: 'C:\\Users\\alice\\secret-merger.docx', file_name: 'secret-merger.docx', old_path: 'C:\\x',
      masked_value: '4111********1111', document_name: 'payroll', url: 'https://evil.example/a?token=1',
    }), ctx).event;
    const blob = JSON.stringify(e);
    for (const leaked of ['secret-merger', 'Users', '4111********1111', '********', 'payroll', 'evil.example', 'token=1']) {
      assert.ok(!blob.includes(leaked), `leaked ${leaked}`);
    }
  });

  test('metadata stays small and typed (no free text beyond bounded strings)', () => {
    const e = normalizeSourceRow('print_events', row({ outcome: 'blocked', printer_name: 'P'.repeat(500), page_count: 'NaN' }), ctx).event;
    assert.ok(e.metadata.printer_name.length <= 128);
    assert.ok(!('page_count' in e.metadata));
  });
});

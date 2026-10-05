// clipboard_events / screen_text_events (migration 0031): the pure
// validators and row mappers in src/lib/textFindingEvents.js. No database.
const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const {
  validateClipboardEventItem,
  validateScreenTextEventItem,
  toClipboardRow,
  toScreenTextRow,
} = require('../src/lib/textFindingEvents');

const UUID = '550e8400-e29b-41d4-a716-446655440000';

function piiFinding(overrides = {}) {
  return {
    finding_kind: 'pii',
    detection_type: 'card_number',
    masked_value: '4111 **** **** 1111',
    confidence: 0.95,
    risk_score: 90,
    has_checksum: true,
    checksum_valid: true,
    windows_session_id: 2,
    user_name: 'CORP\\alice',
    policy_id: UUID,
    occurred_at: '2026-09-30T10:00:00.000Z',
    ...overrides,
  };
}

function urlFinding(overrides = {}) {
  return {
    finding_kind: 'phishing_url',
    host: 'paypa1.com',
    match_type: 'typosquat',
    matched_brand: 'paypal.com',
    occurred_at: '2026-09-30T10:00:00.000Z',
    ...overrides,
  };
}

const copy = (o = {}) => ({ event_type: 'copy', content_kind: 'text', ...piiFinding(), ...o });
const paste = (o = {}) => ({
  event_type: 'paste_blocked', content_kind: 'text', destination_process: 'slack.exe', destination_label: 'Slack', ...piiFinding(), ...o,
});

describe('validateClipboardEventItem', () => {
  test('accepts a PII copy, a URL copy, a paste, a blocked paste and a file copy', () => {
    assert.equal(validateClipboardEventItem(copy(), 0), null);
    assert.equal(validateClipboardEventItem({ event_type: 'copy', content_kind: 'text', ...urlFinding() }, 0), null);
    assert.equal(validateClipboardEventItem(paste({ event_type: 'paste' }), 0), null);
    assert.equal(validateClipboardEventItem(paste(), 0), null);
    assert.equal(validateClipboardEventItem(copy({ content_kind: 'files', file_name: 'payroll.csv' }), 0), null);
    assert.equal(validateClipboardEventItem({
      event_type: 'copy', content_kind: 'text',
      ...urlFinding({ match_type: 'blocklist', blocklist_source: 'urlhaus', matched_brand: undefined }),
    }, 0), null);
  });

  test('rejects non-objects', () => {
    for (const v of [null, 'x', 1, [], undefined]) {
      assert.match(validateClipboardEventItem(v, 3), /events\[3\] must be an object/);
    }
  });

  test('rejects any field it does not know -- raw content can never ride along', () => {
    for (const field of ['text', 'url', 'window_title', 'screenshot', 'raw_value', 'endpoint_id']) {
      assert.match(validateClipboardEventItem(copy({ [field]: 'x' }), 0), new RegExp(`${field} is not an accepted field`));
    }
  });

  test('event_type and content_kind are enumerated', () => {
    assert.match(validateClipboardEventItem(copy({ event_type: 'cut' }), 0), /event_type must be one of/);
    assert.match(validateClipboardEventItem(copy({ content_kind: 'image' }), 0), /content_kind must be one of/);
  });

  test('a PII finding needs detector output and must not carry URL fields', () => {
    assert.match(validateClipboardEventItem(copy({ detection_type: 'ssn' }), 0), /detection_type must be one of/);
    // The types added in migration 0034 are accepted like the original ones.
    for (const t of ['email', 'bank_account', 'customer_id', 'order_id', 'address', 'date_of_birth']) {
      assert.equal(validateClipboardEventItem(copy({ detection_type: t }), 0), null, t);
    }
    assert.match(validateClipboardEventItem(copy({ masked_value: '' }), 0), /masked_value is required/);
    assert.match(validateClipboardEventItem(copy({ masked_value: 'x'.repeat(513) }), 0), /masked_value is required/);
    assert.match(validateClipboardEventItem(copy({ confidence: 1.5 }), 0), /confidence/);
    assert.match(validateClipboardEventItem(copy({ confidence: Number.NaN }), 0), /confidence/);
    assert.match(validateClipboardEventItem(copy({ risk_score: 50.5 }), 0), /risk_score/);
    assert.match(validateClipboardEventItem(copy({ has_checksum: 'yes' }), 0), /has_checksum must be a boolean/);
    assert.match(validateClipboardEventItem(copy({ host: 'a.test' }), 0), /host must not be set for a pii finding/);
    assert.match(validateClipboardEventItem(copy({ detection_type: 'custom_regex' }), 0), /rule_name is required/);
    assert.equal(validateClipboardEventItem(copy({ detection_type: 'custom_keyword', rule_name: 'Project X' }), 0), null);
  });

  test('a URL finding needs a bare host and a consistent match, and no PII fields', () => {
    const urlCopy = (o) => ({ event_type: 'copy', content_kind: 'text', ...urlFinding(o) });
    for (const host of ['https://a.test', 'a.test/path', 'user@a.test', 'a.test:8080', 'intranet', 'a .test', '']) {
      assert.ok(validateClipboardEventItem(urlCopy({ host }), 0), `accepted host ${JSON.stringify(host)}`);
    }
    assert.match(validateClipboardEventItem(urlCopy({ match_type: 'heuristic' }), 0), /match_type must be one of/);
    // 'ml' (migration 0035) is valid, but always carries a score.
    assert.match(validateClipboardEventItem(urlCopy({ match_type: 'ml', matched_brand: undefined }), 0), /confidence is required/);
    assert.match(validateClipboardEventItem(urlCopy({ matched_brand: undefined }), 0), /matched_brand is required/);
    assert.match(validateClipboardEventItem(urlCopy({ blocklist_source: 'urlhaus' }), 0), /blocklist_source must not be set/);
    assert.match(
      validateClipboardEventItem(urlCopy({ match_type: 'blocklist', matched_brand: undefined }), 0), /blocklist_source is required/);
    assert.match(validateClipboardEventItem(urlCopy({ masked_value: '***' }), 0), /masked_value must not be set/);
    assert.match(validateClipboardEventItem(urlCopy({ checksum_valid: true }), 0), /checksum_valid must not be set/);
    assert.equal(validateClipboardEventItem(urlCopy({ checksum_valid: false }), 0), null);
  });

  test('paste events are PII-only and need a destination; copies must not have one', () => {
    assert.match(validateClipboardEventItem(paste({ destination_process: undefined }), 0), /destination_process is required/);
    assert.match(validateClipboardEventItem({ ...paste(), ...urlFinding(), detection_type: undefined, masked_value: undefined,
      confidence: undefined, risk_score: undefined, has_checksum: undefined, checksum_valid: undefined }, 0),
    /finding_kind must be "pii" for a paste_blocked event/);
    assert.match(validateClipboardEventItem(copy({ destination_process: 'x.exe' }), 0), /must not be set for a copy event/);
    assert.match(validateClipboardEventItem(paste({ destination_label: 'x'.repeat(101) }), 0), /destination_label/);
  });

  test('file_name is only for file copies, and is a base name', () => {
    assert.match(validateClipboardEventItem(copy({ content_kind: 'files' }), 0), /file_name is required/);
    assert.match(validateClipboardEventItem(copy({ content_kind: 'files', file_name: 'C:\\x\\a.csv' }), 0), /base name/);
    assert.match(validateClipboardEventItem(copy({ file_name: 'a.csv' }), 0), /must not be set when content_kind is "text"/);
    assert.match(validateClipboardEventItem({ event_type: 'copy', content_kind: 'files', file_name: 'a.url', ...urlFinding() }, 0),
      /finding_kind must be "pii" when content_kind is "files"/);
  });

  test('provenance is checked', () => {
    assert.match(validateClipboardEventItem(copy({ windows_session_id: -1 }), 0), /windows_session_id/);
    assert.match(validateClipboardEventItem(copy({ windows_session_id: 1.5 }), 0), /windows_session_id/);
    assert.match(validateClipboardEventItem(copy({ policy_id: 'not-a-uuid' }), 0), /policy_id/);
    assert.match(validateClipboardEventItem(copy({ occurred_at: 'yesterday' }), 0), /occurred_at/);
    assert.match(validateClipboardEventItem(copy({ occurred_at: undefined }), 0), /occurred_at/);
    assert.match(validateClipboardEventItem(copy({ user_name: 'x'.repeat(257) }), 0), /user_name/);
    assert.equal(validateClipboardEventItem(copy({ windows_session_id: null, user_name: null, policy_id: null }), 0), null);
  });
});

describe('validateScreenTextEventItem', () => {
  test('accepts PII and URL findings with an optional foreground process', () => {
    assert.equal(validateScreenTextEventItem(piiFinding({ foreground_process: 'excel.exe' }), 0), null);
    assert.equal(validateScreenTextEventItem(urlFinding(), 0), null);
  });

  test('has no clipboard-only fields and no raw-content fields', () => {
    for (const field of ['event_type', 'destination_process', 'file_name', 'text', 'ocr_text', 'screenshot', 'window_title']) {
      assert.match(validateScreenTextEventItem(piiFinding({ [field]: 'x' }), 0), /is not an accepted field/);
    }
  });

  test('applies the same finding rules', () => {
    assert.match(validateScreenTextEventItem(piiFinding({ host: 'a.test' }), 0), /host must not be set/);
    assert.match(validateScreenTextEventItem(urlFinding({ host: 'http://a.test' }), 0), /bare host/);
  });
});

describe('row mappers', () => {
  test('endpoint comes from the caller, and fields of the other finding kind are nulled', () => {
    const row = toClipboardRow('ep-1', copy());
    assert.equal(row.endpoint_id, 'ep-1');
    assert.equal(row.host, null);
    assert.equal(row.destination_process, null);
    assert.equal(row.file_name, null);

    const urlRow = toScreenTextRow('ep-2', urlFinding());
    assert.equal(urlRow.endpoint_id, 'ep-2');
    assert.equal(urlRow.masked_value, null);
    assert.equal(urlRow.has_checksum, false);
    assert.equal(urlRow.foreground_process, null);
  });
});

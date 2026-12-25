'use strict';
// Plain-language risk explanations (src/lib/ueba/risk/narrative.js).
const test = require('node:test');
const assert = require('node:assert/strict');
const { riskNarrative, eventNarrative, factorText } = require('../src/lib/ueba/risk/narrative');

const printEvent = {
  source: 'print', occurred_at: '2026-12-20T09:30:00Z', score: 72, weighted: 60, missing: ['sensitivity'],
  factors: [
    { factor: 'severity:high', value: 65 }, { factor: 'source:print', multiplier: 1 },
    { factor: 'confidence:confirmed', multiplier: 1 }, { factor: 'policyViolation', value: 10 },
  ],
};

test('factors read as words', () => {
  assert.equal(factorText({ factor: 'severity:high', value: 65 }), 'high severity (65 points)');
  assert.equal(factorText({ factor: 'source:usb', multiplier: 1.2 }), 'weight ×1.2 for USB activity');
  assert.equal(factorText({ factor: 'policyViolation', value: 10 }), '+10 for a policy violation');
  assert.equal(factorText({ factor: 'source_score', value: 55 }), "the module's own score of 55");
});

test('a user explanation names the driver, the top source, the top event and missing inputs', () => {
  const n = riskNarrative({
    kind: 'users', previous_score: 50, change: 28,
    current: { user_id: 'alice', score: 78, level: 'high', status: 'scored', behaviour_score: 40, event_part: 72.4,
      sources: [{ source: 'print', activities: 3, value: 72 }, { source: 'usb', activities: 1, value: 30 }] },
    behaviour: { classified: 25, flagged: 3 },
    events: [printEvent],
    enforcement: { enabled: true, threshold: 90, lockWorkstation: true, disableClipboard: true, clipboardMinutes: 30, includeUsers: true },
  });
  assert.equal(n.headline, 'User alice is at high risk with a score of 78, up 28 from 50 24 hours ago.');
  assert.deepEqual(n.points, [
    'Most of the score comes from security events (72); unusual behaviour adds to it (40).',
    "Behaviour: 3 observations of 25 stood out from this user's own baseline.",
    'The largest contributor is printing (3 events, worth 72), followed by USB activity (30). Repeated events from one source raise its value; each further source adds a smaller share.',
    'The strongest single event was printing on 2026-12-20 09:30 UTC, scored 72: high severity (65 points), weight ×1 for printing, confirmed confidence ×1, +10 for a policy violation. Because it is older, it now counts as 60.',
    'Some inputs were not reported by the agent (data sensitivity); neutral values were used, so the score may move once they are known.',
    'Automatic enforcement starts at 90; this score is 12 below it.',
  ]);
});

test('a device above the enforcement threshold says what will happen', () => {
  const n = riskNarrative({
    kind: 'devices', previous_score: 95, change: 0,
    current: { score: 95, level: 'critical', status: 'scored', sources: [], attributed_users: [] },
    events: [], enforcement: { enabled: true, threshold: 90, lockWorkstation: true, disableClipboard: false },
  });
  assert.equal(n.headline, 'This device is at critical risk with a score of 95, unchanged from 24 hours ago.');
  assert.ok(n.points.includes('None of the scored activity on this device is tied to a signed-in user.'));
  assert.ok(n.points.includes('The score is at or above the automatic enforcement threshold (90), so Aegis-DLP will lock the workstation on the affected endpoint.'));
});

test('users are not said to be enforced unless the settings include users', () => {
  const n = riskNarrative({
    kind: 'users', change: null, current: { user_id: 'bob', score: 95, level: 'critical', status: 'scored', sources: [] },
    events: [], enforcement: { enabled: true, threshold: 90, lockWorkstation: true, includeUsers: false },
  });
  assert.ok(!n.points.some((p) => /enforcement/.test(p)));
});

test('no score, no claims', () => {
  const n = riskNarrative({ kind: 'devices', current: { score: null, status: 'insufficient_data' }, events: [] });
  assert.match(n.headline, /no risk score yet/);
  assert.deepEqual(n.points, []);
});

test('event explanation', () => {
  const n = eventNarrative('print', [{ ...printEvent, level: 'high' }, { ...printEvent, score: 60 }]);
  assert.equal(n.headline, 'This printing event scored 72 (high).');
  assert.match(n.points[0], /^This event was printing on 2026-12-20 09:30 UTC, scored 72: high severity/);
  assert.match(n.points.at(-1), /scored 2 times/);
  assert.equal(eventNarrative('usb', []).headline, 'No stored score for this event.');
});

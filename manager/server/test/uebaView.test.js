// The console's UEBA screen and monitor_user_activity form
// (frontend/src/lib/uebaView.js) against the manager: the same vocabularies,
// whatever the form saves is accepted by validateUserActivityConfig and
// reloads to the same state, and the timeline's queries are accepted by the
// events and sessions APIs.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { ACTIVITY_CATEGORIES } = require('../src/lib/ueba/constants');
const { RISK_LEVEL } = require('../src/lib/ueba/risk/riskConfig');
const { ALERT_SEVERITIES, ALERT_STATUSES, ALERT_RESOLUTIONS } = require('../src/lib/ueba/alerts/alertConfig');
const { validateUserActivityConfig, EVENT_TYPES } = require('../src/lib/userActivity');

process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'http://localhost:1';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'test';
const { parseQuery } = require('../src/routes/userSessions');

const view = () => import(pathToFileURL(path.join(__dirname, '../../frontend/src/lib/uebaView.js')).href);

test('the screen uses exactly the manager\'s vocabularies', async () => {
  const v = await view();
  assert.deepEqual([...v.ACTIVITY_CATEGORIES].sort(), [...ACTIVITY_CATEGORIES].sort());
  assert.deepEqual([...v.RISK_LEVELS].sort(), Object.values(RISK_LEVEL).sort());
  assert.deepEqual([...v.ALERT_SEVERITIES].sort(), [...ALERT_SEVERITIES].sort());
  assert.deepEqual([...v.ALERT_STATUSES].sort(), [...ALERT_STATUSES].sort());
  assert.deepEqual([...v.ALERT_RESOLUTIONS].sort(), [...ALERT_RESOLUTIONS].sort());
  // every user-activity event type that reaches UEBA has a readable label
  for (const t of EVENT_TYPES.filter((e) => !e.startsWith('activity.'))) assert.ok(v.SESSION_EVENT_LABELS[t], t);
});

test('identity confidence: confirmed, inferred (USB console user) and device-level', async () => {
  const v = await view();
  assert.equal(v.identityConfidence({ user_id: 'corp\\alice', identity_source: 'event', quality_flags: [] }), 'confirmed');
  assert.equal(v.identityConfidence({ user_id: 'corp\\alice', identity_source: 'inferred', quality_flags: ['identity_inferred'] }), 'inferred');
  assert.equal(v.identityConfidence({ user_id: null, identity_source: 'unresolved', quality_flags: ['user_unresolved'] }), 'device-level');
});

test('the policy form saves what the manager accepts and reloads to the same state', async () => {
  const v = await view();
  const defaults = v.buildUserActivityConfig(v.userActivityFormState(null));
  assert.deepEqual(defaults, { config: {} });
  assert.deepEqual(validateUserActivityConfig(defaults.config).error, undefined);

  const state = { ...v.userActivityFormState(null), track_idle: false, record_executable_path: true, idle_threshold_seconds: '900',
    sample_interval_seconds: 30, excluded_users: 'CORP\\svc-backup\ncorp\\SVC-BACKUP, CORP\\kiosk' };
  const built = v.buildUserActivityConfig(state);
  assert.equal(built.error, undefined);
  // case-insensitive duplicates collapse (the last spelling is kept)
  assert.deepEqual(built.config.excluded_users, ['corp\\SVC-BACKUP', 'CORP\\kiosk']);
  const checked = validateUserActivityConfig(built.config);
  assert.equal(checked.error, undefined);
  const reloaded = v.buildUserActivityConfig(v.userActivityFormState(checked.value));
  assert.deepEqual(reloaded.config, built.config);

  assert.match(v.buildUserActivityConfig({ ...state, idle_threshold_seconds: 30 }).error, /60 to 7200/);
  assert.match(v.buildUserActivityConfig({ ...state, sample_interval_seconds: 1 }).error, /5 to 300/);
  assert.match(v.buildUserActivityConfig({ ...state, track_sessions: false, track_idle: false, track_applications: false }).error, /at least one/);
});

test('timeline queries are accepted by the sessions API (and drop empty filters)', async () => {
  const v = await view();
  const q = v.timelineQueries({ ...v.EMPTY_TIMELINE_FILTERS, user_id: ' CORP\\Alice ', from: '2026-12-01', to: '2026-12-07' });
  assert.equal(q.events.user_id, 'CORP\\Alice');
  assert.equal(q.events.category, undefined);
  const parsed = parseQuery(q.sessions, new Date('2026-12-12T00:00:00Z'));
  assert.ok(parsed.from < parsed.to);
  assert.equal(parsed.limit, 100);
  assert.deepEqual(v.compactQuery({ level: ['high', 'critical'], min_score: '', x: null }), { level: 'high,critical' });
  assert.equal(v.formatDuration(3725), '1 h 2 min');
  assert.equal(v.formatDuration(null), '—');
});

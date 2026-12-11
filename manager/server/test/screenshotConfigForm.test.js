// The console's screenshot security form (frontend/src/lib/screenshotConfig.js)
// against the manager's validation (lib/screenshotSecurity.js): same
// shortcuts, applications and vocabularies; whatever the form saves is
// accepted and reloads to the same config; monitor policies never save
// enforcement keys; enforcement impact is spelled out before saving; the
// activity page's query is accepted by the API.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const {
  validateScreenshotConfig, normalizeScreenshotRule, parseScreenshotQuery,
  SS_SHORTCUTS, SS_APP_KEYS, SS_EVENT_TYPES, SS_DETECTION_SOURCES, SS_DECISIONS, SS_ENFORCEMENT_STATUSES, SS_FAILURE_REASONS,
} = require('../src/lib/screenshotSecurity');

const formModule = () => import(pathToFileURL(path.join(__dirname, '../../frontend/src/lib/screenshotConfig.js')).href);

test('the form uses exactly the manager\'s vocabularies', async () => {
  const f = await formModule();
  assert.deepEqual([...f.SS_SHORTCUTS].sort(), [...SS_SHORTCUTS].sort());
  assert.deepEqual([...f.SS_APP_KEYS].sort(), [...SS_APP_KEYS].sort());
  assert.deepEqual(Object.keys(f.SS_EVENT_LABELS).sort(), [...SS_EVENT_TYPES].sort());
  assert.deepEqual(Object.keys(f.SS_SOURCE_LABELS).sort(), [...SS_DETECTION_SOURCES].sort());
  assert.deepEqual(Object.keys(f.SS_DECISION_LABELS).sort(), [...SS_DECISIONS].sort());
  assert.deepEqual(Object.keys(f.SS_ENFORCEMENT_LABELS).sort(), [...SS_ENFORCEMENT_STATUSES].sort());
  assert.deepEqual(Object.keys(f.SS_FAILURE_LABELS).sort(), [...SS_FAILURE_REASONS].sort());
  for (const raw of ['APP:ShareX', `sha256:${'A'.repeat(64)}`, 'signer:Contoso Ltd', 'file:Tool.EXE', 'app:mspaint', 'file:C:\\x.exe', 'path:x', 'sha256:1']) {
    assert.equal(f.normalizeScreenshotRule(raw), normalizeScreenshotRule(raw), raw);
  }
});

test('defaults save as null for both types', async () => {
  const f = await formModule();
  for (const type of ['monitor_screenshots', 'block_screenshots']) {
    assert.deepEqual(f.buildScreenshotConfig(f.screenshotFormState(null), type), { config: null });
  }
});

test('an edited block form saves a config the API accepts and reloads to the same config', async () => {
  const f = await formModule();
  const state = {
    ...f.screenshotFormState(null),
    detectShortcuts: ['print_screen', 'win_shift_s', 'alt_print_screen'],
    blockShortcuts: ['win_shift_s'],
    allowedApplications: ['app:snipping_tool', 'signer:Contoso Ltd'],
    blockedApplications: ['APP:ShareX', `sha256:${'b'.repeat(64)}`],
    clipboardImageAction: 'clear',
    correlationWindowSeconds: '8',
    sensitiveScreenDetection: true,
    confidentialKeywords: ['Project Falcon'],
    alertMinConfidence: 'high',
    alertOnShortcut: true,
    monitorApplications: true,
    excludedUsers: ['CORP\\svc-backup'],
  };
  const built = f.buildScreenshotConfig(state, 'block_screenshots');
  assert.equal(built.error, undefined);
  const checked = validateScreenshotConfig(built.config, 'block_screenshots');
  assert.equal(checked.error, undefined);
  assert.deepEqual(checked.value, built.config);
  assert.deepEqual(f.buildScreenshotConfig(f.screenshotFormState(built.config), 'block_screenshots'), built);
  assert.equal(built.config.clipboard_image_action, 'clear');
  assert.deepEqual(built.config.blocked_applications, ['app:sharex', `sha256:${'b'.repeat(64)}`]);
});

test('a monitor policy never saves enforcement settings', async () => {
  const f = await formModule();
  const state = { ...f.screenshotFormState(null), blockShortcuts: ['print_screen'], clipboardImageAction: 'clear' };
  const built = f.buildScreenshotConfig(state, 'monitor_screenshots');
  assert.deepEqual(built, { config: null });
  assert.equal(validateScreenshotConfig(built.config, 'monitor_screenshots').error, undefined);
  assert.deepEqual(f.screenshotImpactWarnings(state, 'monitor_screenshots'), []);
});

test('conflicts and bad values are refused before saving', async () => {
  const f = await formModule();
  const base = f.screenshotFormState(null);
  assert.match(f.buildScreenshotConfig({ ...base, detectShortcuts: ['print_screen'], blockShortcuts: ['win_shift_s'] }, 'block_screenshots').error, /only be suppressed if it is detected/);
  assert.match(f.buildScreenshotConfig({ ...base, allowedApplications: ['app:sharex'], blockedApplications: ['app:sharex'] }, 'block_screenshots').error, /both allowed and blocked/);
  assert.match(f.buildScreenshotConfig({ ...base, blockedApplications: ['C:\\x.exe'] }, 'block_screenshots').error, /not a valid application rule/);
  assert.match(f.buildScreenshotConfig({ ...base, correlationWindowSeconds: '45' }, 'block_screenshots').error, /between 1 and 30/);
  assert.match(f.buildScreenshotConfig({ ...base, confidentialKeywords: ['x'.repeat(65)] }, 'block_screenshots').error, /1-64/);
});

test('enforcement impact is spelled out honestly before saving', async () => {
  const f = await formModule();
  const warnings = f.screenshotImpactWarnings({
    ...f.screenshotFormState(null), blockShortcuts: ['win_shift_s'], clipboardImageAction: 'clear', blockedApplications: ['app:sharex'],
  }, 'block_screenshots');
  assert.equal(warnings.length, 3);
  assert.match(warnings[0], /best effort and never reported as confirmed/);
  assert.match(warnings[1], /only when the agent saw it go/);
  assert.match(warnings[2], /not terminated/);
  assert.deepEqual(f.screenshotImpactWarnings(f.screenshotFormState(null), 'block_screenshots'), []);
});

test('the activity page query is accepted by the API', async () => {
  const f = await formModule();
  const q = f.screenshotQuery({ ...f.SS_EMPTY_FILTERS, user_name: ' alice ', event_type: 'screenshot_detected', decision: 'would_block', from: '2026-12-01', to: '2026-12-11' }, 2, 50);
  assert.equal(q.user_name, 'alice');
  assert.equal(q.endpoint_id, undefined);
  assert.ok(Date.parse(q.to) > Date.parse(q.from));
  const parsed = parseScreenshotQuery(Object.fromEntries(Object.entries(q).map(([k, v]) => [k, String(v)])));
  assert.equal(parsed.error, undefined);
  assert.equal(parsed.value.page, 2);
});

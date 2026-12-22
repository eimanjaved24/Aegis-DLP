// The console's webcam security form and page query
// (frontend/src/lib/webcamConfig.js) against the manager's validation
// (lib/webcamSecurity.js).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { validateWebcamConfig, parseWebcamQuery, EVENT_TYPES, STATUS_REASONS, CONFIG_DEFAULTS } = require('../src/lib/webcamSecurity');

const formModule = () => import(pathToFileURL(path.join(__dirname, '../../frontend/src/lib/webcamConfig.js')).href);

test('every event type and reason has a label, and no others', async () => {
  const f = await formModule();
  assert.deepEqual(Object.keys(f.WC_EVENT_LABELS).sort(), [...EVENT_TYPES].sort());
  assert.deepEqual(Object.keys(f.WC_REASON_LABELS).sort(), Object.values(STATUS_REASONS).flatMap((r) => r || []).sort());
});

test('the form shows the manager\'s defaults and saves them as null', async () => {
  const f = await formModule();
  const s = f.webcamFormState(null);
  for (const { key } of f.WC_NUMBER_FIELDS) assert.equal(Number(s[key]), CONFIG_DEFAULTS[key], key);
  assert.equal(s.raise_incidents, CONFIG_DEFAULTS.raise_incidents);
  assert.equal(s.incident_severity, CONFIG_DEFAULTS.incident_severity);
  assert.deepEqual(f.buildWebcamConfig(s), { config: null });
});

test('an edited form saves a config the API accepts and reloads to the same config', async () => {
  const f = await formModule();
  const { config } = f.buildWebcamConfig({ ...f.webcamFormState(null), camera_id: '1', capture_fps: '5', detection_interval_seconds: '3', throttle_seconds: '120',
    incident_window_minutes: '60', confidence_threshold: '0.55', monitored_users: 'CORP\\alice\n\n CORP\\alice ', excluded_users: 'bob', raise_incidents: false, incident_severity: 'info' });
  assert.deepEqual(validateWebcamConfig(config), { value: config });
  assert.deepEqual(config.monitored_users, ['CORP\\alice']);
  assert.deepEqual(f.buildWebcamConfig(f.webcamFormState(config)), { config });
});

test('the form refuses what the API refuses', async () => {
  const f = await formModule();
  for (const bad of [{ camera_id: '16' }, { capture_fps: '1' }, { capture_fps: '2.5' }, { throttle_seconds: '' }, { confidence_threshold: '0.96' }, { confidence_threshold: 'x' }]) {
    assert.ok(f.buildWebcamConfig({ ...f.webcamFormState(null), ...bad }).error, JSON.stringify(bad));
  }
});

test('the page\'s query is accepted by the API', async () => {
  const f = await formModule();
  const sort = { key: 'confidence', order: 'asc' };
  const q = f.webcamQuery({ ...f.WC_EMPTY_FILTERS, user_name: 'alice', event_type: 'phone_detected', from: '2026-12-01', to: '2026-12-02', min_confidence: '0.5' }, sort, 2, 50);
  const { value, error } = parseWebcamQuery(q);
  assert.equal(error, undefined);
  assert.deepEqual([value.userName, value.minConfidence, value.sort, value.order, value.page], ['alice', 0.5, 'confidence', 'asc', 2]);
  assert.equal(Date.parse(value.to) - Date.parse(value.from), 2 * 86400000 - 1);
  assert.ok(parseWebcamQuery(f.webcamQuery(f.WC_EMPTY_FILTERS, sort, 1, 50)).value);
});

test('blackout mode (0071): the form saves mode and duration the API accepts, and log only saves no mode', async () => {
  const f = await formModule();
  const { config } = f.buildWebcamConfig({ ...f.webcamFormState(null), mode: 'blackout', blackout_seconds: '45' });
  assert.deepEqual(config, { mode: 'blackout', blackout_seconds: 45 });
  assert.deepEqual(validateWebcamConfig(config), { value: config });
  assert.deepEqual(f.buildWebcamConfig(f.webcamFormState(config)), { config });
  assert.equal(f.webcamFormState({ mode: 'log_only' }).mode, 'log_only');
  assert.ok(f.buildWebcamConfig({ ...f.webcamFormState(null), mode: 'blackout', blackout_seconds: '4' }).error);
  assert.deepEqual(Object.keys(f.WC_MODE_LABELS).sort(), ['blackout', 'log_only']);
});

// The console's browser upload security form (frontend/src/lib/
// browserUploadConfig.js) against the manager's validation
// (lib/browserUploadSecurity.js): same categories, detectors and defaults;
// whatever the form saves is accepted and reloads into a form that saves the
// same config; conflicts are refused in the form before they reach the API;
// and the form always says Phase 1 does not block uploads.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { validateBrowserUploadConfig, BU_FILE_CATEGORIES, BU_ACTIONS, BU_DEFAULTS } = require('../src/lib/browserUploadSecurity');
const { BUILT_IN_DETECTORS } = require('../src/lib/piiDetectionTypes');

const formModule = () => import(pathToFileURL(path.join(__dirname, '../../frontend/src/lib/browserUploadConfig.js')).href);

test('the form lists exactly the manager\'s categories, detectors, actions and defaults', async () => {
  const form = await formModule();
  assert.deepEqual([...form.BU_FILE_CATEGORIES].sort(), [...BU_FILE_CATEGORIES].sort());
  assert.deepEqual(form.BU_PII_DETECTORS.map((d) => d.value), [...BUILT_IN_DETECTORS]);
  assert.deepEqual(form.BU_ACTION_OPTIONS.map((a) => a.value), BU_ACTIONS);
  assert.equal(form.BU_DEFAULTS.action, BU_DEFAULTS.action);
  assert.equal(form.BU_DEFAULTS.incompleteScanAction, BU_DEFAULTS.incomplete_scan_action);
  assert.equal(form.BU_DEFAULTS.unknownDestinationAction, BU_DEFAULTS.unknown_destination_action);
  assert.equal(form.BU_DEFAULTS.alertMinRisk, BU_DEFAULTS.alert_min_risk);
});

test('defaults save as null; an edited form saves a config the API accepts and reloads to the same config', async () => {
  const form = await formModule();
  assert.deepEqual(form.buildBrowserUploadConfig(form.browserUploadFormState(null)), { config: null });
  const state = {
    ...form.browserUploadFormState(null),
    action: 'block',
    monitoredExtensions: [form.normalizeExtension('.PDF'), form.normalizeExtension('*.xlsx')],
    piiDetectors: ['email', 'national_id'],
    piiMinFindings: '3',
    piiMinConfidence: '0.5',
    blockedFileCategories: ['executable', 'archive'],
    allowedFileCategories: ['image'],
    blockedDestinations: [form.normalizeDestination('*.WeTransfer.com')],
    allowedDestinations: [form.normalizeDestination('corp.sharepoint.com')],
    incompleteScanAction: 'block',
    unknownDestinationAction: 'warn',
    minClassification: 'restricted',
    alertMinRisk: '40',
  };
  const built = form.buildBrowserUploadConfig(state);
  assert.equal(built.error, undefined);
  const api = validateBrowserUploadConfig(built.config);
  assert.equal(api.error, undefined);
  assert.deepEqual(api.value, built.config);
  const reloaded = form.buildBrowserUploadConfig(form.browserUploadFormState(api.value));
  assert.deepEqual(reloaded.config, built.config);
  assert.deepEqual(built.config.blocked_destinations, ['wetransfer.com']);
  assert.deepEqual(built.config.pii_detectors, ['national_id', 'email']);

  const all = form.buildBrowserUploadConfig({ ...form.browserUploadFormState(null), scope: 'all_files', monitoredExtensions: ['pdf'] });
  assert.deepEqual(all.config, { scope: 'all_files' }); // the extension list is dropped, not sent as a conflict
  assert.equal(validateBrowserUploadConfig(all.config).error, undefined);
});

test('conflicts are caught in the form with the same meaning as the API', async () => {
  const form = await formModule();
  const base = form.browserUploadFormState(null);
  const cases = [
    { ...base, blockedFileCategories: ['archive'], allowedFileCategories: ['archive'] },
    { ...base, blockedDestinations: ['dropbox.com'], allowedDestinations: ['dl.dropbox.com'] },
    { ...base, blockedDestinations: ['dropbox.com'], allowedDestinations: ['dropbox.com'] },
    { ...base, piiDetectors: [] },
  ];
  for (const s of cases) {
    assert.ok(form.buildBrowserUploadConfig(s).error, JSON.stringify(s));
    const raw = {
      blocked_file_categories: s.blockedFileCategories, allowed_file_categories: s.allowedFileCategories,
      blocked_destinations: s.blockedDestinations, allowed_destinations: s.allowedDestinations,
      ...(s.piiDetectors.length === 0 ? { pii_detectors: [] } : {}),
    };
    assert.ok(validateBrowserUploadConfig(raw).error, JSON.stringify(raw));
  }
  assert.equal(form.normalizeDestination('https://x.com/a'), null);
  assert.match(form.buildBrowserUploadConfig({ ...base, alertMinRisk: '101' }).error, /between 0 and 100/);
  assert.match(form.buildBrowserUploadConfig({ ...base, piiMinFindings: '0' }).error, /at least 1/);
});

test('block settings always carry the Phase 1 notice; nothing in the form promises blocking', async () => {
  const form = await formModule();
  const base = form.browserUploadFormState(null);
  assert.ok(!form.browserUploadNotices(base).includes(form.BU_BLOCKING_NOTICE));
  for (const patch of [{ action: 'block' }, { incompleteScanAction: 'block' }, { unknownDestinationAction: 'block' }]) {
    assert.ok(form.browserUploadNotices({ ...base, ...patch }).includes(form.BU_BLOCKING_NOTICE), JSON.stringify(patch));
  }
  assert.match(form.BU_BLOCKING_NOTICE, /does not block uploads/);
  assert.match(form.BU_ACTION_OPTIONS.find((a) => a.value === 'block').label, /recorded only/);
});

test('Phase 2 enforcement settings round-trip; the notices describe what is really enforced', async () => {
  const form = await formModule();
  const state = { ...form.browserUploadFormState(null), action: 'block', enforcement: 'extension', fallbackMode: 'fail_closed',
    decisionTimeoutSec: '5', warnMode: 'notify', maxFileSizeMb: '100' };
  const built = form.buildBrowserUploadConfig(state);
  assert.deepEqual(built.config, { action: 'block', enforcement: 'extension', fallback_mode: 'fail_closed', decision_timeout_ms: 5000, warn_mode: 'notify', max_file_size_mb: 100 });
  assert.deepEqual(validateBrowserUploadConfig(built.config).value, built.config);
  assert.deepEqual(form.buildBrowserUploadConfig(form.browserUploadFormState(built.config)).config, built.config);
  const notices = form.browserUploadNotices(state);
  assert.ok(notices.includes(form.BU_ENFORCEMENT_NOTICE));
  assert.ok(notices.includes(form.BU_FAIL_CLOSED_NOTICE));
  assert.ok(!notices.includes(form.BU_BLOCKING_NOTICE)); // "does not block" would be false here
  assert.match(form.BU_ENFORCEMENT_NOTICE, /does not cover/);
  assert.match(form.buildBrowserUploadConfig({ ...state, decisionTimeoutSec: '0.5' }).error, /between 1 and 60 seconds/);
  assert.match(form.buildBrowserUploadConfig({ ...state, maxFileSizeMb: '0' }).error, /maximum file size/);
  assert.equal(form.buildBrowserUploadConfig({ ...state, maxFileSizeMb: '' }).config.max_file_size_mb, undefined);
});

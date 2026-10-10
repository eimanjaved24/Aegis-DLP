// The console's print security form (frontend/src/lib/printConfig.js)
// against the manager's validation (lib/printSecurity.js): whatever the form
// saves is accepted unchanged by the API and loads back into the same form
// state; both sides list the same detectors and destinations; broad
// blocking settings are flagged for confirmation.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { validatePrintConfig, APP_RULES_UNSUPPORTED, PRINT_DETECTORS, PRINT_CATEGORIES, PRINT_DESTINATIONS } = require('../src/lib/printSecurity');

const formModule = () => import(pathToFileURL(path.join(__dirname, '../../frontend/src/lib/printConfig.js')).href);

test('the form lists exactly the manager\'s detectors, categories and destinations', async () => {
  const form = await formModule();
  assert.deepEqual([...form.ALL_PRINT_DETECTORS].sort(), [...PRINT_DETECTORS].sort());
  assert.deepEqual(form.PRINT_DETECTOR_GROUPS.map((g) => g.category).sort(), [...PRINT_CATEGORIES].sort());
  assert.deepEqual(form.PRINT_DESTINATIONS.map((d) => d.value).sort(), [...PRINT_DESTINATIONS].sort());
});

test('defaults save as null for both print types, and inspection follows the type', async () => {
  const form = await formModule();
  const state = form.printFormState(null);
  assert.deepEqual(form.buildPrintConfig(state, false), { config: null });
  assert.deepEqual(form.buildPrintConfig(state, true), { config: null });
  assert.equal(form.effectiveInspect(state, false), false);
  assert.equal(form.effectiveInspect(state, true), true);
  // Explicitly turning inspection off on a blocking policy is stored.
  assert.deepEqual(form.buildPrintConfig({ ...state, inspectContent: false }, true), { config: { inspect_content: false } });
  assert.deepEqual(form.buildPrintConfig({ ...state, inspectContent: true }, false), { config: { inspect_content: true } });
});

test('an edited form saves a config the API accepts unchanged, and reloads to the same state', async () => {
  const form = await formModule();
  const state = {
    ...form.printFormState(null),
    inspectContent: true,
    detectors: ['card_number', 'iban', 'private_key'],
    minConfidence: '0.7',
    blockMinRisk: '60',
    alertMinRisk: '30',
    unclassifiedAction: 'block',
    blockedPrinters: [form.normalizePrinterPattern('  \\\\printsrv\\*  ')],
    allowedUsers: [form.normalizeUserPattern('CORP\\alice')],
    blockedDestinations: ['pdf_virtual', 'file'],
    holdJobs: false,
    maxInspectMb: '20',
  };
  const { config, error } = form.buildPrintConfig(state, false);
  assert.equal(error, undefined);
  const validated = validatePrintConfig(config);
  assert.equal(validated.error, undefined);
  assert.deepEqual(validated.value, config);
  assert.deepEqual(config.blocked_printers, ['\\\\printsrv\\*']);

  const reloaded = form.printFormState(validated.value);
  assert.deepEqual(form.buildPrintConfig(reloaded, false), { config });
});

test('invalid form values are refused before saving', async () => {
  const form = await formModule();
  const base = form.printFormState(null);
  assert.match(form.buildPrintConfig({ ...base, inspectContent: true, detectors: [] }, false).error, /at least one print detector/);
  assert.match(form.buildPrintConfig({ ...base, minConfidence: '2' }, false).error, /between 0 and 1/);
  assert.match(form.buildPrintConfig({ ...base, blockMinRisk: '20', alertMinRisk: '40' }, false).error, /must not be above/);
  assert.match(form.buildPrintConfig({ ...base, blockedUsers: ['bad;user'] }, false).error, /not a valid entry/);
});

test('broad blocking settings are flagged for confirmation', async () => {
  const form = await formModule();
  const base = form.printFormState(null);
  assert.deepEqual(form.broadBlockingWarnings(base), []);
  assert.equal(form.broadBlockingWarnings({ ...base, defaultAction: 'block' }).length, 1);
  assert.equal(form.broadBlockingWarnings({ ...base, unclassifiedAction: 'block' }).length, 1);
  assert.equal(form.broadBlockingWarnings({ ...base, blockedPrinters: ['*'] }).length, 1);
  assert.match(form.broadBlockingWarnings({ ...base, blockedDestinations: ['network', 'pdf_virtual'] })[0], /network/);
  assert.deepEqual(form.broadBlockingWarnings({ ...base, blockedDestinations: ['pdf_virtual'] }), []);
});

test('application rules: never offered or saved, stored ones are shown as not enforced', async () => {
  const form = await formModule();
  assert.equal(form.APP_RULES_UNSUPPORTED, APP_RULES_UNSUPPORTED);
  assert.equal(form.NORMALIZERS.blockedApps, undefined);
  // A config written before the API refused app rules (or directly to the table).
  const state = form.printFormState({ blocked_apps: ['winword.exe'], allowed_apps: ['notepad.exe'], blocked_destinations: ['file'] });
  assert.deepEqual(state.unenforcedAppRules, ['winword.exe', 'notepad.exe']);
  const { config } = form.buildPrintConfig(state, true);
  assert.deepEqual(config, { blocked_destinations: ['file'] });
  assert.deepEqual(validatePrintConfig(config).value, config);
  assert.match(validatePrintConfig({ blocked_apps: ['winword.exe'] }).error, /not supported/);
  assert.deepEqual(form.printFormState(null).unenforcedAppRules, []);
});

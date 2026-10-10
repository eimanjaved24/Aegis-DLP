// The console's clipboard security form (frontend/src/lib/clipboardConfig.js)
// against the manager's validation (lib/clipboardSecurity.js): whatever the
// form saves is accepted by the API, loads back into the same form state,
// and both sides list the same detectors and categories.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { validateClipboardConfig, CLIPBOARD_DETECTORS, CLIPBOARD_CATEGORIES } = require('../src/lib/clipboardSecurity');

const formModule = () => import(pathToFileURL(path.join(__dirname, '../../frontend/src/lib/clipboardConfig.js')).href);

test('the form lists exactly the manager\'s detectors and categories', async () => {
  const form = await formModule();
  assert.deepEqual([...form.ALL_CLIPBOARD_DETECTORS].sort(), [...CLIPBOARD_DETECTORS].sort());
  assert.deepEqual(form.CLIPBOARD_DETECTOR_GROUPS.map((g) => g.category).sort(), [...CLIPBOARD_CATEGORIES].sort());
});

test('defaults save as null (nothing stored) and load back as defaults', async () => {
  const form = await formModule();
  const state = form.clipboardFormState(null);
  assert.deepEqual(form.buildClipboardConfig(state), { config: null });
  assert.equal(state.detectors.length, CLIPBOARD_DETECTORS.length);
  assert.equal(state.pasteEnforcement, 'keyboard_and_clipboard');
});

test('an edited form saves a config the API accepts unchanged, and reloads to the same state', async () => {
  const form = await formModule();
  const state = {
    ...form.clipboardFormState(null),
    detectors: form.ALL_CLIPBOARD_DETECTORS.filter((d) => d !== 'email'),
    minConfidence: '0.7',
    minRisk: '25',
    handling: { ...form.DEFAULT_HANDLING, identity: 'block', urls: 'ignore' },
    pasteBlockMode: 'listed_apps_only',
    blockedApps: ['slack.exe', 'chrome.exe'],
    allowedApps: ['code.exe'],
    includeFileNames: true,
    pasteEnforcement: 'keyboard',
  };
  const { config, error } = form.buildClipboardConfig(state);
  assert.equal(error, undefined);
  const validated = validateClipboardConfig(config);
  assert.equal(validated.error, undefined);
  assert.deepEqual(validated.value, config);

  const reloaded = form.clipboardFormState(validated.value);
  assert.deepEqual(reloaded, { ...state, blockedApps: ['chrome.exe', 'slack.exe'] });
});

test('the form refuses what the API would refuse', async () => {
  const form = await formModule();
  const base = form.clipboardFormState(null);
  assert.match(form.buildClipboardConfig({ ...base, minConfidence: '2' }).error, /between 0 and 1/);
  assert.match(form.buildClipboardConfig({ ...base, minRisk: '10.5' }).error, /whole number/);
  assert.match(form.buildClipboardConfig({ ...base, blockedApps: ['Slack - #general'] }).error, /not an executable name/);
  assert.match(form.buildClipboardConfig({ ...base, detectors: [] }).error, /at least one clipboard detector/);
  const allIgnored = Object.fromEntries(CLIPBOARD_CATEGORIES.map((c) => [c, 'ignore']));
  assert.match(form.buildClipboardConfig({ ...base, handling: allIgnored }).error, /at least one clipboard detector/);
  assert.equal(form.normalizeAppName('C:\\Tools\\PuTTY.EXE'), 'putty.exe');
});

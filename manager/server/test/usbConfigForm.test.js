// The console's USB device security form (frontend/src/lib/usbConfig.js)
// against the manager's validation (lib/usbSecurity.js): the same classes and
// protected classes; whatever the form saves is accepted by the API, a typed
// serial comes back as its hash and reloads into a form that saves the same
// config; device-disabling settings are flagged for confirmation.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { validateUsbConfig, USB_CLASSES, USB_PROTECTED_CLASSES, USB_BLOCKABLE_CLASSES } = require('../src/lib/usbSecurity');

const formModule = () => import(pathToFileURL(path.join(__dirname, '../../frontend/src/lib/usbConfig.js')).href);

test('the form lists exactly the manager\'s classes and protected classes', async () => {
  const form = await formModule();
  assert.deepEqual([...form.USB_CLASSES].sort(), [...USB_CLASSES].sort());
  assert.deepEqual([...form.USB_PROTECTED_CLASSES].sort(), [...USB_PROTECTED_CLASSES].sort());
  assert.deepEqual([...form.USB_BLOCKABLE_CLASSES].sort(), [...USB_BLOCKABLE_CLASSES].sort());
});

test('defaults save as null; an edited form saves a config the API accepts, and reloads to the same config', async () => {
  const form = await formModule();
  assert.deepEqual(form.buildUsbConfig(form.usbFormState(null)), { config: null });
  const state = {
    ...form.usbFormState(null),
    blockedDevices: [form.normalizeUsbRule(' ABCD ')],
    allowedDevices: [form.normalizeUsbRule('0781:5581:serial=4C530001230101117493'), form.normalizeUsbRule('dev-0123456789ABCDEF01234567')],
    blockedClasses: ['mass_storage', 'communication'],
    unknownDeviceAction: 'block',
    applyToConnected: false,
  };
  const { config, error } = form.buildUsbConfig(state);
  assert.equal(error, undefined);
  const saved = validateUsbConfig(config);
  assert.equal(saved.error, undefined);
  assert.deepEqual(saved.value.allowed_devices, ['0781:5581:sn-52f7ed7350e4b281fc40219e3c900003', 'dev-0123456789abcdef01234567']);
  assert.deepEqual(saved.value.blocked_devices, ['abcd']);
  // Reloaded from what was stored: the hash, never the serial.
  const reloaded = form.usbFormState(saved.value);
  assert.deepEqual(form.buildUsbConfig(reloaded), { config: saved.value });
  assert.deepEqual(validateUsbConfig(saved.value).value, saved.value);
});

test('invalid or unsafe form values are refused before saving', async () => {
  const form = await formModule();
  const base = form.usbFormState(null);
  assert.equal(form.normalizeUsbRule('SanDisk Ultra'), null);
  assert.equal(form.normalizeUsbRule('0781:*'), null);
  assert.match(form.buildUsbConfig({ ...base, blockedDevices: ['bad rule'] }).error, /not a valid device rule/);
  assert.match(form.buildUsbConfig({ ...base, blockedDevices: ['0781'], allowedDevices: ['0781'] }).error, /both/);
  assert.match(form.buildUsbConfig({ ...base, blockedClasses: ['hid'] }).error, /cannot be blocked/);
});

test('settings that disable devices are flagged for confirmation', async () => {
  const form = await formModule();
  const base = form.usbFormState(null);
  assert.deepEqual(form.usbBlockingWarnings(base), []);
  assert.match(form.usbBlockingWarnings({ ...base, blockedClasses: ['mass_storage'] }).join('\n'), /every USB storage device/);
  assert.match(form.usbBlockingWarnings({ ...base, blockedClasses: ['communication'] }).join('\n'), /phones/);
  assert.match(form.usbBlockingWarnings({ ...base, unknownDeviceAction: 'block' }).join('\n'), /without a vendor/);
  assert.match(form.usbBlockingWarnings({ ...base, blockedDevices: ['0781'] }).join('\n'), /every product of vendor/);
  assert.match(form.usbBlockingWarnings({ ...base, blockedDevices: ['0781:5581'] }).join('\n'), /already connected is disabled immediately/);
});

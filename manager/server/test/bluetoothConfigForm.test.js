// The console's Bluetooth security form (frontend/src/lib/bluetoothConfig.js)
// against the manager's validation (lib/bluetoothSecurity.js): same
// categories and protected categories; whatever the form saves is accepted;
// a typed address comes back as its device key and reloads into a form that
// saves the same config; conflicts are refused and remediation impact is
// spelled out (post-pairing) before saving.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { validateBluetoothConfig, BT_CATEGORIES, BT_PROTECTED_CATEGORIES, BT_BLOCKABLE_CATEGORIES } = require('../src/lib/bluetoothSecurity');

const formModule = () => import(pathToFileURL(path.join(__dirname, '../../frontend/src/lib/bluetoothConfig.js')).href);

test('the form lists exactly the manager\'s categories and protected categories', async () => {
  const form = await formModule();
  assert.deepEqual([...form.BT_CATEGORIES].sort(), [...BT_CATEGORIES].sort());
  assert.deepEqual([...form.BT_PROTECTED_CATEGORIES].sort(), [...BT_PROTECTED_CATEGORIES].sort());
  assert.deepEqual([...form.BT_BLOCKABLE_CATEGORIES].sort(), [...BT_BLOCKABLE_CATEGORIES].sort());
});

test('defaults save as null; an edited form saves a config the API accepts and reloads to the same config', async () => {
  const form = await formModule();
  assert.deepEqual(form.buildBluetoothConfig(form.bluetoothFormState(null), 'block_bluetooth_devices'), { config: null });
  const state = {
    ...form.bluetoothFormState(null),
    blockedDevices: [form.normalizeBluetoothRule('address=a0-b1-c2-d3-e4-f5'), form.normalizeBluetoothRule('VENDOR:SIG:004C')],
    allowedCategories: ['audio'],
    blockedCategories: ['file_transfer', 'network'],
    requireApproval: true,
    unapprovedDeviceAction: 'block',
    remediation: 'remove_pairing',
    alertMinRisk: '40',
    applyToPaired: false,
  };
  assert.deepEqual(state.blockedDevices, ['address=A0:B1:C2:D3:E4:F5', 'vendor:sig:004c']);
  const { config, error } = form.buildBluetoothConfig(state, 'block_bluetooth_devices');
  assert.equal(error, undefined);
  const saved = validateBluetoothConfig(config, 'block_bluetooth_devices');
  assert.equal(saved.error, undefined);
  assert.deepEqual(saved.value.blocked_devices, ['bt-5a7743b953ea01053df74e99', 'vendor:sig:004c']);
  const reloaded = form.bluetoothFormState(saved.value);
  assert.deepEqual(form.buildBluetoothConfig(reloaded, 'block_bluetooth_devices'), { config: saved.value });
  // A monitoring policy never saves a remediation.
  assert.equal(form.buildBluetoothConfig(state, 'monitor_bluetooth_devices').config.remediation, undefined);
  assert.equal(validateBluetoothConfig(form.buildBluetoothConfig(state, 'monitor_bluetooth_devices').config, 'monitor_bluetooth_devices').error, undefined);
});

test('invalid and conflicting values are refused before saving', async () => {
  const form = await formModule();
  const base = form.bluetoothFormState(null);
  assert.equal(form.normalizeBluetoothRule('A0:B1:C2:D3:E4:F5'), null);   // must be address=…
  assert.equal(form.normalizeBluetoothRule('address=00:00:00:00:00:00'), null);
  assert.equal(form.normalizeBluetoothRule('vendor:apple'), null);
  assert.match(form.buildBluetoothConfig({ ...base, blockedDevices: ['bad'] }).error, /not a valid device rule/);
  assert.match(form.buildBluetoothConfig({ ...base, blockedDevices: ['vendor:sig:004c'], allowedDevices: ['vendor:sig:004c'] }).error, /both/);
  assert.match(form.buildBluetoothConfig({ ...base, blockedCategories: ['audio'], allowedCategories: ['audio'] }).error, /both allowed and blocked/);
  assert.match(form.buildBluetoothConfig({ ...base, blockedCategories: ['keyboard'] }).error, /cannot be blocked/);
  assert.match(form.buildBluetoothConfig({ ...base, alertMinRisk: '150' }).error, /between 0 and 100/);
});

test('remediation impact is spelled out, and always says it happens after pairing', async () => {
  const form = await formModule();
  const base = form.bluetoothFormState(null);
  // 0072: by default a block policy remediates spoofed input devices, and says so
  const def = form.bluetoothImpactWarnings(base, 'block_bluetooth_devices').join('\n');
  assert.match(def, /treated as spoofed and remediated/);
  assert.match(def, /genuine keyboards, mice and other input devices are never remediated/);
  assert.deepEqual(form.bluetoothImpactWarnings({ ...base, spoofedDeviceAction: 'alert' }, 'block_bluetooth_devices'), []);
  assert.deepEqual(form.bluetoothImpactWarnings({ ...base, blockedCategories: ['phone'] }, 'monitor_bluetooth_devices'), []);
  const w = form.bluetoothImpactWarnings({ ...base, blockedCategories: ['file_transfer'], remediation: 'remove_pairing' }, 'block_bluetooth_devices').join('\n');
  assert.match(w, /file transfer device is remediated: their pairing is removed/);
  assert.match(w, /after pairing/);
  assert.match(w, /never remediated/);
  assert.match(form.bluetoothImpactWarnings({ ...base, requireApproval: true, unapprovedDeviceAction: 'block' }, 'block_bluetooth_devices').join('\n'),
    /nothing is approved yet/);
});

test('spoofed_device_action (0072): the form saves only a non-default value the API accepts', async () => {
  const form = await formModule();
  const base = form.bluetoothFormState(null);
  assert.equal(base.spoofedDeviceAction, 'block');
  assert.deepEqual(form.buildBluetoothConfig(base, 'block_bluetooth_devices'), { config: null });
  const { config } = form.buildBluetoothConfig({ ...base, spoofedDeviceAction: 'alert' }, 'monitor_bluetooth_devices');
  assert.deepEqual(config, { spoofed_device_action: 'alert' });
  assert.deepEqual(validateBluetoothConfig(config, 'monitor_bluetooth_devices'), { value: config });
  assert.deepEqual(form.bluetoothFormState(config).spoofedDeviceAction, 'alert');
  assert.ok(validateBluetoothConfig({ spoofed_device_action: 'allow' }).error);
  assert.deepEqual(validateBluetoothConfig({ spoofed_device_action: 'block' }), { value: null });
});

// The console's email DLP form (frontend/src/lib/emailDlpConfig.js) against
// the manager's validation (lib/emailDlp.js).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { validateEmailDlpConfig, CONFIG_DEFAULTS, DETECTION_TYPES, DECISIONS } = require('../src/lib/emailDlp');

const formModule = () => import(pathToFileURL(path.join(__dirname, '../../frontend/src/lib/emailDlpConfig.js')).href);

test('labels cover exactly the manager\'s detection types and decisions', async () => {
  const f = await formModule();
  assert.deepEqual(Object.keys(f.ED_DETECTION_LABELS).sort(), [...DETECTION_TYPES].sort());
  assert.deepEqual(Object.keys(f.ED_DECISION_LABELS).sort(), [...DECISIONS].sort());
  assert.deepEqual(f.ED_DEFAULT_TYPES, CONFIG_DEFAULTS.detection_types);
});

test('the defaults save as null, and every saved config passes the manager', async () => {
  const f = await formModule();
  assert.deepEqual(f.buildEmailDlpConfig(f.emailDlpFormState(null)), { config: null });
  const s = { ...f.emailDlpFormState(null), action: 'alert', internal_domains: 'Corp.Example\n@corp.example', trusted_domains: 'partner.example, bank.test',
    learn_trusted_after: '0', notify_sender: false, detection_types: ['iban', 'phone'], min_confidence: '0.9', incident_severity: 'warning' };
  const { config } = f.buildEmailDlpConfig(s);
  assert.deepEqual(config, { action: 'alert', internal_domains: ['corp.example'], trusted_domains: ['partner.example', 'bank.test'],
    learn_trusted_after: 0, notify_sender: false, detection_types: ['iban', 'phone'], min_confidence: 0.9, incident_severity: 'warning' });
  assert.deepEqual(validateEmailDlpConfig(config).value, config);
  // and it reads back into the same form
  assert.deepEqual(f.buildEmailDlpConfig(f.emailDlpFormState(config)).config, config);
});

test('the form refuses what the manager would', async () => {
  const f = await formModule();
  const base = f.emailDlpFormState(null);
  assert.match(f.buildEmailDlpConfig({ ...base, trusted_domains: 'not a domain!' }).error, /not a domain name/);
  assert.match(f.buildEmailDlpConfig({ ...base, detection_types: [] }).error, /at least one/);
  assert.match(f.buildEmailDlpConfig({ ...base, learn_trusted_after: '101' }).error, /0 to 100/);
  assert.match(f.buildEmailDlpConfig({ ...base, min_confidence: '2' }).error, /0 to 1/);
});

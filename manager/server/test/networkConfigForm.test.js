// The console's network monitoring form (frontend/src/lib/networkConfig.js)
// against the manager's validation (lib/networkMonitoring.js): same
// defaults; whatever the form saves is accepted; a saved config reloads into
// a form that saves the same config; conflicts are refused before saving.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { validateNetworkConfig, NETWORK_CONFIG_DEFAULTS, DEFAULT_SUSPICIOUS_PORTS, NET_RULES } = require('../src/lib/networkMonitoring');

const formModule = () => import(pathToFileURL(path.join(__dirname, '../../frontend/src/lib/networkConfig.js')).href);

test('the form uses the manager\'s defaults and rule ids', async () => {
  const form = await formModule();
  assert.deepEqual(form.NET_DEFAULT_SUSPICIOUS_PORTS, DEFAULT_SUSPICIOUS_PORTS);
  assert.equal(form.NET_DEFAULTS.pollIntervalSeconds, NETWORK_CONFIG_DEFAULTS.poll_interval_seconds);
  assert.equal(form.NET_DEFAULTS.alertMinRisk, NETWORK_CONFIG_DEFAULTS.alert_min_risk);
  assert.equal(form.NET_DEFAULTS.retentionDays, NETWORK_CONFIG_DEFAULTS.retention_days);
  assert.equal(form.NET_DEFAULTS.eventRateLimitPerMinute, NETWORK_CONFIG_DEFAULTS.event_rate_limit_per_minute);
  assert.deepEqual(Object.keys(form.NET_RULE_LABELS).sort(), [...NET_RULES].sort());
});

test('defaults save as null; an edited form saves a config the API accepts and reloads to the same config', async () => {
  const form = await formModule();
  assert.deepEqual(form.buildNetworkConfig(form.networkFormState(null)), { config: null });
  const state = {
    ...form.networkFormState(null),
    udp: false,
    processPaths: true,
    blockedIps: [form.checkIpOrCidr('203.0.113.0/24'), form.checkIpOrCidr('2001:db8::/32')],
    allowedIps: [form.checkIpOrCidr('10.0.0.0/8')],
    blockedDomains: [form.checkDomain('Evil.Example.')],
    sensitiveProcesses: [form.checkProcess('PowerShell.exe')],
    suspiciousPorts: '4444, 22 22',
    pollIntervalSeconds: '30',
    alertMinRisk: '40',
  };
  const { config, error } = form.buildNetworkConfig(state);
  assert.equal(error, undefined);
  const checked = validateNetworkConfig(config);
  assert.equal(checked.error, undefined);
  assert.deepEqual(checked.value, config); // already normalized: the API stores exactly what the form sent
  assert.deepEqual(form.buildNetworkConfig(form.networkFormState(checked.value)), { config });
});

test('conflicts and invalid entries are refused in the form', async () => {
  const form = await formModule();
  const base = form.networkFormState(null);
  assert.match(form.buildNetworkConfig({ ...base, tcp: false, udp: false }).error, /at least one protocol/);
  assert.match(form.buildNetworkConfig({ ...base, blockedIps: ['10.0.0.1'], allowedIps: ['10.0.0.1'] }).error, /both the blocked and the allowed/);
  assert.match(form.buildNetworkConfig({ ...base, suspiciousPorts: '70000' }).error, /not a port/);
  assert.match(form.buildNetworkConfig({ ...base, pollIntervalSeconds: '2' }).error, /between 5 and 300/);
  assert.equal(form.checkIpOrCidr('300.1.1.1'), null);
  assert.equal(form.checkIpOrCidr('fe80::1%3'), null);
  assert.equal(form.checkDomain('https://x.example/'), null);
  assert.equal(form.checkProcess('C:\\x.exe'), null);
  assert.ok(form.networkNotices({ ...base, processPaths: true }).some((n) => /process paths/.test(n)));
});

// Completion (0057): the traffic-volume settings use the manager's defaults and ranges.
test('traffic-volume settings round-trip through the form and the API', async () => {
  const form = await formModule();
  for (const [field, key] of [['flowReportIntervalSeconds', 'flow_report_interval_seconds'], ['flowMaxConnections', 'flow_max_connections'],
    ['largeUploadMb', 'large_upload_mb'], ['sensitiveUploadMb', 'sensitive_upload_mb'], ['largeDownloadMb', 'large_download_mb'],
    ['processUploadMbPerHour', 'process_upload_mb_per_hour'], ['repeatedHighVolumeCount', 'repeated_high_volume_count']]) {
    assert.equal(form.NET_DEFAULTS[field], NETWORK_CONFIG_DEFAULTS[key], key);
  }
  const state = { ...form.networkFormState(null), flowStatistics: false, largeUploadMb: '250', repeatedHighVolumeCount: '5' };
  const { config } = form.buildNetworkConfig(state);
  assert.deepEqual(config, { large_upload_mb: 250, repeated_high_volume_count: 5, flow_statistics: false });
  assert.deepEqual(validateNetworkConfig(config), { value: config });
  assert.deepEqual(form.buildNetworkConfig(form.networkFormState(config)), { config });
  assert.match(form.buildNetworkConfig({ ...state, flowMaxConnections: '8' }).error, /between 16 and 4096/);
  assert.ok(form.networkNotices({ ...state, flowStatistics: true }).some((n) => /no packet capture/.test(n)));
  assert.equal(form.formatBytes(1536 * 1024), '1.5 MiB');
});

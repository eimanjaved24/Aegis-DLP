// Network monitoring settings (policies.network_config, migrations 0043 / 0057):
// form state <-> stored config and the conflict summary. Defaults and limits
// must match the manager's lib/networkMonitoring.js
// (server/test/networkConfigForm.test.js). Monitoring and alerting only:
// there is no blocking setting.

export const NET_DEFAULTS = {
  pollIntervalSeconds: 15,
  maxNewConnectionsPerMinute: 120,
  failedAttemptsThreshold: 5,
  eventRateLimitPerMinute: 600,
  alertMinRisk: 50,
  retentionDays: 30,
  flowReportIntervalSeconds: 300,
  flowMaxConnections: 512,
  largeUploadMb: 100,
  sensitiveUploadMb: 10,
  largeDownloadMb: 1024,
  processUploadMbPerHour: 500,
  repeatedHighVolumeCount: 3,
};
export const NET_DEFAULT_SUSPICIOUS_PORTS = [23, 1337, 4444, 5555, 6667, 31337];

export const NET_RULE_LABELS = {
  'NET-BLOCKED-IP': 'Blocked IP / CIDR',
  'NET-BLOCKED-DOMAIN': 'Blocked domain',
  'NET-THREAT-INTEL': 'Threat-intelligence match',
  'NET-SUSPICIOUS-PORT': 'Suspicious port',
  'NET-SENSITIVE-PROCESS': 'Sensitive process to public address',
  'NET-HIGH-RATE': 'High rate of new connections',
  'NET-REPEATED-FAILURE': 'Repeated failed connections',
  'NET-LARGE-UPLOAD': 'Large upload on one connection',
  'NET-SENSITIVE-UPLOAD': 'Large upload by a sensitive process',
  'NET-PROCESS-VOLUME': 'High hourly upload volume by one process',
  'NET-REPEATED-HIGH-VOLUME': 'Repeated large uploads to one destination',
  'NET-LARGE-DOWNLOAD': 'Large download (informational)',
};

// Byte counts for display (binary units).
export function formatBytes(n) {
  if (n === null || n === undefined) return null;
  const v = Number(n);
  if (v >= 1024 ** 3) return `${(v / 1024 ** 3).toFixed(2)} GiB`;
  if (v >= 1024 ** 2) return `${(v / 1024 ** 2).toFixed(1)} MiB`;
  if (v >= 1024) return `${(v / 1024).toFixed(1)} KiB`;
  return `${v} B`;
}

const INTS = [
  ['pollIntervalSeconds', 'poll_interval_seconds', 5, 300, 'The poll interval'],
  ['maxNewConnectionsPerMinute', 'max_new_connections_per_minute', 10, 100000, 'The new-connection threshold'],
  ['failedAttemptsThreshold', 'failed_attempts_threshold', 2, 1000, 'The failed-attempt threshold'],
  ['eventRateLimitPerMinute', 'event_rate_limit_per_minute', 60, 100000, 'The event rate limit'],
  ['alertMinRisk', 'alert_min_risk', 0, 100, 'The alert risk threshold'],
  ['retentionDays', 'retention_days', 1, 365, 'Retention'],
  ['flowReportIntervalSeconds', 'flow_report_interval_seconds', 60, 3600, 'The flow report interval'],
  ['flowMaxConnections', 'flow_max_connections', 16, 4096, 'The measured-connection limit'],
  ['largeUploadMb', 'large_upload_mb', 1, 102400, 'The large-upload threshold'],
  ['sensitiveUploadMb', 'sensitive_upload_mb', 1, 102400, 'The sensitive-process upload threshold'],
  ['largeDownloadMb', 'large_download_mb', 1, 1048576, 'The large-download threshold'],
  ['processUploadMbPerHour', 'process_upload_mb_per_hour', 1, 1048576, 'The hourly per-process upload threshold'],
  ['repeatedHighVolumeCount', 'repeated_high_volume_count', 2, 100, 'The repeated large-upload count'],
];

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const DOMAIN_RE = /^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/;
const PROCESS_RE = /^[a-z0-9 ._()+-]{1,128}$/;

// A light syntax check; the manager normalizes (clears host bits, compresses
// IPv6) and is the authority. Returns the trimmed lowercase entry or null.
export function checkIpOrCidr(raw) {
  if (typeof raw !== 'string') return null;
  const v = raw.trim().toLowerCase();
  const m = /^([^/%\s]+)(?:\/(\d{1,3}))?$/.exec(v);
  if (!m) return null;
  const v4 = IPV4.test(m[1]);
  const v6 = !v4 && /^[0-9a-f:.]+$/.test(m[1]) && m[1].includes(':') && (m[1].match(/::/g) || []).length <= 1;
  if (!v4 && !v6) return null;
  if (m[2] !== undefined && Number(m[2]) > (v4 ? 32 : 128)) return null;
  return v;
}

export function checkDomain(raw) {
  if (typeof raw !== 'string') return null;
  const v = raw.trim().toLowerCase().replace(/\.$/, '');
  return v.length <= 253 && DOMAIN_RE.test(v) ? v : null;
}

export function checkProcess(raw) {
  if (typeof raw !== 'string') return null;
  const v = raw.trim().toLowerCase();
  return PROCESS_RE.test(v) ? v : null;
}

export function networkFormState(config) {
  const c = config || {};
  const protocols = c.protocols || ['tcp', 'udp'];
  const s = {
    tcp: protocols.includes('tcp'),
    udp: protocols.includes('udp'),
    includeLoopback: c.include_loopback ?? false,
    includeListeners: c.include_listeners ?? true,
    etwConnections: c.etw_connections ?? true,
    dnsMonitoring: c.dns_monitoring ?? true,
    processPaths: c.process_paths ?? false,
    threatIntel: c.threat_intel ?? true,
    flowStatistics: c.flow_statistics ?? true,
    blockedIps: c.blocked_ips || [],
    allowedIps: c.allowed_ips || [],
    blockedDomains: c.blocked_domains || [],
    allowedDomains: c.allowed_domains || [],
    suspiciousPorts: (c.suspicious_ports || NET_DEFAULT_SUSPICIOUS_PORTS).join(', '),
    sensitiveProcesses: c.sensitive_processes || [],
    excludedProcesses: c.excluded_processes || [],
  };
  for (const [field, key] of INTS) s[field] = String(c[key] ?? NET_DEFAULTS[field]);
  return s;
}

export function networkConflicts(state) {
  const out = [];
  if (!state.tcp && !state.udp) out.push('Select at least one protocol.');
  const ip = state.allowedIps.find((x) => state.blockedIps.includes(x));
  if (ip) out.push(`${ip} is in both the blocked and the allowed IPs.`);
  const d = state.allowedDomains.find((x) => state.blockedDomains.includes(x));
  if (d) out.push(`${d} is in both the blocked and the allowed domains.`);
  return out;
}

export function parsePorts(text) {
  const parts = String(text).split(/[\s,]+/).filter(Boolean);
  const ports = [];
  for (const p of parts) {
    const n = Number(p);
    if (!Number.isInteger(n) || n < 1 || n > 65535) return { error: `"${p}" is not a port (1-65535).` };
    if (!ports.includes(n)) ports.push(n);
  }
  if (ports.length > 100) return { error: 'At most 100 suspicious ports.' };
  return { ports: ports.sort((a, b) => a - b) };
}

// Form state -> { config } (null when everything is at its default) or { error }.
export function buildNetworkConfig(state) {
  const conflicts = networkConflicts(state);
  if (conflicts.length > 0) return { error: conflicts[0] };
  const config = {};
  for (const [field, key, min, max, label] of INTS) {
    const raw = String(state[field]).trim();
    const n = raw === '' ? NET_DEFAULTS[field] : Number(raw);
    if (!Number.isInteger(n) || n < min || n > max) return { error: `${label} must be a whole number between ${min} and ${max}.` };
    if (n !== NET_DEFAULTS[field]) config[key] = n;
  }
  if (!(state.tcp && state.udp)) config.protocols = ['tcp', 'udp'].filter((p) => state[p]);
  for (const [field, key, def] of [['includeLoopback', 'include_loopback', false], ['includeListeners', 'include_listeners', true],
    ['etwConnections', 'etw_connections', true], ['dnsMonitoring', 'dns_monitoring', true], ['processPaths', 'process_paths', false],
    ['threatIntel', 'threat_intel', true], ['flowStatistics', 'flow_statistics', true]]) {
    if (state[field] !== def) config[key] = state[field];
  }
  for (const [field, key, check, label, max] of [
    ['blockedIps', 'blocked_ips', checkIpOrCidr, 'IP address or CIDR', 500], ['allowedIps', 'allowed_ips', checkIpOrCidr, 'IP address or CIDR', 500],
    ['blockedDomains', 'blocked_domains', checkDomain, 'domain', 500], ['allowedDomains', 'allowed_domains', checkDomain, 'domain', 500],
    ['sensitiveProcesses', 'sensitive_processes', checkProcess, 'process name', 200], ['excludedProcesses', 'excluded_processes', checkProcess, 'process name', 200],
  ]) {
    if (state[field].length > max) return { error: `At most ${max} entries per list.` };
    const bad = state[field].find((v) => check(v) !== v);
    if (bad) return { error: `"${bad}" is not a valid ${label}.` };
    if (state[field].length > 0) config[key] = [...state[field]];
  }
  const ports = parsePorts(state.suspiciousPorts);
  if (ports.error) return { error: ports.error };
  if (ports.ports.join(',') !== NET_DEFAULT_SUSPICIOUS_PORTS.join(',')) config.suspicious_ports = ports.ports;
  return { config: Object.keys(config).length === 0 ? null : config };
}

// What the policy will collect -- shown live in the form.
export function networkNotices(state) {
  const n = [];
  if (state.etwConnections || state.dnsMonitoring) {
    n.push('Connection and DNS events from Windows event tracing need the agent service (LocalSystem); where tracing is unavailable the agent reports why and keeps polling the connection tables.');
  }
  if (state.processPaths) n.push('Full process paths will be stored (they can contain user names).');
  if (state.includeLoopback) n.push('Loopback (127.0.0.1 / ::1) traffic is included -- usually high volume and low value.');
  if (state.flowStatistics) {
    n.push('Traffic volume: TCP byte counts are read from Windows TCP statistics per connection (no packet capture, no contents). They need the agent service (LocalSystem); without it events say "access denied" instead of a number. UDP volume is not available.');
  }
  if (state.threatIntel) n.push('Threat-intelligence matching uses the URLhaus / PhishTank feeds the phishing policy downloads; with no phishing policy it reports "not loaded".');
  return n;
}

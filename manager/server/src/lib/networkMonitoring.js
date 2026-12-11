// Network monitoring, Phase 1 (migration 0043): network_config validation for
// the monitor_network policy, and validation / row mapping for the agent's
// network events and telemetry health reports.
//
// Metadata only: an event describes a connection (addresses, ports, state,
// process and its Windows account, port-inferred protocol, DNS-attributed name
// with its evidence, and -- schema 2, migration 0057 -- TCP byte / segment
// counters measured by Windows) or a DNS lookup. Payloads, URLs, HTTP / TLS
// contents and command lines are not accepted -- an unknown field is refused. Monitoring and alerting only: there is no
// "block" decision. Every event check mirrors a table constraint, so a forged
// or inconsistent event (a UDP "peer", risk factors that don't add up, an
// alert with no detection) is refused with a clear message.

const net = require('net');
const { domainToASCII } = require('url');

const NETWORK_POLICY_TYPE = 'monitor_network';
const NET_EVENT_TYPES = ['connection_observed', 'connection_state_changed', 'connection_closed', 'connection_flow', 'udp_endpoint_observed',
  'udp_endpoint_closed', 'dns_query'];
const NET_SOURCE_TYPES = ['connection_table', 'etw_kernel_network', 'etw_dns_client', 'tcp_estats'];
const CONNECTION_SOURCES = ['connection_table', 'etw_kernel_network'];
const NET_RULES = ['NET-BLOCKED-IP', 'NET-BLOCKED-DOMAIN', 'NET-THREAT-INTEL', 'NET-SUSPICIOUS-PORT', 'NET-SENSITIVE-PROCESS', 'NET-HIGH-RATE', 'NET-REPEATED-FAILURE',
  'NET-LARGE-UPLOAD', 'NET-SENSITIVE-UPLOAD', 'NET-PROCESS-VOLUME', 'NET-REPEATED-HIGH-VOLUME', 'NET-LARGE-DOWNLOAD'];
const APP_PROTOCOLS = ['http', 'https', 'dns', 'ssh', 'smtp', 'ftp', 'rdp', 'smb', 'quic', 'unknown'];
const FLOW_STATUSES = ['measured', 'not_collected', 'access_denied', 'unavailable', 'unsupported'];
const USER_STATUSES = ['resolved', 'access_denied', 'unknown', 'not_available'];
const NET_SCOPES = ['loopback', 'link_local', 'private', 'public', 'unspecified', 'multicast'];
const TCP_STATES = ['closed', 'listen', 'syn_sent', 'syn_received', 'established', 'fin_wait1', 'fin_wait2', 'close_wait', 'closing', 'last_ack',
  'time_wait', 'delete_tcb', 'unknown'];
const DIRECTIONS = ['outbound', 'inbound', 'listen', 'unknown'];
const PROCESS_STATUSES = ['resolved', 'exited', 'access_denied', 'system', 'not_reported', 'unknown'];
const BANDS = ['low', 'medium', 'high', 'critical'];
const SOURCE_HEALTH_STATUSES = ['healthy', 'running', 'starting', 'disabled', 'access_denied', 'unsupported', 'failed', 'stale', 'not_loaded'];

const DEFAULT_SUSPICIOUS_PORTS = [23, 1337, 4444, 5555, 6667, 31337];
const NETWORK_CONFIG_DEFAULTS = {
  poll_interval_seconds: 15,
  protocols: ['tcp', 'udp'],
  include_loopback: false,
  include_listeners: true,
  etw_connections: true,
  dns_monitoring: true,
  process_paths: false,
  threat_intel: true,
  max_new_connections_per_minute: 120,
  failed_attempts_threshold: 5,
  event_rate_limit_per_minute: 600,
  alert_min_risk: 50,
  retention_days: 30,
  flow_statistics: true,
  flow_report_interval_seconds: 300,
  flow_max_connections: 512,
  large_upload_mb: 100,
  sensitive_upload_mb: 10,
  large_download_mb: 1024,
  process_upload_mb_per_hour: 500,
  repeated_high_volume_count: 3,
};

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CONNECTION_KEY_RE = /^nc-[0-9a-f]{24}$/;
const DOMAIN_RE = /^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/;
const PROCESS_NAME_RE = /^[a-z0-9 ._()+-]{1,128}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f]/;
const MAX_LIST = 500;

const isNull = (v) => v === undefined || v === null;
const text = (v, max) => isNull(v) || (typeof v === 'string' && v.length <= max && !CONTROL_RE.test(v));
const ts = (v) => typeof v === 'string' && !Number.isNaN(Date.parse(v));
const port = (v) => Number.isInteger(v) && v >= 0 && v <= 65535;
const bandOf = (s) => (s >= 75 ? 'critical' : s >= 50 ? 'high' : s >= 25 ? 'medium' : 'low');

// "203.0.113.7", "203.0.113.0/24", "2001:db8::/32" -> canonical "a.b.c.d/n"
// (host bits cleared, /32 or /128 dropped). Null if invalid.
function normalizeCidr(raw) {
  if (typeof raw !== 'string') return null;
  const v = raw.trim().toLowerCase();
  // No IPv6 zone index ("%12"): it names an interface on one machine.
  const m = /^([^/%]+)(?:\/(\d{1,3}))?$/.exec(v);
  if (!m) return null;
  let ip = m[1];
  if (ip.startsWith('::ffff:') && net.isIPv4(ip.slice(7))) ip = ip.slice(7);
  const fam = net.isIP(ip);
  if (!fam) return null;
  const max = fam === 4 ? 32 : 128;
  const len = m[2] === undefined ? max : Number(m[2]);
  if (!Number.isInteger(len) || len < 0 || len > max) return null;
  const bytes = toBytes(ip, fam);
  for (let i = 0; i < bytes.length; i++) {
    const keep = Math.max(0, Math.min(8, len - i * 8));
    bytes[i] &= keep === 0 ? 0 : (0xff << (8 - keep)) & 0xff;
  }
  const out = fromBytes(bytes, fam);
  return len === max ? out : `${out}/${len}`;
}

function toBytes(ip, fam) {
  if (fam === 4) return ip.split('.').map(Number);
  const [head, tail] = ip.includes('::') ? ip.split('::') : [ip, null];
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const expand = (parts) => parts.flatMap((p) => (net.isIPv4(p) ? p.split('.').map(Number).reduce((a, b, i) => (i % 2 ? [...a.slice(0, -1), a[a.length - 1] * 256 + b] : [...a, b]), []).map((x) => x.toString(16)) : [p]));
  const hh = expand(h);
  const tt = expand(t);
  const groups = tail === null ? hh : [...hh, ...Array(8 - hh.length - tt.length).fill('0'), ...tt];
  return groups.flatMap((g) => { const n = parseInt(g, 16); return [n >> 8, n & 0xff]; });
}

function fromBytes(bytes, fam) {
  if (fam === 4) return bytes.join('.');
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
  // Compress the longest run of zero groups (RFC 5952).
  let best = -1;
  let bestLen = 0;
  for (let i = 0; i < 8;) {
    if (groups[i] !== '0') { i++; continue; }
    let j = i;
    while (j < 8 && groups[j] === '0') j++;
    if (j - i > bestLen && j - i > 1) { best = i; bestLen = j - i; }
    i = j;
  }
  if (best < 0) return groups.join(':');
  return `${groups.slice(0, best).join(':')}::${groups.slice(best + bestLen).join(':')}`;
}

// Lowercase, IDN -> punycode, trailing dot removed. Null if invalid.
function normalizeDomain(raw) {
  if (typeof raw !== 'string') return null;
  let v = raw.trim().toLowerCase().replace(/\.$/, '');
  if (!v || v.length > 253 || /[\s/:@]/.test(v)) return null;
  if (/[^\x00-\x7f]/.test(v)) { // eslint-disable-line no-control-regex
    v = domainToASCII(v);
    if (!v) return null;
  }
  return DOMAIN_RE.test(v) ? v : null;
}

function normalizeProcessName(raw) {
  if (typeof raw !== 'string') return null;
  const v = raw.trim().toLowerCase();
  return PROCESS_NAME_RE.test(v) ? v : null;
}

// Returns { error } or { value } (null / {} -> null: every setting at its default).
function validateNetworkConfig(raw) {
  if (raw === undefined || raw === null) return { value: null };
  if (typeof raw !== 'object' || Array.isArray(raw)) return { error: 'network_config must be an object' };
  const allowed = new Set(['poll_interval_seconds', 'protocols', 'include_loopback', 'include_listeners', 'etw_connections', 'dns_monitoring',
    'process_paths', 'blocked_ips', 'allowed_ips', 'blocked_domains', 'allowed_domains', 'suspicious_ports', 'sensitive_processes',
    'excluded_processes', 'threat_intel', 'max_new_connections_per_minute', 'failed_attempts_threshold', 'event_rate_limit_per_minute',
    'alert_min_risk', 'retention_days', 'flow_statistics', 'flow_report_interval_seconds', 'flow_max_connections', 'large_upload_mb',
    'sensitive_upload_mb', 'large_download_mb', 'process_upload_mb_per_hour', 'repeated_high_volume_count']);
  for (const key of Object.keys(raw)) {
    if (key === 'block' || key === 'firewall' || key === 'enforcement') {
      return { error: `network_config.${key}: network monitoring is alerting only -- it never blocks traffic or changes the firewall` };
    }
    if (!allowed.has(key)) return { error: `network_config.${key} is not a recognized setting` };
  }
  const value = {};
  const ints = [
    ['poll_interval_seconds', 5, 300], ['max_new_connections_per_minute', 10, 100000], ['failed_attempts_threshold', 2, 1000],
    ['event_rate_limit_per_minute', 60, 100000], ['alert_min_risk', 0, 100], ['retention_days', 1, 365],
    // Same ranges as the agent (NetworkSettings.From) and the table (0057).
    ['flow_report_interval_seconds', 60, 3600], ['flow_max_connections', 16, 4096], ['large_upload_mb', 1, 102400],
    ['sensitive_upload_mb', 1, 102400], ['large_download_mb', 1, 1048576], ['process_upload_mb_per_hour', 1, 1048576],
    ['repeated_high_volume_count', 2, 100],
  ];
  for (const [key, min, max] of ints) {
    const v = raw[key];
    if (isNull(v)) continue;
    if (!Number.isInteger(v) || v < min || v > max) return { error: `network_config.${key} must be an integer between ${min} and ${max}` };
    if (v !== NETWORK_CONFIG_DEFAULTS[key]) value[key] = v;
  }
  for (const key of ['include_loopback', 'include_listeners', 'etw_connections', 'dns_monitoring', 'process_paths', 'threat_intel', 'flow_statistics']) {
    const v = raw[key];
    if (isNull(v)) continue;
    if (typeof v !== 'boolean') return { error: `network_config.${key} must be a boolean` };
    if (v !== NETWORK_CONFIG_DEFAULTS[key]) value[key] = v;
  }
  if (!isNull(raw.protocols)) {
    const p = raw.protocols;
    if (!Array.isArray(p) || p.length === 0 || !p.every((x) => x === 'tcp' || x === 'udp')) {
      return { error: 'network_config.protocols must be a non-empty list of tcp / udp' };
    }
    const out = ['tcp', 'udp'].filter((x) => p.includes(x));
    if (out.length !== 2) value.protocols = out;
  }
  for (const key of ['blocked_ips', 'allowed_ips']) {
    const list = raw[key];
    if (isNull(list)) continue;
    if (!Array.isArray(list)) return { error: `network_config.${key} must be an array` };
    if (list.length > MAX_LIST) return { error: `network_config.${key} must have at most ${MAX_LIST} entries` };
    const out = [];
    for (const entry of list) {
      const c = normalizeCidr(entry);
      if (!c) return { error: `network_config.${key} contains an invalid IP address or CIDR: ${String(entry).slice(0, 60)}` };
      if (!out.includes(c)) out.push(c);
    }
    if (out.length > 0) value[key] = out;
  }
  for (const key of ['blocked_domains', 'allowed_domains']) {
    const list = raw[key];
    if (isNull(list)) continue;
    if (!Array.isArray(list)) return { error: `network_config.${key} must be an array` };
    if (list.length > MAX_LIST) return { error: `network_config.${key} must have at most ${MAX_LIST} entries` };
    const out = [];
    for (const entry of list) {
      const d = normalizeDomain(entry);
      if (!d) return { error: `network_config.${key} contains an invalid host name: ${String(entry).slice(0, 60)} (a name such as example.com; no URL, path or port)` };
      if (!out.includes(d)) out.push(d);
    }
    if (out.length > 0) value[key] = out;
  }
  const bothIp = (value.allowed_ips || []).find((x) => (value.blocked_ips || []).includes(x));
  if (bothIp) return { error: `network_config: ${bothIp} is in both blocked_ips and allowed_ips` };
  const bothDomain = (value.allowed_domains || []).find((x) => (value.blocked_domains || []).includes(x));
  if (bothDomain) return { error: `network_config: ${bothDomain} is in both blocked_domains and allowed_domains` };

  if (!isNull(raw.suspicious_ports)) {
    const p = raw.suspicious_ports;
    if (!Array.isArray(p) || p.length > 100 || !p.every((x) => Number.isInteger(x) && x >= 1 && x <= 65535)) {
      return { error: 'network_config.suspicious_ports must be a list of at most 100 ports (1-65535)' };
    }
    const out = [...new Set(p)].sort((a, b) => a - b);
    if (out.join(',') !== DEFAULT_SUSPICIOUS_PORTS.join(',')) value.suspicious_ports = out;
  }
  for (const key of ['sensitive_processes', 'excluded_processes']) {
    const list = raw[key];
    if (isNull(list)) continue;
    if (!Array.isArray(list) || list.length > 200) return { error: `network_config.${key} must be a list of at most 200 process names` };
    const out = [];
    for (const entry of list) {
      const n = normalizeProcessName(entry);
      if (!n) return { error: `network_config.${key} contains an invalid process name: ${String(entry).slice(0, 60)} (a file name such as powershell.exe, not a path)` };
      if (!out.includes(n)) out.push(n);
    }
    if (out.length > 0) value[key] = out;
  }
  return { value: Object.keys(value).length === 0 ? null : value };
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

const EVENT_KEYS = [
  'event_id', 'schema_version', 'event_type', 'source_type', 'observed_at', 'connection_key', 'protocol', 'address_family', 'local_ip', 'local_port',
  'local_scope', 'remote_ip', 'remote_port', 'remote_scope', 'remote_domain', 'tcp_state', 'previous_state', 'direction', 'closed_basis', 'baseline',
  'first_seen_at', 'last_seen_at', 'observation_count', 'sources', 'process_id', 'process_name', 'process_path', 'process_start_time',
  'process_status', 'dns_query_name', 'dns_query_type', 'dns_status', 'dns_response_addresses', 'telemetry_confidence', 'policy_id',
  'policy_version', 'policy_decision', 'detections', 'risk_score', 'risk_band', 'risk_factors', 'alert',
];
// schema_version 2 only (migration 0057).
const V2_KEYS = [
  'process_user', 'process_user_status', 'remote_domain_basis', 'remote_domain_confidence', 'remote_domain_candidates', 'remote_domain_observed_at',
  'app_protocol', 'app_protocol_basis', 'app_protocol_confidence', 'tls_status', 'established_seen', 'flow_status', 'flow_source',
  'flow_counted_since', 'flow_coverage', 'flow_basis', 'bytes_sent', 'bytes_received', 'segments_sent', 'segments_received',
  'bytes_sent_delta', 'bytes_received_delta', 'flow_resets',
];
const FLOW_VALUE_KEYS = ['flow_source', 'flow_counted_since', 'flow_coverage', 'flow_basis', 'bytes_sent', 'bytes_received', 'segments_sent',
  'segments_received', 'bytes_sent_delta', 'bytes_received_delta', 'flow_resets'];
const count = (v) => Number.isSafeInteger(v) && v >= 0;

// The schema-2 fields; mirrors network_events_v2_values / _flow_shape /
// _evidence_shape (0057). null if fine, else the message.
function validateV2(e, at) {
  if (e.schema_version === 1) {
    const extra = V2_KEYS.find((k) => !isNull(e[k]));
    if (extra) return `${at}.${extra} needs schema_version 2`;
    if (e.event_type === 'connection_flow' || e.source_type === 'tcp_estats') return `${at}: flow reports need schema_version 2`;
    return null;
  }
  if (!isNull(e.process_user) && !(typeof e.process_user === 'string' && e.process_user.length >= 1 && text(e.process_user, 256))) {
    return `${at}.process_user must be printable text of at most 256 characters`;
  }
  if (!isNull(e.process_user_status) && !USER_STATUSES.includes(e.process_user_status)) return `${at}.process_user_status must be one of: ${USER_STATUSES.join(', ')}`;
  if (!isNull(e.process_user) && e.process_user_status !== 'resolved') return `${at}: process_user is only sent when it was resolved`;

  const evidence = ['remote_domain_basis', 'remote_domain_confidence', 'remote_domain_candidates', 'remote_domain_observed_at'];
  const ev = evidence.filter((k) => !isNull(e[k])).length;
  if (ev !== 0 && ev !== 4) return `${at}: domain evidence (basis, confidence, candidates, observed_at) comes all together`;
  if (ev === 4) {
    if (isNull(e.remote_domain)) return `${at}: domain evidence needs a remote_domain`;
    if (!['dns_same_process', 'dns_other_process'].includes(e.remote_domain_basis)) return `${at}.remote_domain_basis must be dns_same_process or dns_other_process`;
    if (!['high', 'medium', 'low'].includes(e.remote_domain_confidence)) return `${at}.remote_domain_confidence must be high, medium or low`;
    if (!Number.isInteger(e.remote_domain_candidates) || e.remote_domain_candidates < 1 || e.remote_domain_candidates > 4) return `${at}.remote_domain_candidates must be 1-4`;
    if (!ts(e.remote_domain_observed_at)) return `${at}.remote_domain_observed_at must be a valid timestamp`;
  }

  const proto = ['app_protocol', 'app_protocol_basis', 'app_protocol_confidence', 'tls_status'].filter((k) => !isNull(e[k])).length;
  if (proto !== 0 && proto !== 4) return `${at}: app_protocol, its basis, confidence and tls_status come all together`;
  if (proto === 4) {
    if (e.event_type === 'dns_query') return `${at}.app_protocol does not apply to a dns_query event`;
    if (!APP_PROTOCOLS.includes(e.app_protocol)) return `${at}.app_protocol must be one of: ${APP_PROTOCOLS.join(', ')}`;
    // Inferred from the port, never observed: nothing reads payloads.
    if (!['port_inferred', 'none'].includes(e.app_protocol_basis)) return `${at}.app_protocol_basis must be port_inferred (or none for unknown)`;
    if ((e.app_protocol === 'unknown') !== (e.app_protocol_basis === 'none')) return `${at}: app_protocol unknown has basis none, any other is port_inferred`;
    if (!(e.app_protocol_basis === 'none' ? ['none'] : ['low', 'medium']).includes(e.app_protocol_confidence)) return `${at}.app_protocol_confidence is not valid for its basis`;
    if (!['not_collected', 'not_applicable'].includes(e.tls_status)) return `${at}.tls_status must be not_collected or not_applicable (TLS is never inspected)`;
  }
  if (!isNull(e.established_seen) && (typeof e.established_seen !== 'boolean' || e.event_type !== 'connection_closed')) {
    return `${at}.established_seen is a boolean on connection_closed events only`;
  }

  if (!isNull(e.flow_status) && !FLOW_STATUSES.includes(e.flow_status)) return `${at}.flow_status must be one of: ${FLOW_STATUSES.join(', ')}`;
  if (!isNull(e.flow_status) && e.event_type === 'dns_query') return `${at}.flow_status does not apply to a dns_query event`;
  const values = FLOW_VALUE_KEYS.filter((k) => !isNull(e[k])).length;
  if (e.flow_status === 'measured') {
    if (values !== FLOW_VALUE_KEYS.length) return `${at}: a measured flow carries ${FLOW_VALUE_KEYS.join(', ')}`;
    if (e.protocol !== 'tcp') return `${at}: only TCP connections are measured`;
    if (e.flow_source !== 'tcp_estats') return `${at}.flow_source must be tcp_estats`;
    if (!ts(e.flow_counted_since)) return `${at}.flow_counted_since must be a valid timestamp`;
    if (!['since_first_observation', 'partial'].includes(e.flow_coverage)) return `${at}.flow_coverage must be since_first_observation or partial`;
    if (!['sample', 'last_sample'].includes(e.flow_basis)) return `${at}.flow_basis must be sample or last_sample`;
    if (e.flow_basis === 'last_sample' && e.event_type !== 'connection_closed') return `${at}: last_sample is only reported on a closed connection`;
    for (const k of ['bytes_sent', 'bytes_received', 'segments_sent', 'segments_received', 'bytes_sent_delta', 'bytes_received_delta', 'flow_resets']) {
      if (!count(e[k])) return `${at}.${k} must be a non-negative integer`;
    }
  } else if (values !== 0) {
    return `${at}: byte counts are only sent for a measured flow (flow_status measured)`;
  }
  if (e.protocol === 'udp' && !isNull(e.flow_status) && e.flow_status !== 'unsupported') return `${at}: UDP sockets have no per-socket counters (flow_status unsupported)`;
  if ((e.event_type === 'connection_flow') !== (e.source_type === 'tcp_estats')) return `${at}: a connection_flow event comes from tcp_estats, and only it does`;
  if (e.event_type === 'connection_flow' && !(e.flow_status === 'measured' && e.flow_basis === 'sample')) return `${at}: a connection_flow event is a measured sample`;
  return null;
}

function ipOf(v, family) {
  if (typeof v !== 'string' || v.length > 64) return null;
  const f = net.isIP(v);
  if (!f) return null;
  if (family && f !== (family === 'ipv4' ? 4 : 6)) return null;
  return v;
}

function validateRisk(e, at) {
  if (!Number.isInteger(e.risk_score) || e.risk_score < 0 || e.risk_score > 100) return `${at}.risk_score must be an integer 0-100`;
  if (e.risk_band !== bandOf(e.risk_score)) return `${at}.risk_band must be ${bandOf(e.risk_score)} for risk ${e.risk_score}`;
  if (!Array.isArray(e.risk_factors) || e.risk_factors.length > 16) return `${at}.risk_factors must be an array (at most 16)`;
  for (const f of e.risk_factors) {
    if (!f || typeof f !== 'object' || Object.keys(f).length !== 3 || !/^[a-z_]{1,24}:[a-z0-9_]{1,40}$/.test(f.code)
      || !Number.isInteger(f.points) || f.points < -300 || f.points > 100 || (f.points < 0 && f.code !== 'score:clamp')
      || typeof f.description !== 'string' || !f.description || !text(f.description, 160)) {
      return `${at}.risk_factors must be {code, points, description} items (only score:clamp may be negative)`;
    }
  }
  const sum = e.risk_factors.reduce((s, f) => s + f.points, 0);
  if (sum !== e.risk_score) return `${at}: risk factors add up to ${sum}, not the risk score ${e.risk_score}`;
  if (!Array.isArray(e.detections) || e.detections.length > 8) return `${at}.detections must be an array (at most 8)`;
  for (const d of e.detections) {
    if (!d || typeof d !== 'object' || Object.keys(d).length !== 4 || !NET_RULES.includes(d.rule_id) || !['low', 'medium', 'high'].includes(d.severity)
      || typeof d.reason !== 'string' || !d.reason || !text(d.reason, 200) || typeof d.evidence !== 'string' || !d.evidence || !text(d.evidence, 300)) {
      return `${at}.detections must be {rule_id, severity, reason, evidence} items with a known rule id`;
    }
  }
  if (!['allow', 'alert'].includes(e.policy_decision)) {
    return `${at}.policy_decision must be allow or alert (network monitoring never blocks)`;
  }
  if ((e.policy_decision === 'alert') !== (e.detections.length > 0)) return `${at}: policy_decision is alert exactly when there is a detection`;
  if (e.alert && e.detections.length === 0) return `${at}: an alert needs at least one detection`;
  return null;
}

function validateNetworkEventItem(e, index) {
  const at = `events[${index}]`;
  if (!e || typeof e !== 'object' || Array.isArray(e)) return `${at} must be an object`;
  for (const k of Object.keys(e)) {
    if (!EVENT_KEYS.includes(k) && !V2_KEYS.includes(k)) return `${at}.${k} is not an accepted field (network events carry metadata only)`;
  }
  if (typeof e.event_id !== 'string' || !UUID_RE.test(e.event_id)) return `${at}.event_id must be a UUID`;
  if (e.schema_version !== 1 && e.schema_version !== 2) return `${at}.schema_version must be 1 or 2`;
  if (!NET_EVENT_TYPES.includes(e.event_type)) return `${at}.event_type must be one of: ${NET_EVENT_TYPES.join(', ')}`;
  if (!NET_SOURCE_TYPES.includes(e.source_type)) return `${at}.source_type must be one of: ${NET_SOURCE_TYPES.join(', ')}`;
  if (!ts(e.observed_at)) return `${at}.observed_at must be a valid timestamp`;
  if (typeof e.alert !== 'boolean') return `${at}.alert must be a boolean`;
  if (!['high', 'medium', 'low'].includes(e.telemetry_confidence)) return `${at}.telemetry_confidence must be high, medium or low`;
  if (!PROCESS_STATUSES.includes(e.process_status)) return `${at}.process_status is not known`;
  if (!isNull(e.process_id) && !(Number.isInteger(e.process_id) && e.process_id >= 0)) return `${at}.process_id must be a non-negative integer`;
  if (!text(e.process_name, 260)) return `${at}.process_name must be printable text of at most 260 characters`;
  if (!text(e.process_path, 1024)) return `${at}.process_path must be printable text of at most 1024 characters`;
  if (!isNull(e.process_start_time) && !ts(e.process_start_time)) return `${at}.process_start_time must be a valid timestamp`;
  if (!isNull(e.policy_id) && !(typeof e.policy_id === 'string' && UUID_RE.test(e.policy_id))) return `${at}.policy_id must be a UUID or null`;
  if (!text(e.policy_version, 64)) return `${at}.policy_version is invalid`;
  const v2 = validateV2(e, at);
  if (v2) return v2;

  if (e.event_type === 'dns_query') {
    for (const k of ['connection_key', 'protocol', 'address_family', 'local_ip', 'local_port', 'remote_ip', 'remote_port', 'tcp_state', 'closed_basis',
      'first_seen_at', 'last_seen_at', 'observation_count', 'sources', 'direction']) {
      if (!isNull(e[k])) return `${at}.${k} does not apply to a dns_query event`;
    }
    if (e.source_type !== 'etw_dns_client') return `${at}: a dns_query comes from etw_dns_client`;
    if (normalizeDomain(e.dns_query_name) !== e.dns_query_name) return `${at}.dns_query_name must be a normalized host name`;
    if (!isNull(e.dns_query_type) && !(typeof e.dns_query_type === 'string' && /^[A-Z0-9]{1,10}$/.test(e.dns_query_type))) {
      return `${at}.dns_query_type must be a record type such as A or AAAA`;
    }
    if (!isNull(e.dns_status) && !Number.isInteger(e.dns_status)) return `${at}.dns_status must be an integer`;
    if (!isNull(e.dns_response_addresses)
      && !(Array.isArray(e.dns_response_addresses) && e.dns_response_addresses.length <= 16 && e.dns_response_addresses.every((a) => ipOf(a)))) {
      return `${at}.dns_response_addresses must be up to 16 IP addresses`;
    }
    return validateRisk(e, at);
  }

  for (const k of ['dns_query_name', 'dns_query_type', 'dns_status', 'dns_response_addresses']) {
    if (!isNull(e[k])) return `${at}.${k} only applies to a dns_query event`;
  }
  if (typeof e.connection_key !== 'string' || !CONNECTION_KEY_RE.test(e.connection_key)) return `${at}.connection_key must be nc-<24 hex>`;
  if (!['tcp', 'udp'].includes(e.protocol)) return `${at}.protocol must be tcp or udp`;
  if (!['ipv4', 'ipv6'].includes(e.address_family)) return `${at}.address_family must be ipv4 or ipv6`;
  if (!ipOf(e.local_ip, e.address_family)) return `${at}.local_ip must be an ${e.address_family} address`;
  if (!port(e.local_port)) return `${at}.local_port must be 0-65535`;
  if (!isNull(e.local_scope) && !NET_SCOPES.includes(e.local_scope)) return `${at}.local_scope is not known`;
  if (!isNull(e.remote_scope) && !NET_SCOPES.includes(e.remote_scope)) return `${at}.remote_scope is not known`;
  if (!isNull(e.direction) && !DIRECTIONS.includes(e.direction)) return `${at}.direction must be one of: ${DIRECTIONS.join(', ')}`;
  if (!isNull(e.remote_domain) && normalizeDomain(e.remote_domain) !== e.remote_domain) return `${at}.remote_domain must be a normalized host name`;
  if (!ts(e.first_seen_at) || !ts(e.last_seen_at)) return `${at}.first_seen_at and last_seen_at must be valid timestamps`;
  if (Date.parse(e.last_seen_at) < Date.parse(e.first_seen_at)) return `${at}.last_seen_at is before first_seen_at`;
  if (!Number.isInteger(e.observation_count) || e.observation_count < 0) return `${at}.observation_count must be a non-negative integer`;
  if (!Array.isArray(e.sources) || e.sources.length === 0 || !e.sources.every((s) => CONNECTION_SOURCES.includes(s))) {
    return `${at}.sources must list connection_table and / or etw_kernel_network`;
  }
  if (!isNull(e.baseline) && typeof e.baseline !== 'boolean') return `${at}.baseline must be a boolean`;
  const closing = ['connection_closed', 'udp_endpoint_closed'].includes(e.event_type);
  if (closing !== !isNull(e.closed_basis)) return `${at}.closed_basis is set exactly on a closed event`;
  if (!isNull(e.closed_basis) && !['observed', 'inferred'].includes(e.closed_basis)) return `${at}.closed_basis must be observed or inferred`;

  if (e.protocol === 'udp') {
    if (!['udp_endpoint_observed', 'udp_endpoint_closed'].includes(e.event_type)) return `${at}: a udp event is udp_endpoint_observed or udp_endpoint_closed`;
    if (!isNull(e.remote_ip) || !isNull(e.remote_port) || !isNull(e.tcp_state) || !isNull(e.previous_state)) {
      return `${at}: the UDP table has no connected peer or state -- remote_ip, remote_port and tcp_state must be absent`;
    }
  } else {
    if (!['connection_observed', 'connection_state_changed', 'connection_closed', 'connection_flow'].includes(e.event_type)) return `${at}: a tcp event is a connection_* event`;
    if (!ipOf(e.remote_ip, e.address_family)) return `${at}.remote_ip must be an ${e.address_family} address`;
    if (!port(e.remote_port)) return `${at}.remote_port must be 0-65535`;
    if (!isNull(e.tcp_state) && !TCP_STATES.includes(e.tcp_state)) return `${at}.tcp_state is not known`;
    if (!isNull(e.previous_state) && !TCP_STATES.includes(e.previous_state)) return `${at}.previous_state is not known`;
  }
  return validateRisk(e, at);
}

function toNetworkRow(endpointId, e) {
  return {
    endpoint_id: endpointId,
    event_id: e.event_id,
    schema_version: e.schema_version,
    event_type: e.event_type,
    source_type: e.source_type,
    observed_at: e.observed_at,
    connection_key: e.connection_key ?? null,
    protocol: e.protocol ?? null,
    address_family: e.address_family ?? null,
    local_ip: e.local_ip ?? null,
    local_port: e.local_port ?? null,
    local_scope: e.local_scope ?? null,
    remote_ip: e.remote_ip ?? null,
    remote_port: e.remote_port ?? null,
    remote_scope: e.remote_scope ?? null,
    remote_domain: e.remote_domain ?? null,
    tcp_state: e.tcp_state ?? null,
    previous_state: e.previous_state ?? null,
    direction: e.direction ?? null,
    closed_basis: e.closed_basis ?? null,
    baseline: e.baseline ?? null,
    first_seen_at: e.first_seen_at ?? null,
    last_seen_at: e.last_seen_at ?? null,
    observation_count: e.observation_count ?? null,
    sources: e.sources ?? null,
    process_id: e.process_id ?? null,
    process_name: e.process_name ?? null,
    process_path: e.process_path ?? null,
    process_start_time: e.process_start_time ?? null,
    process_status: e.process_status,
    dns_query_name: e.dns_query_name ?? null,
    dns_query_type: e.dns_query_type ?? null,
    dns_status: e.dns_status ?? null,
    dns_response_addresses: e.dns_response_addresses ?? null,
    telemetry_confidence: e.telemetry_confidence,
    policy_id: e.policy_id ?? null,
    policy_version: e.policy_version ?? null,
    policy_decision: e.policy_decision,
    detections: e.detections,
    risk_score: e.risk_score,
    risk_band: e.risk_band,
    risk_factors: e.risk_factors,
    alert: e.alert,
    ...Object.fromEntries(V2_KEYS.map((k) => [k, e[k] ?? null])),
  };
}

// ---------------------------------------------------------------------------
// Health
// ---------------------------------------------------------------------------

const HEALTH_SOURCES = ['connection_table', 'etw_kernel_network', 'etw_dns_client', 'threat_intel'];
// Sent by agents with flow statistics (0057); optional for older agents.
const OPTIONAL_HEALTH_SOURCES = ['flow_statistics'];
const HEALTH_KEYS = [...HEALTH_SOURCES, ...OPTIONAL_HEALTH_SOURCES, 'flows_measured', 'reported_at', 'monitoring_enabled', 'policy_version', 'tracked_connections', 'tcp_connections', 'udp_endpoints',
  'queue_depth', 'events_emitted', 'events_dropped', 'collector_restarts', 'last_upload_at', 'last_event_at', 'os_version'];

function validateNetworkHealth(h) {
  if (!h || typeof h !== 'object' || Array.isArray(h)) return 'health report must be an object';
  for (const k of Object.keys(h)) if (!HEALTH_KEYS.includes(k)) return `${k} is not an accepted field`;
  if (!ts(h.reported_at)) return 'reported_at must be a valid timestamp';
  if (typeof h.monitoring_enabled !== 'boolean') return 'monitoring_enabled must be a boolean';
  if (!text(h.policy_version, 64)) return 'policy_version is invalid';
  for (const s of [...HEALTH_SOURCES, ...OPTIONAL_HEALTH_SOURCES.filter((x) => !isNull(h[x]))]) {
    const v = h[s];
    if (!v || typeof v !== 'object' || Array.isArray(v)) return `${s} must be an object`;
    for (const k of Object.keys(v)) if (!['status', 'detail', 'last_success_at', 'consecutive_failures', 'events_lost'].includes(k)) return `${s}.${k} is not an accepted field`;
    if (!SOURCE_HEALTH_STATUSES.includes(v.status)) return `${s}.status must be one of: ${SOURCE_HEALTH_STATUSES.join(', ')}`;
    if (!text(v.detail, 300)) return `${s}.detail must be printable text of at most 300 characters`;
    if (!isNull(v.last_success_at) && !ts(v.last_success_at)) return `${s}.last_success_at must be a valid timestamp`;
    if (!Number.isInteger(v.consecutive_failures) || v.consecutive_failures < 0) return `${s}.consecutive_failures must be a non-negative integer`;
    if (!isNull(v.events_lost) && !(Number.isInteger(v.events_lost) && v.events_lost >= 0)) return `${s}.events_lost must be a non-negative integer`;
  }
  for (const k of ['tracked_connections', 'tcp_connections', 'udp_endpoints', 'queue_depth', 'events_emitted', 'events_dropped', 'collector_restarts']) {
    if (!Number.isInteger(h[k]) || h[k] < 0) return `${k} must be a non-negative integer`;
  }
  for (const k of ['last_upload_at', 'last_event_at']) if (!isNull(h[k]) && !ts(h[k])) return `${k} must be a valid timestamp`;
  if (!text(h.os_version, 120)) return 'os_version must be printable text of at most 120 characters';
  if (!isNull(h.flows_measured) && !(Number.isInteger(h.flows_measured) && h.flows_measured >= 0)) return 'flows_measured must be a non-negative integer';
  return null;
}

function toNetworkHealthRow(endpointId, h) {
  return {
    endpoint_id: endpointId,
    reported_at: h.reported_at,
    monitoring_enabled: h.monitoring_enabled,
    policy_version: h.policy_version ?? null,
    sources: Object.fromEntries([...HEALTH_SOURCES, ...OPTIONAL_HEALTH_SOURCES.filter((x) => !isNull(h[x]))].map((s) => [s, h[s]])),
    flows_measured: h.flows_measured ?? null,
    tracked_connections: h.tracked_connections,
    tcp_connections: h.tcp_connections,
    udp_endpoints: h.udp_endpoints,
    queue_depth: h.queue_depth,
    events_emitted: h.events_emitted,
    events_dropped: h.events_dropped,
    collector_restarts: h.collector_restarts,
    last_upload_at: h.last_upload_at ?? null,
    last_event_at: h.last_event_at ?? null,
    os_version: h.os_version ?? null,
    updated_at: new Date().toISOString(),
  };
}

module.exports = {
  NETWORK_POLICY_TYPE,
  NET_EVENT_TYPES,
  NET_SOURCE_TYPES,
  NET_RULES,
  APP_PROTOCOLS,
  FLOW_STATUSES,
  V2_KEYS,
  NET_SCOPES,
  TCP_STATES,
  DIRECTIONS,
  BANDS,
  DEFAULT_SUSPICIOUS_PORTS,
  NETWORK_CONFIG_DEFAULTS,
  normalizeCidr,
  normalizeDomain,
  validateNetworkConfig,
  validateNetworkEventItem,
  toNetworkRow,
  validateNetworkHealth,
  toNetworkHealthRow,
};

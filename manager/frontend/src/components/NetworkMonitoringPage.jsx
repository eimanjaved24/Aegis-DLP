import { Fragment, useEffect, useMemo, useState } from 'react';
import { fetchNetworkConnections, fetchNetworkEvents, fetchNetworkHealth, fetchNetworkSummary } from '../lib/api';
import { useEndpoints } from '../hooks/useEndpoints';
import { NET_RULE_LABELS } from '../lib/networkConfig';

const PAGE_SIZE = 50;

const EVENT_LABELS = {
  connection_observed: 'Connection seen',
  connection_state_changed: 'State changed',
  connection_closed: 'Connection closed',
  udp_endpoint_observed: 'UDP endpoint opened',
  udp_endpoint_closed: 'UDP endpoint closed',
  dns_query: 'DNS lookup',
};
const SOURCE_LABELS = { connection_table: 'connection table', etw_kernel_network: 'kernel network events', etw_dns_client: 'DNS client events' };
const BANDS = { low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical' };
const BAND_STYLE = { low: 'bg-slate-100 text-slate-700', medium: 'bg-amber-100 text-amber-800', high: 'bg-orange-100 text-orange-800', critical: 'bg-red-100 text-red-800' };
const DIRECTIONS = { outbound: 'Outbound', inbound: 'Inbound', listen: 'Listening', unknown: 'Unknown' };
const HEALTH_LABELS = {
  healthy: 'Healthy',
  running: 'Running',
  starting: 'Starting',
  disabled: 'Off',
  access_denied: 'Access denied',
  unsupported: 'Unsupported',
  failed: 'Failed',
  stale: 'Stale',
  not_loaded: 'Not loaded',
};
const HEALTH_STYLE = {
  healthy: 'bg-emerald-100 text-emerald-800',
  running: 'bg-emerald-100 text-emerald-800',
  starting: 'bg-slate-100 text-slate-700',
  disabled: 'bg-slate-100 text-slate-500',
  access_denied: 'bg-red-100 text-red-800',
  unsupported: 'bg-amber-100 text-amber-800',
  failed: 'bg-red-100 text-red-800',
  stale: 'bg-amber-100 text-amber-800',
  not_loaded: 'bg-amber-100 text-amber-800',
};
const HEALTH_SOURCES = [
  ['connection_table', 'Connection table'],
  ['etw_kernel_network', 'Connection events'],
  ['etw_dns_client', 'DNS events'],
  ['threat_intel', 'Threat intel'],
];
const VIEWS = [['overview', 'Overview'], ['connections', 'Connections'], ['events', 'Events'], ['dns', 'DNS'], ['alerts', 'Alerts']];
const EMPTY_FILTERS = {
  endpoint_id: '', protocol: '', remote_ip: '', remote_port: '', process: '', domain: '', risk_band: '', rule_id: '', direction: '', status: '',
  event_type: '', from: '', to: '',
};
const STALE_AFTER_MS = 5 * 60 * 1000;

const endpoint = (e, byId) => e.endpoints?.display_name || e.endpoints?.hostname || byId.get(e.endpoint_id) || '—';
const hostPort = (ip, port) => (ip ? `${ip.includes(':') ? `[${ip}]` : ip}${port !== null && port !== undefined ? `:${port}` : ''}` : '—');

export default function NetworkMonitoringPage() {
  const { endpoints } = useEndpoints();
  const [view, setView] = useState('overview');
  const [filters, setFilters] = useState(EMPTY_FILTERS);
  const [applied, setApplied] = useState(EMPTY_FILTERS);
  const [page, setPage] = useState(1);
  const [entries, setEntries] = useState([]);
  const [total, setTotal] = useState(0);
  const [summary, setSummary] = useState(null);
  const [health, setHealth] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [expanded, setExpanded] = useState(null);
  const [reload, setReload] = useState(0);

  const endpointById = useMemo(() => new Map(endpoints.map((e) => [e.id, e.display_name || e.hostname])), [endpoints]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    const f = Object.fromEntries(Object.entries(applied).filter(([, v]) => v !== ''));
    let request;
    if (view === 'overview') {
      request = Promise.all([fetchNetworkSummary(), fetchNetworkHealth()]).then(([s, h]) => {
        if (cancelled) return;
        setSummary(s);
        setHealth(h.data);
      });
    } else {
      const { status, ...eventFilters } = f;
      const page_ = { page, pageSize: PAGE_SIZE };
      const call = view === 'connections'
        ? fetchNetworkConnections({ ...eventFilters, status, ...page_, event_type: undefined, rule_id: undefined })
        : view === 'dns' ? fetchNetworkEvents({ ...eventFilters, event_type: 'dns_query', ...page_ })
          : view === 'alerts' ? fetchNetworkEvents({ ...eventFilters, alerts_only: 'true', ...page_ })
            : fetchNetworkEvents({ ...eventFilters, ...page_ });
      request = call.then((result) => {
        if (cancelled) return;
        setEntries(result.data);
        setTotal(result.total);
      });
    }
    request
      .catch((err) => {
        if (!cancelled) setError(err.message);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [applied, page, view, reload]);

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const setFilter = (key) => (e) => setFilters((f) => ({ ...f, [key]: e.target.value }));
  const select = (key, options, all = 'All') => (
    <select value={filters[key]} onChange={setFilter(key)} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
      <option value="">{all}</option>
      {Object.entries(options).map(([value, text]) => <option key={value} value={value}>{text}</option>)}
    </select>
  );
  const text = (key, placeholder, width = 'w-36') => (
    <input value={filters[key]} onChange={setFilter(key)} placeholder={placeholder} className={`${width} rounded-md border border-slate-300 px-2 py-1.5 text-sm`} />
  );

  return (
    <div className="space-y-3">
      <h2 className="text-lg font-semibold text-slate-900">Network Monitoring</h2>
      <p className="text-xs text-slate-400">
        Connections, listening ports, UDP endpoints and DNS lookups reported by agents with a Network monitoring policy, and the alerts
        their rules raised. Metadata only -- no packets, payloads or HTTPS contents. Monitoring and alerting only: nothing here blocks
        traffic. Risk is a 0-100 rule-based heuristic, not proof of compromise.
      </p>

      <div className="flex flex-wrap gap-2" role="tablist">
        {VIEWS.map(([id, label]) => (
          <button key={id} type="button" role="tab" aria-selected={view === id}
            onClick={() => { setView(id); setPage(1); setExpanded(null); }}
            className={`rounded-md px-3 py-1.5 text-sm font-medium ${view === id ? 'bg-slate-900 text-white' : 'text-slate-600 hover:bg-slate-200'}`}>
            {label}
          </button>
        ))}
        <button type="button" className="ml-auto rounded-md px-3 py-1.5 text-sm text-slate-500 hover:bg-slate-200" onClick={() => setReload((n) => n + 1)}>
          Refresh
        </button>
      </div>

      {view !== 'overview' && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            setPage(1);
            setApplied({ ...filters });
          }}
          className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3"
        >
          <Field label="Endpoint">
            <select value={filters.endpoint_id} onChange={setFilter('endpoint_id')} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
              <option value="">All endpoints</option>
              {endpoints.map((e) => <option key={e.id} value={e.id}>{e.display_name || e.hostname}</option>)}
            </select>
          </Field>
          {view !== 'dns' && (
            <>
              <Field label="Protocol">{select('protocol', { tcp: 'TCP', udp: 'UDP' })}</Field>
              <Field label="Remote IP">{text('remote_ip', '203.0.113.9')}</Field>
              <Field label="Remote port">{text('remote_port', '443', 'w-20')}</Field>
              <Field label="Direction">{select('direction', DIRECTIONS)}</Field>
            </>
          )}
          <Field label="Process">{text('process', 'chrome.exe')}</Field>
          <Field label="Domain">{text('domain', 'example.com')}</Field>
          <Field label="Severity">{select('risk_band', BANDS)}</Field>
          {view === 'connections' && <Field label="Status">{select('status', { open: 'Open', closed: 'Closed' })}</Field>}
          {(view === 'events' || view === 'alerts') && <Field label="Rule">{select('rule_id', NET_RULE_LABELS)}</Field>}
          {view === 'events' && <Field label="Event">{select('event_type', EVENT_LABELS)}</Field>}
          <Field label="From"><input type="date" value={filters.from} onChange={setFilter('from')} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm" /></Field>
          <Field label="To"><input type="date" value={filters.to} onChange={setFilter('to')} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm" /></Field>
          <button type="submit" className="rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800">Apply</button>
          <button type="button" className="px-2 py-2 text-sm text-slate-500 hover:text-slate-800"
            onClick={() => { setFilters(EMPTY_FILTERS); setPage(1); setApplied({ ...EMPTY_FILTERS }); }}>
            Clear
          </button>
        </form>
      )}

      {error && (
        <p className="text-sm text-red-600" role="alert">
          Failed to load network data: {error}{' '}
          <button type="button" className="font-medium underline" onClick={() => setReload((n) => n + 1)}>Retry</button>
        </p>
      )}

      {view === 'overview'
        ? <Overview loading={loading} error={error} summary={summary} health={health} endpointById={endpointById} />
        : (
          <div className="overflow-x-auto rounded-lg border border-slate-200">
            <table className="min-w-full divide-y divide-slate-200 text-sm">
              <thead className="bg-slate-50">
                {view === 'connections' ? (
                  <tr><Th>Last seen</Th><Th>Endpoint</Th><Th>Process</Th><Th>Local</Th><Th>Remote</Th><Th>State</Th><Th>Risk</Th></tr>
                ) : view === 'dns' ? (
                  <tr><Th>Time</Th><Th>Endpoint</Th><Th>Process</Th><Th>Name</Th><Th>Type / status</Th><Th>Answers</Th><Th>Risk</Th></tr>
                ) : (
                  <tr><Th>Time</Th><Th>Endpoint</Th><Th>Event</Th><Th>Process</Th><Th>Local</Th><Th>Remote</Th><Th>Risk / rules</Th></tr>
                )}
              </thead>
              <tbody className="divide-y divide-slate-100 bg-white">
                {loading && <tr><td colSpan={7} className="px-4 py-6 text-center text-slate-400">Loading...</td></tr>}
                {!loading && !error && entries.length === 0 && (
                  <tr>
                    <td colSpan={7} className="px-4 py-6 text-center text-slate-400">
                      {view === 'alerts' ? 'No network alerts for these filters.' : 'No network activity for these filters.'}
                      <span className="block text-xs">Nothing appears until a Network monitoring policy is enabled for an endpoint.</span>
                    </td>
                  </tr>
                )}
                {!loading && entries.map((e, i) => {
                  const key = e.id || `${e.endpoint_id}:${e.connection_key}:${i}`;
                  return (
                    <Fragment key={key}>
                      <tr className="cursor-pointer hover:bg-slate-50" onClick={() => setExpanded(expanded === key ? null : key)}>
                        <Row view={view} e={e} endpointById={endpointById} />
                      </tr>
                      {expanded === key && (
                        <tr className="bg-slate-50">
                          <td colSpan={7} className="px-4 py-3"><Details e={e} /></td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

      {view !== 'overview' && total > PAGE_SIZE && (
        <div className="flex items-center justify-end gap-3 text-sm text-slate-600">
          <button type="button" disabled={page <= 1} onClick={() => setPage((p) => p - 1)} className="rounded-md border border-slate-300 px-3 py-1.5 disabled:opacity-50">Previous</button>
          <span>Page {page} of {totalPages}</span>
          <button type="button" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)} className="rounded-md border border-slate-300 px-3 py-1.5 disabled:opacity-50">Next</button>
        </div>
      )}
    </div>
  );
}

function Overview({ loading, error, summary, health, endpointById }) {
  if (loading) return <p className="text-sm text-slate-400">Loading...</p>;
  if (error) return null;
  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-5">
        {[
          ['Events (24 h)', summary?.events], ['Alerts (24 h)', summary?.alerts], ['Risk >= 50 (24 h)', summary?.high_risk_events],
          ['DNS lookups (24 h)', summary?.dns_queries], ['Open connections', summary?.open_connections],
        ].map(([label, value]) => (
          <div key={label} className="rounded-lg border border-slate-200 bg-white p-3">
            <p className="text-xs text-slate-500">{label}</p>
            <p className="text-xl font-semibold text-slate-900">{value ?? '—'}</p>
          </div>
        ))}
      </div>

      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50">
            <tr>
              <Th>Endpoint</Th><Th>Reported</Th>
              {HEALTH_SOURCES.map(([k, label]) => <Th key={k}>{label}</Th>)}
              <Th>Tracked</Th><Th>Queue / dropped</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 bg-white">
            {health.length === 0 && (
              <tr>
                <td colSpan={8} className="px-4 py-6 text-center text-slate-400">
                  No agent has reported network telemetry health yet. Enable a Network monitoring policy (Policies) for an endpoint.
                </td>
              </tr>
            )}
            {health.map((h) => {
              const stale = Date.now() - Date.parse(h.reported_at) > STALE_AFTER_MS;
              return (
                <tr key={h.endpoint_id}>
                  <td className="px-4 py-3 font-medium text-slate-900">{endpoint(h, endpointById)}</td>
                  <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-600">
                    {new Date(h.reported_at).toLocaleString()}
                    {stale && <span className="block text-amber-700">no report for over 5 minutes</span>}
                    {!h.monitoring_enabled && <span className="block text-slate-400">monitoring off</span>}
                  </td>
                  {HEALTH_SOURCES.map(([k]) => {
                    const s = h.sources?.[k] || { status: 'disabled' };
                    return (
                      <td key={k} className="px-4 py-3 text-xs">
                        <span className={`rounded-full px-2 py-0.5 font-medium ${HEALTH_STYLE[s.status] || HEALTH_STYLE.failed}`}>{HEALTH_LABELS[s.status] || s.status}</span>
                        {s.detail && <span className="mt-1 block max-w-[14rem] text-slate-500">{s.detail}</span>}
                        {s.events_lost > 0 && <span className="block text-amber-700">{s.events_lost} event(s) lost</span>}
                        {s.consecutive_failures > 0 && <span className="block text-red-700">{s.consecutive_failures} failed read(s)</span>}
                      </td>
                    );
                  })}
                  <td className="px-4 py-3 text-xs text-slate-700">{h.tcp_connections} TCP / {h.udp_endpoints} UDP</td>
                  <td className="px-4 py-3 text-xs text-slate-700">
                    {h.queue_depth} / <span className={h.events_dropped > 0 ? 'text-amber-700' : ''}>{h.events_dropped}</span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p className="text-xs text-slate-400">
        Connection and DNS events come from Windows event tracing, which needs the agent service account (LocalSystem); {'"'}Access
        denied{'"'} means the agent ran without it and only the connection table (polled) is in use -- connections shorter than the poll
        interval can be missed.
      </p>
    </div>
  );
}

function Risk({ e }) {
  const score = e.risk_score ?? e.max_risk_score;
  return (
    <>
      <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${BAND_STYLE[e.risk_band]}`}>{score} {BANDS[e.risk_band]}</span>
      {e.alert && <span className="ml-1 rounded-full bg-red-600 px-2 py-0.5 text-xs font-medium text-white">alert</span>}
      {(e.detections || []).map((d) => <div key={d.rule_id} className="mt-0.5 text-xs text-slate-600">{d.rule_id}</div>)}
    </>
  );
}

function Process({ e }) {
  return (
    <>
      <div className="text-slate-900">{e.process_name || <span className="text-slate-400">{e.process_status === 'system' ? 'System' : 'unknown'}</span>}</div>
      {e.process_id !== null && e.process_id !== undefined && <div className="text-xs text-slate-500">PID {e.process_id}</div>}
    </>
  );
}

function Row({ view, e, endpointById }) {
  const time = new Date(e.observed_at ?? e.last_seen_at).toLocaleString();
  const td = 'px-4 py-3';
  const remote = (
    <td className={`${td} font-mono text-xs`}>
      {e.protocol === 'udp' ? <span className="font-sans text-slate-400">no peer (UDP)</span> : hostPort(e.remote_ip, e.remote_port)}
      {e.remote_domain && <div className="font-sans text-slate-500">{e.remote_domain}</div>}
    </td>
  );
  if (view === 'dns') {
    return (
      <>
        <td className={`${td} whitespace-nowrap text-slate-600`}>{time}</td>
        <td className={`${td} font-medium text-slate-900`}>{endpoint(e, endpointById)}</td>
        <td className={td}><Process e={e} /></td>
        <td className={`${td} break-all font-mono text-xs`}>{e.dns_query_name}</td>
        <td className={`${td} text-xs`}>{e.dns_query_type || '—'} / {e.dns_status === 0 ? 'ok' : e.dns_status ?? '—'}</td>
        <td className={`${td} font-mono text-xs`}>{(e.dns_response_addresses || []).join(', ') || '—'}</td>
        <td className={td}><Risk e={e} /></td>
      </>
    );
  }
  if (view === 'connections') {
    return (
      <>
        <td className={`${td} whitespace-nowrap text-slate-600`}>{time}</td>
        <td className={`${td} font-medium text-slate-900`}>{endpoint(e, endpointById)}</td>
        <td className={td}><Process e={e} /></td>
        <td className={`${td} font-mono text-xs`}>{e.protocol.toUpperCase()} {hostPort(e.local_ip, e.local_port)}</td>
        {remote}
        <td className={`${td} text-xs`}>
          <span className={e.status === 'open' ? 'text-emerald-700' : 'text-slate-500'}>{e.status}</span>
          {e.tcp_state && <div className="text-slate-500">{e.tcp_state.replaceAll('_', ' ')}</div>}
          <div className="text-slate-400">{DIRECTIONS[e.direction] || ''}{e.closed_basis === 'inferred' ? ' · close inferred' : ''}</div>
        </td>
        <td className={td}><Risk e={e} /></td>
      </>
    );
  }
  return (
    <>
      <td className={`${td} whitespace-nowrap text-slate-600`}>{time}</td>
      <td className={`${td} font-medium text-slate-900`}>{endpoint(e, endpointById)}</td>
      <td className={`${td} text-xs`}>
        {EVENT_LABELS[e.event_type]}
        {e.baseline && <div className="text-slate-400">existing at start</div>}
        {e.closed_basis && <div className="text-slate-400">{e.closed_basis === 'observed' ? 'close observed' : 'close inferred'}</div>}
      </td>
      <td className={td}><Process e={e} /></td>
      <td className={`${td} font-mono text-xs`}>{e.protocol ? `${e.protocol.toUpperCase()} ${hostPort(e.local_ip, e.local_port)}` : '—'}</td>
      {e.event_type === 'dns_query' ? <td className={`${td} break-all font-mono text-xs`}>{e.dns_query_name}</td> : remote}
      <td className={td}><Risk e={e} /></td>
    </>
  );
}

function Details({ e }) {
  return (
    <div className="grid gap-4 text-xs sm:grid-cols-3">
      <Detail title="Connection">
        <KV k="Protocol" v={e.protocol && `${e.protocol.toUpperCase()} (${e.address_family})`} />
        <KV k="Local" v={e.local_ip && `${hostPort(e.local_ip, e.local_port)} (${e.local_scope || 'unknown scope'})`} />
        <KV k="Remote" v={e.remote_ip && `${hostPort(e.remote_ip, e.remote_port)} (${e.remote_scope || 'unknown scope'})`} />
        <KV k="Domain" v={e.remote_domain && `${e.remote_domain} (from a DNS answer this agent saw)`} />
        <KV k="State" v={e.tcp_state && `${e.previous_state ? `${e.previous_state} -> ` : ''}${e.tcp_state}`} />
        <KV k="Direction" v={DIRECTIONS[e.direction]} />
        <KV k="First / last seen" v={e.first_seen_at && `${new Date(e.first_seen_at).toLocaleString()} / ${new Date(e.last_seen_at).toLocaleString()}`} />
        <KV k="Observations" v={e.observation_count} />
        <KV k="Connection key" v={e.connection_key} />
      </Detail>
      <Detail title="Process and source">
        <KV k="Process" v={e.process_name} />
        <KV k="Path" v={e.process_path} />
        <KV k="Status" v={e.process_status && e.process_status.replaceAll('_', ' ')} />
        <KV k="Started" v={e.process_start_time && new Date(e.process_start_time).toLocaleString()} />
        <KV k="Source" v={(e.sources || (e.source_type ? [e.source_type] : [])).map((s) => SOURCE_LABELS[s] || s).join(', ')} />
        <KV k="Confidence" v={e.telemetry_confidence} />
        {e.dns_query_name && <KV k="DNS" v={`${e.dns_query_name} ${e.dns_query_type || ''} -> ${(e.dns_response_addresses || []).join(', ') || 'no address'}`} />}
      </Detail>
      <Detail title="Rules and risk">
        {(e.detections || []).length === 0 && <KV k="Rules" v="none matched" />}
        {(e.detections || []).map((d) => (
          <div key={d.rule_id}>
            <span className="font-medium">{d.rule_id}</span> ({d.severity}): {d.reason}
            <div className="break-words text-slate-500">{d.evidence}</div>
          </div>
        ))}
        {(e.risk_factors || []).map((f, i) => <KV key={`${f.code}-${i}`} k={`${f.points > 0 ? '+' : ''}${f.points}`} v={f.description} />)}
        <KV k="Decision" v={e.policy_decision && `${e.policy_decision} (alerting only, never blocked)`} />
      </Detail>
    </div>
  );
}

function Detail({ title, children }) {
  return (
    <div>
      <p className="mb-1 font-semibold text-slate-700">{title}</p>
      <div className="space-y-0.5">{children}</div>
    </div>
  );
}

function KV({ k, v }) {
  if (v === null || v === undefined || v === '') return null;
  return (
    <div>
      <span className="text-slate-400">{k}: </span>
      <span className="break-words">{String(v)}</span>
    </div>
  );
}

function Field({ label, children }) {
  return (
    <label className="flex flex-col gap-1 text-xs font-medium text-slate-500">
      {label}
      {children}
    </label>
  );
}

function Th({ children }) {
  return <th className="px-4 py-3 text-left text-xs font-semibold uppercase tracking-wide text-slate-500">{children}</th>;
}

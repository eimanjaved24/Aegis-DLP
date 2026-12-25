import { Fragment, useEffect, useState } from 'react';
import { fetchWebcamEvent, fetchWebcamEvents, fetchWebcamStatus } from '../lib/api';
import { cachedFirst } from '../lib/cache';
import { useEndpoints } from '../hooks/useEndpoints';
import { WC_EMPTY_FILTERS, WC_EVENT_LABELS, WC_PRIVACY_NOTE, WC_REASON_LABELS, WC_STATE_LABELS, webcamQuery } from '../lib/webcamConfig';

const PAGE_SIZE = 50;
const INPUT = 'rounded-md border border-slate-300 px-2 py-1.5 text-sm';
const EVENT_STYLE = {
  phone_detected: 'bg-red-100 text-red-800',
  camera_device_detected: 'bg-red-100 text-red-800',
  webcam_unavailable: 'bg-amber-100 text-amber-800',
  webcam_detection_error: 'bg-amber-100 text-amber-800',
};
const STATE_STYLE = { monitoring: 'bg-emerald-100 text-emerald-800', unavailable: 'bg-amber-100 text-amber-800', error: 'bg-red-100 text-red-800' };
const PLAIN = 'bg-slate-100 text-slate-700';
const time = (v) => (v ? new Date(v).toLocaleString() : null);
const percent = (v) => (v === null || v === undefined ? null : `${Math.round(v * 100)}%`);
const name = (e) => e?.display_name || e?.hostname || '—';

// Calls fetcher(arg) whenever arg or `reload` changes; a late answer never overwrites a newer one.
function useLoaded(fetcher, arg, reload) {
  const [state, setState] = useState({ data: null, error: null, loading: true });
  const key = JSON.stringify(arg);
  useEffect(() => {
    let cancelled = false;
    setState((s) => ({ ...s, loading: true, error: null }));
    cachedFirst(fetcher(JSON.parse(key)), (data) => !cancelled && setState({ data, error: null, loading: false }))
      .catch((err) => !cancelled && setState({ data: null, error: err.message, loading: false }));
    return () => {
      cancelled = true;
    };
  }, [fetcher, key, reload]);
  return state;
}

// Webcam security (migration 0067). Only for roles the API allows (App.jsx);
// metadata only, so there is nothing here that could show a picture.
export default function WebcamSecurityPage() {
  const { endpoints } = useEndpoints();
  const [filters, setFilters] = useState(WC_EMPTY_FILTERS);
  const [applied, setApplied] = useState(WC_EMPTY_FILTERS);
  const [sort, setSort] = useState({ key: 'occurred_at', order: 'desc' });
  const [page, setPage] = useState(1);
  const [expanded, setExpanded] = useState(null);
  const [reload, setReload] = useState(0);

  const status = useLoaded(fetchWebcamStatus, null, reload);
  const list = useLoaded(fetchWebcamEvents, webcamQuery(applied, sort, page, PAGE_SIZE), reload);
  const rows = list.data?.data || [];
  const total = list.data?.total || 0;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  const set = (key) => (e) => setFilters((f) => ({ ...f, [key]: e.target.value }));
  const apply = (next) => {
    setPage(1);
    setApplied({ ...next });
  };
  const sortBy = (key) => {
    setPage(1);
    setSort((s) => ({ key, order: s.key === key && s.order === 'desc' ? 'asc' : 'desc' }));
  };
  const head = (key, text) => (
    <Th>
      <button type="button" className="uppercase tracking-wide hover:text-slate-800" onClick={() => sortBy(key)}>
        {text}{sort.key === key ? (sort.order === 'desc' ? ' ↓' : ' ↑') : ''}
      </button>
    </Th>
  );

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-slate-900">Webcam Security</h2>
        <button type="button" onClick={() => setReload((n) => n + 1)} className="rounded-md border border-slate-300 px-3 py-1.5 text-sm">Refresh</button>
      </div>
      <p className="text-xs text-slate-400">
        {WC_PRIVACY_NOTE} Confidence is the model{"'"}s own score, not proof that someone photographed the screen.
      </p>

      {status.error && <p className="text-sm text-red-600">Failed to load the monitoring status: {status.error}</p>}
      {status.data && <Overview data={status.data} />}

      <form onSubmit={(e) => { e.preventDefault(); apply(filters); }} className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3">
        <Field label="Endpoint">
          <select value={filters.endpoint_id} onChange={set('endpoint_id')} className={INPUT}>
            <option value="">All endpoints</option>
            {endpoints.map((e) => <option key={e.id} value={e.id}>{name(e)}</option>)}
          </select>
        </Field>
        <Field label="User"><input value={filters.user_name} onChange={set('user_name')} placeholder="user" className={`${INPUT} w-32`} /></Field>
        <Field label="Event">
          <select value={filters.event_type} onChange={set('event_type')} className={INPUT}>
            <option value="">All</option>
            {Object.entries(WC_EVENT_LABELS).map(([value, text]) => <option key={value} value={value}>{text}</option>)}
          </select>
        </Field>
        <Field label="Minimum confidence">
          <input type="number" min={0} max={1} step={0.05} value={filters.min_confidence} onChange={set('min_confidence')} placeholder="0-1" className={`${INPUT} w-24`} />
        </Field>
        <Field label="From"><input type="date" value={filters.from} onChange={set('from')} className={INPUT} /></Field>
        <Field label="To"><input type="date" value={filters.to} onChange={set('to')} className={INPUT} /></Field>
        <button type="submit" className="rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800">Apply</button>
        <button type="button" className="px-2 py-2 text-sm text-slate-500 hover:text-slate-800" onClick={() => { setFilters(WC_EMPTY_FILTERS); apply(WC_EMPTY_FILTERS); }}>Clear</button>
      </form>

      {list.error && <p className="text-sm text-red-600">Failed to load webcam events: {list.error}</p>}
      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50">
            <tr>
              {head('occurred_at', 'Time')}
              <Th>Endpoint / user</Th>
              <Th>Webcam</Th>
              {head('event_type', 'Event')}
              {head('confidence', 'Confidence')}
              <Th>Model</Th>
              <Th>Policy</Th>
              <Th>Status</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 bg-white">
            {list.loading && <Message>Loading...</Message>}
            {!list.loading && !list.error && rows.length === 0 && <Message>No webcam events for these filters.</Message>}
            {!list.loading && rows.map((e) => (
              <Fragment key={e.id}>
                <tr className="cursor-pointer hover:bg-slate-50" onClick={() => setExpanded(expanded === e.id ? null : e.id)}>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">{time(e.occurred_at)}</td>
                  <td className="px-4 py-3">
                    <div className="font-medium text-slate-900">{name(e.endpoints || endpoints.find((x) => x.id === e.endpoint_id))}</div>
                    <div className="text-xs text-slate-500">{e.user_name || 'user not known'}</div>
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-700">{e.webcam_device_id || '—'}</td>
                  <td className="px-4 py-3">
                    <Pill style={EVENT_STYLE[e.event_type]}>{WC_EVENT_LABELS[e.event_type] || e.event_type}</Pill>
                    {e.recurrence_count > 1 && <div className="mt-0.5 text-xs text-slate-500">seen {e.recurrence_count} times</div>}
                    {e.screen_blackout && <div className="mt-0.5 text-xs font-medium text-amber-700">screen blacked out</div>}
                    {e.status_reason && <div className="mt-0.5 text-xs text-slate-500">{WC_REASON_LABELS[e.status_reason] || e.status_reason}</div>}
                  </td>
                  <td className="px-4 py-3 text-slate-700">{percent(e.confidence) || '—'}</td>
                  <td className="px-4 py-3 text-xs text-slate-700">{e.model_name || '—'}</td>
                  <td className="px-4 py-3 text-xs text-slate-700">{e.mode === 'blackout' ? 'blackout' : 'log only'}{e.policy_version ? ` · v${e.policy_version}` : ''}</td>
                  <td className="px-4 py-3 text-xs text-slate-700">{e.incident_id ? 'incident raised' : 'logged'}</td>
                </tr>
                {expanded === e.id && <tr className="bg-slate-50"><td colSpan={8} className="px-4 py-3"><EventDetail id={e.id} /></td></tr>}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>

      {total > PAGE_SIZE && (
        <div className="flex items-center justify-end gap-3 text-sm text-slate-600">
          <button type="button" disabled={page <= 1} onClick={() => setPage((p) => p - 1)} className="rounded-md border border-slate-300 px-3 py-1.5 disabled:opacity-50">Previous</button>
          <span>Page {page} of {totalPages}</span>
          <button type="button" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)} className="rounded-md border border-slate-300 px-3 py-1.5 disabled:opacity-50">Next</button>
        </div>
      )}
    </div>
  );
}

function Overview({ data }) {
  const monitoring = data.endpoints.filter((e) => e.state === 'monitoring' && e.endpoint_status === 'online').length;
  const cards = [
    ['Monitoring now', `${monitoring} of ${data.endpoints.filter((e) => e.policy?.enabled).length}`, 'online endpoints with the policy on'],
    ['Events', data.events, 'last 7 days'],
    ['Detections', data.detections, `${data.sightings} sightings`],
    ['Endpoints reporting', data.endpoints_reporting, 'last 7 days'],
  ];
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-4">
        {cards.map(([title, value, hint]) => (
          <div key={title} className="rounded-lg border border-slate-200 bg-white p-3">
            <p className="text-xs font-medium text-slate-500">{title}</p>
            <p className="text-xl font-semibold text-slate-900">{value}</p>
            <p className="text-xs text-slate-400">{hint}</p>
          </div>
        ))}
      </div>
      <div className="flex flex-wrap gap-2 text-xs">
        {Object.entries(data.by_type).map(([type, n]) => <Pill key={type} style={EVENT_STYLE[type]}>{WC_EVENT_LABELS[type] || type}: {n}</Pill>)}
      </div>
      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50"><tr><Th>Endpoint</Th><Th>Last reported state</Th><Th>Effective policy</Th><Th>Threshold</Th><Th>Model</Th></tr></thead>
          <tbody className="divide-y divide-slate-100 bg-white">
            {data.endpoints.length === 0 && (
              <tr><td colSpan={5} className="px-4 py-6 text-center text-slate-400">No endpoint has a webcam policy. Add a {'"'}Webcam security{'"'} policy to start.</td></tr>
            )}
            {data.endpoints.map((e) => (
              <tr key={e.endpoint_id}>
                <td className="px-4 py-3">
                  <div className="font-medium text-slate-900">{name(e)}</div>
                  <div className="text-xs text-slate-500">{e.endpoint_status}</div>
                </td>
                <td className="px-4 py-3">
                  <Pill style={STATE_STYLE[e.state]}>{WC_STATE_LABELS[e.state]}</Pill>
                  {e.last_report && (
                    <div className="mt-0.5 text-xs text-slate-500">
                      {time(e.last_report.occurred_at)}{e.last_report.status_reason ? ` · ${WC_REASON_LABELS[e.last_report.status_reason]}` : ''}
                    </div>
                  )}
                </td>
                <td className="px-4 py-3 text-xs text-slate-700">
                  {e.policy ? (
                    <>
                      <div>{e.policy.name} · v{e.policy.version}</div>
                      <div className="text-slate-500">{e.policy.enabled ? `enabled, ${e.policy.settings?.mode === 'blackout' ? 'blackout' : 'log only'}` : 'disabled'}{e.policy.acknowledged_at ? '' : ' · not yet acknowledged by the agent'}</div>
                    </>
                  ) : 'none'}
                </td>
                <td className="px-4 py-3 text-xs text-slate-700">{e.policy ? percent(e.policy.settings.confidence_threshold) || 'model default' : '—'}</td>
                <td className="px-4 py-3 text-xs text-slate-700">
                  {e.last_report?.model_name || '—'}
                  {e.last_report?.supported_classes && <div className="text-slate-500">detects: {e.last_report.supported_classes.join(', ')}</div>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

function EventDetail({ id }) {
  const { data, error, loading } = useLoaded(fetchWebcamEvent, id, 0);
  if (loading) return <p className="text-xs text-slate-400">Loading...</p>;
  if (error) return <p className="text-xs text-red-600">Failed to load this event: {error}</p>;
  const { event: e, incident, alerts, risk } = data;
  return (
    <div className="grid gap-4 text-xs sm:grid-cols-3">
      <Detail title="Event">
        <Row k="Event ID" v={e.event_id} />
        <Row k="Happened" v={time(e.occurred_at)} />
        <Row k="Received" v={time(e.received_at)} />
        <Row k="User" v={e.user_name || 'not known'} />
        <Row k="Windows session" v={e.windows_session_id} />
        <Row k="Reason" v={WC_REASON_LABELS[e.status_reason] || e.status_reason} />
      </Detail>
      <Detail title="Detection">
        <Row k="Class" v={e.detection_class} />
        <Row k="Confidence" v={percent(e.confidence)} />
        <Row k="Seen" v={e.recurrence_count && `${e.recurrence_count} time(s), ${time(e.first_seen_at)} to ${time(e.last_seen_at)}`} />
        <Row k="Webcam" v={e.webcam_device_id} />
        <Row k="Model" v={e.model_name} />
        <Row k="Model version" v={e.model_version} />
        <Row k="Model detects" v={e.supported_classes?.join(', ')} />
      </Detail>
      <Detail title="Policy, incident and risk">
        <Row k="Mode" v={e.mode === 'blackout' ? 'blackout' : 'log only'} />
        {e.screen_blackout !== null && e.screen_blackout !== undefined && <Row k="Screen covered" v={e.screen_blackout ? 'yes' : 'no (overlay unavailable or closed)'} />}
        <Row k="Policy version" v={e.policy_version} />
        <Row k="Policy content" v={e.policy_content_hash && `${e.policy_content_hash.slice(0, 12)}…`} />
        <Row k="Incident" v={incident ? `${incident.summary} (${incident.status.replaceAll('_', ' ')})` : 'none'} />
        {alerts.map((a) => <Row key={a.id} k="Alert" v={`${a.severity}, ${time(a.created_at)}`} />)}
        <Row k="Event risk" v={risk ? (risk.status === 'scored' ? `${risk.score} (${risk.level})` : 'not enough data') : 'not scored'} />
      </Detail>
    </div>
  );
}

function Pill({ style, children }) {
  return <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${style || PLAIN}`}>{children}</span>;
}

function Message({ children }) {
  return <tr><td colSpan={8} className="px-4 py-6 text-center text-slate-400">{children}</td></tr>;
}

function Detail({ title, children }) {
  return (
    <div>
      <p className="mb-1 font-semibold text-slate-700">{title}</p>
      <div className="space-y-0.5">{children}</div>
    </div>
  );
}

function Row({ k, v }) {
  if (v === null || v === undefined || v === '') return null;
  return (
    <div>
      <span className="text-slate-400">{k}: </span>
      <span className="break-words">{String(v)}</span>
    </div>
  );
}

function Field({ label, children }) {
  return <label className="flex flex-col gap-1 text-xs font-medium text-slate-500">{label}{children}</label>;
}

function Th({ children }) {
  return <th className="px-4 py-3 text-left text-xs font-semibold uppercase tracking-wide text-slate-500">{children}</th>;
}

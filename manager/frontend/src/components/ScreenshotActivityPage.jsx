import { Fragment, useEffect, useMemo, useState } from 'react';
import { fetchScreenshotEvents } from '../lib/api';
import { cachedFirst } from '../lib/cache';
import { useEndpoints } from '../hooks/useEndpoints';
import {
  screenshotQuery, SS_APP_LABELS, SS_DECISION_LABELS, SS_EMPTY_FILTERS, SS_ENFORCEMENT_LABELS, SS_EVENT_LABELS, SS_FAILURE_LABELS,
  SS_SHORTCUT_LABELS, SS_SOURCE_LABELS,
} from '../lib/screenshotConfig';

const PAGE_SIZE = 50;
const label = (v) => (v ? String(v).replaceAll('_', ' ') : v);
const STATUS_STYLE = { confirmed: 'bg-red-100 text-red-800', suspected: 'bg-amber-100 text-amber-800', observed: 'bg-slate-100 text-slate-700' };
const DECISION_STYLE = { block: 'bg-red-100 text-red-800', would_block: 'bg-orange-100 text-orange-800', alert: 'bg-amber-100 text-amber-800', allow: 'bg-slate-100 text-slate-700' };
const ENFORCEMENT_STYLE = { failed: 'text-red-700', unsupported: 'text-slate-500', confirmed: 'text-emerald-700', unverified: 'text-amber-700', not_requested: 'text-slate-500' };

export default function ScreenshotActivityPage() {
  const { endpoints } = useEndpoints();
  const [filters, setFilters] = useState(SS_EMPTY_FILTERS);
  const [applied, setApplied] = useState(SS_EMPTY_FILTERS);
  const [page, setPage] = useState(1);
  const [entries, setEntries] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [expanded, setExpanded] = useState(null);
  const [reload, setReload] = useState(0);

  const endpointById = useMemo(() => new Map(endpoints.map((e) => [e.id, e.display_name || e.hostname])), [endpoints]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    cachedFirst(fetchScreenshotEvents(screenshotQuery(applied, page, PAGE_SIZE)), (result) => {
        if (cancelled) return;
        setEntries(result.data);
        setTotal(result.total);
        setLoading(false);
      })
      .catch((err) => {
        if (!cancelled) setError(err.message);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [applied, page, reload]);

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const select = (key, options) => (
    <select value={filters[key]} onChange={(e) => setFilters((f) => ({ ...f, [key]: e.target.value }))} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
      <option value="">All</option>
      {Object.entries(options).map(([value, text]) => <option key={value} value={value}>{text}</option>)}
    </select>
  );

  return (
    <div className="space-y-3">
      <h2 className="text-lg font-semibold text-slate-900">Screenshot Activity</h2>
      <p className="text-xs text-slate-400">
        Capture shortcuts, screenshot tools and clipboard images the agents saw, and how they were correlated. Metadata only: no screenshot,
        image, clipboard text or window title is ever uploaded. A {'"'}possible screenshot{'"'} is a correlation, not proof; {'"'}confirmed{'"'}
        enforcement means the agent saw the result. Screenshots taken by other means (phones, remote sessions, elevated windows) may not appear.
      </p>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          setPage(1);
          setApplied({ ...filters });
        }}
        className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3"
      >
        <Field label="Endpoint">
          <select value={filters.endpoint_id} onChange={(e) => setFilters((f) => ({ ...f, endpoint_id: e.target.value }))} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
            <option value="">All endpoints</option>
            {endpoints.map((e) => <option key={e.id} value={e.id}>{e.display_name || e.hostname}</option>)}
          </select>
        </Field>
        <Field label="User">
          <input value={filters.user_name} onChange={(e) => setFilters((f) => ({ ...f, user_name: e.target.value }))} placeholder="user"
            className="w-32 rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
        </Field>
        <Field label="Event">{select('event_type', SS_EVENT_LABELS)}</Field>
        <Field label="Source">{select('detection_source', SS_SOURCE_LABELS)}</Field>
        <Field label="Decision">{select('decision', SS_DECISION_LABELS)}</Field>
        <Field label="Enforcement">{select('enforcement_status', SS_ENFORCEMENT_LABELS)}</Field>
        <Field label="Application">{select('app_key', { ...SS_APP_LABELS, custom: 'Custom (policy rule)' })}</Field>
        <Field label="From"><input type="date" value={filters.from} onChange={(e) => setFilters((f) => ({ ...f, from: e.target.value }))} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm" /></Field>
        <Field label="To"><input type="date" value={filters.to} onChange={(e) => setFilters((f) => ({ ...f, to: e.target.value }))} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm" /></Field>
        <button type="submit" className="rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800">Apply</button>
        <button type="button" className="px-2 py-2 text-sm text-slate-500 hover:text-slate-800"
          onClick={() => { setFilters(SS_EMPTY_FILTERS); setPage(1); setApplied({ ...SS_EMPTY_FILTERS }); }}>
          Clear
        </button>
      </form>

      {error && (
        <p className="text-sm text-red-600">
          Failed to load screenshot activity: {error}{' '}
          <button type="button" className="font-medium underline" onClick={() => setReload((n) => n + 1)}>Retry</button>
        </p>
      )}

      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50">
            <tr>
              <Th>Time</Th>
              <Th>Endpoint / user</Th>
              <Th>Event</Th>
              <Th>Evidence</Th>
              <Th>Decision</Th>
              <Th>Enforcement</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 bg-white">
            {!loading && !error && entries.length === 0 && (
              <tr><td colSpan={6} className="px-4 py-6 text-center text-slate-400">No screenshot activity for these filters.</td></tr>
            )}
            {loading && <tr><td colSpan={6} className="px-4 py-6 text-center text-slate-400">Loading...</td></tr>}
            {!loading && entries.map((e) => (
              <Fragment key={e.id}>
                <tr className="cursor-pointer hover:bg-slate-50" onClick={() => setExpanded(expanded === e.id ? null : e.id)}>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">{new Date(e.occurred_at).toLocaleString()}</td>
                  <td className="px-4 py-3">
                    <div className="font-medium text-slate-900">{e.endpoints?.display_name || e.endpoints?.hostname || endpointById.get(e.endpoint_id) || '—'}</div>
                    <div className="text-xs text-slate-500">{e.user_name || 'unknown user'}</div>
                  </td>
                  <td className="px-4 py-3">
                    <div className="text-slate-900">{SS_EVENT_LABELS[e.event_type]}</div>
                    <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${STATUS_STYLE[e.detection_status]}`}>
                      {e.detection_status} · {e.confidence}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-700">
                    {e.shortcut && <div>{SS_SHORTCUT_LABELS[e.shortcut]}</div>}
                    {(e.app_name || e.app_key) && <div>{e.app_name || SS_APP_LABELS[e.app_key] || e.app_key}{e.process_name ? ` (${e.process_name})` : ''}</div>}
                    {e.image_format && <div>{e.image_format.toUpperCase()} {e.image_width}×{e.image_height}</div>}
                    {(e.sensitive_categories || []).length > 0 && <div className="text-red-700">sensitive: {e.sensitive_categories.join(', ')}</div>}
                  </td>
                  <td className="px-4 py-3">
                    <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${DECISION_STYLE[e.decision]}`}>{SS_DECISION_LABELS[e.decision]}</span>
                    {e.alert && <div className="mt-0.5 text-xs text-amber-700">alerted</div>}
                  </td>
                  <td className={`px-4 py-3 text-xs ${ENFORCEMENT_STYLE[e.enforcement_status]}`}>
                    {e.enforcement_action !== 'none' && <div className="text-slate-500">{label(e.enforcement_action)}</div>}
                    {SS_ENFORCEMENT_LABELS[e.enforcement_status]}
                    {e.failure_reason && <div>{SS_FAILURE_LABELS[e.failure_reason]}</div>}
                  </td>
                </tr>
                {expanded === e.id && (
                  <tr className="bg-slate-50">
                    <td colSpan={6} className="px-4 py-3">
                      <div className="grid gap-4 text-xs sm:grid-cols-3">
                        <Detail title="Detection">
                          <Row k="Source" v={SS_SOURCE_LABELS[e.detection_source]} />
                          <Row k="Signals" v={(e.signals || []).join(', ')} />
                          <Row k="Correlation" v={e.correlation_id} />
                          <Row k="Window" v={e.correlation_window_seconds && `${e.correlation_window_seconds} s`} />
                          <Row k="Session" v={e.session_id} />
                          <Row k="Foreground app" v={e.foreground_process} />
                          <Row k="Clipboard owner" v={e.clipboard_owner_process} />
                          {e.input_injected && <Row k="Input" v="synthetic (injected) keystroke" />}
                        </Detail>
                        <Detail title="Application">
                          <Row k="Matched by" v={label(e.app_match_basis)} />
                          <Row k="Original file" v={e.original_filename} />
                          <Row k="Product" v={e.product_name} />
                          <Row k="Company" v={e.company_name} />
                          <Row k="Version" v={e.file_version} />
                          <Row k="Signature" v={e.signature_status && `${e.signature_status}${e.signer ? ` (${e.signer})` : ''}`} />
                          <Row k="SHA-256" v={e.sha256} />
                          {e.already_running && <Row k="Seen" v="already running when monitoring started" />}
                        </Detail>
                        <Detail title="Policy and enforcement">
                          <Row k="Policy" v={label(e.policy_type)} />
                          <Row k="Reason" v={label(e.decision_reason)} />
                          <Row k="Mode" v={label(e.enforcement_mode)} />
                          <Row k="Sensitivity" v={e.sensitive_status && `${label(e.sensitive_status)}${e.sensitive_confidence != null ? ` (${e.sensitive_confidence})` : ''}`} />
                          <Row k="Policy hash" v={e.policy_hash && `${e.policy_hash.slice(0, 12)}…`} />
                        </Detail>
                      </div>
                    </td>
                  </tr>
                )}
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

function Field({ label: text, children }) {
  return (
    <label className="flex flex-col gap-1 text-xs font-medium text-slate-500">
      {text}
      {children}
    </label>
  );
}

function Th({ children }) {
  return <th className="px-4 py-3 text-left text-xs font-semibold uppercase tracking-wide text-slate-500">{children}</th>;
}

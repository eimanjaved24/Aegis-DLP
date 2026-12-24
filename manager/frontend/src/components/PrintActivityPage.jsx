import { Fragment, useEffect, useMemo, useState } from 'react';
import { fetchPrintEvents } from '../lib/api';
import { cachedFirst } from '../lib/cache';
import { useEndpoints } from '../hooks/useEndpoints';
import { PRINT_DESTINATIONS } from '../lib/printConfig';

const PAGE_SIZE = 50;

const OUTCOME_LABELS = {
  allowed: 'Allowed',
  blocked: 'Blocked',
  attempted: 'Block attempted -- may have printed',
};
const OUTCOME_CLASSES = {
  allowed: 'bg-slate-100 text-slate-700',
  blocked: 'bg-emerald-100 text-emerald-800',
  attempted: 'bg-red-100 text-red-700',
};
const VERDICT_LABELS = {
  sensitive: 'Sensitive',
  suspicious: 'Suspicious',
  low_risk: 'Low risk',
  clean: 'Clean',
  unclassified: 'Not inspected',
};
const BAND_CLASSES = {
  critical: 'bg-red-100 text-red-700',
  high: 'bg-orange-100 text-orange-700',
  medium: 'bg-amber-100 text-amber-700',
  low: 'bg-slate-100 text-slate-600',
};
const INSPECTION_LABELS = {
  inspected: 'Inspected',
  partially_inspected: 'Partially inspected',
  unsupported_format: 'Unsupported format',
  source_unavailable: 'Spool data unavailable',
  inspection_failed: 'Inspection failed',
  not_enabled: 'Inspection off',
};
const ENFORCEMENT_LABELS = {
  not_requested: '—',
  succeeded: 'Deleted (confirmed)',
  failed: 'Deletion failed',
  unconfirmed: 'Not confirmed',
  too_late: 'Too late',
};
const DESTINATION_LABELS = Object.fromEntries(PRINT_DESTINATIONS.map((d) => [d.value, d.label]));
const label = (s) => (s ? s.replace(/_/g, ' ') : '—');

const EMPTY_FILTERS = { endpoint_id: '', outcome: '', verdict: '', destination_type: '', from: '', to: '' };

// Print jobs reported by the agents (monitor_printing / block_sensitive_printing
// / legacy block_printing). Findings are masked values; document text is
// never uploaded. Older agents' rows carry only the original fields.
export default function PrintActivityPage() {
  const { endpoints } = useEndpoints();
  const [filters, setFilters] = useState(EMPTY_FILTERS);
  const [appliedFilters, setAppliedFilters] = useState(EMPTY_FILTERS);
  const [page, setPage] = useState(1);
  const [entries, setEntries] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [expanded, setExpanded] = useState(null);

  const endpointById = useMemo(() => new Map(endpoints.map((e) => [e.id, e.display_name || e.hostname])), [endpoints]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    cachedFirst(fetchPrintEvents({ ...appliedFilters, page, pageSize: PAGE_SIZE }), (result) => {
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
  }, [appliedFilters, page]);

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const select = (key, options, all = 'All') => (
    <select value={filters[key]} onChange={(e) => setFilters((f) => ({ ...f, [key]: e.target.value }))} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
      <option value="">{all}</option>
      {Object.entries(options).map(([value, text]) => <option key={value} value={value}>{text}</option>)}
    </select>
  );

  return (
    <div className="space-y-3">
      <h2 className="text-lg font-semibold text-slate-900">Print Activity</h2>
      <p className="text-xs text-slate-400">
        Every print job the agents logged. {'"'}Blocked{'"'} means Windows confirmed the job was deleted before it started
        printing; {'"'}Block attempted{'"'} means a block was decided but deletion failed, could not be confirmed, or came
        after printing had started. Spooler-based blocking can&apos;t guarantee nothing reached the printer.
      </p>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          setPage(1);
          setAppliedFilters({ ...filters }); // a new object: Apply re-queries even when nothing changed
        }}
        className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3"
      >
        <Field label="Endpoint">
          <select value={filters.endpoint_id} onChange={(e) => setFilters((f) => ({ ...f, endpoint_id: e.target.value }))} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
            <option value="">All endpoints</option>
            {endpoints.map((e) => <option key={e.id} value={e.id}>{e.display_name || e.hostname}</option>)}
          </select>
        </Field>
        <Field label="Outcome">{select('outcome', OUTCOME_LABELS)}</Field>
        <Field label="Content">{select('verdict', VERDICT_LABELS)}</Field>
        <Field label="Destination">{select('destination_type', DESTINATION_LABELS)}</Field>
        <Field label="From">
          <input type="date" value={filters.from} onChange={(e) => setFilters((f) => ({ ...f, from: e.target.value }))} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
        </Field>
        <Field label="To">
          <input type="date" value={filters.to} onChange={(e) => setFilters((f) => ({ ...f, to: e.target.value }))} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
        </Field>
        <button type="submit" className="rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800">Apply</button>
        <button
          type="button"
          onClick={() => {
            setFilters(EMPTY_FILTERS);
            setAppliedFilters(EMPTY_FILTERS);
            setPage(1);
          }}
          className="rounded-md px-3 py-2 text-sm font-medium text-slate-500 hover:bg-slate-100"
        >
          Clear
        </button>
      </form>

      {error && <p className="text-sm text-red-600">Failed to load print activity: {error}</p>}

      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50">
            <tr>
              <Th>Time</Th>
              <Th>Endpoint / user</Th>
              <Th>Printer / destination</Th>
              <Th>Document</Th>
              <Th>Content</Th>
              <Th>Decision</Th>
              <Th>Outcome</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 bg-white">
            {!loading && entries.length === 0 && (
              <tr><td colSpan={7} className="px-4 py-6 text-center text-slate-400">No print jobs for these filters.</td></tr>
            )}
            {loading && (
              <tr><td colSpan={7} className="px-4 py-6 text-center text-slate-400">Loading...</td></tr>
            )}
            {!loading && entries.map((e) => (
              <Fragment key={e.id}>
                <tr className="cursor-pointer hover:bg-slate-50" onClick={() => setExpanded(expanded === e.id ? null : e.id)}>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">{new Date(e.occurred_at).toLocaleString()}</td>
                  <td className="px-4 py-3">
                    <div className="font-medium text-slate-900">{e.endpoints?.display_name || e.endpoints?.hostname || endpointById.get(e.endpoint_id) || '—'}</div>
                    <div className="text-xs text-slate-500">{e.user_name || '—'}</div>
                  </td>
                  <td className="px-4 py-3">
                    <div className="text-slate-800">{e.printer_name}</div>
                    <div className="text-xs text-slate-500">{e.destination_type ? DESTINATION_LABELS[e.destination_type] : '—'}</div>
                  </td>
                  <td className="max-w-xs px-4 py-3">
                    <div className="truncate text-slate-800" title={e.document_name || ''}>{e.document_name || '(untitled)'}</div>
                    <div className="text-xs text-slate-500">
                      {e.page_count ? `${e.page_count} page(s)` : 'pages unknown'}
                      {e.document_meta?.copies > 1 ? `, ${e.document_meta.copies} copies` : ''}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    {e.verdict ? (
                      <>
                        <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${BAND_CLASSES[e.risk_band] || BAND_CLASSES.low}`}>
                          {VERDICT_LABELS[e.verdict]} · {e.risk_score}
                        </span>
                        <div className="mt-1 text-xs text-slate-500">{INSPECTION_LABELS[e.inspection_status]}</div>
                      </>
                    ) : <span className="text-xs text-slate-400">not reported (older agent)</span>}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-600">
                    {e.decision ? (
                      <>
                        <div className="font-medium">{e.decision === 'block' ? (e.would_block ? 'Would block (blocking off)' : 'Block') : 'Allow'}</div>
                        <div>{label(e.decision_reason)}</div>
                      </>
                    ) : '—'}
                  </td>
                  <td className="px-4 py-3">
                    <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${OUTCOME_CLASSES[e.outcome]}`}>{OUTCOME_LABELS[e.outcome] || e.outcome}</span>
                    {e.enforcement_result && e.enforcement_result !== 'not_requested' && (
                      <div className="mt-1 text-xs text-slate-500">{ENFORCEMENT_LABELS[e.enforcement_result]}</div>
                    )}
                  </td>
                </tr>
                {expanded === e.id && e.event_id && (
                  <tr className="bg-slate-50">
                    <td colSpan={7} className="px-4 py-3 text-xs text-slate-600">
                      <div className="grid gap-3 md:grid-cols-3">
                        <Detail title="Printer">
                          <Row k="Driver" v={e.printer_meta?.driver_name} />
                          <Row k="Port" v={e.printer_meta?.port_name} />
                          <Row k="Port monitor" v={e.printer_meta?.port_monitor} />
                          <Row k="Server / share" v={[e.printer_meta?.server_name, e.printer_meta?.share_name].filter(Boolean).join(' / ')} />
                          <Row k="Destination" v={`${label(e.destination_type)} (${e.destination_confidence} confidence)`} />
                          <Row k="Evidence" v={e.destination_evidence} />
                        </Detail>
                        <Detail title="Job">
                          <Row k="Job id" v={e.job_id} />
                          <Row k="Submitted" v={e.submitted_at && new Date(e.submitted_at).toLocaleString()} />
                          <Row k="Size" v={e.document_meta?.size_bytes && `${e.document_meta.size_bytes} bytes`} />
                          <Row k="Spool format" v={e.document_meta?.spool_format} />
                          <Row k="Submitted from" v={e.user_context?.submitting_machine} />
                          <Row k="Session" v={e.user_context?.session_id != null ? `${e.user_context.session_id} (${label(e.user_context.session_attribution)})` : label(e.user_context?.session_attribution)} />
                          <Row k="Application" v={e.user_context?.application || 'not reported by Windows (application rules are not supported)'} />
                          <Row k="Source file" v="not reported by the spooler" />
                        </Detail>
                        <Detail title="Inspection, risk and enforcement">
                          <Row k="Inspection" v={`${INSPECTION_LABELS[e.inspection_status]}${e.inspection_detail ? ` -- ${e.inspection_detail}` : ''}`} />
                          {(e.findings || []).map((f) => (
                            <Row key={`${f.detector}-${f.masked_value}`} k={label(f.detector)} v={`${f.masked_value}${f.count > 1 ? ` ×${f.count}` : ''} (confidence ${f.confidence})`} />
                          ))}
                          {(e.risk_reasons || []).map((r) => <Row key={r.code} k={`+${r.points}`} v={r.description} />)}
                          <Row k="Rule" v={e.matched_rule} />
                          <Row k="Policy" v={label(e.policy_source)} />
                          <Row k="Hold" v={label(e.hold_result)} />
                          <Row k="Enforcement" v={e.enforcement_detail} />
                          {e.possible_leakage && <p className="font-medium text-red-700">Some output may have reached the printer.</p>}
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

      {totalPages > 1 && (
        <div className="flex items-center justify-between text-sm text-slate-600">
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

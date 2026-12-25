import { useEffect, useState } from 'react';
import { fetchEmailDlpEvents } from '../lib/api';
import { cachedFirst } from '../lib/cache';
import { ED_CHANNEL_LABELS, ED_DECISION_LABELS, ED_DETECTION_LABELS, ED_EMPTY_FILTERS, ED_HOW_IT_WORKS } from '../lib/emailDlpConfig';

const PAGE_SIZE = 50;
const DECISION_STYLE = {
  quarantined: 'bg-red-50 text-red-700',
  blocked: 'bg-red-50 text-red-700',
  alerted: 'bg-amber-50 text-amber-800',
  released: 'bg-slate-100 text-slate-600',
};
const INPUT = 'mt-1 block rounded-md border border-slate-300 px-2 py-1.5 text-sm';

// Outbound email DLP (migrations 0074, 0083): one row per scanned outgoing message
// that held sensitive data. Metadata only: domains, finding types, masked
// samples and the decision.
export default function EmailDlpPage() {
  const [filters, setFilters] = useState(ED_EMPTY_FILTERS);
  const [applied, setApplied] = useState(ED_EMPTY_FILTERS);
  const [page, setPage] = useState(1);
  const [state, setState] = useState({ loading: true, rows: [], total: 0 });

  useEffect(() => {
    let live = true;
    setState((s) => ({ ...s, loading: true, error: null }));
    const query = { page, pageSize: PAGE_SIZE };
    for (const [k, v] of Object.entries(applied)) if (v) query[k] = k === 'from' || k === 'to' ? new Date(v).toISOString() : v;
    cachedFirst(fetchEmailDlpEvents(query), (r) => live && setState({ loading: false, rows: r.data, total: r.total }))
      .catch((e) => live && setState({ loading: false, rows: [], total: 0, error: e.message }));
    return () => { live = false; };
  }, [applied, page]);

  const pages = Math.max(1, Math.ceil(state.total / PAGE_SIZE));
  const set = (k, v) => setFilters((f) => ({ ...f, [k]: v }));

  return (
    <div className="space-y-3">
      <h2 className="text-lg font-semibold text-slate-900">Email DLP</h2>
      <p className="text-xs text-slate-500">{ED_HOW_IT_WORKS}</p>

      <form
        onSubmit={(e) => { e.preventDefault(); setPage(1); setApplied(filters); }}
        className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3"
      >
        <label className="text-xs font-medium text-slate-700">
          Decision
          <select value={filters.decision} onChange={(e) => set('decision', e.target.value)} className={INPUT}>
            <option value="">Any</option>
            {Object.entries(ED_DECISION_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
        </label>
        <label className="text-xs font-medium text-slate-700">
          Channel
          <select value={filters.channel} onChange={(e) => set('channel', e.target.value)} className={INPUT}>
            <option value="">Any</option>
            {Object.entries(ED_CHANNEL_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
        </label>
        <label className="text-xs font-medium text-slate-700">
          Sensitive data
          <select value={filters.detection_type} onChange={(e) => set('detection_type', e.target.value)} className={INPUT}>
            <option value="">Any</option>
            {Object.entries(ED_DETECTION_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
        </label>
        <label className="text-xs font-medium text-slate-700">
          Recipient domain
          <input value={filters.domain} onChange={(e) => set('domain', e.target.value)} placeholder="example.com" className={INPUT} />
        </label>
        <label className="text-xs font-medium text-slate-700">
          From
          <input type="date" value={filters.from} onChange={(e) => set('from', e.target.value)} className={INPUT} />
        </label>
        <label className="text-xs font-medium text-slate-700">
          To
          <input type="date" value={filters.to} onChange={(e) => set('to', e.target.value)} className={INPUT} />
        </label>
        <button type="submit" className="rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white">Apply</button>
      </form>

      {state.error && <p className="text-sm text-red-600">{state.error}</p>}
      {state.loading && <p className="text-sm text-slate-400">Loading…</p>}
      {!state.loading && state.rows.length === 0 && !state.error && (
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-6 text-center text-sm text-slate-400">
          No outbound messages with sensitive data in this range.
        </div>
      )}
      {state.rows.length > 0 && (
        <div className="overflow-x-auto rounded-lg border border-slate-200">
          <table className="min-w-full divide-y divide-slate-200 text-sm">
            <thead className="bg-slate-50 text-left text-xs font-semibold uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-3 py-2">When</th><th className="px-3 py-2">Endpoint</th><th className="px-3 py-2">Channel</th><th className="px-3 py-2">Decision</th>
                <th className="px-3 py-2">Sensitive data</th><th className="px-3 py-2">Untrusted recipients</th>
                <th className="px-3 py-2">Sender notified</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 bg-white">
              {state.rows.map((r) => (
                <tr key={r.id} className="align-top">
                  <td className="whitespace-nowrap px-3 py-2 text-slate-600">{new Date(r.occurred_at).toLocaleString()}</td>
                  <td className="px-3 py-2 text-slate-600">{r.endpoints?.display_name || r.endpoints?.hostname || r.endpoint_id.slice(0, 8)}</td>
                  <td className="whitespace-nowrap px-3 py-2 text-slate-600">{ED_CHANNEL_LABELS[r.channel] || ED_CHANNEL_LABELS.pickup_folder}</td>
                  <td className="px-3 py-2">
                    <span className={`rounded px-2 py-0.5 text-xs font-medium ${DECISION_STYLE[r.decision] || ''}`}>{ED_DECISION_LABELS[r.decision] || r.decision}</span>
                  </td>
                  <td className="px-3 py-2 text-slate-600">
                    {(r.findings || []).map((f) => (
                      <div key={f.type}>{ED_DETECTION_LABELS[f.type] || f.type} ×{f.count}{f.sample ? <span className="ml-1 font-mono text-xs text-slate-400">{f.sample}</span> : null}</div>
                    ))}
                  </td>
                  <td className="px-3 py-2 text-slate-600">
                    {r.untrusted_domains.length ? r.untrusted_domains.join(', ') : <span className="text-slate-400">none ({r.recipient_domains.join(', ')})</span>}
                  </td>
                  <td className="px-3 py-2 text-slate-600">{r.channel === 'gmail_web' ? <span className="text-slate-400">shown in Gmail</span> : r.sender_notified ? 'Yes' : 'No'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {state.total > PAGE_SIZE && (
        <div className="flex items-center justify-end gap-2 text-sm">
          <button type="button" disabled={page <= 1} onClick={() => setPage((p) => p - 1)} className="rounded border px-2 py-1 disabled:opacity-40">Previous</button>
          <span className="text-slate-500">Page {page} of {pages}</span>
          <button type="button" disabled={page >= pages} onClick={() => setPage((p) => p + 1)} className="rounded border px-2 py-1 disabled:opacity-40">Next</button>
        </div>
      )}
    </div>
  );
}

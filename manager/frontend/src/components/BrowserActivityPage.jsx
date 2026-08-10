import { useEffect, useMemo, useState } from 'react';
import { fetchBrowserUploadEvents } from '../lib/api';
import { useEndpoints } from '../hooks/useEndpoints';

const PAGE_SIZE = 50;

const CONFIDENCE_LABELS = {
  low: 'Low',
  medium: 'Medium',
  high: 'High',
};

// Deliberately muted, not red/green traffic-light colors -- every row here
// is a heuristic guess, not a confirmed event, and "confirmed-looking"
// colors would misrepresent that (see the banner below and the root
// README's "8. Browser upload detection" section).
const CONFIDENCE_BADGE_CLASSES = {
  low: 'bg-slate-100 text-slate-600',
  medium: 'bg-amber-100 text-amber-700',
  high: 'bg-orange-100 text-orange-700',
};

const EMPTY_FILTERS = { endpoint_id: '', confidence: '', from: '', to: '' };

export default function BrowserActivityPage() {
  const { endpoints } = useEndpoints();
  const [filters, setFilters] = useState(EMPTY_FILTERS);
  const [appliedFilters, setAppliedFilters] = useState(EMPTY_FILTERS);
  const [page, setPage] = useState(1);
  const [entries, setEntries] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const endpointById = useMemo(() => {
    const map = new Map();
    for (const e of endpoints) map.set(e.id, e.display_name || e.hostname);
    return map;
  }, [endpoints]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    fetchBrowserUploadEvents({ ...appliedFilters, page, pageSize: PAGE_SIZE })
      .then((result) => {
        if (cancelled) return;
        setEntries(result.data);
        setTotal(result.total);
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

  function applyFilters(e) {
    e.preventDefault();
    setPage(1);
    setAppliedFilters(filters);
  }

  function clearFilters() {
    setFilters(EMPTY_FILTERS);
    setAppliedFilters(EMPTY_FILTERS);
    setPage(1);
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-slate-900">Browser Activity</h2>
      </div>
      <p className="text-xs text-slate-400">
        Heuristic detection only -- nothing here is confirmed, and nothing here is blocked. Each row means a
        monitored-extension filename was sitting in a browser's file-picker dialog when it closed, which can
        happen on Cancel as well as Open (Windows doesn't reliably expose which one occurred here -- see the
        root README). Treat this as "worth a closer look," not as proof an upload happened. A Destination
        domain and "High" confidence mean the browser's address bar was showing a known cloud-storage/
        file-transfer domain at that same moment -- a second signal pointing the same way, still not
        confirmation.
      </p>

      <form onSubmit={applyFilters} className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3">
        <Field label="Endpoint">
          <select
            value={filters.endpoint_id}
            onChange={(e) => setFilters((f) => ({ ...f, endpoint_id: e.target.value }))}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          >
            <option value="">All endpoints</option>
            {endpoints.map((e) => (
              <option key={e.id} value={e.id}>
                {e.display_name || e.hostname}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Confidence">
          <select
            value={filters.confidence}
            onChange={(e) => setFilters((f) => ({ ...f, confidence: e.target.value }))}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          >
            <option value="">All</option>
            {Object.entries(CONFIDENCE_LABELS).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        </Field>
        <Field label="From">
          <input
            type="date"
            value={filters.from}
            onChange={(e) => setFilters((f) => ({ ...f, from: e.target.value }))}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          />
        </Field>
        <Field label="To">
          <input
            type="date"
            value={filters.to}
            onChange={(e) => setFilters((f) => ({ ...f, to: e.target.value }))}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          />
        </Field>
        <button type="submit" className="rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800">
          Apply
        </button>
        <button type="button" onClick={clearFilters} className="rounded-md px-3 py-2 text-sm font-medium text-slate-500 hover:bg-slate-100">
          Clear
        </button>
      </form>

      {error && <p className="text-sm text-red-600">Failed to load browser activity: {error}</p>}

      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50">
            <tr>
              <Th>Endpoint</Th>
              <Th>User</Th>
              <Th>Browser</Th>
              <Th>File</Th>
              <Th>Destination</Th>
              <Th>Confidence</Th>
              <Th>Time</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 bg-white">
            {!loading && entries.length === 0 && (
              <tr>
                <td colSpan={7} className="px-4 py-6 text-center text-slate-400">
                  No browser activity detections for these filters.
                </td>
              </tr>
            )}
            {loading && (
              <tr>
                <td colSpan={7} className="px-4 py-6 text-center text-slate-400">
                  Loading...
                </td>
              </tr>
            )}
            {!loading &&
              entries.map((entry) => (
                <tr key={entry.id} className="hover:bg-slate-50">
                  <td className="whitespace-nowrap px-4 py-3 font-medium text-slate-900">
                    {entry.endpoints?.display_name || entry.endpoints?.hostname || endpointById.get(entry.endpoint_id) || '—'}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">{entry.endpoints?.logged_in_user || '—'}</td>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">{entry.browser_process_name}</td>
                  <td className="max-w-xs truncate px-4 py-3 text-slate-600" title={entry.notes}>
                    {entry.selected_file_name || entry.selected_file_path || '—'}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                    {entry.corroborating_domain ? (
                      <span title="Corroborated by the browser's address bar at the same moment -- see the row's confidence tooltip">{entry.corroborating_domain}</span>
                    ) : (
                      <span className="text-slate-300">—</span>
                    )}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <span
                      className={`rounded-full px-2 py-0.5 text-xs font-medium ${
                        CONFIDENCE_BADGE_CLASSES[entry.confidence] || 'bg-slate-100 text-slate-600'
                      }`}
                      title={entry.notes}
                    >
                      {CONFIDENCE_LABELS[entry.confidence] || entry.confidence}
                    </span>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                    {new Date(entry.occurred_at).toLocaleString()}
                  </td>
                </tr>
              ))}
          </tbody>
        </table>
      </div>

      {totalPages > 1 && (
        <div className="flex items-center justify-between text-sm text-slate-600">
          <button
            type="button"
            disabled={page <= 1}
            onClick={() => setPage((p) => p - 1)}
            className="rounded-md border border-slate-300 px-3 py-1.5 disabled:opacity-50"
          >
            Previous
          </button>
          <span>
            Page {page} of {totalPages}
          </span>
          <button
            type="button"
            disabled={page >= totalPages}
            onClick={() => setPage((p) => p + 1)}
            className="rounded-md border border-slate-300 px-3 py-1.5 disabled:opacity-50"
          >
            Next
          </button>
        </div>
      )}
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
  return (
    <th className="px-4 py-3 text-left text-xs font-semibold uppercase tracking-wide text-slate-500">
      {children}
    </th>
  );
}
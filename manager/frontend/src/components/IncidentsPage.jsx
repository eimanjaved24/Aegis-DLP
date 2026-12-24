import { useEffect, useMemo, useState } from 'react';
import { fetchIncidents } from '../lib/api';
import { cachedFirst } from '../lib/cache';
import { useEndpoints } from '../hooks/useEndpoints';
import IncidentDetailModal from './IncidentDetailModal';
import { SOURCE_LABELS, STATUS_LABELS, ACTION_LABELS } from './incidentLabels';

const PAGE_SIZE = 50;

const STATUS_STYLES = {
  open: 'bg-slate-100 text-slate-700',
  investigating: 'bg-blue-100 text-blue-700',
  resolved: 'bg-green-100 text-green-700',
  false_positive: 'bg-slate-100 text-slate-500',
};

const EMPTY_FILTERS = { status: '', source: '', endpoint_id: '', from: '', to: '' };

// Admin+ only (GET /api/incidents is requireRole(['admin','super_admin'])
// -- see routes/incidents.js). Paginated, filterable incident list with
// click-through to a triage modal (status change + resolution note). No
// realtime: this is a plain fetch, refreshed on demand (same reasoning as
// File Activity), and incident volume is low.
export default function IncidentsPage() {
  const { endpoints } = useEndpoints();
  const [filters, setFilters] = useState(EMPTY_FILTERS);
  const [appliedFilters, setAppliedFilters] = useState(EMPTY_FILTERS);
  const [page, setPage] = useState(1);
  const [incidents, setIncidents] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [selected, setSelected] = useState(null);
  const [refreshKey, setRefreshKey] = useState(0);

  const endpointById = useMemo(() => {
    const map = new Map();
    for (const e of endpoints) map.set(e.id, e.display_name || e.hostname);
    return map;
  }, [endpoints]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    cachedFirst(fetchIncidents({ ...appliedFilters, page, pageSize: PAGE_SIZE }), (result) => {
        if (cancelled) return;
        setIncidents(result.data);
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
  }, [appliedFilters, page, refreshKey]);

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

  // Refresh the current page after a triage save (the modal already got
  // its PATCH response; re-fetching keeps the sort/filters honest).
  function handleSaved() {
    setRefreshKey((k) => k + 1);
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-slate-900">Incidents</h2>
      </div>
      <p className="text-xs text-slate-400">
        Policy violations reported by the agents and the analysis engine, newest first: USB, file copy,
        clipboard, printing, browser upload, email, phishing, sensitive data, screen, webcam, Bluetooth and
        network. &quot;Correlated activity&quot; links related events into one incident. Select a row to review it.
      </p>

      <form onSubmit={applyFilters} className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3">
        <Field label="Status">
          <select
            value={filters.status}
            onChange={(e) => setFilters((f) => ({ ...f, status: e.target.value }))}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          >
            <option value="">All</option>
            {Object.entries(STATUS_LABELS).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Source">
          <select
            value={filters.source}
            onChange={(e) => setFilters((f) => ({ ...f, source: e.target.value }))}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          >
            <option value="">All</option>
            {Object.entries(SOURCE_LABELS).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        </Field>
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

      {error && <p className="text-sm text-red-600">Failed to load incidents: {error}</p>}

      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50">
            <tr>
              <Th>Endpoint</Th>
              <Th>Source</Th>
              <Th>Summary</Th>
              <Th>Action</Th>
              <Th>Status</Th>
              <Th>Time</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 bg-white">
            {!loading && incidents.length === 0 && (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-slate-400">
                  No incidents for these filters.
                </td>
              </tr>
            )}
            {loading && (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-slate-400">
                  Loading...
                </td>
              </tr>
            )}
            {!loading &&
              incidents.map((incident) => (
                <tr
                  key={incident.id}
                  onClick={() => setSelected(incident)}
                  className="cursor-pointer hover:bg-slate-50"
                >
                  <td className="whitespace-nowrap px-4 py-3 font-medium text-slate-900">
                    {incident.endpoints?.display_name || incident.endpoints?.hostname || endpointById.get(incident.endpoint_id) || '—'}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                    {SOURCE_LABELS[incident.source] || incident.source}
                  </td>
                  <td className="max-w-xs truncate px-4 py-3 text-slate-600" title={incident.summary}>
                    {incident.summary}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                    {ACTION_LABELS[incident.action_taken] || incident.action_taken}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${
                        STATUS_STYLES[incident.status] || STATUS_STYLES.open
                      }`}
                    >
                      {STATUS_LABELS[incident.status] || incident.status}
                    </span>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                    {new Date(incident.created_at).toLocaleString()}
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

      {selected && (
        <IncidentDetailModal
          incident={selected}
          onClose={() => setSelected(null)}
          onSaved={handleSaved}
        />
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

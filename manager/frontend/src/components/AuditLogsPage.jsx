import { useEffect, useState } from 'react';
import { fetchAuditLogIntegrity, fetchAuditLogs } from '../lib/api';
import { cachedFirst } from '../lib/cache';

const PAGE_SIZE = 50;

const ACTION_LABELS = {
  'endpoint.rename': 'Endpoint renamed/regrouped',
  'endpoint.context_update': 'Device importance or owner changed',
  'endpoint.remove': 'Endpoint removed',
  'group.create': 'Group created',
  'group.rename': 'Group renamed',
  'group.remove': 'Group removed',
  'policy.create': 'Policy created',
  'policy.update': 'Policy updated',
  'policy.delete': 'Policy deleted',
  'user.role_change': 'User role changed',
  'enrollment_code.generate': 'Enrollment code generated',
  'incident.update': 'Incident updated',
  'alert.acknowledge': 'Alert acknowledged',
};

const TARGET_LABELS = {
  endpoint: 'Endpoint',
  group: 'Group',
  policy: 'Policy',
  user: 'User',
  enrollment_code: 'Enrollment code',
  incident: 'Incident',
  alert: 'Alert',
};

const EMPTY_FILTERS = { actor: '', action: '', from: '', to: '' };

// Admin/auditor/super_admin only (GET /api/audit-logs is
// requireRole(['admin','auditor','super_admin']) -- see
// routes/auditLogs.js; the App.jsx tab is gated the same way as login
// history). Records every admin console write: who, when, what, target,
// old/new value snapshots, and IP. Click a row to expand the old/new
// diff view.
export default function AuditLogsPage() {
  const [filters, setFilters] = useState(EMPTY_FILTERS);
  const [appliedFilters, setAppliedFilters] = useState(EMPTY_FILTERS);
  const [page, setPage] = useState(1);
  const [entries, setEntries] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [expandedId, setExpandedId] = useState(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    cachedFirst(fetchAuditLogs({ ...appliedFilters, page, pageSize: PAGE_SIZE }), (result) => {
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
        <h2 className="text-lg font-semibold text-slate-900">Audit Log</h2>
        <IntegrityCheck />
      </div>
      <p className="text-xs text-slate-400">
        Every admin console write: who did it, when, what changed, and from where. Agent-side actions
        (policy application, enforcement events) are covered by the incident/event system instead.
      </p>

      <form onSubmit={applyFilters} className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3">
        <Field label="Actor (email)">
          <input
            type="text"
            value={filters.actor}
            onChange={(e) => setFilters((f) => ({ ...f, actor: e.target.value }))}
            placeholder="Partial email match"
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          />
        </Field>
        <Field label="Action">
          <select
            value={filters.action}
            onChange={(e) => setFilters((f) => ({ ...f, action: e.target.value }))}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          >
            <option value="">All</option>
            {Object.entries(ACTION_LABELS).map(([value, label]) => (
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

      {error && <p className="text-sm text-red-600">Failed to load audit log: {error}</p>}

      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50">
            <tr>
              <Th>Time</Th>
              <Th>Actor</Th>
              <Th>Action</Th>
              <Th>Target</Th>
              <Th>IP Address</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 bg-white">
            {!loading && entries.length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-slate-400">
                  No audit log entries for these filters.
                </td>
              </tr>
            )}
            {loading && (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-slate-400">
                  Loading...
                </td>
              </tr>
            )}
            {!loading &&
              entries.map((entry) => {
                const expanded = expandedId === entry.id;
                return (
                  <DiffRow
                    key={entry.id}
                    entry={entry}
                    expanded={expanded}
                    onToggle={() => setExpandedId(expanded ? null : entry.id)}
                  />
                );
              })}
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

// One audit entry: the summary row (click to expand) plus, when expanded,
// a second row spanning the table showing the old/new value diff.
function DiffRow({ entry, expanded, onToggle }) {
  const changes = diffFields(entry.old_value, entry.new_value);

  return (
    <>
      <tr onClick={onToggle} className={`cursor-pointer hover:bg-slate-50 ${expanded ? 'bg-slate-50' : ''}`}>
        <td className="whitespace-nowrap px-4 py-3 text-slate-600">{new Date(entry.created_at).toLocaleString()}</td>
        <td className="whitespace-nowrap px-4 py-3 font-medium text-slate-900">{entry.actor_email}</td>
        <td className="whitespace-nowrap px-4 py-3 text-slate-600">
          {ACTION_LABELS[entry.action] || entry.action}
          <span className="ml-1 text-[10px] text-slate-400">{expanded ? '▲' : '▼'}</span>
        </td>
        <td className="whitespace-nowrap px-4 py-3 text-slate-600">
          {TARGET_LABELS[entry.target_type] || entry.target_type}
          {entry.target_id ? (
            <span className="ml-1 font-mono text-xs text-slate-400" title={entry.target_id}>
              {shortId(entry.target_id)}
            </span>
          ) : null}
        </td>
        <td className="whitespace-nowrap px-4 py-3 text-slate-600">{entry.ip_address || '—'}</td>
      </tr>
      {expanded && (
        <tr>
          <td colSpan={5} className="bg-white px-4 pb-4">
            <div className="rounded-md border border-slate-200 bg-slate-50 p-3">
              {changes.length === 0 ? (
                <p className="text-xs text-slate-400">No field-level changes captured for this entry.</p>
              ) : (
                <table className="min-w-full text-xs">
                  <thead>
                    <tr className="text-left text-slate-400">
                      <th className="py-1 pr-4 font-semibold">Field</th>
                      <th className="py-1 pr-4 font-semibold">Before</th>
                      <th className="py-1 font-semibold">After</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 align-top">
                    {changes.map((c) => (
                      <tr key={c.key}>
                        <td className="whitespace-nowrap py-1.5 pr-4 font-mono text-slate-500">{c.key}</td>
                        <td className="py-1.5 pr-4 text-slate-600">{renderValue(c.old)}</td>
                        <td className="py-1.5 text-slate-900">{renderValue(c.new)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

// Computes the field-level diff between the old/new jsonb snapshots:
//   - create (old null)  -> every field in new, old side empty
//   - delete (new null)  -> every field in old, new side empty
//   - update             -> only fields whose value actually changed
function diffFields(oldValue, newValue) {
  const oldObj = oldValue && typeof oldValue === 'object' ? oldValue : {};
  const newObj = newValue && typeof newValue === 'object' ? newValue : {};

  if (oldValue == null) {
    return Object.keys(newObj).map((key) => ({ key, old: null, new: newObj[key] ?? null }));
  }
  if (newValue == null) {
    return Object.keys(oldObj).map((key) => ({ key, old: oldObj[key] ?? null, new: null }));
  }

  const keys = [...new Set([...Object.keys(oldObj), ...Object.keys(newObj)])];
  return keys
    .filter((key) => JSON.stringify(oldObj[key] ?? null) !== JSON.stringify(newObj[key] ?? null))
    .map((key) => ({ key, old: oldObj[key] ?? null, new: newObj[key] ?? null }));
}

function renderValue(value) {
  if (value === null || value === undefined) {
    return <span className="text-slate-400">null</span>;
  }
  if (typeof value === 'object') {
    return <pre className="max-h-48 overflow-auto whitespace-pre-wrap font-mono text-[11px]">{JSON.stringify(value, null, 2)}</pre>;
  }
  if (typeof value === 'boolean') {
    return <span>{String(value)}</span>;
  }
  return <span>{String(value)}</span>;
}

function shortId(id) {
  if (typeof id !== 'string' || id.length <= 10) return id;
  return `${id.slice(0, 8)}…${id.slice(-4)}`;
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

// Runs the server's hash-chain walk on demand. The log is append-only; this
// shows whether any row was changed or removed outside the database's guard.
function IntegrityCheck() {
  const [state, setState] = useState({ status: 'idle' });

  function run() {
    setState({ status: 'running' });
    fetchAuditLogIntegrity()
      .then((result) => setState({ status: 'done', result }))
      .catch((err) => setState({ status: 'error', message: err.message }));
  }

  let message = null;
  if (state.status === 'done' && state.result.ok) {
    message = (
      <span className="text-xs text-emerald-700">
        Intact: {state.result.checked} entries verified
      </span>
    );
  } else if (state.status === 'done') {
    message = (
      <span className="text-xs font-medium text-red-700">
        Tampering detected at entry #{state.result.firstBadSeq ?? '?'}: {state.result.reason}
      </span>
    );
  } else if (state.status === 'error') {
    message = <span className="text-xs text-red-700">Check failed: {state.message}</span>;
  }

  return (
    <div className="flex items-center gap-2">
      {message}
      <button
        type="button"
        onClick={run}
        disabled={state.status === 'running'}
        className="rounded-md border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
      >
        {state.status === 'running' ? 'Verifying…' : 'Verify integrity'}
      </button>
    </div>
  );
}

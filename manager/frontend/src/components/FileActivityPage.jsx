import { useEffect, useMemo, useState } from 'react';
import { fetchFileEventFilters, fetchFileEvents } from '../lib/api';
import { cachedFirst } from '../lib/cache';
import { useEndpoints } from '../hooks/useEndpoints';

const PAGE_SIZE = 50;

const EVENT_TYPE_LABELS = {
  create: 'Create',
  delete: 'Delete',
  rename: 'Rename',
  modify: 'Modify',
  move: 'Move',
  copy: 'Copy',
};

const LOCATION_LABELS = {
  desktop: 'Desktop',
  downloads: 'Downloads',
  documents: 'Documents',
  network_drive: 'Network drive',
  usb: 'USB',
};

// detected_file_type (migration 0029) is the type identified from the
// file's bytes. Only a disagreement with the extension is worth showing --
// e.g. report.txt that is really an executable. Text, CSV and JSON count as
// one family, so a .txt holding CSV isn't flagged.
const EXPECTED_DETECTED_TYPE = {
  txt: 'text', log: 'text', md: 'text', csv: 'text', json: 'text', xml: 'text',
  pdf: 'pdf', png: 'png', jpg: 'jpeg', jpeg: 'jpeg', gif: 'gif', zip: 'zip',
  docx: 'docx', xlsx: 'xlsx', pptx: 'pptx', doc: 'ole2', xls: 'ole2', ppt: 'ole2', msi: 'ole2',
  exe: 'exe', dll: 'dll',
};
const TEXT_FAMILY = new Set(['text', 'csv', 'json']);

function contentMismatch(entry) {
  const detected = entry.detected_file_type;
  if (!detected || detected === 'unknown' || detected === 'empty') return null;
  const family = TEXT_FAMILY.has(detected) ? 'text' : detected;
  return EXPECTED_DETECTED_TYPE[entry.extension] === family ? null : detected;
}

// Sensitivity (migration 0033): the file's level from its latest PII
// discovery scan. Colours only -- the level values themselves come from the
// API rows.
const SENSITIVITY_STYLES = {
  restricted: 'bg-red-100 text-red-800',
  confidential: 'bg-amber-100 text-amber-800',
  internal: 'bg-slate-100 text-slate-700',
  public: 'bg-emerald-50 text-emerald-700',
};

// Why there is no hash (migration 0032's hash_skip_reason).
const HASH_SKIP_LABELS = {
  gone: 'file was gone before it could be read',
  too_large: 'over the hashing size limit',
  locked: 'locked by another process',
  access_denied: 'access denied',
  changed_while_hashing: 'changed while being read',
  disabled: 'hashing disabled',
  error: 'could not be read',
};

function sensitivityTitle(c) {
  const parts = [
    c.finding_count === 0 ? 'no sensitive data found' : `${c.finding_count} finding(s), max risk ${c.max_risk_score}${c.bulk ? ', bulk' : ''}`,
    `${c.scan_trigger === 'on_demand' ? 'on-demand scan' : 'scanned on change'} ${new Date(c.classified_at).toLocaleString()}`,
  ];
  if (c.inherited_from) parts.push(`scanned at its previous path ${c.inherited_from}`);
  return parts.join(' · ');
}

const EMPTY_FILTERS = { endpoint_id: '', event_type: '', location_type: '', detected_file_type: '', from: '', to: '' };

export default function FileActivityPage() {
  const { endpoints } = useEndpoints();
  const [filters, setFilters] = useState(EMPTY_FILTERS);
  const [appliedFilters, setAppliedFilters] = useState(EMPTY_FILTERS);
  const [page, setPage] = useState(1);
  const [entries, setEntries] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [classificationsUnavailable, setClassificationsUnavailable] = useState(false);
  const [detectedTypes, setDetectedTypes] = useState([]);
  const [copiedHash, setCopiedHash] = useState(null);

  useEffect(() => {
    let cancelled = false;
    fetchFileEventFilters()
      .then((values) => {
        if (!cancelled) setDetectedTypes(values.detected_file_types || []);
      })
      .catch(() => {
        // The filter just isn't offered; the table itself still loads.
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function copyHash(hash) {
    try {
      await navigator.clipboard.writeText(hash);
      setCopiedHash(hash);
      setTimeout(() => setCopiedHash((h) => (h === hash ? null : h)), 1500);
    } catch {
      // Clipboard unavailable (e.g. not a secure context): the full hash is
      // still in the tooltip.
    }
  }

  const endpointById = useMemo(() => {
    const map = new Map();
    for (const e of endpoints) map.set(e.id, e.display_name || e.hostname);
    return map;
  }, [endpoints]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    cachedFirst(fetchFileEvents({ ...appliedFilters, page, pageSize: PAGE_SIZE }), (result) => {
        if (cancelled) return;
        setEntries(result.data);
        setTotal(result.total);
        setClassificationsUnavailable(Boolean(result.classifications_unavailable));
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
        <h2 className="text-lg font-semibold text-slate-900">File Activity</h2>
      </div>
      <p className="text-xs text-slate-400">
        Visibility only -- nothing here is blocked. A file moved between watched locations is shown as one
        Move (matched by content, or by name and its preserved creation time); a new file with the same
        content as one still present elsewhere is shown as a Copy. Sensitivity is the file&apos;s level from
        its latest PII discovery scan -- files are only classified where a PII discovery policy applies.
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
        <Field label="Event type">
          <select
            value={filters.event_type}
            onChange={(e) => setFilters((f) => ({ ...f, event_type: e.target.value }))}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          >
            <option value="">All</option>
            {Object.entries(EVENT_TYPE_LABELS).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Location">
          <select
            value={filters.location_type}
            onChange={(e) => setFilters((f) => ({ ...f, location_type: e.target.value }))}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          >
            <option value="">All</option>
            {Object.entries(LOCATION_LABELS).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        </Field>
        {detectedTypes.length > 0 && (
          <Field label="Detected type">
            <select
              value={filters.detected_file_type}
              onChange={(e) => setFilters((f) => ({ ...f, detected_file_type: e.target.value }))}
              className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
            >
              <option value="">All</option>
              {detectedTypes.map((t) => (
                <option key={t} value={t}>
                  {t.toUpperCase()}
                </option>
              ))}
            </select>
          </Field>
        )}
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

      {error && <p className="text-sm text-red-600">Failed to load file activity: {error}</p>}
      {classificationsUnavailable && (
        <p className="text-sm text-amber-700">Sensitivity could not be loaded for this page; showing activity only.</p>
      )}

      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50">
            <tr>
              <Th>Endpoint</Th>
              <Th>User</Th>
              <Th>Event</Th>
              <Th>File</Th>
              <Th>Type</Th>
              <Th>Sensitivity</Th>
              <Th>Location</Th>
              <Th>Time</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 bg-white">
            {!loading && entries.length === 0 && (
              <tr>
                <td colSpan={8} className="px-4 py-6 text-center text-slate-400">
                  No file activity for these filters.
                </td>
              </tr>
            )}
            {loading && (
              <tr>
                <td colSpan={8} className="px-4 py-6 text-center text-slate-400">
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
                  {/* The user recorded with the event (migration 0023), not
                      endpoints.logged_in_user -- that is whoever is logged
                      in now, which misattributes past activity. Rows from
                      before 0023 have no recorded user and show a dash. */}
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">{entry.user_name || '—'}</td>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                    {EVENT_TYPE_LABELS[entry.event_type] || entry.event_type}
                  </td>
                  <td
                    className="max-w-xs truncate px-4 py-3 text-slate-600"
                    title={
                      entry.old_path
                        ? `${entry.old_path} → ${entry.file_path}`
                        : entry.source_path
                          ? `copied from ${entry.source_path} → ${entry.file_path}`
                          : entry.file_path
                    }
                  >
                    {entry.file_name}
                    {entry.old_path && (
                      <span className="block truncate text-xs text-slate-400">from {entry.old_path}</span>
                    )}
                    {entry.source_path && (
                      <span className="block truncate text-xs text-slate-400">copied from {entry.source_path}</span>
                    )}
                    {contentMismatch(entry) && (
                      <span className="block truncate text-xs text-amber-700">
                        content is {contentMismatch(entry).toUpperCase()}, not .{entry.extension || '(no extension)'}
                      </span>
                    )}
                    {entry.file_hash ? (
                      <span className="flex items-center gap-1 text-xs text-slate-400">
                        <span className="font-mono" title={`SHA-256 ${entry.file_hash}`}>
                          {entry.file_hash.slice(0, 12)}…
                        </span>
                        <button
                          type="button"
                          onClick={() => copyHash(entry.file_hash)}
                          className="rounded px-1 text-slate-500 hover:bg-slate-100 hover:text-slate-700"
                          title="Copy the full SHA-256"
                        >
                          {copiedHash === entry.file_hash ? 'copied' : 'copy'}
                        </button>
                      </span>
                    ) : (
                      entry.hash_skip_reason && (
                        <span className="block truncate text-xs text-slate-400">
                          no hash: {HASH_SKIP_LABELS[entry.hash_skip_reason] || entry.hash_skip_reason}
                        </span>
                      )
                    )}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                    {entry.detected_file_type ? entry.detected_file_type.toUpperCase() : '—'}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    {entry.classification ? (
                      <span
                        className={`rounded px-2 py-0.5 text-xs font-medium capitalize ${SENSITIVITY_STYLES[entry.classification.level] || ''}`}
                        title={sensitivityTitle(entry.classification)}
                      >
                        {entry.classification.level}
                      </span>
                    ) : (
                      <span className="text-xs text-slate-400" title="No PII discovery scan of this file on record">
                        {entry.event_type === 'delete' ? '—' : 'not scanned'}
                      </span>
                    )}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                    {LOCATION_LABELS[entry.location_type] || entry.location_type}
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

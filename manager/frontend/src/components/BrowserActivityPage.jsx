import { Fragment, useEffect, useMemo, useState } from 'react';
import { fetchBrowserUploadEvents } from '../lib/api';
import { useEndpoints } from '../hooks/useEndpoints';

const PAGE_SIZE = 50;

// Muted colors on purpose: every row is an observed file selection, not a
// confirmed upload, and nothing here was blocked.
const BADGE = {
  low: 'bg-slate-100 text-slate-600',
  medium: 'bg-amber-100 text-amber-700',
  high: 'bg-orange-100 text-orange-700',
  critical: 'bg-red-100 text-red-700',
  restricted: 'bg-red-100 text-red-700',
  confidential: 'bg-orange-100 text-orange-700',
  internal: 'bg-slate-100 text-slate-600',
  unknown: 'bg-slate-100 text-slate-500',
  allow: 'bg-slate-100 text-slate-600',
  warn: 'bg-amber-100 text-amber-700',
  block: 'bg-orange-100 text-orange-800',
};

const SCAN_LABELS = {
  completed: 'scanned',
  partial: 'partly scanned (limit reached)',
  not_enabled: 'not scanned (no browser upload policy)',
  unsupported_format: 'not scanned (format not supported)',
  encrypted: 'not scanned (encrypted)',
  corrupt: 'not scanned (corrupt)',
  too_large: 'not scanned (too large)',
  unreadable: 'not scanned (unreadable)',
  timeout: 'not scanned (timed out)',
  stale: 'changed while scanning',
  failed: 'not scanned (failed)',
};

const HASH_LABELS = { completed: 'SHA-256', failed: 'hash failed', skipped: 'hash skipped', not_attempted: 'not hashed' };

const EMPTY_FILTERS = { endpoint_id: '', policy_decision: '', classification: '', risk_band: '', alert: '', confidence: '', from: '', to: '' };

function formatSize(bytes) {
  if (bytes === null || bytes === undefined) return null;
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

const label = (s) => (s ? String(s).replaceAll('_', ' ') : '—');

function Badge({ value, children, title }) {
  return (
    <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${BADGE[value] || 'bg-slate-100 text-slate-600'}`} title={title}>
      {children ?? label(value)}
    </span>
  );
}

function piiSummary(entry) {
  if (!entry.pii_findings || entry.pii_findings.length === 0) return null;
  return entry.pii_findings.map((f) => `${label(f.type)} ×${f.count}`).join(', ');
}

export default function BrowserActivityPage() {
  const { endpoints } = useEndpoints();
  const [filters, setFilters] = useState(EMPTY_FILTERS);
  const [appliedFilters, setAppliedFilters] = useState(EMPTY_FILTERS);
  const [page, setPage] = useState(1);
  const [entries, setEntries] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [expanded, setExpanded] = useState(null);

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
        setEntries(result.data || []);
        setTotal(result.total || 0);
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
  }, [appliedFilters, page, reloadKey]);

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

  const select = (key, options, all = 'All') => (
    <select
      value={filters[key]}
      onChange={(e) => setFilters((f) => ({ ...f, [key]: e.target.value }))}
      className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
    >
      <option value="">{all}</option>
      {options.map(([value, text]) => (
        <option key={value} value={value}>{text}</option>
      ))}
    </select>
  );

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-slate-900">Browser Activity</h2>
        <button type="button" onClick={() => setReloadKey((k) => k + 1)} className="rounded-md border border-slate-300 px-3 py-1.5 text-sm text-slate-600 hover:bg-slate-50">
          Refresh
        </button>
      </div>
      <div className="space-y-1 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800" data-testid="browser-activity-limits">
        <p>
          <span className="font-medium">Each row is a file selected in a browser upload dialog -- not a confirmed upload.</span> The dialog may
          have been cancelled, and nothing observes the file leaving the machine (upload status is always unknown).
        </p>
        <p>
          <span className="font-medium">Nothing here was blocked.</span> Upload blocking is not implemented in Phase 1: a policy decision of
          {' "block"'} is recorded and raised as a warning only. The destination is the page the browser showed, not a confirmed upload target.
        </p>
      </div>

      <form onSubmit={applyFilters} className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3">
        <Field label="Endpoint">
          {select('endpoint_id', endpoints.map((e) => [e.id, e.display_name || e.hostname]), 'All endpoints')}
        </Field>
        <Field label="Policy decision">{select('policy_decision', [['allow', 'Allow'], ['warn', 'Warn'], ['block', 'Block (not enforced)']])}</Field>
        <Field label="Classification">
          {select('classification', [['restricted', 'Restricted'], ['confidential', 'Confidential'], ['internal', 'Internal (nothing found)'], ['unknown', 'Unknown (not fully scanned)']])}
        </Field>
        <Field label="Risk">{select('risk_band', [['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']])}</Field>
        <Field label="Alerted">{select('alert', [['true', 'Yes'], ['false', 'No']])}</Field>
        <Field label="Confidence">{select('confidence', [['low', 'Low'], ['medium', 'Medium'], ['high', 'High']])}</Field>
        <Field label="From">
          <input type="date" value={filters.from} onChange={(e) => setFilters((f) => ({ ...f, from: e.target.value }))}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
        </Field>
        <Field label="To">
          <input type="date" value={filters.to} onChange={(e) => setFilters((f) => ({ ...f, to: e.target.value }))}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
        </Field>
        <button type="submit" className="rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800">Apply</button>
        <button type="button" onClick={clearFilters} className="rounded-md px-3 py-2 text-sm font-medium text-slate-500 hover:bg-slate-100">Clear</button>
      </form>

      {error && (
        <div className="flex items-center gap-3 text-sm text-red-600" role="alert">
          <span>Failed to load browser activity: {error}</span>
          <button type="button" onClick={() => setReloadKey((k) => k + 1)} className="rounded-md border border-red-200 px-2 py-1 text-xs hover:bg-red-50">
            Retry
          </button>
        </div>
      )}

      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50">
            <tr>
              <Th>Time</Th>
              <Th>Endpoint</Th>
              <Th>Browser</Th>
              <Th>File</Th>
              <Th>Content</Th>
              <Th>Page (destination)</Th>
              <Th>Policy decision</Th>
              <Th>Risk</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 bg-white">
            {!loading && !error && entries.length === 0 && (
              <tr>
                <td colSpan={8} className="px-4 py-6 text-center text-slate-400">No browser file selections for these filters.</td>
              </tr>
            )}
            {loading && (
              <tr>
                <td colSpan={8} className="px-4 py-6 text-center text-slate-400">Loading...</td>
              </tr>
            )}
            {!loading &&
              entries.map((entry) => {
                const phase1 = entry.schema_version !== null && entry.schema_version !== undefined;
                const open = expanded === entry.id;
                return (
                  <Fragment key={entry.id}>
                    <tr className="cursor-pointer hover:bg-slate-50" onClick={() => setExpanded(open ? null : entry.id)} aria-expanded={open}>
                      <td className="whitespace-nowrap px-4 py-3 text-slate-600">{new Date(entry.occurred_at).toLocaleString()}</td>
                      <td className="whitespace-nowrap px-4 py-3">
                        <span className="font-medium text-slate-900">
                          {entry.endpoints?.display_name || entry.endpoints?.hostname || endpointById.get(entry.endpoint_id) || '—'}
                        </span>
                        <span className="block text-xs text-slate-400">{entry.endpoints?.logged_in_user || ''}</span>
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-slate-600">{entry.browser_family ? label(entry.browser_family) : entry.browser_process_name}</td>
                      <td className="max-w-xs px-4 py-3 text-slate-600">
                        <span className="block truncate" title={entry.selected_file_name || ''}>{entry.selected_file_name || entry.selected_file_path || '—'}</span>
                        {phase1 && (
                          <span className="block text-xs text-slate-400">
                            {[label(entry.file_category), formatSize(entry.file_size), HASH_LABELS[entry.hash_status]].filter(Boolean).join(' · ')}
                            {entry.extension_mismatch && <span className="ml-1 text-orange-600">extension mismatch</span>}
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        {phase1 ? (
                          <>
                            <Badge value={entry.classification} />
                            <span className="block text-xs text-slate-500">{piiSummary(entry) || SCAN_LABELS[entry.content_scan_status]}</span>
                          </>
                        ) : (
                          <span className="text-xs text-slate-400">not analyzed (older agent)</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                        {entry.destination_host || entry.corroborating_domain || <span className="text-slate-300">unknown</span>}
                        {phase1 && entry.destination_host && (
                          <span className="block text-xs text-slate-400">
                            {entry.destination_category === 'known_upload_service' ? 'file-sharing service' : 'other site'} · {entry.destination_confidence} confidence
                          </span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        {phase1 ? (
                          <>
                            <Badge value={entry.policy_decision} title={label(entry.decision_reason)}>
                              {entry.policy_decision === 'block' ? 'block (not enforced)' : entry.policy_decision}
                            </Badge>
                            <span className="block text-xs text-slate-400">done: {entry.effective_action}</span>
                          </>
                        ) : (
                          <span className="text-xs text-slate-400">logged</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        {phase1 ? <Badge value={entry.risk_band}>{`${entry.risk_score} ${entry.risk_band}`}</Badge> : <Badge value={entry.confidence}>{`${entry.confidence} confidence`}</Badge>}
                      </td>
                    </tr>
                    {open && (
                      <tr className="bg-slate-50">
                        <td colSpan={8} className="px-4 py-3">
                          <Details entry={entry} phase1={phase1} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
          </tbody>
        </table>
      </div>

      {totalPages > 1 && (
        <div className="flex items-center justify-between text-sm text-slate-600">
          <button type="button" disabled={page <= 1} onClick={() => setPage((p) => p - 1)} className="rounded-md border border-slate-300 px-3 py-1.5 disabled:opacity-50">
            Previous
          </button>
          <span>Page {page} of {totalPages}</span>
          <button type="button" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)} className="rounded-md border border-slate-300 px-3 py-1.5 disabled:opacity-50">
            Next
          </button>
        </div>
      )}
    </div>
  );
}

function Details({ entry, phase1 }) {
  if (!phase1) {
    return (
      <div className="space-y-1 text-xs text-slate-600" data-testid="browser-activity-details">
        <p>Recorded by an agent from before Phase 1: no hash, content scan or policy evaluation.</p>
        <p>{entry.notes}</p>
        {entry.selected_file_path && <p>Path: <span className="font-mono">{entry.selected_file_path}</span></p>}
      </div>
    );
  }
  const rows = [
    ['Upload status', 'unknown -- a file selection was observed; no upload was confirmed'],
    ['Evidence', (entry.evidence || []).map(label).join(', ')],
    ['Page', entry.destination_host ? `${entry.destination_host} (${label(entry.destination_category)}, ${entry.destination_confidence} confidence, from the ${label(entry.destination_source)})` : 'unknown'],
    ['File', [entry.selected_file_name, entry.selected_file_path && `(${entry.selected_file_path})`].filter(Boolean).join(' ') || '—'],
    ['Type', `${label(entry.file_category)} (from ${entry.file_category_source}${entry.detected_format ? `, detected ${entry.detected_format}` : ''})${entry.extension_mismatch ? ' -- content does not match the extension' : ''}`],
    ['Size / location', [formatSize(entry.file_size), label(entry.file_location), entry.is_link ? 'via a link' : null].filter(Boolean).join(' · ')],
    ['SHA-256', entry.sha256 ? <span key="sha" className="font-mono">{entry.sha256}</span> : `${HASH_LABELS[entry.hash_status]} (${label(entry.hash_skip_reason)})`],
    ['Content scan', `${SCAN_LABELS[entry.content_scan_status] || label(entry.content_scan_status)}${entry.content_source ? ` · ${entry.content_source}` : ''}${entry.content_scan_detail ? ` -- ${entry.content_scan_detail}` : ''}`],
    ['Classification', `${label(entry.classification)} (basis: ${label(entry.classification_basis)})`],
    ['Personal data', entry.pii_total > 0 ? `${piiSummary(entry)} (categories and counts only; values are never stored)` : `none found -- PII scan ${label(entry.pii_scan_status)}`],
    ['Evidence codes', (entry.classification_evidence || []).join(', ') || '—'],
    ['Policy', entry.policy_source === 'none' ? 'no browser upload policy applied' : `${label(entry.configured_action)} mode · version ${entry.policy_version || '—'}`],
    ['Decision', `${entry.policy_decision} (${label(entry.decision_reason)}${entry.matched_rule ? `; ${entry.matched_rule}` : ''})`],
    ['What happened', `${entry.effective_action}${entry.enforcement_status === 'block_not_supported' ? ' -- the policy would block this, but upload blocking is not implemented in Phase 1; the upload was not affected' : ''}`],
    ['Alert', entry.alert ? 'yes' : 'no'],
  ];
  return (
    <div className="space-y-2 text-xs text-slate-600" data-testid="browser-activity-details">
      <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[10rem_1fr]">
        {rows.map(([k, v]) => (
          <Fragment key={k}>
            <dt className="font-medium text-slate-500">{k}</dt>
            <dd className="break-all">{v}</dd>
          </Fragment>
        ))}
      </dl>
      <div>
        <p className="font-medium text-slate-500">Risk {entry.risk_score} ({entry.risk_band}) -- a policy heuristic, not a probability</p>
        <ul className="list-inside list-disc">
          {(entry.risk_factors || []).map((f) => (
            <li key={f.code}>+{f.points} {f.description}</li>
          ))}
          {(entry.risk_factors || []).length === 0 && <li>no risk factors</li>}
        </ul>
      </div>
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

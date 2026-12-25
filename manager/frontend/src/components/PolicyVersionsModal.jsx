import { useCallback, useEffect, useState } from 'react';
import Modal from './Modal';
import { comparePolicyVersions, fetchPolicySyncStatus, fetchPolicyVersions, rollbackPolicy } from '../lib/api';

// Version history, comparison and rollback for one policy (migration 0059,
// docs/POLICY_VERSIONING.md). Every signed-in role can read the history;
// rollback is offered to admins only (the API enforces it as well).

const OPERATION_LABELS = {
  baseline: 'Baseline',
  create: 'Created',
  update: 'Updated',
  rollback: 'Rolled back',
  delete: 'Deleted',
};

const shortHash = (h) => (h ? `${h.slice(0, 10)}…` : '—');

function formatValue(v) {
  if (v === null || v === undefined) return '—';
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

export default function PolicyVersionsModal({ policy, canWrite, onClose, onRolledBack }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [compare, setCompare] = useState(null);
  const [compareError, setCompareError] = useState(null);
  const [rollbackTarget, setRollbackTarget] = useState(null);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const [sync, setSync] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await fetchPolicyVersions(policy.id));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [policy.id]);

  useEffect(() => {
    load();
  }, [load]);

  async function showCompare(from, to) {
    setCompareError(null);
    setCompare(null);
    try {
      setCompare(await comparePolicyVersions(policy.id, from, to));
    } catch (err) {
      setCompareError(err.message);
    }
  }

  async function refreshSync() {
    try {
      setSync(await fetchPolicySyncStatus(policy.id));
    } catch (err) {
      setSync({ error: err.message });
    }
  }

  async function confirmRollback() {
    setBusy(true);
    setError(null);
    try {
      const r = await rollbackPolicy(policy.id, rollbackTarget, note.trim());
      setResult(r);
      setRollbackTarget(null);
      setNote('');
      onRolledBack?.();
      await load();
      await refreshSync();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  const versions = data?.versions || [];
  const current = data?.current_version;

  return (
    <Modal title={`Version history: ${policy.name}`} onClose={onClose}>
      <div className="space-y-4 text-sm">
        {loading && <p className="text-slate-500">Loading versions...</p>}
        {error && <p className="text-red-600">{error}</p>}

        {data && (
          <p className="text-slate-600">
            {data.deleted ? 'This policy has been deleted; its history is kept.' : `Current version: v${current}`}
            {data.current_content_hash && (
              <span className="ml-2 font-mono text-xs text-slate-400" title={data.current_content_hash}>
                content {shortHash(data.current_content_hash)}
              </span>
            )}
          </p>
        )}

        {result && (
          <div className="rounded-md border border-amber-200 bg-amber-50 p-3 text-amber-900">
            <p className="font-medium">
              Restored version {result.restored_from_version} as version {result.version}.
            </p>
            <p className="text-xs">
              Endpoints apply it at their next policy poll. It is not in effect on an endpoint until that endpoint
              reports it as synced.
            </p>
            {sync && !sync.error && (
              <p className="mt-1 text-xs">
                {sync.summary.synced}/{sync.summary.total - sync.summary.overridden - (sync.summary.excluded || 0) - (sync.summary.unsupported || 0)} endpoints synced so far.
              </p>
            )}
            {sync?.error && <p className="mt-1 text-xs text-red-700">Sync status unavailable: {sync.error}</p>}
            <button type="button" onClick={refreshSync} className="mt-1 text-xs underline">
              Refresh sync status
            </button>
          </div>
        )}

        {versions.length > 0 && (
          <div className="max-h-80 overflow-y-auto rounded border border-slate-200">
            <table className="min-w-full divide-y divide-slate-200">
              <thead className="bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="px-3 py-2 text-left">Version</th>
                  <th className="px-3 py-2 text-left">Change</th>
                  <th className="px-3 py-2 text-left">By</th>
                  <th className="px-3 py-2 text-left">When</th>
                  <th className="px-3 py-2 text-left">Content</th>
                  <th className="px-3 py-2 text-left" />
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {versions.map((v, i) => {
                  const previous = versions[i + 1];
                  const restorable = canWrite && !data.deleted && v.version !== current && v.operation !== 'delete';
                  return (
                    <tr key={v.version} className={v.version === current ? 'bg-slate-50' : ''}>
                      <td className="whitespace-nowrap px-3 py-2 font-medium text-slate-900">
                        v{v.version}
                        {v.version === current && <span className="ml-1 text-xs text-green-700">current</span>}
                      </td>
                      <td className="px-3 py-2 text-slate-700">
                        {OPERATION_LABELS[v.operation] || v.operation}
                        {v.restored_from_version && ` (from v${v.restored_from_version})`}
                        {!v.enabled && <span className="ml-1 text-xs text-slate-400">disabled</span>}
                        {v.change_note && <div className="text-xs text-slate-500">{v.change_note}</div>}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 text-slate-600">{v.author_email || (v.author_id ? 'an administrator' : '—')}</td>
                      <td className="whitespace-nowrap px-3 py-2 text-slate-600">{new Date(v.created_at).toLocaleString()}</td>
                      <td className="whitespace-nowrap px-3 py-2 font-mono text-xs text-slate-400" title={v.content_hash}>
                        {shortHash(v.content_hash)}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2">
                        <div className="flex gap-3">
                          {previous && (
                            <button type="button" className="text-slate-600 underline hover:text-slate-900"
                              onClick={() => showCompare(previous.version, v.version)}>
                              Changes
                            </button>
                          )}
                          {restorable && (
                            <button type="button" className="text-amber-700 underline hover:text-amber-900"
                              onClick={() => { setRollbackTarget(v.version); setResult(null); }}>
                              Restore
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {compareError && <p className="text-red-600">{compareError}</p>}
        {compare && (
          <div className="rounded border border-slate-200 p-3">
            <p className="mb-2 font-medium text-slate-700">
              v{compare.from.version} → v{compare.to.version}
              {!compare.behaviour_changed && <span className="ml-2 text-xs text-slate-500">(no change to enforcement: name only)</span>}
            </p>
            {compare.changes.length === 0 ? (
              <p className="text-slate-500">No differences.</p>
            ) : (
              <ul className="space-y-1">
                {compare.changes.map((c) => (
                  <li key={c.field} className="break-all">
                    <span className="font-mono text-xs text-slate-700">{c.field}</span>
                    {c.keys && <span className="text-xs text-slate-500"> ({c.keys.join(', ')})</span>}
                    <div className="text-xs">
                      <span className="text-red-700">{formatValue(c.from)}</span>
                      {' → '}
                      <span className="text-green-700">{formatValue(c.to)}</span>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}

        {rollbackTarget !== null && (
          <div className="space-y-2 rounded border border-amber-300 bg-amber-50 p-3">
            <p className="font-medium text-amber-900">
              Restore version {rollbackTarget}? Its settings become a new version (v{current + 1}); no history is removed.
            </p>
            <p className="text-xs text-amber-900">
              The restored settings are checked against today&apos;s rules first. Endpoints pick the change up at their
              next policy poll.
            </p>
            <label className="block text-xs text-slate-700">
              Reason (optional)
              <input
                value={note}
                maxLength={500}
                onChange={(e) => setNote(e.target.value)}
                className="mt-1 w-full rounded border border-slate-300 px-2 py-1 text-sm"
              />
            </label>
            <div className="flex gap-2">
              <button type="button" disabled={busy} onClick={confirmRollback}
                className="rounded-md bg-amber-700 px-3 py-1.5 text-sm font-medium text-white hover:bg-amber-800 disabled:opacity-50">
                {busy ? 'Restoring...' : `Restore v${rollbackTarget}`}
              </button>
              <button type="button" disabled={busy} onClick={() => setRollbackTarget(null)}
                className="rounded-md border border-slate-300 px-3 py-1.5 text-sm text-slate-700 hover:bg-slate-100">
                Cancel
              </button>
            </div>
          </div>
        )}
      </div>
    </Modal>
  );
}

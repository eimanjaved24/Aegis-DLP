import { useEffect, useState } from 'react';
import { Upload, ArrowUpRight } from 'lucide-react';
import BuildFormModal from './BuildFormModal';
import { useEndpoints } from '../hooks/useEndpoints';
import { useGroups } from '../hooks/useGroups';
import { fetchAgentBuilds, fetchBuildRolloutStatus, widenBuildTarget } from '../lib/api';

const STATUS_ORDER = ['installed', 'pending', 'downloading', 'verifying', 'failed', 'rolled_back'];
const STATUS_COLORS = {
  installed: 'bg-green-500',
  pending: 'bg-slate-300',
  downloading: 'bg-slate-300',
  verifying: 'bg-slate-300',
  failed: 'bg-red-500',
  rolled_back: 'bg-amber-500',
};

export default function AgentUpdatesSection() {
  const { endpoints } = useEndpoints();
  const { groups } = useGroups();
  const [builds, setBuilds] = useState([]);
  const [rolloutByBuild, setRolloutByBuild] = useState({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [showUpload, setShowUpload] = useState(false);
  const [wideningId, setWideningId] = useState(null);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const buildsData = await fetchAgentBuilds();
      setBuilds(buildsData);
      const entries = await Promise.all(
        buildsData.map(async (b) => [b.id, await fetchBuildRolloutStatus(b.id)])
      );
      setRolloutByBuild(Object.fromEntries(entries));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function handleWiden(build) {
    setWideningId(build.id);
    setError(null);
    try {
      await widenBuildTarget(build.id, 'all', null);
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setWideningId(null);
    }
  }

  function targetLabel(build) {
    if (build.target_type === 'all') return 'All endpoints';
    if (build.target_type === 'device') {
      const ep = endpoints.find((e) => e.id === build.target_id);
      return `Endpoint: ${ep ? ep.display_name || ep.hostname : 'unknown'}`;
    }
    const group = groups.find((g) => g.id === build.target_id);
    return `Group: ${group ? group.name : 'unknown'}`;
  }

  if (loading) return <p className="text-sm text-slate-500">Loading builds...</p>;

  return (
    <section>
      <div className="mb-3 flex items-center justify-between">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500">Agent updates</h3>
        <button
          type="button"
          onClick={() => setShowUpload(true)}
          className="flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900"
        >
          <Upload size={13} />
          Upload build
        </button>
      </div>

      {error && <p className="mb-2 text-sm text-red-600">{error}</p>}

      {builds.length === 0 ? (
        <p className="rounded-lg border border-dashed border-slate-300 p-4 text-center text-sm text-slate-400">
          No builds uploaded yet.
        </p>
      ) : (
        <div className="space-y-2">
          {builds.map((build) => {
            const rollout = rolloutByBuild[build.id];
            return (
              <div key={build.id} className="rounded-lg border border-slate-200 bg-white p-4">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <p className="text-sm font-medium text-slate-900">v{build.version}</p>
                    <p className="text-xs text-slate-400">{targetLabel(build)}</p>
                  </div>
                  {build.target_type !== 'all' && (
                    <button
                      type="button"
                      onClick={() => handleWiden(build)}
                      disabled={wideningId === build.id}
                      className="flex items-center gap-1 rounded-md border border-slate-300 px-2 py-1 text-xs font-medium text-slate-600 hover:border-slate-400 hover:text-slate-900 disabled:opacity-50"
                    >
                      <ArrowUpRight size={12} />
                      {wideningId === build.id ? 'Widening...' : 'Widen to all endpoints'}
                    </button>
                  )}
                </div>

                {build.release_notes && <p className="mt-1.5 text-xs text-slate-500">{build.release_notes}</p>}

                {rollout && rollout.total > 0 && (
                  <div className="mt-3">
                    <div className="flex h-1.5 overflow-hidden rounded-full bg-slate-100">
                      {STATUS_ORDER.filter((s) => rollout.counts[s] > 0).map((status) => (
                        <div
                          key={status}
                          className={STATUS_COLORS[status]}
                          style={{ width: `${(rollout.counts[status] / rollout.total) * 100}%` }}
                          title={`${status}: ${rollout.counts[status]}`}
                        />
                      ))}
                    </div>
                    <p className="mt-1.5 text-xs text-slate-400">
                      {STATUS_ORDER.filter((s) => rollout.counts[s] > 0)
                        .map((s) => `${rollout.counts[s]} ${s}`)
                        .join(' \u00b7 ')}
                    </p>
                  </div>
                )}
                {rollout && rollout.total === 0 && <p className="mt-2 text-xs text-slate-400">No endpoints targeted yet.</p>}
              </div>
            );
          })}
        </div>
      )}

      {showUpload && <BuildFormModal onClose={() => setShowUpload(false)} onSaved={load} />}
    </section>
  );
}
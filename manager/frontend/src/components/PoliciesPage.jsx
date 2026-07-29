import { Fragment, useMemo, useState } from 'react';
import { usePolicies } from '../hooks/usePolicies';
import { useEndpoints } from '../hooks/useEndpoints';
import { useGroups } from '../hooks/useGroups';
import { useAuth } from '../hooks/useAuth';
import { deletePolicy, fetchPolicySyncStatus } from '../lib/api';
import PolicyFormModal from './PolicyFormModal';
import PageHeader from './PageHeader';

const CAN_WRITE_ROLES = new Set(['admin', 'super_admin']);

const TYPE_LABELS = {
  block_usb_storage: 'Block USB storage',
  block_sensitive_clipboard: 'Block sensitive clipboard/file transfers',
  warn_on_phishing: 'Warn user on flagged phishing email/link',
};

const STATUS_LABELS = {
  synced: 'Synced',
  pending: 'Pending',
  never_synced: 'Never synced',
  overridden: 'Overridden',
};

const STATUS_CLASSES = {
  synced: 'text-green-400',
  pending: 'text-amber-400',
  never_synced: 'text-ink-muted',
  overridden: 'text-ink-faint',
};

export default function PoliciesPage() {
  const { policies, loading, error } = usePolicies();
  const { endpoints } = useEndpoints();
  const { groups } = useGroups();
  const { role } = useAuth();
  const canWrite = CAN_WRITE_ROLES.has(role);

  const [showForm, setShowForm] = useState(false);
  const [editingPolicy, setEditingPolicy] = useState(null);
  const [actionError, setActionError] = useState(null);
  const [expandedId, setExpandedId] = useState(null);
  const [syncStatusById, setSyncStatusById] = useState({});
  const [syncLoadingId, setSyncLoadingId] = useState(null);

  const endpointById = useMemo(() => {
    const map = new Map();
    for (const e of endpoints) map.set(e.id, e.display_name || e.hostname);
    return map;
  }, [endpoints]);

  const groupById = useMemo(() => {
    const map = new Map();
    for (const g of groups) map.set(g.id, g.name);
    return map;
  }, [groups]);

  function targetLabel(policy) {
    if (policy.target_type === 'all') return 'All Endpoints';
    if (policy.target_type === 'device') return endpointById.get(policy.target_id) || 'Unknown endpoint';
    if (policy.target_type === 'group') return groupById.get(policy.target_id) || 'Unknown group';
    return '—';
  }

  async function toggleExpand(policy) {
    if (expandedId === policy.id) {
      setExpandedId(null);
      return;
    }
    setExpandedId(policy.id);
    if (!syncStatusById[policy.id]) {
      setSyncLoadingId(policy.id);
      try {
        const status = await fetchPolicySyncStatus(policy.id);
        setSyncStatusById((current) => ({ ...current, [policy.id]: status }));
      } catch (err) {
        setActionError(err.message);
      } finally {
        setSyncLoadingId(null);
      }
    }
  }

  async function handleDelete(policy) {
    if (!window.confirm(`Delete policy "${policy.name}"? This cannot be undone.`)) return;
    setActionError(null);
    try {
      await deletePolicy(policy.id);
    } catch (err) {
      setActionError(err.message);
    }
  }

  if (loading) {
    return <p className="p-6 text-ink-muted">Loading policies...</p>;
  }
  if (error) {
    return <p className="p-6 text-red-400">Failed to load policies: {error}</p>;
  }

  return (
    <div className="space-y-3">
      <PageHeader
        title="Policies"
        description="Enforcement rules applied to endpoints, groups, or the whole fleet."
        action={
          canWrite && (
            <button
              type="button"
              onClick={() => {
                setEditingPolicy(null);
                setShowForm(true);
              }}
              className="rounded-md bg-accent px-3 py-2 text-sm font-medium text-white hover:bg-accent-hover"
            >
              New policy
            </button>
          )
        }
      />

      {actionError && <p className="text-sm text-red-400">{actionError}</p>}

      <div className="overflow-x-auto rounded-lg border border-line">
        <table className="min-w-full divide-y divide-line text-sm">
          <thead className="bg-surface-1">
            <tr>
              <Th>Name</Th>
              <Th>Type</Th>
              <Th>Target</Th>
              <Th>Enabled</Th>
              <Th>Last Updated</Th>
              <Th>Sync Status</Th>
              {canWrite && <Th>Actions</Th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-line bg-surface-2">
            {policies.length === 0 && (
              <tr>
                <td colSpan={canWrite ? 7 : 6} className="px-4 py-6 text-center text-ink-faint">
                  No policies yet.
                </td>
              </tr>
            )}
            {policies.map((policy) => (
              <Fragment key={policy.id}>
                <tr className="hover:bg-surface-1">
                  <td className="whitespace-nowrap px-4 py-3 font-medium text-ink">{policy.name}</td>
                  <td className="whitespace-nowrap px-4 py-3 text-ink-muted">
                    {TYPE_LABELS[policy.type] || policy.type}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-ink-muted">{targetLabel(policy)}</td>
                  <td className="whitespace-nowrap px-4 py-3 text-ink-muted">
                    {policy.enabled ? 'Yes' : 'No'}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-ink-muted">
                    {new Date(policy.updated_at).toLocaleString()}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <button
                      type="button"
                      onClick={() => toggleExpand(policy)}
                      className="text-ink-muted underline hover:text-ink"
                    >
                      {expandedId === policy.id ? 'Hide' : 'View'} sync status
                    </button>
                  </td>
                  {canWrite && (
                    <td className="whitespace-nowrap px-4 py-3">
                      <div className="flex gap-3">
                        <button
                          type="button"
                          onClick={() => {
                            setEditingPolicy(policy);
                            setShowForm(true);
                          }}
                          className="text-ink-muted hover:text-ink"
                        >
                          Edit
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDelete(policy)}
                          className="text-red-400 hover:text-red-300"
                        >
                          Delete
                        </button>
                      </div>
                    </td>
                  )}
                </tr>
                {expandedId === policy.id && (
                  <tr>
                    <td colSpan={canWrite ? 7 : 6} className="bg-surface-1 px-4 py-3">
                      <SyncStatusDetail
                        loading={syncLoadingId === policy.id}
                        data={syncStatusById[policy.id]}
                      />
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>

      {showForm && (
        <PolicyFormModal
          policy={editingPolicy}
          onClose={() => setShowForm(false)}
          onSaved={() => setSyncStatusById({})}
        />
      )}
    </div>
  );
}

function SyncStatusDetail({ loading, data }) {
  if (loading) {
    return <p className="text-sm text-ink-muted">Loading sync status...</p>;
  }
  if (!data) {
    return <p className="text-sm text-ink-muted">No sync data yet.</p>;
  }

  const { summary, endpoints } = data;
  const syncable = summary.total - summary.overridden;

  return (
    <div className="space-y-2">
      <p className="text-sm font-medium text-ink">
        {summary.synced}/{syncable} endpoints synced
        {summary.overridden > 0 && ` (${summary.overridden} overridden by a more specific policy)`}
      </p>
      <p className="text-xs text-ink-faint">
        "Synced" means the agent has already applied real enforcement, not just fetched the policy. A USB
        drive already plugged in before a block was applied may still need to be unplugged and replugged.
      </p>
      {endpoints.length === 0 ? (
        <p className="text-sm text-ink-faint">No endpoints match this policy's target.</p>
      ) : (
        <ul className="space-y-1">
          {endpoints.map((e) => (
            <li key={e.endpoint_id} className="flex items-center justify-between text-sm">
              <span className="text-ink">{e.hostname}</span>
              <span className={STATUS_CLASSES[e.status]}>{STATUS_LABELS[e.status]}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function Th({ children }) {
  return (
    <th className="px-4 py-3 text-left text-xs font-semibold uppercase tracking-wide text-ink-muted">
      {children}
    </th>
  );
}
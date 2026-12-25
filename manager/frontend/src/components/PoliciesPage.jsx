import { Fragment, useMemo, useState } from 'react';
import { usePolicies } from '../hooks/usePolicies';
import { useEndpoints } from '../hooks/useEndpoints';
import { useGroups } from '../hooks/useGroups';
import { useAuth } from '../hooks/useAuth';
import { deletePolicy, fetchPolicySyncStatus } from '../lib/api';
import PolicyFormModal from './PolicyFormModal';
import PolicyVersionsModal from './PolicyVersionsModal';

const CAN_WRITE_ROLES = new Set(['admin', 'super_admin']);

const TYPE_LABELS = { block_usb_storage: 'Block USB storage', block_file_copy: 'Block file copy', block_printing: 'Block all printing (legacy)', monitor_printing: 'Monitor printing', block_sensitive_printing: 'Block sensitive printing', monitor_usb_devices: 'Monitor USB devices', block_usb_devices: 'Block USB devices', monitor_bluetooth_devices: 'Monitor Bluetooth devices', block_bluetooth_devices: 'Remediate Bluetooth devices (after pairing)', monitor_browser_uploads: 'Browser upload security', monitor_network: 'Network monitoring (alerting only)', monitor_screenshots: 'Monitor screenshots', monitor_user_activity: 'User activity monitoring (UEBA)', monitor_webcam: 'Webcam security (log only)', block_screenshots: 'Screenshot security (opt-in enforcement)', detect_phishing_url: 'Detect phishing (browser URLs, optional email)', monitor_clipboard: 'Monitor clipboard', block_sensitive_clipboard: 'Block sensitive paste (best effort)', detect_screen_text: 'Detect on-screen text (OCR)', };

const STATUS_LABELS = {
  synced: 'Synced',
  pending: 'Pending',
  never_synced: 'Never synced',
  overridden: 'Overridden',
  excluded: 'Excluded',
  unsupported: 'Unsupported on this platform',
};

const STATUS_CLASSES = {
  synced: 'text-green-700',
  pending: 'text-amber-700',
  never_synced: 'text-slate-500',
  overridden: 'text-slate-400',
  excluded: 'text-slate-400',
  unsupported: 'text-amber-700',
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
  const [historyPolicy, setHistoryPolicy] = useState(null);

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
    return <p className="p-6 text-slate-500">Loading policies...</p>;
  }
  if (error) {
    return <p className="p-6 text-red-600">Failed to load policies: {error}</p>;
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-slate-900">Policies</h2>
        {canWrite && (
          <button
            type="button"
            onClick={() => {
              setEditingPolicy(null);
              setShowForm(true);
            }}
            className="rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800"
          >
            New policy
          </button>
        )}
      </div>

      {actionError && <p className="text-sm text-red-600">{actionError}</p>}

      <p className="text-xs text-slate-400">
        "Block file copy" is reactive, not preventive: the agent deletes a matching file immediately after
        detecting it land on a USB drive, it does not stop the write in progress. A very fast copy can
        complete before removal -- see the root README for the full explanation.
      </p>

      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50">
            <tr>
              <Th>Name</Th>
              <Th>Type</Th>
              <Th>Target</Th>
              <Th>Enabled</Th>
              <Th>Version</Th>
              <Th>Last Updated</Th>
              <Th>Sync Status</Th>
              {canWrite && <Th>Actions</Th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 bg-white">
            {policies.length === 0 && (
              <tr>
                <td colSpan={canWrite ? 8 : 7} className="px-4 py-6 text-center text-slate-400">
                  No policies yet.
                </td>
              </tr>
            )}
            {policies.map((policy) => (
              <Fragment key={policy.id}>
                <tr className="hover:bg-slate-50">
                  <td className="whitespace-nowrap px-4 py-3 font-medium text-slate-900">{policy.name}</td>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                    {TYPE_LABELS[policy.type] || policy.type}
                    {policy.type === 'block_file_copy' && policy.extensions?.length > 0 && (
                      <div className="text-xs text-slate-400">
                        Blocks: {policy.extensions.map((ext) => `*.${ext}`).join(', ')}
                      </div>
                    )}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                    {targetLabel(policy)}
                    {policy.excluded_group_id && (
                      <div className="text-xs text-slate-400">
                        Except: {groupById.get(policy.excluded_group_id) || 'Unknown group'}
                      </div>
                    )}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                    {policy.enabled ? 'Yes' : 'No'}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                    {policy.version ? `v${policy.version}` : '—'}
                    <button
                      type="button"
                      onClick={() => setHistoryPolicy(policy)}
                      className="ml-2 text-slate-600 underline hover:text-slate-900"
                    >
                      History
                    </button>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                    {new Date(policy.updated_at).toLocaleString()}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <button
                      type="button"
                      onClick={() => toggleExpand(policy)}
                      className="text-slate-600 underline hover:text-slate-900"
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
                          className="text-slate-600 hover:text-slate-900"
                        >
                          Edit
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDelete(policy)}
                          className="text-red-600 hover:text-red-800"
                        >
                          Delete
                        </button>
                      </div>
                    </td>
                  )}
                </tr>
                {expandedId === policy.id && (
                  <tr>
                    <td colSpan={canWrite ? 8 : 7} className="bg-slate-50 px-4 py-3">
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

      {historyPolicy && (
        <PolicyVersionsModal
          policy={historyPolicy}
          canWrite={canWrite}
          onClose={() => setHistoryPolicy(null)}
          onRolledBack={() => setSyncStatusById({})}
        />
      )}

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
    return <p className="text-sm text-slate-500">Loading sync status...</p>;
  }
  if (!data) {
    return <p className="text-sm text-slate-500">No sync data yet.</p>;
  }

  const { summary, endpoints } = data;
  const syncable = summary.total - summary.overridden - (summary.excluded || 0) - (summary.unsupported || 0);

  return (
    <div className="space-y-2">
      <p className="text-sm font-medium text-slate-700">
        {summary.synced}/{syncable} endpoints synced
        {summary.overridden > 0 && ` (${summary.overridden} overridden by a more specific policy)`}
        {summary.excluded > 0 && ` (${summary.excluded} excluded)`}
        {summary.unsupported > 0 && ` (${summary.unsupported} on a platform that cannot apply it)`}
      </p>
      <p className="text-xs text-slate-400">
        "Synced" means the agent has already applied real enforcement, not just fetched the policy. A USB
        drive already plugged in before a block was applied may still need to be unplugged and replugged.
      </p>
      {endpoints.length === 0 ? (
        <p className="text-sm text-slate-400">No endpoints match this policy's target.</p>
      ) : (
        <ul className="space-y-1">
          {endpoints.map((e) => (
            <li key={e.endpoint_id} className="flex items-center justify-between text-sm">
              <span className="text-slate-700">{e.hostname}</span>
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
    <th className="px-4 py-3 text-left text-xs font-semibold uppercase tracking-wide text-slate-500">
      {children}
    </th>
  );
}

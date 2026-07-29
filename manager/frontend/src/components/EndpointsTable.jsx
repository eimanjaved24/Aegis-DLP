import { useEffect, useMemo, useState } from 'react';
import { useEndpoints } from '../hooks/useEndpoints';
import { useGroups } from '../hooks/useGroups';
import { useAuth } from '../hooks/useAuth';
import { formatRelativeTime } from '../lib/time';
import { removeEndpoint, fetchEndpointsSyncStatus } from '../lib/api';
import AddComputerModal from './AddComputerModal';
import EditEndpointModal from './EditEndpointModal';
import GroupManagerModal from './GroupManagerModal';
import PageHeader from './PageHeader';

const CAN_WRITE_ROLES = new Set(['admin', 'super_admin']);

const SYNC_STATUS_LABELS = {
  synced: 'Synced',
  pending: 'Pending',
  never_synced: 'Never synced',
  no_policies: 'No policies',
};

const SYNC_STATUS_CLASSES = {
  synced: 'text-green-400',
  pending: 'text-amber-400',
  never_synced: 'text-ink-muted',
  no_policies: 'text-ink-faint',
};

// Polled separately from useEndpoints' realtime subscription -- sync status
// depends on policy_acknowledgments rows written by the agent's own
// ack call, not on any change to the endpoints table itself, so there's no
// realtime event to key off of here.
const SYNC_STATUS_POLL_MS = 15000;

function useEndpointsSyncStatus() {
  const [statusById, setStatusById] = useState({});

  useEffect(() => {
    let cancelled = false;

    async function load() {
      try {
        const data = await fetchEndpointsSyncStatus();
        if (cancelled) return;
        const map = {};
        for (const row of data) map[row.endpoint_id] = row.status;
        setStatusById(map);
      } catch {
        // Best-effort -- a failed poll just leaves the column showing
        // whatever it last knew (or blank on first load).
      }
    }

    load();
    const interval = setInterval(load, SYNC_STATUS_POLL_MS);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, []);

  return statusById;
}

export default function EndpointsTable() {
  const { endpoints, loading, error } = useEndpoints();
  const { groups } = useGroups();
  const { role } = useAuth();
  const syncStatusById = useEndpointsSyncStatus();
  const canWrite = CAN_WRITE_ROLES.has(role);
  // Bumped every few seconds purely to force "X sec ago" labels to
  // re-render even when no realtime event has come in.
  const [, setClockTick] = useState(0);
  const [searchTerm, setSearchTerm] = useState('');
  const [groupFilter, setGroupFilter] = useState('all');
  const [showAddModal, setShowAddModal] = useState(false);
  const [showGroupModal, setShowGroupModal] = useState(false);
  const [editingEndpoint, setEditingEndpoint] = useState(null);
  const [actionError, setActionError] = useState(null);

  useEffect(() => {
    const interval = setInterval(() => setClockTick((t) => t + 1), 5000);
    return () => clearInterval(interval);
  }, []);

  const groupNameById = useMemo(() => {
    const map = new Map();
    for (const group of groups) map.set(group.id, group.name);
    return map;
  }, [groups]);

  const sorted = useMemo(() => {
    const term = searchTerm.trim().toLowerCase();
    return endpoints
      .filter((e) => {
        if (groupFilter !== 'all' && (e.group_id || '') !== groupFilter) return false;
        if (!term) return true;
        const displayName = (e.display_name || e.hostname || '').toLowerCase();
        const groupName = (groupNameById.get(e.group_id) || '').toLowerCase();
        return (
          displayName.includes(term) ||
          e.hostname?.toLowerCase().includes(term) ||
          e.ip_address?.toLowerCase().includes(term) ||
          groupName.includes(term)
        );
      })
      .sort((a, b) => (a.display_name || a.hostname).localeCompare(b.display_name || b.hostname));
  }, [endpoints, searchTerm, groupFilter, groupNameById]);

  async function handleDelete(endpoint) {
    const label = endpoint.display_name || endpoint.hostname;
    if (!window.confirm(`Remove ${label}? This cannot be undone.`)) return;
    setActionError(null);
    try {
      await removeEndpoint(endpoint.id);
    } catch (err) {
      setActionError(err.message);
    }
  }

  if (loading) {
    return <p className="p-6 text-ink-muted">Loading endpoints...</p>;
  }

  if (error) {
    return <p className="p-6 text-red-400">Failed to load endpoints: {error}</p>;
  }

  return (
    <div className="space-y-3">
      <PageHeader
        title="Endpoints"
        description="Registered devices reporting to this console."
        action={
          canWrite && (
            <>
              <button
                type="button"
                onClick={() => setShowGroupModal(true)}
                className="rounded-md border border-line-strong px-3 py-2 text-sm font-medium text-ink hover:bg-surface-1"
              >
                Manage groups
              </button>
              <button
                type="button"
                onClick={() => setShowAddModal(true)}
                className="rounded-md bg-accent px-3 py-2 text-sm font-medium text-white hover:bg-accent-hover"
              >
                Add computer
              </button>
            </>
          )
        }
      />

      <div className="flex flex-wrap items-center gap-2">
        <input
          type="search"
          value={searchTerm}
          onChange={(e) => setSearchTerm(e.target.value)}
          placeholder="Search by name, hostname, IP, or group..."
          className="min-w-[220px] flex-1 rounded-md border border-line-strong px-3 py-2 text-sm"
        />
        <select
          value={groupFilter}
          onChange={(e) => setGroupFilter(e.target.value)}
          className="rounded-md border border-line-strong px-3 py-2 text-sm"
        >
          <option value="all">All groups</option>
          {groups.map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
      </div>

      {actionError && <p className="text-sm text-red-400">{actionError}</p>}

      <div className="overflow-x-auto rounded-lg border border-line">
        <table className="min-w-full divide-y divide-line text-sm">
          <thead className="bg-surface-1">
            <tr>
              <Th>Name</Th>
              <Th>Group</Th>
              <Th>Status</Th>
              <Th>Logged-in User</Th>
              <Th>OS Version</Th>
              <Th>Agent Version</Th>
              <Th>Last Seen</Th>
              <Th>IP Address</Th>
              <Th title="Synced means the agent has already applied real enforcement (e.g. USB storage is actually disabled), not just fetched the policy. One caveat: a USB drive already plugged in before a block was applied may still need to be unplugged and replugged, even once this shows Synced.">
                Policy Sync
              </Th>
              {canWrite && <Th>Actions</Th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-line bg-surface-2">
            {sorted.length === 0 && (
              <tr>
                <td colSpan={canWrite ? 10 : 9} className="px-4 py-6 text-center text-ink-faint">
                  {endpoints.length === 0
                    ? 'No endpoints registered yet.'
                    : 'No endpoints match your search.'}
                </td>
              </tr>
            )}
            {sorted.map((endpoint) => (
              <tr key={endpoint.id} className="hover:bg-surface-1">
                <td className="whitespace-nowrap px-4 py-3 font-medium text-ink">
                  {endpoint.display_name || endpoint.hostname}
                </td>
                <td className="whitespace-nowrap px-4 py-3 text-ink-muted">
                  {groupNameById.get(endpoint.group_id) || '—'}
                </td>
                <td className="whitespace-nowrap px-4 py-3">
                  <StatusBadge status={endpoint.status} />
                </td>
                <td className="whitespace-nowrap px-4 py-3 text-ink-muted">
                  {endpoint.logged_in_user || '—'}
                </td>
                <td className="whitespace-nowrap px-4 py-3 text-ink-muted">
                  {endpoint.os_version || '—'}
                </td>
                <td className="whitespace-nowrap px-4 py-3 text-ink-muted">
                  {endpoint.agent_version || '—'}
                </td>
                <td className="whitespace-nowrap px-4 py-3 text-ink-muted">
                  {formatRelativeTime(endpoint.last_seen_at)}
                </td>
                <td className="whitespace-nowrap px-4 py-3 text-ink-muted">
                  {endpoint.ip_address || '—'}
                </td>
                <td className="whitespace-nowrap px-4 py-3">
                  {syncStatusById[endpoint.id] ? (
                    <span className={SYNC_STATUS_CLASSES[syncStatusById[endpoint.id]]}>
                      {SYNC_STATUS_LABELS[syncStatusById[endpoint.id]]}
                    </span>
                  ) : (
                    <span className="text-ink-faint">—</span>
                  )}
                </td>
                {canWrite && (
                  <td className="whitespace-nowrap px-4 py-3">
                    <div className="flex gap-3">
                      <button
                        type="button"
                        onClick={() => setEditingEndpoint(endpoint)}
                        className="text-ink-muted hover:text-ink"
                      >
                        Edit
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDelete(endpoint)}
                        className="text-red-400 hover:text-red-300"
                      >
                        Remove
                      </button>
                    </div>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {showAddModal && <AddComputerModal onClose={() => setShowAddModal(false)} />}
      {showGroupModal && <GroupManagerModal onClose={() => setShowGroupModal(false)} />}
      {editingEndpoint && (
        <EditEndpointModal
          endpoint={editingEndpoint}
          onClose={() => setEditingEndpoint(null)}
          onSaved={() => {}}
        />
      )}
    </div>
  );
}

function Th({ children, title }) {
  return (
    <th
      title={title}
      className="px-4 py-3 text-left text-xs font-semibold uppercase tracking-wide text-ink-muted"
    >
      {children}
    </th>
  );
}

function StatusBadge({ status }) {
  const online = status === 'online';
  return (
    <span className="inline-flex items-center gap-2">
      <span
        className={`h-2.5 w-2.5 rounded-full ${online ? 'bg-green-500' : 'bg-red-500'}`}
        aria-hidden="true"
      />
      <span className={online ? 'text-green-400' : 'text-red-400'}>
        {online ? 'Online' : 'Offline'}
      </span>
    </span>
  );
}
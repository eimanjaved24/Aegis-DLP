import { useEffect, useMemo, useState } from 'react';
import { useEndpoints } from '../hooks/useEndpoints';
import { useGroups } from '../hooks/useGroups';
import { useAuth } from '../hooks/useAuth';
import { useEndpointHealth } from '../hooks/useEndpointHealth';
import { useRemoteCommands } from '../hooks/useRemoteCommands';
import { formatRelativeTime } from '../lib/time';
import { removeEndpoint, fetchEndpointsSyncStatus, issueCommand } from '../lib/api';
import AddComputerModal from './AddComputerModal';
import EditEndpointModal from './EditEndpointModal';
import GroupManagerModal from './GroupManagerModal';
import UninstallTokenModal from './UninstallTokenModal';
import EndpointDetailsModal from './EndpointDetailsModal';
import { PLATFORM_LABELS, commandSupported, platformOf } from '../lib/endpointPlatform';

const CAN_WRITE_ROLES = new Set(['admin', 'super_admin']);

const SYNC_STATUS_LABELS = {
  synced: 'Synced',
  pending: 'Pending',
  never_synced: 'Never synced',
  no_policies: 'No policies',
  partly_unsupported: 'Partly unsupported',
  unsupported: 'Unsupported',
};

const SYNC_STATUS_CLASSES = {
  synced: 'text-green-700',
  pending: 'text-amber-700',
  never_synced: 'text-slate-500',
  no_policies: 'text-slate-400',
  partly_unsupported: 'text-amber-700',
  unsupported: 'text-amber-700',
};

// Polled separately from useEndpoints' realtime subscription -- sync status
// depends on policy_acknowledgments rows written by the agent's own
// ack call, not on any change to the endpoints table itself, so there's no
// realtime event to key off of here.
const SYNC_STATUS_POLL_MS = 15000;

// Command menu items in the order they appear -- destructive ones
// (restart_endpoint, shutdown_endpoint) carry a confirm message; every
// other type fires immediately on click, same as force_scan/collect_logs
// etc. having no meaningful "undo" risk.
const COMMAND_ITEMS = [
  { type: 'force_scan', label: 'Force Scan' },
  { type: 'collect_logs', label: 'Collect Logs' },
  { type: 'refresh_policy', label: 'Refresh Policy' },
  { type: 'restart_agent', label: 'Restart Agent' },
  { type: 'lock_workstation', label: 'Lock Workstation' },
  { type: 'disable_clipboard', label: 'Disable Clipboard (30 min)' },
  {
    type: 'restart_endpoint',
    label: 'Restart Endpoint',
    confirm: (label) => `Restart ${label}? The user will lose unsaved work.`,
  },
  {
    type: 'shutdown_endpoint',
    label: 'Shutdown Endpoint',
    confirm: (label) => `Shut down ${label}? It will need to be turned back on manually.`,
  },
];

const COMMAND_LABEL_BY_TYPE = Object.fromEntries(COMMAND_ITEMS.map((c) => [c.type, c.label]));

const COMMAND_STATUS_CLASSES = {
  pending: 'text-amber-700',
  acknowledged: 'text-blue-700',
  completed: 'text-green-700',
  failed: 'text-red-700',
};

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
  const healthById = useEndpointHealth();
  const latestCommandByEndpoint = useRemoteCommands();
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
  const [openMenuId, setOpenMenuId] = useState(null);
  const [pendingCommandEndpointId, setPendingCommandEndpointId] = useState(null);
  const [detailsEndpointId, setDetailsEndpointId] = useState(null);
  const [uninstallTokenEndpoint, setUninstallTokenEndpoint] = useState(null);

  useEffect(() => {
    const interval = setInterval(() => setClockTick((t) => t + 1), 5000);
    return () => clearInterval(interval);
  }, []);

  // Close the open command menu on any click outside one -- menus are
  // marked with data-command-menu so this doesn't have to track refs
  // per row.
  useEffect(() => {
    if (!openMenuId) return undefined;
    function handleDocumentClick(e) {
      if (!e.target.closest('[data-command-menu]')) {
        setOpenMenuId(null);
      }
    }
    document.addEventListener('mousedown', handleDocumentClick);
    return () => document.removeEventListener('mousedown', handleDocumentClick);
  }, [openMenuId]);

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

  async function handleCommand(endpoint, item) {
    setOpenMenuId(null);
    const label = endpoint.display_name || endpoint.hostname;

    if (item.confirm && !window.confirm(item.confirm(label))) {
      return;
    }

    setActionError(null);
    setPendingCommandEndpointId(endpoint.id);
    try {
      await issueCommand(endpoint.id, item.type);
    } catch (err) {
      setActionError(`${item.label} on ${label} failed: ${err.message}`);
    } finally {
      setPendingCommandEndpointId(null);
    }
  }

  if (loading) {
    return <p className="p-6 text-slate-500">Loading endpoints...</p>;
  }

  if (error) {
    return <p className="p-6 text-red-600">Failed to load endpoints: {error}</p>;
  }

  const columnCount = canWrite ? 9 : 8;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <input
          type="search"
          value={searchTerm}
          onChange={(e) => setSearchTerm(e.target.value)}
          placeholder="Search by name, hostname, IP, or group..."
          className="min-w-[220px] flex-1 rounded-md border border-slate-300 px-3 py-2 text-sm"
        />
        <select
          value={groupFilter}
          onChange={(e) => setGroupFilter(e.target.value)}
          className="rounded-md border border-slate-300 px-3 py-2 text-sm"
        >
          <option value="all">All groups</option>
          {groups.map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
        {canWrite && (
          <>
            <button
              type="button"
              onClick={() => setShowGroupModal(true)}
              className="rounded-md border border-slate-300 px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
            >
              Manage groups
            </button>
            <button
              type="button"
              onClick={() => setShowAddModal(true)}
              className="rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800"
            >
              Add computer
            </button>
          </>
        )}
      </div>

      {actionError && <p className="text-sm text-red-600">{actionError}</p>}

      {/* Fixed layout + percentage widths: the table always fits the window and long values
          wrap instead of widening it. No overflow wrapper, so the Actions menu is never clipped. */}
      <div className="rounded-lg border border-slate-200">
        <table className="w-full table-fixed divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50">
            <tr>
              <Th width="14%">Name / IP</Th>
              <Th width="7%">Group</Th>
              <Th width="10%">Status / Last seen</Th>
              <Th width="12%">Logged-in User</Th>
              <Th width="14%">OS / Agent</Th>
              <Th
                width="8%"
                title="Synced means the agent has already applied real enforcement (e.g. USB storage is actually disabled), not just fetched the policy. One caveat: a USB drive already plugged in before a block was applied may still need to be unplugged and replugged, even once this shows Synced."
              >
                Policy Sync
              </Th>
              <Th
                width="10%"
                title="Latest agent-reported CPU/RAM/disk usage. Updates live as heartbeats arrive."
              >
                Health
              </Th>
              <Th width="12%">Last Command</Th>
              {canWrite && <Th width="13%">Actions</Th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 bg-white">
            {sorted.length === 0 && (
              <tr>
                <td colSpan={columnCount} className="px-4 py-6 text-center text-slate-400">
                  {endpoints.length === 0
                    ? 'No endpoints registered yet.'
                    : 'No endpoints match your search.'}
                </td>
              </tr>
            )}
            {sorted.map((endpoint) => {
              const label = endpoint.display_name || endpoint.hostname;
              return (
                <tr key={endpoint.id} className="hover:bg-slate-50">
                  <td className="break-words px-3 py-3 font-medium text-slate-900">
                    {label}
                    <div className="text-xs font-normal text-slate-400">{endpoint.ip_address || '—'}</div>
                  </td>
                  <td className="break-words px-3 py-3 text-slate-600">
                    {groupNameById.get(endpoint.group_id) || '—'}
                  </td>
                  <td className="px-3 py-3">
                    <StatusBadge status={endpoint.status} />
                    <div className="mt-0.5 text-xs text-slate-400">
                      {formatRelativeTime(endpoint.last_seen_at)}
                    </div>
                  </td>
                  <td
                    className="break-words px-3 py-3 text-slate-600"
                    title={endpoint.logged_in_user || undefined}
                  >
                    {endpoint.logged_in_user || '—'}
                  </td>
                  <td className="break-words px-3 py-3 text-slate-600" title={endpoint.os_version || undefined}>
                    {shortOsVersion(endpoint.os_version) || '—'}
                    <div className="text-xs text-slate-400">
                      {endpoint.agent_version ? `Agent ${endpoint.agent_version}` : 'Agent —'}
                    </div>
                    <button
                      type="button"
                      onClick={() => setDetailsEndpointId(endpoint.id)}
                      title="Platform, OS and module support"
                      className="text-xs font-medium text-slate-700 underline decoration-dotted underline-offset-2 hover:text-slate-900"
                    >
                      {PLATFORM_LABELS[platformOf(endpoint)]}
                    </button>
                  </td>
                  <td className="px-3 py-3">
                    {syncStatusById[endpoint.id] ? (
                      <span className={SYNC_STATUS_CLASSES[syncStatusById[endpoint.id]]}>
                        {SYNC_STATUS_LABELS[syncStatusById[endpoint.id]]}
                      </span>
                    ) : (
                      <span className="text-slate-400">—</span>
                    )}
                  </td>
                  <td className="px-3 py-3 text-slate-600">
                    <HealthCell health={healthById[endpoint.id]} />
                  </td>
                  <td className="px-3 py-3">
                    <LastCommandCell command={latestCommandByEndpoint[endpoint.id]} />
                  </td>
                  {canWrite && (
                    <td className="px-3 py-3">
                      <div className="relative" data-command-menu>
                        <button
                          type="button"
                          disabled={pendingCommandEndpointId === endpoint.id}
                          onClick={() =>
                            setOpenMenuId(openMenuId === endpoint.id ? null : endpoint.id)
                          }
                          className="whitespace-nowrap rounded-md border border-slate-300 px-2 py-1 text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                        >
                          {pendingCommandEndpointId === endpoint.id ? 'Sending…' : 'Actions ▾'}
                        </button>
                        {openMenuId === endpoint.id && (
                          <div className="absolute right-0 z-10 mt-1 w-52 rounded-md border border-slate-200 bg-white py-1 shadow-lg">
                            <button
                              type="button"
                              onClick={() => {
                                setOpenMenuId(null);
                                setEditingEndpoint(endpoint);
                              }}
                              className="block w-full px-3 py-2 text-left text-sm text-slate-700 hover:bg-slate-50"
                            >
                              Edit
                            </button>
                            {/* checked by the Windows uninstall script only */}
                            {platformOf(endpoint) !== 'linux' && (
                              <button
                                type="button"
                                onClick={() => {
                                  setOpenMenuId(null);
                                  setUninstallTokenEndpoint(endpoint);
                                }}
                                className="block w-full px-3 py-2 text-left text-sm text-amber-700 hover:bg-slate-50"
                              >
                                Uninstall Token
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => {
                                setOpenMenuId(null);
                                handleDelete(endpoint);
                              }}
                              className="block w-full px-3 py-2 text-left text-sm text-red-600 hover:bg-slate-50"
                            >
                              Remove
                            </button>
                            <div className="my-1 border-t border-slate-200" />
                            {COMMAND_ITEMS.filter((item) => commandSupported(endpoint, item.type)).map((item) => (
                              <button
                                key={item.type}
                                type="button"
                                onClick={() => handleCommand(endpoint, item)}
                                className={`block w-full px-3 py-2 text-left text-sm hover:bg-slate-50 ${
                                  item.confirm ? 'text-red-600' : 'text-slate-700'
                                }`}
                              >
                                {item.label}
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                    </td>
                  )}
                </tr>
              );
            })}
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
      {detailsEndpointId && endpoints.some((e) => e.id === detailsEndpointId) && (
        <EndpointDetailsModal
          endpoint={endpoints.find((e) => e.id === detailsEndpointId)}
          onClose={() => setDetailsEndpointId(null)}
        />
      )}
      {uninstallTokenEndpoint && (
        <UninstallTokenModal
          endpoint={uninstallTokenEndpoint}
          onClose={() => setUninstallTokenEndpoint(null)}
        />
      )}
    </div>
  );
}

// "Microsoft Windows 10.0.26300" -> "Windows 10.0.26300" (full string stays in the tooltip).
function shortOsVersion(os) {
  return os ? os.replace(/^Microsoft\s+/i, '') : null;
}

function Th({ children, title, width }) {
  return (
    <th
      title={title}
      style={width ? { width } : undefined}
      className="px-3 py-3 text-left text-xs font-semibold uppercase tracking-wide text-slate-500"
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
      <span className={online ? 'text-green-700' : 'text-red-700'}>
        {online ? 'Online' : 'Offline'}
      </span>
    </span>
  );
}

function HealthCell({ health }) {
  if (!health) {
    return <span className="text-slate-400">—</span>;
  }

  const cpu = health.cpu_usage_percent;
  const ram = health.ram_usage_percent;
  const disk = health.disk_usage_percent;

  // Any of the three can be null (a single WMI query failing on the
  // agent side, per migration 0013's notes) -- render only what's there
  // rather than showing a misleading 0%.
  const parts = [];
  if (cpu !== null && cpu !== undefined) parts.push(`CPU ${cpu}%`);
  if (ram !== null && ram !== undefined) parts.push(`RAM ${ram}%`);
  if (disk !== null && disk !== undefined) parts.push(`Disk ${disk}%`);

  if (parts.length === 0) {
    return <span className="text-slate-400">—</span>;
  }

  const uptimeLabel = formatUptime(health.uptime_seconds);
  const title = `Uptime: ${uptimeLabel}\nUpdated ${formatRelativeTime(health.updated_at)}`;

  return (
    <span title={title} className="cursor-default text-xs leading-5">
      {parts.map((part) => (
        <span key={part} className="block">
          {part}
        </span>
      ))}
    </span>
  );
}

function formatUptime(totalSeconds) {
  if (!totalSeconds || totalSeconds < 60) return `${totalSeconds || 0}s`;
  const days = Math.floor(totalSeconds / 86400);
  const hours = Math.floor((totalSeconds % 86400) / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${minutes}m`;
  return `${minutes}m`;
}

function LastCommandCell({ command }) {
  if (!command) {
    return <span className="text-slate-400">—</span>;
  }

  const label = COMMAND_LABEL_BY_TYPE[command.command_type] || command.command_type;
  const statusClass = COMMAND_STATUS_CLASSES[command.status] || 'text-slate-500';

  return (
    <span title={command.result || undefined} className="cursor-default">
      <span className="text-slate-700">{label}</span>{' '}
      <span className={statusClass}>({command.status})</span>
      <span className="block text-xs text-slate-400">{formatRelativeTime(command.requested_at)}</span>
    </span>
  );
}
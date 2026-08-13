import { useEffect, useRef, useState } from 'react';
import { useAlerts } from '../hooks/useAlerts';
import { useAuth } from '../hooks/useAuth';

const SEVERITY_STYLES = {
  info: 'bg-slate-100 text-slate-600',
  warning: 'bg-amber-100 text-amber-800',
  critical: 'bg-red-100 text-red-700',
};

function SeverityChip({ severity }) {
  return (
    <span
      className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${
        SEVERITY_STYLES[severity] || SEVERITY_STYLES.info
      }`}
    >
      {severity}
    </span>
  );
}

// Bell icon + dropdown panel in the app header, on every page. Shows the
// recent alerts feed (realtime -- see useAlerts), with an unacknowledged
// count badge on the bell and an Acknowledge action per unacked alert.
// Acknowledging goes through POST /api/alerts/:id/ack (admin+); for
// non-admin roles the button is hidden and the feed is read-only (matching
// "read_only+ read, admin+ write" from migration 0013).
export default function AlertCenter() {
  const { alerts, loading, error, acknowledge } = useAlerts();
  const { role } = useAuth();
  const [open, setOpen] = useState(false);
  const [busyId, setBusyId] = useState(null);
  const [actionError, setActionError] = useState(null);
  const panelRef = useRef(null);

  // Acknowledging goes through POST /api/alerts/:id/ack, an admin+ route --
  // non-admin roles get a read-only feed (matches the "read_only+ read,
  // admin+ write" split in migration 0013's RLS notes).
  const canAcknowledge = role === 'admin' || role === 'super_admin';
  const unacknowledged = alerts.filter((a) => !a.acknowledged_at).length;

  // Close on outside click / Escape, so the panel behaves like a dropdown.
  useEffect(() => {
    if (!open) return undefined;
    function onPointerDown(e) {
      if (panelRef.current && !panelRef.current.contains(e.target)) {
        setOpen(false);
      }
    }
    function onKeyDown(e) {
      if (e.key === 'Escape') setOpen(false);
    }
    document.addEventListener('pointerdown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  async function handleAcknowledge(id) {
    setBusyId(id);
    setActionError(null);
    try {
      await acknowledge(id);
    } catch (err) {
      setActionError(err.message);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="relative" ref={panelRef}>
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-label={`Alert center (${unacknowledged} unacknowledged)`}
        className="relative rounded-md px-3 py-1.5 text-sm font-medium text-slate-600 hover:bg-slate-200"
      >
        Alerts
        {unacknowledged > 0 && (
          <span className="absolute -right-1 -top-1 inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-red-600 px-1 text-[10px] font-semibold text-white">
            {unacknowledged > 99 ? '99+' : unacknowledged}
          </span>
        )}
      </button>

      {open && (
        <div className="absolute right-0 top-full z-40 mt-2 w-96 overflow-hidden rounded-lg border border-slate-200 bg-white shadow-lg">
          <div className="flex items-center justify-between border-b border-slate-100 px-4 py-3">
            <h3 className="text-sm font-semibold text-slate-900">Alert Center</h3>
            <span className="text-xs text-slate-400">{unacknowledged} unacknowledged</span>
          </div>
          {actionError && (
            <p className="border-b border-slate-100 px-4 py-2 text-xs text-red-600">
              {actionError}
            </p>
          )}
          <ul className="max-h-96 divide-y divide-slate-100 overflow-y-auto">
            {loading && (
              <li className="px-4 py-6 text-center text-sm text-slate-400">Loading alerts...</li>
            )}
            {!loading && error && (
              <li className="px-4 py-6 text-center text-sm text-red-600">{error}</li>
            )}
            {!loading && !error && alerts.length === 0 && (
              <li className="px-4 py-6 text-center text-sm text-slate-400">
                No alerts yet — incidents, agent drop-offs, and policy changes will show up here.
              </li>
            )}
            {!loading &&
              !error &&
              alerts.map((alert) => (
                <li key={alert.id} className="flex items-start justify-between gap-3 px-4 py-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <SeverityChip severity={alert.severity} />
                      <span className="text-xs text-slate-400">
                        {new Date(alert.created_at).toLocaleString()}
                      </span>
                    </div>
                    <p className="mt-1 text-sm text-slate-700">{alert.message}</p>
                    {/* Only present on the API-fetched rows; realtime-inserted
                        rows arrive without the incident embed. */}
                    {alert.incidents?.summary && (
                      <p className="mt-0.5 truncate text-xs text-slate-400" title={alert.incidents.summary}>
                        Incident: {alert.incidents.summary}
                      </p>
                    )}
                  </div>
                  {!alert.acknowledged_at && canAcknowledge && (
                    <button
                      type="button"
                      disabled={busyId === alert.id}
                      onClick={() => handleAcknowledge(alert.id)}
                      className="shrink-0 rounded-md border border-slate-300 px-2 py-1 text-xs font-medium text-slate-600 hover:bg-slate-100 disabled:opacity-50"
                    >
                      {busyId === alert.id ? '...' : 'Acknowledge'}
                    </button>
                  )}
                </li>
              ))}
          </ul>
        </div>
      )}
    </div>
  );
}

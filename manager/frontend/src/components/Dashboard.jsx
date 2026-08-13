import { useEffect, useMemo, useState } from 'react';
import { useEndpoints } from '../hooks/useEndpoints';
import { useAlerts } from '../hooks/useAlerts';
import { supabase } from '../supabaseClient';
import StatTile from './StatTile';

// Metrics with no backing data source yet (see README). They render as
// fixed placeholders instead of silently lying with a fake "0".
const NOT_YET_AVAILABLE = 'Not yet available';

const SEVERITY_STYLES = {
  info: 'bg-slate-100 text-slate-600',
  warning: 'bg-amber-100 text-amber-800',
  critical: 'bg-red-100 text-red-700',
};

export default function Dashboard() {
  const { endpoints, loading, error } = useEndpoints();
  const { alerts, loading: alertsLoading, error: alertsError } = useAlerts();

  // Aggregated violation counts, read directly from Supabase (authenticated
  // read RLS on incidents/print_events/browser_upload_events -- see
  // migrations 0007/0010/0013), so the dashboard works for every role
  // without hitting the admin+-gated /api/incidents route.
  const [violationStats, setViolationStats] = useState(null);

  useEffect(() => {
    let cancelled = false;
    async function loadCounts() {
      const [incidents, blockedPrints, browserUploads] = await Promise.all([
        supabase.from('incidents').select('status'),
        supabase.from('print_events').select('id', { count: 'exact', head: true }).eq('outcome', 'blocked'),
        supabase
          .from('browser_upload_events')
          .select('id', { count: 'exact', head: true })
          .in('confidence', ['medium', 'high']),
      ]);

      if (cancelled) return;
      const statuses = (incidents.data || []).map((i) => i.status);
      setViolationStats({
        total: statuses.length,
        open: statuses.filter((s) => s === 'open').length,
        investigating: statuses.filter((s) => s === 'investigating').length,
        blockedPrints: blockedPrints.count ?? 0,
        browserUploads: browserUploads.count ?? 0,
        error: incidents.error?.message || blockedPrints.error?.message || browserUploads.error?.message || null,
      });
    }
    loadCounts();
    return () => {
      cancelled = true;
    };
  }, []);

  const stats = useMemo(() => {
    const total = endpoints.length;
    const online = endpoints.filter((e) => e.status === 'online').length;
    return { total, online, offline: total - online };
  }, [endpoints]);

  if (loading) {
    return <p className="p-6 text-slate-500">Loading dashboard...</p>;
  }
  if (error) {
    return <p className="p-6 text-red-600">Failed to load dashboard: {error}</p>;
  }

  const violationCount = violationStats?.total;
  const violationNote = violationStats
    ? `${violationStats.open} open · ${violationStats.investigating} investigating`
    : NOT_YET_AVAILABLE;

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-4">
        <StatTile label="Total endpoints" value={stats.total} />
        <StatTile label="Online" value={stats.online} tone="good" />
        <StatTile label="Offline" value={stats.offline} tone={stats.offline > 0 ? 'critical' : 'neutral'} />
        <StatTile label="Risk score" value="—" note={NOT_YET_AVAILABLE} />
        <StatTile label="Policy violations" value={violationCount ?? '—'} note={violationNote} />
        <StatTile label="Blocked USB attempts" value="—" note={NOT_YET_AVAILABLE} />
        <StatTile label="Blocked file copies" value="—" note={NOT_YET_AVAILABLE} />
        <StatTile label="Blocked print jobs" value={violationStats?.blockedPrints ?? '—'} note="print_events outcome=blocked" />
        <StatTile label="Browser upload detections" value={violationStats?.browserUploads ?? '—'} note="medium+ confidence" />
        <StatTile label="Sensitive files detected" value="—" note={NOT_YET_AVAILABLE} />
      </div>

      {violationStats?.error && (
        <p className="text-xs text-red-600">Some dashboard counts failed to load: {violationStats.error}</p>
      )}

      <div className="rounded-lg border border-slate-200 bg-white p-6">
        <h2 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
          Recent alerts
        </h2>
        {alertsLoading && <p className="text-sm text-slate-400">Loading alerts...</p>}
        {!alertsLoading && alertsError && <p className="text-sm text-red-600">{alertsError}</p>}
        {!alertsLoading && !alertsError && alerts.length === 0 && (
          <p className="text-sm text-slate-400">
            No alerts yet — incidents, agent drop-offs, and policy changes will show up here.
          </p>
        )}
        {!alertsLoading && alerts.length > 0 && (
          <ul className="divide-y divide-slate-100">
            {alerts.slice(0, 5).map((alert) => (
              <li key={alert.id} className="flex items-start justify-between gap-3 py-2">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${
                        SEVERITY_STYLES[alert.severity] || SEVERITY_STYLES.info
                      }`}
                    >
                      {alert.severity}
                    </span>
                    <span className="text-xs text-slate-400">
                      {new Date(alert.created_at).toLocaleString()}
                    </span>
                  </div>
                  <p className="mt-0.5 text-sm text-slate-700">{alert.message}</p>
                </div>
                {!alert.acknowledged_at && (
                  <span className="shrink-0 text-[10px] font-semibold uppercase tracking-wide text-amber-600">
                    New
                  </span>
                )}
              </li>
            ))}
          </ul>
        )}
        {!alertsLoading && alerts.length > 5 && (
          <p className="mt-2 text-xs text-slate-400">
            Showing the 5 most recent — use the Alerts bell in the header for the full feed.
          </p>
        )}
      </div>
    </div>
  );
}

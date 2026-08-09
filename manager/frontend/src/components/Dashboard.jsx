import { useMemo } from 'react';
import { useEndpoints } from '../hooks/useEndpoints';
import StatTile from './StatTile';

// Metrics with no backing data source yet (no policy engine, no USB/file
// monitoring, no alerts table -- see README). They render as fixed
// placeholders instead of silently lying with a fake "0".
const NOT_YET_AVAILABLE = 'Not yet available';

export default function Dashboard() {
  const { endpoints, loading, error } = useEndpoints();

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

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-4">
        <StatTile label="Total endpoints" value={stats.total} />
        <StatTile label="Online" value={stats.online} tone="good" />
        <StatTile label="Offline" value={stats.offline} tone={stats.offline > 0 ? 'critical' : 'neutral'} />
        <StatTile label="Risk score" value="—" note={NOT_YET_AVAILABLE} />
        <StatTile label="Policy violations" value="—" note={NOT_YET_AVAILABLE} />
        <StatTile label="Blocked USB attempts" value="—" note={NOT_YET_AVAILABLE} />
        <StatTile label="Blocked file copies" value="—" note={NOT_YET_AVAILABLE} />
        <StatTile label="Sensitive files detected" value="—" note={NOT_YET_AVAILABLE} />
      </div>

      <div className="rounded-lg border border-slate-200 bg-white p-6">
        <h2 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
          Recent alerts
        </h2>
        <p className="text-slate-400">
          No alerts yet — policy enforcement and alerting aren't implemented.
        </p>
      </div>
    </div>
  );
}

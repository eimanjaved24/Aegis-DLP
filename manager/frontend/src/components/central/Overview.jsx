import { fetchCentralOverview } from '../../lib/centralApi';
import {
  HEALTH_LABEL, HEALTH_STYLE, MODULE_LABEL, SOURCE_TABLE_LABEL, fmtSeconds, fmtTime, label, overviewTiles, sourceHealth,
} from '../../lib/centralView';
import { Badge, Card, ErrorBox, Loading, Stat, Table, useLoad } from './ui';

// Processing health: is every source reaching the engine, what is waiting, what is failing.
export default function Overview() {
  const { data: o, loading, error, retry } = useLoad(fetchCentralOverview, []);
  if (loading) return <Loading />;
  if (error) return <ErrorBox message={error} onRetry={retry} />;
  const t = overviewTiles(o);
  const att = o.attribution_24h || {};
  const missing = o.unavailable || [];
  const noSources = missing.includes('sources');
  return (
    <div className="space-y-3">
      {missing.length > 0 && (
        <p role="status" className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-sm text-amber-800">
          Not shown, because the database took too long: {missing.map((m) => (m === 'sources' ? 'sources' : 'link to UEBA')).join(' and ')}. The rest is up to date.{' '}
          <button type="button" onClick={retry} className="underline">Try again</button>
        </p>
      )}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label="Events (24 h)" value={t.events24h} hint="Events stored by the central engine in the last 24 hours" />
        <Stat label="Open correlated incidents" value={t.openIncidents} tone={t.openIncidents ? 'text-red-700' : undefined} />
        <Stat label="Waiting to be processed" value={noSources ? '—' : t.backlog} tone={!noSources && t.backlog ? 'text-amber-700' : undefined} hint="Source rows not yet copied into the engine" />
        <Stat label="Processing failures" value={noSources ? '—' : t.failingSources + t.rejected24h} tone={!noSources && t.failingSources + t.rejected24h ? 'text-red-700' : undefined}
          hint="Sources that are failing, plus rows rejected in the last 24 hours" />
        <Stat label="Open correlations" value={t.openGroups} hint="Groups of related events that are still open" />
        <Stat label="Stuck after 2 minutes" value={t.stuck} tone={t.stuck ? 'text-amber-700' : undefined} hint="Events not yet classified or enriched" />
        <Stat label="No user named" value={`${t.unresolvedPercent}%`} hint="Share of events in the last 24 hours where no user could be named" />
        <Stat label="Delay (typical / slow)" value={`${fmtSeconds(o.pipeline?.latency_p50_seconds)} / ${fmtSeconds(o.pipeline?.latency_p95_seconds)}`}
          hint="Time from a source receiving an event to the engine storing it (last hour; median and 95th percentile)" />
      </div>

      {!noSources && <Card title="Sources (last 24 hours)">
        <Table head={['Source', 'Received', 'In the engine', 'Rejected', 'Waiting', 'Last success', 'Status']}>
          {(o.sources || []).map((s) => {
            const h = sourceHealth(s);
            return (
              <tr key={s.source_table}>
                <td className="px-3 py-2">{label(SOURCE_TABLE_LABEL, s.source_table)}</td>
                <td className="px-3 py-2">{s.source_rows}</td>
                <td className="px-3 py-2">{s.canonical}</td>
                <td className="px-3 py-2">{s.rejected}</td>
                <td className="px-3 py-2">{s.missing}</td>
                <td className="px-3 py-2">{fmtTime(s.last_success_at)}</td>
                <td className="px-3 py-2"><Badge className={HEALTH_STYLE[h]} title={s.last_error || undefined}>{HEALTH_LABEL[h]}</Badge></td>
              </tr>
            );
          })}
        </Table>
      </Card>}

      <div className="grid gap-3 md:grid-cols-2">
        <Card title="Who the events are attributed to (24 h)">
          <ul className="space-y-1 text-sm">
            {['confirmed', 'inferred', 'device_level', 'unresolved'].map((k) => (
              <li key={k} className="flex justify-between"><span className="capitalize">{k.replace('_', '-')}</span><b>{att[k] || 0}</b></li>
            ))}
          </ul>
          {Object.keys(o.unresolved_by_source_24h || {}).length > 0 && (
            <p className="mt-2 text-xs text-slate-500">
              No user named, by source:{' '}
              {Object.entries(o.unresolved_by_source_24h).map(([m, n]) => `${label(MODULE_LABEL, m)} ${n}`).join(', ')}.
            </p>
          )}
        </Card>
        <Card title="Correlation and incidents">
          <ul className="space-y-1 text-sm">
            <li className="flex justify-between"><span>Last correlation run</span><b>{fmtTime(o.correlation?.state?.last_success_at)}</b></li>
            <li className="flex justify-between"><span>Events checked / groups made</span><b>{o.correlation?.state?.events_evaluated ?? 0} / {o.correlation?.state?.groups_created ?? 0}</b></li>
            <li className="flex justify-between"><span>Open groups (strong / moderate / weak)</span>
              <b>{o.correlation?.groups_by_strength?.strong || 0} / {o.correlation?.groups_by_strength?.moderate || 0} / {o.correlation?.groups_by_strength?.weak || 0}</b></li>
            <li className="flex justify-between"><span>Decisions in 24 h (created / updated / escalated)</span>
              <b>{o.incidents?.decisions_24h?.created || 0} / {(o.incidents?.decisions_24h?.updated || 0) + (o.incidents?.decisions_24h?.attached || 0)} / {o.incidents?.decisions_24h?.escalated || 0}</b></li>
          </ul>
        </Card>
      </div>

      {(o.ueba_link || []).length > 0 && (
        <Card title="Link to user behaviour analytics (UEBA)">
          <Table head={['Source', 'UEBA uses it', 'Events', 'Linked', 'Only here', 'Only in UEBA', 'Mismatches']}>
            {o.ueba_link.map((u) => (
              <tr key={u.source_table}>
                <td className="px-3 py-2">{label(SOURCE_TABLE_LABEL, u.source_table)}</td>
                <td className="px-3 py-2">{u.ueba_ingests ? 'Yes' : 'No'}</td>
                <td className="px-3 py-2">{u.canonical_events}</td>
                <td className="px-3 py-2">{u.linked}</td>
                <td className="px-3 py-2">{u.canonical_only}</td>
                <td className="px-3 py-2">{u.ueba_only}</td>
                <td className="px-3 py-2">{Number(u.user_mismatch) + Number(u.time_mismatch)}</td>
              </tr>
            ))}
          </Table>
        </Card>
      )}
      <p className="text-xs text-slate-400">As of {fmtTime(o.as_of)}. Counts cover the last 24 hours unless stated.</p>
    </div>
  );
}
